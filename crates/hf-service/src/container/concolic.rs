//! The sandboxed concolic enrichment pass.
//!
//! Every step goes through `hf-runtime` (Engineering Protocol 2.12): an instrumented build
//! of an untrusted project is untrusted code.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use hf_core::harness::HarnessStatus;
use hf_guardrails::Action;

use crate::concolic::{
    select_inputs, summarize, ConcolicAvailability, ConcolicOutcome, ConcolicStopReason,
};
use crate::container::crash_inputs::is_regular_file;
use crate::container::harness_workspace::read_current_harness_source;
use crate::container::workspace::{prepare_configured_workspace_root, workspace_dir};
use crate::container::ServiceContainer;
use crate::ClassifiedError;

/// A standalone driver so a libFuzzer-style harness can be explored.
///
/// `SymCC` needs a program that reads one input and exits. The generated
/// harness exposes `LLVMFuzzerTestOneInput`, so the pass stages this `main`
/// beside it.
const DRIVER_SOURCE: &str = r#"
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int main(int argc, char **argv) {
    if (argc < 2) { return 1; }
    FILE *f = fopen(argv[1], "rb");
    if (!f) { return 1; }
    static uint8_t buf[1 << 20];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    LLVMFuzzerTestOneInput(buf, n);
    return 0;
}
"#;

/// The name of the output directory, relative to the target workspace.
const OUTPUT_DIR: &str = "concolic-out";

/// What the exploration loop actually did, as opposed to what it set out to do.
struct ExplorationRecord {
    /// Inputs the solver produced during this pass.
    solved: Vec<Vec<u8>>,
    /// Selected inputs the loop actually ran. Never the selection count: a
    /// deadline that expires before or during the loop leaves the rest
    /// unexplored, and reporting them as explored would present a pass that
    /// did nothing as a full one.
    explored: usize,
    /// Which bound ended the loop.
    stop: ConcolicStopReason,
}

impl ServiceContainer {
    /// Whether the sandbox image carries the `SymCC` wrapper.
    ///
    /// A bounded probe that runs no target. It asks the wrapper for its
    /// presence rather than only checking that the image exists:
    /// `image_present` defaults to `true` for adapters with no image concept,
    /// so an image check alone would report `SymCC` available on a native or
    /// stub runtime that has never heard of it.
    ///
    /// The probe runs in the approved workspace root. A container runtime
    /// resolves a relative working directory against the process directory and
    /// then refuses it for resolving outside that root, so a relative cwd would
    /// make the probe answer `Unavailable` on a correctly built image and take
    /// the whole subsystem down with it.
    pub async fn concolic_availability(&self) -> ConcolicAvailability {
        let Ok(root) = prepare_configured_workspace_root() else {
            return ConcolicAvailability::Unavailable {
                reason: "workspace_root_unavailable".to_owned(),
            };
        };
        let cmd = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            "command -v symcc >/dev/null 2>&1".to_owned(),
        ];
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: 512,
            max_cpus: 1,
            max_duration_secs: 30,
            env: HashMap::new(),
            ptrace: false,
        };
        match self.runtime.run_command(&cmd, &root, &limits).await {
            Ok(result)
                if result.termination == hf_core::runtime::CommandTermination::Completed
                    && result.exit_code == 0 =>
            {
                ConcolicAvailability::Available
            }
            _ => ConcolicAvailability::Unavailable {
                reason: "symcc_absent_from_sandbox".to_owned(),
            },
        }
    }

    /// Run one bounded concolic enrichment pass over the target's corpus.
    ///
    /// # Errors
    /// Returns `ClassifiedError::Validation` when the toolchain is unavailable,
    /// the bounds are invalid, or the target has no promoted harness to
    /// instrument, and `ClassifiedError::Sandbox` when the instrumented build
    /// does not produce a binary. A build failure is always an error:
    /// reporting it as a completed pass that solved nothing would be
    /// indistinguishable from a pass that legitimately solved nothing
    /// (`docs/design/concolic-enrichment-design.md` section 9).
    pub async fn corpus_concolic(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<ConcolicOutcome, ClassifiedError> {
        // The pass builds into, and writes into, the shared workspace, so it
        // takes the same lease every sibling corpus operation takes.
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CorpusOp, "corpus_concolic", Some(project))
            .await?;
        if let ConcolicAvailability::Unavailable { reason } = self.concolic_availability().await {
            return Err(ClassifiedError::Validation(format!(
                "concolic enrichment is unavailable: {reason}"
            )));
        }
        // An invalid manually-edited bound fails closed rather than silently
        // reverting to a policy the operator did not choose.
        let settings = crate::config::effective_concolic_settings()
            .map_err(|e| ClassifiedError::Validation(format!("concolic bounds: {e}")))?;

        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, target);
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let promoted = self
            .require_promoted_harness(project, target, &workspace)
            .await?;

        let corpus_dir = workspace.join("corpus");
        let mut inputs: Vec<PathBuf> = std::fs::read_dir(&corpus_dir)
            .map_err(|e| ClassifiedError::Validation(format!("read corpus: {e}")))?
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .filter(|p| is_regular_file(p))
            .collect();
        // Retained order, so two passes over identical state agree.
        inputs.sort();
        let existing: HashSet<String> = inputs
            .iter()
            .filter_map(|p| std::fs::read(p).ok())
            .map(|bytes| crate::concolic::content_digest(&bytes))
            .collect();
        // The same measure on both sides of the fold, so a difference between
        // them is growth and never a change of counting method.
        let corpus_size_before = hf_corpus::list(&corpus_dir)?.entries.len();

        let (selected, skipped_by_cap) = select_inputs(&inputs, &settings);
        // Every sandbox build can write the workspace, so the driver replaces
        // whatever holds its name: written through a link a build left there,
        // it overwrote the file the link named, on the host.
        super::workspace_file::replace_workspace_file(
            &workspace,
            Path::new("symcc_driver.c"),
            std::io::Cursor::new(DRIVER_SOURCE.as_bytes()),
            None,
        )
        .map_err(|e| ClassifiedError::Validation(format!("stage driver: {e}")))?;

        self.authorize_recorded(
            Action::RunConcolic {
                target: target.to_owned(),
                duration_secs: settings.total_timeout_secs,
            },
            "corpus_concolic",
            Some(project),
        )
        .await?;
        let record = self
            .run_concolic_pass(
                &workspace,
                &selected,
                &settings,
                &promoted.build_cmd.extra_flags,
            )
            .await?;

        // Inputs the pass selected but never reached are skipped, whatever
        // dropped them. `explored + skipped` then still accounts for the whole
        // corpus rather than quietly losing the difference.
        let dropped = selected.len() - record.explored;
        let skipped = skipped_by_cap + dropped;
        let stop = match record.stop {
            // Nothing ended the loop from inside it, so the selection bound is
            // what limited the pass -- if it limited anything at all.
            ConcolicStopReason::CorpusExhausted if skipped_by_cap > 0 => {
                ConcolicStopReason::InputCap
            }
            other => other,
        };

        // Novel inputs are written into the corpus directory and persisted
        // through the existing corpus path, so every later consumer sees them
        // as ordinary corpus entries (spec section 4 step 4).
        let mut novel_written = 0usize;
        for bytes in &record.solved {
            let digest = crate::concolic::content_digest(bytes);
            if existing.contains(&digest) {
                continue;
            }
            if novel_written >= settings.max_solved_inputs {
                break;
            }
            let path = corpus_dir.join(format!("concolic-{digest}.bin"));
            // Created new, never opened through whatever already holds the
            // name: an existing file of this name either has this content,
            // and is in `existing`, or is not this pass's to overwrite.
            let created = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .and_then(|mut file| std::io::Write::write_all(&mut file, bytes));
            if created.is_ok() {
                novel_written += 1;
            }
        }
        let grown = hf_corpus::list(&corpus_dir)?;
        let corpus_size_after = grown.entries.len();
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        let mut persisted = grown;
        persisted.target_id = target_id;
        self.persist_corpus(target_id, &persisted).await?;

        Ok(summarize(
            record.explored,
            skipped,
            &record.solved,
            &existing,
            &settings,
            stop,
        )
        .with_corpus_sizes(corpus_size_before, corpus_size_after))
    }

    /// Confirm the target has a promoted harness, and that its C source is
    /// staged for the instrumented build.
    ///
    /// Spec section 4 step 1: a target with no promoted harness has nothing to
    /// instrument, and the pass reports that rather than instrumenting a draft.
    /// Promotion is persisted state rather than a workspace file, so the check
    /// is against the store and is bound to the exact revision staged in the
    /// workspace -- a concolic pass is not a way around human promotion.
    ///
    /// # Errors
    /// Returns `ClassifiedError::Validation` naming what is missing: the store,
    /// the staged harness, the promotion, or the C source the build compiles.
    async fn require_promoted_harness(
        &self,
        project: &Path,
        target: &str,
        workspace: &Path,
    ) -> Result<hf_core::harness::Harness, ClassifiedError> {
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(
                "concolic enrichment requires the persistent service store to confirm that a \
                 harness was promoted"
                    .to_owned(),
            )
        })?;
        let source = read_current_harness_source(workspace).ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "concolic enrichment needs a promoted harness for '{target}'; none is staged in \
                 the workspace"
            ))
        })?;
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        let harnesses = store
            .list_harnesses(target_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        let Some(promoted) = harnesses
            .into_iter()
            .find(|harness| harness.status == HarnessStatus::Promoted && harness.source == source)
        else {
            return Err(ClassifiedError::Validation(format!(
                "concolic enrichment requires an explicitly promoted harness for '{target}'; the \
                 staged revision is not promoted, and instrumenting a draft would route around \
                 the human approval that promotion records"
            )));
        };
        // The build compiles `harness.c`, and only a C harness is that file.
        // A promoted harness in another language lives in a file of its own,
        // so a `harness.c` found beside it is not what was promoted.
        if promoted.language != hf_core::target::TargetLanguage::C {
            return Err(ClassifiedError::Validation(format!(
                "concolic enrichment instruments a C harness; the promoted harness of \
                 '{target}' is {}, and a harness.c in its workspace is not that harness",
                promoted.language.as_str()
            )));
        }
        // A promoted record whose C source is absent must be diagnosed here
        // rather than surfacing as "instrumented build did not complete".
        let harness_c = workspace.join("harness.c");
        if !is_regular_file(&harness_c) {
            return Err(ClassifiedError::Validation(format!(
                "concolic enrichment found no harness.c to instrument for '{target}' at {}; \
                 compile the promoted harness first",
                harness_c.display()
            )));
        }
        // The check above read the committed source of the active build; the
        // build compiles `harness.c`, which a later compile attempt may have
        // overwritten with a draft. The promoted source is what is built.
        super::harness_workspace::restore_harness_file(workspace, &promoted).map_err(|error| {
            ClassifiedError::Internal(format!(
                "restore the promoted harness source for '{target}': {error}"
            ))
        })?;
        Ok(promoted)
    }

    /// Build the instrumented binary and explore each selected input.
    ///
    /// `SYMCC_INPUT_FILE` is set for every exploration and is not optional:
    /// `SymCC` marks only stdin symbolic by default, so a file-reading harness
    /// run without it solves nothing, writes nothing, and exits zero.
    ///
    /// # Errors
    /// Returns `ClassifiedError::Sandbox` when the instrumented build does not
    /// complete successfully. A build failure is never folded into an `Ok`
    /// result: doing so would report a pass that never ran as one that ran
    /// and solved nothing, which is indistinguishable from a legitimate empty
    /// result (`docs/design/concolic-enrichment-design.md` section 9).
    async fn run_concolic_pass(
        &self,
        workspace: &Path,
        selected: &[PathBuf],
        settings: &crate::config::ConcolicSettings,
        project_flags: &[String],
    ) -> Result<ExplorationRecord, ClassifiedError> {
        // One deadline for the whole pass, fixed before the build starts.
        // Spec section 5 bounds the whole pass, not only the explore loop:
        // giving the build its own full `total_timeout_secs` and then handing
        // the explore loop a second, freshly-started budget let the worst
        // case run to roughly twice the configured bound.
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(settings.total_timeout_secs);

        // The staged target sources (e.g. everything `copy_project_sources`
        // laid out under `src/`) must be on the link line, or the build fails
        // on every undefined reference the harness declares `extern` and
        // never defines itself. `ProjectLinkInputs` is the same recursive,
        // symlink-refusing, shell-quoting walk the ordinary harness compile
        // uses (Engineering Protocol 2.18), including its handling of project
        // units that define `main` or ship their own fuzz harness: the driver
        // and harness are excluded here, where the ordinary compile excludes
        // only the harness.
        let project = hf_harness::project_sources::ProjectLinkInputs::collect(
            workspace,
            &["harness.c", "symcc_driver.c"],
        );
        let build = vec![
            "sh".to_owned(),
            "-c".to_owned(),
            concolic_build_script(&project, project_flags),
        ];
        // The build and every exploration run one image, the one the runtime
        // resolves now; a runtime with no image concept (a test double) runs
        // unpinned.
        let image = self
            .runtime
            .resolve_image_reference(hf_runtime::SANDBOX_IMAGE)
            .await
            .map_err(|error| {
                ClassifiedError::Sandbox(format!("concolic pass has no sandbox image: {error}"))
            })?
            .map(|image| image.reference().to_owned());
        let build_limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: 4096,
            max_cpus: 2,
            max_duration_secs: deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_secs(),
            env: HashMap::new(),
            ptrace: false,
        };
        // The build writes the instrumented binary into the workspace, as
        // every build does. It compiles; it does not run project code.
        let build_options = hf_core::runtime::SandboxOptions {
            image: image.clone(),
            ..hf_core::runtime::SandboxOptions::default()
        };
        match self
            .runtime
            .run_command_opts(&build, workspace, &build_limits, &build_options)
            .await
        {
            Ok(result)
                if result.termination == hf_core::runtime::CommandTermination::Completed
                    && result.exit_code == 0 => {}
            Ok(result) => {
                return Err(ClassifiedError::Sandbox(format!(
                    "concolic instrumented build did not complete: termination={:?}, exit_code={}",
                    result.termination, result.exit_code
                )));
            }
            Err(error) => {
                return Err(ClassifiedError::Sandbox(format!(
                    "concolic instrumented build failed: {error}"
                )));
            }
        }

        // The output directory is read wholesale below, so an earlier pass's
        // files left in it would be counted as this pass's solutions: a pass
        // that solved nothing could report a large `inputs_solved`. Reset it
        // here, immediately before the loop that fills it.
        let out_dir = workspace.join(OUTPUT_DIR);
        reset_output_dir(&out_dir)?;
        // Exploration executes the instrumented harness and project code. It
        // sees the workspace read-only, so it cannot rewrite the binary, the
        // corpus the pass folds into, or anything else there; the solver's
        // output directory is its one writable path.
        let explore_options = hf_core::runtime::SandboxOptions {
            image,
            workspace_read_only: true,
            extra_mounts: vec![hf_core::runtime::SandboxMount::writable(
                out_dir.clone(),
                format!("/work/{OUTPUT_DIR}"),
            )],
            ..hf_core::runtime::SandboxOptions::default()
        };

        let mut solved = SolvedInputs::default();
        let mut explored = 0usize;
        // The build can itself consume the whole pass budget, so the deadline
        // is checked before the loop body runs at all: a pass with no time
        // left to explore reports `TotalTimeout` rather than `CorpusExhausted`.
        let mut stop = ConcolicStopReason::CorpusExhausted;
        for input in selected {
            if std::time::Instant::now() >= deadline {
                stop = ConcolicStopReason::TotalTimeout;
                break;
            }
            // Checked after the deadline so a pass that ran out of time is
            // reported as the timeout it was, never as a cap that had merely
            // truncated the collection.
            if solved.inputs.len() >= settings.max_solved_inputs {
                stop = ConcolicStopReason::SolvedInputCap;
                break;
            }
            let Some(name) = input.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let mut env = HashMap::new();
            env.insert("SYMCC_OUTPUT_DIR".to_owned(), OUTPUT_DIR.to_owned());
            env.insert("SYMCC_INPUT_FILE".to_owned(), format!("corpus/{name}"));
            let limits = hf_core::runtime::ResourceLimits {
                max_mem_mb: 4096,
                max_cpus: 1,
                max_duration_secs: input_budget_secs(settings.per_input_timeout_secs, deadline),
                env,
                ptrace: false,
            };
            let cmd = vec!["./concolic_target".to_owned(), format!("corpus/{name}")];
            // An input that times out or faults is one input's loss, not
            // the pass's: the loop continues and the outcome counts what
            // was found.
            let _ = self
                .runtime
                .run_command_opts(&cmd, workspace, &limits, &explore_options)
                .await;
            explored += 1;
            solved.collect(&out_dir);
        }

        Ok(ExplorationRecord {
            solved: solved.inputs,
            explored,
            stop,
        })
    }
}

/// The time one input may run: its own timeout, but never past the pass
/// deadline. The runtime counts whole seconds, so the time left is rounded up;
/// rounding down would give an input started in the last second a budget of
/// zero.
fn input_budget_secs(per_input_timeout_secs: u64, deadline: std::time::Instant) -> u64 {
    let left = deadline.saturating_duration_since(std::time::Instant::now());
    let left_secs = left.as_secs() + u64::from(left.subsec_nanos() > 0);
    per_input_timeout_secs.min(left_secs)
}

/// Empty the solver's output directory so one pass reads only its own results.
fn reset_output_dir(out_dir: &Path) -> Result<(), ClassifiedError> {
    if out_dir.exists() {
        std::fs::remove_dir_all(out_dir).map_err(|e| {
            ClassifiedError::Validation(format!(
                "clear concolic output dir {}: {e}",
                out_dir.display()
            ))
        })?;
    }
    std::fs::create_dir_all(out_dir)
        .map_err(|e| ClassifiedError::Validation(format!("stage output dir: {e}")))
}

/// Solved inputs larger than this are not read. The driver reads at most this
/// many bytes of an input (`DRIVER_SOURCE`), so a longer file is not a solution
/// the instrumented binary consumed.
const MAX_SOLVED_INPUT_BYTES: u64 = 1 << 20;

/// Bytes of solved inputs one pass reads in all.
const MAX_SOLVED_BYTES_PER_PASS: u64 = 256 << 20;

/// Output directory entries one pass examines in all.
const MAX_SOLVED_ENTRIES_PER_PASS: usize = 20_000;

/// The solved inputs a pass has read so far, and what it has spent reading
/// them.
///
/// The output directory is written by the program under exploration, so it
/// is read like every other directory a sandbox wrote: only regular files,
/// opened without following a link, each of bounded size, with a bound on
/// the entries examined and the bytes read across the pass.
#[derive(Default)]
struct SolvedInputs {
    inputs: Vec<Vec<u8>>,
    /// Entry names already examined, read or not, so no entry is examined
    /// twice.
    examined: HashSet<std::ffi::OsString>,
    bytes: u64,
    exhausted: bool,
}

impl SolvedInputs {
    /// Read whatever the solver has written since the last look.
    ///
    /// Collecting inside the loop rather than once at the end is what makes
    /// `max_solved_inputs` a bound the pass can stop on instead of a
    /// truncation applied to a finished collection (spec sections 5 and 6).
    fn collect(&mut self, out_dir: &Path) {
        if self.exhausted {
            return;
        }
        let Ok(entries) = std::fs::read_dir(out_dir) else {
            return;
        };
        let mut names: Vec<std::ffi::OsString> = entries
            .filter_map(|entry| entry.ok().map(|entry| entry.file_name()))
            .filter(|name| !self.examined.contains(name))
            .collect();
        names.sort();
        for name in names {
            if self.examined.len() >= MAX_SOLVED_ENTRIES_PER_PASS {
                self.stop_collecting("entry");
                return;
            }
            let Some(bytes) = read_solved_input(out_dir, &name) else {
                self.examined.insert(name);
                continue;
            };
            let len = bytes.len() as u64;
            if self.bytes + len > MAX_SOLVED_BYTES_PER_PASS {
                self.stop_collecting("byte");
                return;
            }
            self.examined.insert(name);
            self.bytes += len;
            self.inputs.push(bytes);
        }
    }

    fn stop_collecting(&mut self, bound: &str) {
        self.exhausted = true;
        tracing::warn!(
            bound,
            "concolic output reached a per-pass cap; later solutions are not read"
        );
    }
}

/// One solved input, when `name` in `out_dir` is a regular file no larger than
/// [`MAX_SOLVED_INPUT_BYTES`]. A link, a special file, an oversized file or one
/// that cannot be read is not a solution.
fn read_solved_input(out_dir: &Path, name: &std::ffi::OsStr) -> Option<Vec<u8>> {
    let file = super::workspace_file::open_workspace_file(out_dir, Path::new(name)).ok()?;
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_SOLVED_INPUT_BYTES + 1),
        &mut bytes,
    )
    .ok()?;
    (bytes.len() as u64 <= MAX_SOLVED_INPUT_BYTES).then_some(bytes)
}

/// The `sh -c` script that builds the `SymCC`-instrumented target. The
/// project flags of the promoted revision (include directories and defines
/// from the compile database) come before the sources, as in the ordinary
/// harness compile: without them a configured project (c-ares needs
/// `-DHAVE_CONFIG_H` and its include roots) never built.
fn concolic_build_script(
    project: &hf_harness::project_sources::ProjectLinkInputs,
    project_flags: &[String],
) -> String {
    let prefix = |flags: &[String]| {
        let flags = hf_harness::project_sources::shell_quoted(flags);
        if flags.is_empty() {
            "symcc -O1".to_owned()
        } else {
            format!("symcc -O1 {flags}")
        }
    };
    // The harness is C; a C++ unit with its own `-std=` compiles apart.
    let split = project.language_split(project_flags, false);
    let (compile, foreign) = match &split {
        Some((own, foreign)) => (prefix(own), Some(prefix(foreign))),
        None => (prefix(project_flags), None),
    };
    format!(
        "{precompile}{compile} harness.c symcc_driver.c {link_args} -o concolic_target",
        precompile = project.precompile_script_with(
            &compile,
            foreign.as_deref().map(|foreign| (foreign, false)),
            "/work"
        ),
        link_args = project.link_args_with("/work", split.as_ref().map(|_| false)),
    )
}

#[cfg(test)]
mod concolic_build_script_tests {
    #[test]
    fn the_promoted_revisions_project_flags_reach_every_compile() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("lib.c"), "int f;").unwrap();
        std::fs::write(workspace.path().join("tool.c"), "int main(void){return 0;}").unwrap();
        let project = hf_harness::project_sources::ProjectLinkInputs::collect(
            workspace.path(),
            &["harness.c", "symcc_driver.c"],
        );
        let flags = vec!["-I/work".to_owned(), "-DHAVE_CONFIG_H".to_owned()];

        let script = super::concolic_build_script(&project, &flags);

        assert!(
            script.contains("symcc -O1 '-I/work' '-DHAVE_CONFIG_H' -Dmain="),
            "the precompile gets them: {script}"
        );
        assert!(
            script.contains("symcc -O1 '-I/work' '-DHAVE_CONFIG_H' harness.c symcc_driver.c"),
            "the link compile gets them: {script}"
        );
        assert_eq!(
            super::concolic_build_script(&project, &[])
                .matches("symcc -O1 harness.c")
                .count(),
            1,
            "no flags, no change"
        );
    }
}
