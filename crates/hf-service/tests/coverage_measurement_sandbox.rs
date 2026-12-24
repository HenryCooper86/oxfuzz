//! The sandbox commands of a source-coverage measurement.
//!
//! The measurement compiles the staged harness and then executes it over the
//! corpus. The build writes into the workspace, as every build does. The
//! replay runs harness and project code, so it sees the workspace read-only
//! and writes to one directory the service owns. A harness with no coverage
//! build is not measured, and nobody is asked to approve running it.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_core::harness::{BuildCommand, Harness, HarnessStatus};
use hf_core::runtime::{
    CommandResult, CommandTermination, ImmutableImageReference, ResourceLimits, RuntimeAdapter,
    SandboxOptions,
};
use hf_core::target::{
    InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
};
use hf_service::{Action, ApprovalGate, ServiceContainer};
use uuid::Uuid;

const HARNESS: &str = "int parse_entry(const unsigned char *data, unsigned long size);\n\
     int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {\n\
       return parse_entry(data, size);\n\
     }\n";

/// An `llvm-cov export` in which `parse_entry` ran.
const EXPORT: &str = r#"{"data":[{"functions":[{"name":"parse_entry","count":3}],"totals":{"lines":{"count":4,"covered":3,"percent":75.0},"functions":{"count":1,"covered":1,"percent":100.0},"regions":{"count":2,"covered":1,"percent":50.0}}}]}"#;

/// One sandbox command: its shell line and, for a command given a profile,
/// the options it ran under.
struct Call {
    line: String,
    options: Option<SandboxOptions>,
}

/// Records every command. The build exits with `build_exit`; a replay writes
/// [`EXPORT`] into its one writable mount, as `llvm-cov` does.
struct Recording {
    calls: Mutex<Vec<Call>>,
    build_exit: i32,
}

impl Recording {
    fn new(build_exit: i32) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            build_exit,
        })
    }

    fn result(cwd: &Path, exit_code: i32) -> CommandResult {
        CommandResult {
            exit_code,
            stdout: String::new(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: CommandTermination::Completed,
        }
    }
}

#[async_trait]
impl RuntimeAdapter for Recording {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<ImmutableImageReference>, ClassifiedError> {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        self.calls.lock().unwrap().push(Call {
            line: cmd.last().cloned().unwrap_or_default(),
            options: None,
        });
        Ok(Self::result(cwd, self.build_exit))
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        self.calls.lock().unwrap().push(Call {
            line: cmd.last().cloned().unwrap_or_default(),
            options: Some(opts.clone()),
        });
        for mount in opts.extra_mounts.iter().filter(|mount| !mount.read_only) {
            std::fs::write(mount.host_path.join("cov.json"), EXPORT).unwrap();
        }
        Ok(Self::result(cwd, 0))
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }
}

/// Approves every request and counts the harness executions asked for.
#[derive(Default)]
struct CountingApprove {
    run_harness: AtomicUsize,
}

#[async_trait]
impl ApprovalGate for CountingApprove {
    async fn request_approval(&self, action: &Action, _: &str) -> bool {
        if matches!(action, Action::RunHarness) {
            self.run_harness.fetch_add(1, Ordering::SeqCst);
        }
        true
    }
}

fn container(
    runtime: Arc<Recording>,
    gate: &Arc<CountingApprove>,
    store: Option<Arc<hf_storage::Store>>,
) -> ServiceContainer {
    let container =
        ServiceContainer::new(runtime, None).with_guardrails(hf_guardrails::Guardrails::new(
            hf_guardrails::GuardrailPolicy::default(),
            Arc::clone(gate) as Arc<dyn ApprovalGate>,
        ));
    match store {
        Some(store) => container.with_store(store),
        None => container,
    }
}

/// A project with one C function and a workspace holding `harness` for it.
fn staged(harness: &str) -> (tempfile::TempDir, PathBuf) {
    common::install_managed_workspace("oxfuzz_coverage_sandbox_it");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("parse.c"),
        "int parse_entry(const unsigned char *data, unsigned long size) { return size && data[0]; }\n",
    )
    .unwrap();
    let workspace = hf_service::workspace_dir(project.path(), "parse_entry");
    std::fs::create_dir_all(workspace.join("corpus")).unwrap();
    std::fs::write(workspace.join("corpus/seed"), b"a").unwrap();
    std::fs::write(workspace.join("harness.c"), harness).unwrap();
    (project, workspace)
}

#[tokio::test]
async fn the_replay_sees_the_workspace_read_only_and_writes_to_one_owned_directory() {
    let (project, workspace) = staged(HARNESS);
    let runtime = Recording::new(0);
    let gate = Arc::new(CountingApprove::default());
    let container = container(Arc::clone(&runtime), &gate, None);

    let covered = container
        .coverage_functions(project.path(), "parse_entry")
        .await;

    assert_eq!(covered, ["parse_entry"], "the export in the mount is read");
    assert_eq!(gate.run_harness.load(Ordering::SeqCst), 1);
    let calls = runtime.calls.lock().unwrap();
    assert_eq!(calls.len(), 2, "a build, then a replay");

    let build = &calls[0];
    assert!(build.options.is_none(), "the build is an ordinary build");
    assert!(
        build.line.contains("-fprofile-instr-generate"),
        "{}",
        build.line
    );
    assert!(
        !build.line.contains("llvm-cov") && !build.line.contains("LLVM_PROFILE_FILE"),
        "the build executes nothing it built: {}",
        build.line
    );

    let replay = &calls[1];
    assert!(replay.line.contains("llvm-cov export"), "{}", replay.line);
    let options = replay.options.as_ref().expect("the replay has a profile");
    assert!(options.workspace_read_only);
    assert_eq!(
        options.image.as_deref(),
        Some(hf_test_utils::immutable_test_image().unwrap().reference()),
        "the replay runs the image the runtime resolved"
    );
    assert_eq!(options.extra_mounts.len(), 1);
    let mount = &options.extra_mounts[0];
    assert!(!mount.read_only);
    assert_eq!(mount.host_path, workspace.join("coverage"));
    assert!(
        replay
            .line
            .contains(&format!("> {}/cov.json", mount.container_path)),
        "the export is written where the replay may write: {}",
        replay.line
    );
    assert!(
        !workspace.join("coverage/cov.json").exists(),
        "the export is removed once read"
    );
}

#[tokio::test]
async fn a_failed_build_is_not_followed_by_a_replay() {
    let (project, _workspace) = staged(HARNESS);
    let runtime = Recording::new(1);
    let gate = Arc::new(CountingApprove::default());
    let container = container(Arc::clone(&runtime), &gate, None);

    let covered = container
        .coverage_functions(project.path(), "parse_entry")
        .await;

    assert!(covered.is_empty());
    assert_eq!(runtime.calls.lock().unwrap().len(), 1, "only the build ran");
}

fn target(project: &Path) -> TargetCandidate {
    TargetCandidate {
        id: Uuid::new_v4(),
        project_root: project.to_path_buf(),
        symbol: "parse_entry".to_owned(),
        language: TargetLanguage::C,
        kind: TargetKind::Parser,
        location: SourceLocation {
            file: project.join("parse.c"),
            line: 1,
            col: 1,
            end_line: Some(1),
            end_col: None,
        },
        signature: None,
        input_surface: InputSurface::Bytes,
        complexity: 1,
        accumulated_complexity: 1,
        reachable_functions: Vec::new(),
        fit_score: 0.9,
        sanitizers: vec![Sanitizer::Address],
        rationale: "fixture".to_owned(),
    }
}

#[tokio::test]
async fn a_harness_with_no_coverage_build_is_not_put_to_the_approval_gate() {
    // AFLplusplus utils/persistent_mode: the report asked the operator to
    // approve running the harness for a coverage measurement, then built
    // nothing, because a harness that owns its input loop has no libFuzzer
    // coverage build.
    let source = "#include <unistd.h>\n\
         __AFL_FUZZ_INIT();\n\
         int main(void) {\n\
           __AFL_INIT();\n\
           unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;\n\
           while (__AFL_LOOP(1000)) { (void)buf; }\n\
           return 0;\n\
         }\n";
    let (project, workspace) = staged(source);
    let store = Arc::new(
        hf_storage::Store::connect(project.path().join("coverage.db"))
            .await
            .unwrap(),
    );
    let target = target(project.path());
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    let harness = Harness {
        id: Uuid::new_v4(),
        target_id: target.id,
        engine: EngineKind::AflPlusPlus,
        source: source.to_owned(),
        language: TargetLanguage::C,
        build_cmd: BuildCommand {
            compiler: "afl-clang-fast".to_owned(),
            args: Vec::new(),
            output: PathBuf::from("fuzz_parse_entry"),
            extra_flags: Vec::new(),
        },
        sanitizer: Sanitizer::Address,
        status: HarnessStatus::Compiled,
        smoke_run: None,
        cmplog: None,
        custom_mutator: None,
    };
    store.upsert_harness(&harness).await.unwrap();
    std::fs::write(workspace.join("harness.active"), harness.id.to_string()).unwrap();

    let runtime = Recording::new(0);
    let gate = Arc::new(CountingApprove::default());
    let container = container(Arc::clone(&runtime), &gate, Some(store));

    let covered = container
        .coverage_functions(project.path(), "parse_entry")
        .await;

    assert!(covered.is_empty());
    assert_eq!(
        gate.run_harness.load(Ordering::SeqCst),
        0,
        "nothing would run, so nothing is asked"
    );
    assert!(runtime.calls.lock().unwrap().is_empty());
    let error = container
        .coverage_summary(project.path(), "parse_entry")
        .await
        .expect_err("the summary says why there is no measurement");
    assert!(error.to_string().contains("owns its input loop"), "{error}");
}

/// The harness file in the workspace is what a compile attempt wrote last. A
/// compile that failed leaves its draft there while the build before it stays
/// active, and the coverage build compiled that file: it built and ran a
/// draft that never compiled and reported the result as the active revision's.
/// The stored record of the active revision is what is measured.
#[tokio::test]
async fn coverage_is_measured_on_the_active_revision_not_on_a_draft_left_by_a_failed_compile() {
    let (project, workspace) = staged(HARNESS);
    let store = Arc::new(
        hf_storage::Store::connect(project.path().join("coverage.db"))
            .await
            .unwrap(),
    );
    let target = target(project.path());
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    let harness = Harness {
        id: Uuid::new_v4(),
        target_id: target.id,
        engine: EngineKind::LibFuzzer,
        source: HARNESS.to_owned(),
        language: TargetLanguage::C,
        build_cmd: BuildCommand {
            compiler: "clang".to_owned(),
            args: Vec::new(),
            output: PathBuf::from("fuzz_parse_entry"),
            extra_flags: Vec::new(),
        },
        sanitizer: Sanitizer::Address,
        status: HarnessStatus::Promoted,
        smoke_run: None,
        cmplog: None,
        custom_mutator: None,
    };
    store.upsert_harness(&harness).await.unwrap();
    std::fs::write(workspace.join("harness.active"), harness.id.to_string()).unwrap();
    let gate = Arc::new(CountingApprove::default());

    // A later compile attempt wrote its draft over the harness file.
    std::fs::write(
        workspace.join("harness.c"),
        format!("{HARNESS}\nint a_draft_that_did_not_compile(void) {{ return 1 }}\n"),
    )
    .unwrap();
    let runtime = Recording::new(0);
    let container = container(Arc::clone(&runtime), &gate, Some(store));

    let covered = container
        .coverage_functions(project.path(), "parse_entry")
        .await;

    assert_eq!(covered, ["parse_entry"]);
    assert_eq!(gate.run_harness.load(Ordering::SeqCst), 1);
    assert_eq!(
        std::fs::read_to_string(workspace.join("harness.c")).unwrap(),
        HARNESS,
        "the build compiled the active revision's source"
    );
}

/// The measurement against the real sandbox: a corpus that holds an input
/// the harness crashes on and an input it hangs on still measures the
/// functions the other inputs, and those two, reached.
#[tokio::test]
#[ignore = "requires a local Docker daemon and the pinned sandbox image"]
async fn live_a_corpus_holding_a_crashing_and_a_hanging_input_is_still_measured() {
    let root = common::install_managed_workspace("oxfuzz_coverage_sandbox_it");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("parse.c"), "int unused;\n").unwrap();
    let workspace = hf_service::workspace_dir(project.path(), "parse_entry");
    std::fs::create_dir_all(workspace.join("corpus")).unwrap();
    std::fs::write(
        workspace.join("harness.c"),
        "#include <stdlib.h>\n\
         #include <string.h>\n\
         static int plain(const unsigned char *d) { return d[0] + 1; }\n\
         static int overflow(const unsigned char *d, unsigned long n) {\n\
           char *small = malloc(4); volatile char *wild = 0;\n\
           memcpy(small, d, n); *wild = small[0]; return 0;\n\
         }\n\
         static int aborts(void) { abort(); }\n\
         static int spins(void) { volatile int go = 1; while (go) {} return 0; }\n\
         static int never(void) { return 7; }\n\
         int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) {\n\
           if (n == 0) return 0;\n\
           if (d[0] == 'C') return overflow(d, n);\n\
           if (d[0] == 'A') return aborts();\n\
           if (d[0] == 'H') return spins();\n\
           if (d[0] == 'N' && n > 100) return never();\n\
           return plain(d);\n\
         }\n",
    )
    .unwrap();
    for (name, bytes) in [
        ("a plain input", b"plain".as_slice()),
        ("b_crash", b"CCCC".as_slice()),
        ("c_abort", b"A".as_slice()),
        ("d_hang", b"H".as_slice()),
        ("e_plain", b"zz".as_slice()),
    ] {
        std::fs::write(workspace.join("corpus").join(name), bytes).unwrap();
    }

    let runtime = Arc::new(hf_runtime::docker::DockerRuntime::new(
        hf_runtime::RuntimeConfig::default(),
        &root,
    ));
    let gate = Arc::new(CountingApprove::default());
    let container =
        ServiceContainer::new(runtime, None).with_guardrails(hf_guardrails::Guardrails::new(
            hf_guardrails::GuardrailPolicy::default(),
            Arc::clone(&gate) as Arc<dyn ApprovalGate>,
        ));

    let covered = container
        .coverage_functions(project.path(), "parse_entry")
        .await;

    for reached in [
        "plain",
        "overflow",
        "aborts",
        "spins",
        "LLVMFuzzerTestOneInput",
    ] {
        assert!(
            covered.iter().any(|name| name == reached),
            "{reached} ran: {covered:?}"
        );
    }
    assert!(
        !covered.iter().any(|name| name == "never"),
        "never did not run: {covered:?}"
    );
    let entries: Vec<_> = std::fs::read_dir(&workspace)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        !entries
            .iter()
            .any(|name| name.ends_with(".profraw") || name.starts_with("crash-")),
        "the replay wrote nothing into the workspace: {entries:?}"
    );
}
