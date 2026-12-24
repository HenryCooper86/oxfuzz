//! Reports, SARIF, repro bundles, and external tracker handoff.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_core::provider::ProviderPool;
use hf_core::target::TargetLanguage;
use hf_guardrails::Action;
use uuid::Uuid;

use super::crash_inputs::is_regular_file;
use super::harness_workspace::read_current_harness_source;
use super::project_identity::canonical_project_root;
use super::project_identity::retained_run_target_selector;
use super::workspace::workspace_dir;
use super::AiPolicy;
/// How many project files (translation units and headers) one reproduction
/// bundle carries.
///
/// A real library needs all of them to build: c-ares links 51 units and
/// includes 26 headers, and a 64-file cap left out the header its first unit
/// includes. Past this the manifest names the shortfall instead of shipping a
/// build line that cannot link (see `sources_note`).
const MAX_BUNDLE_SOURCES: usize = 4_000;

/// Total bytes of project sources one bundle carries.
const MAX_BUNDLE_SOURCE_BYTES: u64 = 64 * 1_024 * 1_024;

/// The files a C or C++ harness build reads: the project units it links (in
/// build order) and the project headers its include directories reach.
/// Anything else in the staged tree -- tests, other programs, other
/// platforms' sources -- stays out, as it stayed out of the build.
fn collect_linked_bundle_sources(
    workspace: &Path,
    harness_filename: &str,
) -> (Vec<crate::repro::BundledSource>, usize) {
    let inputs =
        hf_harness::project_sources::ProjectLinkInputs::collect(workspace, &[harness_filename]);
    let found = inputs
        .linked_units()
        .map(str::to_owned)
        .chain(hf_harness::project_sources::project_headers(workspace))
        .map(|relative| (PathBuf::from(&relative), workspace.join(relative)))
        .filter(|(_, absolute)| is_regular_file(absolute))
        .collect();
    read_bundle_sources(found)
}

/// Copy `found` (relative, absolute) by value, within the bundle caps.
fn read_bundle_sources(
    found: Vec<(PathBuf, PathBuf)>,
) -> (Vec<crate::repro::BundledSource>, usize) {
    let mut sources = Vec::new();
    let mut bytes = 0u64;
    let mut omitted = 0usize;
    for (relative, absolute) in found {
        let size = std::fs::metadata(&absolute).map(|m| m.len()).unwrap_or(0);
        if sources.len() >= MAX_BUNDLE_SOURCES
            || bytes.saturating_add(size) > MAX_BUNDLE_SOURCE_BYTES
        {
            omitted += 1;
            continue;
        }
        match std::fs::read(&absolute) {
            Ok(contents) => {
                bytes = bytes.saturating_add(size);
                sources.push(crate::repro::BundledSource {
                    relative_path: relative,
                    contents,
                });
            }
            Err(_) => omitted += 1,
        }
    }
    (sources, omitted)
}

/// The `[package] name` of the Rust crate staged in `workspace`, from a
/// manifest read without following a link and capped at 64 KiB.
fn rust_crate_name(workspace: &Path) -> Option<String> {
    use std::io::Read as _;

    let file =
        super::workspace_file::open_workspace_file(workspace, Path::new("Cargo.toml")).ok()?;
    let mut manifest = String::new();
    // Swallowed: an unreadable or non-text manifest names no crate, and the
    // bundle then says how to write the fuzz manifest by hand.
    file.take(64 * 1_024).read_to_string(&mut manifest).ok()?;
    hf_harness::cargo_fuzz::crate_name_from_cargo_toml(&manifest)
}

use super::ServiceContainer;

/// Findings a report carries from earlier runs, at most.
const MAX_EARLIER_FINDINGS: usize = 50;

/// Target findings from runs other than `reported_run` whose stack signature
/// the reported run did not produce, first occurrence (newest run) kept.
/// Harness defects of earlier harness revisions say nothing about the target,
/// and faults held for usage review are not confirmed findings; both are left
/// out, as they are from the reported run.
fn earlier_findings(
    newest_first: Vec<hf_core::crash::Crash>,
    reported_run: Option<Uuid>,
    reported: &[hf_core::crash::Crash],
) -> Vec<hf_core::crash::Crash> {
    let reported_keys: std::collections::HashSet<String> =
        reported.iter().flat_map(hf_crash::identity_keys).collect();
    let earlier: Vec<_> = newest_first
        .into_iter()
        .filter(|crash| Some(crash.run_id) != reported_run)
        .filter(crate::advisory::is_reportable)
        .filter(|crash| {
            hf_crash::identity_keys(crash)
                .iter()
                .all(|key| !reported_keys.contains(key))
        })
        .collect();
    let mut earlier = hf_crash::dedup(earlier);
    earlier.truncate(MAX_EARLIER_FINDINGS);
    earlier
}

impl ServiceContainer {
    /// Persisted crashes for the most recent matching run (empty without a
    /// store or matching runs). `target = None` selects project-wide history.
    async fn crashes_for_latest_run(
        &self,
        project: &Path,
        target: Option<&str>,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        self.crashes_for_latest_run_matching(project, target, None)
            .await
    }

    /// Resolve the latest run once and reject a stale UI selection before an
    /// operation can publish findings from a different run.
    async fn crashes_for_latest_run_matching(
        &self,
        project: &Path,
        target: Option<&str>,
        expected_run_id: Option<Uuid>,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        let Some(store) = &self.store else {
            ensure_expected_latest_run(expected_run_id, None)?;
            return Ok(Vec::new());
        };
        let run = self.latest_run_record(project, target).await?;
        ensure_expected_latest_run(expected_run_id, run.as_ref().map(|run| run.id))?;
        Ok(match run {
            // Guard against any pre-existing duplicate rows (e.g. crashes
            // persisted before the deterministic-id fix): collapse by signature.
            Some(r) => hf_crash::dedup(store.list_crashes_by_run(r.id).await?),
            None => Vec::new(),
        })
    }

    /// Refuse to publish "no findings" for a latest run that kept crashing
    /// inputs nobody has triaged yet: its findings rows do not exist, so an
    /// export would claim a clean result. Names the step that creates them.
    async fn refuse_untriaged_latest_run(
        &self,
        project: &Path,
        target: &str,
        crashes: &[hf_core::crash::Crash],
    ) -> Result<(), ClassifiedError> {
        if !crashes.is_empty() {
            return Ok(());
        }
        let kept = self
            .latest_run_record(project, Some(target))
            .await?
            .and_then(|run| run.crash_count)
            .unwrap_or(0);
        if kept == 0 {
            return Ok(());
        }
        Err(ClassifiedError::Validation(format!(
            "the latest run of '{target}' kept {kept} crashing input(s) that are not triaged \
             yet, so there are no findings to export; triage them first (Scan for Crashes, \
             or `oxfuzz triage <project> --target {target}`)"
        )))
    }

    /// Compose the narrative report with the LLM, grounded in the fact-sheet.
    async fn compose_ai_report(
        &self,
        pool: &Arc<dyn ProviderPool>,
        facts: &str,
        data: &crate::report::ReportData,
        language: crate::report::ReportLanguage,
    ) -> Result<String, ClassifiedError> {
        use hf_core::provider::{ChatRequest, RouteRequest};
        use hf_core::types::Message;

        let messages = vec![
            Message::system(crate::report::report_system_prompt(language)),
            Message::user(crate::report::report_user_prompt(facts, data, language)),
        ];
        let req = ChatRequest::from_messages(messages);
        let resp = pool
            .chat_completion(
                &req,
                &RouteRequest::preferring_tags(vec![
                    "reasoning".to_owned(),
                    "code".to_owned(),
                    "general".to_owned(),
                ]),
            )
            .await?;
        self.diagnostics
            .record("report", &resp.model, &resp.usage)
            .await;
        let text = resp.text().trim();
        if text.is_empty() {
            return Err(ClassifiedError::Provider(
                "empty report from provider".to_owned(),
            ));
        }
        // Guarantee the campaign evidence survives even if the model dropped
        // it. Re-injected content and the footer must match the language the
        // model was asked to compose in, not a fixed English set.
        Ok(crate::report::ensure_required_evidence(
            text,
            data,
            &crate::report::Labels::for_language(language),
        ))
    }

    /// Summarize corpus composition for the report, preferring the persisted
    /// entries (richer source tags) and falling back to the workspace listing.
    async fn collect_corpus_stats(
        &self,
        project: &Path,
        target: &str,
        target_id: Uuid,
    ) -> Result<crate::report::CorpusStats, ClassifiedError> {
        use hf_core::corpus::CorpusSource;
        let _workspace_operation = self.acquire_workspace_operation().await?;

        let entries = match &self.store {
            Some(store) if target_id != Uuid::nil() => store.list_corpus_entries(target_id).await?,
            _ => Vec::new(),
        };
        let entries = if entries.is_empty() {
            // No persisted entries: read the live corpus directory.
            let workspace = workspace_dir(project, target);
            hf_corpus::list(&workspace.join("corpus"))?.entries
        } else {
            entries
        };

        let mut stats = crate::report::CorpusStats::default();
        for e in &entries {
            stats.count += 1;
            stats.total_bytes += e.size;
            match e.source {
                CorpusSource::Seed => stats.seeds += 1,
                CorpusSource::Fuzzer => stats.from_fuzzer += 1,
                CorpusSource::Minimized => stats.minimized += 1,
                CorpusSource::Manual => {}
            }
        }
        Ok(stats)
    }

    /// Assemble a self-contained reproduction bundle for `crash` into `dest`:
    /// the run's own harness source, the crash input bytes, and a `REPRODUCE.md`
    /// manifest carrying the exact build and run steps. A maintainer can then
    /// reproduce the finding with only the target toolchain -- no `oxfuzz`
    /// install (VISION reproducibility). Returns the bundle directory.
    ///
    /// # Errors
    /// Returns a validation error if the harness or crash input is missing (or
    /// the input is not a regular file -- symlinks are refused, never followed),
    /// or an internal error if the bundle cannot be written.
    async fn export_repro_bundle(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        crash: &hf_core::crash::Crash,
        candidate: Option<&hf_core::target::TargetCandidate>,
        dest: &Path,
    ) -> Result<PathBuf, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let workspace = workspace_dir(&project_root, target);
        let run_config = self.run_record(crash.run_id).await?.config;
        // The run's own harness revision produced the crash; the workspace
        // source may have been edited since. A run without a stored revision
        // (legacy records) falls back to the workspace source.
        let run_harness = match &run_config {
            Some(config) => match &self.store {
                Some(store) => store.get_harness(config.harness_id).await?,
                None => None,
            },
            None => None,
        };
        let harness_source = run_harness
            .as_ref()
            .map(|harness| harness.source.clone())
            .filter(|source| !source.trim().is_empty())
            .or_else(|| read_current_harness_source(&workspace))
            .ok_or_else(|| {
                ClassifiedError::Validation(format!("no harness source for '{target}' to bundle"))
            })?;
        // The bundle must document the build the finding came from. The run
        // that produced the crash records its sanitizer; legacy records
        // predate selectable sanitizers and were all AddressSanitizer builds.
        let sanitizer = match &run_config {
            Some(config) => config.sanitizer,
            None => hf_core::target::Sanitizer::Address,
        };
        // Copy the crash input by value; refuse a symlinked input rather than
        // following it out of the workspace into an unrelated file.
        if !is_regular_file(&crash.input_path) {
            return Err(ClassifiedError::Validation(format!(
                "crash input {} is missing or not a regular file",
                crash.input_path.display()
            )));
        }
        let input = std::fs::read(&crash.input_path).map_err(|e| {
            ClassifiedError::Validation(format!(
                "read crash input {}: {e}",
                crash.input_path.display()
            ))
        })?;
        let harness_filename = lang.harness_filename().to_owned();
        // The harness declares the target `extern`, so the bundle has to carry
        // the project's own translation units or the documented build command
        // fails to link on the very function the finding is about. The staged
        // workspace holds exactly what the sandbox compiled.
        // A C or C++ bundle carries what the harness build compiled and
        // documents that build, rooted at the bundle. Every other language is
        // started by its own toolchain and the bundle does not carry the
        // project: its steps say so (`repro_recipe`).
        let project_flags = run_harness
            .map(|harness| harness.build_cmd.extra_flags)
            .unwrap_or_default();
        let linked_build = matches!(lang, TargetLanguage::C | TargetLanguage::Cpp);
        let (sources, omitted_sources) = if linked_build {
            collect_linked_bundle_sources(&workspace, &harness_filename)
        } else {
            (Vec::new(), 0)
        };
        let bundled_sources: Vec<String> = sources
            .iter()
            .map(|source| source.relative_path.to_string_lossy().replace('\\', "/"))
            .collect();
        // Refuses an engine, language or sanitizer the sandbox cannot build.
        // A C or C++ build reads the source: an AFL++ harness that owns its
        // loop is built without the libFuzzer driver, as the run built it.
        let build = if linked_build {
            hf_harness::build_command_for_source(
                engine,
                lang,
                "fuzz_bin",
                sanitizer,
                &harness_source,
            )?
        } else {
            hf_harness::build_command(engine, lang, "fuzz_bin", sanitizer)?
        };
        let rust_crate = (lang == TargetLanguage::Rust)
            .then(|| rust_crate_name(&workspace))
            .flatten();
        // What the service's replay of this finding runs the binary under.
        let service_replay = super::triage::CrashReplay::of_source(Some(&harness_source))
            .built_under(engine)
            .fuzzed_with(run_config.as_ref())
            .reproducing(crash);
        let mut replay_environment: Vec<(String, String)> =
            service_replay.env().into_iter().collect();
        replay_environment.sort();
        let replay_flags = service_replay.replay_flags();
        let recipe = crate::repro_recipe::managed_recipe(
            lang,
            &crate::repro_recipe::BundleFiles {
                harness_source: &harness_source,
                harness_filename: &harness_filename,
                input_filename: "crash_input",
                binary_name: "fuzz_bin",
                rust_crate: rust_crate.as_deref(),
                replay_environment: &replay_environment,
                replay_flags: &replay_flags,
            },
        );
        let (build_command, replay) = if let Some(recipe) = recipe {
            (recipe.build, recipe.replay)
        } else {
            // The script is `None` only for a language that is not C or C++,
            // and those have a recipe.
            let command = hf_harness::repro_build_script(
                lang,
                &project_flags,
                &workspace,
                &build.compiler,
                &build.args,
                "fuzz_bin",
            )
            .unwrap_or_default();
            let replay = if service_replay.reads_standard_input() {
                crate::repro::ReproReplay::Stdin
            } else if service_replay.runs_by_itself() {
                if replay_environment.is_empty() && replay_flags.is_empty() {
                    crate::repro::ReproReplay::Argument
                } else {
                    crate::repro::ReproReplay::ArgumentWith {
                        environment: replay_environment,
                        flags: replay_flags,
                    }
                }
            } else {
                crate::repro::ReproReplay::Honggfuzz {
                    input_len: input.len() as u64,
                    input_timeout: run_config.as_ref().and_then(|config| config.input_timeout),
                }
            };
            (command, replay)
        };
        let manifest = crate::repro::ReproManifest {
            // The bundle is made to be sent: it names the project, not where
            // this machine keeps it.
            project: project_root.file_name().map_or_else(
                || target.to_owned(),
                |name| name.to_string_lossy().into_owned(),
            ),
            target: target.to_owned(),
            language: format!("{lang:?}"),
            engine: engine.as_str().to_owned(),
            sanitizer: sanitizer.as_str().to_owned(),
            build_command,
            harness_filename,
            input_filename: "crash_input".to_owned(),
            bundled_sources,
            omitted_sources,
            binary_name: "fuzz_bin".to_owned(),
            crash_kind: format!("{:?}", crash.kind),
            crash_summary: crate::advisory::public_text(&crash.summary, crash, candidate),
            stack_signature: crash.stack_signature.clone(),
            minimized: crash.minimized,
            replay,
        };
        // Read before the bundle is written: only a directory that already held
        // a bundle can hold an advisory of ours.
        let replaces_bundle = is_regular_file(&dest.join("REPRODUCE.md"));
        let dir =
            crate::repro::write_repro_bundle(dest, &manifest, &harness_source, &input, &sources)
                .map_err(|e| ClassifiedError::Internal(format!("write repro bundle: {e}")))?;
        if crate::advisory::is_reportable(crash) {
            let advisory = crate::advisory::render_advisory(
                crash,
                candidate,
                &manifest,
                &harness_source,
                &input,
                crate::finding_evidence::InputPreview::read(&crash.input_path).as_ref(),
            );
            for (name, format) in [
                ("ADVISORY.md", crate::report_export::ReportFormat::Md),
                ("ADVISORY.html", crate::report_export::ReportFormat::Html),
            ] {
                crate::report_export::write_report(
                    &advisory,
                    &format!("{}: {}", manifest.project, manifest.target),
                    format,
                    &dir.join(name),
                    crate::report::ReportLanguage::En,
                )?;
            }
        } else if replaces_bundle {
            // The earlier crash's advisory would describe files that are gone.
            for name in ["ADVISORY.md", "ADVISORY.html"] {
                match std::fs::remove_file(dir.join(name)) {
                    Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                        return Err(ClassifiedError::Internal(format!(
                            "remove the previous {name}: {error}"
                        )));
                    }
                    _ => {}
                }
            }
        }
        Ok(dir)
    }

    /// Export a reproduction bundle for a crash from the target's most recent
    /// run. Selects the crash whose id starts with `crash_id` when given, else
    /// the first crash of the run. Returns the bundle directory.
    ///
    /// # Errors
    /// Returns a validation error when the latest run has no crashes, no crash
    /// matches `crash_id`, or the harness/input cannot be read; an internal
    /// error when the bundle cannot be written.
    pub async fn export_repro_bundle_for_latest(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        crash_id: Option<&str>,
        dest: &Path,
    ) -> Result<PathBuf, ClassifiedError> {
        let crashes = self.crashes_for_latest_run(project, Some(target)).await?;
        // Crash-id selection mirrors `resolve_run_id`: an empty or ambiguous
        // prefix must fail loudly instead of silently bundling the first
        // match -- a typo'd prefix would otherwise export the wrong finding.
        let crash = if let Some(id) = crash_id {
            let prefix = id.trim();
            if prefix.is_empty() {
                return Err(ClassifiedError::Validation(
                    "crash id must not be empty".to_owned(),
                ));
            }
            let matches: Vec<_> = crashes
                .iter()
                .filter(|crash| crash.id.to_string().starts_with(prefix))
                .collect();
            match matches.as_slice() {
                [] => {
                    return Err(ClassifiedError::Validation(format!(
                        "no crash matching id '{prefix}' in the latest run for '{target}'"
                    )));
                }
                [only] => *only,
                many => {
                    return Err(ClassifiedError::Validation(format!(
                        "crash id prefix '{prefix}' is ambiguous: {} crashes match; use more \
                         characters",
                        many.len()
                    )));
                }
            }
        } else {
            crashes.first().ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "the latest run for '{target}' has no crashes to bundle"
                ))
            })?
        };
        let run = self.run_record(crash.run_id).await?;
        let candidate = self
            .resolve_target_candidate_any_language(project, target)
            .await?
            .ok_or_else(|| {
                ClassifiedError::Validation(format!("target '{target}' was not found"))
            })?;
        if candidate.id != crash.target_id {
            return Err(ClassifiedError::Validation(format!(
                "crash {} does not belong to target {}",
                crash.id, candidate.id
            )));
        }
        let retained_selector = retained_run_target_selector(&run, &candidate)?;
        self.export_repro_bundle(
            project,
            &retained_selector,
            engine,
            lang,
            crash,
            Some(&candidate),
            dest,
        )
        .await
    }

    /// Export the latest run's crashes as a SARIF 2.1.0 document (string),
    /// for `GitHub` code scanning / security dashboards. Empty `results` when
    /// there are no crashes.
    ///
    /// # Errors
    /// Returns `ClassifiedError` only on an unexpected serialization failure.
    pub async fn export_sarif(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<String, ClassifiedError> {
        let project_root = canonical_project_root(project)?;
        let crashes = self.crashes_for_latest_run(project, Some(target)).await?;
        self.refuse_untriaged_latest_run(project, target, &crashes)
            .await?;
        let sarif =
            crate::sarif::crashes_to_sarif(&crashes, env!("CARGO_PKG_VERSION"), &project_root);
        serde_json::to_string_pretty(&sarif)
            .map_err(|e| ClassifiedError::Internal(format!("serialize sarif: {e}")))
    }

    /// Compose a detailed Markdown campaign report for a target.
    ///
    /// Aggregates the discovered target, the most recent run, its triaged
    /// crashes (with CASR severity + LLM bug reports), line/region coverage, and
    /// corpus composition into one self-contained document. Missing persistence
    /// or tooling is represented honestly as unavailable data.
    ///
    /// `language` selects the label set the deterministic scaffolding renders in
    /// and the language the model is asked to compose the narrative in. Data
    /// flowing through the report -- paths, stack frames, symbols, signatures,
    /// engine names, figures -- is never translated.
    ///
    /// # Errors
    /// Returns `ClassifiedError` only on an unexpected internal failure, plus
    /// a `Provider` error under [`super::AiPolicy::Require`] when no provider
    /// is configured or the narrative composition fails (never a silent
    /// fact-sheet downgrade).
    pub async fn generate_report(
        &self,
        project: &Path,
        target: &str,
        language: crate::report::ReportLanguage,
    ) -> Result<String, ClassifiedError> {
        self.generate_report_for_run(project, target, language, None, AiPolicy::Auto)
            .await
    }

    /// Compose a report only if `expected_run_id` is still the target's latest
    /// retained run. An omitted identifier intentionally selects latest.
    ///
    /// `policy` governs the narrative composition: `Off` always returns the
    /// deterministic fact-sheet without a provider call, `Require` refuses to
    /// downgrade to the fact-sheet when no provider is configured or the
    /// composition fails, and `Auto` composes when a provider is configured
    /// and falls back to the fact-sheet on any failure.
    pub async fn generate_report_for_run(
        &self,
        project: &Path,
        target: &str,
        language: crate::report::ReportLanguage,
        expected_run_id: Option<Uuid>,
        policy: AiPolicy,
    ) -> Result<String, ClassifiedError> {
        use crate::report::{render_markdown, ReportData};

        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();

        // Resolve the target candidate (best-effort) and its id.
        let candidate = self
            .resolve_target_candidate_any_language(project, target)
            .await?;
        let target_id = candidate.as_ref().map_or_else(Uuid::nil, |c| c.id);

        // Latest run + its crashes from the store, when persistence is wired.
        let (run, crashes, earlier_findings) = if let Some(store) = &self.store {
            let mut run = self.latest_run_record(project, Some(target)).await?;
            ensure_expected_latest_run(expected_run_id, run.as_ref().map(|run| run.id))?;
            if let Some(run) = run.as_mut() {
                self.recover_retained_figures(store, run).await;
            }
            let crashes = match &run {
                // Collapse any pre-existing duplicate rows by signature so the
                // report never lists the same crash twice.
                Some(r) => hf_crash::dedup(store.list_crashes_by_run(r.id).await?),
                None => Vec::new(),
            };
            let earlier = if target_id.is_nil() {
                Vec::new()
            } else {
                earlier_findings(
                    store.list_crashes_by_target(target_id).await?,
                    run.as_ref().map(|run| run.id),
                    &crashes,
                )
            };
            (run, crashes, earlier)
        } else {
            ensure_expected_latest_run(expected_run_id, None)?;
            (None, Vec::new(), Vec::new())
        };

        // Live coverage (best-effort) and corpus composition.
        let (coverage, covered_functions) = self.coverage_report_figures(project, target).await;
        let corpus = self
            .collect_corpus_stats(project, target, target_id)
            .await?;

        let inputs = crashes
            .iter()
            .chain(&earlier_findings)
            .filter_map(|crash| {
                crate::finding_evidence::InputPreview::read(&crash.input_path)
                    .map(|input| (crash.id, input))
            })
            .collect();
        let mut verdicts = self.crash_verdicts(&crashes).await;
        verdicts.extend(self.crash_verdicts(&earlier_findings).await);
        let data = ReportData {
            generated_at: Utc::now().to_rfc3339(),
            project: project.to_string_lossy().to_string(),
            target: target.to_owned(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            candidate,
            run,
            crashes,
            earlier_findings,
            inputs,
            verdicts,
            coverage,
            covered_functions,
            corpus,
        };

        // The deterministic fact-sheet is always correct and carries the graphs;
        // it is the no-provider fallback AND the grounded input for the LLM.
        let facts = render_markdown(&data, &crate::report::Labels::for_language(language));

        // When a provider is configured, have the LLM compose a professional
        // narrative grounded in those facts. On any failure, fall back to the
        // deterministic fact-sheet so a report is always produced -- unless the
        // caller demanded the model, in which case the failure surfaces
        // instead of a silent fact-sheet downgrade.
        if policy != AiPolicy::Off {
            if let Some(pool) = self.provider_pool() {
                match self.compose_ai_report(&pool, &facts, &data, language).await {
                    Ok(report) => return Ok(report),
                    Err(e) if policy == AiPolicy::Require => {
                        return Err(ClassifiedError::Provider(format!(
                            "an AI report was required but the composition failed: {e}"
                        )));
                    }
                    Err(e) => {
                        tracing::warn!("AI report composition failed, using fact-sheet: {e}");
                    }
                }
            } else if policy == AiPolicy::Require {
                return Err(ClassifiedError::Provider(
                    "an AI report was required but no LLM provider is configured; \
                     configure one in providers.toml or set HF_PROVIDER_API_KEY"
                        .to_owned(),
                ));
            }
        }
        Ok(facts)
    }

    /// Document formats this host can export a report to (see
    /// [`crate::report_export::available_formats`]).
    #[must_use]
    pub fn report_formats(&self) -> Vec<String> {
        crate::report_export::available_formats()
    }

    /// Compose the report for `target` and write it to `out_path` in `format`.
    /// Markdown and HTML always work; PDF/DOCX require pandoc (and, for PDF, a
    /// PDF engine).
    ///
    /// # Errors
    /// Returns `ClassifiedError` if composition, format parsing, or the export
    /// (IO / external tool) fails.
    pub async fn export_report(
        &self,
        project: &Path,
        target: &str,
        format: &str,
        out_path: &Path,
        language: crate::report::ReportLanguage,
    ) -> Result<(), ClassifiedError> {
        self.export_report_for_run(project, target, format, out_path, language, None)
            .await
    }

    /// Export a report only if the selected run is still latest.
    pub async fn export_report_for_run(
        &self,
        project: &Path,
        target: &str,
        format: &str,
        out_path: &Path,
        language: crate::report::ReportLanguage,
        expected_run_id: Option<Uuid>,
    ) -> Result<(), ClassifiedError> {
        let fmt = crate::report_export::ReportFormat::parse(format).ok_or_else(|| {
            ClassifiedError::Validation(format!("unknown report format: {format}"))
        })?;
        let markdown = self
            .generate_report_for_run(project, target, language, expected_run_id, AiPolicy::Auto)
            .await?;
        // The title is document metadata rather than report body content, so it
        // is not written by the renderer -- but it is still prose, and follows
        // the report's language. The target symbol stays verbatim.
        let title = format!(
            "oxfuzz {} — {target}",
            crate::report::Labels::for_language(language).report_noun
        );
        crate::report_export::write_report(&markdown, &title, fmt, out_path, language)
    }

    /// Write already-composed report `markdown` (e.g. a saved draft) to
    /// `out_path` in `format`, without recomposing it.
    ///
    /// `language` is what the exported document declares -- the `lang`
    /// attribute assistive technology reads and browsers pick fonts from. It is
    /// the caller's to decide because only the caller knows what the content
    /// is: a caller that just composed the document knows its language and
    /// passes it, while a caller exporting a stored draft does not -- drafts
    /// record no language, and the UI locale of whoever exports one is not the
    /// language of what was stored. That caller passes
    /// [`crate::report::ReportLanguage::default()`], which is the documented
    /// English default this method used to apply globally.
    ///
    /// Markdown carries no language marker, so this argument is inert for
    /// [`crate::report_export::ReportFormat::Md`].
    ///
    /// # Errors
    /// Returns `ClassifiedError` on unknown format or export failure.
    pub fn export_markdown(
        &self,
        markdown: &str,
        title: &str,
        format: &str,
        out_path: &Path,
        language: crate::report::ReportLanguage,
    ) -> Result<(), ClassifiedError> {
        let fmt = crate::report_export::ReportFormat::parse(format).ok_or_else(|| {
            ClassifiedError::Validation(format!("unknown report format: {format}"))
        })?;
        crate::report_export::write_report(markdown, title, fmt, out_path, language)
    }

    /// Saved editable report drafts for the internal workbench.
    pub fn list_report_drafts(
        &self,
    ) -> Result<Vec<crate::report_store::ReportDraft>, ClassifiedError> {
        crate::report_store::list_report_drafts()
    }

    /// The saved report drafts of `project` and those no project owns
    /// ([`crate::report_store::list_project_report_drafts`]).
    ///
    /// # Errors
    /// Returns a storage error when the report directory cannot be read.
    pub fn list_project_report_drafts(
        &self,
        project: &Path,
    ) -> Result<Vec<crate::report_store::ReportDraft>, ClassifiedError> {
        crate::report_store::list_project_report_drafts(project)
    }

    /// Save or update one editable report draft.
    ///
    /// # Errors
    /// Returns validation errors for invalid input and storage errors for failed
    /// filesystem writes.
    pub fn save_report_draft(
        &self,
        id: Option<String>,
        title: &str,
        project: &str,
        target: Option<&str>,
        status: &str,
        content: &str,
    ) -> Result<crate::report_store::ReportDraft, ClassifiedError> {
        crate::report_store::save_report_draft(id, title, project, target, status, content)
    }

    /// Delete one editable report draft.
    ///
    /// # Errors
    /// Returns validation errors for invalid ids and storage errors for failed
    /// filesystem deletion.
    pub fn delete_report_draft(&self, id: &str) -> Result<(), ClassifiedError> {
        crate::report_store::delete_report_draft(id)
    }

    /// Resolve one saved report for publication by its stable id.
    ///
    /// The returned snapshot is the single identity a transport authorizes
    /// and executes; see [`crate::report_store::ReportPublication`].
    ///
    /// # Errors
    /// Returns the resolution errors of
    /// [`crate::report_store::report_draft`].
    pub fn resolve_report_publication(
        &self,
        report_id: &str,
    ) -> Result<crate::report_store::ReportPublication, ClassifiedError> {
        Ok(crate::report_store::ReportPublication::from_draft(
            crate::report_store::report_draft(report_id)?,
        ))
    }

    /// Push a saved report's findings to `DefectDojo`.
    ///
    /// `publication` is a snapshot resolved by
    /// [`Self::resolve_report_publication`] (optionally canonically bound by
    /// the transport's project authorization via
    /// [`crate::report_store::ReportPublication::with_canonical_project`]).
    /// The push publishes that snapshot's owner and target exactly and
    /// re-reads nothing, so a concurrent draft edit cannot redirect it. The
    /// findings are the owner's latest retained terminal run's triaged
    /// crashes, with the same authorization and dedup semantics as
    /// [`Self::push_to_defectdojo`].
    ///
    /// # Errors
    /// Returns `ClassifiedError` when unauthorized, the integration is
    /// unconfigured, there are no crashes to push, or the `DefectDojo`
    /// request fails.
    pub async fn push_report_to_defectdojo(
        &self,
        publication: &crate::report_store::ReportPublication,
    ) -> Result<crate::defectdojo::PushOutcome, ClassifiedError> {
        self.push_to_defectdojo_for_run(publication.project(), publication.target(), None)
            .await
    }

    /// Build a human-reviewable issue draft for a crash, targeting the fuzzed
    /// project's configured GitHub/GitLab repository.
    ///
    /// Non-publishing: it returns a title, Markdown body, labels, the provider,
    /// and a prefilled new-issue URL. Use [`Self::file_issue`] to actually file it.
    pub async fn issue_export(
        &self,
        project: &Path,
        crash_id: &str,
    ) -> Result<crate::workbench::IssueExport, ClassifiedError> {
        let crash_id_value = Uuid::parse_str(crash_id)
            .map_err(|error| ClassifiedError::Validation(format!("bad crash id: {error}")))?;
        let repro = self.issue_repro_command(project, crash_id_value).await?;
        crate::workbench::issue_export(self.store.as_deref(), project, crash_id, repro.as_deref())
            .await
    }

    /// Whether a usable issue-tracker integration is configured (provider + repo).
    #[must_use]
    pub fn issue_tracker_configured(&self) -> bool {
        crate::issue_tracker::is_configured()
    }

    /// Verify the issue-tracker URL + token without filing anything.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if unconfigured, tokenless, or the API rejects it.
    pub async fn issue_tracker_test_connection(&self) -> Result<(), ClassifiedError> {
        let cfg = crate::issue_tracker::load_config()?;
        let token = crate::issue_tracker::resolve_token(&cfg)?;
        let client = crate::issue_tracker::IssueTrackerClient::from_config(&cfg, &token)?;
        client.test_connection().await
    }

    /// File a crash as an issue via the configured provider's API.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the tracker is unconfigured, lacks a token,
    /// the crash is unknown, or the API rejects the request.
    pub async fn file_issue(
        &self,
        project: &Path,
        crash_id: &str,
    ) -> Result<crate::issue_tracker::CreatedIssue, ClassifiedError> {
        self.authorize_recorded(
            Action::PublishFindings {
                destination: "issue-tracker".to_owned(),
            },
            "file_issue",
            Some(project),
        )
        .await?;
        let id = Uuid::parse_str(crash_id)
            .map_err(|error| ClassifiedError::Validation(format!("bad crash id: {error}")))?;
        let repro = self.issue_repro_command(project, id).await?;
        crate::workbench::file_issue(self.store.as_deref(), crash_id, repro.as_deref()).await
    }

    /// Whether a usable crash-alert webhook is configured.
    #[cfg(feature = "crash-alerts")]
    #[must_use]
    pub fn notifications_configured(&self) -> bool {
        crate::notifications::is_configured()
    }

    /// Post a connection test to the configured webhook. The body carries no
    /// project data.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if alerts are unconfigured, the bearer token
    /// is missing, or the webhook rejects the request.
    #[cfg(feature = "crash-alerts")]
    pub async fn notifications_test(&self) -> Result<(), ClassifiedError> {
        notification_client()?.send_test().await
    }

    /// Alert the configured webhook that `target` of `project` has `crashes`
    /// crashes. The alert carries the project directory name, the target, the
    /// count, and the schedule id; nothing else leaves the host.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the publish is not authorized, alerts are
    /// unconfigured, the bearer token is missing, or the webhook rejects the
    /// request.
    #[cfg(feature = "crash-alerts")]
    async fn notify_crashes(
        &self,
        project: &Path,
        target: &str,
        crashes: usize,
        schedule_id: Option<&str>,
    ) -> Result<(), ClassifiedError> {
        self.authorize_recorded(
            Action::PublishFindings {
                destination: "webhook".to_owned(),
            },
            "notify_crashes",
            Some(project),
        )
        .await?;
        let alert = crate::notifications::CrashAlert::new(project, target, crashes, schedule_id);
        notification_client()?.send(&alert).await
    }

    /// Alert on the latest run of `target`, when it has crashes. Returns the
    /// number of reportable findings the alert reported; `0` means the run had
    /// none (it was clean, or kept only harness defects and held faults) and
    /// nothing was sent.
    ///
    /// # Errors
    /// As `notify_crashes`, plus a storage failure reading the run.
    #[cfg(feature = "crash-alerts")]
    pub async fn notify_latest_run(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<usize, ClassifiedError> {
        self.notify_latest_run_of_schedule(project, target, None)
            .await
    }

    /// [`Self::notify_latest_run`] for a run a schedule started: the alert
    /// names the schedule. A scheduled campaign alerts through this and not
    /// with its engine's crash count, which also counts faults of the
    /// generated harness and faults held for usage review.
    ///
    /// # Errors
    /// As [`Self::notify_latest_run`].
    #[cfg(feature = "crash-alerts")]
    pub(crate) async fn notify_latest_run_of_schedule(
        &self,
        project: &Path,
        target: &str,
        schedule_id: Option<&str>,
    ) -> Result<usize, ClassifiedError> {
        let crashes = self
            .crashes_for_latest_run_matching(project, Some(target), None)
            .await?;
        self.refuse_untriaged_latest_run(project, target, &crashes)
            .await?;
        // The alert counts what SARIF and `DefectDojo` would publish: a fault of
        // the generated harness or one held for usage review is no finding.
        let crashes = crashes
            .iter()
            .filter(|crash| crate::advisory::is_reportable(crash))
            .count();
        if crashes > 0 {
            self.notify_crashes(project, target, crashes, schedule_id)
                .await?;
        }
        Ok(crashes)
    }

    /// Whether a usable `DefectDojo` config is present (for the settings UI to show
    /// a configured / not-configured state without attempting a push).
    #[must_use]
    pub fn defectdojo_configured(&self) -> bool {
        crate::defectdojo::is_configured()
    }

    /// The configured `DefectDojo` base URL (no trailing slash), or `None` when it
    /// is unconfigured / still the placeholder. Lets presentation layers open the
    /// web UI without hard-coding or re-reading the config themselves.
    #[must_use]
    pub fn defectdojo_url(&self) -> Option<String> {
        crate::defectdojo::load_config()
            .ok()
            .map(|c| c.url.trim_end_matches('/').to_owned())
    }

    /// Verify the configured `DefectDojo` URL + token by calling its API.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if unconfigured, the token is missing, or the
    /// server is unreachable / rejects auth.
    pub async fn defectdojo_test_connection(&self) -> Result<(), ClassifiedError> {
        let cfg = crate::defectdojo::load_config()?;
        let token = crate::defectdojo::resolve_token(&cfg)?;
        let client = crate::defectdojo::DefectDojoClient::from_config(&cfg, &token)?;
        client.test_connection().await
    }

    /// Push the latest run's triaged crashes to `DefectDojo` as findings.
    ///
    /// Reuses `crashes_for_latest_run` and the shared CWE/severity
    /// mapping so the `DefectDojo` push and the SARIF export never disagree. The
    /// product defaults to the project's directory name and the test to the
    /// target, so repeat pushes land in the same `DefectDojo` test and dedup.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if unconfigured, there are no crashes to push,
    /// or the `DefectDojo` request fails.
    pub async fn push_to_defectdojo(
        &self,
        project: &Path,
        target: Option<&str>,
    ) -> Result<crate::defectdojo::PushOutcome, ClassifiedError> {
        self.push_to_defectdojo_for_run(project, target, None).await
    }

    /// Push findings only if the selected run is still latest. An omitted
    /// identifier intentionally selects the latest retained run.
    pub async fn push_to_defectdojo_for_run(
        &self,
        project: &Path,
        target: Option<&str>,
        expected_run_id: Option<Uuid>,
    ) -> Result<crate::defectdojo::PushOutcome, ClassifiedError> {
        self.authorize_recorded(
            Action::PublishFindings {
                destination: "defectdojo".to_owned(),
            },
            "push_to_defectdojo",
            Some(project),
        )
        .await?;
        let crashes = self
            .crashes_for_latest_run_matching(project, target, expected_run_id)
            .await?;
        let cfg = crate::defectdojo::load_config()?;
        let token = crate::defectdojo::resolve_token(&cfg)?;
        if let Some(target) = target {
            self.refuse_untriaged_latest_run(project, target, &crashes)
                .await?;
        }
        if crashes.is_empty() {
            return Err(ClassifiedError::Validation(
                "no triaged crashes to push to DefectDojo".to_owned(),
            ));
        }
        let findings_held = crate::defectdojo::findings_held(&crashes)?;
        // The stored root names the project in the text of the crashes; the path
        // as given is the best available when it no longer resolves.
        let project_root =
            canonical_project_root(project).unwrap_or_else(|_| project.to_path_buf());
        let findings = crate::defectdojo::crashes_to_generic(&crashes, Some(&project_root));
        let client = crate::defectdojo::DefectDojoClient::from_config(&cfg, &token)?;
        let product_name = cfg.resolved_product_name(project);
        let engagement_name = cfg.resolved_engagement_name();
        let test_title =
            Some(target.map_or_else(|| "oxfuzz".to_owned(), |t| format!("oxfuzz: {t}")));
        let import = crate::defectdojo::ImportTarget {
            product_name,
            product_type_name: cfg.resolved_product_type(),
            engagement_name,
            test_title,
            reimport: cfg.reimport,
            auto_create: cfg.auto_create,
            // This push carries only the latest run's crashes, not the target's
            // complete crash history, so it must not close still-open findings a
            // shorter/non-deterministic run happened not to rediscover.
            close_old_findings: false,
        };
        let mut outcome = client.import(&import, &findings).await?;
        outcome.findings_held = findings_held;
        Ok(outcome)
    }
}

fn ensure_expected_latest_run(
    expected_run_id: Option<Uuid>,
    actual_run_id: Option<Uuid>,
) -> Result<(), ClassifiedError> {
    if let Some(expected) = expected_run_id {
        if actual_run_id != Some(expected) {
            let actual = actual_run_id.map_or_else(|| "none".to_owned(), |id| id.to_string());
            return Err(ClassifiedError::Validation(format!(
                "selected run {expected} is no longer latest; latest run is {actual}"
            )));
        }
    }
    Ok(())
}

#[cfg(feature = "crash-alerts")]
fn notification_client() -> Result<crate::notifications::WebhookClient, ClassifiedError> {
    let cfg = crate::notifications::load_config()?;
    let token = crate::notifications::resolve_token(&cfg)?;
    crate::notifications::WebhookClient::from_config(&cfg, token)
}

#[cfg(test)]
mod earlier_findings_tests {
    use hf_core::crash::{
        Crash, CrashControlKind, CrashControlObservation, CrashControlReplay, CrashKind,
        CrashOrigin, CrashReplayObservation,
    };
    use hf_core::runtime::CommandTermination;
    use sha2::{Digest, Sha256};
    use uuid::Uuid;

    const FAULT: &str = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000118\n    #0 0x4f1a2b in parse_entry /work/parse.c:2:3\n    #1 0x51b3c4 in LLVMFuzzerTestOneInput /work/harness.c:2:5\n";

    fn crash(run_id: Uuid, signature: &str, origin: CrashOrigin) -> Crash {
        Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: Uuid::new_v4(),
            run_id,
            target_id: Uuid::new_v4(),
            input_path: "out/crash".into(),
            stack_signature: signature.to_owned(),
            kind: CrashKind::Asan,
            summary: "overflow".to_owned(),
            minimized: true,
            bug_report: None,
            casr: None,
            origin,
        }
    }

    fn replay() -> CrashReplayObservation {
        CrashReplayObservation {
            exit_code: Some(1),
            termination: Some(CommandTermination::Completed),
            log: FAULT.to_owned(),
            matches_reference: true,
            error: None,
        }
    }

    /// A target fault that every benign control reproduced, with no review.
    fn held(run_id: Uuid, signature: &str) -> Crash {
        let mut crash = crash(run_id, signature, CrashOrigin::Target);
        crash.control_replay = Some(CrashControlReplay {
            version: 1,
            input_path: crash.input_path.clone(),
            input_sha256: format!("{:x}", Sha256::digest(b"xyz")),
            input_len: 3,
            binary_sha256: "c".repeat(64),
            image: hf_test_utils::immutable_test_image()
                .unwrap()
                .reference()
                .to_owned(),
            baseline: vec![replay(), replay()],
            observations: CrashControlKind::ALL
                .into_iter()
                .map(|kind| CrashControlObservation {
                    kind,
                    input_sha256: format!("{:x}", Sha256::digest(kind.input(3))),
                    observation: replay(),
                })
                .collect(),
            usage_review: None,
        });
        crash
    }

    #[test]
    fn earlier_runs_contribute_only_reportable_findings() {
        let reported = Uuid::new_v4();
        let earlier = Uuid::new_v4();
        let held = held(earlier, "held-only");
        assert!(crate::finding_proof::held_for_usage_review(&held));
        let kept = crash(earlier, "confirmed", CrashOrigin::Target);
        let crashes = vec![
            held,
            crash(earlier, "harness-only", CrashOrigin::Harness),
            kept.clone(),
        ];

        let found = super::earlier_findings(crashes, Some(reported), &[]);

        assert_eq!(
            found.iter().map(|c| c.id).collect::<Vec<_>>(),
            vec![kept.id]
        );
    }
}
