//! Harness authoring, sandbox qualification, and promotion.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use hf_core::build::BuildContext;
use hf_core::engine::{EngineKind, FuzzRunConfig};
use hf_core::error::ClassifiedError;
use hf_core::harness::{Harness, HarnessDraft, HarnessStatus};
use hf_core::provider::{ChatRequest, FinishReason, LlmProvider as _};
use hf_core::target::{Sanitizer, TargetCandidate, TargetLanguage};
use hf_core::types::Message;
use hf_guardrails::{Action, GuardrailError};
use hf_storage::{HarnessAiReviewRecord, RunKind, RunRecord, RunStatus, Store};
use uuid::Uuid;

use super::coverage_cache::frontier_refine_lines;
#[cfg(feature = "coverage-blockers")]
use super::coverage_cache::{
    coverage_signature, export_cache, has_measurable_harness, parse_covered_functions,
};
use super::crash_inputs::is_regular_file;
use super::fuzz::REMEDIATION_MARK;
use super::guards::{ensure_run_journal_durable, PersistedRunGuard};
#[cfg(test)]
use super::harness_workspace::read_current_harness_id;
use super::harness_workspace::{
    copy_project_sources, generate_target_seeds, harness_binary_name, harness_entry_excerpt,
    read_current_harness_source, stage_go_fuzz_test_package, write_current_harness_id,
    write_current_harness_source,
};
use super::output_budget::{run_artifacts_within_budget, MAX_RUN_OUTPUT_FILE_BYTES};
use super::project_identity::{
    canonical_project_root, project_lookup_identity, select_target_candidate,
    stored_project_matches,
};
use super::staging::{
    captured_run_context_digests, qualification_evidence, resolve_run_sandbox_image,
    retain_run_context, sha256_file, stage_run_artifacts, verify_run_artifacts,
};
use super::target_source::read_target_definition;
use super::workspace::{
    prepare_configured_workspace_root, workspace_dir, workspace_relative_record,
};
use super::{
    fuzzing_policy_error, heuristic_draft, require_fuzzing_harness_engine, resolve_internal_run,
    AiPolicy, CompileOutcome, HarnessGenOutcome, LlmProviderBridge, SeedEntry, ServiceContainer,
    SMOKE_FUZZ_SECS,
};
use crate::harness_review::{
    parse_review_evidence, validate_bypassed_review, HarnessAiReviewEvidence,
    HarnessBypassedReviewEvidence, HarnessPreExecutionOpinion, HarnessReviewBypass,
    HarnessReviewBypassSource, HarnessReviewEvidence, HARNESS_AI_REVIEW_PROMPT_VERSION,
    HARNESS_AI_REVIEW_SCHEMA_VERSION, MAX_HARNESS_REVIEW_REASONS, MAX_HARNESS_REVIEW_REASON_BYTES,
    MAX_HARNESS_REVIEW_RESPONSE_BYTES, MAX_HARNESS_REVIEW_SOURCE_BYTES,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HarnessReviewOutcome {
    pub harness_id: Uuid,
    pub source_sha256: String,
    pub binary_sha256: String,
}

pub(crate) struct HarnessReviewFailure {
    pub error: ClassifiedError,
    #[cfg(feature = "harness-work-order")]
    pub evidence: Option<HarnessReviewOutcome>,
}

impl From<ClassifiedError> for HarnessReviewFailure {
    fn from(error: ClassifiedError) -> Self {
        Self {
            error,
            #[cfg(feature = "harness-work-order")]
            evidence: None,
        }
    }
}

#[cfg(feature = "harness-work-order")]
pub(crate) struct HarnessSmokeFailure {
    pub error: ClassifiedError,
    pub smoke_run_id: Option<Uuid>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum HarnessPromotionFailure {
    #[error(transparent)]
    Denied(#[from] GuardrailError),
    #[error(transparent)]
    Operation(#[from] ClassifiedError),
}

impl From<HarnessPromotionFailure> for ClassifiedError {
    fn from(error: HarnessPromotionFailure) -> Self {
        match error {
            HarnessPromotionFailure::Denied(error) => error.into(),
            HarnessPromotionFailure::Operation(error) => error,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ExactPromotion<'a> {
    harness_id: Uuid,
    source_sha256: &'a str,
    binary_sha256: &'a str,
}

fn validate_harness_review_opinion(
    opinion: &HarnessPreExecutionOpinion,
) -> Result<(), ClassifiedError> {
    if opinion.reasons.is_empty()
        || opinion.reasons.len() > MAX_HARNESS_REVIEW_REASONS
        || opinion.reasons.iter().any(|reason| {
            reason.trim().is_empty() || reason.len() > MAX_HARNESS_REVIEW_REASON_BYTES
        })
    {
        return Err(ClassifiedError::Provider(
            "LLM harness review returned invalid or unbounded reasons".to_owned(),
        ));
    }
    Ok(())
}

fn enforce_positive_harness_review(
    opinion: &HarnessPreExecutionOpinion,
) -> Result<(), ClassifiedError> {
    validate_harness_review_opinion(opinion)?;
    if opinion.exercises_target && opinion.safe_to_execute {
        return Ok(());
    }
    Err(ClassifiedError::Harness(format!(
        "LLM review refused harness execution: {}",
        opinion.reasons.join("; ")
    )))
}

/// What the service itself can establish about a harness before its review.
///
/// # Errors
/// Returns `ClassifiedError` when the project cannot be scanned.
pub(super) async fn review_facts(
    harness: &Harness,
    target: &str,
    project: Option<&Path>,
) -> Result<hf_prompt::HarnessReviewFacts, ClassifiedError> {
    let mut facts = hf_prompt::HarnessReviewFacts::default();
    if harness.language == TargetLanguage::JavaScript {
        // The launcher names the packages the directive records, so it is
        // rebuilt from the source's own directive. A source without one has
        // no launcher to tell the reviewer about; lint refuses it.
        if let Ok(recorded) = hf_harness::js_jazzer::recorded_target(&harness.source) {
            let launcher = hf_engine::jazzerjs::launcher_lines(&recorded.instrumented_packages);
            if harness.source.starts_with(&launcher) {
                facts.launcher_lines = u32::try_from(launcher.lines().count()).ok();
            }
        }
    }
    let Some(project) = project else {
        return Ok(facts);
    };
    if harness.language == TargetLanguage::Rust {
        return Ok(facts);
    }
    // A generated Go harness starts no project file; only a marker for one
    // of the project's own fuzz tests needs the inventory.
    if harness.language == TargetLanguage::Go
        && !matches!(
            hf_harness::go_native::shipped_test(&harness.source),
            Ok(Some(_))
        )
    {
        return Ok(facts);
    }
    let inventory = hf_discovery::discover(project, harness.language).await?;
    let Some(candidate) = select_target_candidate(&inventory.candidates, target)? else {
        return Ok(facts);
    };
    if super::shipped_harness::is_unchanged(candidate, &harness.source) {
        facts.shipped_file = Some(candidate.relative_file());
    }
    let template = harness_source_lint(&harness.source, harness.language, target);
    if !hf_harness::has_blocking_finding(&template) {
        facts.runs = super::shipped_harness::started_file(candidate);
    }
    if harness.language == TargetLanguage::Go {
        // A Go marker records the digest of the test file it was drafted
        // from. A file that has changed since is not what the marker starts
        // (its build is refused), so nothing is stated about it.
        // Swallowed: the marker was parsed above; a source that fails here
        // records no test for the file to match.
        let recorded = hf_harness::go_native::shipped_test(&harness.source)
            .ok()
            .flatten();
        facts.runs = facts.runs.filter(|runs| {
            recorded
                .as_ref()
                .is_some_and(|recorded| recorded.describes(&runs.source))
        });
    }
    if let Some(runs) = &facts.runs {
        let shown = harness.source.len().saturating_add(runs.source.len());
        if shown > MAX_HARNESS_REVIEW_SOURCE_BYTES {
            return Err(ClassifiedError::Validation(format!(
                "{} and the harness that starts it are {shown} bytes; the exact-source LLM \
                 review limit is {MAX_HARNESS_REVIEW_SOURCE_BYTES} bytes",
                runs.file
            )));
        }
    }
    Ok(facts)
}

/// Resolve whether this invocation may smoke-qualify without the independent
/// LLM review, and through which opt-in surface. The per-invocation flag
/// decides on its own; the deployment config is only consulted without it, so
/// a flag-bearing call never depends on ambient config (Engineering Protocol
/// 2.15). The config read fails closed: an unparsable policy is an error, not
/// a silent default (Engineering Protocol 2.16).
fn resolve_review_bypass_source(
    bypass: HarnessReviewBypass,
) -> Result<Option<HarnessReviewBypassSource>, ClassifiedError> {
    if bypass == HarnessReviewBypass::Requested {
        return Ok(Some(HarnessReviewBypassSource::CliFlag));
    }
    let settings = crate::config::effective_harness_settings().map_err(|error| {
        ClassifiedError::Validation(format!("invalid harness settings: {error}"))
    })?;
    Ok(settings
        .allow_unreviewed_smoke
        .then_some(HarnessReviewBypassSource::Config))
}

fn require_expected_harness_id(
    harness: &Harness,
    expected_harness_id: Option<Uuid>,
) -> Result<(), ClassifiedError> {
    if expected_harness_id.is_some_and(|expected| expected != harness.id) {
        return Err(ClassifiedError::Validation(
            "active harness revision does not match the requested harness id".to_owned(),
        ));
    }
    Ok(())
}

fn require_expected_promotion(
    harness: &Harness,
    expected: Option<ExactPromotion<'_>>,
) -> Result<(), ClassifiedError> {
    let Some(expected) = expected else {
        return Ok(());
    };
    require_expected_harness_id(harness, Some(expected.harness_id))?;
    let (_, source_sha256, binary_sha256) = qualification_evidence(harness)?;
    if source_sha256 != expected.source_sha256 || binary_sha256 != expected.binary_sha256 {
        return Err(ClassifiedError::Validation(
            "active smoke qualification does not match the requested source and binary digests"
                .to_owned(),
        ));
    }
    Ok(())
}

/// Build the recorded `CmpLog` companion spec for a requested AFL++ harness
/// build: the companion mirrors the main build's compiler, sanitizer, and
/// captured project flags and compiles beside the main binary. `None` when the
/// build does not opt in. The companion constructor rejects non-AFL++ engines
/// and languages AFL++ cannot drive (Engineering Protocol 2.19). The companion
/// compiles the same source, so it follows the main build's driver choice: a
/// persistent-mode source's companion also links no libFuzzer driver.
fn cmplog_companion_spec(
    engine: EngineKind,
    lang: TargetLanguage,
    target: &str,
    sanitizer: Sanitizer,
    extra_flags: &[String],
    requested: bool,
    source: &str,
) -> Result<Option<hf_core::harness::CmpLogCompanion>, ClassifiedError> {
    if !requested {
        return Ok(None);
    }
    let mut build_cmd = hf_harness::cmplog_build_command_for_source(
        engine,
        lang,
        &harness_binary_name(target),
        sanitizer,
        source,
    )?;
    build_cmd.extra_flags = extra_flags.to_vec();
    Ok(Some(hf_core::harness::CmpLogCompanion {
        build_cmd,
        binary_sha256: None,
    }))
}

/// Where a refined harness is compiled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RefineDestination {
    /// The target workspace: the refined revision becomes the active one.
    TargetWorkspace,
    /// The proposal workspace: the active revision stays in place.
    Proposal,
}

/// Recreate `dir` empty and stage the project sources into it. A previous
/// proposal's files are removed first, so a build never mixes two proposals.
fn prepare_refine_proposal_dir(project: &Path, dir: &Path) -> Result<(), ClassifiedError> {
    prepare_configured_workspace_root()?;
    match std::fs::remove_dir_all(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ClassifiedError::Internal(format!(
                "clear refine proposal workspace {}: {error}",
                dir.display()
            )))
        }
    }
    std::fs::create_dir_all(dir).map_err(|error| {
        ClassifiedError::Internal(format!(
            "create refine proposal workspace {}: {error}",
            dir.display()
        ))
    })?;
    copy_project_sources(project, dir);
    Ok(())
}

/// The gathered model-visible inputs of one harness draft; see
/// [`ServiceContainer::draft_inputs`].
struct DraftInputs {
    related: Vec<hf_prompt::RelatedContext>,
    build: Option<BuildContext>,
    examples: Vec<hf_prompt::AcceptedExample>,
    analysis: Option<String>,
    target_source: Option<String>,
}

impl DraftInputs {
    fn context(&self) -> hf_harness::generator::HarnessDraftContext<'_> {
        hf_harness::generator::HarnessDraftContext {
            related: &self.related,
            build: self.build.as_ref(),
            examples: &self.examples,
            analysis: self.analysis.as_deref(),
            target_source: self.target_source.as_deref(),
        }
    }
}

/// Retain configured provider context before rendering; legacy prompts remain best-effort.
async fn project_build_context(
    container: &ServiceContainer,
    project: &Path,
    language: TargetLanguage,
) -> Result<Option<BuildContext>, ClassifiedError> {
    if container.configured_build_profile(project).await?.is_some() {
        let captured = container
            .capture_harness_build_inputs(project, language, true)
            .await?;
        let context = captured.context.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("configured compile context is absent".into())
        })?;
        let profile_sha256 = captured.record.profile_sha256.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(
                "profile was removed during provider admission; retry drafting".into(),
            )
        })?;
        let compile_database_sha256 = captured
            .record
            .compile_database_sha256
            .as_ref()
            .ok_or_else(|| {
                ClassifiedError::Validation("configured database digest is absent".into())
            })?;
        container
            .compilation_store()?
            .append_harness_build_context(&hf_storage::HarnessBuildContextRecord {
                id: Uuid::new_v4(),
                project_root: captured.record.project_root,
                profile_sha256: profile_sha256.clone(),
                compile_database_sha256: compile_database_sha256.clone(),
                evidence: hf_storage::HarnessBuildContextEvidence {
                    schema_version: 1,
                    context: context.clone(),
                },
                created_at: Utc::now(),
            })
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        return Ok(captured.context);
    }
    if !cfg!(feature = "build-context") {
        return Ok(None);
    }
    // Profile absence was resolved above; use that legacy selection without a
    // second async profile read that could introduce unretained configured context.
    match super::build_context::resolve_project_build_context(project) {
        // The build falls back to inferred include directories for a project
        // with no database (`capture_harness_build_inputs`); the model is
        // told the same directories, or it guesses a header spelling the
        // compiler then rejects.
        Ok(None) if matches!(language, TargetLanguage::C | TargetLanguage::Cpp) => {
            // A root that cannot be canonicalized has no sources to read
            // here; the build that follows reports it.
            let root = super::canonical_project_root(project).ok();
            Ok(root.and_then(|root| super::build_context::inferred_include_context(&root)))
        }
        Ok(context) => Ok(context),
        Err(error) => {
            tracing::warn!("legacy compile database for {} is unusable ({error}); drafting without build context", project.display());
            Ok(None)
        }
    }
}

/// A step inside the harness stage, reported while a harness is drafted,
/// compiled, and repaired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum HarnessStep {
    /// The model is drafting the first source.
    Drafting,
    /// Compile attempt `attempt` (1-based) is running: the lint check, then
    /// the sandboxed build.
    Compiling { attempt: usize },
    /// Compile attempt `attempt` failed; its diagnostics were reported as
    /// output lines.
    CompileFailed { attempt: usize },
    /// The model is rewriting the source from the diagnostics: repair
    /// `repair` of at most `max`.
    Repairing { repair: usize, max: usize },
}

/// Where a harness build reports its steps and compiler output.
#[derive(Clone, Copy)]
pub struct HarnessBuildObserver<'a> {
    /// Receives each [`HarnessStep`].
    pub on_step: &'a (dyn Fn(HarnessStep) + Send + Sync),
    /// Receives each compiler output line as it is printed. `None` builds
    /// without streaming.
    pub on_line: Option<&'a hf_core::runtime::LineSink<'a>>,
}

fn ignore_step(_: HarnessStep) {}

impl HarnessBuildObserver<'_> {
    /// Reports nothing.
    pub const SILENT: HarnessBuildObserver<'static> = HarnessBuildObserver {
        on_step: &ignore_step,
        on_line: None,
    };

    /// Report each line of `text` as an output line.
    fn report_lines(&self, text: &str) {
        if let Some(on_line) = self.on_line {
            text.lines().for_each(on_line);
        }
    }
}

/// The figures a smoke run retains: its measured rate and crashes, plus the
/// coverage and execution total the engine wrote to its statistics file. A
/// zero rate is what libFuzzer prints for a run that ended inside its first
/// second, so it is stored as unmeasured; unreported coverage stays unknown.
fn smoke_run_stats(
    summary: &hf_core::harness::SmokeRunSummary,
    figures: Option<super::engine_figures::EngineFigures>,
) -> hf_storage::RunStats {
    let figures = figures.unwrap_or_default();
    hf_storage::RunStats {
        edges: figures.edges,
        execs_per_sec: (summary.execs_per_sec > 0.0).then_some(summary.execs_per_sec),
        execs_total: figures.execs_total,
        crashes: u64::from(summary.crashes).max(figures.saved_crashes.unwrap_or(0)),
    }
}

/// The Go toolchain's own line when a module cannot be loaded offline
/// (go-yaml v3 ships no go.sum: "missing go.sum entry for go.mod file").
/// That is the project's state, not the harness's, so no repair is spent.
fn go_module_failure(diagnostics: &str, lang: TargetLanguage) -> Option<String> {
    if lang != TargetLanguage::Go {
        return None;
    }
    diagnostics
        .lines()
        .find(|line| {
            line.contains("missing go.sum entry") || line.contains("cannot find module providing")
        })
        .map(|line| line.trim().to_owned())
}

/// Why a project's own sources do not compile next to its harness, and what
/// to do, for `lang`. A C or C++ project needs its build configured; the
/// other languages build offline against the dependencies they carry, so the
/// fix is to carry them (jsoup needs `org.jspecify` jars, which Maven fetches
/// and the repository does not hold).
fn project_compile_failure(target: &str, error: &str, lang: TargetLanguage) -> String {
    let remedy = match lang {
        TargetLanguage::Java => {
            "The Java build runs offline against the jars the project carries under lib/ or \
             libs/: put the jars of the dependencies it names there"
        }
        TargetLanguage::Go => {
            "The Go build runs offline: a module that imports packages outside the standard \
             library, or that lacks go.sum entries, must carry them (`go mod vendor`, `go mod \
             tidy`)"
        }
        TargetLanguage::JavaScript => {
            "The JavaScript build runs offline against the project's node_modules: install its \
             dependencies into the project first"
        }
        TargetLanguage::Python => {
            "The Python harness runs offline against the project and vendor/python: put the \
             pure-Python packages it imports there (`pip install --target vendor/python ...`)"
        }
        TargetLanguage::C | TargetLanguage::Cpp | TargetLanguage::Rust => {
            "Configure the project's build first with `oxfuzz build diagnose` and a build \
             profile (Build Doctor in the desktop app's Harness step); that generates headers \
             such as config.h and records the include directories and defines"
        }
    };
    format!(
        "the project's own sources do not compile next to the harness for '{target}', so no \
         harness edit can fix it: {error}. {remedy}"
    )
}

/// Why a build that fails to link cannot be repaired by editing the harness.
/// The remedy names the desktop app and the command, as the compile failure
/// text does, because either front end shows this text.
fn link_failure_message(target: &str, error: &str) -> String {
    format!(
        "the project's own sources do not link next to the harness for '{target}', so no \
         harness edit can fix it: {error}. A library the project's build links is missing \
         from the harness link, or two project units define the same symbol; the build \
         history (Build Doctor in the desktop app, or `oxfuzz build history <project> \
         --json`) shows the configured build"
    )
}

/// The failure of a harness the project ships and builds unchanged.
/// `lint_blocked` tells a lint finding from a compiler diagnostic, so a
/// harness a lint rule refuses is not reported as a compile error.
fn shipped_harness_failure(relative_file: &str, diagnostics: &str, lint_blocked: bool) -> String {
    let (cause, source) = if lint_blocked {
        ("a lint rule refuses it", "The lint said")
    } else {
        ("it does not build here", "The compiler said")
    };
    format!(
        "{relative_file} is the project's own fuzz harness and is built unchanged, but {cause}. \
         A harness that tests a library needs that library's source in the same project \
         folder. {source}: {diagnostics}"
    )
}

#[cfg(test)]
mod project_compile_failure_tests {
    use hf_core::target::TargetLanguage;

    #[test]
    fn a_java_project_is_told_to_carry_its_jars_not_to_generate_config_h() {
        // jsoup: "package org.jspecify.annotations does not exist" came with
        // advice about Build Doctor and config.h.
        let message = super::project_compile_failure(
            "Jsoup.parse",
            "Connection.java:7: error: package org.jspecify.annotations does not exist",
            TargetLanguage::Java,
        );
        assert!(message.contains("lib/ or libs/"), "{message}");
        assert!(!message.contains("config.h"), "{message}");
        let c = super::project_compile_failure("parse", "config.h: not found", TargetLanguage::C);
        assert!(c.contains("oxfuzz build diagnose"), "{c}");
    }

    #[test]
    fn a_go_module_without_go_sum_is_a_project_failure() {
        // go-yaml v3: the harness build failed with the toolchain's raw error.
        let diagnostics = "go: gopkg.in/check.v1@v0.0.0-20161208181325-20d25e280405: missing go.sum entry for go.mod file; to add it:\n\tgo mod download gopkg.in/check.v1\n";
        let line = super::go_module_failure(diagnostics, TargetLanguage::Go).unwrap();
        assert!(line.contains("missing go.sum entry"), "{line}");
        assert!(super::go_module_failure(diagnostics, TargetLanguage::C).is_none());
        let message = super::project_compile_failure("Unmarshal", &line, TargetLanguage::Go);
        assert!(message.contains("go mod tidy"), "{message}");
    }
}

#[cfg(test)]
mod build_failure_message_tests {
    use super::AiPolicy;

    #[test]
    fn a_link_failure_points_to_the_build_history_in_the_app_as_well_as_the_command() {
        let message = super::link_failure_message("parse", "undefined reference to `inflate'");
        assert!(
            message.contains("undefined reference to `inflate'"),
            "{message}"
        );
        assert!(message.contains("Build Doctor"), "{message}");
        assert!(message.contains("oxfuzz build history"), "{message}");
    }

    #[test]
    fn a_shipped_harness_that_fails_lint_is_not_blamed_on_the_compiler() {
        let linted = super::shipped_harness_failure("fuzz/h.c", "no-network: socket", true);
        assert!(!linted.contains("ompiler said"), "{linted}");
        assert!(linted.contains("no-network: socket"), "{linted}");
        let built = super::shipped_harness_failure("fuzz/h.c", "error: x", false);
        assert!(built.contains("The compiler said: error: x"), "{built}");
    }

    #[tokio::test]
    async fn no_repair_is_announced_without_a_model_provider_or_with_the_model_off() {
        let container =
            crate::ServiceContainer::new(std::sync::Arc::new(hf_runtime::StubRuntime), None);
        assert!(!container.model_repair_possible(AiPolicy::Auto));
        assert!(!container.model_repair_possible(AiPolicy::Off));
    }
}

/// The display name of a language whose harness is always the fixed
/// signature template (Go, Python, Java, JavaScript), or `None`.
fn fixed_template_language(language: TargetLanguage) -> Option<&'static str> {
    match language {
        TargetLanguage::Go => Some("Go"),
        TargetLanguage::Python => Some("Python"),
        TargetLanguage::Java => Some("Java"),
        TargetLanguage::JavaScript => Some("JavaScript"),
        TargetLanguage::C | TargetLanguage::Cpp | TargetLanguage::Rust => None,
    }
}

/// Whether a draft for `language` comes from the signature template whatever
/// the AI policy allows. A Go harness is one fuzz test whose package clause,
/// test name, and recorded package directory the build derives from, and a
/// Python, Java or JavaScript harness is a fixed source the lint holds to its
/// generated text, so all four are generated rather than written by a model.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] when the caller required a model
/// draft for such a target.
fn template_only(language: TargetLanguage, policy: AiPolicy) -> Result<bool, ClassifiedError> {
    let Some(name) = fixed_template_language(language) else {
        return Ok(false);
    };
    if policy == AiPolicy::Require {
        return Err(ClassifiedError::Validation(format!(
            "an AI-written harness was required, but {name} harnesses are generated from the \
             target's signature; drop the requirement to draft this target"
        )));
    }
    Ok(true)
}

/// Whether a draft for `candidate` involves no model whatever the AI policy
/// allows: a harness the project ships is used as it is, and the languages of
/// [`template_only`] have one generated form.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] when the caller required a model
/// draft for such a target.
fn model_free(candidate: &TargetCandidate, policy: AiPolicy) -> Result<bool, ClassifiedError> {
    if !super::shipped_harness::is_native(candidate) {
        return template_only(candidate.language, policy);
    }
    if policy == AiPolicy::Require {
        return Err(ClassifiedError::Validation(format!(
            "an AI-written harness was required, but {} is the project's own fuzz harness and \
             is used unchanged; drop the requirement to fuzz it",
            candidate.relative_file()
        )));
    }
    Ok(true)
}

/// Lint harness source before a build. A Go harness is additionally held to
/// the selected target: its one fuzz test must be `Fuzz<Symbol>` and call
/// that function, so a source for another function cannot be built under
/// this target's name. A Python, Java or JavaScript harness is held to the
/// generated template of the selected function.
pub(super) fn harness_source_lint(
    source: &str,
    language: TargetLanguage,
    target: &str,
) -> Vec<hf_harness::LintFinding> {
    // `file.go::Symbol` selects by file; the symbol is the last part.
    let symbol = target.rsplit("::").next().unwrap_or(target);
    if language == TargetLanguage::Go {
        return hf_harness::go_native::lint(source, symbol);
    }
    if language == TargetLanguage::Python {
        return hf_harness::python_atheris::lint(source, symbol);
    }
    if language == TargetLanguage::Java {
        return hf_harness::jvm_jazzer::lint(source, symbol);
    }
    if language == TargetLanguage::JavaScript {
        return hf_harness::js_jazzer::lint(source, symbol);
    }
    hf_harness::lint_harness_source(source, language)
}

impl ServiceContainer {
    async fn harness_review_locked_detailed(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        language: TargetLanguage,
        expected_harness_id: Option<Uuid>,
        bypass: HarnessReviewBypass,
    ) -> Result<(Harness, HarnessReviewOutcome), HarnessReviewFailure> {
        let harness = self.active_harness_locked(project, target, engine).await?;
        require_expected_harness_id(&harness, expected_harness_id)?;
        if harness.language != language {
            return Err(ClassifiedError::Validation(format!(
                "active harness language is {:?}, not {language:?}",
                harness.language
            ))
            .into());
        }
        if !matches!(
            harness.status,
            HarnessStatus::Compiled | HarnessStatus::SmokePassed | HarnessStatus::Promoted
        ) {
            return Err(ClassifiedError::Validation(format!(
                "only a compiled harness can be reviewed; active status is {:?}",
                harness.status
            ))
            .into());
        }
        self.verify_harness_build_inputs(project, &harness, true)
            .await?;
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(
                "harness qualification requires the persistent service store".to_owned(),
            )
        })?;
        let binary_name = harness_binary_name(target);
        let binary = workspace_dir(project, target).join(&binary_name);
        if !is_regular_file(&binary) {
            return Err(ClassifiedError::Validation(format!(
                "Compiled harness '{binary_name}' not found -- compile the harness first."
            ))
            .into());
        }
        let binary_sha256 = sha256_file(&binary)?;
        let review = HarnessReviewOutcome {
            harness_id: harness.id,
            source_sha256: sha256_hex(harness.source.as_bytes()),
            binary_sha256,
        };
        if let Err(error) = self
            .require_harness_ai_review(
                store,
                &harness,
                target,
                &review.binary_sha256,
                Some(project),
                bypass,
            )
            .await
        {
            return Err(HarnessReviewFailure {
                error,
                #[cfg(feature = "harness-work-order")]
                evidence: Some(review),
            });
        }
        Ok((harness.clone(), review))
    }

    pub(crate) async fn harness_review_exact(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        language: TargetLanguage,
        expected_harness_id: Uuid,
        bypass: HarnessReviewBypass,
    ) -> Result<HarnessReviewOutcome, ClassifiedError> {
        self.harness_review_exact_detailed(
            project,
            target,
            engine,
            language,
            expected_harness_id,
            bypass,
        )
        .await
        .map_err(|failure| failure.error)
    }

    pub(crate) async fn harness_review_exact_detailed(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        language: TargetLanguage,
        expected_harness_id: Uuid,
        bypass: HarnessReviewBypass,
    ) -> Result<HarnessReviewOutcome, HarnessReviewFailure> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let _target_revision = self
            .acquire_target_revision(project_root.as_path(), target)
            .await?;
        let (_, review) = self
            .harness_review_locked_detailed(
                project_root.as_path(),
                target,
                engine,
                language,
                Some(expected_harness_id),
                bypass,
            )
            .await?;
        Ok(review)
    }

    /// Require durable review evidence for the exact active revision before it
    /// may execute.
    ///
    /// A persisted record -- model review or marked bypass -- is reused when
    /// its digests still bind (the decision is per-revision, not per-command).
    /// Without one, the operator's opt-in decides: [`HarnessReviewBypass::Requested`]
    /// (`--no-llm-review`) or the deployment's `harness.allow_unreviewed_smoke`
    /// writes a marked bypass record and a policy audit row instead of calling
    /// a model. Otherwise the independent model review runs, and a missing
    /// provider fails closed with the opt-in surfaces named in the error.
    async fn require_harness_ai_review(
        &self,
        store: &Store,
        harness: &Harness,
        target: &str,
        binary_sha256: &str,
        project: Option<&Path>,
        bypass: HarnessReviewBypass,
    ) -> Result<(), ClassifiedError> {
        let source_sha256 = sha256_hex(harness.source.as_bytes());
        if let Some(record) = store.harness_ai_review(harness.id).await? {
            if record.source_sha256 != source_sha256 {
                return Err(ClassifiedError::Storage(format!(
                    "stored LLM review for harness {} belongs to a different source digest",
                    harness.id
                )));
            }
            if record.binary_sha256 != binary_sha256 {
                return Err(ClassifiedError::Validation(format!(
                    "compiled binary digest no longer matches the LLM review for harness {}",
                    harness.id
                )));
            }
            let evidence = parse_review_evidence(&record.review_json).map_err(|error| {
                ClassifiedError::Storage(format!(
                    "stored harness review for harness {} is malformed: {error}",
                    harness.id
                ))
            })?;
            match evidence {
                HarnessReviewEvidence::Bypassed(bypassed) => {
                    validate_bypassed_review(&bypassed, target).map_err(|error| {
                        ClassifiedError::Storage(format!(
                            "stored harness review for harness {} is malformed: {error}",
                            harness.id
                        ))
                    })?;
                    self.audit_harness_review_bypass(
                        harness.id,
                        &source_sha256,
                        bypassed.bypass_source,
                        project,
                    )
                    .await;
                    return Ok(());
                }
                HarnessReviewEvidence::Llm(evidence) => {
                    if evidence.schema_version != HARNESS_AI_REVIEW_SCHEMA_VERSION
                        || evidence.prompt_version != HARNESS_AI_REVIEW_PROMPT_VERSION
                        || evidence.target != target
                        || evidence.response.finish_reason != FinishReason::Stop
                    {
                        return Err(ClassifiedError::Storage(format!(
                            "stored LLM review for harness {} has invalid provenance",
                            harness.id
                        )));
                    }
                    let response_opinion: HarnessPreExecutionOpinion =
                        serde_json::from_str(evidence.response.text().trim()).map_err(|error| {
                            ClassifiedError::Storage(format!(
                                "stored LLM review response for harness {} is malformed: {error}",
                                harness.id
                            ))
                        })?;
                    if response_opinion != evidence.opinion {
                        return Err(ClassifiedError::Storage(format!(
                            "stored LLM review for harness {} has inconsistent evidence",
                            harness.id
                        )));
                    }
                    return enforce_positive_harness_review(&evidence.opinion);
                }
            }
        }

        if harness.source.len() > MAX_HARNESS_REVIEW_SOURCE_BYTES {
            return Err(ClassifiedError::Validation(format!(
                "harness source is {} bytes; the exact-source LLM review limit is {} bytes",
                harness.source.len(),
                MAX_HARNESS_REVIEW_SOURCE_BYTES
            )));
        }
        if let Some(source) = resolve_review_bypass_source(bypass)? {
            return self
                .record_bypassed_harness_review(
                    store,
                    harness,
                    target,
                    &source_sha256,
                    binary_sha256,
                    source,
                    project,
                )
                .await;
        }
        // The reason names what to do in words every surface has (the desktop
        // app has a "Skip the model review" option); the flag and the config
        // key are the remediation, which only a command line shows.
        let pool = self.provider_pool().ok_or_else(|| {
            ClassifiedError::Provider(format!(
                "harness execution requires an independent LLM review, but no LLM provider is \
                 configured; configure a provider, or skip the model review{REMEDIATION_MARK}pass \
                 --no-llm-review, or set harness.allow_unreviewed_smoke = true, to skip it"
            ))
        })?;
        let facts = review_facts(harness, target, project).await?;
        let prompt =
            hf_prompt::render_harness_pre_execution_review_prompt(target, &harness.source, &facts);
        let provider = LlmProviderBridge::new(pool).with_diagnostics(
            Arc::clone(&self.diagnostics),
            "harness_pre_execution_review",
        );
        let request = ChatRequest::from_messages(vec![Message::user(prompt)]);
        let response = provider.chat_completion(&request).await.map_err(|error| {
            ClassifiedError::Provider(format!("LLM harness review failed: {error}"))
        })?;
        if response.finish_reason != FinishReason::Stop {
            return Err(ClassifiedError::Provider(format!(
                "LLM harness review did not complete normally: {:?}",
                response.finish_reason
            )));
        }
        let serialized_response = serde_json::to_vec(&response)
            .map_err(|error| ClassifiedError::Provider(error.to_string()))?;
        if serialized_response.len() > MAX_HARNESS_REVIEW_RESPONSE_BYTES {
            return Err(ClassifiedError::Provider(format!(
                "LLM harness review response exceeded {MAX_HARNESS_REVIEW_RESPONSE_BYTES} bytes"
            )));
        }
        let opinion: HarnessPreExecutionOpinion = serde_json::from_str(response.text().trim())
            .map_err(|error| {
                ClassifiedError::Provider(format!(
                    "LLM harness review returned malformed JSON: {error}"
                ))
            })?;
        validate_harness_review_opinion(&opinion)?;
        let evidence = HarnessAiReviewEvidence {
            schema_version: HARNESS_AI_REVIEW_SCHEMA_VERSION,
            prompt_version: HARNESS_AI_REVIEW_PROMPT_VERSION,
            target: target.to_owned(),
            facts,
            opinion: opinion.clone(),
            response,
        };
        let review = HarnessAiReviewRecord {
            harness_id: harness.id,
            source_sha256,
            binary_sha256: binary_sha256.to_owned(),
            review_json: serde_json::to_string(&evidence)
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?,
            reviewed_at: Utc::now(),
        };
        store.record_harness_ai_review(&review).await?;
        enforce_positive_harness_review(&opinion)
    }

    /// Persist the marked bypass record for a smoke qualification the operator
    /// opted out of the independent LLM review. The record is digest-bound and
    /// schema-versioned exactly like a model review (Engineering Protocol
    /// 2.13), so downstream "was this revision reviewed?" checks keep one
    /// answer, with the bypass visible rather than implied.
    async fn record_bypassed_harness_review(
        &self,
        store: &Store,
        harness: &Harness,
        target: &str,
        source_sha256: &str,
        binary_sha256: &str,
        source: HarnessReviewBypassSource,
        project: Option<&Path>,
    ) -> Result<(), ClassifiedError> {
        let evidence = HarnessBypassedReviewEvidence::new(target, source);
        let review = HarnessAiReviewRecord {
            harness_id: harness.id,
            source_sha256: source_sha256.to_owned(),
            binary_sha256: binary_sha256.to_owned(),
            review_json: serde_json::to_string(&evidence)
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?,
            reviewed_at: Utc::now(),
        };
        store.record_harness_ai_review(&review).await?;
        self.audit_harness_review_bypass(harness.id, source_sha256, source, project)
            .await;
        Ok(())
    }

    /// Log and persist the policy audit row for a qualification that runs on
    /// the bypass path -- on the fresh bypass and on every later reuse of the
    /// marker, so each execution of the unreviewed revision is attributable.
    /// Recording is best-effort, exactly like the rest of the guardrail
    /// decision trail: a storage failure never changes the outcome.
    async fn audit_harness_review_bypass(
        &self,
        harness_id: Uuid,
        source_sha256: &str,
        source: HarnessReviewBypassSource,
        project: Option<&Path>,
    ) {
        tracing::warn!(
            %harness_id,
            opt_in = source.surface(),
            "harness qualification proceeds WITHOUT the independent LLM review"
        );
        self.record_guardrail_decision(hf_storage::GuardrailDecisionRecord {
            id: Uuid::new_v4().to_string(),
            decided_at: Utc::now(),
            action: "harness_llm_review_bypass".to_owned(),
            risk_tier: "high".to_owned(),
            decision: "allowed".to_owned(),
            origin: "harness_review".to_owned(),
            project: project.map(|path| path.to_string_lossy().into_owned()),
            detail: Some(super::bounded_guardrail_detail(&format!(
                "harness qualification without the independent LLM review, bypassed by {}; \
                 harness {harness_id}, source sha256 {}",
                source.opt_in(),
                &source_sha256[..12]
            ))),
        })
        .await;
    }

    /// Resolve a target symbol to its discovered candidate id.
    ///
    /// Unknown symbols are rejected rather than being attached to the nil UUID.
    /// Shared by harness compilation and triage so persisted records key off the
    /// same canonical project and target identity.
    async fn resolve_target_id(
        &self,
        project: &Path,
        target: &str,
        lang: TargetLanguage,
    ) -> Result<Uuid, ClassifiedError> {
        let project = canonical_project_root(project)?;
        if let Some(store) = &self.store {
            let targets = store.list_all_targets().await?;
            let project_targets: Vec<TargetCandidate> = targets
                .into_iter()
                .filter(|candidate| {
                    stored_project_matches(&candidate.project_root, &project)
                        && candidate.language == lang
                })
                .collect();
            if let Some(candidate) = select_target_candidate(&project_targets, target)? {
                return Ok(candidate.id);
            }
        }
        let inventory = self.discover(&project, lang).await?;
        select_target_candidate(&inventory.candidates, target)?
            .map(|c| c.id)
            .ok_or_else(|| ClassifiedError::Validation(format!("target '{target}' not found")))
    }

    /// Draft the harness source for a candidate under an explicit
    /// [`AiPolicy`]: `Off` uses the heuristic template without a provider
    /// call, `Require` refuses to substitute the template when no provider is
    /// configured or the call fails, and `Auto` keeps the historical
    /// LLM-with-heuristic-fallback behavior. Build-context and durable
    /// analysis-input errors stop dispatch before any model call.
    ///
    /// `sanitizer` is the already-resolved build sanitizer: the draft's recorded
    /// build command must match the compile that follows. `persistent` selects
    /// the AFL++ persistent-mode flavor (the CLI's `--persistent`): the LLM
    /// draft embeds the canonical skeleton, and the heuristic fallback emits it.
    async fn draft_harness_source(
        &self,
        project: &Path,
        candidate: &TargetCandidate,
        engine: EngineKind,
        sanitizer: Sanitizer,
        persistent: bool,
        policy: AiPolicy,
    ) -> Result<String, ClassifiedError> {
        if policy == AiPolicy::Off || model_free(candidate, policy)? {
            return Ok(heuristic_draft(candidate, engine, sanitizer, persistent)?.source);
        }
        if let Some(pool) = self.provider_pool() {
            let provider = LlmProviderBridge::new(pool)
                .with_diagnostics(Arc::clone(&self.diagnostics), "harness_draft");
            let inputs = self.draft_inputs(project, candidate).await?;
            let drafted = hf_harness::generator::draft_analyzed(
                candidate,
                engine,
                &inputs.context(),
                sanitizer,
                persistent,
                Box::new(provider),
            )
            .await;
            match drafted {
                Ok(draft) => return Ok(draft.source),
                Err(e) if policy == AiPolicy::Require => {
                    return Err(ClassifiedError::Provider(format!(
                        "an AI harness was required but the model call failed: {e}"
                    )));
                }
                Err(e) => tracing::warn!(
                    "LLM harness draft for '{}' failed ({e}); using heuristic draft",
                    candidate.symbol
                ),
            }
        } else if policy == AiPolicy::Require {
            return Err(ClassifiedError::Provider(
                "an AI harness was required but no LLM provider is configured; \
                 configure one in providers.toml or set HF_PROVIDER_API_KEY"
                    .to_owned(),
            ));
        }
        Ok(heuristic_draft(candidate, engine, sanitizer, persistent)?.source)
    }

    /// Every model-visible input of one harness draft beyond the target
    /// itself. Both draft entry points (`harness_draft_with_policy` and the
    /// generate/fuzz path) gather them here, so a new prompt section reaches
    /// every draft and the two paths cannot drift apart (Engineering Protocol
    /// 2.18).
    ///
    /// # Errors
    /// Returns build-context and durable analysis-input errors; each stops
    /// dispatch before any model call.
    async fn draft_inputs(
        &self,
        project: &Path,
        candidate: &TargetCandidate,
    ) -> Result<DraftInputs, ClassifiedError> {
        // Related project context is empty when the project is not indexed,
        // which renders the un-augmented prompt.
        let related = crate::knowledge::harness_related_context(project, candidate);
        let build = project_build_context(self, project, candidate.language).await?;
        let examples = self.accepted_examples(project, candidate).await;
        #[cfg(feature = "clang-analysis")]
        let analysis = self.retained_clang_context(project, candidate).await?;
        #[cfg(not(feature = "clang-analysis"))]
        let analysis: Option<String> = None;
        let include_dirs = build
            .as_ref()
            .map_or(&[][..], |context| context.include_dirs.as_slice());
        let target_source = self
            .retained_target_source(project, candidate, include_dirs)
            .await?;
        Ok(DraftInputs {
            related,
            build,
            examples,
            analysis,
            target_source,
        })
    }

    /// Accepted examples for one draft: previously promoted harnesses of this
    /// project, same language as the candidate, newest first. Each is a
    /// persisted record (the `harnesses` row a human promotion approved), so
    /// the model-visible prompt section stays reconstructable from durable
    /// state (Engineering Protocol 2.13).
    ///
    /// Degrades to no examples: without a store, or on a store read failure,
    /// the draft prompt renders exactly as it did before this conditioning
    /// existed.
    async fn accepted_examples(
        &self,
        project: &Path,
        candidate: &TargetCandidate,
    ) -> Vec<hf_prompt::AcceptedExample> {
        let Some(store) = self.store() else {
            return Vec::new();
        };
        // Swallowed: a failed store read must not block drafting -- no
        // examples is the pre-existing base prompt, and nothing else reaches
        // this read.
        let Ok(promoted) = store
            .promoted_harnesses_for_project(&project_lookup_identity(project))
            .await
        else {
            return Vec::new();
        };
        promoted
            .into_iter()
            .filter(|row| row.harness.language == candidate.language)
            .take(MAX_ACCEPTED_EXAMPLES)
            .map(|row| hf_prompt::AcceptedExample {
                target_symbol: row.target_symbol,
                source: row.harness.source,
            })
            .collect()
    }

    /// Whether a model repair can run: the AI policy allows model calls and a
    /// provider is configured. Without both, no "Repairing" step is announced.
    fn model_repair_possible(&self, policy: AiPolicy) -> bool {
        policy != AiPolicy::Off && self.provider_pool().is_some()
    }

    /// One LLM repair pass over failing harness source under an explicit
    /// [`AiPolicy`].
    ///
    /// `None` when there is no provider configured to repair with, or the
    /// repair call itself failed; either makes the current failure terminal.
    /// `Off` returns `None` before any admission or dispatch (no repair
    /// attempt happens, so the failure the caller holds stands); `Require`
    /// turns a missing provider or a failed repair call into an `Err` instead
    /// of the skip. Shared by the lint gate and the compiler-failure path so
    /// both feed the model the same way.
    async fn repair_harness_source(
        &self,
        candidate: &TargetCandidate,
        engine: EngineKind,
        source: &str,
        diagnostics: &str,
        sanitizer: Sanitizer,
        policy: AiPolicy,
    ) -> Result<Option<String>, ClassifiedError> {
        if policy == AiPolicy::Off {
            return Ok(None);
        }
        self.admit_harness_build(&candidate.project_root, candidate.language)
            .await?;
        let Some(pool) = self.provider_pool() else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Provider(
                    "a model repair was required but no LLM provider is configured; \
                     configure one in providers.toml or set HF_PROVIDER_API_KEY"
                        .to_owned(),
                ));
            }
            return Ok(None);
        };
        let provider = LlmProviderBridge::new(pool)
            .with_diagnostics(Arc::clone(&self.diagnostics), "harness_repair");
        // The same evidence the draft had, retained again for this dispatch.
        let inputs = self
            .draft_inputs(&candidate.project_root, candidate)
            .await?;
        match hf_harness::repair(
            candidate,
            engine,
            source,
            diagnostics,
            &inputs.context(),
            sanitizer,
            Box::new(provider),
        )
        .await
        {
            Ok(draft) => Ok(Some(draft.source)),
            Err(error) if policy == AiPolicy::Require => Err(ClassifiedError::Provider(format!(
                "a model repair was required but the repair call failed: {error}"
            ))),
            Err(error) => {
                tracing::warn!("harness repair for '{}' failed: {error}", candidate.symbol);
                Ok(None)
            }
        }
    }

    /// Compile `initial_source` in the sandbox, and on a compile failure feed the
    /// diagnostics back to the LLM for up to `max_repairs` corrective passes.
    /// Shared by harness generation and coverage-guided refinement.
    ///
    /// # Errors
    /// Returns `ClassifiedError::Harness` if the harness still fails to build
    /// after `max_repairs` attempts, or an infrastructure error from the sandbox.
    #[cfg(any(test, feature = "harness-tournament"))]
    async fn compile_source_with_repair(
        &self,
        candidate: &TargetCandidate,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        workspace: &Path,
        initial_source: String,
        max_repairs: usize,
        policy: AiPolicy,
    ) -> Result<HarnessGenOutcome, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let _target_revision = self
            .acquire_target_revision(&candidate.project_root, target)
            .await?;
        // Tournament candidates share the configured build sanitizer; a
        // per-candidate choice would make their smoke evidence incomparable.
        let sanitizer = crate::config::resolve_build_sanitizer(None)
            .map_err(|error| fuzzing_policy_error(&error))?;
        self.compile_source_with_repair_locked(
            candidate,
            target,
            engine,
            lang,
            workspace,
            initial_source,
            max_repairs,
            sanitizer,
            // Tournament smoke compares candidates; none runs a CmpLog
            // companion, so tournament builds skip it.
            false,
            policy,
            HarnessBuildObserver::SILENT,
        )
        .await
    }

    /// Recreate the proposal workspace of `target` and stage its build inputs.
    /// A build there leaves the target's active revision, binary, and source
    /// in place. The caller holds the workspace and target leases.
    pub(super) async fn prepare_proposal_workspace_locked(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<PathBuf, ClassifiedError> {
        let proposal = super::workspace::refine_proposal_dir(project, target);
        prepare_refine_proposal_dir(project, &proposal)?;
        self.stage_generated_build_inputs_for_project(project, &proposal)
            .await?;
        Ok(proposal)
    }

    /// Bring the staged project sources and generated build inputs of the
    /// target workspace up to the project's current state, for a rebuild that
    /// is not a first compile.
    async fn restage_target_workspace(
        &self,
        project: &Path,
        workspace: &Path,
    ) -> Result<(), ClassifiedError> {
        copy_project_sources(project, workspace);
        self.stage_generated_build_inputs_for_project(project, workspace)
            .await
    }

    /// Compile a replacement while the caller holds workspace-operation followed
    /// by target-revision leases for the complete read/replace sequence.
    ///
    /// `cmplog` additionally compiles and records the AFL++ `CmpLog` companion
    /// binary of the same source.
    pub(super) async fn compile_source_with_repair_locked(
        &self,
        candidate: &TargetCandidate,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        workspace: &Path,
        initial_source: String,
        max_repairs: usize,
        sanitizer: Sanitizer,
        cmplog: bool,
        policy: AiPolicy,
        observer: HarnessBuildObserver<'_>,
    ) -> Result<HarnessGenOutcome, ClassifiedError> {
        self.compilation_store()?;
        self.admit_harness_build(&candidate.project_root, lang)
            .await?;
        let max_repairs = super::shipped_harness::repair_budget(candidate, max_repairs);
        let mut source = initial_source;
        let mut repairs_used = 0usize;
        let mut last_diagnostics = String::new();
        // Whether the diagnostics are lint findings rather than compiler output.
        let mut failed_on_lint = false;

        loop {
            let attempt = repairs_used + 1;
            (observer.on_step)(HarnessStep::Compiling { attempt });
            let mut lint = harness_source_lint(&source, lang, target);
            if super::shipped_harness::is_unchanged(candidate, &source) {
                lint = hf_harness::shipped_harness_findings(lint);
            }
            if hf_harness::has_blocking_finding(&lint) {
                // A lint error is a build failure the compiler would have
                // accepted. Route it into the same repair path, skipping the
                // container round-trip that would have produced a clean build
                // of an unusable harness.
                last_diagnostics = hf_harness::render_findings(&lint);
                failed_on_lint = true;
                observer.report_lines(&last_diagnostics);
                (observer.on_step)(HarnessStep::CompileFailed { attempt });
                // Check the budget before the provider call: a repair that
                // would be discarded is a model call for nothing.
                if repairs_used >= max_repairs {
                    break;
                }
                if self.model_repair_possible(policy) {
                    (observer.on_step)(HarnessStep::Repairing {
                        repair: repairs_used + 1,
                        max: max_repairs,
                    });
                }
                match self
                    .repair_harness_source(
                        candidate,
                        engine,
                        &source,
                        &last_diagnostics,
                        sanitizer,
                        policy,
                    )
                    .await?
                {
                    Some(repaired) => {
                        source = repaired;
                        repairs_used += 1;
                        continue;
                    }
                    None => break,
                }
            }
            // The build variant derives from the current source's structure
            // each round: a repair that adds or drops the persistent markers
            // gets the matching driver choice (Engineering Protocol 2.19).
            let mut build_cmd = hf_harness::build_command_for_source(
                engine,
                lang,
                &harness_binary_name(target),
                sanitizer,
                &source,
            )?;
            build_cmd.output = PathBuf::from(harness_binary_name(target));
            stage_go_fuzz_test_package(&candidate.project_root, workspace, &source)?;
            let captured = self
                .capture_harness_build_inputs(&candidate.project_root, lang, true)
                .await?;
            captured.stage_marker(workspace)?;
            captured.stage_link_units(workspace)?;
            build_cmd.extra_flags = captured.flags.clone();
            let harness = Harness {
                id: captured.record.harness_id,
                target_id: candidate.id,
                engine,
                source: source.clone(),
                language: lang,
                build_cmd,
                sanitizer,
                status: HarnessStatus::Draft,
                smoke_run: None,
                custom_mutator: None,
                cmplog: cmplog_companion_spec(
                    engine,
                    lang,
                    target,
                    sanitizer,
                    &captured.flags,
                    cmplog,
                    &source,
                )?,
            };
            let options = hf_core::runtime::SandboxOptions {
                image: Some(captured.record.sandbox_image_id.clone()),
                ..Default::default()
            };
            let compiled = match observer.on_line {
                Some(on_line) => {
                    hf_harness::try_compile_with_options_streaming(
                        harness,
                        self.runtime.as_ref(),
                        workspace,
                        &options,
                        on_line,
                    )
                    .await?
                }
                None => {
                    hf_harness::try_compile_with_options(
                        harness,
                        self.runtime.as_ref(),
                        workspace,
                        &options,
                    )
                    .await?
                }
            };
            match compiled {
                hf_harness::CompileResult::Ok(compiled) => {
                    self.compilation_store()?
                        .upsert_harness_with_build_inputs(&compiled, &captured.record)
                        .await
                        .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
                    write_current_harness_source(workspace, &compiled.source)?;
                    // Point `harness.active` at the freshly-compiled harness, as
                    // `harness_compile` does. Without this, a repair/refine that
                    // rewrites the source leaves the marker on the previous id, so
                    // `active_harness` later reads a stale id whose source no
                    // longer matches and hard-errors ("compile it again") even
                    // though the refined harness built cleanly.
                    write_current_harness_id(workspace, compiled.id)?;
                    let binary_name = compiled
                        .build_cmd
                        .output
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or(target)
                        .to_string();
                    return Ok(HarnessGenOutcome {
                        status: compiled.status,
                        binary_name,
                        workspace: workspace.to_path_buf(),
                        harness_id: compiled.id,
                        repairs_used,
                        lint,
                        source: compiled.source,
                    });
                }
                hf_harness::CompileResult::Failed(failure) => {
                    last_diagnostics = failure.diagnostics();
                    failed_on_lint = false;
                    (observer.on_step)(HarnessStep::CompileFailed { attempt });
                    // The project's own code does not compile: no harness
                    // edit fixes that, so no repair is spent on it.
                    if let Some(error) = hf_harness::generator::project_build_failure(
                        &last_diagnostics,
                        lang.harness_filename(),
                    )
                    .or_else(|| go_module_failure(&last_diagnostics, lang))
                    {
                        let link_failure = error.contains("undefined reference to")
                            || error.contains("multiple definition of");
                        return Err(ClassifiedError::Harness(if link_failure {
                            link_failure_message(target, &error)
                        } else {
                            project_compile_failure(target, &error, lang)
                        }));
                    }
                    if repairs_used >= max_repairs {
                        break;
                    }
                    if self.model_repair_possible(policy) {
                        (observer.on_step)(HarnessStep::Repairing {
                            repair: repairs_used + 1,
                            max: max_repairs,
                        });
                    }
                    match self
                        .repair_harness_source(
                            candidate,
                            engine,
                            &source,
                            &last_diagnostics,
                            sanitizer,
                            policy,
                        )
                        .await?
                    {
                        Some(repaired) => {
                            source = repaired;
                            repairs_used += 1;
                        }
                        None => {
                            break;
                        }
                    }
                }
            }
        }

        let diag: String = last_diagnostics.chars().take(600).collect();
        if super::shipped_harness::is_native(candidate) {
            return Err(ClassifiedError::Harness(shipped_harness_failure(
                &candidate.relative_file(),
                &diag,
                failed_on_lint,
            )));
        }
        Err(ClassifiedError::Harness(build_failure_reason(
            target,
            repairs_used,
            &diag,
        )))
    }

    /// Generated harnesses that need human review or promotion.
    pub async fn harness_review_queue(
        &self,
        project: Option<&Path>,
        target: Option<&str>,
    ) -> Result<Vec<crate::workbench::HarnessReviewItem>, ClassifiedError> {
        crate::workbench::harness_review_queue(self.store.as_deref(), project, target).await
    }

    /// Read qualification evidence for the revision currently active in the
    /// target's workspace, whatever engine it was built for. `None` when the
    /// target has no harness there yet: the state of every target before its
    /// first compile.
    ///
    /// The caller compares the item's engine with the one it has selected. A
    /// lookup by selected engine answered "wrong engine" as an error, so a
    /// page showing libFuzzer could not tell the operator that the target's
    /// approved harness was an AFL++ one.
    ///
    /// # Errors
    /// Rejects inconsistent active revisions instead of substituting history.
    pub async fn harness_active_review(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Option<crate::HarnessReviewItem>, ClassifiedError> {
        let project = canonical_project_root(project)?;
        let project = project.as_path();
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let Some(engine) = self.active_harness_engine(project, target).await? else {
            return Ok(None);
        };
        let active = self.active_harness_locked(project, target, engine).await?;
        let project_harness = review_facts(&active, target, Some(project)).await?.runs;
        self.harness_review_queue(Some(project), Some(target))
            .await?
            .into_iter()
            .find(|item| item.harness_id == active.id.to_string())
            .map(|item| crate::HarnessReviewItem {
                source: Some(active.source.clone()),
                project_harness,
                ..item
            })
            .ok_or_else(|| {
                ClassifiedError::Storage(format!(
                    "active harness {} has no retained review item",
                    active.id
                ))
            })
            .map(Some)
    }

    /// The engine the harness active in the target's workspace was built for:
    /// that of the recorded revision, or for a workspace written before
    /// revisions were recorded, that of the persisted harness with the same
    /// source. `None` when the workspace holds no harness or no record of it.
    async fn active_harness_engine(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Option<EngineKind>, ClassifiedError> {
        let workspace = workspace_dir(project, target);
        let (Some(source), Some(store)) =
            (read_current_harness_source(&workspace), self.store.as_ref())
        else {
            return Ok(None);
        };
        let storage = |error: hf_storage::StorageError| ClassifiedError::Storage(error.to_string());
        if let Some(id) = super::read_current_harness_id(&workspace) {
            let recorded = store.get_harness(id).await.map_err(storage)?;
            return Ok(recorded.map(|harness| harness.engine));
        }
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        let persisted = store.list_harnesses(target_id).await.map_err(storage)?;
        Ok(persisted
            .into_iter()
            .filter(|harness| harness.source == source)
            .max_by_key(|harness| harness.status == HarnessStatus::Promoted)
            .map(|harness| harness.engine))
    }

    /// Draft a harness for a target using the LLM provider pool.
    ///
    /// Falls back to a heuristic template when no provider is configured so
    /// the GUI still produces a draft without an API key.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the LLM call fails or the target is not
    /// found.
    pub async fn harness_draft(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
    ) -> Result<HarnessDraft, ClassifiedError> {
        self.harness_draft_with_policy(project, target, engine, lang, AiPolicy::Auto, None, false)
            .await
    }

    /// Draft a harness under an explicit [`AiPolicy`].
    ///
    /// The generator is an operator decision, not an accident of whether a key
    /// happens to be exported: the model and the template produce materially
    /// different harnesses, so a caller can demand one, refuse the other, or
    /// accept either. The draft records which one answered
    /// ([`HarnessDraft::generator`]). `sanitizer` is the per-build request (the
    /// CLI's `--sanitizer`); `None` applies the configured
    /// `fuzzing.default_sanitizer`, and the resolved value shapes the draft's
    /// recorded build command.
    ///
    /// # Errors
    /// Returns a validation error for an engine/language that cannot carry a
    /// generated harness, a sanitizer outside the selectable set, or a
    /// persistent-mode request (`--persistent`) for a non-AFL++ engine or
    /// non-C/C++ target, and -- under [`AiPolicy::Require`] -- a provider error
    /// when no provider is configured or the model call fails, rather than
    /// substituting a template harness the caller said it did not want.
    pub async fn harness_draft_with_policy(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        policy: AiPolicy,
        sanitizer: Option<Sanitizer>,
        persistent: bool,
    ) -> Result<HarnessDraft, ClassifiedError> {
        require_fuzzing_harness_engine(engine, lang)?;
        if persistent {
            // Reject an unbuildable flavor before any drafting spends a model
            // call on it (Engineering Protocol 2.16).
            hf_harness::persistent::require_persistent_support(engine, lang)?;
        }
        self.admit_harness_build(project, lang).await?;
        self.authorize_recorded(Action::DraftHarness, "harness_draft", Some(project))
            .await?;
        let sanitizer = crate::config::resolve_build_sanitizer(sanitizer)
            .map_err(|error| fuzzing_policy_error(&error))?;
        // The toolchain/language check runs before any drafting: an
        // unsupported combination (e.g. Rust with UBSan) must not spend an
        // LLM call on a harness that cannot build.
        let _ = hf_harness::build_command(engine, lang, "sanitizer-check", sanitizer)?;
        let inv = self.discover(project, lang).await?;
        let candidate = select_target_candidate(&inv.candidates, target)?
            .ok_or_else(|| ClassifiedError::Validation(format!("target '{target}' not found")))?
            .clone();

        if policy == AiPolicy::Off || model_free(&candidate, policy)? {
            return heuristic_draft(&candidate, engine, sanitizer, persistent);
        }
        let Some(pool) = self.provider_pool() else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Provider(
                    "an AI harness was required but no LLM provider is configured; \
                     configure one in providers.toml or set HF_PROVIDER_API_KEY, or pass the heuristic generator instead"
                        .to_owned(),
                ));
            }
            // No LLM configured: generate a heuristic draft so the GUI still
            // produces something useful.
            return heuristic_draft(&candidate, engine, sanitizer, persistent);
        };
        {
            let provider = LlmProviderBridge::new(pool)
                .with_diagnostics(Arc::clone(&self.diagnostics), "harness_draft");
            let inputs = self.draft_inputs(project, &candidate).await?;
            let drafted = hf_harness::generator::draft_analyzed(
                &candidate,
                engine,
                &inputs.context(),
                sanitizer,
                persistent,
                Box::new(provider),
            )
            .await;
            match drafted {
                Ok(draft) => Ok(draft),
                // The LLM is configured but the call failed (provider down,
                // auth, bad model, network). Under `Auto` degrade to the
                // heuristic draft so the pipeline still produces a usable
                // harness; under `Require` the caller said a template is not an
                // acceptable substitute, so the failure surfaces instead of
                // being quietly answered by a different generator.
                Err(e) if policy == AiPolicy::Require => Err(ClassifiedError::Provider(format!(
                    "an AI harness was required but the model call failed: {e}"
                ))),
                Err(e) => {
                    tracing::warn!(
                        "LLM harness draft for '{target}' failed ({e}); \
                         falling back to heuristic draft"
                    );
                    heuristic_draft(&candidate, engine, sanitizer, persistent)
                }
            }
        }
    }

    /// Compile a harness in the sandbox via `hf-runtime`.
    ///
    /// `sanitizer` is the per-build request (the CLI's `--sanitizer`); `None`
    /// applies the configured `fuzzing.default_sanitizer`. The resolved value
    /// is baked into the build command and recorded on the harness revision;
    /// runs then record the harness's sanitizer as their own identity.
    ///
    /// `cmplog` (the CLI's `--cmplog`) additionally compiles the AFL++ `CmpLog`
    /// companion binary of the same source and records it on the revision; a
    /// later `--cmplog` run requires exactly that record.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the build command fails, or a validation
    /// error for a sanitizer the selectable set or the toolchain rejects, or a
    /// `CmpLog` request for an engine/language without a companion path.
    pub async fn harness_compile(
        &self,
        source: String,
        project: &Path,
        engine: EngineKind,
        target: &str,
        lang: TargetLanguage,
        sanitizer: Option<Sanitizer>,
        cmplog: bool,
    ) -> Result<CompileOutcome, ClassifiedError> {
        self.harness_compile_with_expected(
            source, project, engine, target, lang, sanitizer, cmplog, None,
        )
        .await
    }

    pub(super) async fn harness_compile_with_expected(
        &self,
        source: String,
        project: &Path,
        engine: EngineKind,
        target: &str,
        lang: TargetLanguage,
        sanitizer: Option<Sanitizer>,
        cmplog: bool,
        expected_harness_id: Option<Uuid>,
    ) -> Result<CompileOutcome, ClassifiedError> {
        self.compilation_store()?;
        require_fuzzing_harness_engine(engine, lang)?;
        self.admit_harness_build(project, lang).await?;
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        if let Some(expected) = expected_harness_id {
            let active = self.active_harness_locked(project, target, engine).await?;
            require_expected_harness_id(&active, Some(expected))?;
        }
        self.authorize_recorded(Action::CompileHarness, "harness_compile", Some(project))
            .await?;
        let sanitizer = crate::config::resolve_build_sanitizer(sanitizer)
            .map_err(|error| fuzzing_policy_error(&error))?;
        // Cheapest check first: a harness that terminates the process, spawns a
        // shell, or opens a socket is rejected before a container starts.
        let mut lint = harness_source_lint(&source, lang, target);
        if hf_harness::has_blocking_finding(&lint) {
            // Only the project's own bytes are exempt: an edited copy is linted
            // like any other harness.
            let inventory = hf_discovery::discover(project, lang).await?;
            let shipped = select_target_candidate(&inventory.candidates, target)?
                .is_some_and(|c| super::shipped_harness::is_unchanged(c, &source));
            if shipped {
                lint = hf_harness::shipped_harness_findings(lint);
            }
        }
        if hf_harness::has_blocking_finding(&lint) {
            return Err(ClassifiedError::Harness(format!(
                "harness lint failed:\n{}",
                hf_harness::render_findings(&lint)
            )));
        }
        // An AFL++ persistent-mode source (it owns `main` and the forkserver
        // loop) builds only for AFL++: reject a mismatched engine before any
        // staging or sandbox work (the compile operation itself also refuses
        // it; this is the earlier, clearer error).
        if hf_harness::persistent::is_persistent_source(&source) {
            hf_harness::persistent::require_persistent_support(engine, lang)?;
        }
        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, target);
        std::fs::create_dir_all(&workspace)
            .map_err(|e| ClassifiedError::Internal(format!("mkdir: {e}")))?;
        copy_project_sources(project, &workspace);
        self.stage_generated_build_inputs_for_project(project, &workspace)
            .await?;

        // The build variant derives from the source's structure: a persistent
        // harness links no libFuzzer driver, whatever caller supplied it.
        let mut build_cmd = hf_harness::build_command_for_source(
            engine,
            lang,
            &harness_binary_name(target),
            sanitizer,
            &source,
        )?;
        let target_id = self.resolve_target_id(project, target, lang).await?;
        stage_go_fuzz_test_package(project, &workspace, &source)?;
        let captured = self
            .capture_harness_build_inputs(project, lang, true)
            .await?;
        captured.stage_marker(&workspace)?;
        captured.stage_link_units(&workspace)?;
        build_cmd.extra_flags = captured.flags.clone();
        let harness = Harness {
            id: captured.record.harness_id,
            target_id,
            engine,
            source: source.clone(),
            language: lang,
            build_cmd,
            sanitizer,
            status: HarnessStatus::Draft,
            smoke_run: None,
            custom_mutator: None,
            cmplog: cmplog_companion_spec(
                engine,
                lang,
                target,
                sanitizer,
                &captured.flags,
                cmplog,
                &source,
            )?,
        };
        let options = hf_core::runtime::SandboxOptions {
            image: Some(captured.record.sandbox_image_id.clone()),
            ..Default::default()
        };
        let compiled =
            hf_harness::compile_with_options(harness, self.runtime.as_ref(), &workspace, &options)
                .await?;
        self.compilation_store()?
            .upsert_harness_with_build_inputs(&compiled, &captured.record)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        write_current_harness_source(&workspace, &compiled.source)?;
        write_current_harness_id(&workspace, compiled.id)?;
        Ok(CompileOutcome {
            harness_id: compiled.id,
            status: compiled.status,
            binary_name: compiled
                .build_cmd
                .output
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(target)
                .to_string(),
            workspace,
            lint,
        })
    }

    /// Generate a harness end to end with automatic repair: draft -> compile,
    /// and on a compile failure feed the diagnostics back to the LLM for up to
    /// `max_repairs` corrective passes before giving up.
    ///
    /// This is the recommended entry point over calling `harness_draft` +
    /// `harness_compile` separately: a large fraction of first-draft harnesses
    /// fail to compile, and abandoning the target on the first failure wastes a
    /// discovered, potentially high-value target. Repair recovers many of them.
    ///
    /// `sanitizer` is the per-build request (the CLI's `--sanitizer`); `None`
    /// applies the configured `fuzzing.default_sanitizer`. `cmplog` (the CLI's
    /// `--cmplog`) additionally compiles the AFL++ `CmpLog` companion binary.
    /// `persistent` (the CLI's `--persistent`) drafts an AFL++ persistent-mode
    /// harness (custom `main`, `__AFL_INIT` + `__AFL_LOOP`, per-iteration
    /// reset) instead of the stock driver shape.
    ///
    /// `policy` governs both model uses of the operation -- the draft and any
    /// compile-failure repair -- with the semantics of [`AiPolicy`].
    ///
    /// # Errors
    /// Returns `ClassifiedError::Validation` if the target is unknown or the
    /// sanitizer is not selectable, `ClassifiedError::Harness` if the harness
    /// still fails to build after `max_repairs` attempts, or an infrastructure
    /// error from the sandbox.
    pub async fn harness_generate(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        max_repairs: usize,
        sanitizer: Option<Sanitizer>,
        cmplog: bool,
        persistent: bool,
        policy: AiPolicy,
    ) -> Result<HarnessGenOutcome, ClassifiedError> {
        self.harness_generate_observed(
            project,
            target,
            engine,
            lang,
            max_repairs,
            sanitizer,
            cmplog,
            persistent,
            policy,
            HarnessBuildObserver::SILENT,
        )
        .await
    }

    /// [`harness_generate`](Self::harness_generate), reporting each step
    /// (drafting, every compile attempt, failures, repairs) and the compiler's
    /// output lines to `observer` as they happen.
    pub async fn harness_generate_observed(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        max_repairs: usize,
        sanitizer: Option<Sanitizer>,
        cmplog: bool,
        persistent: bool,
        policy: AiPolicy,
        observer: HarnessBuildObserver<'_>,
    ) -> Result<HarnessGenOutcome, ClassifiedError> {
        self.compilation_store()?;
        require_fuzzing_harness_engine(engine, lang)?;
        self.admit_harness_build(project, lang).await?;
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CompileHarness, "harness_generate", Some(project))
            .await?;
        let sanitizer = crate::config::resolve_build_sanitizer(sanitizer)
            .map_err(|error| fuzzing_policy_error(&error))?;
        // The toolchain/language check runs before any drafting: an
        // unsupported combination (e.g. Rust with UBSan) must not spend an
        // LLM call on a harness that cannot build.
        let _ = hf_harness::build_command(engine, lang, "sanitizer-check", sanitizer)?;
        // Same for a requested CmpLog companion: a non-AFL++ engine fails here,
        // before any drafting.
        if cmplog {
            let _ = hf_harness::cmplog_build_command(engine, lang, "cmplog-check", sanitizer)?;
        }
        // And for a requested persistent-mode flavor: a non-AFL++ engine or
        // non-C/C++ target fails here, before any drafting.
        if persistent {
            hf_harness::persistent::require_persistent_support(engine, lang)?;
        }
        let inv = self.discover(project, lang).await?;
        let candidate = select_target_candidate(&inv.candidates, target)?
            .ok_or_else(|| ClassifiedError::Validation(format!("target '{target}' not found")))?
            .clone();
        let _target_revision = self
            .acquire_target_revision(&candidate.project_root, target)
            .await?;

        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, target);
        std::fs::create_dir_all(&workspace)
            .map_err(|e| ClassifiedError::Internal(format!("mkdir: {e}")))?;
        copy_project_sources(project, &workspace);
        self.stage_generated_build_inputs_for_project(project, &workspace)
            .await?;

        (observer.on_step)(HarnessStep::Drafting);
        let source = self
            .draft_harness_source(project, &candidate, engine, sanitizer, persistent, policy)
            .await?;
        self.compile_source_with_repair_locked(
            &candidate,
            target,
            engine,
            lang,
            &workspace,
            source,
            max_repairs,
            sanitizer,
            cmplog,
            policy,
            observer,
        )
        .await
    }

    /// Coverage-guided harness refinement: when coverage has stagnated, ask the
    /// LLM to reshape the current harness so the fuzzer reaches the target's
    /// still-uncovered reachable functions, then compile the result (with the
    /// same auto-repair loop as generation).
    ///
    /// Recomputes coverage to determine which reachable functions are still
    /// uncovered, so the model gets a concrete goal rather than "improve this".
    ///
    /// # Errors
    /// Returns `ClassifiedError::Validation` if the target is unknown or has no
    /// current harness, `ClassifiedError::Provider` if no LLM is configured, or
    /// an error from the refine/compile steps. Under [`AiPolicy::Off`] the
    /// operation itself refuses: refinement has no no-model path.
    pub async fn harness_refine(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        max_repairs: usize,
        policy: AiPolicy,
    ) -> Result<HarnessGenOutcome, ClassifiedError> {
        self.refine_into(
            project,
            target,
            engine,
            lang,
            max_repairs,
            RefineDestination::TargetWorkspace,
            policy,
        )
        .await
    }

    /// Coverage-guided refinement compiled as a *proposal*: the same refined
    /// source as [`Self::harness_refine`], built in
    /// `<project workspace>/.refine-proposals/<target>` so the target's active
    /// (possibly promoted) revision, binary and source stay in place. The
    /// proposal is persisted as a `Compiled` revision; a human adopts it with
    /// [`Self::harness_adopt_revision`].
    ///
    /// # Errors
    /// The same as [`Self::harness_refine`].
    pub async fn harness_refine_proposal(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        max_repairs: usize,
        policy: AiPolicy,
    ) -> Result<HarnessGenOutcome, ClassifiedError> {
        self.refine_into(
            project,
            target,
            engine,
            lang,
            max_repairs,
            RefineDestination::Proposal,
            policy,
        )
        .await
    }

    /// Recompile a stored revision's exact source as the new active revision
    /// of `target`, keeping its sanitizer and `CmpLog` setup. This is how a
    /// refine proposal (or any other retained revision of the same target,
    /// engine and language) is taken into the target workspace. The result is
    /// a new `Compiled` revision that needs the normal review, smoke
    /// qualification and human promotion; adoption never carries approval.
    ///
    /// # Errors
    /// Returns a validation error for an unknown revision, one of another
    /// target, engine or language, or one that never compiled, and compile
    /// errors from the rebuild.
    pub async fn harness_adopt_revision(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        harness_id: Uuid,
    ) -> Result<CompileOutcome, ClassifiedError> {
        let revision = self
            .compilation_store()?
            .get_harness(harness_id)
            .await?
            .ok_or_else(|| {
                ClassifiedError::Validation(format!("harness revision {harness_id} not found"))
            })?;
        if revision.engine != engine || revision.language != lang {
            return Err(ClassifiedError::Validation(format!(
                "harness revision {harness_id} is a {} {:?} harness, not {} {lang:?}",
                revision.engine.as_str(),
                revision.language,
                engine.as_str()
            )));
        }
        if !matches!(
            revision.status,
            HarnessStatus::Compiled | HarnessStatus::SmokePassed | HarnessStatus::Promoted
        ) {
            return Err(ClassifiedError::Validation(format!(
                "harness revision {harness_id} never compiled (status {:?})",
                revision.status
            )));
        }
        let target_id = self.resolve_target_id(project, target, lang).await?;
        if revision.target_id != target_id {
            return Err(ClassifiedError::Validation(format!(
                "harness revision {harness_id} belongs to another target than '{target}'"
            )));
        }
        self.harness_compile(
            revision.source,
            project,
            engine,
            target,
            lang,
            Some(revision.sanitizer),
            revision.cmplog.is_some(),
        )
        .await
    }

    /// Shared body of [`Self::harness_refine`] and
    /// [`Self::harness_refine_proposal`]: draft the refined source from the
    /// active revision and the uncovered frontier, then compile it into
    /// `destination`. Refinement is model-only, so [`AiPolicy::Off`] is
    /// refused here, in the operation (Engineering Protocol 2.19), before any
    /// discovery or compile work; `Auto` and `Require` keep the model-only
    /// behavior (a missing provider or failed call is the error it always
    /// was), and the policy also governs the compile-failure repair loop.
    async fn refine_into(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        max_repairs: usize,
        destination: RefineDestination,
        policy: AiPolicy,
    ) -> Result<HarnessGenOutcome, ClassifiedError> {
        if policy == AiPolicy::Off {
            return Err(ClassifiedError::Validation(
                "coverage-guided refinement is model-only: there is no no-model \
                 refinement path, so an ai policy of `off` cannot run it"
                    .to_owned(),
            ));
        }
        if let Some(name) = fixed_template_language(lang) {
            // An engine that does not run the language is the more specific
            // refusal ("Go harnesses are not supported by ...").
            require_fuzzing_harness_engine(engine, lang)?;
            return Err(ClassifiedError::Validation(format!(
                "coverage-guided refinement rewrites C, C++ and Rust harnesses; a {name} harness \
                 is the fixed template generated from the target's signature, which no model \
                 edit may change, and no coverage build measures it"
            )));
        }
        self.compilation_store()?;
        require_fuzzing_harness_engine(engine, lang)?;
        self.admit_harness_build(project, lang).await?;
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CompileHarness, "harness_refine", Some(project))
            .await?;
        let inv = self.discover(project, lang).await?;
        let candidate = select_target_candidate(&inv.candidates, target)?
            .ok_or_else(|| ClassifiedError::Validation(format!("target '{target}' not found")))?
            .clone();
        let _target_revision = self
            .acquire_target_revision(&candidate.project_root, target)
            .await?;

        let workspace = workspace_dir(project, target);
        let current_source = read_current_harness_source(&workspace).ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "no current harness for '{target}' to refine; generate one first"
            ))
        })?;
        // Refinement reshapes the source of the SAME harness identity: the
        // rebuild must keep the active revision's sanitizer, or the
        // before/after coverage comparison measures a different build instead
        // of the refined source.
        let active = self.active_harness_locked(project, target, engine).await?;
        let active_sanitizer = active.sanitizer;
        // The CmpLog companion follows the same identity rule: a revision
        // built with one keeps it (rebuilt from the refined source), and a
        // revision without one does not gain it -- `--cmplog` is a fresh-build
        // decision.
        let active_cmplog = active.cmplog.is_some();

        // Prefer the dynamic llvm-cov frontier (uncovered code with file:line
        // locations) so the refine prompt points the LLM at concrete gaps. Fall
        // back to the static reachable-minus-covered names when no source
        // coverage frontier is available (non-C targets, tooling missing) --
        // both accessors early-return without running the pipeline for a
        // non-C target, so the fallback costs nothing extra.
        let frontier = self.coverage_uncovered_locked(project, target).await;
        let uncovered: Vec<String> = if frontier.is_empty() {
            let covered: std::collections::HashSet<String> = self
                .coverage_functions_locked(project, target)
                .await
                .into_iter()
                .collect();
            candidate
                .reachable_functions
                .iter()
                .filter(|f| !covered.contains(*f))
                .cloned()
                .collect()
        } else {
            frontier_refine_lines(&candidate.reachable_functions, &frontier)
        };

        let pool = self.provider_pool().ok_or_else(|| {
            ClassifiedError::Provider("no LLM provider configured for refinement".to_owned())
        })?;
        let provider = LlmProviderBridge::new(pool)
            .with_diagnostics(Arc::clone(&self.diagnostics), "harness_refine");
        let inputs = self.draft_inputs(project, &candidate).await?;
        let refined = hf_harness::refine(
            &candidate,
            engine,
            &current_source,
            &uncovered,
            &inputs.context(),
            active_sanitizer,
            Box::new(provider),
        )
        .await?;

        let build_workspace = match destination {
            RefineDestination::TargetWorkspace => {
                self.restage_target_workspace(project, &workspace).await?;
                workspace
            }
            RefineDestination::Proposal => {
                self.prepare_proposal_workspace_locked(project, target)
                    .await?
            }
        };
        self.compile_source_with_repair_locked(
            &candidate,
            target,
            engine,
            lang,
            &build_workspace,
            refined.source,
            max_repairs,
            active_sanitizer,
            active_cmplog,
            policy,
            HarnessBuildObserver::SILENT,
        )
        .await
    }

    /// Smoke-qualify the active harness, repairing it from the engine output
    /// when the smoke run shows a harness-source defect.
    ///
    /// A failure that [`hf_harness::repairable_smoke_failure`] accepts (no
    /// fuzzer activity, or a hung run) is fed to one LLM repair, the result is
    /// compiled as a new revision through the compile-repair loop, and that
    /// revision is smoke-qualified again from the start: a new independent
    /// review and a new human `RunHarness` approval. At most `max_repairs`
    /// smoke repairs run; `on_repair(attempt, diagnostics)` is called before
    /// each. Every other outcome, including a crash (a finding to triage) and a
    /// rejected review, returns unchanged.
    ///
    /// `policy` governs the repair: `Off` makes no repair attempt (the smoke
    /// outcome stands), `Require` turns a missing provider or a failed repair
    /// call into an `Err`, and `Auto` repairs whenever a provider answers.
    ///
    /// # Errors
    /// Returns the last smoke error when the budget is spent or the failure is
    /// not repairable, and repair or compile errors from a repair round.
    pub async fn harness_smoke_with_repair(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        bypass: HarnessReviewBypass,
        max_repairs: usize,
        on_repair: &(dyn Fn(usize, &str) + Send + Sync),
        policy: AiPolicy,
    ) -> Result<super::QualifiedSmoke, ClassifiedError> {
        let mut smoke_repairs = 0usize;
        loop {
            let error = match self
                .harness_smoke_with_review_bypass(project, target, engine, lang, bypass)
                .await
            {
                Ok(smoke) => {
                    return Ok(super::QualifiedSmoke {
                        smoke,
                        smoke_repairs,
                    })
                }
                Err(error) => error,
            };
            let Some(diagnostics) = hf_harness::repairable_smoke_failure(&error) else {
                return Err(error);
            };
            if policy == AiPolicy::Off {
                // Off makes no repair attempt at all, so the smoke outcome
                // itself is the result.
                return Err(error);
            }
            if smoke_repairs >= max_repairs {
                return Err(error);
            }
            smoke_repairs += 1;
            on_repair(smoke_repairs, &diagnostics);
            self.harness_repair_after_smoke(
                project,
                target,
                engine,
                lang,
                &diagnostics,
                max_repairs,
                policy,
            )
            .await?;
        }
    }

    /// Rewrite the active harness from a failed smoke run's diagnostics and
    /// compile the result as a new active revision (through the same
    /// compile-repair loop as generation, with up to `max_repairs` compile
    /// repairs). The active revision's sanitizer and `CmpLog` setup are kept.
    ///
    /// # Errors
    /// Returns a validation error for an unknown target, a harness error when
    /// no provider can repair, and compile errors from the rebuilt source.
    pub async fn harness_repair_after_smoke(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        smoke_diagnostics: &str,
        max_repairs: usize,
        policy: AiPolicy,
    ) -> Result<HarnessGenOutcome, ClassifiedError> {
        self.compilation_store()?;
        require_fuzzing_harness_engine(engine, lang)?;
        self.admit_harness_build(project, lang).await?;
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(
            Action::CompileHarness,
            "harness_smoke_repair",
            Some(project),
        )
        .await?;
        let inv = self.discover(project, lang).await?;
        let candidate = select_target_candidate(&inv.candidates, target)?
            .ok_or_else(|| ClassifiedError::Validation(format!("target '{target}' not found")))?
            .clone();
        let _target_revision = self
            .acquire_target_revision(&candidate.project_root, target)
            .await?;
        let workspace = workspace_dir(project, target);
        let active = self.active_harness_locked(project, target, engine).await?;
        self.restage_target_workspace(project, &workspace).await?;
        let diagnostics =
            format!("The harness compiled, but its smoke run failed:\n{smoke_diagnostics}");
        let Some(repaired) = self
            .repair_harness_source(
                &candidate,
                engine,
                &active.source,
                &diagnostics,
                active.sanitizer,
                policy,
            )
            .await?
        else {
            return Err(ClassifiedError::Harness(format!(
                "the smoke failure of '{target}' could not be repaired (no LLM provider, the \
                 repair call failed, or the ai policy disabled repair): {smoke_diagnostics}"
            )));
        };
        self.compile_source_with_repair_locked(
            &candidate,
            target,
            engine,
            lang,
            &workspace,
            repaired,
            max_repairs,
            active.sanitizer,
            active.cmplog.is_some(),
            policy,
            HarnessBuildObserver::SILENT,
        )
        .await
    }

    /// Run a short smoke fuzz (60 seconds, clamped to the configured campaign
    /// ceiling) on the active, persisted harness revision and durably record
    /// its qualification evidence.
    ///
    /// The independent LLM pre-execution review is mandatory here; the
    /// deployment's `harness.allow_unreviewed_smoke` may still permit the
    /// audited bypass. Use [`Self::harness_smoke_with_review_bypass`] for a
    /// per-invocation opt-in.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the binary is missing or the smoke run
    /// finds zero execs/sec.
    pub async fn harness_smoke(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
    ) -> Result<crate::verification::SmokeOutcome, ClassifiedError> {
        self.harness_smoke_with_review_bypass(
            project,
            target,
            engine,
            lang,
            HarnessReviewBypass::NotRequested,
        )
        .await
    }

    /// Smoke-qualify with an explicit per-invocation LLM-review opt-in.
    ///
    /// `HarnessReviewBypass::Requested` (the CLI's `--no-llm-review`) permits
    /// one run without the independent review even when the deployment config
    /// denies it; the bypass is persisted as a marked review record and a
    /// policy audit row, and the human promotion gate is unchanged. With no
    /// opt-in anywhere the behavior is exactly [`Self::harness_smoke`].
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the binary is missing or the smoke run
    /// finds zero execs/sec.
    pub async fn harness_smoke_with_review_bypass(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        bypass: HarnessReviewBypass,
    ) -> Result<crate::verification::SmokeOutcome, ClassifiedError> {
        let harness = self.active_harness(project, target, engine).await?;
        self.harness_smoke_exact(project, target, engine, lang, harness.id, bypass)
            .await
    }

    pub(crate) async fn harness_smoke_exact(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        expected_harness_id: Uuid,
        bypass: HarnessReviewBypass,
    ) -> Result<crate::verification::SmokeOutcome, ClassifiedError> {
        let review = self
            .harness_review_exact(project, target, engine, lang, expected_harness_id, bypass)
            .await?;
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let _target_revision = self
            .acquire_target_revision(project_root.as_path(), target)
            .await?;
        let mut smoke_run_id = None;
        self.harness_smoke_locked(
            project_root.as_path(),
            target,
            engine,
            lang,
            expected_harness_id,
            review,
            &mut smoke_run_id,
        )
        .await
    }

    #[cfg(feature = "harness-work-order")]
    pub(crate) async fn harness_smoke_exact_detailed(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        expected_harness_id: Uuid,
        bypass: HarnessReviewBypass,
    ) -> Result<crate::verification::SmokeOutcome, HarnessSmokeFailure> {
        let review = self
            .harness_review_exact_detailed(
                project,
                target,
                engine,
                lang,
                expected_harness_id,
                bypass,
            )
            .await
            .map_err(|failure| HarnessSmokeFailure {
                error: failure.error,
                smoke_run_id: None,
            })?;
        let failure = |error| HarnessSmokeFailure {
            error,
            smoke_run_id: None,
        };
        let _workspace_operation = self.acquire_workspace_operation().await.map_err(failure)?;
        let project_root = canonical_project_root(project).map_err(failure)?;
        let _target_revision = self
            .acquire_target_revision(project_root.as_path(), target)
            .await
            .map_err(failure)?;
        let mut smoke_run_id = None;
        self.harness_smoke_locked(
            project_root.as_path(),
            target,
            engine,
            lang,
            expected_harness_id,
            review,
            &mut smoke_run_id,
        )
        .await
        .map_err(|error| HarnessSmokeFailure {
            error,
            smoke_run_id,
        })
    }

    async fn harness_smoke_locked(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
        expected_harness_id: Uuid,
        review: HarnessReviewOutcome,
        smoke_run_id: &mut Option<Uuid>,
    ) -> Result<crate::verification::SmokeOutcome, ClassifiedError> {
        let resolved = resolve_internal_run(engine, SMOKE_FUZZ_SECS)?;
        if !engine.supports_language(lang) {
            return Err(ClassifiedError::Validation(format!(
                "fuzzing engine '{}' does not support {lang:?} harnesses",
                engine.as_str()
            )));
        }
        let workspace = workspace_dir(project, target);
        let harness = self.active_harness_locked(project, target, engine).await?;
        require_expected_harness_id(&harness, Some(expected_harness_id))?;
        if harness.language != lang {
            return Err(ClassifiedError::Validation(format!(
                "active harness language is {:?}, not {lang:?}",
                harness.language
            )));
        }
        if !matches!(
            harness.status,
            HarnessStatus::Compiled | HarnessStatus::SmokePassed | HarnessStatus::Promoted
        ) {
            return Err(ClassifiedError::Validation(format!(
                "only a compiled harness can be smoke-qualified; active status is {:?}",
                harness.status
            )));
        }
        self.verify_harness_build_inputs(project, &harness, true)
            .await?;
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(
                "harness qualification requires the persistent service store".to_owned(),
            )
        })?;
        let binary_name = harness_binary_name(target);
        let binary = workspace.join(&binary_name);
        let source_path = workspace.join("harness.source");
        if !is_regular_file(&binary) {
            return Err(ClassifiedError::Validation(format!(
                "Compiled harness '{binary_name}' not found -- compile the harness first."
            )));
        }
        let reviewed_binary_sha256 = review.binary_sha256.clone();
        if review.harness_id != harness.id
            || review.source_sha256 != sha256_hex(harness.source.as_bytes())
            || !is_regular_file(&source_path)
            || sha256_file(&source_path)? != review.source_sha256
            || sha256_file(&binary)? != reviewed_binary_sha256
        {
            return Err(ClassifiedError::Validation(
                "compiled binary digest changed after LLM review; compile and review the harness again"
                    .to_owned(),
            ));
        }
        self.authorize_recorded(Action::RunHarness, "harness_smoke", Some(project))
            .await?;

        // Allocate the run identity before execution so its immutable inputs and
        // every finding are owned by one durable evidence directory.
        let mut smoke_config = smoke_qualification_config(&harness, resolved, workspace.as_path())?;
        let mut smoke_record = RunRecord::new(
            project.to_string_lossy().to_string(),
            engine,
            None,
            Utc::now(),
        );
        // Persist the deterministic seed with the run config so the smoke run
        // is reproducible, exactly like a campaign run.
        smoke_config.seed = Some(hf_engine::seed::derive_run_seed(smoke_record.id));
        smoke_config.input_timeout = shipped_smoke_timeout(&harness, target, project).await?;
        #[cfg(feature = "proof-carrying")]
        super::function_coverage::configure(&mut smoke_config, &harness, true);
        smoke_record.kind = RunKind::Smoke;
        let sandbox_image = resolve_run_sandbox_image(self.runtime.as_ref()).await?;
        self.verify_harness_dispatch_image(project, &harness, Some(sandbox_image.reference()))
            .await?;
        // Smoke qualification probes the main binary only; a CmpLog companion
        // is never part of the qualification argv or its evidence.
        let artifacts =
            stage_run_artifacts(&workspace, smoke_record.id, &harness.source, &binary, None)?;
        super::managed_mutator::stage(
            &harness,
            &artifacts,
            &mut smoke_config,
            sandbox_image.reference(),
            false,
            true,
        )?;
        // A qualification run retains the same immutable inputs a campaign does,
        // because collection verifies that manifest to attribute the profile
        // export to an exact binary and image. Without it a smoke run cannot
        // produce the target-entry evidence promotion reads, and the gate that
        // requires that evidence can never fire.
        #[cfg(feature = "proof-carrying")]
        if let Err(error) = (|| -> Result<(), ClassifiedError> {
            super::function_coverage::relocate_profiles_to_run_output(
                &mut smoke_config,
                &artifacts.output_relative,
            );
            // The engine writes the profile into this directory, so it has to
            // exist before the run: LLVM creates the file, not its parents.
            super::workspace::ensure_workspace_directory(
                &artifacts.output_host,
                Path::new("function-coverage/raw"),
            )?;
            // A campaign stages its retained input workspace before this point;
            // a qualification run does not, so create the root the reserved
            // mountpoint lives under.
            let input_workspace = artifacts.input_host.join("workspace");
            std::fs::create_dir_all(&input_workspace).map_err(|error| {
                ClassifiedError::Internal(format!(
                    "create qualification input workspace {}: {error}",
                    input_workspace.display()
                ))
            })?;
            // The profile export mounts that workspace read-only at `/work`
            // and binds the run's inputs beneath it, so the mountpoints have
            // to exist on the host, exactly as a campaign stages them.
            super::retained_inputs::stage_run_mountpoints(
                &artifacts.input_host,
                smoke_record.id,
                None,
            )?;
            super::function_coverage::stage_input_workspace(
                &smoke_config,
                &input_workspace,
                false,
            )?;
            super::retained_inputs::seal(
                &artifacts.input_host,
                sandbox_image.reference(),
                &mut smoke_config,
            )
        })() {
            if let Some(run_root) = artifacts.output_host.parent() {
                // Best-effort removal of staging not referenced by a persisted run.
                let _ = std::fs::remove_dir_all(run_root);
            }
            return Err(error);
        }
        smoke_record.config = Some(smoke_config.clone());
        let context = match captured_run_context_digests(
            &artifacts.source_context_host,
            &artifacts.initial_corpus_host,
            sandbox_image.sha256(),
        ) {
            Ok(context) => context,
            Err(error) => {
                if let Some(run_root) = artifacts.output_host.parent() {
                    // Best-effort removal of staging not referenced by a persisted run.
                    let _ = std::fs::remove_dir_all(run_root);
                }
                return Err(error);
            }
        };
        retain_run_context(&mut smoke_record, context);
        if artifacts.binary_sha256 != reviewed_binary_sha256 {
            if let Some(run_root) = artifacts.output_host.parent() {
                // Best-effort cleanup only; no run record references this
                // pre-execution staging directory.
                let _ = std::fs::remove_dir_all(run_root);
            }
            return Err(ClassifiedError::Validation(
                "compiled binary digest changed after LLM review; compile and review the harness again"
                    .to_owned(),
            ));
        }
        smoke_record.status = RunStatus::Running;
        smoke_record.harness_rev = Some(artifacts.source_sha256.clone());
        smoke_record.binary_rev = Some(artifacts.binary_sha256.clone());
        smoke_record.evidence_dir = Some(workspace_relative_record(&artifacts.output_relative));
        if let Err(error) = store.insert_run(&smoke_record).await {
            if let Some(run_root) = artifacts.output_host.parent() {
                let _ = std::fs::remove_dir_all(run_root);
            }
            return Err(ClassifiedError::Storage(error.to_string()));
        }
        *smoke_run_id = Some(smoke_record.id);
        // Journal the smoke run like a campaign run. Without this, a process
        // kill/crash during the ~60s smoke window leaves a permanent `Running`
        // row: clear_all_runs keeps a run it takes for active and delete_run
        // refuses it, so that orphan could never be removed through the
        // service API. Journaling lets bootstrap reconcile it to Failed on the
        // next launch, exactly like a full run.
        self.run_journal
            .open_run(smoke_record.id, project, target, engine);
        if let Err(error) = ensure_run_journal_durable(&self.run_journal) {
            let _ = store
                .set_run_status(smoke_record.id, RunStatus::Failed, Some(Utc::now()))
                .await;
            return Err(error);
        }
        let mut persisted_run = PersistedRunGuard::new(
            Arc::clone(store),
            Some(Arc::clone(&self.run_journal)),
            smoke_record.id,
        );
        if let Err(error) = store
            .set_run_harness_source(smoke_record.id, &harness.source)
            .await
        {
            let _ = store
                .set_run_status(smoke_record.id, RunStatus::Failed, Some(Utc::now()))
                .await;
            return Err(ClassifiedError::Storage(error.to_string()));
        }

        if let Err(error) = verify_run_artifacts(&artifacts) {
            let _ = store
                .set_run_status(smoke_record.id, RunStatus::Failed, Some(Utc::now()))
                .await;
            return Err(error);
        }
        let active = self.active_harness_locked(project, target, engine).await?;
        require_expected_harness_id(&active, Some(expected_harness_id))?;
        if sha256_file(&source_path)? != review.source_sha256
            || sha256_file(&binary)? != review.binary_sha256
        {
            return Err(ClassifiedError::Validation(
                "active harness artifacts changed after LLM review; compile and review the harness again"
                    .to_owned(),
            ));
        }
        let mut staged_harness = harness;
        staged_harness.build_cmd.output = artifacts.binary_host.clone();
        let mut smoked = match async {
            self.verify_harness_dispatch_image(project, &active, Some(sandbox_image.reference()))
                .await?;
            hf_harness::smoke_fuzz_in_paths_with_config_and_sandbox_image(
                staged_harness,
                self.runtime.as_ref(),
                &workspace,
                &artifacts.corpus_relative,
                &artifacts.output_relative,
                &smoke_config,
                Some(sandbox_image.reference().to_owned()),
            )
            .await
        }
        .await
        {
            Ok(smoked) => smoked,
            Err(error) => {
                let _ = store
                    .set_run_status(smoke_record.id, RunStatus::Failed, Some(Utc::now()))
                    .await;
                return Err(error);
            }
        };
        // The runtime needs the staged artifact path, but that path is run
        // specific rather than part of the compiled harness revision. Persist
        // the original build identity when smoke advances its status.
        smoked.build_cmd = active.build_cmd;
        // Fail smoke only on a definite overflow; a transient scan race must not
        // fail a valid smoke run (mirrors the campaign monitor).
        if !run_artifacts_within_budget(&artifacts, MAX_RUN_OUTPUT_FILE_BYTES).await {
            let _ = store
                .set_run_status(smoke_record.id, RunStatus::Failed, Some(Utc::now()))
                .await;
            return Err(ClassifiedError::Sandbox(
                "smoke corpus/output exceeded its retained-evidence budget".to_owned(),
            ));
        }
        // Collect the qualification profile now that the run has finished, so
        // promotion reads target-entry evidence from the smoke run itself rather
        // than from a campaign that has not happened yet. A failure here is
        // journaled by the collector and leaves the run unverified, which the
        // promotion gate then reports instead of silently passing.
        #[cfg(feature = "proof-carrying")]
        self.close_function_coverage(
            &smoke_record,
            &artifacts,
            &tokio_util::sync::CancellationToken::new(),
        )
        .await;
        #[cfg(feature = "harness-behavior")]
        let behavior = self
            .collect_harness_behavior(
                project,
                &smoked,
                &smoke_record,
                &artifacts,
                &smoke_config,
                sandbox_image.reference(),
            )
            .await?;
        #[cfg(not(feature = "harness-behavior"))]
        let behavior = super::harness_behavior::HarnessBehaviorReport::unavailable(
            "harness-behavior feature is disabled",
        );
        let Some(summary) = smoked.smoke_run.as_mut() else {
            let _ = store
                .set_run_status(smoke_record.id, RunStatus::Failed, Some(Utc::now()))
                .await;
            return Err(ClassifiedError::Harness(
                "smoke run produced no summary".to_owned(),
            ));
        };
        summary.source_sha256 = Some(artifacts.source_sha256.clone());
        summary.binary_sha256 = Some(artifacts.binary_sha256.clone());
        summary.run_id = Some(smoke_record.id);
        let summary = summary.clone();
        let figures =
            super::engine_figures::read_async(smoked.engine, artifacts.output_host.clone()).await;
        if let Err(error) = store
            .set_run_stats(smoke_record.id, &smoke_run_stats(&summary, figures))
            .await
        {
            let _ = store
                .set_run_status(smoke_record.id, RunStatus::Failed, Some(Utc::now()))
                .await;
            return Err(ClassifiedError::Storage(error.to_string()));
        }
        store
            .set_run_status(smoke_record.id, RunStatus::Done, Some(Utc::now()))
            .await
            .map_err(|e| ClassifiedError::Storage(e.to_string()))?;
        store
            .upsert_harness(&smoked)
            .await
            .map_err(|e| ClassifiedError::Storage(e.to_string()))?;
        // Close the journal entry on success before disarming the guard, so a
        // cleanly-completed smoke run is not reconciled to Failed on restart.
        self.run_journal.close_run(smoke_record.id);
        persisted_run.disarm();
        // Deterministic self-verification (grok-build lesson L2): pair the summary
        // with a verdict so every presentation layer surfaces a hollow pass -- a
        // harness that compiled and "passed" yet never drove the target -- instead
        // of re-deriving that judgment. Observation only; it changes no control flow.
        let mut verdict = crate::verification::assess_harness_smoke(&summary, smoked.status);
        behavior.augment_verdict(&mut verdict);
        Ok(crate::verification::SmokeOutcome {
            summary,
            verdict,
            behavior,
        })
    }

    /// Promote the active harness after a clean persisted smoke run. Calling
    /// this method is the explicit human approval boundary used by every
    /// presentation layer; agents and schedulers never call it implicitly.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the active revision has not completed a
    /// crash-free smoke run or its qualification record cannot be persisted.
    pub async fn harness_promote(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
    ) -> Result<Harness, ClassifiedError> {
        let harness = self.active_harness(project, target, engine).await?;
        let (_, source_sha256, binary_sha256) = qualification_evidence(&harness)?;
        self.harness_promote_exact(
            project,
            target,
            engine,
            harness.id,
            source_sha256,
            binary_sha256,
        )
        .await
        .map_err(ClassifiedError::from)
    }

    pub(crate) async fn harness_promote_exact(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        expected_harness_id: Uuid,
        expected_source_sha256: &str,
        expected_binary_sha256: &str,
    ) -> Result<Harness, HarnessPromotionFailure> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let _target_revision = self
            .acquire_target_revision(project_root.as_path(), target)
            .await?;
        self.harness_promote_locked(
            project_root.as_path(),
            target,
            engine,
            Some(ExactPromotion {
                harness_id: expected_harness_id,
                source_sha256: expected_source_sha256,
                binary_sha256: expected_binary_sha256,
            }),
        )
        .await
    }

    /// Whether one smoke run entered the target, or `None` when that was not
    /// measured.
    #[cfg(feature = "harness-tournament")]
    async fn measured_target_entry(&self, target: &str, run_id: Option<Uuid>) -> Option<bool> {
        use super::function_coverage::TargetEntryEvidence;

        // An unreadable profile ranks as an unmeasured one; promotion reads the
        // same evidence again and reports the failure.
        match self.target_entry_evidence(target, run_id?).await.ok()? {
            TargetEntryEvidence::Entered => Some(true),
            TargetEntryEvidence::NotEntered => Some(false),
            TargetEntryEvidence::Unverified => None,
        }
    }

    /// Refuse promotion when the exact smoke run's retained profile shows the
    /// harness never entered its selected target.
    ///
    /// A run whose profile was not retained is unverified rather than failed:
    /// `fuzzing.collect_function_coverage` is an operator choice that defaults
    /// off because instrumentation adds campaign overhead, so an unmeasured run
    /// is not evidence that the harness missed the target.
    ///
    /// # Errors
    /// Rejects a revision with no smoke run identity, and rejects a measured run
    /// that never entered the target.
    async fn require_smoke_target_entry(
        &self,
        target: &str,
        run_id: Option<Uuid>,
    ) -> Result<(), ClassifiedError> {
        let run_id = run_id.ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "harness '{target}' cannot be promoted: its smoke evidence names no run, \
                 so target entry cannot be checked. Smoke the revision again."
            ))
        })?;
        match self.target_entry_evidence(target, run_id).await? {
            super::function_coverage::TargetEntryEvidence::Entered
            | super::function_coverage::TargetEntryEvidence::Unverified => Ok(()),
            super::function_coverage::TargetEntryEvidence::NotEntered => {
                Err(ClassifiedError::Validation(format!(
                    "harness '{target}' cannot be promoted: its smoke profile shows the target \
                     function was never entered, so the run measured no target code. Make the \
                     harness call the target with fuzz input, then smoke the new revision."
                )))
            }
        }
    }

    async fn harness_promote_locked(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        expected: Option<ExactPromotion<'_>>,
    ) -> Result<Harness, HarnessPromotionFailure> {
        self.authorize_recorded(Action::PromoteHarness, "harness_promote", Some(project))
            .await?;
        let harness = self.active_harness_locked(project, target, engine).await?;
        require_expected_promotion(&harness, expected)?;
        let smoke = harness.smoke_run.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "harness '{target}' has no persisted smoke evidence; run smoke qualification first"
            ))
        })?;
        if harness.status != HarnessStatus::SmokePassed || !smoke.passed {
            return Err(ClassifiedError::Validation(crash_free_promotion_refusal(
                target,
                smoke.crashes,
            ))
            .into());
        }
        self.verify_harness_qualification_locked(project, target, &harness)
            .await?;
        // Reload immediately before the persistence mutation so a direct caller
        // cannot promote a revision replaced while qualification was checked.
        let mut harness = self.active_harness_locked(project, target, engine).await?;
        require_expected_promotion(&harness, expected)?;
        let smoke = harness.smoke_run.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "harness '{target}' has no persisted smoke evidence; run smoke qualification first"
            ))
        })?;
        if harness.status != HarnessStatus::SmokePassed || !smoke.passed {
            return Err(ClassifiedError::Validation(crash_free_promotion_refusal(
                target,
                smoke.crashes,
            ))
            .into());
        }
        self.require_behavior_promotion(smoke.run_id).await?;
        self.require_smoke_target_entry(target, smoke.run_id)
            .await?;
        let (_, source_sha256, binary_sha256) = qualification_evidence(&harness)?;
        let source_sha256 = source_sha256.to_owned();
        let binary_sha256 = binary_sha256.to_owned();
        harness.status = HarnessStatus::Promoted;
        self.persist_harness_promotion(
            project,
            &harness,
            hf_storage::HarnessApprovalKind::CleanSmoke,
            &source_sha256,
            &binary_sha256,
        )
        .await?;
        Ok(harness)
    }

    /// Promote a harness with documented smoke findings. This is intentionally
    /// separate from clean promotion so callers cannot accidentally treat a
    /// crash-bearing revision as crash-free.
    pub async fn harness_promote_with_findings(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
    ) -> Result<Harness, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        self.authorize_recorded(
            Action::PromoteHarness,
            "harness_promote_with_findings",
            Some(project),
        )
        .await?;
        let mut harness = self.active_harness_locked(project, target, engine).await?;
        let smoke = harness.smoke_run.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("run smoke qualification before approving findings".into())
        })?;
        if smoke.crashes == 0 {
            return Err(ClassifiedError::Validation(
                "known-findings approval requires at least one smoke crash".into(),
            ));
        }
        let smoke_run_id = smoke.run_id;
        self.verify_harness_qualification_locked(project, target, &harness)
            .await?;
        self.require_behavior_promotion(smoke_run_id).await?;
        self.require_smoke_target_entry(target, smoke_run_id)
            .await?;
        let (_, source_sha256, binary_sha256) = qualification_evidence(&harness)?;
        let source_sha256 = source_sha256.to_owned();
        let binary_sha256 = binary_sha256.to_owned();
        harness.status = HarnessStatus::Promoted;
        self.persist_harness_promotion(
            project,
            &harness,
            hf_storage::HarnessApprovalKind::KnownFindings,
            &source_sha256,
            &binary_sha256,
        )
        .await?;
        Ok(harness)
    }

    /// Generate seed corpus inputs for a target.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if files cannot be written.
    pub async fn generate_seeds(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Vec<SeedEntry>, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.generate_seeds_locked(project, target).await
    }

    /// [`Self::generate_seeds`] for a caller that holds the workspace operation.
    pub(super) async fn generate_seeds_locked(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Vec<SeedEntry>, ClassifiedError> {
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        // One digest is recorded once per target, as on the model-seed path:
        // a heuristic seed whose bytes the corpus already holds under another
        // name (a model seed, an earned input) adds nothing, and writing it
        // would make the inventory unrecordable.
        let held = super::harness_workspace::retire_duplicate_generated_seeds(&corpus_dir)?;
        let seeds: Vec<_> = generate_target_seeds(target)
            .into_iter()
            .filter(|(data, name)| {
                use sha2::{Digest as _, Sha256};
                let sha = format!("{:x}", Sha256::digest(data));
                held.get(&sha).is_none_or(|holder| holder == name)
            })
            .collect();
        // The report covers exactly the entries this call wrote, never the
        // pre-existing inventory the relist folds in.
        let written: std::collections::HashSet<String> =
            seeds.iter().map(|(_, name)| name.clone()).collect();
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        let corpus = hf_corpus::seed(target_id, &corpus_dir, seeds).await?;
        // Persist the full inventory (with Seed provenance on the writes).
        self.persist_corpus(target_id, &corpus).await?;
        corpus
            .entries
            .into_iter()
            .filter(|entry| {
                entry
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| written.contains(name))
            })
            .map(|entry| {
                let name = entry
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| {
                        ClassifiedError::Internal(
                            "generated seed path has no UTF-8 filename".to_owned(),
                        )
                    })?
                    .to_owned();
                let size = usize::try_from(entry.size).map_err(|_| {
                    ClassifiedError::Validation("generated seed is too large".to_owned())
                })?;
                Ok(SeedEntry {
                    name,
                    size,
                    sha256: entry.sha256,
                })
            })
            .collect()
    }
}

// ---------------------------------------------------------------------------
// Coverage-aware seed prompting
// ---------------------------------------------------------------------------

/// The owned context sections both seed paths condition their prompt on.
/// Each section is optional: the prompt renders without it when its input is
/// absent.
struct SeedPromptSections {
    /// The target's own definition, rendered by
    /// [`hf_prompt::render_target_source_section`].
    target_definition: Option<String>,
    /// The staged harness's entry-function excerpt.
    harness_entry: Option<String>,
    /// A bounded sample of the corpus as it existed before this pass wrote
    /// or removed anything.
    existing_seeds: Vec<Vec<u8>>,
    /// The dead seeds' bytes (the regenerate path only).
    dead_seeds: Vec<Vec<u8>>,
    /// The measured coverage frontier.
    frontier: Vec<hf_prompt::SeedFrontier>,
}

impl SeedPromptSections {
    /// Render the seed prompt for `target` from the collected sections.
    fn render(&self, target: &TargetCandidate, count: usize) -> String {
        let context = hf_prompt::SeedPromptContext {
            target_definition: self.target_definition.as_deref(),
            harness_entry: self.harness_entry.as_deref(),
            existing_seeds: &self.existing_seeds,
            dead_seeds: &self.dead_seeds,
            frontier: &self.frontier,
        };
        hf_prompt::render_seed_prompt_with_context(target, count, &context)
    }
}

/// The first [`hf_prompt::MAX_SEED_SAMPLE_BYTES`] bytes of the seed file
/// `name` in `corpus_dir`. `None` when the entry cannot be read (a
/// concurrent removal, a subdirectory): the sample skips it rather than
/// failing the prompt.
///
/// The bytes go into the prompt sent to the model provider, and the corpus
/// sits in a workspace every sandbox build can write. The file is opened
/// without following a link, at its own name or in place of the corpus, so
/// a file elsewhere on the host is never what is sampled.
fn read_seed_prefix(corpus_dir: &Path, name: &std::ffi::OsStr) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let limit = u64::try_from(hf_prompt::MAX_SEED_SAMPLE_BYTES).ok()?;
    let mut bytes = Vec::new();
    super::workspace_file::open_workspace_file(corpus_dir, Path::new(name))
        .ok()?
        .take(limit)
        .read_to_end(&mut bytes)
        .ok()?;
    (!bytes.is_empty()).then_some(bytes)
}

/// A bounded sample of the corpus files in `corpus_dir`, name-sorted so one
/// corpus always produces one prompt. An absent or unreadable directory
/// yields an empty sample: the section is context, not evidence.
fn sample_corpus_seeds(corpus_dir: &Path) -> Vec<Vec<u8>> {
    let mut names: Vec<std::ffi::OsString> = match std::fs::read_dir(corpus_dir) {
        Ok(entries) => entries
            .filter_map(|entry| {
                let entry = entry.ok()?;
                // The entry's own type: a link is not a file here.
                entry.file_type().ok()?.is_file().then(|| entry.file_name())
            })
            .collect(),
        Err(_) => return Vec::new(),
    };
    names.sort();
    names
        .iter()
        .take(hf_prompt::MAX_SEED_SAMPLE_COUNT)
        .filter_map(|name| read_seed_prefix(corpus_dir, name))
        .collect()
}

/// The dead seeds' own bytes, read by name before removal: the exact inputs
/// that died at the harness's entry gate are what the model must not
/// reproduce.
fn sample_named_seeds(corpus_dir: &Path, names: &[String]) -> Vec<Vec<u8>> {
    names
        .iter()
        .take(hf_prompt::MAX_SEED_SAMPLE_COUNT)
        .filter_map(|name| read_seed_prefix(corpus_dir, std::ffi::OsStr::new(name)))
        .collect()
}

/// The seed samples go into the prompt sent to the model provider. The
/// corpus sits in the target's workspace, which every sandbox build can
/// write, so a link there, in place of an entry or of the corpus itself,
/// must not have the file it names read into the prompt.
#[cfg(all(test, unix))]
mod seed_sample_link_tests {
    use super::{sample_corpus_seeds, sample_named_seeds};

    #[test]
    fn a_linked_corpus_entry_is_not_sampled() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let private = outside.path().join("private");
        std::fs::write(&private, b"private words").unwrap();
        let corpus = workspace.path().join("corpus");
        std::fs::create_dir_all(&corpus).unwrap();
        std::fs::write(corpus.join("b-seed"), b"a seed").unwrap();
        std::os::unix::fs::symlink(&private, corpus.join("a-link")).unwrap();

        assert_eq!(sample_corpus_seeds(&corpus), [b"a seed".to_vec()]);
        assert_eq!(
            sample_named_seeds(&corpus, &["a-link".to_owned(), "b-seed".to_owned()]),
            [b"a seed".to_vec()]
        );
    }

    #[test]
    fn a_linked_corpus_is_not_sampled() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("private"), b"private words").unwrap();
        let corpus = workspace.path().join("corpus");
        std::os::unix::fs::symlink(outside.path(), &corpus).unwrap();

        assert!(sample_corpus_seeds(&corpus).is_empty());
        assert!(sample_named_seeds(&corpus, &["private".to_owned()]).is_empty());
    }
}

impl ServiceContainer {
    /// Collect the context sections both seed paths condition their prompt
    /// on. Everything here is optional context: a section whose input cannot
    /// be read is absent, never an error. The frontier is resolved by the
    /// caller, where the feature decides whether a measurement can be read.
    fn seed_prompt_sections(
        project: &Path,
        candidate: &TargetCandidate,
        workspace: &Path,
        existing_seeds: Vec<Vec<u8>>,
        dead_seeds: Vec<Vec<u8>>,
        frontier: Vec<hf_prompt::SeedFrontier>,
    ) -> SeedPromptSections {
        // An uncanonicalizable root or an unreadable definition renders the
        // prompt without the section rather than failing the pass.
        let target_definition = canonical_project_root(project)
            .ok()
            .and_then(|root| {
                read_target_definition(&root, candidate).map(|definition| {
                    hf_prompt::render_target_source_section(
                        &definition.relative_file,
                        candidate.location.line,
                        &definition.excerpt,
                    )
                })
            })
            .filter(|section| !section.is_empty());
        SeedPromptSections {
            target_definition,
            harness_entry: harness_entry_excerpt(workspace),
            existing_seeds,
            dead_seeds,
            frontier,
        }
    }

    /// The measured coverage frontier for a seed prompt, when a cached
    /// measurement backs the view. A missing measurement is NOT computed
    /// here: seeding must not dispatch the ~180s coverage pipeline (or any
    /// sandbox command) on its own path, so the frontier appears only when
    /// an earlier coverage read already measured this corpus-plus-harness
    /// signature. An absent or stale cache entry, or a discovery failure,
    /// yields an empty frontier: a blocker list derived from none would be
    /// fabrication.
    #[cfg(feature = "coverage-blockers")]
    async fn measured_seed_frontier(
        &self,
        project: &Path,
        target: &str,
        lang: TargetLanguage,
    ) -> Vec<hf_prompt::SeedFrontier> {
        let workspace = workspace_dir(project, target);
        if !has_measurable_harness(&workspace) {
            return Vec::new();
        }
        // The cache key and signature mirror `coverage_export_json_cached`
        // (container/triage.rs); the peek below deliberately skips its
        // compute-on-miss half.
        let cache_key = format!("{}::{target}", project.display());
        let signature = coverage_signature(&workspace);
        let json = export_cache().lock().ok().and_then(|map| {
            map.get(&cache_key)
                .filter(|(cached, _)| *cached == signature)
                .map(|(_, json)| json.clone())
        });
        let Some(json) = json else {
            return Vec::new();
        };
        // A discovery failure leaves no call graph to rank blockers with;
        // the prompt renders without the section.
        let Ok(inventory) = self.discover(project, lang).await else {
            return Vec::new();
        };
        crate::coverage_blockers::explore_blockers(
            &parse_covered_functions(&json),
            &hf_coverage::parse_llvm_cov_uncovered(&json),
            &inventory.call_graph,
        )
        .into_iter()
        .map(|blocker| hf_prompt::SeedFrontier {
            function: blocker.function,
            location: blocker.location,
            call_path: blocker.path,
        })
        .collect()
    }

    /// Retain one seed prompt, dispatch it, and record the raw reply once.
    ///
    /// Retention failures (no store, an uncanonicalizable root, a prompt over
    /// the retained cap, a storage failure) and provider failures all return
    /// an empty vec: the initial path then falls back to the heuristic seeds
    /// and the regenerate path reports zero replacements, while an
    /// unretained prompt is never dispatched (Engineering Protocol 2.13).
    async fn dispatch_seed_prompt(
        &self,
        pool: Arc<dyn hf_core::provider::ProviderPool>,
        purpose: hf_storage::SeedDraftPurpose,
        project: &Path,
        target: &str,
        prompt: String,
        count: usize,
        label: &'static str,
    ) -> Vec<Vec<u8>> {
        // Without a store the model-visible prompt cannot be retained, so no
        // provider dispatch happens (Engineering Protocol 2.13).
        let Some(store) = self.store() else {
            return Vec::new();
        };
        if prompt.len() > hf_storage::MAX_SEED_LLM_DRAFT_BYTES {
            tracing::warn!("seed prompt for '{target}' exceeds the retained size; no dispatch");
            return Vec::new();
        }
        // An uncanonicalizable root cannot key the durable draft.
        let Ok(root) = canonical_project_root(project) else {
            tracing::warn!("seed prompt for '{target}' has no canonical project root; no dispatch");
            return Vec::new();
        };
        let record = hf_storage::SeedLlmDraftRecord {
            id: Uuid::new_v4(),
            project_root: root.to_string_lossy().into_owned(),
            target: target.to_owned(),
            purpose,
            prompt_version: hf_prompt::SEED_PROMPT_VERSION,
            prompt,
            response: None,
            created_at: Utc::now(),
            completed_at: None,
        };
        if let Err(error) = store.begin_seed_llm_draft(&record).await {
            // Storage failure: an unretained prompt is never dispatched; the
            // caller's fallback (heuristic seeds, zero replacements) applies.
            tracing::warn!("seed prompt for '{target}' not retained; no dispatch: {error}");
            return Vec::new();
        }
        let provider =
            LlmProviderBridge::new(pool).with_diagnostics(Arc::clone(&self.diagnostics), label);
        let request = ChatRequest::from_messages(vec![Message::user(record.prompt)]);
        let response = match provider.chat_completion(&request).await {
            Ok(response) => response,
            Err(error) => {
                tracing::warn!("LLM seed generation for '{target}' failed: {error}");
                return Vec::new();
            }
        };
        let text = response.text().to_owned();
        if let Err(error) = store
            .complete_seed_llm_draft(record.id, &text, Utc::now())
            .await
        {
            // The prompt is retained; only the raw response is missing. The
            // parsed seeds are still used below.
            tracing::warn!("seed response for '{target}' not retained: {error}");
        }
        hf_harness::parse_seed_array(&text, count)
    }
}

impl ServiceContainer {
    /// Generate a seed corpus for a target using the LLM (structural, format-
    /// aware seeds), falling back to the heuristic seeds when no provider is
    /// configured, the model returns nothing usable, or the prompt cannot be
    /// retained: the prompt is retained in `seed_llm_drafts` before dispatch
    /// and its response completed once (Engineering Protocol 2.13), so an
    /// unretained prompt is never dispatched. Seeds are written into the
    /// target's corpus directory and deduplicated by content hash.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the corpus directory or a seed file cannot
    /// be written.
    pub async fn generate_seeds_llm(
        &self,
        project: &Path,
        target: &str,
        lang: TargetLanguage,
        count: usize,
    ) -> Result<Vec<SeedEntry>, ClassifiedError> {
        self.generate_seeds_llm_with_campaign_harness(project, target, lang, count, None)
            .await
    }

    pub(super) async fn generate_seeds_llm_with_campaign_harness(
        &self,
        project: &Path,
        target: &str,
        lang: TargetLanguage,
        count: usize,
        campaign_harness: Option<&Harness>,
    ) -> Result<Vec<SeedEntry>, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        // Clamp the requested count to a sane range so no presentation layer can
        // ask the LLM for zero or an absurd number of seeds. Owning the bound
        // here keeps CLI, REST, and Tauri consistent (the clamp previously lived
        // only in the web handler).
        let count = count.clamp(1, 64);
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");

        // LLM seeds when a provider and the target candidate are available.
        let mut datas: Vec<Vec<u8>> = Vec::new();
        if let Some(pool) = self.provider_pool() {
            let inventory = match self.discover(project, lang).await {
                Ok(inventory) => Some(inventory),
                Err(error) if campaign_harness.is_some() => return Err(error),
                // Standalone seeding retains its heuristic fallback when discovery fails.
                Err(_) => None,
            };
            if let Some(inv) = inventory {
                let candidate = match select_target_candidate(&inv.candidates, target) {
                    Ok(candidate) => candidate,
                    Err(error) if campaign_harness.is_some() => return Err(error),
                    // Standalone seeding retains its heuristic fallback for ambiguous targets.
                    Err(_) => None,
                };
                if let Some(candidate) = candidate {
                    if let Some(harness) = campaign_harness {
                        self.verify_harness_build_inputs(project, harness, true)
                            .await?;
                    }
                    // The corpus sample is read before this pass writes a
                    // single seed, so the prompt names the corpus as it is.
                    let existing = sample_corpus_seeds(&corpus_dir);
                    #[cfg(feature = "coverage-blockers")]
                    let frontier = self.measured_seed_frontier(project, target, lang).await;
                    #[cfg(not(feature = "coverage-blockers"))]
                    let frontier = Vec::new();
                    let sections = Self::seed_prompt_sections(
                        project,
                        candidate,
                        &workspace,
                        existing,
                        Vec::new(),
                        frontier,
                    );
                    let prompt = sections.render(candidate, count);
                    datas = self
                        .dispatch_seed_prompt(
                            pool,
                            hf_storage::SeedDraftPurpose::Initial,
                            project,
                            target,
                            prompt,
                            count,
                            "seed_gen",
                        )
                        .await;
                }
            }
        }
        // Fall back to the heuristic seeds so a corpus is always produced.
        if datas.is_empty() {
            datas = generate_target_seeds(target)
                .into_iter()
                .map(|(data, _)| data)
                .collect();
        }

        // One digest is recorded once per target. A proposal whose bytes the
        // corpus already holds under another name adds nothing, and writing it
        // would make the inventory unrecordable.
        let held = super::harness_workspace::retire_duplicate_generated_seeds(&corpus_dir)?;
        let mut named_seeds = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (i, data) in datas.into_iter().enumerate() {
            use sha2::{Digest as _, Sha256};
            let sha = format!("{:x}", Sha256::digest(&data));
            if !seen.insert(sha.clone()) {
                continue;
            }
            let name = format!("llmseed_{i}");
            if held.get(&sha).is_some_and(|holder| *holder != name) {
                continue;
            }
            named_seeds.push((data, name));
        }

        // Make the AI seeds first-class, tracked corpus entries (parity with
        // corpus_seed/corpus_grow), so they show in the browse-all corpus view
        // and survive as persisted rows -- previously LLM seeds only landed on
        // disk. Listing the dir also folds in any pre-existing entries; the
        // exact target reconciliation stays idempotent.
        let target_id = self.resolve_target_id(project, target, lang).await?;
        if let Some(harness) = campaign_harness {
            self.verify_harness_build_inputs(project, harness, true)
                .await?;
        }
        // The report covers exactly the entries this call wrote, never the
        // pre-existing inventory the relist folds in.
        let written: std::collections::HashSet<String> =
            named_seeds.iter().map(|(_, name)| name.clone()).collect();
        let generated = hf_corpus::seed(target_id, &corpus_dir, named_seeds).await?;
        let entries = generated
            .entries
            .iter()
            .filter(|entry| {
                entry
                    .path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| written.contains(name))
            })
            .map(|entry| {
                let name = entry
                    .path
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
                let size = usize::try_from(entry.size).map_err(|_| {
                    ClassifiedError::Validation("generated seed is too large".to_owned())
                })?;
                Ok(SeedEntry {
                    name,
                    size,
                    sha256: entry.sha256.clone(),
                })
            })
            .collect::<Result<Vec<_>, ClassifiedError>>()?;
        // Persist the full inventory (with Seed provenance on the writes).
        self.persist_corpus(target_id, &generated).await?;
        Ok(entries)
    }

    /// Replace the generated seeds the survival metric flags as dying at the
    /// harness's entry validation: measure, remove the dying generated seeds,
    /// request that many replacements from the provider, write them, and
    /// re-measure once so the outcome reports how the replacements fared.
    ///
    /// Only generated seeds are eligible -- the reserved name namespace
    /// (`seed_`, `llmseed_`, `regen_` prefixes; see `is_generated_seed_name`
    /// in `container/harness_workspace.rs`) -- because a filesystem listing
    /// carries no durable source tag. Every
    /// other entry is an input a fuzzer or a human earned and is never
    /// removed. Replacement generation is provider-only: the heuristic
    /// fallback already produced whatever it can, and heuristic replacements
    /// for dead seeds would die the same way; an unavailable provider or
    /// failed call reports zero replacements rather than guessing. The pass
    /// is bounded to one round per invocation and is idempotent: a
    /// replacement that also dies at entry stays in the corpus, visible to
    /// the next survival report, and the next invocation can replace it
    /// again.
    ///
    /// # Errors
    /// Returns `ClassifiedError` under the same conditions as
    /// [`Self::seed_survival`], plus corpus removal or seeding failures.
    pub async fn regenerate_dead_seeds(
        &self,
        project: &Path,
        target: &str,
        lang: TargetLanguage,
    ) -> Result<super::SeedRegenerationOutcome, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let (corpus, _report, verdicts) = self
            .measure_corpus_survival(project, target, "regenerate_dead_seeds")
            .await?;
        let dead_generated: Vec<String> = corpus
            .entries
            .iter()
            .filter_map(|entry| {
                let name = entry.path.file_name()?.to_str()?.to_owned();
                if !super::harness_workspace::is_generated_seed_name(&name) {
                    return None;
                }
                let dies = verdicts.iter().any(|(other, verdict)| {
                    other == &name
                        && matches!(verdict, hf_engine::showmap::SeedSurvival::DiesAtEntry)
                });
                dies.then_some(name)
            })
            .collect();
        // The generation request is bounded, so the reported request count is
        // the clamped value the provider actually sees, not the dead count.
        // Clamping happens only once there is a non-empty dead set to replace:
        // an empty pass reports zero requested, never a phantom clamped one.
        let mut outcome = super::SeedRegenerationOutcome {
            removed_dead: dead_generated.len(),
            replacements_requested: 0,
            replacements_added: 0,
            replacement_survives: 0,
            replacement_dies_at_entry: 0,
            replacement_not_measured: 0,
        };
        if dead_generated.is_empty() {
            return Ok(outcome);
        }
        let requested = dead_generated.len().clamp(1, 64);
        outcome.replacements_requested = requested;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        self.verify_corpus_build_inputs(
            project,
            target,
            EngineKind::AflPlusPlus,
            "regenerate_dead_seeds",
        )
        .await?;
        // The prompt context is captured before the dead seeds are removed:
        // their bytes are the exact inputs that died at the entry gate and
        // must not be reproduced, and the existing-seed sample must name the
        // corpus as it was measured.
        let existing_sample = sample_corpus_seeds(&corpus_dir);
        let dead_bytes = sample_named_seeds(&corpus_dir, &dead_generated);
        hf_corpus::remove(&corpus_dir, &dead_generated)?;

        // One namespace per pass: a later pass must never overwrite a prior
        // pass's surviving replacements by reusing their names, and the
        // outcome below must count only this pass's names.
        let pass_id = uuid::Uuid::new_v4().simple().to_string();
        let pass = &pass_id[..8];
        let mut replacements: Vec<(Vec<u8>, String)> = Vec::new();
        if let Some(pool) = self.provider_pool() {
            let candidate = match self.discover(project, lang).await {
                Ok(inv) => match select_target_candidate(&inv.candidates, target) {
                    Ok(found) => found.cloned(),
                    // An ambiguous target selector leaves no candidate to
                    // condition the prompt on; zero replacements are
                    // requested rather than prompting blind.
                    Err(_) => None,
                },
                // A discovery failure means no candidate either; the pass
                // reports zero replacements instead of guessing.
                Err(_) => None,
            };
            if let Some(candidate) = candidate {
                self.verify_corpus_build_inputs(
                    project,
                    target,
                    EngineKind::AflPlusPlus,
                    "regenerate_dead_seeds",
                )
                .await?;
                #[cfg(feature = "coverage-blockers")]
                let frontier = self.measured_seed_frontier(project, target, lang).await;
                #[cfg(not(feature = "coverage-blockers"))]
                let frontier = Vec::new();
                let sections = Self::seed_prompt_sections(
                    project,
                    &candidate,
                    &workspace,
                    existing_sample,
                    dead_bytes,
                    frontier,
                );
                let prompt = sections.render(&candidate, requested);
                let seeds = self
                    .dispatch_seed_prompt(
                        pool,
                        hf_storage::SeedDraftPurpose::Regenerate,
                        project,
                        target,
                        prompt,
                        requested,
                        "seed_regen",
                    )
                    .await;
                let mut seen = std::collections::HashSet::new();
                for (i, data) in seeds.into_iter().enumerate() {
                    use sha2::Digest as _;
                    let sha = format!("{:x}", sha2::Sha256::digest(&data));
                    if !seen.insert(sha) {
                        continue;
                    }
                    replacements.push((data, format!("regen_{pass}_{i}")));
                }
            }
        }
        let target_id = self.resolve_target_id(project, target, lang).await?;
        self.verify_corpus_build_inputs(
            project,
            target,
            EngineKind::AflPlusPlus,
            "regenerate_dead_seeds",
        )
        .await?;
        let this_pass: std::collections::HashSet<String> =
            replacements.iter().map(|(_, name)| name.clone()).collect();
        if !replacements.is_empty() {
            let seeded = hf_corpus::seed(target_id, &corpus_dir, replacements).await?;
            // `seed` returns the full relisted corpus; only this pass's
            // names are replacements it added.
            outcome.replacements_added = seeded
                .entries
                .iter()
                .filter(|entry| {
                    entry
                        .path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| this_pass.contains(name))
                })
                .count();
        }
        let (_corpus_after, _report_after, verdicts_after) = self
            .measure_corpus_survival(project, target, "regenerate_dead_seeds")
            .await?;
        for (name, verdict) in verdicts_after {
            // Only this pass's names: survivors of earlier passes are not
            // replacements this pass added, and must not inflate the verdicts.
            if !this_pass.contains(&name) {
                continue;
            }
            match verdict {
                hf_engine::showmap::SeedSurvival::Survives => outcome.replacement_survives += 1,
                hf_engine::showmap::SeedSurvival::DiesAtEntry => {
                    outcome.replacement_dies_at_entry += 1;
                }
                hf_engine::showmap::SeedSurvival::NotMeasured => {
                    outcome.replacement_not_measured += 1;
                }
            }
        }
        self.persist_corpus(target_id, &hf_corpus::list(&corpus_dir)?)
            .await?;
        Ok(outcome)
    }
}

#[cfg(feature = "harness-tournament")]
impl ServiceContainer {
    /// Evaluate several harness candidates for one target and rank them on
    /// sandbox evidence.
    ///
    /// Generates one deterministic baseline plus LLM drafts, compiles each
    /// through the existing repair loop, smoke-qualifies each that compiled,
    /// and retains every candidate's evidence. Ranking is deterministic and
    /// objective; the tournament never promotes.
    ///
    /// # Errors
    /// Returns `ClassifiedError::Validation` when the candidate count is out of
    /// range or the target is unknown, or an authorization error. A tournament
    /// in which nothing compiled is a result, not an error.
    pub async fn run_harness_tournament(
        &self,
        req: crate::harness_tournament::HarnessTournamentRequest,
    ) -> Result<crate::harness_tournament::HarnessTournamentResult, ClassifiedError> {
        use crate::harness_tournament::{
            rank_candidates, CandidateOrigin, HarnessCandidateEvidence, HarnessTournamentResult,
            SmokeEvidence, HARNESS_TOURNAMENT_SCHEMA_VERSION, MAX_CANDIDATES,
        };

        // Bound first: each candidate costs a model call and two sandbox runs,
        // so an out-of-range request must not reach either.
        if req.candidates == 0 || req.candidates > MAX_CANDIDATES {
            return Err(ClassifiedError::Validation(format!(
                "a tournament needs between 1 and {MAX_CANDIDATES} candidates, not {}",
                req.candidates
            )));
        }
        let project = std::path::Path::new(&req.project);
        self.compilation_store()?;
        require_fuzzing_harness_engine(req.engine, req.lang)?;
        self.admit_harness_build(project, req.lang).await?;
        self.authorize_recorded(Action::CompileHarness, "harness_tournament", Some(project))
            .await?;

        let inv = self.discover(project, req.lang).await?;
        let candidate = select_target_candidate(&inv.candidates, &req.target)?
            .ok_or_else(|| {
                ClassifiedError::Validation(format!("target '{}' not found", req.target))
            })?
            .clone();

        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, &req.target);
        std::fs::create_dir_all(&workspace)
            .map_err(|e| ClassifiedError::Internal(format!("mkdir: {e}")))?;
        copy_project_sources(project, &workspace);
        self.stage_generated_build_inputs_for_project(project, &workspace)
            .await?;

        // Every candidate builds with the same configured sanitizer (resolved
        // once here): a per-candidate choice would make their smoke evidence
        // incomparable, and `compile_source_with_repair` resolves the same
        // value for its own builds.
        let sanitizer = crate::config::resolve_build_sanitizer(None)
            .map_err(|error| fuzzing_policy_error(&error))?;

        // The deterministic baseline first, then independent model drafts. The
        // drafts differ by sampling, not by prompt, so a losing candidate is
        // never handicapped by a prompt the others did not get. Tournament
        // candidates all take the stock driver shape: the persistent-mode
        // flavor is a deliberate per-target choice on `oxfuzz harness
        // --persistent`, not a tournament axis.
        let mut sources: Vec<(CandidateOrigin, String)> = Vec::with_capacity(req.candidates);
        sources.push((
            CandidateOrigin::Heuristic,
            heuristic_draft(&candidate, req.engine, sanitizer, false)?.source,
        ));
        for _ in 1..req.candidates {
            sources.push((
                CandidateOrigin::Llm,
                self.draft_harness_source(
                    project,
                    &candidate,
                    req.engine,
                    sanitizer,
                    false,
                    // The tournament is not one of the policy-threaded
                    // operations: its model drafts are its own design.
                    AiPolicy::Auto,
                )
                .await?,
            ));
        }

        let mut evidence: Vec<HarnessCandidateEvidence> = Vec::with_capacity(sources.len());
        // Each compiled candidate's POST-REPAIR source: the workspace's final
        // selection must be restored from what actually compiled, never from
        // the original draft (which may never have built).
        let mut compiled_sources: Vec<(usize, String)> = Vec::new();
        for (index, (origin, source)) in sources.into_iter().enumerate() {
            let source_sha256 = sha256_hex(source.as_bytes());
            match self
                .compile_source_with_repair(
                    &candidate,
                    &req.target,
                    req.engine,
                    req.lang,
                    &workspace,
                    source.clone(),
                    req.max_repairs,
                    AiPolicy::Auto,
                )
                .await
            {
                Ok(outcome) => {
                    // Smoke is what separates a hollow harness from a working
                    // one. A smoke that cannot run leaves the evidence absent
                    // rather than inventing a verdict.
                    let smoke = match self
                        .harness_smoke_exact(
                            project,
                            &req.target,
                            req.engine,
                            req.lang,
                            outcome.harness_id,
                            HarnessReviewBypass::NotRequested,
                        )
                        .await
                    {
                        Ok(outcome) => Some(SmokeEvidence {
                            verdict: outcome.verdict.level,
                            execs_per_sec: outcome.summary.execs_per_sec,
                            crashes: outcome.summary.crashes,
                            target_entered: self
                                .measured_target_entry(&req.target, outcome.summary.run_id)
                                .await,
                        }),
                        Err(error) => {
                            tracing::warn!(%error, index, "harness tournament smoke failed");
                            None
                        }
                    };
                    compiled_sources.push((index, outcome.source));
                    evidence.push(HarnessCandidateEvidence {
                        index,
                        origin,
                        source_sha256,
                        compiled: true,
                        repairs_used: outcome.repairs_used,
                        compile_error: None,
                        smoke,
                    });
                }
                Err(error) => {
                    let mut message = error.to_string();
                    message.truncate(MAX_CANDIDATE_ERROR_BYTES);
                    evidence.push(HarnessCandidateEvidence {
                        index,
                        origin,
                        source_sha256,
                        compiled: false,
                        repairs_used: 0,
                        compile_error: Some(message),
                        smoke: None,
                    });
                }
            }
        }

        let ranking = rank_candidates(&evidence);
        let winner_index = ranking
            .iter()
            .copied()
            .find(|index| evidence[*index].compiled);
        // Each compile overwrote the workspace's active-harness marker and
        // binary, so the last candidate's artifacts are in place. Recompile
        // the winner -- from the source that actually compiled -- so the
        // workspace holds the selection the result names. Bookkeeping over
        // already-evaluated evidence, not new evidence; a failure means the
        // workspace does not hold the reported winner, which is an error
        // rather than a silent mismatch.
        if let Some(winner) = winner_index {
            if let Some((_, source)) = compiled_sources
                .iter()
                .find(|(index, _)| *index == winner)
                .cloned()
            {
                self.compile_source_with_repair(
                    &candidate,
                    &req.target,
                    req.engine,
                    req.lang,
                    &workspace,
                    source,
                    0,
                    AiPolicy::Auto,
                )
                .await?;
            }
        }

        Ok(HarnessTournamentResult {
            schema_version: HARNESS_TOURNAMENT_SCHEMA_VERSION,
            candidates: evidence,
            ranking,
            winner_index,
            promoted: false,
        })
    }
}

/// Bound on retained per-candidate compile diagnostics.
#[cfg(feature = "harness-tournament")]
const MAX_CANDIDATE_ERROR_BYTES: usize = 2048;

/// Accepted examples conditioning one draft. Two carry the house style
/// without crowding the target's own context out of the prompt budget
/// (Engineering Protocol 2.4).
const MAX_ACCEPTED_EXAMPLES: usize = 2;

/// Why a clean promotion was refused, naming the other approval when the
/// smoke run found crashes: those are known findings, and the revision can be
/// approved with them kept (`--promote-with-findings`, or the Harness step).
fn crash_free_promotion_refusal(target: &str, smoke_crashes: u32) -> String {
    let base = format!("harness '{target}' cannot be promoted until a crash-free smoke run passes");
    if smoke_crashes > 0 {
        format!(
            "{base}; its smoke run found {smoke_crashes} crash(es), so approve it with its known \
             findings instead (`oxfuzz harness --promote-with-findings`, or Approve with Known \
             Findings in the desktop Harness step)"
        )
    } else {
        base
    }
}

/// Why a generated harness never built, with the repairs that were tried. A
/// build that was not repaired, because none was asked for or none could be
/// made, names no count.
fn build_failure_reason(target: &str, repairs_used: usize, diagnostics: &str) -> String {
    let after = match repairs_used {
        0 => String::new(),
        1 => " after 1 repair attempt".to_string(),
        many => format!(" after {many} repair attempts"),
    };
    format!("harness for '{target}' failed to build{after}: {diagnostics}")
}

#[cfg(test)]
mod build_failure_reason_tests {
    use super::build_failure_reason;

    #[test]
    fn a_build_that_was_not_repaired_names_no_repair_count() {
        assert_eq!(
            build_failure_reason("parse", 0, "harness.c:2:5: error"),
            "harness for 'parse' failed to build: harness.c:2:5: error"
        );
    }

    #[test]
    fn the_repairs_that_were_tried_are_counted_in_plain_words() {
        assert_eq!(
            build_failure_reason("parse", 1, "harness.c:2:5: error"),
            "harness for 'parse' failed to build after 1 repair attempt: harness.c:2:5: error"
        );
        assert_eq!(
            build_failure_reason("parse", 3, "harness.c:2:5: error"),
            "harness for 'parse' failed to build after 3 repair attempts: harness.c:2:5: error"
        );
    }
}

#[cfg(test)]
mod promotion_refusal_tests {
    #[test]
    fn a_crashing_smoke_names_the_known_findings_approval() {
        let message = super::crash_free_promotion_refusal("parse", 2);
        assert!(message.contains("crash-free smoke run passes"), "{message}");
        assert!(message.contains("--promote-with-findings"), "{message}");
        assert!(!super::crash_free_promotion_refusal("parse", 0).contains("known findings"));
    }
}

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}

/// Per-input limit of a shipped harness's smoke test: well under the smoke
/// budget, and long enough for a slow first execution.
const SHIPPED_SMOKE_INPUT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

/// The per-input limit a smoke test adds to the engine's own, if any.
///
/// A drafted harness that hangs is sent back for repair, so its smoke keeps the
/// engine's limit. A shipped one is never repaired: an input that hangs it is a
/// finding, which libFuzzer (1200 seconds by default) records only under a
/// limit shorter than the smoke run.
///
/// # Errors
/// See [`review_facts`].
async fn shipped_smoke_timeout(
    harness: &Harness,
    target: &str,
    project: &Path,
) -> Result<Option<std::time::Duration>, ClassifiedError> {
    if harness.engine != EngineKind::LibFuzzer {
        return Ok(None);
    }
    let facts = review_facts(harness, target, Some(project)).await?;
    Ok(facts.shipped_file.map(|_| SHIPPED_SMOKE_INPUT_TIMEOUT))
}

/// Build the run configuration for harness smoke qualification.
///
/// Smoke is a bounded qualification probe over the exact reviewed source, not
/// a throughput campaign: it runs exactly one engine instance regardless of
/// the operator's CPU allocation, so raising `fuzzing.sandbox.max_cpus`
/// (which puts campaign libFuzzer runs into fork mode and orchestrates AFL++
/// primaries and secondaries) never changes the qualification argv or its
/// exit-code evidence. The same holds for the per-input timeout: smoke keeps
/// each engine's built-in default (`input_timeout: None`) rather than the
/// campaign's `fuzzing.default_timeout_ms`, because a 1s campaign budget could
/// false-fail a slow sanitized harness during qualification.
///
/// # Errors
/// Returns [`ClassifiedError::Harness`] when a Go harness source names no
/// fuzz test for the run to select.
fn smoke_qualification_config(
    harness: &Harness,
    resolved: crate::config::ResolvedFuzzingRun,
    workspace: &Path,
) -> Result<FuzzRunConfig, ClassifiedError> {
    Ok(FuzzRunConfig {
        harness_id: harness.id,
        engine: resolved.engine,
        duration: Some(std::time::Duration::from_secs(resolved.duration_secs)),
        max_mem_mb: resolved.max_mem_mb,
        max_cpus: 1,
        seed_corpus: Some(workspace.join("corpus")),
        sanitizer: harness.sanitizer,
        env: Vec::new(),
        extra_args: Vec::new(),
        seed: None,
        replay_of: None,
        input_manifest_sha256: None,
        input_timeout: None,
        resume: false,
        // Smoke qualification probes the main binary only; a CmpLog companion
        // build is never part of the qualification argv.
        cmplog: false,
        // Qualification feeds the harness the way the campaign will.
        stdin_input: super::triage::CrashReplay::of_source(Some(&harness.source))
            .stdin_input(resolved.engine),
        fuzz_test: super::go_corpus::fuzz_test_of(resolved.engine, &harness.source)?,
    })
}

#[cfg(test)]
mod smoke_config_tests {
    use super::smoke_qualification_config;
    use crate::config::ResolvedFuzzingRun;
    use hf_core::engine::EngineKind;
    use hf_core::harness::{BuildCommand, Harness, HarnessStatus};
    use hf_core::target::{Sanitizer, TargetLanguage};
    use uuid::Uuid;

    fn harness() -> Harness {
        Harness {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            engine: EngineKind::AflPlusPlus,
            source: "int LLVMFuzzerTestOneInput(...)".to_owned(),
            language: TargetLanguage::C,
            build_cmd: BuildCommand {
                compiler: "afl-clang-fast".to_owned(),
                args: Vec::new(),
                output: "fuzz_bin".into(),
                extra_flags: Vec::new(),
            },
            sanitizer: Sanitizer::Address,
            status: HarnessStatus::Draft,
            smoke_run: None,
            custom_mutator: None,
            cmplog: None,
        }
    }

    #[test]
    fn smoke_qualification_stays_single_instance_under_a_raised_ceiling() {
        let resolved = ResolvedFuzzingRun {
            engine: EngineKind::AflPlusPlus,
            duration_secs: 60,
            max_mem_mb: 2048,
            max_cpus: 8,
            timeout_ms: 1000,
            resume: false,
            cmplog: false,
            sanitizer: None,
            seed: None,
        };
        let config =
            smoke_qualification_config(&harness(), resolved, std::path::Path::new("/work"))
                .unwrap();
        // The allocation is pinned: a raised ceiling must not put the
        // qualification probe into multi-instance mode.
        assert_eq!(config.max_cpus, 1);
        // The rest of the resolved policy still applies.
        assert_eq!(config.max_mem_mb, 2048);
        assert_eq!(config.duration, Some(std::time::Duration::from_secs(60)));
        assert_eq!(config.engine, EngineKind::AflPlusPlus);
        assert_eq!(config.fuzz_test, None, "only a Go run names a fuzz test");
    }

    #[test]
    fn smoke_of_a_go_harness_selects_its_fuzz_test_by_name() {
        let resolved = ResolvedFuzzingRun {
            engine: EngineKind::GoNative,
            duration_secs: 60,
            max_mem_mb: 2048,
            max_cpus: 2,
            timeout_ms: 1000,
            resume: false,
            cmplog: false,
            sanitizer: None,
            seed: None,
        };
        let marker = Harness {
            engine: EngineKind::GoNative,
            language: TargetLanguage::Go,
            source: format!(
                "// oxfuzz:package-dir .\n// oxfuzz:go-fuzz-test FuzzReverse reverse_test.go \
                 string sha256:{}\npackage main\n",
                "0".repeat(64)
            ),
            ..harness()
        };
        let config =
            smoke_qualification_config(&marker, resolved, std::path::Path::new("/work")).unwrap();
        assert_eq!(config.fuzz_test.as_deref(), Some("FuzzReverse"));
        // A Go source that names no fuzz test has nothing to select.
        let broken = Harness {
            source: "package main\n".to_owned(),
            ..marker
        };
        assert!(
            smoke_qualification_config(&broken, resolved, std::path::Path::new("/work")).is_err()
        );
    }
}

#[cfg(test)]
mod exact_qualification_tests {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};

    use crate::AiPolicy;
    use hf_core::engine::EngineKind;
    use hf_core::error::ClassifiedError;
    use hf_core::harness::{Harness, HarnessStatus};
    use hf_core::provider::{
        ChatRequest, ChatResponse, ChatStreamResponse, ProviderError, ProviderPool, ProviderStatus,
        RouteRequest,
    };
    use hf_core::runtime::{
        CommandResult, CommandTermination, ImmutableImageReference, ResourceLimits, RuntimeAdapter,
    };
    use hf_core::target::{
        InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
    };
    use uuid::Uuid;

    use super::{harness_binary_name, workspace_dir, HarnessReviewBypass, ServiceContainer};

    const TARGET: &str = "parse_entry";
    const SOURCE: &str = "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }";
    const APPROVING_REVIEW: &str = r#"{"exercises_target":true,"safe_to_execute":true,"reasons":["target receives fuzz input"]}"#;

    #[derive(Default)]
    struct CountingRuntime {
        calls: AtomicUsize,
        pause: Mutex<Option<RuntimePause>>,
    }

    struct RuntimePause {
        shell_command: bool,
        started: tokio::sync::oneshot::Sender<()>,
        release: tokio::sync::oneshot::Receiver<()>,
    }

    impl CountingRuntime {
        fn pause_next_command(
            &self,
            shell_command: bool,
        ) -> (
            tokio::sync::oneshot::Receiver<()>,
            tokio::sync::oneshot::Sender<()>,
        ) {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            *self.pause.lock().unwrap() = Some(RuntimePause {
                shell_command,
                started: started_tx,
                release: release_rx,
            });
            (started_rx, release_tx)
        }
    }

    #[async_trait::async_trait]
    impl RuntimeAdapter for CountingRuntime {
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
            self.calls.fetch_add(1, Ordering::SeqCst);
            let pause = self.pause.lock().unwrap().take();
            if let Some(pause) = pause {
                if pause.shell_command == (cmd.first().is_some_and(|part| part == "sh")) {
                    pause
                        .started
                        .send(())
                        .expect("paused-command observer remains active");
                    pause
                        .release
                        .await
                        .expect("paused-command release sender remains active");
                } else {
                    *self.pause.lock().unwrap() = Some(pause);
                }
            }
            std::fs::create_dir_all(cwd).unwrap();
            Ok(CommandResult {
                exit_code: 0,
                stdout: "DONE cov: 12 ft: 24 corp: 2/8b exec/s: 128".to_owned(),
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: CommandTermination::Completed,
            })
        }

        async fn run_command_streaming(
            &self,
            cmd: &[String],
            cwd: &Path,
            limits: &ResourceLimits,
            _cancel: &tokio_util::sync::CancellationToken,
            _on_line: &hf_core::runtime::LineSink<'_>,
        ) -> Result<CommandResult, ClassifiedError> {
            self.run_command(cmd, cwd, limits).await
        }

        async fn write_file(&self, path: &Path, content: &str) -> Result<(), ClassifiedError> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, content).unwrap();
            Ok(())
        }

        async fn read_file(&self, path: &Path) -> Result<String, ClassifiedError> {
            std::fs::read_to_string(path)
                .map_err(|error| ClassifiedError::Sandbox(error.to_string()))
        }
    }

    struct CountingReviewPool {
        calls: AtomicUsize,
        replace_active_with: Mutex<Option<(PathBuf, Uuid)>>,
    }

    impl CountingReviewPool {
        fn approving() -> Self {
            Self {
                calls: AtomicUsize::new(0),
                replace_active_with: Mutex::new(None),
            }
        }

        fn replace_active_during_review(&self, active_marker: PathBuf, replacement: Uuid) {
            *self.replace_active_with.lock().unwrap() = Some((active_marker, replacement));
        }
    }

    #[async_trait::async_trait]
    impl ProviderPool for CountingReviewPool {
        async fn chat_completion(
            &self,
            _request: &ChatRequest,
            _route: &RouteRequest,
        ) -> Result<ChatResponse, ProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            if let Some((marker, replacement)) = &*self.replace_active_with.lock().unwrap() {
                std::fs::write(marker, replacement.to_string()).unwrap();
            }
            Ok(hf_test_utils::fixtures::make_chat_response(
                APPROVING_REVIEW,
            ))
        }

        async fn chat_completion_stream(
            &self,
            _request: &ChatRequest,
            _route: &RouteRequest,
        ) -> Result<ChatStreamResponse, ProviderError> {
            Err(ProviderError::Other {
                message: "unused".to_owned(),
            })
        }

        fn report_error(&self, _provider_id: &hf_core::types::ProviderId, _error: &ProviderError) {}

        async fn provider_statuses(&self) -> Vec<ProviderStatus> {
            Vec::new()
        }

        async fn freeze(&self, _provider_id: &hf_core::types::ProviderId, _reason: String) {}

        async fn thaw(
            &self,
            _provider_id: &hf_core::types::ProviderId,
        ) -> Result<(), ProviderError> {
            Ok(())
        }
    }

    fn install_workspace() {
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        let root = ROOT.get_or_init(|| {
            let root = std::env::temp_dir().join(format!("oxfuzz-exact-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let canonical = std::fs::canonicalize(&root).unwrap();
            std::fs::write(
                canonical.join(".oxfuzz-workspace.json"),
                serde_json::to_vec(&serde_json::json!({
                    "application": "oxfuzz",
                    "version": 1,
                    "canonical_root": canonical,
                }))
                .unwrap(),
            )
            .unwrap();
            canonical
        });
        std::env::set_var("HF_WORKSPACE_DIR", root);
    }

    fn qualification_test_gate() -> &'static tokio::sync::Mutex<()> {
        ServiceContainer::workspace_environment_test_gate()
    }

    /// Pin config to a private directory with function-coverage collection ON.
    ///
    /// The auto-revert fixture stages its historical harness by hand but
    /// compiles the replacement through the real compile path, so the
    /// replacement's smoke-run config carries a per-run relocated
    /// `LLVM_PROFILE_FILE` destination while the historical one carries none.
    /// Keeping collection on proves the comparability check ignores that
    /// run-scoped difference: neither the checked-in example config
    /// (`collect_function_coverage = true`) nor a developer's per-user config
    /// may change the outcome, but the pinned `true` makes the regression
    /// deterministic instead of host-dependent.
    fn install_coverage_test_config() {
        static DIR: OnceLock<PathBuf> = OnceLock::new();
        let dir = DIR.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("oxfuzz-exact-config-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("oxfuzz.toml"),
                "[fuzzing]\ncollect_function_coverage = true\n",
            )
            .unwrap();
            dir
        });
        std::env::set_var("HF_CONFIG_DIR", dir);
    }

    async fn fixture(
        review: Arc<CountingReviewPool>,
    ) -> (
        tempfile::TempDir,
        Arc<hf_storage::Store>,
        ServiceContainer,
        Arc<CountingRuntime>,
        Uuid,
    ) {
        install_workspace();
        let project = tempfile::tempdir().unwrap();
        let store = Arc::new(
            hf_storage::Store::connect(project.path().join("exact.db"))
                .await
                .unwrap(),
        );
        let runtime = Arc::new(CountingRuntime::default());
        let container = ServiceContainer::new(
            Arc::clone(&runtime) as Arc<dyn RuntimeAdapter>,
            Some(review),
        )
        .with_store(Arc::clone(&store));
        let id = Uuid::new_v4();
        let target_id = Uuid::new_v4();
        let workspace = workspace_dir(project.path(), TARGET);
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(workspace.join("harness.source"), SOURCE).unwrap();
        std::fs::write(workspace.join("harness.active"), id.to_string()).unwrap();
        std::fs::write(
            workspace.join(harness_binary_name(TARGET)),
            b"mock compiled harness",
        )
        .unwrap();
        store
            .upsert_harness(&Harness {
                id,
                target_id,
                engine: EngineKind::LibFuzzer,
                source: SOURCE.to_owned(),
                language: TargetLanguage::C,
                build_cmd: hf_harness::build_command(
                    EngineKind::LibFuzzer,
                    TargetLanguage::C,
                    &harness_binary_name(TARGET),
                    Sanitizer::Address,
                )
                .unwrap(),
                sanitizer: Sanitizer::Address,
                status: HarnessStatus::Compiled,
                smoke_run: None,
                custom_mutator: None,
                cmplog: None,
            })
            .await
            .unwrap();
        store
            .upsert_target(
                &TargetCandidate {
                    id: target_id,
                    project_root: project.path().canonicalize().unwrap(),
                    language: TargetLanguage::C,
                    symbol: TARGET.to_owned(),
                    kind: TargetKind::Parser,
                    location: SourceLocation {
                        file: project.path().join("parse.c"),
                        line: 1,
                        col: 1,
                        end_line: None,
                        end_col: None,
                    },
                    signature: None,
                    input_surface: InputSurface::Bytes,
                    complexity: 1,
                    fit_score: 1.0,
                    sanitizers: vec![Sanitizer::Address],
                    rationale: "exact qualification fixture".to_owned(),
                    reachable_functions: Vec::new(),
                    accumulated_complexity: 1,
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        (project, store, container, runtime, id)
    }

    #[tokio::test]
    async fn exact_review_rejects_another_active_id_and_reuses_durable_evidence() {
        let _gate = qualification_test_gate().lock().await;
        let review = Arc::new(CountingReviewPool::approving());
        let (project, _store, container, _runtime, id) = fixture(Arc::clone(&review)).await;

        let outcome = container
            .harness_review_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                id,
                HarnessReviewBypass::NotRequested,
            )
            .await
            .unwrap();
        assert_eq!(outcome.harness_id, id);
        assert_eq!(outcome.source_sha256, super::sha256_hex(SOURCE.as_bytes()));
        container
            .harness_review_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                id,
                HarnessReviewBypass::NotRequested,
            )
            .await
            .unwrap();
        assert_eq!(review.calls.load(Ordering::SeqCst), 1);

        let error = container
            .harness_review_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                Uuid::new_v4(),
                HarnessReviewBypass::NotRequested,
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("requested harness id"),
            "{error}"
        );
        assert_eq!(review.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn exact_smoke_refuses_a_replaced_active_revision_before_runtime_dispatch() {
        let _gate = qualification_test_gate().lock().await;
        let review = Arc::new(CountingReviewPool::approving());
        let (project, _store, container, runtime, id) = fixture(Arc::clone(&review)).await;
        let mismatch = container
            .harness_smoke_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                Uuid::new_v4(),
                HarnessReviewBypass::NotRequested,
            )
            .await
            .unwrap_err();
        assert!(
            mismatch.to_string().contains("requested harness id"),
            "{mismatch}"
        );
        assert_eq!(review.calls.load(Ordering::SeqCst), 0);
        assert_eq!(runtime.calls.load(Ordering::SeqCst), 0);
        review.replace_active_during_review(
            workspace_dir(project.path(), TARGET).join("harness.active"),
            Uuid::new_v4(),
        );

        let error = container
            .harness_smoke_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                id,
                HarnessReviewBypass::NotRequested,
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("active harness record"),
            "{error}"
        );
        assert_eq!(runtime.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn exact_smoke_refuses_a_changed_persisted_revision_before_dispatch() {
        let _gate = qualification_test_gate().lock().await;
        let review = Arc::new(CountingReviewPool::approving());
        let (project, store, container, runtime, id) = fixture(Arc::clone(&review)).await;
        let mut changed = store.get_harness(id).await.unwrap().unwrap();
        changed.source = "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size == 0; }".to_owned();
        sqlx::query("UPDATE harnesses SET source = ?2, data_json = ?3 WHERE id = ?1")
            .bind(id.to_string())
            .bind(&changed.source)
            .bind(serde_json::to_string(&changed).unwrap())
            .execute(store.pool())
            .await
            .unwrap();

        let error = container
            .harness_smoke_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                id,
                HarnessReviewBypass::NotRequested,
            )
            .await
            .expect_err("a changed record under the active id must fail closed");

        assert!(error.to_string().contains("does not match"), "{error}");
        assert_eq!(review.calls.load(Ordering::SeqCst), 0);
        assert_eq!(runtime.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            store.get_harness(id).await.unwrap().unwrap().status,
            HarnessStatus::Compiled
        );
    }

    #[tokio::test]
    async fn simultaneous_exact_reviews_retain_one_provider_result() {
        let _gate = qualification_test_gate().lock().await;
        let review = Arc::new(CountingReviewPool::approving());
        let (project, store, container, _runtime, id) = fixture(Arc::clone(&review)).await;
        let project_path = project.path().to_path_buf();
        let first = container.harness_review_exact(
            &project_path,
            TARGET,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            id,
            HarnessReviewBypass::NotRequested,
        );
        let second = container.harness_review_exact(
            &project_path,
            TARGET,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            id,
            HarnessReviewBypass::NotRequested,
        );

        let (first, second) = tokio::join!(first, second);
        assert_eq!(first.unwrap().harness_id, id);
        assert_eq!(second.unwrap().harness_id, id);
        assert_eq!(review.calls.load(Ordering::SeqCst), 1);
        assert!(store.harness_ai_review(id).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn the_flag_bypasses_the_review_without_touching_the_provider() {
        let _gate = qualification_test_gate().lock().await;
        let review = Arc::new(CountingReviewPool::approving());
        let (project, store, container, _runtime, id) = fixture(Arc::clone(&review)).await;

        let outcome = container
            .harness_review_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                id,
                HarnessReviewBypass::Requested,
            )
            .await
            .unwrap();
        assert_eq!(outcome.harness_id, id);
        assert_eq!(
            review.calls.load(Ordering::SeqCst),
            0,
            "an opted-in bypass must not call the provider"
        );

        let record = store
            .harness_ai_review(id)
            .await
            .unwrap()
            .expect("the bypass persists a marked review record");
        assert!(record.review_json.contains("\"verdict\":\"bypassed\""));
        assert!(record.review_json.contains("\"reviewer\":\"none\""));
        assert!(record
            .review_json
            .contains("\"bypass_source\":\"cli_flag\""));
        assert_eq!(record.source_sha256, super::sha256_hex(SOURCE.as_bytes()));

        // The durable marker is the review-of-record for this exact revision:
        // a later review without the flag reuses it and still makes no call.
        container
            .harness_review_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                id,
                HarnessReviewBypass::NotRequested,
            )
            .await
            .expect("the persisted bypass marker satisfies later reviews of this revision");
        assert_eq!(review.calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn the_flag_does_not_overturn_a_persisted_negative_review() {
        let _gate = qualification_test_gate().lock().await;
        let review = Arc::new(CountingReviewPool::approving());
        let (project, store, container, _runtime, id) = fixture(review).await;
        // A negative model verdict persisted for this exact revision: the
        // bypass flag skips performing a review, never overturns one.
        let refusing =
            r#"{"exercises_target":true,"safe_to_execute":false,"reasons":["spawns a shell"]}"#;
        let evidence = crate::harness_review::HarnessAiReviewEvidence {
            schema_version: crate::harness_review::HARNESS_AI_REVIEW_SCHEMA_VERSION,
            prompt_version: crate::harness_review::HARNESS_AI_REVIEW_PROMPT_VERSION,
            target: TARGET.to_owned(),
            facts: hf_prompt::HarnessReviewFacts::default(),
            opinion: crate::harness_review::HarnessPreExecutionOpinion {
                exercises_target: true,
                safe_to_execute: false,
                reasons: vec!["spawns a shell".to_owned()],
            },
            response: hf_test_utils::fixtures::make_chat_response(refusing),
        };
        let binary = workspace_dir(project.path(), TARGET).join(harness_binary_name(TARGET));
        store
            .record_harness_ai_review(&hf_storage::HarnessAiReviewRecord {
                harness_id: id,
                source_sha256: super::sha256_hex(SOURCE.as_bytes()),
                binary_sha256: super::sha256_hex(&std::fs::read(&binary).unwrap()),
                review_json: serde_json::to_string(&evidence).unwrap(),
                reviewed_at: chrono::Utc::now(),
            })
            .await
            .unwrap();

        let error = container
            .harness_review_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                id,
                HarnessReviewBypass::Requested,
            )
            .await
            .expect_err("a recorded negative verdict must survive the bypass flag");
        assert!(error.to_string().contains("refused"), "{error}");
    }

    #[tokio::test]
    async fn exact_promotion_completes_with_a_waiting_workspace_cleanup() {
        let _gate = qualification_test_gate().lock().await;
        let review = Arc::new(CountingReviewPool::approving());
        let (project, store, container, _runtime, id) = fixture(review).await;
        container
            .harness_smoke(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
            )
            .await
            .unwrap();
        let harness = store.get_harness(id).await.unwrap().unwrap();
        let (_, source_sha256, binary_sha256) = super::qualification_evidence(&harness).unwrap();

        let workspace_operation = container.acquire_workspace_operation().await.unwrap();
        let project_root = super::canonical_project_root(project.path()).unwrap();
        let target_revision = container
            .acquire_target_revision(project_root.as_path(), TARGET)
            .await
            .unwrap();
        let (_, workspace_gate) = super::super::workspace::workspace_operation_gate(
            &super::super::workspace::workspace_root(),
        )
        .unwrap();
        let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
        let (acquired_tx, acquired_rx) = tokio::sync::oneshot::channel();
        let cleanup = tokio::spawn(async move {
            waiting_tx.send(()).expect("cleanup waiter remains active");
            let _cleanup = workspace_gate.write_owned().await;
            acquired_tx
                .send(())
                .expect("cleanup acquisition observer remains active");
        });
        waiting_rx.await.unwrap();
        tokio::task::yield_now().await;

        let promoted = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            container.harness_promote_locked(
                project_root.as_path(),
                TARGET,
                EngineKind::LibFuzzer,
                Some(super::ExactPromotion {
                    harness_id: id,
                    source_sha256,
                    binary_sha256,
                }),
            ),
        )
        .await
        .expect("promotion must not try to take a nested workspace read")
        .unwrap();
        assert_eq!(promoted.status, HarnessStatus::Promoted);

        drop(target_revision);
        drop(workspace_operation);
        tokio::time::timeout(std::time::Duration::from_secs(1), acquired_rx)
            .await
            .expect("cleanup must acquire after promotion releases its read")
            .unwrap();
        cleanup.await.unwrap();
    }

    #[tokio::test]
    async fn campaign_releases_workspace_lease_before_each_independently_guarded_run() {
        let _gate = qualification_test_gate().lock().await;
        let (project, _store, container, _runtime, _harness) = promoted_fixture().await;
        let (_, workspace_gate) = super::super::workspace::workspace_operation_gate(
            &super::super::workspace::workspace_root(),
        )
        .unwrap();
        let iterations = AtomicUsize::new(0);
        let progress = |progress| {
            if matches!(progress, hf_core::engine::FuzzProgress::LogLine(line)
                if line.starts_with("--- campaign iteration "))
            {
                // This synchronous acquisition detects an enclosing read lease
                // directly, without timing database or filesystem work.
                let _cleanup = Arc::clone(&workspace_gate).try_write_owned().expect(
                    "campaign must release its workspace lease before entering a guarded run",
                );
                iterations.fetch_add(1, Ordering::SeqCst);
            }
        };
        let outcome = container
            .without_provider_pool()
            .run_campaign_observed(
                project.path(),
                Some(TARGET),
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                1,
                None,
                None,
                None,
                // The lease probe carries no explicit seed.
                None,
                None,
                2,
                &progress,
            )
            .await
            .expect("campaign stages complete with independent workspace leases");
        assert_eq!(outcome.iterations, 2);
        assert_eq!(iterations.load(Ordering::SeqCst), 2);
    }

    async fn promoted_fixture() -> (
        tempfile::TempDir,
        Arc<hf_storage::Store>,
        ServiceContainer,
        Arc<CountingRuntime>,
        Harness,
    ) {
        let review = Arc::new(CountingReviewPool::approving());
        let (project, store, container, runtime, _id) = fixture(review).await;
        let compiled = store.list_all_harnesses().await.unwrap().pop().unwrap();
        store
            .upsert_target(
                &TargetCandidate {
                    id: compiled.target_id,
                    project_root: project.path().canonicalize().unwrap(),
                    language: TargetLanguage::C,
                    symbol: TARGET.to_owned(),
                    kind: TargetKind::Parser,
                    location: SourceLocation {
                        file: project.path().join("parse.c"),
                        line: 1,
                        col: 1,
                        end_line: None,
                        end_col: None,
                    },
                    signature: None,
                    input_surface: InputSurface::Bytes,
                    complexity: 1,
                    fit_score: 1.0,
                    sanitizers: vec![Sanitizer::Address],
                    rationale: "test target".to_owned(),
                    reachable_functions: Vec::new(),
                    accumulated_complexity: 1,
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        container
            .harness_smoke(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
            )
            .await
            .unwrap();
        let promoted = container
            .harness_promote(project.path(), TARGET, EngineKind::LibFuzzer)
            .await
            .unwrap();
        (project, store, container, runtime, promoted)
    }

    async fn install_different_promoted_revision(
        project: &tempfile::TempDir,
        store: &Arc<hf_storage::Store>,
        container: &ServiceContainer,
        previous: &Harness,
    ) -> Harness {
        let candidate = store
            .list_all_targets()
            .await
            .unwrap()
            .into_iter()
            .find(|candidate| candidate.id == previous.target_id)
            .unwrap();
        let workspace = workspace_dir(project.path(), TARGET);
        let replacement_source = "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size > 1 && data[1]; }";
        container
            .compile_source_with_repair(
                &candidate,
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                &workspace,
                replacement_source.to_owned(),
                0,
                AiPolicy::Auto,
            )
            .await
            .unwrap();
        std::fs::write(
            workspace.join(harness_binary_name(TARGET)),
            b"mock compiled replacement harness",
        )
        .unwrap();
        container
            .harness_smoke(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
            )
            .await
            .unwrap();
        let replacement = container
            .harness_promote(project.path(), TARGET, EngineKind::LibFuzzer)
            .await
            .unwrap();

        let (_, previous_source, previous_binary) =
            super::qualification_evidence(previous).unwrap();
        let (_, replacement_source, replacement_binary) =
            super::qualification_evidence(&replacement).unwrap();
        assert_ne!(replacement.id, previous.id);
        assert_ne!(replacement_source, previous_source);
        assert_ne!(replacement_binary, previous_binary);
        replacement
    }

    async fn persist_campaign_run(
        project: &tempfile::TempDir,
        store: &hf_storage::Store,
        harness: &Harness,
        edges: u64,
        started_at: chrono::DateTime<chrono::Utc>,
    ) -> hf_storage::RunRecord {
        let (qualification_run_id, source_sha256, binary_sha256) =
            super::qualification_evidence(harness).unwrap();
        let qualification_run = store.get_run(qualification_run_id).await.unwrap().unwrap();
        let mut config = qualification_run.config.unwrap();
        config.harness_id = harness.id;
        let mut run = hf_storage::RunRecord::new(
            project.path().to_string_lossy(),
            harness.engine,
            Some(config),
            started_at,
        );
        run.status = hf_storage::RunStatus::Done;
        run.ended_at = Some(started_at + chrono::Duration::seconds(1));
        run.edges = Some(edges);
        run.harness_rev = Some(source_sha256.to_owned());
        run.binary_rev = Some(binary_sha256.to_owned());
        run.context_rev = Some("c".repeat(64));
        run.evidence_dir = Some(format!("runs/{}/out", run.id));

        let workspace = workspace_dir(project.path(), TARGET);
        let input = workspace
            .join("runs")
            .join(run.id.to_string())
            .join("input");
        std::fs::create_dir_all(&input).unwrap();
        std::fs::create_dir_all(workspace.join("runs").join(run.id.to_string()).join("out"))
            .unwrap();
        std::fs::write(input.join("harness.source"), &harness.source).unwrap();
        std::fs::copy(
            workspace
                .join("runs")
                .join(qualification_run_id.to_string())
                .join("input/harness"),
            input.join("harness"),
        )
        .unwrap();
        store.insert_run(&run).await.unwrap();
        run
    }

    #[tokio::test]
    async fn conditional_revert_rejects_a_newer_harness_id_without_mutation() {
        let _gate = qualification_test_gate().lock().await;
        let (project, store, container, _runtime, active) = promoted_fixture().await;
        let (qualification_run, source_sha256, binary_sha256) = {
            let (run, source, binary) = super::qualification_evidence(&active).unwrap();
            (run, source.to_owned(), binary.to_owned())
        };
        let workspace = workspace_dir(project.path(), TARGET);
        let before_source = std::fs::read(workspace.join("harness.source")).unwrap();
        let before_binary = std::fs::read(workspace.join(harness_binary_name(TARGET))).unwrap();
        let before_marker = std::fs::read(workspace.join("harness.active")).unwrap();
        let before_row_ids = store
            .list_harnesses(active.target_id)
            .await
            .unwrap()
            .into_iter()
            .map(|harness| harness.id)
            .collect::<Vec<_>>();
        let before_approval = store
            .harness_approval(active.id, &source_sha256, &binary_sha256)
            .await
            .unwrap();

        let mut newer = active.clone();
        newer.id = Uuid::new_v4();
        store.upsert_harness(&newer).await.unwrap();
        std::fs::write(workspace.join("harness.active"), newer.id.to_string()).unwrap();
        let marker_after_newer = std::fs::read(workspace.join("harness.active")).unwrap();

        let error = container
            .revert_harness_from_run_if_current(
                &qualification_run.to_string(),
                Some(super::super::policy::CurrentHarnessEvidence {
                    id: active.id,
                    source_sha256: &source_sha256,
                    binary_sha256: &binary_sha256,
                }),
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("active harness changed"),
            "{error}"
        );
        assert_eq!(
            std::fs::read(workspace.join("harness.source")).unwrap(),
            before_source
        );
        assert_eq!(
            std::fs::read(workspace.join(harness_binary_name(TARGET))).unwrap(),
            before_binary
        );
        assert_eq!(
            std::fs::read(workspace.join("harness.active")).unwrap(),
            marker_after_newer
        );
        assert_eq!(
            store
                .list_harnesses(active.target_id)
                .await
                .unwrap()
                .into_iter()
                .map(|harness| harness.id)
                .collect::<Vec<_>>(),
            [before_row_ids, vec![newer.id]].concat()
        );
        assert_eq!(
            store
                .harness_approval(active.id, &source_sha256, &binary_sha256)
                .await
                .unwrap(),
            before_approval
        );
        assert_ne!(before_marker, marker_after_newer);
    }

    #[tokio::test]
    async fn conditional_revert_rejects_changed_current_binary_without_mutation() {
        let _gate = qualification_test_gate().lock().await;
        let (project, store, container, _runtime, active) = promoted_fixture().await;
        let (qualification_run, source_sha256, binary_sha256) =
            super::qualification_evidence(&active).unwrap();
        let workspace = workspace_dir(project.path(), TARGET);
        let before_source = std::fs::read(workspace.join("harness.source")).unwrap();
        let before_marker = std::fs::read(workspace.join("harness.active")).unwrap();
        let before_row_ids = store
            .list_harnesses(active.target_id)
            .await
            .unwrap()
            .into_iter()
            .map(|harness| harness.id)
            .collect::<Vec<_>>();
        let before_approval = store
            .harness_approval(active.id, source_sha256, binary_sha256)
            .await
            .unwrap();
        std::fs::write(
            workspace.join(harness_binary_name(TARGET)),
            b"changed executable",
        )
        .unwrap();
        let changed_binary = std::fs::read(workspace.join(harness_binary_name(TARGET))).unwrap();

        assert!(container
            .revert_harness_from_run_if_current(
                &qualification_run.to_string(),
                Some(super::super::policy::CurrentHarnessEvidence {
                    id: active.id,
                    source_sha256,
                    binary_sha256,
                }),
            )
            .await
            .is_err());
        assert_eq!(
            std::fs::read(workspace.join("harness.source")).unwrap(),
            before_source
        );
        assert_eq!(
            std::fs::read(workspace.join(harness_binary_name(TARGET))).unwrap(),
            changed_binary
        );
        assert_eq!(
            std::fs::read(workspace.join("harness.active")).unwrap(),
            before_marker
        );
        assert_eq!(
            store
                .list_harnesses(active.target_id)
                .await
                .unwrap()
                .into_iter()
                .map(|harness| harness.id)
                .collect::<Vec<_>>(),
            before_row_ids
        );
        assert_eq!(
            store
                .harness_approval(active.id, source_sha256, binary_sha256)
                .await
                .unwrap(),
            before_approval
        );
    }

    #[tokio::test]
    async fn normal_auto_revert_completes_after_a_queued_workspace_cleanup() {
        let _gate = qualification_test_gate().lock().await;
        // Function-coverage collection stays ON: the replacement's smoke-run
        // config carries a per-run relocated `LLVM_PROFILE_FILE` destination
        // while the historical one carries none. The revert below proves the
        // comparability check reaches its decision point regardless.
        install_coverage_test_config();
        let (project, store, container, _runtime, historical) = promoted_fixture().await;
        let active =
            install_different_promoted_revision(&project, &store, &container, &historical).await;
        let now = chrono::Utc::now();
        let baseline = persist_campaign_run(
            &project,
            &store,
            &historical,
            100,
            now - chrono::Duration::seconds(2),
        )
        .await;
        let current = persist_campaign_run(
            &project,
            &store,
            &active,
            50,
            now - chrono::Duration::seconds(1),
        )
        .await;
        // Non-vacuous fixture: with collection on, the replacement's campaign
        // config carries its smoke run's relocated `LLVM_PROFILE_FILE`
        // destination while the historical one carries no profile entry. The
        // verbatim environments differ; only the comparability contract may
        // call them the same experiment.
        let baseline_env = &baseline.config.as_ref().unwrap().env;
        let current_env = &current.config.as_ref().unwrap().env;
        assert!(
            current_env
                .iter()
                .any(|(key, _)| key == super::super::function_coverage::PROFILE_ENV_KEY),
            "the replacement run must persist a profile destination: {current_env:?}"
        );
        assert_ne!(
            baseline_env, current_env,
            "the fixture must exercise the run-scoped environment difference"
        );
        container
            .set_project_auto_revert_override(project.path(), true, 20.0, false)
            .await
            .unwrap();
        let (_, source_sha256, binary_sha256) = super::qualification_evidence(&active).unwrap();
        let held = container.acquire_workspace_operation().await.unwrap();
        let (_, workspace_gate) = super::super::workspace::workspace_operation_gate(
            &super::super::workspace::workspace_root(),
        )
        .unwrap();
        let (queued_tx, queued_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let cleanup = tokio::spawn(async move {
            let _cleanup = workspace_gate.write_owned().await;
            queued_tx
                .send(())
                .expect("queued-cleanup observer remains active");
            release_rx
                .await
                .expect("queued-cleanup release sender remains active");
        });
        tokio::task::yield_now().await;
        drop(held);
        queued_rx.await.unwrap();

        let worker = container.clone();
        let project_path = project.path().to_path_buf();
        let expected_source = source_sha256.to_owned();
        let expected_binary = binary_sha256.to_owned();
        let mut revert = tokio::spawn(async move {
            worker
                .maybe_auto_revert(
                    &project_path,
                    TARGET,
                    current.id,
                    50,
                    Some(&expected_source),
                    Some(&expected_binary),
                )
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(25), &mut revert)
                .await
                .is_err(),
            "normal auto-revert must wait behind the queued cleanup writer"
        );
        release_tx
            .send(())
            .expect("queued cleanup remains active until release");
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(1), &mut revert)
            .await
            .expect("normal auto-revert must complete after cleanup releases the writer lease")
            .unwrap()
            .expect("the non-notify policy must return its applied reversion");
        assert!(outcome.reverted);
        assert_eq!(outcome.reverted_to_run, baseline.id.to_string());
        assert_eq!(
            super::read_current_harness_id(&workspace_dir(project.path(), TARGET)),
            Some(historical.id)
        );
        cleanup.await.unwrap();
    }

    #[tokio::test]
    async fn cached_coverage_holds_the_revision_lease_through_adapter_dispatch() {
        let _gate = qualification_test_gate().lock().await;
        let (project, store, container, runtime, historical) = promoted_fixture().await;
        let active =
            install_different_promoted_revision(&project, &store, &container, &historical).await;
        let workspace = workspace_dir(project.path(), TARGET);
        std::fs::write(workspace.join("harness.c"), SOURCE).unwrap();
        let (started, release) = runtime.pause_next_command(true);
        let project_path = project.path().to_path_buf();
        let coverage_container = container.clone();
        let mut coverage = tokio::spawn(async move {
            coverage_container
                .coverage_uncovered(&project_path, TARGET)
                .await
        });
        started.await.unwrap();
        let (run, _, _) = super::qualification_evidence(&historical).unwrap();
        let (_, active_source, active_binary) = super::qualification_evidence(&active).unwrap();
        let worker = container.clone();
        let run_id = run.to_string();
        let source = active_source.to_owned();
        let binary = active_binary.to_owned();
        let mut revert = tokio::spawn(async move {
            worker
                .revert_harness_from_run_if_current(
                    &run_id,
                    Some(super::super::policy::CurrentHarnessEvidence {
                        id: active.id,
                        source_sha256: &source,
                        binary_sha256: &binary,
                    }),
                )
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(25), &mut revert)
                .await
                .is_err()
        );
        release
            .send(())
            .expect("paused coverage operation remains active until release");
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut coverage)
            .await
            .unwrap()
            .unwrap();
        let reverted = tokio::time::timeout(std::time::Duration::from_secs(1), &mut revert)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reverted.harness_id, historical.id);
        assert_ne!(reverted.harness_id, active.id);
    }

    /// A crash triage checks its directories in the target's workspace and
    /// then writes into them. A build of the same target mounts that
    /// workspace writable, so the two must not run at once: the triage
    /// waits for whoever holds the target's revision, and starts nothing in
    /// the sandbox until then.
    #[tokio::test]
    async fn crash_triage_waits_for_the_revision_lease() {
        let _gate = qualification_test_gate().lock().await;
        let (project, _store, container, runtime, promoted) = promoted_fixture().await;
        let workspace = workspace_dir(project.path(), TARGET);
        let (run, _, _) = super::qualification_evidence(&promoted).unwrap();
        let output = workspace.join("runs").join(run.to_string()).join("out");
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("crash-input"), b"input").unwrap();

        let workspace_operation = container.acquire_workspace_operation().await.unwrap();
        let revision = container
            .acquire_target_revision(project.path(), TARGET)
            .await
            .unwrap();
        let before = runtime.calls.load(Ordering::SeqCst);
        let project_path = project.path().to_path_buf();
        let worker = container.clone();
        let mut triage = tokio::spawn(async move {
            worker
                .triage_run(&project_path, TARGET, run, crate::AiPolicy::Off)
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut triage)
                .await
                .is_err(),
            "the triage ran while the revision was held"
        );
        assert_eq!(
            runtime.calls.load(Ordering::SeqCst),
            before,
            "the triage reached the sandbox while the revision was held"
        );

        drop(revision);
        drop(workspace_operation);
        tokio::time::timeout(std::time::Duration::from_secs(5), &mut triage)
            .await
            .expect("the triage goes on once the revision is free")
            .unwrap()
            .unwrap();
    }

    /// A campaign gives its target back when its run ends and triages the run
    /// next. Another oxfuzz process that takes the target in between, for a
    /// build or a coverage export, made that triage fail, and the finished
    /// campaign was reported as failed. The campaign's own triage waits for
    /// the other process; a triage someone asks for is still told at once
    /// that the target is busy.
    #[tokio::test]
    async fn a_campaigns_own_triage_waits_for_a_target_another_process_holds() {
        let _gate = qualification_test_gate().lock().await;
        let (project, _store, container, _runtime, promoted) = promoted_fixture().await;
        let workspace = workspace_dir(project.path(), TARGET);
        let (run, _, _) = super::qualification_evidence(&promoted).unwrap();
        let output = workspace.join("runs").join(run.to_string()).join("out");
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("crash-input"), b"input").unwrap();
        let other_process = super::super::workspace::target_revision_lock_file(
            &std::fs::canonicalize(&workspace).unwrap(),
        )
        .unwrap();
        other_process.try_lock().unwrap();

        let asked = container
            .triage_run(project.path(), TARGET, run, crate::AiPolicy::Off)
            .await
            .unwrap_err();
        assert!(
            asked
                .to_string()
                .contains(super::super::TARGET_REVISION_BUSY_MESSAGE),
            "{asked}"
        );

        let worker = container.clone();
        let project_path = project.path().to_path_buf();
        let mut triage = tokio::spawn(async move {
            worker
                .triage_run_waiting(
                    &project_path,
                    TARGET,
                    run,
                    crate::AiPolicy::Off,
                    super::super::triage::TargetWait::UntilFree,
                )
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(400), &mut triage)
                .await
                .is_err(),
            "the campaign's triage ended while the target was held"
        );
        drop(other_process);
        tokio::time::timeout(std::time::Duration::from_secs(5), triage)
            .await
            .expect("the triage goes on once the other process is done")
            .unwrap()
            .unwrap();
    }

    /// A bisection replays the promoted harness on a crash input, and takes
    /// both from the target's workspace along with the list of units the
    /// build linked. It asked for the harness under the target's revision
    /// and then read the rest with nothing held, so a build of the target
    /// could change the workspace in between. All of it is read under one
    /// hold of the revision.
    #[cfg(feature = "crash-bisection")]
    #[tokio::test]
    async fn bisection_takes_its_evidence_under_the_revision_lease() {
        let _gate = qualification_test_gate().lock().await;
        let (project, _store, container, _runtime, promoted) = promoted_fixture().await;
        let workspace = workspace_dir(project.path(), TARGET);
        let input = workspace.join("crash-input");
        std::fs::write(&input, b"input").unwrap();
        let generated = tempfile::tempdir().unwrap();

        let _workspace_operation = container.acquire_workspace_operation().await.unwrap();
        let revision = container
            .acquire_target_revision(project.path(), TARGET)
            .await
            .unwrap();
        let worker = container.clone();
        let project_path = project.path().to_path_buf();
        let generated_dir = generated.path().to_path_buf();
        let engine = promoted.engine;
        let mut evidence = tokio::spawn(async move {
            worker
                .bisection_evidence(&project_path, TARGET, engine, &input, &generated_dir)
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), &mut evidence)
                .await
                .is_err(),
            "the bisection read the workspace while the revision was held"
        );

        drop(revision);
        let (harness, input) = tokio::time::timeout(std::time::Duration::from_secs(5), evidence)
            .await
            .expect("the bisection goes on once the revision is free")
            .unwrap()
            .unwrap();
        assert_eq!(harness.id, promoted.id);
        assert_eq!(input, b"input");
    }

    #[tokio::test]
    async fn regression_replay_holds_the_revision_lease_through_adapter_dispatch() {
        let _gate = qualification_test_gate().lock().await;
        let (project, store, container, runtime, historical) = promoted_fixture().await;
        let active =
            install_different_promoted_revision(&project, &store, &container, &historical).await;
        let workspace = workspace_dir(project.path(), TARGET);
        let (qualification_run, _, _) = super::qualification_evidence(&active).unwrap();
        let (historical_run, _, _) = super::qualification_evidence(&historical).unwrap();
        let (_, source, binary) = super::qualification_evidence(&active).unwrap();
        let output = workspace
            .join("runs")
            .join(qualification_run.to_string())
            .join("out");
        std::fs::create_dir_all(&output).unwrap();
        std::fs::write(output.join("crash-input"), b"input").unwrap();
        let (started, release) = runtime.pause_next_command(false);
        let project_path = project.path().to_path_buf();
        let replay_container = container.clone();
        let mut replay = tokio::spawn(async move {
            replay_container
                .verify_regressions(&project_path, TARGET)
                .await
        });
        started.await.unwrap();
        let worker = container.clone();
        let run_id = historical_run.to_string();
        let source = source.to_owned();
        let binary = binary.to_owned();
        let mut revert = tokio::spawn(async move {
            worker
                .revert_harness_from_run_if_current(
                    &run_id,
                    Some(super::super::policy::CurrentHarnessEvidence {
                        id: active.id,
                        source_sha256: &source,
                        binary_sha256: &binary,
                    }),
                )
                .await
        });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(25), &mut revert)
                .await
                .is_err()
        );
        release
            .send(())
            .expect("paused regression replay remains active until release");
        tokio::time::timeout(std::time::Duration::from_secs(1), &mut replay)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let reverted = tokio::time::timeout(std::time::Duration::from_secs(1), &mut revert)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(reverted.harness_id, historical.id);
        assert_ne!(reverted.harness_id, active.id);
    }

    #[tokio::test]
    async fn exact_promotion_rejects_mismatched_evidence_without_status_mutation() {
        let _gate = qualification_test_gate().lock().await;
        let review = Arc::new(CountingReviewPool::approving());
        let (project, store, container, _runtime, id) = fixture(review).await;
        container
            .harness_smoke(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
            )
            .await
            .unwrap();
        let harness = store.get_harness(id).await.unwrap().unwrap();
        let (_, source_sha256, binary_sha256) = super::qualification_evidence(&harness).unwrap();

        for (expected_id, source, binary) in [
            (Uuid::new_v4(), source_sha256, binary_sha256),
            (id, "0", binary_sha256),
            (id, source_sha256, "0"),
        ] {
            assert!(container
                .harness_promote_exact(
                    project.path(),
                    TARGET,
                    EngineKind::LibFuzzer,
                    expected_id,
                    source,
                    binary
                )
                .await
                .is_err());
            assert_eq!(
                store.get_harness(id).await.unwrap().unwrap().status,
                HarnessStatus::SmokePassed
            );
        }

        let promoted = container
            .harness_promote_exact(
                project.path(),
                TARGET,
                EngineKind::LibFuzzer,
                id,
                source_sha256,
                binary_sha256,
            )
            .await
            .unwrap();
        assert_eq!(promoted.status, HarnessStatus::Promoted);
    }
}

#[cfg(test)]
mod seed_dispatch_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use hf_core::provider::{
        ChatRequest, ChatResponse, ChatStreamResponse, ProviderError, ProviderPool, ProviderStatus,
        RouteRequest,
    };

    use super::ServiceContainer;

    /// A pool that counts the completions dispatched to it.
    struct CountingPool {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl ProviderPool for CountingPool {
        async fn chat_completion(
            &self,
            _request: &ChatRequest,
            _route: &RouteRequest,
        ) -> Result<ChatResponse, ProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(hf_test_utils::fixtures::make_chat_response(
                r#"["89504e47"]"#,
            ))
        }

        async fn chat_completion_stream(
            &self,
            _request: &ChatRequest,
            _route: &RouteRequest,
        ) -> Result<ChatStreamResponse, ProviderError> {
            Err(ProviderError::Other {
                message: "streaming is not used by the seed dispatch tests".to_owned(),
            })
        }

        fn report_error(&self, _provider_id: &hf_core::types::ProviderId, _error: &ProviderError) {}

        async fn provider_statuses(&self) -> Vec<ProviderStatus> {
            Vec::new()
        }

        async fn freeze(&self, _provider_id: &hf_core::types::ProviderId, _reason: String) {}

        async fn thaw(
            &self,
            _provider_id: &hf_core::types::ProviderId,
        ) -> Result<(), ProviderError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn a_seed_prompt_retention_failure_dispatches_nothing() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        let store = Arc::new(
            hf_storage::Store::connect(directory.path().join("seed.db"))
                .await
                .unwrap(),
        );
        let pool = Arc::new(CountingPool {
            calls: AtomicUsize::new(0),
        });
        let container = ServiceContainer::new(
            Arc::new(hf_runtime::StubRuntime),
            Some(Arc::clone(&pool) as Arc<dyn ProviderPool>),
        )
        .with_store(Arc::clone(&store));
        // Closing the pool makes the retention insert fail: the storage
        // failure both seed paths must survive without dispatching.
        store.pool().close().await;

        let seeds = container
            .dispatch_seed_prompt(
                Arc::clone(&pool) as Arc<dyn ProviderPool>,
                hf_storage::SeedDraftPurpose::Initial,
                &project,
                "parse_entry",
                "You are the seed-corpus author for oxfuzz.".to_owned(),
                8,
                "seed_gen",
            )
            .await;

        assert!(seeds.is_empty(), "a retention failure yields no seeds");
        assert_eq!(
            pool.calls.load(Ordering::SeqCst),
            0,
            "an unretained prompt is never dispatched"
        );
    }
}

#[cfg(test)]
mod smoke_run_stats_tests {
    use super::smoke_run_stats;

    fn summary(execs_per_sec: f64) -> hf_core::harness::SmokeRunSummary {
        serde_json::from_value(serde_json::json!({
            "duration_secs": 10,
            "execs_per_sec": execs_per_sec,
            "crashes": 1,
            "passed": false,
        }))
        .unwrap()
    }

    #[test]
    fn a_smoke_that_measured_no_rate_stores_none_not_zero() {
        assert_eq!(smoke_run_stats(&summary(0.0), None).execs_per_sec, None);
        assert_eq!(
            smoke_run_stats(&summary(512.0), None).execs_per_sec,
            Some(512.0)
        );
    }

    /// A live honggfuzz smoke on `utf8_decoder` stored 0 edges and no total
    /// while its statistics file said 13 edges and 197,178 executions.
    #[test]
    fn a_smoke_keeps_the_engine_reported_coverage_and_total() {
        let figures = super::super::engine_figures::EngineFigures {
            edges: Some(13),
            execs_total: Some(197_178),
            saved_crashes: Some(1),
        };
        let stats = smoke_run_stats(&summary(3232.0), Some(figures));
        assert_eq!(stats.edges, Some(13));
        assert_eq!(stats.execs_total, Some(197_178));
        assert_eq!(stats.crashes, 1);
        let unknown = smoke_run_stats(&summary(3232.0), None);
        assert_eq!(unknown.edges, None, "unreported coverage is unknown, not 0");
    }
}
