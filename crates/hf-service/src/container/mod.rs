//! Central dependency container -- shared by all presentation layers.
//!
//! Mirrors the `y-service::ServiceContainer` pattern: the GUI, CLI, and
//! web API all construct one container and call service methods through it.
//! This keeps business logic out of presentation crates (Engineering Protocol 2.9) and
//! ensures every build / fuzz run goes through `hf-runtime` sandboxing
//! (Engineering Protocol 2.12).

use crate::advisory_lock::unlock_advisory_file;

#[cfg(feature = "ai-target-ranking")]
mod ai_target_ranking;
mod bug_report;
pub(crate) mod build_context;
mod campaign_allocation;
#[cfg(feature = "campaign-health")]
mod campaign_health;
#[cfg(feature = "campaign-trust")]
mod campaign_trust;
mod chat;
pub(crate) mod chat_turn;
#[cfg(feature = "ai-target-ranking")]
pub use ai_target_ranking::{RankedDiscoveryResult, RankedDiscoveryStatus, RankedInventoryAdvice};
mod operation_registry;
pub use operation_registry::OperationCancelOutcome;
#[cfg(feature = "binary-only-fuzzing")]
mod binary_assist;
#[cfg(feature = "binary-only-fuzzing")]
mod binary_disasm;
#[cfg(feature = "binary-only-fuzzing")]
mod binary_issue;
#[cfg(feature = "binary-only-fuzzing")]
mod binary_only;
#[cfg(feature = "binary-only-fuzzing")]
pub(crate) mod binary_profile;
#[cfg(feature = "binary-only-fuzzing")]
mod binary_sessions;
#[cfg(feature = "crash-bisection")]
mod bisect;
#[cfg(feature = "clang-analysis")]
mod clang_analysis;
#[cfg(feature = "concolic-enrichment")]
mod concolic;
mod corpus;
#[cfg(feature = "binary-only-fuzzing")]
pub use binary_assist::{BinaryExplanation, BinarySeedDraft, SeedPreview};
#[cfg(feature = "binary-only-fuzzing")]
pub use binary_only::{
    signal_name as binary_signal_name, BinaryEnd, BinaryFinding, BinaryFuzzOutcome,
    BinaryFuzzRequest, BinaryInput, BinaryPersistent, BinaryStage, ElfMachine, MinimizedInput,
    MAX_PERSISTENT_ITERATIONS as BINARY_MAX_PERSISTENT_ITERATIONS,
    MESSAGE_SEPARATOR as BINARY_MESSAGE_SEPARATOR,
};
#[cfg(feature = "binary-only-fuzzing")]
pub use binary_profile::{parse_dictionary as parse_binary_dictionary, BinaryProfile, Linking};
#[cfg(feature = "binary-only-fuzzing")]
pub use binary_sessions::{BinaryProgress, BinarySessionSummary};
#[cfg(feature = "crash-bisection")]
pub use bisect::{BisectOutcome, BisectResult, BisectStep, BisectVerdict};
mod coverage_cache;
pub use coverage_cache::CoverageLineReport;
mod coverage_feedback;
use coverage_feedback::CoverageFeedback;
pub(crate) mod crash_confirmation;
mod crash_inputs;
mod crash_scan;
mod crash_verify;
pub use crash_scan::{ScanPhase, ScanProgress};
mod crash_owner;
mod discovery;
#[cfg(feature = "run-closeout")]
mod edge_sets;
mod export;
mod fault_sources;
#[cfg(feature = "finding-repair")]
mod finding_repair;
#[cfg(feature = "triage-disposition")]
mod finding_review;
mod fuzz;
mod go_corpus;
mod guards;
mod harness;
mod harness_inputs;
mod managed_mutator;
pub use managed_mutator::ManagedMutatorStatus;
#[cfg(feature = "harness-work-order")]
mod harness_work_order;
#[cfg(feature = "campaign-health")]
pub(crate) mod health_monitor;
#[cfg(feature = "harness-work-order")]
pub use harness_work_order::HarnessWorkOrderExportRequest;
mod harness_workspace;
mod history;
pub(crate) use history::run_crash_count;
mod engine_figures;
#[cfg(all(test, feature = "go-native-fuzzing"))]
mod go_native_tests;
mod honggfuzz_stats;
#[cfg(all(test, feature = "js-jazzer"))]
mod js_jazzer_tests;
#[cfg(all(test, feature = "jvm-jazzer"))]
mod jvm_jazzer_tests;
mod lifecycle;
#[cfg(all(test, feature = "run-closeout"))]
mod live_recovery_tests;
#[cfg(test)]
mod msan_cpp_tests;
mod output_budget;
mod policy;
pub(crate) mod project_identity;
mod project_seeds;
pub use project_seeds::ProjectSeedImport;
#[cfg(all(test, feature = "python-atheris"))]
mod python_atheris_tests;
mod run;
#[cfg(test)]
mod rust_vendor_tests;
mod template_params;
mod template_release;
#[cfg(test)]
mod template_release_tests;
pub(crate) use run::CampaignRunLimits;
pub use run::{ReplayInputs, ReplayReview};
mod function_coverage;
mod harness_behavior;
#[cfg(feature = "run-closeout")]
pub use edge_sets::{CoverageDiffReport, RunEdgeSetCapture};
pub use harness_behavior::{BehaviorCheck, BehaviorObservation, HarnessBehaviorReport};
mod retained_inputs;
pub use function_coverage::RunFunctionCoverage;
#[cfg(feature = "run-closeout")]
mod run_closeout;
mod shipped_harness;
pub(crate) use shipped_harness::is_unchanged as is_unchanged_shipped_harness;
mod showmap_batch;
mod staging;
#[cfg(test)]
mod stop_resume_tests;
mod system;
mod target_source;
mod target_usage;
mod triage;
#[cfg(feature = "patch-to-proof")]
pub(crate) use triage::{replay_input_len, CrashReplay};
#[cfg(feature = "unreached-surface")]
mod unreached_surface;
mod workspace;
mod workspace_file;

#[cfg(feature = "native-analysis")]
pub use discovery::AnalyzedInventory;
pub use fuzz::{
    smoke_crash_stop, FuzzOutcome, FuzzPrepareRequest, FuzzPrepared, FuzzRequest, FuzzStage,
    FuzzStageView, PreparedHarnessSource, SmokeCrashStop, FUZZ_PIPELINE_REPAIRS, LLM_SEED_COUNT,
    MAX_PREPARED_HARNESS_SOURCE_BYTES,
};
pub use guards::AgentTurnGuard;
pub use harness::{HarnessBuildObserver, HarnessStep};
pub use harness_workspace::{
    copy_project_sources, generate_target_seeds, stage_generated_build_inputs,
};
pub(crate) use workspace::ensure_workspace_directory;
#[cfg(feature = "patch-to-proof")]
pub(crate) use workspace_file::replace_workspace_file;

/// Whether a later approval replaced `harness_id` as the active harness of
/// `candidate`'s workspace; see [`workspace::approval_in_workspace`].
pub(crate) fn approval_superseded(
    project: &Path,
    candidate: &hf_core::target::TargetCandidate,
    harness_id: Uuid,
) -> bool {
    workspace::approval_in_workspace(project, candidate, harness_id).1
}
pub use workspace::{
    initialize_workspace_root, project_workspace_dir, workspace_dir, workspace_root,
};

use std::fmt::Write;
use std::fs::File;
#[cfg(any(
    feature = "harness-work-order",
    feature = "run-closeout",
    feature = "semgrep-enrichment"
))]
use std::fs::TryLockError;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use crash_inputs::{collect_crash_inputs, is_regular_file};
use guards::ProviderHealthTask;
use harness_workspace::{
    harness_binary_name, read_current_harness_id, read_current_harness_source, sanitize_target,
};
use hf_core::engine::{EngineKind, FuzzProgress, FuzzRunConfig};
use hf_core::error::ClassifiedError;
use hf_core::harness::{Harness, HarnessDraft, HarnessStatus};
use hf_core::provider::ProviderPool;
use hf_core::runtime::RuntimeAdapter;
use hf_core::target::{TargetCandidate, TargetLanguage};
use hf_guardrails::{Action, Decision, Guardrails};
use hf_runtime::{RuntimeConfig, SANDBOX_IMAGE};
use hf_storage::{GuardrailDecisionRecord, RunRecord, RunStatus, Store};
#[cfg(feature = "harness-work-order")]
pub(crate) use project_identity::file_qualified_target_selector;
pub(crate) use project_identity::{
    canonical_project_root, project_lookup_identity, qualified_target_selector,
};
use project_identity::{project_slug, select_target_candidate, stored_project_matches};
#[cfg(feature = "patch-to-proof")]
pub(crate) use staging::run_context_source_digest;
use staging::{qualification_evidence, sha256_file, RunArtifacts};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

#[cfg(feature = "campaign-health")]
pub type CampaignHealthDelivery =
    Arc<dyn Fn(RunOwnerView, crate::campaign_health::HealthEvent) + Send + Sync>;
#[cfg(feature = "build-doctor")]
pub(crate) use workspace::build_doctor_staging_dir;
pub(crate) use workspace::strip_workspace_prefix;
use workspace::{
    clear_managed_workspace_root, prepare_configured_workspace_root,
    prepare_managed_workspace_root_with_adoption, target_revision_gate, target_revision_lock_file,
    workspace_lock_error, workspace_lock_file, workspace_operation_gate,
};

const SMOKE_FUZZ_SECS: u64 = 60;
const COVERAGE_PRUNE_OPERATION_SECS: u64 = 600;
const COVERAGE_PRUNE_COMMAND_SECS: u64 = 10;
const SEED_SURVIVAL_OPERATION_SECS: u64 = 600;
const SEED_SURVIVAL_COMMAND_SECS: u64 = 10;
const CORPUS_MINIMIZE_SECS: u64 = 300;
/// Wall-clock budget for one batch afl-cmin distillation: the same 10-minute
/// bound coverage pruning gets, but covering the whole corpus in a single
/// sandboxed invocation instead of one spawn per input.
const CORPUS_CMIN_SECS: u64 = 600;
/// Bound on the stored policy reason; denial reasons embed action labels that
/// can carry long parameters (e.g. a shell command).
const MAX_GUARDAIL_DETAIL_CHARS: usize = 256;
/// Newest decisions retained in the audit trail; recording prunes beyond this
/// window on write (mirrors schedule-execution history retention).
const GUARDRAIL_DECISION_RETENTION: usize = 1000;
pub(crate) const WORKSPACE_CLEANUP_BUSY_MESSAGE: &str =
    "workspace cannot be cleared while another workspace operation is active";
/// What an operation is told when another process holds its target. Within
/// one process an operation waits for the target instead.
pub(crate) const TARGET_REVISION_BUSY_MESSAGE: &str =
    "another oxfuzz process is working on this target; try again when it has finished";
/// How often an operation that waits for another process looks again. The
/// file lock two processes share has no queue to wait in.
const TARGET_REVISION_RETRY: std::time::Duration = std::time::Duration::from_millis(250);
pub(crate) use hf_core::runtime::EXACT_DOCKER_IMAGE_REV_PREFIX;

// Fields drop in declaration order: close the advisory lock before releasing
// the process guard, which can immediately wake the next local waiter.
pub(crate) struct WorkspaceOperationLease {
    system_guard: File,
    _process_guard: tokio::sync::OwnedRwLockReadGuard<()>,
}

pub(crate) struct WorkspaceCleanupLease {
    system_guard: File,
    _process_guard: tokio::sync::OwnedRwLockWriteGuard<()>,
}

/// Exclusive ownership of one target's active harness revision. The lock order
/// is workspace-operation first, then target-revision, so root cleanup cannot
/// deadlock against compile, review, smoke, promotion, or revert.
pub(crate) struct TargetRevisionLease {
    system_guard: File,
    _process_guard: tokio::sync::OwnedMutexGuard<()>,
}

impl Drop for WorkspaceOperationLease {
    fn drop(&mut self) {
        unlock_advisory_file(&self.system_guard);
    }
}

impl Drop for WorkspaceCleanupLease {
    fn drop(&mut self) {
        unlock_advisory_file(&self.system_guard);
    }
}

impl Drop for TargetRevisionLease {
    fn drop(&mut self) {
        unlock_advisory_file(&self.system_guard);
    }
}

#[cfg(feature = "harness-work-order")]
pub(crate) struct HarnessWorkOrderAttemptLease {
    _system_guard: File,
}

#[cfg(feature = "run-closeout")]
pub(crate) struct RunCloseoutLease {
    _system_guard: File,
}

#[cfg(feature = "semgrep-enrichment")]
pub(crate) struct SemgrepProjectLease {
    _system_guard: File,
}

fn fuzzing_policy_error(error: &str) -> ClassifiedError {
    ClassifiedError::Validation(format!("invalid fuzzing settings: {error}"))
}

/// Harness-authoring admission: the language must have a working harness
/// build path (the single `TargetLanguage::harnessable` predicate) and the
/// requested engine must be enabled and able to drive it (operator policy).
/// The capability check runs first so a discovery-only language (Go, Python)
/// fails with its own name and the supported set rather than an engine-policy
/// message no engine choice could fix.
fn require_fuzzing_harness_engine(
    engine: EngineKind,
    language: TargetLanguage,
) -> Result<(), ClassifiedError> {
    if !language.harnessable() {
        return Err(ClassifiedError::Validation(format!(
            "harness generation is not yet available for {} targets; harnessable languages: {}",
            language.as_str(),
            TargetLanguage::harnessable_ids()
        )));
    }
    crate::config::resolve_harness_engine(Some(engine), language)
        .map(|_| ())
        .map_err(|error| fuzzing_policy_error(&error))
}

fn resolve_fuzzing_run(
    engine: EngineKind,
    duration_secs: u64,
    requested_cpus: Option<u32>,
    timeout_ms: Option<u64>,
    resume: Option<bool>,
    sanitizer: Option<hf_core::target::Sanitizer>,
    cmplog: Option<bool>,
    seed: Option<u64>,
) -> Result<crate::config::ResolvedFuzzingRun, ClassifiedError> {
    crate::config::resolve_fuzzing_run(
        Some(engine),
        Some(duration_secs),
        requested_cpus,
        timeout_ms,
        resume,
        sanitizer,
        cmplog,
        seed,
    )
    .map_err(|error| fuzzing_policy_error(&error))
}

/// Internal pipeline steps (smoke qualification, coverage pruning, corpus
/// minimization) run fixed implementation budgets, not operator-requested
/// campaigns, so they clamp to the configured ceiling instead of failing.
fn resolve_internal_run(
    engine: EngineKind,
    internal_budget_secs: u64,
) -> Result<crate::config::ResolvedFuzzingRun, ClassifiedError> {
    crate::config::resolve_internal_fuzzing_run(engine, internal_budget_secs)
        .map_err(|error| fuzzing_policy_error(&error))
}

/// Whether `run` is a smoke qualification that kept no crash. A rebuild ends
/// with one, which is then the newest run of its target and has nothing to
/// report, triage or export: what the target's findings are is still said by
/// the campaign before it. A smoke run that kept a crash has findings of its
/// own and is read like a campaign.
pub(crate) fn is_clean_qualification(run: &RunRecord) -> bool {
    run.kind == hf_storage::RunKind::Smoke && run.crash_count.unwrap_or(0) == 0
}

/// Runs that reached a terminal state may own crash artifacts. Failed and
/// cancelled campaigns can produce valid partial evidence before stopping.
fn run_has_crash_evidence(status: RunStatus) -> bool {
    matches!(
        status,
        RunStatus::Done | RunStatus::Failed | RunStatus::Cancelled
    )
}

#[cfg(feature = "harness-work-order")]
pub(crate) fn try_acquire_harness_work_order_attempt_lease(
    attempt_id: Uuid,
) -> Result<Option<HarnessWorkOrderAttemptLease>, ClassifiedError> {
    let lock_dir = crate::init::user_app_dir().join("locks");
    std::fs::create_dir_all(&lock_dir).map_err(|error| {
        ClassifiedError::Internal(format!(
            "create harness work order attempt lease directory: {error}"
        ))
    })?;
    let lock_path = lock_dir.join(format!("harness-work-order-attempt-{attempt_id}.lock"));
    let system_guard = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|error| {
            ClassifiedError::Internal(format!("open harness work order attempt lease: {error}"))
        })?;
    match system_guard.try_lock() {
        Ok(()) => Ok(Some(HarnessWorkOrderAttemptLease {
            _system_guard: system_guard,
        })),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(ClassifiedError::Internal(format!(
            "acquire harness work order attempt lease: {error}"
        ))),
    }
}

#[cfg(feature = "harness-work-order")]
pub(crate) fn acquire_harness_work_order_attempt_lease(
    attempt_id: Uuid,
) -> Result<HarnessWorkOrderAttemptLease, ClassifiedError> {
    try_acquire_harness_work_order_attempt_lease(attempt_id)?.ok_or_else(|| {
        ClassifiedError::Internal(
            "harness work order attempt identifier is already owned".to_owned(),
        )
    })
}

#[cfg(feature = "run-closeout")]
pub(crate) fn acquire_run_closeout_lease(
    run_id: Uuid,
) -> Result<RunCloseoutLease, ClassifiedError> {
    let lock_dir = crate::init::user_app_dir().join("locks");
    std::fs::create_dir_all(&lock_dir).map_err(|error| {
        ClassifiedError::Internal(format!("create run closeout lease directory: {error}"))
    })?;
    let lock_path = lock_dir.join(format!("run-closeout-{run_id}.lock"));
    let system_guard = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|error| ClassifiedError::Internal(format!("open run closeout lease: {error}")))?;
    system_guard.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => {
            ClassifiedError::Validation(format!("run '{run_id}' closeout is already active"))
        }
        TryLockError::Error(error) => {
            ClassifiedError::Internal(format!("acquire run closeout lease: {error}"))
        }
    })?;
    Ok(RunCloseoutLease {
        _system_guard: system_guard,
    })
}

#[cfg(feature = "semgrep-enrichment")]
pub(crate) fn acquire_semgrep_project_lease(
    canonical_project: &Path,
) -> Result<SemgrepProjectLease, ClassifiedError> {
    use sha2::{Digest as _, Sha256};

    let lock_dir = crate::init::user_app_dir().join("locks");
    std::fs::create_dir_all(&lock_dir).map_err(|error| {
        ClassifiedError::Internal(format!(
            "create Semgrep project lease directory {}: {error}",
            lock_dir.display()
        ))
    })?;
    let digest = Sha256::digest(canonical_project.as_os_str().as_encoded_bytes());
    let lock_path = lock_dir.join(format!("semgrep-project-{digest:x}.lock"));
    let system_guard = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| {
            ClassifiedError::Internal(format!(
                "open Semgrep project lease {}: {error}",
                lock_path.display()
            ))
        })?;
    system_guard.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => {
            ClassifiedError::Validation("Semgrep enrichment: busy".to_owned())
        }
        TryLockError::Error(error) => {
            ClassifiedError::Internal(format!("acquire Semgrep project lease: {error}"))
        }
    })?;
    Ok(SemgrepProjectLease {
        _system_guard: system_guard,
    })
}

/// Initialize an explicit workspace root for a service-owned subsystem after
/// that subsystem has completed all policy preflight checks.
#[cfg(feature = "automotive-scapy")]
pub(crate) fn initialize_workspace_root_at(root: &Path) -> Result<PathBuf, ClassifiedError> {
    prepare_managed_workspace_root_with_adoption(root, false)
}

async fn merge_run_discoveries(
    engine: EngineKind,
    artifacts: &RunArtifacts,
    retained_corpus: &Path,
) -> Result<hf_core::corpus::Corpus, ClassifiedError> {
    let run_corpus = artifacts.corpus_host.clone();
    let run_output = artifacts.output_host.clone();
    let retained_corpus = retained_corpus.to_path_buf();
    let (corpus, _) = tokio::task::spawn_blocking(move || {
        if matches!(engine, EngineKind::AflPlusPlus | EngineKind::Honggfuzz) {
            hf_corpus::grow(&run_corpus, &run_output)?;
        }
        if engine == EngineKind::GoNative {
            go_corpus::collect_discoveries(&run_corpus, &run_output)?;
        }
        hf_corpus::merge_snapshot(&retained_corpus, &run_corpus)
    })
    .await
    .map_err(|error| ClassifiedError::Internal(format!("join corpus merge task: {error}")))??;
    Ok(corpus)
}

struct TerminalRunMetrics {
    edges: u64,
    /// Peak measured executions per second; `None` when the engine never
    /// reported a measurement.
    execs: Option<f64>,
    /// Inputs executed over the run, from the engine's own counter.
    execs_total: Option<u64>,
    /// Crashing inputs the engine retained.
    crashes: u64,
    /// Per-input-timeout findings retained by the engine: AFL++ `saved_hangs`
    /// from the terminal `fuzzer_stats`, honggfuzz's peak `Timeouts` tick, and
    /// libFuzzer's `timeout-*` artifact count. `None` when the engine never
    /// reported a hang count.
    hangs: Option<u64>,
    /// The final AFL++ `fuzzer_stats` snapshot, when the run had one. Kept so
    /// the caller can emit a closing stats event covering the gap between the
    /// live poller's last tick and the engine's final flush.
    afl_stats: Option<hf_engine::afl::AflFuzzerStats>,
}

fn retained_coverage_samples(
    series: &std::sync::Mutex<Vec<(f64, u64, f64)>>,
) -> Vec<CoverageSample> {
    let raw = series
        .lock()
        .map(|samples| samples.clone())
        // Swallowed: only a panicked sample writer poisons this lock, and
        // the series is intra-run bookkeeping -- retaining an empty curve
        // beats failing the run's terminal evidence persistence.
        .unwrap_or_default();
    downsample(&raw, 150)
        .into_iter()
        .map(|(t, edges, execs)| CoverageSample { t, edges, execs })
        .collect()
}

/// The run's peak rate: the higher of the terminal figure and every rate the
/// run streamed live. AFL++ and honggfuzz terminal statistics state the
/// whole-run average, while the live samples are what the Run view showed as
/// the peak.
fn with_live_peak(
    terminal: Option<f64>,
    series: &std::sync::Mutex<Vec<(f64, u64, f64)>>,
) -> Option<f64> {
    let live = series
        .lock()
        .ok()
        // Swallowed: only a panicked sample writer poisons this lock; the
        // terminal figure then stands alone.
        .and_then(|samples| {
            samples
                .iter()
                .map(|(_, _, rate)| *rate)
                .filter(|rate| rate.is_finite())
                .max_by(f64::total_cmp)
        });
    match (terminal, live) {
        (Some(terminal), Some(live)) => Some(terminal.max(live)),
        (terminal, live) => terminal.or(live),
    }
}

async fn persist_terminal_run_evidence(
    store: &Store,
    run_id: Uuid,
    metrics: &TerminalRunMetrics,
    series: &std::sync::Mutex<Vec<(f64, u64, f64)>>,
) -> Result<(), ClassifiedError> {
    store
        .set_run_stats(
            run_id,
            &hf_storage::RunStats {
                edges: Some(metrics.edges),
                execs_per_sec: metrics.execs,
                execs_total: metrics.execs_total,
                crashes: metrics.crashes,
            },
        )
        .await
        .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
    let samples = retained_coverage_samples(series);
    if !samples.is_empty() {
        let json = serde_json::to_string(&samples).map_err(|error| {
            ClassifiedError::Internal(format!("serialize run samples: {error}"))
        })?;
        store
            .set_run_samples(run_id, &json)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
    }
    Ok(())
}

async fn terminal_run_metrics(
    engine: EngineKind,
    artifacts: &RunArtifacts,
    result: &hf_engine::runner::RunResult,
) -> Result<TerminalRunMetrics, ClassifiedError> {
    let mut edges = 0_u64;
    let mut execs: Option<f64> = None;
    let mut execs_total: Option<u64> = None;
    let mut reported_crashes = 0_u64;
    let mut hangs: Option<u64> = None;
    let peak = |current: Option<f64>, value: f64| Some(current.map_or(value, |c| c.max(value)));
    for progress in &result.progress {
        match progress {
            FuzzProgress::EdgesCovered(value) => edges = edges.max(*value),
            FuzzProgress::ExecsPerSec(value) => execs = peak(execs, *value),
            FuzzProgress::CrashesFound(count) => {
                reported_crashes = reported_crashes.max(u64::from(*count));
            }
            // A snapshot's coverage/rate fields re-state the scalar events
            // from the same engine line; peaking both is idempotent.
            FuzzProgress::Stats(stats) => {
                if let Some(value) = stats.edges_covered {
                    edges = edges.max(value);
                }
                if let Some(value) = stats.execs_per_sec {
                    execs = peak(execs, value);
                }
                // Each engine's execution counter is cumulative within a run.
                if let Some(value) = stats.execs_total {
                    execs_total = Some(execs_total.map_or(value, |total| total.max(value)));
                }
                // honggfuzz reports its timeout total on `Timeouts` ticks (and
                // the AFL++ poller restates `saved_hangs` here); the peak of a
                // cumulative counter is its final value.
                if let Some(value) = stats.hangs {
                    hangs = Some(peak_hangs(hangs, value));
                }
            }
            FuzzProgress::LogLine(_) | FuzzProgress::Done => {}
        }
    }

    let mut terminal_afl_crashes = 0_u64;
    let mut afl_stats = None;
    if engine == EngineKind::AflPlusPlus {
        let output = artifacts.output_host.clone();
        if let Some(stats) = tokio::task::spawn_blocking(move || {
            hf_engine::afl::read_fuzzer_stats(&output)
                .map_err(|error| ClassifiedError::Validation(error.to_string()))
        })
        .await
        .map_err(|error| {
            ClassifiedError::Internal(format!("join AFL++ statistics task: {error}"))
        })?? {
            if let Some(value) = stats.edges_found {
                edges = edges.max(value);
            }
            if let Some(value) = stats.execs_per_sec {
                execs = peak(execs, value);
            }
            if let Some(value) = stats.execs_done {
                execs_total = Some(execs_total.map_or(value, |total| total.max(value)));
            }
            if let Some(value) = stats.saved_hangs {
                hangs = Some(peak_hangs(hangs, value));
            }
            terminal_afl_crashes = stats.saved_crashes.unwrap_or(0);
            afl_stats = Some(stats);
        }
    }
    // honggfuzz's final statistics row carries the saved-crash counter. The
    // artifact walk below stops at the ingest cap, so on a run that saved more
    // files than the cap only this counter states how many it kept.
    let mut terminal_honggfuzz_crashes = 0_u64;
    if engine == EngineKind::Honggfuzz {
        let output = artifacts.output_host.clone();
        let snapshot =
            tokio::task::spawn_blocking(move || hf_engine::honggfuzz::read_stats(&output))
                .await
                .map_err(|error| {
                    ClassifiedError::Internal(format!("join honggfuzz statistics task: {error}"))
                })?;
        match snapshot {
            Ok(Some(snapshot)) => {
                terminal_honggfuzz_crashes = snapshot.saved_crashes;
                if let Some(value) = snapshot.stats.edges_covered {
                    edges = edges.max(value);
                }
                if let Some(value) = snapshot.stats.execs_total {
                    execs_total = Some(execs_total.map_or(value, |total| total.max(value)));
                }
            }
            Ok(None) => {}
            // A torn or malformed telemetry file never fails a finished run;
            // the live readings and the artifact walk remain the evidence.
            Err(error) => tracing::warn!(%error, "terminal honggfuzz statistics unreadable"),
        }
    }
    // Recursive crash-artifact walk over a possibly large output tree: run it on
    // the blocking pool, like the AFL stats read above, rather than stalling a
    // tokio worker (and progress streaming) on synchronous filesystem I/O.
    let crash_out = artifacts.output_host.clone();
    let (artifact_crashes, timeout_artifacts) = tokio::task::spawn_blocking(move || {
        let inputs = collect_crash_inputs(engine, &crash_out);
        // libFuzzer keeps per-input-timeout findings as `timeout-*` artifacts
        // in the same flat output; count them separately so a hang is visible
        // as a hang, not only as one more crash.
        let timeouts = inputs
            .iter()
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| hf_crash::is_timeout_artifact(engine, name))
            })
            .count() as u64;
        (inputs.len() as u64, timeouts)
    })
    .await
    .map_err(|error| {
        ClassifiedError::Internal(format!("join crash-artifact scan task: {error}"))
    })?;
    if engine == EngineKind::LibFuzzer {
        hangs = Some(peak_hangs(hangs, timeout_artifacts));
    }
    Ok(TerminalRunMetrics {
        edges,
        execs,
        execs_total,
        crashes: artifact_crashes
            .max(reported_crashes)
            .max(terminal_afl_crashes)
            .max(terminal_honggfuzz_crashes),
        hangs,
        afl_stats,
    })
}

/// Merge one reported hang count into the run's peak: each engine's hang
/// counter is cumulative within a run, so the latest/largest reading is the
/// run total.
fn peak_hangs(current: Option<u64>, value: u64) -> u64 {
    current.map_or(value, |peak| peak.max(value))
}

/// Resolve a per-project directory beneath an explicit managed workspace root.
#[must_use]
#[cfg(feature = "automotive-scapy")]
pub(crate) fn project_workspace_dir_at(root: &Path, project: &Path) -> PathBuf {
    root.join(project_slug(project))
}

/// Whether the in-container qemu for a syzkaller run can use KVM hardware
/// acceleration. Requires a Linux host whose `/dev/kvm` is a character device
/// node, and that the sandbox arch matches the host arch. On macOS/Windows
/// the Docker VM does not expose nested KVM, so this is always false and qemu
/// falls back to slow TCG emulation. The same host check gates the device in
/// the runtime, so the two cannot disagree.
fn syz_kvm_usable(platform: &str) -> bool {
    kvm_accelerates(
        platform,
        &hf_runtime::host_platform(),
        hf_runtime::host_kvm_available(),
    )
}

/// KVM accelerates only a guest of the host's own architecture, and only when
/// the host can pass the device node.
fn kvm_accelerates(platform: &str, host_platform: &str, host_kvm: bool) -> bool {
    host_kvm
        && hf_runtime::norm_platform(platform).is_some_and(|normalized| normalized == host_platform)
}

/// The `docker` argv for the sandbox image build, extracted so the exact
/// command is unit-testable without a Docker daemon. Kept in sync with the
/// remedy text in [`crate::system::sandbox_image_remedy`].
fn sandbox_build_argv(platform: &str) -> Vec<String> {
    [
        "build",
        "--platform",
        platform,
        "-t",
        SANDBOX_IMAGE,
        "-f",
        "docker/sandbox/Dockerfile",
        ".",
    ]
    .iter()
    .map(ToString::to_string)
    .collect()
}

/// Build the sandbox image from the repo's Dockerfile for a given platform.
///
/// # Errors
/// Returns `ClassifiedError::Validation` when `root` has no
/// `docker/sandbox/Dockerfile` to build from, and `ClassifiedError::Internal`
/// if the `docker build` command fails.
pub fn build_sandbox_image(root: &Path, platform: &str) -> Result<(), ClassifiedError> {
    let dockerfile = root.join("docker/sandbox/Dockerfile");
    if !dockerfile.is_file() {
        return Err(ClassifiedError::Validation(format!(
            "cannot build the sandbox image: {} does not exist; run from an oxfuzz source checkout",
            dockerfile.display()
        )));
    }
    let status = hf_runtime::scrubbed_command(hf_runtime::docker_bin())
        .current_dir(root)
        .args(sandbox_build_argv(platform))
        .status()
        .map_err(|e| ClassifiedError::Internal(format!("docker build: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(ClassifiedError::Internal("docker build failed".to_owned()))
    }
}

/// Walk up from the current dir and the executable path looking for a source
/// checkout: a directory that contains both `Cargo.toml` and `config/`.
/// Callers that need the sandbox build inputs must verify
/// `docker/sandbox/Dockerfile` themselves (see [`build_sandbox_image`]).
pub fn repo_root() -> Option<PathBuf> {
    let mut starts: Vec<PathBuf> = Vec::new();
    if let Ok(dir) = std::env::current_dir() {
        starts.push(dir);
    }
    if let Ok(exe) = std::env::current_exe() {
        starts.push(exe);
    }
    for start in starts {
        let mut cur: Option<&Path> = Some(start.as_path());
        while let Some(p) = cur {
            if p.join("Cargo.toml").is_file() && p.join("config").is_dir() {
                return Some(p.to_path_buf());
            }
            cur = p.parent();
        }
    }
    None
}

// ---------------------------------------------------------------------------
// ServiceContainer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PersistenceAvailability {
    NotConfigured,
    Available,
    Unavailable,
}

/// All wired application services, constructed from a runtime + optional
/// provider pool.
///
/// The container is `Clone` (it wraps `Arc`) so Tauri commands can capture
/// it by value.
#[derive(Clone)]
pub struct ServiceContainer {
    runtime: Arc<dyn RuntimeAdapter>,
    /// The LLM provider pool, held in a shared swappable cell so it can be
    /// reloaded from config at runtime ([`Self::reload_providers`]) and the new
    /// pool is seen by every clone of this container (and thus every consumer)
    /// without a restart.
    provider_pool: Arc<std::sync::RwLock<Option<Arc<dyn ProviderPool>>>>,
    store: Option<Arc<Store>>,
    persistence_availability: PersistenceAvailability,
    #[cfg(feature = "harness-work-order")]
    work_order_recovery_ready: bool,
    session_manager: Option<Arc<hf_session::SessionManager>>,
    checkpoint_manager: Option<Arc<hf_session::ChatCheckpointManager>>,
    guardrails: Guardrails,
    diagnostics: Arc<crate::diagnostics::DiagnosticsRecorder>,
    run_journal: Arc<crate::recovery::RunJournal>,
    #[cfg(feature = "semgrep-enrichment")]
    pub(crate) semgrep: Arc<crate::semgrep::SemgrepCoordinator>,
    #[cfg(feature = "clang-analysis")]
    pub(crate) clang: Arc<clang_analysis::ClangCoordinator>,
    /// Cancellation tokens for in-flight fuzz runs, keyed by run id. A run
    /// registers its token on start and removes it on completion;
    /// [`Self::request_run_cancel`] fires the token to stop the run cooperatively.
    active_runs: Arc<std::sync::Mutex<std::collections::HashMap<Uuid, CancellationToken>>>,
    #[cfg(feature = "campaign-health")]
    campaign_telemetry: Arc<health_monitor::RunTelemetryRegistry>,
    #[cfg(feature = "campaign-health")]
    campaign_health_delivery: Arc<std::sync::Mutex<Vec<CampaignHealthDelivery>>>,
    /// Labels of agent turns currently executing, so the Observability panel can
    /// show live agent activity instead of always "No active agent instances".
    /// A turn registers via [`Self::track_agent`] and is removed when the
    /// returned guard drops. Shared across clones of this container.
    active_agents: Arc<std::sync::Mutex<Vec<String>>>,
    /// Binary-only sessions running in this process, so the desktop can poll
    /// their stage and counters. Shared across clones of this container.
    #[cfg(feature = "binary-only-fuzzing")]
    binary_sessions: binary_sessions::BinarySessionRegistry,
    /// Per-session locks serializing every chat read-modify-write operation.
    /// Turns, rollback, branching, and deletion share this lock so transcript,
    /// metadata, and checkpoint mutations cannot interleave. Different
    /// sessions still run concurrently. Shared across clones.
    session_turn_locks: Arc<
        std::sync::Mutex<
            std::collections::HashMap<hf_core::types::SessionId, Arc<tokio::sync::Mutex<()>>>,
        >,
    >,
    /// Cancellation tokens of running chat turns. Shared across clones so a
    /// cancel from any presentation layer reaches the turn.
    pub(crate) chat_turns: operation_registry::OperationRegistry,
    /// The chat turn this container is scoped to, if any; fuzz runs started
    /// through it stop when the turn is cancelled. `None` on every container
    /// except the per-turn scope built by `chat_turn_scope`.
    turn_cancel: Option<CancellationToken>,
    crash_scans: operation_registry::OperationRegistry,
    scan_control: Option<Arc<crash_scan::ScanControl>>,
    /// One triage at a time per run: triage stages and rewrites the run's
    /// `triage/` directories, so a second scan of the same run waits here.
    /// Shared across clones, keyed by run id.
    triage_run_locks:
        Arc<std::sync::Mutex<std::collections::HashMap<Uuid, Arc<tokio::sync::Mutex<()>>>>>,
    /// Late-bound link to the campaign scheduler, shared across clones of this
    /// container so any operation in this process (scheduled or interactive)
    /// can emit scheduler events (crash found, run terminated). Set by
    /// `CampaignScheduler::try_start` via [`Self::bind_scheduler_events`].
    scheduler_events:
        Arc<std::sync::Mutex<Option<std::sync::Weak<hf_scheduler::SchedulerManager>>>>,
    /// Keeps the periodic provider health-check task alive; when the last
    /// clone of the container drops, the guard cancels and aborts the loop.
    /// `None` for containers built via [`Self::new`] (tests, stubs).
    _health_task: Option<Arc<ProviderHealthTask>>,
}

/// Truncate a policy reason to the audit column's bound, on a char boundary.
fn bounded_guardrail_detail(reason: &str) -> String {
    reason.chars().take(MAX_GUARDAIL_DETAIL_CHARS).collect()
}

/// Build the per-model cost table (`model -> (per-1k-in, per-1k-out)`) from the
/// configured providers, for LLM cost diagnostics.
fn build_cost_map() -> std::collections::HashMap<String, (f64, f64)> {
    crate::config::get_providers()
        .into_iter()
        .map(|p| (p.model, (p.cost_per_1k_input, p.cost_per_1k_output)))
        .collect()
}

/// Build the `hf-session` managers over a database store: the [`SessionManager`]
/// (`SQLite` session tree + `JSONL` display/context transcripts) and a
/// [`ChatCheckpointManager`] sharing the same stores for turn-level rollback
/// (checkpoints are persisted in `SQLite` so undo survives restarts).
///
/// [`SessionManager`]: hf_session::SessionManager
/// [`ChatCheckpointManager`]: hf_session::ChatCheckpointManager
fn build_session_managers(
    store: &Arc<Store>,
) -> (
    Arc<hf_session::SessionManager>,
    Arc<hf_session::ChatCheckpointManager>,
) {
    use hf_core::session::{
        ChatCheckpointStore, DisplayTranscriptStore, SessionStore, TranscriptStore,
    };

    let base = crate::init::user_app_dir().join("transcripts");
    let session_store: Arc<dyn SessionStore> =
        Arc::new(hf_storage::SqliteSessionStore::new(store.pool().clone()));
    let transcript: Arc<dyn TranscriptStore> =
        Arc::new(hf_storage::JsonlTranscriptStore::new(base.join("context")));
    let display: Arc<dyn DisplayTranscriptStore> = Arc::new(
        hf_storage::JsonlDisplayTranscriptStore::new(base.join("display")),
    );
    // Persist checkpoints in the DB so turn-level rollback survives a restart
    // (the in-memory store lost them on exit, silently no-op'ing rollback).
    let checkpoint_store: Arc<dyn ChatCheckpointStore> = Arc::new(
        hf_storage::SqliteChatCheckpointStore::new(store.pool().clone()),
    );

    let manager = Arc::new(hf_session::SessionManager::new(
        Arc::clone(&session_store),
        Arc::clone(&transcript),
        Arc::clone(&display),
        // Session construction happens inside `with_store`/`bootstrap`, whose
        // signatures (used across presentations and tests) cannot fail; a
        // broken oxfuzz.toml therefore degrades to the documented defaults
        // WITH a loud error log, while the operation-level readers
        // (indexing, scheduler startup) fail closed on the same file.
        crate::config::effective_session_config().unwrap_or_else(|error| {
            tracing::error!(
                %error,
                "oxfuzz.toml is unreadable; chat sessions run on default settings until it is fixed"
            );
            hf_session::SessionConfig::default()
        }),
    ));
    let checkpoints = Arc::new(hf_session::ChatCheckpointManager::new(
        transcript,
        display,
        checkpoint_store,
        session_store,
    ));
    (manager, checkpoints)
}

fn chat_storage_error(context: &str, error: impl std::fmt::Display) -> ClassifiedError {
    ClassifiedError::Storage(format!("{context}: {error}"))
}

impl ServiceContainer {
    pub(crate) async fn persist_chat_turn_unlocked(
        &self,
        session: &hf_core::types::SessionId,
        messages: &[hf_core::types::Message],
    ) -> Result<(), ClassifiedError> {
        let sessions = self.chat_session_manager()?;
        let checkpoints = self.chat_checkpoint_manager()?;
        let snapshot = sessions
            .snapshot_transcripts(session)
            .await
            .map_err(|error| chat_storage_error("snapshot chat transcript", error))?;
        let message_count_before = snapshot.context_count();
        let turn = checkpoints
            .current_turn(session)
            .await
            .map_err(|error| chat_storage_error("read current chat turn", error))?
            .saturating_add(1);

        sessions
            .append_messages(session, messages)
            .await
            .map_err(|error| chat_storage_error("append chat turn", error))?;
        if let Err(error) = checkpoints
            .create_checkpoint(
                session,
                turn,
                u32::try_from(message_count_before).unwrap_or(u32::MAX),
                Uuid::new_v4().to_string(),
            )
            .await
        {
            let compensation = sessions
                .restore_transcript_snapshot(session, &snapshot)
                .await;
            let detail = match compensation {
                Ok(()) => format!(
                    "create chat checkpoint failed and transcript was rolled back: {error}"
                ),
                Err(rollback) => format!(
                    "create chat checkpoint failed: {error}; transcript compensation failed: {rollback}"
                ),
            };
            return Err(ClassifiedError::Storage(detail));
        }
        Ok(())
    }

    async fn validate_chat_session(
        &self,
        session: &hf_core::types::SessionId,
    ) -> Result<(), ClassifiedError> {
        let node = self
            .chat_session_manager()?
            .get_session(session)
            .await
            .map_err(|_| {
                ClassifiedError::Validation("unknown or invalid chat session".to_owned())
            })?;
        if node.state != hf_core::session::SessionState::Active {
            return Err(ClassifiedError::Validation(
                "chat session is not active".to_owned(),
            ));
        }
        Ok(())
    }

    pub(crate) async fn chat_session_guard(
        &self,
        session: &hf_core::types::SessionId,
    ) -> Result<tokio::sync::OwnedMutexGuard<()>, ClassifiedError> {
        // Validate before adding an entry to the lock map so arbitrary ids do
        // not retain mutexes. Validate again after acquisition to close the
        // race with a deletion that was already waiting on the same lock.
        self.validate_chat_session(session).await?;
        let guard = self.session_turn_lock(session).lock_owned().await;
        self.validate_chat_session(session).await?;
        Ok(guard)
    }

    fn chat_session_manager(&self) -> Result<&Arc<hf_session::SessionManager>, ClassifiedError> {
        self.session_manager.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("chat persistence is not configured".to_owned())
        })
    }

    fn chat_checkpoint_manager(
        &self,
    ) -> Result<&Arc<hf_session::ChatCheckpointManager>, ClassifiedError> {
        self.checkpoint_manager.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("chat checkpoints are not configured".to_owned())
        })
    }

    /// The target a persisted run exercised, resolved through its harness
    /// (`run.config.harness_id -> harness.target_id`). `None` if unrecorded.
    pub(crate) async fn run_target_id(
        &self,
        store: &Store,
        run: &RunRecord,
    ) -> Result<Option<Uuid>, ClassifiedError> {
        let Some(harness_id) = run.config.as_ref().map(|c| c.harness_id) else {
            return Ok(None);
        };
        let harness = store.get_harness(harness_id).await?.ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "run {} names missing harness {harness_id}",
                run.id
            ))
        })?;
        Ok(Some(harness.target_id))
    }

    /// The effective auto-revert policy for a project: its stored per-project
    /// override when one is set, otherwise the global policy from config.
    async fn effective_auto_revert_policy(
        &self,
        project: &Path,
    ) -> Result<crate::config::AutoRevertPolicy, ClassifiedError> {
        if let Some(store) = self.store.as_ref() {
            let key = project.to_string_lossy().to_string();
            if let Some(o) = store.project_auto_revert(&key).await? {
                return Ok(crate::config::AutoRevertPolicy {
                    enabled: o.enabled,
                    threshold_pct: o.threshold_pct,
                    notify_only: o.notify_only,
                });
            }
        }
        crate::config::auto_revert_policy().map_err(ClassifiedError::Validation)
    }

    // -- Guardrail decision audit --------------------------------------------

    /// Authorize `action`, appending the decision to the durable policy audit
    /// trail. Every authorizing service entry point goes through here so the
    /// record is uniform: the policy outcome, and the approval-gate outcome
    /// when the gate was consulted.
    ///
    /// Recording is best-effort (Engineering Protocol 2.5): a storage failure is logged
    /// and never changes the authorization outcome, which stays exactly what
    /// [`Guardrails::authorize`] returns.
    pub(crate) async fn authorize_recorded(
        &self,
        action: Action,
        origin: &'static str,
        project: Option<&Path>,
    ) -> Result<(), hf_guardrails::GuardrailError> {
        let action_kind = action.kind();
        let risk_tier = action.risk();
        let policy_decision = self.guardrails.policy().evaluate(&action);
        let outcome = self.guardrails.authorize(action).await;
        let (decision, detail) = match (&policy_decision, &outcome) {
            (Decision::RequireApproval { reason, .. }, Ok(())) => {
                ("approved", Some(reason.clone()))
            }
            (Decision::RequireApproval { .. }, Err(error)) => {
                ("denied_by_operator", Some(error.to_string()))
            }
            (Decision::Deny { reason }, _) => ("denied", Some(reason.clone())),
            (Decision::Allow, Ok(())) => ("allowed", None),
            (Decision::Allow, Err(error)) => ("denied", Some(error.to_string())),
        };
        self.record_guardrail_decision(GuardrailDecisionRecord {
            id: Uuid::new_v4().to_string(),
            decided_at: Utc::now(),
            action: action_kind.to_owned(),
            risk_tier: risk_tier.as_str().to_owned(),
            decision: decision.to_owned(),
            origin: origin.to_owned(),
            project: project.map(|path| path.to_string_lossy().into_owned()),
            detail: detail.map(|detail| bounded_guardrail_detail(&detail)),
        })
        .await;
        outcome
    }

    /// Persist one guardrail decision, then prune the trail to its retention
    /// window. Failures are logged, never propagated: the audit write must not
    /// change the operation's outcome.
    pub(crate) async fn record_guardrail_decision(&self, record: GuardrailDecisionRecord) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        if let Err(error) = store.record_guardrail_decision(&record).await {
            tracing::warn!(%error, "failed to record guardrail decision");
            return;
        }
        if let Err(error) = store
            .prune_guardrail_decisions(GUARDRAIL_DECISION_RETENTION)
            .await
        {
            tracing::warn!(%error, "failed to prune guardrail decisions");
        }
    }

    /// Late-bind the campaign scheduler so service operations emit scheduler
    /// events (crash found, run terminated) into its event bridge. Called by
    /// `CampaignScheduler::try_start`; the slot is shared across clones of
    /// this container, so one bind covers every surface built from it.
    pub(crate) fn bind_scheduler_events(&self, manager: &Arc<hf_scheduler::SchedulerManager>) {
        if let Ok(mut slot) = self.scheduler_events.lock() {
            *slot = Some(Arc::downgrade(manager));
        }
    }

    /// Emit a scheduler event through the bound campaign scheduler, if any.
    ///
    /// Best-effort by design: a container without a scheduler (one-shot CLI
    /// invocations) or a stopped scheduler simply drops the event, and neither
    /// case may fail the operation that produced it.
    async fn emit_scheduler_event(&self, event_type: &str, payload: serde_json::Value) {
        let manager = self
            .scheduler_events
            .lock()
            .ok()
            .and_then(|slot| slot.as_ref().and_then(std::sync::Weak::upgrade));
        if let Some(manager) = manager {
            manager
                .emit_event(hf_scheduler::IncomingEvent {
                    cascade_depth: hf_scheduler::current_cascade_depth(),
                    event_type: event_type.to_owned(),
                    payload: Some(payload),
                    timestamp: Utc::now(),
                    // Names the schedule this operation is running for, when it
                    // is running for one, so the bridge does not re-fire it with
                    // its own event.
                    source_schedule_id: crate::scheduler::dispatching_schedule(),
                })
                .await;
        }
    }

    /// Runtime adapter used by service-owned optional subsystems.
    #[must_use]
    #[cfg(any(
        feature = "automotive-scapy",
        feature = "build-doctor",
        feature = "semgrep-enrichment",
        feature = "patch-to-proof",
        feature = "clang-analysis"
    ))]
    pub(crate) fn runtime_adapter(&self) -> &Arc<dyn RuntimeAdapter> {
        &self.runtime
    }

    #[cfg(feature = "semgrep-enrichment")]
    pub(crate) fn semgrep_runtime(&self) -> &Arc<dyn RuntimeAdapter> {
        self.runtime_adapter()
    }

    /// Enter a workspace-backed service operation. Both guards are `Send`, so
    /// callers may retain the lease across sandbox, storage, and provider awaits.
    pub(crate) async fn acquire_workspace_operation(
        &self,
    ) -> Result<WorkspaceOperationLease, ClassifiedError> {
        let root = workspace_root();
        self.acquire_workspace_operation_at(&root).await
    }

    pub(crate) async fn acquire_workspace_operation_at(
        &self,
        root: &Path,
    ) -> Result<WorkspaceOperationLease, ClassifiedError> {
        let (root, gate) = workspace_operation_gate(root)?;
        let process_guard = gate.read_owned().await;
        let system_guard = workspace_lock_file(&root)?;
        system_guard
            .try_lock_shared()
            .map_err(|error| workspace_lock_error(error, false))?;
        Ok(WorkspaceOperationLease {
            _process_guard: process_guard,
            system_guard,
        })
    }

    #[cfg(all(test, feature = "patch-to-proof"))]
    pub(crate) fn workspace_test_operation_gate() -> Arc<tokio::sync::RwLock<()>> {
        workspace_operation_gate(&workspace_root())
            .expect("test workspace operation gate")
            .1
    }

    #[cfg(test)]
    pub(crate) fn workspace_environment_test_gate() -> &'static tokio::sync::Mutex<()> {
        static GATE: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        GATE.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    /// Take the per-target revision lease after acquiring the outer workspace
    /// operation lease. This serializes all mutations and exact checks for one
    /// active harness across service containers and processes.
    pub(crate) async fn acquire_target_revision(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<TargetRevisionLease, ClassifiedError> {
        // Claim the root before creating anything in it: a root that gains a
        // target directory before its ownership manifest is refused later.
        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, target);
        std::fs::create_dir_all(&workspace).map_err(|error| {
            ClassifiedError::Internal(format!(
                "create harness revision workspace {}: {error}",
                workspace.display()
            ))
        })?;
        let (workspace, gate) = target_revision_gate(&workspace)?;
        let process_guard = gate.lock_owned().await;
        let system_guard = target_revision_lock_file(&workspace)?;
        system_guard.try_lock().map_err(|error| match error {
            std::fs::TryLockError::WouldBlock => {
                ClassifiedError::Validation(TARGET_REVISION_BUSY_MESSAGE.to_owned())
            }
            std::fs::TryLockError::Error(error) => {
                ClassifiedError::Internal(format!("acquire harness revision lease: {error}"))
            }
        })?;
        Ok(TargetRevisionLease {
            _process_guard: process_guard,
            system_guard,
        })
    }

    /// Take the target's revision lease, waiting for another process that
    /// holds the target as [`Self::acquire_target_revision`] waits for this
    /// one. For work nobody is waiting on at a prompt and that has already
    /// been started or claimed: failing it because another process had the
    /// target for a moment would lose it.
    pub(crate) async fn wait_for_target_revision(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<TargetRevisionLease, ClassifiedError> {
        loop {
            match self.acquire_target_revision(project, target).await {
                Err(ClassifiedError::Validation(message))
                    if message == TARGET_REVISION_BUSY_MESSAGE =>
                {
                    tokio::time::sleep(TARGET_REVISION_RETRY).await;
                }
                lease => return lease,
            }
        }
    }

    /// Enter a synchronous workspace read without racing whole-root cleanup.
    fn try_acquire_workspace_operation_now() -> Result<WorkspaceOperationLease, ClassifiedError> {
        let root = workspace_root();
        let (root, gate) = workspace_operation_gate(&root)?;
        let process_guard = gate.try_read_owned().map_err(|_| {
            ClassifiedError::Validation(
                "workspace operation cannot start while workspace cleanup is active".to_owned(),
            )
        })?;
        let system_guard = workspace_lock_file(&root)?;
        system_guard
            .try_lock_shared()
            .map_err(|error| workspace_lock_error(error, false))?;
        Ok(WorkspaceOperationLease {
            _process_guard: process_guard,
            system_guard,
        })
    }

    /// Take the whole-workspace cleanup lease without blocking a runtime thread.
    /// Cleanup is an explicit user action, so an overlapping operation is
    /// rejected and can be retried after that operation finishes.
    pub(crate) fn try_acquire_workspace_cleanup(
        root: &Path,
    ) -> Result<WorkspaceCleanupLease, ClassifiedError> {
        let (root, gate) = workspace_operation_gate(root)?;
        let process_guard = gate
            .try_write_owned()
            .map_err(|_| ClassifiedError::Validation(WORKSPACE_CLEANUP_BUSY_MESSAGE.to_owned()))?;
        let system_guard = workspace_lock_file(&root)?;
        system_guard
            .try_lock()
            .map_err(|error| workspace_lock_error(error, true))?;
        Ok(WorkspaceCleanupLease {
            _process_guard: process_guard,
            system_guard,
        })
    }

    #[cfg(all(test, feature = "semgrep-enrichment", unix))]
    pub(crate) fn semgrep_test_workspace_cleanup_lease(
        root: &Path,
    ) -> Result<WorkspaceCleanupLease, ClassifiedError> {
        Self::try_acquire_workspace_cleanup(root)
    }

    fn clear_workspace_at_with_adoption(
        &self,
        root: &Path,
        adopt_legacy_default: bool,
    ) -> Result<(), ClassifiedError> {
        let _workspace_cleanup = Self::try_acquire_workspace_cleanup(root)?;
        let active_runs = self
            .active_runs
            .lock()
            .map_err(|_| ClassifiedError::Internal("active-run registry is poisoned".into()))?;
        if !active_runs.is_empty() {
            return Err(ClassifiedError::Validation(
                "workspace cannot be cleared while an active fuzz run exists".to_owned(),
            ));
        }
        match std::fs::symlink_metadata(root) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(ClassifiedError::Validation(format!(
                    "inspect workspace root {}: {error}",
                    root.display()
                )));
            }
        }
        prepare_managed_workspace_root_with_adoption(root, adopt_legacy_default)?;
        clear_managed_workspace_root(root)
    }

    // -- Discovery --------------------------------------------------------

    // -- Harness ----------------------------------------------------------

    /// Resolve a target without assuming that it is C. Persisted discovery is
    /// authoritative; only missing projects are scanned across supported
    /// languages. This prevents run, triage, and corpus records for Rust/C++
    /// targets from being silently attached to the nil UUID.
    async fn resolve_target_id_any_language(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Uuid, ClassifiedError> {
        self.resolve_target_candidate_any_language(project, target)
            .await?
            .map(|candidate| candidate.id)
            .ok_or_else(|| ClassifiedError::Validation(format!("target '{target}' not found")))
    }

    async fn resolve_target_candidate_any_language(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Option<TargetCandidate>, ClassifiedError> {
        let project = canonical_project_root(project)?;
        if let Some(store) = &self.store {
            let targets = store.list_all_targets().await?;
            let project_targets: Vec<TargetCandidate> = targets
                .into_iter()
                .filter(|candidate| stored_project_matches(&candidate.project_root, &project))
                .collect();
            if let Some(candidate) = select_target_candidate(&project_targets, target)? {
                return Ok(Some(candidate.clone()));
            }
        }
        for language in [
            TargetLanguage::C,
            TargetLanguage::Cpp,
            TargetLanguage::Rust,
            TargetLanguage::Go,
            TargetLanguage::Python,
            TargetLanguage::Java,
            TargetLanguage::JavaScript,
        ] {
            match self.discover(&project, language).await {
                Ok(inventory) => {
                    if let Some(candidate) = select_target_candidate(&inventory.candidates, target)?
                    {
                        return Ok(Some(candidate.clone()));
                    }
                }
                Err(ClassifiedError::Validation(message))
                    if message.contains("not yet supported by the scanner") => {}
                Err(error) => return Err(error),
            }
        }
        Ok(None)
    }

    /// Resolve the persisted record for the binary/source revision currently
    /// active in a target workspace. The explicit id marker is authoritative;
    /// source matching keeps pre-marker workspaces upgrade-compatible.
    async fn active_harness(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
    ) -> Result<Harness, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        self.active_harness_locked(project, target, engine).await
    }

    /// Check that `target` has an active harness `engine` can run, so a caller
    /// can refuse before work that only such a run would use, such as drafting
    /// seeds with a model, and return the harness's recorded
    /// [`TargetLanguage`]. The run itself checks everything again.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when there is no active harness, or it is
    /// built for another engine.
    pub async fn check_run_harness(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
    ) -> Result<TargetLanguage, ClassifiedError> {
        self.active_harness(project, target, engine)
            .await
            .map(|harness| harness.language)
    }

    /// Resolve the active harness while the caller retains the workspace
    /// operation lease for its complete qualification operation.
    async fn active_harness_locked(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
    ) -> Result<Harness, ClassifiedError> {
        if self.store.is_none() {
            return Err(ClassifiedError::Validation(
                "harness qualification requires the persistent service store".to_owned(),
            ));
        }
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        self.active_harness_for_target_locked(project, target, target_id, engine)
            .await
    }

    async fn active_harness_for_target_locked(
        &self,
        project: &Path,
        target: &str,
        target_id: Uuid,
        engine: EngineKind,
    ) -> Result<Harness, ClassifiedError> {
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(
                "harness qualification requires the persistent service store".to_owned(),
            )
        })?;
        let workspace = workspace_dir(project, target);
        let source = read_current_harness_source(&workspace).ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "no active harness source for '{target}'; compile the harness first"
            ))
        })?;

        if let Some(id) = read_current_harness_id(&workspace) {
            let harness = store
                .get_harness(id)
                .await
                .map_err(|e| ClassifiedError::Storage(e.to_string()))?
                .ok_or_else(|| {
                    ClassifiedError::Validation(format!(
                        "active harness record {id} is missing; compile '{target}' again"
                    ))
                })?;
            if harness.target_id != target_id {
                return Err(ClassifiedError::Validation(format!(
                    "active harness record {id} belongs to another target; compile '{target}' again"
                )));
            }
            if harness.engine != engine {
                return Err(ClassifiedError::Validation(format!(
                    "this needs a {wanted} harness, but the active harness for '{target}' is \
                     built for {active}; build a {wanted} harness for it first (the Harness \
                     step with {wanted} selected, or `oxfuzz harness <project> --target \
                     {target} --engine {wanted}`)",
                    active = harness.engine.as_str(),
                    wanted = engine.as_str()
                )));
            }
            if harness.source != source {
                return Err(ClassifiedError::Validation(format!(
                    "active harness metadata for '{target}' does not match its binary/source; compile it again"
                )));
            }
            return Ok(harness);
        }

        let harnesses = store
            .list_harnesses(target_id)
            .await
            .map_err(|e| ClassifiedError::Storage(e.to_string()))?;
        harnesses
            .into_iter()
            .filter(|harness| harness.engine == engine && harness.source == source)
            .max_by_key(|harness| match harness.status {
                HarnessStatus::Promoted => 4,
                HarnessStatus::SmokePassed => 3,
                HarnessStatus::Compiled => 2,
                HarnessStatus::Draft => 1,
                HarnessStatus::Failed => 0,
            })
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "no persisted qualification record matches the active {engine:?} harness for '{target}'; compile it again"
                ))
            })
    }

    /// Verify qualification while the caller holds workspace-operation followed
    /// by target-revision leases. Keeping this lock order avoids recursive
    /// read guards in promotion and protects the checked artifacts through the
    /// persistence decision.
    async fn verify_harness_qualification_locked(
        &self,
        project: &Path,
        target: &str,
        harness: &Harness,
    ) -> Result<(), ClassifiedError> {
        self.verify_harness_build_inputs(project, harness, true)
            .await?;
        self.verify_harness_qualification_files_locked(project, target, harness)
            .await
    }

    async fn verify_harness_qualification_files_locked(
        &self,
        project: &Path,
        target: &str,
        harness: &Harness,
    ) -> Result<(), ClassifiedError> {
        let (_, expected_source, expected_binary) = qualification_evidence(harness)?;
        let workspace = workspace_dir(project, target);
        let source_path = workspace.join("harness.source");
        let binary_path = workspace.join(harness_binary_name(target));
        if !is_regular_file(&source_path) || !is_regular_file(&binary_path) {
            return Err(ClassifiedError::Validation(
                "qualified harness artifacts are missing or are not regular files; compile and smoke again"
                    .to_owned(),
            ));
        }
        if sha256_file(&source_path)? != expected_source {
            return Err(ClassifiedError::Validation(
                "active harness source digest does not match smoke qualification".to_owned(),
            ));
        }
        if sha256_file(&binary_path)? != expected_binary {
            return Err(ClassifiedError::Validation(
                "active harness binary digest does not match smoke qualification".to_owned(),
            ));
        }

        self.verify_harness_qualification_record(harness).await
    }

    async fn verify_harness_qualification_record(
        &self,
        harness: &Harness,
    ) -> Result<(), ClassifiedError> {
        let (qualification_run_id, expected_source, expected_binary) =
            qualification_evidence(harness)?;

        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(
                "harness qualification requires the persistent service store".to_owned(),
            )
        })?;
        let run = store
            .get_run(qualification_run_id)
            .await
            .map_err(|e| ClassifiedError::Storage(e.to_string()))?
            .ok_or_else(|| {
                ClassifiedError::Validation(
                    "smoke qualification run is missing; run smoke qualification again".to_owned(),
                )
            })?;
        let same_harness = run
            .config
            .as_ref()
            .is_some_and(|config| config.harness_id == harness.id);
        if run.status != RunStatus::Done
            || !same_harness
            || run.harness_rev.as_deref() != Some(expected_source)
            || run.binary_rev.as_deref() != Some(expected_binary)
        {
            return Err(ClassifiedError::Validation(
                "smoke qualification evidence does not match the active harness digests".to_owned(),
            ));
        }
        let recorded_source = store
            .run_harness_source(qualification_run_id)
            .await
            .map_err(|e| ClassifiedError::Storage(e.to_string()))?;
        if recorded_source.as_deref() != Some(harness.source.as_str()) {
            return Err(ClassifiedError::Validation(
                "smoke qualification source evidence does not match the active harness".to_owned(),
            ));
        }
        Ok(())
    }

    /// Reconcile one target's persisted corpus with its exact on-disk state.
    async fn persist_corpus(
        &self,
        target_id: Uuid,
        corpus: &hf_core::corpus::Corpus,
    ) -> Result<(), ClassifiedError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        store
            .replace_corpus_entries(target_id, &corpus.entries)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))
    }

    // -- Seeds ------------------------------------------------------------

    // -- Run --------------------------------------------------------------

    // -- Triage -----------------------------------------------------------

    /// Most recent terminal persisted run in a project, optionally restricted to one
    /// target through `run.config.harness_id -> harness.target_id`.
    ///
    /// A smoke qualification that kept no crash is passed over while an
    /// older run has more to say ([`is_clean_qualification`]): it is the
    /// answer only for a project or target with no other terminal run.
    async fn latest_run_record(
        &self,
        project: &Path,
        target: Option<&str>,
    ) -> Result<Option<RunRecord>, ClassifiedError> {
        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();
        let Some(store) = self.store.as_ref() else {
            return Ok(None);
        };
        let Some(target) = target else {
            let mut clean_qualification = None;
            for run in store.list_runs(None).await? {
                if !stored_project_matches(Path::new(&run.project_root), project)
                    || !run_has_crash_evidence(run.status)
                {
                    continue;
                }
                if !is_clean_qualification(&run) {
                    return Ok(Some(run));
                }
                clean_qualification.get_or_insert(run);
            }
            return Ok(clean_qualification);
        };
        let target_id = match self.resolve_target_id_any_language(project, target).await {
            Ok(id) => id,
            // A kernel campaign's label names no discovered symbol. Its runs
            // belong to the label whose workspace holds their evidence, the
            // rule run-level triage applies, so `oxfuzz triage <project>
            // --target <kernel label>` finds the campaign it was suggested for.
            Err(ClassifiedError::Validation(message)) if message.contains("not found") => {
                let workspace = workspace_dir(project, target);
                let kernel_run = store.list_runs(None).await?.into_iter().find(|run| {
                    run.engine == EngineKind::Syzkaller
                        && stored_project_matches(Path::new(&run.project_root), project)
                        && run_has_crash_evidence(run.status)
                        && run
                            .evidence_dir
                            .as_deref()
                            .is_some_and(|relative| workspace.join(relative).is_dir())
                        && staging::run_output_dir(&workspace, run).is_ok()
                });
                return match kernel_run {
                    Some(run) => Ok(Some(run)),
                    None => Err(ClassifiedError::Validation(message)),
                };
            }
            Err(error) => return Err(error),
        };
        if target_id.is_nil() {
            return Ok(None);
        }
        self.latest_run_record_for_target_id(project, target_id)
            .await
    }

    pub(crate) async fn latest_run_record_for_target_id(
        &self,
        project: &Path,
        target_id: Uuid,
    ) -> Result<Option<RunRecord>, ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(None);
        };
        let runs = store.list_runs(None).await?;
        Ok(self
            .latest_run_records_for_targets(project, [target_id].into_iter().collect(), &runs)
            .await?
            .remove(&target_id))
    }

    /// Resolve requested targets together, stopping before unrelated older evidence.
    ///
    /// The run of a target is its newest terminal run that is not a smoke
    /// qualification without a crash, and that qualification only for a
    /// target with no other ([`is_clean_qualification`]).
    async fn latest_run_records_for_targets(
        &self,
        project: &Path,
        mut remaining: std::collections::HashSet<Uuid>,
        newest_first_runs: &[RunRecord],
    ) -> Result<std::collections::HashMap<Uuid, RunRecord>, ClassifiedError> {
        let mut latest = std::collections::HashMap::new();
        let mut clean_qualifications = std::collections::HashMap::new();
        let Some(store) = self.store.as_ref() else {
            return Ok(latest);
        };
        let project = project_lookup_identity(project);
        for run in newest_first_runs {
            if remaining.is_empty() {
                break;
            }
            if !stored_project_matches(Path::new(&run.project_root), &project)
                || !run_has_crash_evidence(run.status)
            {
                continue;
            }
            let Some(target_id) = self.run_target_id(store, run).await? else {
                continue;
            };
            if !remaining.contains(&target_id) {
                continue;
            }
            if is_clean_qualification(run) {
                clean_qualifications
                    .entry(target_id)
                    .or_insert_with(|| run.clone());
            } else {
                remaining.remove(&target_id);
                latest.insert(target_id, run.clone());
            }
        }
        for (target_id, run) in clean_qualifications {
            latest.entry(target_id).or_insert(run);
        }
        Ok(latest)
    }

    // -- Corpus -----------------------------------------------------------
}

// ---------------------------------------------------------------------------
// Environment-driven construction
// ---------------------------------------------------------------------------

/// Build the sandbox runtime from the environment: a Docker runtime when the
/// daemon is reachable (and `HF_USE_DOCKER` is not disabled), else the stub.
#[must_use]
pub fn runtime_from_env() -> Arc<dyn RuntimeAdapter> {
    if docker_runtime_enabled() && hf_runtime::docker_daemon_ready() {
        let cfg = RuntimeConfig::default();
        Arc::new(hf_runtime::docker::DockerRuntime::new(
            cfg,
            &workspace_root(),
        ))
    } else {
        Arc::new(hf_runtime::StubRuntime)
    }
}

/// Whether production construction is configured to use the Docker runtime.
/// Readiness diagnostics use this same decision so they cannot report a
/// sandbox that the service has explicitly disabled.
pub(crate) fn docker_runtime_enabled() -> bool {
    docker_runtime_enabled_from(std::env::var("HF_USE_DOCKER").ok().as_deref())
}

pub(crate) fn docker_runtime_enabled_from(value: Option<&str>) -> bool {
    !matches!(value, Some("0" | "false"))
}

/// Assemble every service provider path with the same spending policy.
fn service_provider_pool(
    config: &hf_provider::ProviderPoolConfig,
) -> Result<hf_provider::ProviderPoolImpl, hf_provider::ProviderPoolError> {
    config.validate()?;
    let providers = hf_provider::build_providers(config)?;
    if providers.is_empty() {
        return Err(hf_provider::ProviderPoolError::Config {
            message: "no usable providers remain".into(),
        });
    }
    #[cfg(feature = "model-budgets")]
    let providers = crate::model_budget::configured_budget_providers(providers);
    #[cfg(not(feature = "model-budgets"))]
    crate::config::effective_model_budget_settings()
        .map_err(|message| hf_provider::ProviderPoolError::Config { message })?;
    Ok(hf_provider::ProviderPoolImpl::from_providers(
        providers, config,
    ))
}

/// Build an LLM provider pool from `HF_PROVIDER_*` env vars, or `None` when no
/// API key is configured.
#[must_use]
pub fn provider_pool_from_env() -> Option<Arc<dyn ProviderPool>> {
    let api_key = std::env::var("HF_PROVIDER_API_KEY")
        .ok()
        .filter(|k| !k.is_empty())?;
    let model = std::env::var("HF_PROVIDER_MODEL").unwrap_or_else(|_| "gpt-4o".to_owned());
    let base_url = std::env::var("HF_PROVIDER_BASE_URL")
        .unwrap_or_else(|_| "https://api.openai.com/v1".to_owned());
    // Build a single-provider pool through the TOML schema so every
    // ProviderConfig field receives its serde default without an unwieldy
    // struct literal. Values are escaped as TOML basic strings via the `toml`
    // serializer so a `"`, `\`, or newline in the API key/model/base URL cannot
    // produce malformed TOML that silently parses to `None` and disables the LLM.
    let quote = |value: &str| toml::Value::String(value.to_owned()).to_string();
    let toml_str = format!(
        "[[providers]]
\
         id = \"env\"
\
         provider_type = \"openai-compat\"
\
         model = {model_q}
\
         api_key = {api_key_q}
\
         base_url = {base_url_q}
\
         tags = [\"general\", \"reasoning\", \"code\"]
",
        model_q = quote(&model),
        api_key_q = quote(&api_key),
        base_url_q = quote(&base_url),
    );
    let cfg: hf_provider::ProviderPoolConfig = toml::from_str(&toml_str).ok()?;
    service_provider_pool(&cfg)
        .ok()
        .map(|p| Arc::new(p) as Arc<dyn ProviderPool>)
}

/// Build an LLM provider pool from `config/providers.toml` (the file the GUI
/// Settings -> Providers tab writes). Returns `None` if the file is missing,
/// unparsable, or has no enabled provider.
#[must_use]
pub fn provider_pool_from_config() -> Option<Arc<dyn ProviderPool>> {
    let path = crate::init::config_dir().join("providers.toml");
    let text = std::fs::read_to_string(&path).ok()?;
    let cfg: hf_provider::ProviderPoolConfig = match toml::from_str(&text) {
        Ok(cfg) => cfg,
        Err(e) => {
            // A typo'd providers.toml previously disabled the LLM silently,
            // indistinguishable from "no config". Surface the parse error.
            tracing::warn!("failed to parse {}: {e}", path.display());
            return None;
        }
    };
    if !cfg.providers.iter().any(|p| p.enabled) {
        return None;
    }
    match service_provider_pool(&cfg) {
        Ok(pool) => Some(Arc::new(pool) as Arc<dyn ProviderPool>),
        Err(e) => {
            tracing::warn!("failed to build provider pool from config: {e}");
            None
        }
    }
}

// ---------------------------------------------------------------------------
// Outcome types
// ---------------------------------------------------------------------------

/// The result of a harness compile.
#[derive(Debug, Clone)]
pub struct CompileOutcome {
    /// Persisted identity of the compiled harness revision.
    pub harness_id: Uuid,
    pub status: HarnessStatus,
    pub binary_name: String,
    pub workspace: PathBuf,
    /// Non-blocking harness lint findings for the compiled source. Blocking
    /// findings never produce an outcome: they fail the compile instead.
    pub lint: Vec<hf_harness::LintFinding>,
}

/// A smoke qualification that may have repaired the harness on the way: the
/// final smoke outcome plus how many smoke-failure repairs produced the
/// qualified revision (0 when the first revision ran).
#[derive(Debug, Clone)]
pub struct QualifiedSmoke {
    pub smoke: crate::verification::SmokeOutcome,
    pub smoke_repairs: usize,
}

/// Outcome of an end-to-end harness generation with automatic repair: the
/// compiled harness plus how many repair attempts it took to get there.
#[derive(Debug, Clone)]
pub struct HarnessGenOutcome {
    pub status: HarnessStatus,
    pub binary_name: String,
    pub workspace: PathBuf,
    /// The id of the harness record this outcome compiled. Callers that
    /// qualify the compiled revision (for example the tournament smoke) must
    /// pin exactly this id instead of re-resolving the active harness, which
    /// a concurrent generate or refine can swap between compile and smoke.
    pub harness_id: Uuid,
    /// Number of LLM repair passes applied before the harness compiled (0 when
    /// the first draft built cleanly).
    pub repairs_used: usize,
    /// Non-blocking harness lint findings for the source that compiled.
    pub lint: Vec<hf_harness::LintFinding>,
    /// The harness source that actually compiled, including any repair
    /// passes. The caller that owns the workspace selection (for example the
    /// tournament restore) must recompile this, never the original draft.
    pub source: String,
}

/// A generated seed entry.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SeedEntry {
    pub name: String,
    pub size: usize,
    pub sha256: String,
}

/// Exact input and byte inventory for one retained corpus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CorpusInventory {
    pub inputs: usize,
    pub bytes: u64,
}

/// Exact accounting for one external flat-directory corpus import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CorpusImportOutcome {
    pub inspected: usize,
    pub eligible: usize,
    pub duplicates: usize,
    pub skipped: usize,
    pub added: usize,
    pub added_bytes: u64,
    pub before: CorpusInventory,
    pub after: CorpusInventory,
}

/// Availability of one engine-backed corpus operation for the selected
/// target's exact active harness revision.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CorpusCapability {
    pub available: bool,
    pub reason_code: Option<String>,
    pub reason: Option<String>,
}

/// Engine-backed corpus operation availability for one project and target.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct CorpusCapabilities {
    pub seed_survival: CorpusCapability,
    pub coverage_prune: CorpusCapability,
    pub minimize: CorpusCapability,
}

/// The result of a corpus minimization pass: inventory before and after.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct MinimizeOutcome {
    pub before: usize,
    pub after: usize,
    pub before_bytes: u64,
    pub after_bytes: u64,
}

/// The result of seeding or growing a corpus: how many entries the operation
/// added and how many the corpus holds afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct CorpusChange {
    pub added: usize,
    pub total: usize,
}

/// The result of a seed-survival measurement over one target's corpus: how
/// many seeds reach past the harness's entry validation, how many die at it,
/// and how many could not be measured at all.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct SeedSurvivalReport {
    /// Corpus entries examined.
    pub total: usize,
    /// Seeds covering at least one edge tuple the empty input does not.
    pub survives: usize,
    /// Seeds whose coverage never leaves the empty input's footprint.
    pub dies_at_entry: usize,
    /// Seeds that produced no coverage map (crash or measurement failure).
    pub not_measured: usize,
    /// `survives / (survives + dies_at_entry)`; `None` when no seed received
    /// a verdict.
    pub survival_ratio: Option<f64>,
}

/// The result of one bounded seed-regeneration pass: the generated seeds the
/// survival metric disqualified, and how their replacements fared.
#[derive(Debug, Clone, Copy, PartialEq, serde::Serialize)]
pub struct SeedRegenerationOutcome {
    /// Generated (Seed-source) seeds removed: dying at entry.
    pub removed_dead: usize,
    /// Replacement seeds requested from the provider.
    pub replacements_requested: usize,
    /// Replacement seeds actually written.
    pub replacements_added: usize,
    /// Of the replacements: reached past entry validation.
    pub replacement_survives: usize,
    /// Of the replacements: died at entry (kept; visible to the next pass).
    pub replacement_dies_at_entry: usize,
    /// Of the replacements: produced no measurable coverage.
    pub replacement_not_measured: usize,
}

/// Outcome of an autonomous end-to-end campaign
/// ([`ServiceContainer::run_campaign`]).
#[derive(Debug, Clone, serde::Serialize)]
pub struct CampaignOutcome {
    /// The target the campaign fuzzed (chosen automatically when not supplied).
    pub target: String,
    /// Status of the promoted harness revision used by the campaign.
    pub harness_status: HarnessStatus,
    /// Unique crashes surfaced by the final triage.
    pub crashes: usize,
    /// Peak edge coverage observed across the campaign's runs.
    pub edges: u64,
    /// How many run -> triage iterations the campaign performed.
    pub iterations: usize,
    /// How many iterations triggered the auto-revert policy (a harness revision
    /// regressed coverage past the threshold). Counts both applied reverts and
    /// notify-only detections, so headless history surfaces self-healing.
    pub auto_reverts: usize,
    /// Per-input-timeout (hang) findings summed across the campaign's runs.
    /// `None` when no iteration's engine reported a hang count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hangs: Option<u64>,
    /// The most severe way any iteration stopped: cancelled, then timed out,
    /// then completed.
    pub termination: hf_core::runtime::CommandTermination,
    /// When the campaign plateaued on coverage without finding a crash, the
    /// result of the automatic targeted-refinement *proposal*. The refined
    /// harness is compiled beside the target workspace and left `Compiled`
    /// (never activated, promoted or auto-run), preserving the human
    /// promotion gate and the promoted revision the next campaign runs.
    /// `None` when no plateau was detected or refinement was not attempted
    /// (no provider, non-C target, or the compile action requires approval).
    #[serde(default)]
    pub refine: Option<RefineProposal>,
}

/// Outcome of an automatic coverage-plateau refinement proposal (HITL-safe:
/// the refined harness is only compiled, never promoted or executed).
#[derive(Debug, Clone, serde::Serialize)]
pub struct RefineProposal {
    /// Uncovered frontier locations that drove the refinement.
    pub frontier_locations: usize,
    /// Whether a refined harness compiled successfully (still only `Compiled`,
    /// awaiting human review and promotion).
    pub compiled: bool,
    /// The proposal's persisted revision, when it compiled. It is not the
    /// active revision; `harness_adopt_revision` takes it into the target
    /// workspace.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub harness_id: Option<Uuid>,
    /// A short human-readable note for the run log.
    pub note: String,
}

/// Outcome of replaying one stored crash input against the current harness.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RegressionResult {
    /// Persisted crash id (empty if the input came from the output dir).
    pub crash_id: String,
    /// The crash input that was replayed.
    pub input: String,
    /// True if the input still triggers a crash (a regression / unfixed bug).
    pub still_crashes: bool,
    /// Whether the sandbox replay completed; this does not verify a patch.
    /// `false` also for a crash whose input could not be checked at all, which
    /// the summary says.
    pub verified: bool,
    /// A short trace/summary line from the replay.
    pub summary: String,
}

/// Per-provider health + usage for the Observability panel.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ProviderSnapshot {
    pub id: String,
    pub model: String,
    pub tags: Vec<String>,
    pub is_frozen: bool,
    pub active_requests: usize,
    pub max_concurrency: usize,
    pub total_requests: u64,
    pub total_errors: u64,
    pub error_rate: f64,
    pub total_input_tokens: u64,
    pub total_output_tokens: u64,
    pub estimated_cost_usd: f64,
}

/// A single agent turn currently executing.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentInstanceSnapshot {
    pub instance_id: String,
    pub agent_name: String,
    pub state: String,
}

/// Agent roster and live turns. Definitions are not execution capacity;
/// `active_instances` and `instances` describe live per-turn executions.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct AgentPoolSnapshot {
    pub active_instances: usize,
    pub registered_definitions: usize,
    pub total_instances: usize,
    pub instances: Vec<AgentInstanceSnapshot>,
}

/// Runtime/state counters for the Observability panel's Memory section.
#[derive(Debug, Clone, Copy, Default, serde::Serialize)]
pub struct MemorySnapshot {
    pub pending_runs: usize,
    pub interrupted_runs: usize,
    pub llm_calls: u64,
    pub targets: usize,
    pub crashes: usize,
}

/// A live snapshot of system state for the Observability panel.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SystemSnapshot {
    pub providers: Vec<ProviderSnapshot>,
    pub agents: AgentPoolSnapshot,
    pub memory: MemorySnapshot,
}

/// A cheap snapshot of a target's on-disk artifacts, for the Info panel.
///
/// Each field is `None` when it could not be observed -- a concurrent
/// workspace operation holds the lease (all three), or the corpus root
/// cannot be read (`corpus_count`). `None` means unknown, never a measured
/// zero, so presentations can say "unknown" instead of fabricating an
/// empty target mid-operation.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct ArtifactSummary {
    /// Whether the compiled harness binary (`fuzz_<target>`) exists.
    pub harness_built: Option<bool>,
    /// Number of corpus inputs on disk.
    pub corpus_count: Option<usize>,
    /// Number of crash inputs staged in the run output directory.
    pub crash_count: Option<usize>,
}

/// One point on a run's intra-run coverage/throughput curve.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CoverageSample {
    /// Seconds elapsed since the run started.
    pub t: f64,
    /// Edge coverage at that moment.
    pub edges: u64,
    /// Executions/second at that moment.
    pub execs: f64,
}

/// Reduce a time series to at most `cap` points by uniform stride, always
/// keeping the last sample so the curve reaches its true end.
fn downsample(series: &[(f64, u64, f64)], cap: usize) -> Vec<(f64, u64, f64)> {
    if series.len() <= cap || cap == 0 {
        return series.to_vec();
    }
    let stride = series.len().div_ceil(cap);
    let mut out: Vec<(f64, u64, f64)> = series.iter().step_by(stride).copied().collect();
    if let Some(last) = series.last() {
        if out.last() != Some(last) {
            out.push(*last);
        }
    }
    out
}

/// The auto-revert decision, isolated from the async plumbing so its rules are
/// unit-testable. Returns `Some(drop_pct)` when the policy should restore the
/// previous harness: the revision changed (`prev_rev != this_rev`), there is a
/// non-zero baseline, coverage dropped, and the drop meets the threshold.
/// Returns `None` otherwise.
fn auto_revert_decision(
    prev_rev: &str,
    this_rev: &str,
    prev_edges: u64,
    this_edges: u64,
    threshold_pct: f64,
) -> Option<f64> {
    // Only a genuine revision change can be a revision regression; an unchanged
    // harness covering fewer edges is run-to-run noise.
    if prev_rev == this_rev {
        return None;
    }
    // No baseline, or coverage held/improved -> nothing to revert.
    if prev_edges == 0 || this_edges >= prev_edges {
        return None;
    }
    let drop_pct = (prev_edges - this_edges) as f64 / prev_edges as f64 * 100.0;
    (drop_pct >= threshold_pct).then_some(drop_pct)
}

/// Persisted run-environment keys whose values the service assigns per run.
/// `LLVM_PROFILE_FILE` names where this run's own raw profile lands -- a
/// campaign's shared profile mount or the qualification run's output
/// directory -- so the value routes evidence and never describes the
/// experimental setup. Comparability excludes these keys; the persisted run
/// config keeps them verbatim (Engineering Protocol 2.13). One home serves
/// both the boolean check and the grouping key (Engineering Protocol 2.18).
const RUN_SCOPED_ENV_KEYS: &[&str] = &[
    function_coverage::PROFILE_ENV_KEY,
    hf_engine::managed_mutator::LIBRARY_ENV,
];

/// The run environment as the comparability contract sees it: the persisted
/// entries minus the run-scoped destinations named by [`RUN_SCOPED_ENV_KEYS`].
fn comparison_env(env: &[(String, String)]) -> Vec<&(String, String)> {
    env.iter()
        .filter(|(key, _)| !RUN_SCOPED_ENV_KEYS.contains(&key.as_str()))
        .collect()
}

/// Whether two run configurations produce coverage measurements that are safe
/// to compare for an automatic harness rollback.
///
/// The harness id is intentionally ignored because a revision change is the
/// subject of the comparison. Engine, budget, per-input timeout, sanitizer,
/// corpus location, environment, engine arguments, and the separately
/// persisted comparison context must match; otherwise a lower edge count can
/// be caused by the experimental setup rather than the new harness.
///
/// Two parts of the persisted config are deliberately not compared:
///
/// - The seed: every fresh run derives a unique seed from its run id, so
///   comparing seeds would make every pair of runs incomparable and the
///   policy could never fire. The revision gate in [`auto_revert_decision`]
///   attributes a coverage change to the harness, treating seed randomness as
///   run-to-run noise.
/// - Run-scoped environment destinations ([`RUN_SCOPED_ENV_KEYS`]): a profile
///   path names where this run's evidence lands, not the experiment. The
///   entry's presence is equally insignificant: whether a run retained a
///   function profile does not change the edge coverage its engine measured,
///   and the profile-instrumented binary identity is already outside this
///   check with the harness id.
fn auto_revert_baseline_compatible(previous: &FuzzRunConfig, current: &FuzzRunConfig) -> bool {
    previous.engine == current.engine
        && previous.duration == current.duration
        && previous.max_mem_mb == current.max_mem_mb
        && previous.max_cpus == current.max_cpus
        && previous.input_timeout == current.input_timeout
        && previous.seed_corpus == current.seed_corpus
        && previous.sanitizer == current.sanitizer
        && previous.cmplog == current.cmplog
        && comparison_env(&previous.env) == comparison_env(&current.env)
        && previous.extra_args == current.extra_args
}

/// Stable opaque key for grouping comparable coverage experiments in
/// presentation layers. The harness id is excluded so revision A/B results for
/// the same target and execution context share a key, and the environment is
/// reduced by [`comparison_env`] so run-scoped destinations cannot split a
/// group. The seed is excluded for the same reason the boolean check excludes
/// it: it is unique per run by design.
fn auto_revert_comparison_key(
    target_id: Uuid,
    config: &FuzzRunConfig,
    context_rev: &str,
) -> String {
    use sha2::{Digest, Sha256};

    let context = serde_json::json!({
        "target_id": target_id,
        "engine": config.engine,
        "duration": config.duration,
        "max_mem_mb": config.max_mem_mb,
        "max_cpus": config.max_cpus,
        "input_timeout": config.input_timeout,
        "seed_corpus": config.seed_corpus,
        "sanitizer": config.sanitizer,
        "cmplog": config.cmplog,
        "env": comparison_env(&config.env),
        "extra_args": config.extra_args,
        "context_rev": context_rev,
    });
    let mut hasher = Sha256::new();
    hasher.update(serde_json::to_vec(&context).unwrap_or_default());
    format!("{:x}", hasher.finalize())[..16].to_owned()
}

/// A target a scheduled campaign can legally run (see
/// [`ServiceContainer::schedulable_targets`]): it has a promoted harness, and
/// the engine and language are the harness's own, not a guess.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct SchedulableTarget {
    pub target: String,
    /// Canonical engine id, e.g. `libfuzzer`.
    pub engine: String,
    /// Canonical language id, e.g. `c`.
    pub language: String,
    /// Discovery fit score (0..1). Portfolio campaigns rotate highest-first, so
    /// the most promising targets get fuzzed sooner and more often.
    pub fit_score: f64,
}

/// One run in the persisted run history (see [`ServiceContainer::run_history`]).
#[derive(Debug, Clone, serde::Serialize)]
pub struct RunHistoryItem {
    pub id: String,
    /// Exact target identity resolved from the retained harness.
    pub target_id: Option<Uuid>,
    /// Requested campaign budget from retained config, distinct from elapsed time.
    pub requested_duration_secs: Option<u64>,
    /// The engine ended the run at its first crash, before the requested
    /// budget; see [`RunSummary::stopped_at_first_crash`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped_at_first_crash: bool,
    pub project_root: String,
    /// Target symbol resolved through the run's persisted harness.
    pub target: Option<String>,
    /// Complete file-qualified identity resolved from the retained target.
    pub target_selector: Option<String>,
    /// Opaque grouping key shared only by directly comparable successful runs.
    pub comparison_key: Option<String>,
    /// Persisted purpose of the run (`Campaign` or `Smoke`).
    pub kind: String,
    pub engine: String,
    pub status: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub duration_secs: Option<i64>,
    pub crashes: usize,
    /// Peak edge coverage, once the run finished (None for older/pending runs).
    pub edges: Option<u64>,
    /// Peak executions/second, once the run finished; `None` when the engine
    /// never measured a rate.
    pub execs: Option<f64>,
    /// Inputs executed over the run, when the engine reported a total.
    pub execs_total: Option<u64>,
    /// Full SHA-256 of the approved harness source the run used.
    pub harness_rev: Option<String>,
    /// Full SHA-256 of the staged executable the run used.
    pub binary_rev: Option<String>,
    /// Workspace-relative run output directory.
    pub evidence_dir: Option<String>,
}

/// Durable owner metadata used to route concurrent run output.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RunOwnerView {
    /// Durable run identifier.
    pub run_id: Uuid,
    /// Canonical retained project root.
    pub project_root: String,
    /// Retained workspace target selector, including its file qualifier when used.
    pub target: Option<String>,
    /// Canonical engine name.
    pub engine: String,
    /// Retained run purpose.
    pub kind: String,
    /// Durable lifecycle status.
    pub status: String,
    /// Durable start time.
    pub started_at: chrono::DateTime<chrono::Utc>,
}

/// Public lifecycle states used by non-blocking run-control transports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunLifecycleStatus {
    /// The durable row exists but execution has not started.
    Pending,
    /// The sandboxed engine is active and may be cancelled cooperatively.
    Running,
    /// Execution completed and terminal evidence is durable.
    Done,
    /// Execution failed and the durable row has been repaired.
    Failed,
    /// The user requested cooperative cancellation.
    Cancelled,
}

impl RunLifecycleStatus {
    /// Stable lowercase transport representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

impl From<RunStatus> for RunLifecycleStatus {
    fn from(status: RunStatus) -> Self {
        match status {
            RunStatus::Pending => Self::Pending,
            RunStatus::Running => Self::Running,
            RunStatus::Done => Self::Done,
            RunStatus::Failed => Self::Failed,
            RunStatus::Cancelled => Self::Cancelled,
        }
    }
}

/// Durable status snapshot for one service-owned run UUID.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RunControlStatus {
    /// Service-owned run UUID.
    pub run_id: Uuid,
    /// Durable lifecycle state.
    pub status: RunLifecycleStatus,
    /// Whether a cooperative cancellation token is currently registered.
    pub active: bool,
    /// RFC3339 reservation time.
    pub started_at: String,
    /// RFC3339 terminal time, when complete.
    pub ended_at: Option<String>,
}

/// Domain outcome of a cooperative cancellation request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunCancelOutcome {
    /// The active run's token was signalled.
    Accepted,
    /// No durable run exists for the requested UUID.
    NotFound,
    /// The run exists but is terminal or no longer active.
    Inactive,
}

/// The latest retained live telemetry snapshot for one run
/// (see [`ServiceContainer::run_detail`]).
///
/// This is the campaign-health monitor's periodic persistence, not the engine's
/// progress event stream: it refreshes on the configured health-assessment
/// cadence and carries only the fields health assessment needs.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct RunTelemetryView {
    /// When the owning process retained this snapshot (RFC3339).
    pub observed_at: String,
    /// When the engine last reported progress within it (RFC3339).
    pub last_progress_at: Option<String>,
    /// Latest finite executions/second.
    pub current_execs: Option<f64>,
    /// Whole-run mean executions/second.
    pub mean_execs: Option<f64>,
    /// Highest executions/second observed.
    pub peak_execs: Option<f64>,
    /// Latest reported edge coverage.
    pub edges: Option<u64>,
    /// Free bytes on the evidence filesystem at observation time.
    pub free_disk_bytes: Option<u64>,
}

impl From<hf_storage::RunTelemetryRecord> for RunTelemetryView {
    fn from(record: hf_storage::RunTelemetryRecord) -> Self {
        Self {
            observed_at: record.observed_at.to_rfc3339(),
            last_progress_at: record
                .last_progress_at
                .map(|progress_at| progress_at.to_rfc3339()),
            current_execs: record.current_execs,
            mean_execs: record.mean_execs,
            peak_execs: record.peak_execs,
            edges: record.edges,
            free_disk_bytes: record.free_disk_bytes,
        }
    }
}

/// Detail view for one run (see [`ServiceContainer::run_detail`]): the history
/// row plus the live state only the running process and the latest retained
/// telemetry snapshot can provide.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RunDetailView {
    /// The enriched history row (terminal metrics included once persisted).
    #[serde(flatten)]
    pub run: RunHistoryItem,
    /// Whether this process currently owns the run's cooperative cancellation
    /// token. `false` for terminal runs and for runs owned by another process
    /// (a one-shot CLI never owns a run).
    pub active_in_this_process: bool,
    /// Latest retained live telemetry, when the campaign-health monitor
    /// persisted one for this run. Absent for runs that predate it, runs whose
    /// build excluded `campaign-health`, and smoke/short runs that ended before
    /// the first assessment tick.
    pub telemetry: Option<RunTelemetryView>,
}

/// Per-run choices a launch may override. Absent fields keep the configured
/// `fuzzing.*` defaults, `CmpLog` stays off, and the run records the
/// harness's own sanitizer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FuzzRunOptions {
    /// CPUs to allocate, within the configured maximum.
    pub cpus: Option<u32>,
    /// Per-input timeout in milliseconds.
    pub timeout_ms: Option<u64>,
    /// Resume the AFL++ session from the retained queue.
    pub resume: Option<bool>,
    /// Sanitizer the promoted harness must have been built with.
    pub sanitizer: Option<hf_core::target::Sanitizer>,
    /// AFL++: run the `CmpLog` companion.
    pub cmplog: Option<bool>,
}

/// A fuzz run summary.
#[derive(Debug, Clone, serde::Serialize)]
pub struct RunSummary {
    /// Persisted run that owns this summary and its evidence.
    pub run_id: Uuid,
    pub edges: u64,
    /// Peak measured executions per second; `None` when the engine never
    /// reported a measurement.
    pub execs: Option<f64>,
    /// Inputs executed over the run, when the engine reported a total.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execs_total: Option<u64>,
    pub crashes: u64,
    /// Per-input-timeout (hang) findings the engine retained: AFL++
    /// `saved_hangs`, honggfuzz's `Timeouts` total, libFuzzer's `timeout-*`
    /// artifact count. `None` when the engine never reported a hang count.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hangs: Option<u64>,
    /// Authoritative reason the sandboxed engine stopped.
    pub termination: hf_core::runtime::CommandTermination,
    /// The highest coverage-stagnation proposal tier surfaced during the run
    /// (improve mutation inputs / regenerate the harness / stop the target),
    /// or `None` if coverage kept progressing. Lets a presentation layer offer
    /// an iterate-next affordance.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stagnation: Option<hf_coverage::StagnationProposal>,
    /// Set when the auto-revert policy fired: this run's harness regressed
    /// coverage past the configured threshold, so an earlier (last-good)
    /// revision was restored and recompiled. Lets a presentation layer surface
    /// the automatic action. `None` when the policy is off or did not trigger.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_revert: Option<AutoRevertOutcome>,
    /// Whether this run drove the harness revision's AFL++ `CmpLog` companion
    /// (`-c`): an opted-in run trades throughput for redqueen input-to-state
    /// solving, so the summary must say when that cost was active.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cmplog: bool,
    /// The engine ended the run at its first crash, before the requested
    /// budget. Single-process libFuzzer does this by design; without the flag
    /// a one-minute campaign that lasted a second reads as a full campaign.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stopped_at_first_crash: bool,
}

/// Whether a finished run is single-process libFuzzer exiting at its first
/// crash with budget left.
///
/// libFuzzer reports elapsed time in whole seconds, so a run counts as early
/// only when it ended more than one second short of the budget. Fork mode
/// (`max_cpus > 1`) and the other engines keep fuzzing past a crash.
/// `completed` is false for a run the operator cancelled or the sandbox
/// stopped. The live summary and run history both derive the flag here.
pub(crate) fn stopped_at_first_crash(
    engine: EngineKind,
    max_cpus: u32,
    budget: Option<std::time::Duration>,
    crashes: u64,
    completed: bool,
    elapsed: std::time::Duration,
) -> bool {
    engine == EngineKind::LibFuzzer
        && max_cpus <= 1
        && crashes > 0
        && completed
        && budget.is_some_and(|budget| {
            elapsed.saturating_add(std::time::Duration::from_secs(1)) < budget
        })
}

/// Let a libFuzzer campaign over a harness approved with known findings keep
/// fuzzing past them.
///
/// The operator approved that revision knowing its smoke run crashed, so the
/// known crash is reached again almost at once -- often from the seed corpus
/// itself. Single-process libFuzzer exits at that crash, which would end every
/// campaign within its first seconds and make the approval pointless. Fork
/// mode with `-ignore_crashes=1` keeps fuzzing for the whole budget while each
/// crashing input is still written as an artifact for triage. An allocation
/// above one CPU already runs that way (the adapter's own fork argv); one CPU
/// opts in here, and the flags are recorded in the run config, so a replay
/// reproduces them. Leak detection goes off with fork mode for the same
/// reason the adapter gives: fork children misreport the parent's heap.
pub(crate) fn continue_past_known_findings(config: &mut FuzzRunConfig) {
    if config.engine != EngineKind::LibFuzzer || config.max_cpus > 1 {
        return;
    }
    config.extra_args.extend(
        ["-fork=1", "-ignore_crashes=1", "-detect_leaks=0"]
            .into_iter()
            .map(str::to_owned),
    );
    if !config.env.iter().any(|(key, _)| key == "ASAN_OPTIONS") {
        config
            .env
            .push(("ASAN_OPTIONS".to_owned(), "detect_leaks=0".to_owned()));
    }
}

#[cfg(test)]
mod known_findings_continuation_tests {
    use hf_core::engine::{EngineKind, FuzzRunConfig};

    fn config(engine: EngineKind, max_cpus: u32) -> FuzzRunConfig {
        FuzzRunConfig {
            harness_id: uuid::Uuid::nil(),
            engine,
            duration: Some(std::time::Duration::from_secs(60)),
            max_mem_mb: 2048,
            max_cpus,
            seed_corpus: None,
            sanitizer: hf_core::target::Sanitizer::Address,
            env: Vec::new(),
            extra_args: vec!["-dict=/work/dict".to_owned()],
            seed: None,
            replay_of: None,
            input_manifest_sha256: None,
            input_timeout: None,
            resume: false,
            cmplog: false,
            stdin_input: false,
            fuzz_test: None,
        }
    }

    #[test]
    fn a_single_cpu_libfuzzer_campaign_continues_in_fork_mode() {
        let mut run = config(EngineKind::LibFuzzer, 1);
        super::continue_past_known_findings(&mut run);
        assert_eq!(
            run.extra_args,
            [
                "-dict=/work/dict",
                "-fork=1",
                "-ignore_crashes=1",
                "-detect_leaks=0"
            ]
        );
        assert_eq!(
            run.env,
            [("ASAN_OPTIONS".to_owned(), "detect_leaks=0".to_owned())]
        );
        let args = hf_engine::libfuzzer::build_run_args(&run, "/w/h", "/w/c", "/w/o").unwrap();
        assert!(args.contains(&"-ignore_crashes=1".to_owned()), "{args:?}");
    }

    #[test]
    fn other_engines_and_fork_allocations_are_left_alone() {
        for (engine, cpus) in [
            (EngineKind::LibFuzzer, 4),
            (EngineKind::AflPlusPlus, 1),
            (EngineKind::Honggfuzz, 1),
        ] {
            let mut run = config(engine, cpus);
            super::continue_past_known_findings(&mut run);
            assert_eq!(run.extra_args, ["-dict=/work/dict"], "{engine:?} x{cpus}");
            assert!(run.env.is_empty(), "{engine:?} x{cpus}");
        }
    }

    #[test]
    fn an_operator_asan_options_is_kept() {
        let mut run = config(EngineKind::LibFuzzer, 1);
        run.env
            .push(("ASAN_OPTIONS".to_owned(), "detect_leaks=1".to_owned()));
        super::continue_past_known_findings(&mut run);
        assert_eq!(
            run.env,
            [("ASAN_OPTIONS".to_owned(), "detect_leaks=1".to_owned())]
        );
    }
}

#[cfg(test)]
mod first_crash_stop_tests {
    use std::time::Duration;

    use hf_core::engine::EngineKind;

    const BUDGET: Option<Duration> = Some(Duration::from_secs(60));

    fn stopped(
        engine: EngineKind,
        max_cpus: u32,
        crashes: u64,
        completed: bool,
        elapsed: Duration,
    ) -> bool {
        super::stopped_at_first_crash(engine, max_cpus, BUDGET, crashes, completed, elapsed)
    }

    #[test]
    fn single_process_libfuzzer_ending_early_with_a_crash_is_flagged() {
        assert!(stopped(
            EngineKind::LibFuzzer,
            1,
            1,
            true,
            Duration::from_millis(400),
        ));
    }

    #[test]
    fn a_run_that_used_its_budget_or_kept_fuzzing_is_not_flagged() {
        let libfuzzer = EngineKind::LibFuzzer;
        let done = true;
        let early = Duration::from_secs(1);
        // Ran to the budget, within libFuzzer's whole-second resolution.
        assert!(!stopped(
            libfuzzer,
            1,
            1,
            done,
            Duration::from_millis(59_500)
        ));
        // Ended early without a crash: some other exit, not this one.
        assert!(!stopped(libfuzzer, 1, 0, done, early));
        // The operator stopped it.
        assert!(!stopped(libfuzzer, 1, 1, false, early));
        // Fork mode and the other engines continue past a crash.
        assert!(!stopped(libfuzzer, 2, 1, done, early));
        assert!(!stopped(EngineKind::AflPlusPlus, 1, 1, done, early));
        // No budget, nothing to end short of.
        assert!(!super::stopped_at_first_crash(
            libfuzzer, 1, None, 1, done, early
        ));
    }
}

/// The outcome of the auto-revert policy firing for a finished run: its harness
/// revision changed and coverage dropped past the threshold, so the previous
/// run's (last-good) harness was restored and recompiled.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AutoRevertOutcome {
    /// The id of the earlier run whose harness was (or would be) restored.
    pub reverted_to_run: String,
    /// The regressed run's harness revision (the one that was replaced).
    pub from_rev: String,
    /// The restored run's harness revision.
    pub to_rev: String,
    /// Peak edge coverage of the restored (previous) run.
    pub previous_edges: u64,
    /// Peak edge coverage of the regressed run.
    pub regressed_edges: u64,
    /// The percent coverage drop that triggered the revert.
    pub drop_pct: f64,
    /// `true` when the harness was actually restored and recompiled; `false`
    /// when the policy is in notify-only mode and only reported the regression.
    pub reverted: bool,
}

/// The resolved auto-revert policy for a project, plus whether a per-project
/// override is in effect (vs inheriting the global default).
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct EffectiveAutoRevert {
    /// Whether the policy is armed for this project.
    pub enabled: bool,
    /// The coverage-drop threshold (percent) that triggers a revert.
    pub threshold_pct: f64,
    /// Report the regression without restoring the harness.
    pub notify_only: bool,
    /// `true` when a per-project override applies; `false` when inheriting global.
    pub overridden: bool,
}

/// Whether an operation may, must, or must not use an LLM.
///
/// Kept in the service rather than in a CLI flag because it decides which
/// generator runs, which is business logic (Engineering Protocol 2.9). It exists because
/// picking the generator from whether a key happens to be exported is not a
/// decision anyone made: the model and the template produce materially
/// different harnesses, and a caller who wanted one should not silently receive
/// the other.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AiPolicy {
    /// Use the LLM when one is configured and reachable; fall back otherwise.
    #[default]
    Auto,
    /// The LLM must answer. No provider, or a failed call, is an error rather
    /// than a silent downgrade to a different generator.
    Require,
    /// Never call the LLM, even when one is configured -- for a reproducible
    /// run, an offline one, or a target the template already handles.
    Off,
}

/// Inputs for a syzkaller kernel-fuzzing campaign.
#[derive(Debug, Clone, Default)]
pub struct SyzkallerRunOpts {
    /// Project the campaign belongs to. Canonicalized and used as the run's
    /// `project_root`, so a kernel campaign appears in run history and reaches
    /// triage the same way a userspace run does.
    pub project: PathBuf,
    /// Target architecture (e.g. `"amd64"`); defaults to the host platform.
    pub arch: Option<String>,
    /// Campaign duration in seconds.
    pub duration_secs: u64,
    /// Path to a KCOV kernel image (bzImage). Required without `manager_cfg`;
    /// otherwise overrides the config's `vm.kernel` path.
    pub kernel_image: Option<String>,
    /// Path to a rootfs disk image. Required without `manager_cfg`; otherwise
    /// overrides the config's `image` path. The selected file is copied before
    /// qemu receives a writable view.
    pub disk_image: Option<String>,
    /// Optional SSH private key for the VM; overrides the config's `sshkey`.
    pub ssh_key: Option<String>,
    /// Path to an existing `syz-manager` config. The service parses and
    /// rewrites managed paths rather than mounting this file or its parent.
    pub manager_cfg: Option<String>,
    /// Number of fuzzing VMs (default 2); overrides a supplied config when set
    /// and is clamped to the service maximum of four.
    pub vm_count: Option<u32>,
}

/// The workspace target name for a kernel campaign.
///
/// A kernel campaign has no discovered symbol to key on, so the kernel image
/// names the target. Campaigns against one kernel then share a workspace and
/// their crashes group together, while a different kernel is a different
/// target -- which is what an operator comparing two kernels expects.
#[must_use]
pub fn syzkaller_target_label(opts: &SyzkallerRunOpts) -> String {
    let stem = opts
        .kernel_image
        .as_deref()
        .or(opts.manager_cfg.as_deref())
        .map(Path::new)
        .and_then(Path::file_stem)
        .and_then(|stem| stem.to_str())
        .unwrap_or("kernel");
    format!("kernel-{stem}")
}

/// The synthetic target id a kernel campaign's crashes are attributed to.
///
/// Derived rather than discovered: there is no `targets` row for a kernel, and
/// inventing a fresh id per run would scatter one kernel's crashes across every
/// campaign. Same construction as the deterministic crash id, so the value is
/// stable for a `(project, kernel)` pair.
#[must_use]
pub fn syzkaller_target_id(project: &Path, label: &str) -> uuid::Uuid {
    let name = format!("syzkaller|{}|{label}", project.to_string_lossy());
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes())
}

/// Result of a syzkaller campaign.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct SyzkallerSummary {
    pub edges: u64,
    /// Peak executions per second derived from syz-manager's cumulative
    /// counter between status lines; `None` before two status lines arrived.
    pub execs: Option<f64>,
    /// Programs syz-manager executed over the campaign (its cumulative
    /// `executed` counter).
    pub execs_total: u64,
    pub crashes: u64,
    pub exit_code: Option<i32>,
    /// Authoritative reason the sandbox stopped.
    pub termination: Option<hf_core::runtime::CommandTermination>,
    /// The persisted run, when a campaign actually launched. `None` when the
    /// call returned setup guidance instead of fuzzing, which is not a run and
    /// must not appear in history. Triage takes this id.
    pub run_id: Option<uuid::Uuid>,
    /// Canonical project the run was recorded against; empty when no campaign
    /// launched.
    pub project_root: PathBuf,
    /// Workspace target name the kernel evidence lives under; empty when no
    /// campaign launched.
    pub target: String,
}

/// Build the syzkaller manager argv without a shell interpolation boundary.
///
/// Keeping the staged config path as one argv element makes its bytes data
/// rather than executable syntax. The inner timeout ends the campaign at its
/// requested budget with a graceful `TERM`, then `--kill-after` force-kills a
/// syz-manager that ignores it -- both before the sandbox teardown backstop, so
/// a hung manager cannot trip the outer Docker deadline and discard the summary.
/// Fixed launch script for syz-manager. Every value arrives as a positional
/// parameter, never as script text: `$1` manager config, `$2` duration, `$3`
/// kill-after grace, `$4` staged SSH key, `$5` private key directory, `$6`
/// workdir, `$7` scratch.
///
/// On a Linux host the container's root user owns none of the staged files
/// and holds no capability to bypass their modes. syz-manager refuses a key
/// with group or other bits, so the script makes a private copy inside the
/// container. Output it writes is root-owned on the host; the closing
/// `chmod` lets the service, running as the host user, retain and remove it.
/// The manager's exit status (124 when the campaign timer ends it) is kept.
const SYZKALLER_LAUNCH_SCRIPT: &str = r#"umask 000
if [ -f "$4" ]; then
  mkdir -p -m 0700 "$5" && cp "$4" "$5/id_rsa" && chmod 0600 "$5/id_rsa" || exit 125
fi
timeout --signal=TERM --kill-after="$3" "$2" syz-manager -config="$1"
status=$?
chmod -R a+rwX "$6" "$7" 2>/dev/null
exit "$status""#;

fn syzkaller_manager_command(
    manager_cfg: &str,
    duration_secs: u64,
    kill_after_secs: u64,
) -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        SYZKALLER_LAUNCH_SCRIPT.to_owned(),
        "sh".to_owned(),
        manager_cfg.to_owned(),
        duration_secs.to_string(),
        kill_after_secs.to_string(),
        crate::syzkaller::CONTAINER_STAGED_SSH_KEY.to_owned(),
        crate::syzkaller::CONTAINER_SSH_KEY_DIR.to_owned(),
        crate::syzkaller::CONTAINER_WORKDIR.to_owned(),
        crate::syzkaller::CONTAINER_SCRATCH.to_owned(),
    ]
}

// ---------------------------------------------------------------------------
// LLM provider bridge: wraps a ProviderPool as a single LlmProvider
// ---------------------------------------------------------------------------

struct LlmProviderBridge {
    pool: Arc<dyn ProviderPool>,
    meta: hf_core::provider::ProviderMetadata,
    /// When set, each completion is recorded as a cost/trace diagnostic under
    /// the given operation label.
    diag: Option<(Arc<crate::diagnostics::DiagnosticsRecorder>, String)>,
    /// Task-tiered routing: soft-preferred provider tags derived from the task
    /// label. Empty (no preference) unless a task tier is set.
    route: hf_core::provider::RouteRequest,
}

/// Map a task label to soft-preferred provider tags so, in a tagged deployment,
/// authoring/triage work routes to a `reasoning`-tagged model and mechanical
/// work to a `fast` one. Untagged deployments are unaffected (the preference is
/// soft -- see [`hf_core::provider::RouteRequest::preferred_tags`]).
fn preferred_tags_for_task(task: &str) -> Vec<String> {
    let task = task.to_ascii_lowercase();
    if task.contains("harness")
        || task.contains("refine")
        || task.contains("triage")
        || task.contains("report")
        || task.contains("chat")
    {
        vec!["reasoning".to_owned()]
    } else if task.contains("seed") || task.contains("rank") {
        vec!["fast".to_owned()]
    } else {
        Vec::new()
    }
}

impl LlmProviderBridge {
    fn new(pool: Arc<dyn ProviderPool>) -> Self {
        use hf_core::provider::{
            ProviderCapability, ProviderMetadata, ProviderType, ToolCallingMode,
        };
        let meta = ProviderMetadata {
            id: hf_core::types::ProviderId::from_string("pool-bridge"),
            provider_type: ProviderType::Custom,
            model: String::new(),
            tags: Vec::new(),
            capabilities: vec![ProviderCapability::Text],
            max_concurrency: 1,
            context_window: 128_000,
            cost_per_1k_input: 0.0,
            cost_per_1k_output: 0.0,
            tool_calling_mode: ToolCallingMode::PromptBased,
        };
        Self {
            pool,
            meta,
            diag: None,
            route: hf_core::provider::RouteRequest::default(),
        }
    }

    /// Record completions through this bridge as diagnostics under `op`, and
    /// derive task-tiered routing from the same label.
    fn with_diagnostics(
        mut self,
        recorder: Arc<crate::diagnostics::DiagnosticsRecorder>,
        op: &str,
    ) -> Self {
        self.route = hf_core::provider::RouteRequest::preferring_tags(preferred_tags_for_task(op));
        self.diag = Some((recorder, op.to_owned()));
        self
    }
}

#[async_trait::async_trait]
impl hf_core::provider::LlmProvider for LlmProviderBridge {
    async fn chat_completion(
        &self,
        request: &hf_core::provider::ChatRequest,
    ) -> Result<hf_core::provider::ChatResponse, hf_core::provider::ProviderError> {
        let response = self.pool.chat_completion(request, &self.route).await?;
        if let Some((recorder, op)) = &self.diag {
            recorder.record(op, &response.model, &response.usage).await;
        }
        Ok(response)
    }

    async fn chat_completion_stream(
        &self,
        request: &hf_core::provider::ChatRequest,
    ) -> Result<hf_core::provider::ChatStreamResponse, hf_core::provider::ProviderError> {
        self.pool.chat_completion_stream(request, &self.route).await
    }

    fn metadata(&self) -> &hf_core::provider::ProviderMetadata {
        &self.meta
    }
}

// ---------------------------------------------------------------------------
// Heuristic harness draft (no-LLM fallback)
// ---------------------------------------------------------------------------

/// Generate a heuristic harness draft when no LLM provider is configured.
///
/// `persistent` selects the AFL++ persistent-mode flavor (the CLI's
/// `--persistent`): the draft owns `main` and the forkserver loop around the
/// same signature-driven target call, and records the driver-less build
/// command. The flavor is AFL++ + C/C++ only; anything else fails loud.
fn heuristic_draft(
    candidate: &TargetCandidate,
    engine: EngineKind,
    sanitizer: hf_core::target::Sanitizer,
    persistent: bool,
) -> Result<HarnessDraft, ClassifiedError> {
    if shipped_harness::is_native(candidate) {
        return shipped_harness::draft(candidate, engine, sanitizer);
    }
    if candidate.language == TargetLanguage::Go {
        return go_template_draft(candidate, engine, sanitizer, persistent);
    }
    if candidate.language == TargetLanguage::Python {
        return python_template_draft(candidate, engine, sanitizer, persistent);
    }
    if candidate.language == TargetLanguage::Java {
        return java_template_draft(candidate, engine, sanitizer, persistent);
    }
    if candidate.language == TargetLanguage::JavaScript {
        return javascript_template_draft(candidate, engine, sanitizer, persistent);
    }
    if candidate.language == TargetLanguage::Rust {
        return Err(ClassifiedError::Validation(format!(
            "'{}' is a Rust target and has no model-free harness template: the cargo-fuzz \
             target needs a model-drafted harness, so configure an LLM provider",
            candidate.symbol
        )));
    }
    let includes = generate_includes(candidate);
    let forward_decl = generate_forward_decl(&candidate.symbol, candidate.signature.as_deref());
    let (support, mut body) = generate_harness_parts(
        &candidate.symbol,
        candidate.signature.as_deref(),
        Some(&candidate.project_root),
    );
    let forward_decl = if support.is_empty() {
        forward_decl
    } else {
        format!("{forward_decl}\n{}", support.trim_end())
    };
    if let Some(release) = template_release::release_for(candidate) {
        body = template_release::keep_and_release(&body, &candidate.symbol, &release);
    }
    if persistent {
        hf_harness::persistent::require_persistent_support(engine, candidate.language)?;
        let location = format!(
            "{}:{}",
            candidate.location.file.display(),
            candidate.location.line
        );
        let source = hf_harness::persistent::render_harness_source(
            &hf_harness::persistent::PersistentHarnessParts {
                symbol: &candidate.symbol,
                location: &location,
                signature: candidate.signature.as_deref(),
                includes: &includes,
                forward_decl: &forward_decl,
                body: &body,
            },
        );
        // The recorded build command must match the compile that follows:
        // the persistent source owns `main`, so no libFuzzer driver links.
        let build_cmd = hf_harness::build_command_for_source(
            engine,
            candidate.language,
            &harness_binary_name(&candidate.symbol),
            sanitizer,
            &source,
        )?;
        return Ok(HarnessDraft {
            target_id: candidate.id,
            engine,
            source,
            rationale: String::new(),
            build_cmd,
            generator: hf_core::harness::DraftGenerator::Heuristic,
        });
    }
    // libFuzzer's `main` has C linkage, so a C++ harness must not let the
    // entry point be name-mangled: without this every C++ target fails to link
    // with `undefined reference to LLVMFuzzerTestOneInput`, whatever its
    // signature.
    let linkage = if candidate.language == TargetLanguage::Cpp {
        "extern \"C\" "
    } else {
        ""
    };
    let source = format!(
        r"// Auto-generated harness for {symbol}
// Engine: {engine}
// Target: {file}:{line}
#include <stdint.h>
#include <stddef.h>
{includes}
{forward_decl}

{linkage}int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{
    // Target signature: {sig}
{body}
    return 0;
}}
",
        symbol = candidate.symbol,
        engine = engine_label(engine),
        file = candidate.location.file.display(),
        line = candidate.location.line,
        includes = includes,
        forward_decl = forward_decl,
        sig = candidate.signature.as_deref().unwrap_or("(unknown)"),
        body = body,
        linkage = linkage,
    );
    Ok(HarnessDraft {
        target_id: candidate.id,
        engine,
        source,
        rationale: String::new(),
        build_cmd: hf_harness::build_command(
            engine,
            candidate.language,
            &harness_binary_name(&candidate.symbol),
            sanitizer,
        )?,
        generator: hf_core::harness::DraftGenerator::Heuristic,
    })
}

/// The Go harness draft, generated without a model call: the
/// signature-driven fuzz test for a function of the supported target class,
/// whose package clause is read from the function's own file inside the
/// project, or the marker that runs a fuzz test the project ships, which
/// records the digest of that test file's exact text.
fn go_template_draft(
    candidate: &TargetCandidate,
    engine: EngineKind,
    sanitizer: hf_core::target::Sanitizer,
    persistent: bool,
) -> Result<HarnessDraft, ClassifiedError> {
    if persistent {
        hf_harness::persistent::require_persistent_support(engine, candidate.language)?;
    }
    let target_source = if shipped_harness::is_shipped(candidate) {
        shipped_harness::read_source(candidate)?
    } else {
        target_source::target_file_text(candidate).ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "could not read {} inside the project to draft a Go harness",
                candidate.relative_file()
            ))
        })?
    };
    let source = hf_harness::go_native::template(candidate, &target_source)?;
    let build_cmd = hf_harness::build_command_for_source(
        engine,
        candidate.language,
        &harness_binary_name(&candidate.symbol),
        sanitizer,
        &source,
    )?;
    Ok(HarnessDraft {
        target_id: candidate.id,
        engine,
        source,
        rationale: String::new(),
        build_cmd,
        generator: hf_core::harness::DraftGenerator::Heuristic,
    })
}

/// The Python harness draft: the fixed Atheris script for the supported
/// target class, generated from the candidate alone without a model call.
fn python_template_draft(
    candidate: &TargetCandidate,
    engine: EngineKind,
    sanitizer: hf_core::target::Sanitizer,
    persistent: bool,
) -> Result<HarnessDraft, ClassifiedError> {
    if persistent {
        hf_harness::persistent::require_persistent_support(engine, candidate.language)?;
    }
    // The module's own exception classes are its deliberate rejections of an
    // input; an unreadable module leaves every exception a finding.
    // The sibling modules it star-imports put their error classes in the
    // target module's namespace (PyYAML's `from .error import *`).
    let module_source = target_source::target_file_text(candidate).map(|text| {
        let mut combined = text.clone();
        for name in hf_harness::python_atheris::star_imported_modules(&text) {
            if let Some(sibling) = target_source::sibling_module_text(candidate, &name) {
                combined.push('\n');
                combined.push_str(&sibling);
            }
        }
        combined
    });
    let source =
        hf_harness::python_atheris::template_with_module(candidate, module_source.as_deref())?;
    let build_cmd = hf_harness::build_command_for_source(
        engine,
        candidate.language,
        &harness_binary_name(&candidate.symbol),
        sanitizer,
        &source,
    )?;
    Ok(HarnessDraft {
        target_id: candidate.id,
        engine,
        source,
        rationale: String::new(),
        build_cmd,
        generator: hf_core::harness::DraftGenerator::Heuristic,
    })
}

/// The JavaScript harness draft: the fixed Jazzer.js module for the supported
/// target class, generated without a model call. The parameter types are
/// read from the documentation in the target's own file inside the project.
fn javascript_template_draft(
    candidate: &TargetCandidate,
    engine: EngineKind,
    sanitizer: hf_core::target::Sanitizer,
    persistent: bool,
) -> Result<HarnessDraft, ClassifiedError> {
    if persistent {
        hf_harness::persistent::require_persistent_support(engine, candidate.language)?;
    }
    let manifest = hf_harness::js_jazzer::MANIFEST_FILE;
    if !is_regular_file(&candidate.project_root.join(manifest)) {
        return Err(ClassifiedError::Validation(format!(
            "the project root has no {manifest}; a JavaScript project is staged from the \
             directory that holds it, so select that directory as the project (a project \
             without one needs a {manifest} naming it)"
        )));
    }
    let target_source = target_source::target_file_text(candidate).ok_or_else(|| {
        ClassifiedError::Validation(format!(
            "could not read {} inside the project to draft a JavaScript harness",
            candidate.relative_file()
        ))
    })?;
    let manifest_text =
        harness_workspace::read_manifest_text(&candidate.project_root.join(manifest));
    if shipped_harness::is_shipped(candidate) {
        let text = manifest_text.as_ref().map_err(|error| {
            ClassifiedError::Validation(format!("could not read {manifest}: {error}"))
        })?;
        hf_harness::js_jazzer::require_plain_start(text)?;
    }
    // A manifest that cannot be read names no package to instrument, as
    // staging takes it to declare none; the harness then keeps Jazzer.js's
    // default of instrumenting the project's own code only.
    let manifest_text = manifest_text.unwrap_or_default();
    let source =
        hf_harness::js_jazzer::template_with_manifest(candidate, &target_source, &manifest_text)?;
    let build_cmd = hf_harness::build_command_for_source(
        engine,
        candidate.language,
        &harness_binary_name(&candidate.symbol),
        sanitizer,
        &source,
    )?;
    Ok(HarnessDraft {
        target_id: candidate.id,
        engine,
        source,
        rationale: String::new(),
        build_cmd,
        generator: hf_core::harness::DraftGenerator::Heuristic,
    })
}

/// The Java harness draft: the fixed Jazzer class for the supported target
/// class, generated without a model call. The package clause is read from
/// the target's own file inside the project.
fn java_template_draft(
    candidate: &TargetCandidate,
    engine: EngineKind,
    sanitizer: hf_core::target::Sanitizer,
    persistent: bool,
) -> Result<HarnessDraft, ClassifiedError> {
    if persistent {
        hf_harness::persistent::require_persistent_support(engine, candidate.language)?;
    }
    let target_source = target_source::target_file_text(candidate).ok_or_else(|| {
        ClassifiedError::Validation(format!(
            "could not read {} inside the project to draft a Java harness",
            candidate.relative_file()
        ))
    })?;
    let source = hf_harness::jvm_jazzer::template(candidate, &target_source)?;
    let build_cmd = hf_harness::build_command_for_source(
        engine,
        candidate.language,
        &harness_binary_name(&candidate.symbol),
        sanitizer,
        &source,
    )?;
    Ok(HarnessDraft {
        target_id: candidate.id,
        engine,
        source,
        rationale: String::new(),
        build_cmd,
        generator: hf_core::harness::DraftGenerator::Heuristic,
    })
}

fn engine_label(engine: EngineKind) -> &'static str {
    match engine {
        EngineKind::LibFuzzer => "libFuzzer",
        EngineKind::AflPlusPlus => "AFL++",
        EngineKind::Honggfuzz => "honggfuzz",
        EngineKind::Syzkaller => "syzkaller",
        EngineKind::GoNative => "Go native fuzzing",
        EngineKind::Atheris => "Atheris",
        EngineKind::Jazzer => "Jazzer",
        EngineKind::JazzerJs => "Jazzer.js",
    }
}

/// Build the `#include` line for a target's header.
fn generate_includes(candidate: &TargetCandidate) -> String {
    header_include_for(&candidate.location.file)
}

/// The `#include` line for a target's own header, when the target has one.
///
/// Emitted only if the header actually exists beside the source. Guessing
/// `<stem>.h` unconditionally made the harness fail to compile with
/// `fatal error: 'frame.h' file not found` for every target whose declarations
/// do not live in a same-named header -- a single-file `.cc`, a header named
/// after the module rather than the file, a project using one aggregate header.
///
/// Nothing is lost when it is absent: [`generate_forward_decl`] already
/// declares the target, which is why it exists.
fn header_include_for(source: &std::path::Path) -> String {
    let Some(stem) = source.file_stem().and_then(|s| s.to_str()) else {
        return String::new();
    };
    for extension in ["h", "hpp", "hh", "hxx"] {
        let header = source.with_file_name(format!("{stem}.{extension}"));
        if header.is_file() {
            return format!("#include \"{stem}.{extension}\"");
        }
    }
    String::new()
}

/// Build a forward declaration for the target function so the harness
/// compiles even when the header does not export the symbol.
///
/// Uses the signature captured by the scanner (the declarator portion of the
/// function definition).  We prepend the return type that the scanner strips
/// out (best-effort: assume `int` when unknown) and terminate with `;`.
fn generate_forward_decl(symbol: &str, signature: Option<&str>) -> String {
    let Some(sig) = signature else {
        return format!("int {symbol}();");
    };
    // The scanner stores the declarator, e.g. "parse_value_inner(const char
    // *buf, size_t len, value_t *out, int *err)".  Use it verbatim and append
    // `;` to form a prototype.  When the return type is not visible we
    // declare it as `int` (C default) so the compiler has a prototype.
    let trimmed = sig.trim();
    if trimmed.is_empty() {
        return format!("int {symbol}();");
    }
    // The declarator has no return type when the text before its parameter
    // list is just the symbol.
    let has_return_type = trimmed
        .split_once('(')
        .is_none_or(|(head, _)| head.trim() != symbol);
    if has_return_type {
        format!("{};", without_leading_attribute_macros(trimmed, symbol))
    } else {
        format!("int {trimmed};")
    }
}

/// `declaration` without the capitalised attribute macros ahead of its return
/// type (lz4's `LZ4_FORCE_O2 int LZ4_decompress_safe(...)`): such a macro is
/// defined in the source file, not the header, and is unknown to the harness.
/// A capitalised word that is the whole return type (`BOOL parse(...)`) is a
/// type and stays.
fn without_leading_attribute_macros<'a>(declaration: &'a str, symbol: &str) -> &'a str {
    let Some(at) = declaration
        .find(&format!("{symbol}("))
        .or_else(|| declaration.find(&format!("{symbol} (")))
    else {
        return declaration;
    };
    let mut rest = declaration;
    loop {
        let prefix = &rest[..rest.len() - (declaration.len() - at)];
        let words: Vec<&str> = prefix.split_whitespace().collect();
        let Some(first) = words.first() else {
            return rest;
        };
        let macro_like = first.chars().any(|c| c.is_ascii_uppercase())
            && first
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_');
        if words.len() < 2 || !macro_like {
            return rest;
        }
        rest = rest.trim_start()[first.len()..].trim_start();
    }
}

/// Build the body of `LLVMFuzzerTestOneInput` for a target.
/// The declared pointer type of a parameter, for casting the fuzzer buffer to
/// it: `const uint8_t *data` -> `const uint8_t *`.
///
/// Recovers the type by dropping the parameter name, so the cast follows the
/// target rather than a guess. Falls back to `const char *` only when nothing
/// resembling a type survives, which is the same guess the caller's `fallback`
/// makes when the signature cannot be read at all.
fn pointer_cast_type(param: &str) -> String {
    let Some(star) = param.rfind('*') else {
        return "const char *".to_owned();
    };
    let base = param[..star].trim();
    if base.is_empty() {
        return "const char *".to_owned();
    }
    // Everything after the last `*` is the parameter name (or nothing, for an
    // unnamed parameter); the type is what precedes it.
    format!("{base} *")
}

/// Bytes of each output buffer the template allocates, and the capacity it
/// passes for it.
const OUTPUT_CAPACITY: usize = 65_536;

/// What the template passes for one parameter.
enum TemplateParam {
    /// The fuzzer input, cast to the parameter's type.
    Input,
    /// A NUL-terminated copy of the input, for a C string with no length.
    Text,
    /// The input's length.
    InputLength,
    /// A zeroed heap buffer of [`OUTPUT_CAPACITY`] bytes of this element type.
    Output(String),
    /// The capacity of the output buffer before it.
    OutputCapacity,
    Null,
    /// A zeroed local of this type, passed by address.
    Local(String),
    Callback(template_params::CallbackStub),
}

/// Which buffer a length parameter's name says it measures.
enum LengthOf {
    Input,
    Output,
}

/// The buffer `param`'s name refers to, by the words it is made of
/// (`dstCapacity`, `max_out`, `outlen` -> output; `srcSize`, `inlen`,
/// `compressedSize` -> input).
fn length_hint(param: &str) -> Option<LengthOf> {
    let name = param.split_whitespace().last()?;
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let mut words: Vec<String> = Vec::new();
    let mut current = String::new();
    for c in name.chars() {
        if c == '_' || (c.is_ascii_uppercase() && !current.is_empty()) {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            if c == '_' {
                continue;
            }
        }
        current.push(c.to_ascii_lowercase());
    }
    if !current.is_empty() {
        words.push(current);
    }
    let starts = |prefixes: &[&str]| {
        words
            .iter()
            .any(|word| prefixes.iter().any(|prefix| word.starts_with(prefix)))
    };
    if starts(&["out", "dst", "dest", "cap", "max", "avail"]) {
        Some(LengthOf::Output)
    } else if starts(&["in", "src", "source", "data", "compressed"]) {
        Some(LengthOf::Input)
    } else {
        None
    }
}

/// The role of each parameter: the input is the first `const` byte pointer
/// (or the first byte pointer, when none is `const`), other writable byte
/// pointers are output buffers, and each integer is the length of the
/// earliest buffer before it that has none yet -- `size` for the input, the
/// allocated capacity for an output -- or `size` when no buffer precedes it.
fn parameter_roles(params: &[&str], project_root: Option<&Path>) -> Vec<TemplateParam> {
    let tokens = |param: &str| -> Vec<String> {
        param
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|token| !token.is_empty())
            .map(str::to_owned)
            .collect()
    };
    let is_const = |param: &str| tokens(param).iter().any(|token| token == "const");
    let byte_pointer = |param: &str| {
        param.matches('*').count() == 1
            && tokens(param)
                .iter()
                .any(|token| token == "char" || token == "void" || token.starts_with("uint8"))
    };
    let base_of = |param: &str| -> String {
        param[..param.find('*').unwrap_or(param.len())]
            .trim()
            .trim_start_matches("const ")
            .trim()
            .to_owned()
    };
    let input = params
        .iter()
        .position(|param| byte_pointer(param) && is_const(param))
        .or_else(|| params.iter().position(|param| byte_pointer(param)));
    let mut roles = Vec::with_capacity(params.len());
    // Buffers still waiting for a length, earliest first.
    let mut awaiting_length: std::collections::VecDeque<bool> = std::collections::VecDeque::new();
    let mut input_sized = false;
    let mut output_seen = false;
    for (i, param) in params.iter().enumerate() {
        let base = base_of(param);
        let role = if Some(i) == input {
            awaiting_length.push_back(true);
            TemplateParam::Input
        } else if param.contains('*') && base == "void" {
            TemplateParam::Null
        } else if byte_pointer(param) && !is_const(param) {
            awaiting_length.push_back(false);
            output_seen = true;
            TemplateParam::Output(base)
        } else if param.contains('*') {
            TemplateParam::Local(if base.is_empty() {
                "char".to_owned()
            } else {
                base
            })
        } else if let Some(stub) = project_root.and_then(|root| {
            template_params::callback_stub(root, &template_params::param_type(param))
        }) {
            TemplateParam::Callback(stub)
        } else {
            // The name settles a length the order cannot: lz4's
            // `(src, dst, srcSize, dstCapacity)` and `(text, out, outlen)`
            // put the lengths in different orders.
            let hint = length_hint(param);
            let pick = match hint {
                Some(LengthOf::Output) => awaiting_length.iter().position(|is_input| !is_input),
                Some(LengthOf::Input) => awaiting_length.iter().position(|is_input| *is_input),
                None => None,
            }
            .or(if awaiting_length.is_empty() {
                None
            } else {
                Some(0)
            });
            match pick.and_then(|at| awaiting_length.remove(at)) {
                Some(false) => TemplateParam::OutputCapacity,
                Some(true) => {
                    input_sized = true;
                    TemplateParam::InputLength
                }
                // A second length named for the output (lz4's
                // `targetOutputSize, dstCapacity`) is bounded by the same
                // buffer, never by the input size.
                None if output_seen && matches!(hint, Some(LengthOf::Output)) => {
                    TemplateParam::OutputCapacity
                }
                None => TemplateParam::InputLength,
            }
        };
        roles.push(role);
    }
    if let Some(input) = input {
        if !input_sized && template_params::is_c_string(params[input]) {
            roles[input] = TemplateParam::Text;
        }
    }
    roles
}

#[cfg(test)]
fn generate_harness_body(symbol: &str, signature: Option<&str>) -> String {
    generate_harness_parts(symbol, signature, None).1
}

/// The template's call to `symbol` and the code it needs ahead of the entry
/// point: `(support, body)`.
///
/// Arguments follow the signature: the first byte-like pointer gets the input
/// (as a NUL-terminated copy when it is a `char` string with no length after
/// it, so the target never reads past the buffer), further `void` pointers get
/// `NULL`, other pointers a zeroed local, a callback typedef the project
/// declares a stub that returns "continue", and integers the input size.
/// `project_root` is where callback typedefs are looked up.
fn generate_harness_parts(
    symbol: &str,
    signature: Option<&str>,
    project_root: Option<&Path>,
) -> (String, String) {
    let fallback = (
        String::new(),
        format!("    {symbol}((const char *)data, size);"),
    );
    let Some(sig) = signature else {
        return fallback;
    };
    let (Some(open), Some(close)) = (sig.find('('), sig.rfind(')')) else {
        return fallback;
    };
    // Guard against a malformed declarator where the first `(` is at or after the
    // last `)` (e.g. an oddly-parsed `foo)(...` signature): `open + 1 > close`
    // would make the slice below panic on a start-past-end range.
    if open >= close {
        return fallback;
    }
    let params_str = &sig[open + 1..close];
    let params: Vec<&str> = params_str
        .split(',')
        .map(str::trim)
        .filter(|p| !p.is_empty() && *p != "void")
        .collect();
    if params.is_empty() {
        return fallback;
    }

    let roles = parameter_roles(&params, project_root);
    let mut support = String::new();
    let mut prologue = String::new();
    let mut frees: Vec<String> = Vec::new();
    let mut decls: Vec<String> = Vec::new();
    let mut args: Vec<String> = Vec::new();
    for (i, role) in roles.into_iter().enumerate() {
        match role {
            TemplateParam::Text => {
                // A C string with no length is read up to its NUL.
                let _ = writeln!(support, "#include <stdlib.h>\n#include <string.h>");
                prologue.push_str(
                    "    char *_text = (char *)malloc(size + 1);\n    if (_text == NULL) {\n        return 0;\n    }\n    memcpy(_text, data, size);\n    _text[size] = '\\0';\n",
                );
                frees.push("_text".to_owned());
                args.push("_text".to_owned());
            }
            // Cast to the parameter's own declared type. Hardcoding
            // `const char *` here is an incompatible-pointer warning in C (it
            // still links, which is why it went unnoticed) and a hard error in
            // C++, where harnesses build with `clang++` -- so a C++ target
            // taking `const uint8_t *`, the commonest fuzzing signature there
            // is, would not compile on this no-LLM path.
            TemplateParam::Input => args.push(format!("({})data", pointer_cast_type(params[i]))),
            TemplateParam::Output(base) => {
                if !support.contains("#include <stdlib.h>") {
                    let _ = writeln!(support, "#include <stdlib.h>");
                }
                let name = format!("_out{i}");
                let _ = write!(
                    prologue,
                    "    {base} *{name} = ({base} *)calloc({OUTPUT_CAPACITY}, 1);\n    if ({name} == NULL) {{\n"
                );
                for earlier in frees.iter().rev() {
                    let _ = writeln!(prologue, "        free({earlier});");
                }
                prologue.push_str("        return 0;\n    }\n");
                frees.push(name.clone());
                args.push(name);
            }
            TemplateParam::Null => args.push("NULL".to_owned()),
            TemplateParam::Local(base) => {
                decls.push(format!("    {base} _arg{i} = {{0}};"));
                args.push(format!("&_arg{i}"));
            }
            TemplateParam::Callback(stub) => {
                let _ = writeln!(support, "{}", stub.definition);
                args.push(stub.name);
            }
            TemplateParam::InputLength => args.push("size".to_owned()),
            TemplateParam::OutputCapacity => args.push(OUTPUT_CAPACITY.to_string()),
        }
    }
    let mut epilogue = String::new();
    for name in frees.iter().rev() {
        let _ = write!(epilogue, "\n    free({name});");
    }

    let mut body = prologue;
    for d in &decls {
        body.push_str(d);
        body.push('\n');
    }
    let _ = write!(body, "    {symbol}({});{epilogue}", args.join(", "));
    (support, body)
}

#[cfg(test)]
mod heuristic_harness_tests {
    use super::generate_harness_body;

    /// The buffer is cast to the parameter's own type, not to one hardcoded
    /// type.
    ///
    /// `const uint8_t *` is the commonest fuzzing signature there is. Casting
    /// it to `const char *` is an incompatible-pointer warning in C -- which is
    /// why this went unnoticed, since it still links -- and a hard compile
    /// error in C++, where harnesses build with `clang++`. That made every C++
    /// target with a byte-buffer parameter fail to build on the no-LLM path.
    #[test]
    fn the_buffer_cast_matches_the_declared_parameter_type() {
        for (signature, expected) in [
            (
                "parse_frame(const uint8_t *data, size_t len)",
                "parse_frame((const uint8_t *)data, size);",
            ),
            (
                "parse_text(const char *buf, size_t len)",
                "parse_text((const char *)data, size);",
            ),
            (
                "parse_blob(void *p, size_t len)",
                "parse_blob((void *)data, size);",
            ),
            (
                "parse_u(unsigned char *b, size_t n)",
                "parse_u((unsigned char *)data, size);",
            ),
        ] {
            let symbol = signature.split('(').next().unwrap();
            let body = generate_harness_body(symbol, Some(signature));
            assert!(
                body.contains(expected),
                "for {signature}\n  expected: {expected}\n  got: {body}"
            );
        }
    }

    /// A C++ harness gives its entry point C linkage.
    ///
    /// libFuzzer's `main` has C linkage, so without `extern "C"` the mangled
    /// `LLVMFuzzerTestOneInput` is invisible to it and every C++ target fails
    /// to link, whatever its signature.
    #[test]
    fn a_cpp_harness_entry_point_is_not_name_mangled() {
        let cpp = super::heuristic_draft(
            &candidate(hf_core::target::TargetLanguage::Cpp),
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::Sanitizer::Address,
            false,
        )
        .unwrap();
        assert!(
            cpp.source
                .contains("extern \"C\" int LLVMFuzzerTestOneInput"),
            "C++ entry point must have C linkage: {}",
            cpp.source
        );

        let c = super::heuristic_draft(
            &candidate(hf_core::target::TargetLanguage::C),
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::Sanitizer::Address,
            false,
        )
        .unwrap();
        assert!(
            c.source.contains("int LLVMFuzzerTestOneInput") && !c.source.contains("extern \"C\""),
            "a C harness needs no linkage specifier: {}",
            c.source
        );
    }

    fn candidate(language: hf_core::target::TargetLanguage) -> hf_core::target::TargetCandidate {
        hf_core::target::TargetCandidate {
            id: uuid::Uuid::new_v4(),
            project_root: std::path::PathBuf::from("/p"),
            language,
            symbol: "parse_frame".to_owned(),
            kind: hf_core::target::TargetKind::Parser,
            location: hf_core::target::SourceLocation {
                file: std::path::PathBuf::from("/p/frame.cc"),
                line: 1,
                col: 1,
                end_line: Some(5),
                end_col: Some(2),
            },
            signature: Some("parse_frame(const uint8_t *data, size_t len)".to_owned()),
            input_surface: hf_core::target::InputSurface::Bytes,
            complexity: 1,
            fit_score: 0.9,
            sanitizers: vec![hf_core::target::Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 1,
        }
    }

    /// A header is included only when it exists.
    ///
    /// Guessing `<stem>.h` from the source filename made the harness fail with
    /// `fatal error: '<stem>.h' file not found` for any target whose
    /// declarations are not in a same-named header. The forward declaration
    /// already declares the target, so an absent header costs nothing.
    /// lz4: `LZ4_decompress_safe(const char* src, char* dst, int
    /// compressedSize, int dstCapacity)`. The template passed a one-byte
    /// local as `dst` and the input size as its capacity, so any input that
    /// decompressed to two bytes was a false overflow.
    #[test]
    fn an_output_buffer_gets_real_storage_and_its_own_capacity() {
        let body = generate_harness_body(
            "LZ4_decompress_safe",
            Some("int LZ4_decompress_safe(const char* source, char* dest, int compressedSize, int maxDecompressedSize)"),
        );
        assert!(
            body.contains("char *_out1 = (char *)calloc(65536, 1);"),
            "{body}"
        );
        assert!(
            body.contains("LZ4_decompress_safe((const char *)data, _out1, size, 65536);"),
            "{body}"
        );
        assert!(body.contains("free(_out1);"), "{body}");
        assert!(!body.contains("_text"), "{body}");
    }

    #[test]
    fn a_length_named_for_the_output_is_its_capacity() {
        let body = generate_harness_body(
            "escape",
            Some("int escape(const char *text, char *out, size_t outlen)"),
        );
        assert!(body.contains("escape(_text, _out1, 65536);"), "{body}");
        assert!(body.contains("free(_out1);\n    free(_text);"), "{body}");
    }

    #[test]
    fn a_second_length_of_the_output_is_its_capacity_too() {
        // lz4: `LZ4_decompress_safe_partial(src, dst, compressedSize,
        // targetOutputSize, dstCapacity)`. `targetOutputSize` took the
        // output's capacity and left `dstCapacity` the input size, which
        // overflows the 64 KiB buffer as soon as an input is larger.
        let body = generate_harness_body(
            "LZ4_decompress_safe_partial",
            Some("int LZ4_decompress_safe_partial(const char* src, char* dst, int compressedSize, int targetOutputSize, int dstCapacity)"),
        );
        assert!(
            body.contains(
                "LZ4_decompress_safe_partial((const char *)data, _out1, size, 65536, 65536);"
            ),
            "{body}"
        );
    }

    #[test]
    fn each_length_follows_its_own_buffer() {
        let body = generate_harness_body(
            "encode",
            Some("size_t encode(unsigned char *out, size_t outlen, const unsigned char *in, size_t inlen)"),
        );
        assert!(
            body.contains("encode(_out0, 65536, (const unsigned char *)data, size);"),
            "{body}"
        );
    }

    #[test]
    fn a_leading_attribute_macro_is_not_part_of_the_forward_declaration() {
        assert_eq!(
            super::generate_forward_decl(
                "LZ4_decompress_safe",
                Some("LZ4_FORCE_O2 int LZ4_decompress_safe(const char* source, char* dest, int a, int b)")
            ),
            "int LZ4_decompress_safe(const char* source, char* dest, int a, int b);"
        );
        // A one-word return type in capitals is a type, not an attribute.
        assert_eq!(
            super::generate_forward_decl("parse", Some("BOOL parse(const char *s)")),
            "BOOL parse(const char *s);"
        );
    }

    #[test]
    fn a_rust_target_has_no_model_free_draft() {
        let error = super::heuristic_draft(
            &candidate(hf_core::target::TargetLanguage::Rust),
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::Sanitizer::Address,
            false,
        )
        .unwrap_err();
        assert!(error.to_string().contains("Rust"), "{error}");
    }

    #[test]
    fn a_return_type_that_starts_with_the_symbol_name_is_kept() {
        assert_eq!(
            super::generate_forward_decl("decode", Some("decode_status decode(const char *s)")),
            "decode_status decode(const char *s);"
        );
        assert_eq!(
            super::generate_forward_decl("decode", Some("decode(const char *s)")),
            "int decode(const char *s);"
        );
    }

    #[test]
    fn parameter_roles_match_type_tokens_not_name_substrings() {
        use super::TemplateParam;
        let roles = super::parameter_roles(&["struct node *character_count"], None);
        assert!(
            !matches!(roles[0], TemplateParam::Input | TemplateParam::Text),
            "a pointer named character_count is not a byte buffer"
        );
        let roles = super::parameter_roles(&["char *first", "char *constraint"], None);
        assert!(
            matches!(roles[0], TemplateParam::Input | TemplateParam::Text),
            "no parameter is const, so the first byte pointer is the input"
        );
        assert!(
            !matches!(roles[1], TemplateParam::Input | TemplateParam::Text),
            "a parameter named constraint is not const"
        );
    }

    #[test]
    fn a_header_is_included_only_when_it_exists() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("frame.cc");
        std::fs::write(&source, "int f(void){return 0;}").unwrap();
        assert_eq!(
            super::header_include_for(&source),
            "",
            "no header on disk means no include"
        );

        std::fs::write(dir.path().join("frame.h"), "int f(void);").unwrap();
        assert_eq!(super::header_include_for(&source), "#include \"frame.h\"");

        // A C++ project may name it `.hpp`.
        let other = dir.path().join("codec.cc");
        std::fs::write(&other, "int g(void){return 0;}").unwrap();
        std::fs::write(dir.path().join("codec.hpp"), "int g(void);").unwrap();
        assert_eq!(super::header_include_for(&other), "#include \"codec.hpp\"");
    }

    /// With no signature to read, the old behaviour stands: a `const char *`
    /// cast is the only defensible guess.
    #[test]
    fn an_unreadable_signature_still_falls_back() {
        assert!(generate_harness_body("f", None).contains("f((const char *)data, size);"));
        assert!(generate_harness_body("f", Some("garbage")).contains("(const char *)data"));
    }

    /// The persistent-mode heuristic draft: the canonical AFL++ structure
    /// around the same signature-driven call, with the driver-less build
    /// command recorded on the draft.
    #[test]
    fn a_persistent_heuristic_draft_carries_the_structure_and_its_build() {
        let draft = super::heuristic_draft(
            &candidate(hf_core::target::TargetLanguage::C),
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_core::target::Sanitizer::Address,
            true,
        )
        .unwrap();
        let source = &draft.source;
        for marker in [
            "__AFL_FUZZ_INIT();",
            "__AFL_INIT();",
            "while (__AFL_LOOP(",
            "oxfuzz_target_setup();",
            "oxfuzz_target_reset();",
            "int main(int argc, char **argv)",
            "parse_frame((const uint8_t *)data, size);",
        ] {
            assert!(source.contains(marker), "missing {marker}:\n{source}");
        }
        assert!(hf_harness::persistent::is_persistent_source(source));
        assert!(
            hf_harness::lint_harness_source(source, hf_core::target::TargetLanguage::C).is_empty(),
            "the template must be lint-clean: {source}"
        );
        assert_eq!(draft.build_cmd.compiler, "afl-clang-fast");
        assert!(
            !draft
                .build_cmd
                .args
                .iter()
                .any(|arg| arg == "-fsanitize=fuzzer"),
            "a persistent harness links no libFuzzer driver: {:?}",
            draft.build_cmd.args
        );
        assert_eq!(draft.generator, hf_core::harness::DraftGenerator::Heuristic);
    }

    /// The persistent flavor is AFL++ + C/C++ only; the no-model path refuses
    /// other engines loudly rather than emitting an unbuildable skeleton.
    #[test]
    fn a_persistent_heuristic_draft_rejects_non_afl_engines() {
        let error = super::heuristic_draft(
            &candidate(hf_core::target::TargetLanguage::C),
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::Sanitizer::Address,
            true,
        )
        .unwrap_err();
        assert!(error.to_string().contains("afl++"), "{error}");

        let error = super::heuristic_draft(
            &candidate(hf_core::target::TargetLanguage::C),
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_core::target::Sanitizer::Address,
            true,
        );
        assert!(
            error.is_ok(),
            "afl++ + C is the supported pairing: {error:?}"
        );
    }

    /// The default (non-persistent) heuristic draft keeps the stock driver
    /// build command.
    #[test]
    fn a_default_heuristic_draft_keeps_the_driver_build() {
        let draft = super::heuristic_draft(
            &candidate(hf_core::target::TargetLanguage::C),
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_core::target::Sanitizer::Address,
            false,
        )
        .unwrap();
        assert!(
            draft
                .build_cmd
                .args
                .iter()
                .any(|arg| arg == "-fsanitize=fuzzer"),
            "{:?}",
            draft.build_cmd.args
        );
        assert!(!hf_harness::persistent::is_persistent_source(&draft.source));
    }
}

#[cfg(test)]
mod workspace_tests {
    use super::output_budget::{output_budget_status, OutputBudget};

    #[test]
    fn run_output_budget_rejects_oversized_or_excessive_evidence() {
        let output = tempfile::tempdir().unwrap();
        std::fs::write(output.path().join("one"), b"1234").unwrap();
        let within = |max_bytes, max_entries, max_file_bytes| {
            output_budget_status(output.path(), max_bytes, max_entries, max_file_bytes)
                == OutputBudget::Within
        };
        assert!(within(4, 1, 4));
        assert!(!within(3, 1, 4));
        assert!(!within(4, 1, 3));
        std::fs::write(output.path().join("two"), b"x").unwrap();
        assert!(!within(10, 1, 10));
    }

    #[test]
    fn output_budget_status_distinguishes_overflow_from_transient_scan_error() {
        let output = tempfile::tempdir().unwrap();
        std::fs::write(output.path().join("one"), b"1234").unwrap();
        // Clean, within limits.
        assert_eq!(
            output_budget_status(output.path(), 4, 1, 4),
            OutputBudget::Within
        );
        // Definite overflow (byte budget exceeded).
        assert_eq!(
            output_budget_status(output.path(), 3, 1, 4),
            OutputBudget::Exceeded
        );
        // A root that does not exist is a transient/indeterminate scan result,
        // NOT an overflow -- the live monitor must not treat this as a reason to
        // kill the run.
        let missing = output.path().join("gone");
        assert_eq!(
            output_budget_status(&missing, 10, 10, 10),
            OutputBudget::Indeterminate
        );
    }
}

#[cfg(test)]
mod syzkaller_command_tests {
    use super::syzkaller_manager_command;

    #[test]
    fn manager_config_path_is_a_literal_argument_not_shell_source() {
        let path = "/tmp/manager;touch /work/pwn.cfg";
        let command = syzkaller_manager_command(path, 90, 30);

        assert_eq!(&command[..2], ["sh", "-c"]);
        assert!(!command[2].contains(path), "the script is fixed text");
        assert_eq!(
            &command[3..],
            [
                "sh",
                path,
                "90",
                "30",
                "/syzbench/inputs/id_rsa",
                "/syzbench/key",
                "/syzbench/workdir",
                "/syzbench/scratch",
            ]
        );
    }

    /// Run the wrapper with a stand-in `timeout` that records its arguments,
    /// leaves root-style private output in the workdir, and exits `status`.
    #[cfg(unix)]
    fn run_wrapper(root: &std::path::Path, config: &str, with_key: bool, status: i32) -> i32 {
        use std::os::unix::fs::PermissionsExt as _;

        let bin = root.join("bin");
        let workdir = root.join("workdir");
        let scratch = root.join("scratch");
        for directory in [&bin, &workdir, &scratch] {
            std::fs::create_dir_all(directory).unwrap();
        }
        let key = root.join("inputs-id_rsa");
        if with_key {
            std::fs::write(&key, b"key-v1").unwrap();
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o444)).unwrap();
        }
        let fake = bin.join("timeout");
        std::fs::write(
            &fake,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$FAKE_ROOT/args\"\n\
                 mkdir -m 0700 \"$FAKE_ROOT/workdir/crashes\"\n\
                 echo log > \"$FAKE_ROOT/workdir/crashes/log\"\n\
                 chmod 0600 \"$FAKE_ROOT/workdir/crashes/log\"\nexit {status}\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut command = syzkaller_manager_command(config, 90, 30);
        command[7] = key.to_string_lossy().into_owned();
        command[8] = root.join("key").to_string_lossy().into_owned();
        command[9] = workdir.to_string_lossy().into_owned();
        command[10] = scratch.to_string_lossy().into_owned();
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        std::process::Command::new(&command[0])
            .args(&command[1..])
            .env("PATH", path)
            .env("FAKE_ROOT", root)
            .status()
            .unwrap()
            .code()
            .unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn wrapper_keeps_the_manager_status_and_leaves_output_removable() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let config = "/tmp/manager;touch pwn.cfg";

        assert_eq!(run_wrapper(root.path(), config, true, 124), 124);

        let args = std::fs::read_to_string(root.path().join("args")).unwrap();
        assert_eq!(
            args.lines().collect::<Vec<_>>(),
            [
                "--signal=TERM",
                "--kill-after=30",
                "90",
                "syz-manager",
                "-config=/tmp/manager;touch pwn.cfg",
            ]
        );
        assert!(!root.path().join("pwn.cfg").exists());
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        // syz-manager rejects a key readable by others, so the wrapper uses a
        // private copy; the staged original stays readable for the copy.
        let copied = root.path().join("key/id_rsa");
        assert_eq!(std::fs::read(&copied).unwrap(), b"key-v1");
        assert_eq!(mode(&copied), 0o600);
        assert_eq!(mode(&root.path().join("key")), 0o700);
        // Output the container user wrote privately is opened up so the
        // service, which is not that user on a Linux host, can retain and
        // remove it.
        assert_eq!(mode(&root.path().join("workdir/crashes")), 0o777);
        assert_eq!(mode(&root.path().join("workdir/crashes/log")), 0o666);
    }

    #[cfg(unix)]
    #[test]
    fn wrapper_runs_without_a_key_and_reports_a_failed_manager() {
        let root = tempfile::tempdir().unwrap();

        assert_eq!(
            run_wrapper(root.path(), "/syzbench/inputs/manager.cfg", false, 1),
            1
        );
        assert!(!root.path().join("key").exists());
    }
}

#[cfg(test)]
mod downsample_tests {
    use super::downsample;

    #[test]
    fn keeps_short_series_intact() {
        let s = vec![(0.0, 1, 10.0), (1.0, 2, 20.0)];
        assert_eq!(downsample(&s, 10).len(), 2);
    }

    #[test]
    fn caps_and_keeps_last() {
        let s: Vec<(f64, u64, f64)> = (0..100).map(|i| (f64::from(i), i as u64, 0.0)).collect();
        let out = downsample(&s, 10);
        assert!(out.len() <= 11, "capped near the target, got {}", out.len());
        assert_eq!(out.last().unwrap().1, 99, "always keeps the final sample");
    }
}

#[cfg(test)]
mod auto_revert_tests {
    use super::{
        auto_revert_baseline_compatible, auto_revert_comparison_key, auto_revert_decision,
    };
    use hf_core::engine::{EngineKind, FuzzRunConfig};
    use hf_core::target::Sanitizer;
    use std::path::PathBuf;
    use std::time::Duration;
    use uuid::Uuid;

    fn config(engine: EngineKind, duration_secs: u64) -> FuzzRunConfig {
        FuzzRunConfig {
            harness_id: Uuid::new_v4(),
            engine,
            duration: Some(Duration::from_secs(duration_secs)),
            max_mem_mb: 2048,
            max_cpus: 1,
            seed_corpus: Some(PathBuf::from("/work/corpus")),
            sanitizer: Sanitizer::Address,
            env: vec![("MODE".to_owned(), "strict".to_owned())],
            extra_args: vec!["-dict=/work/parser.dict".to_owned()],
            seed: None,
            replay_of: None,
            input_manifest_sha256: None,
            input_timeout: None,
            resume: false,
            cmplog: false,
            stdin_input: false,
            fuzz_test: None,
        }
    }

    #[test]
    fn baseline_requires_matching_engine_budget_and_execution_context() {
        let current = config(EngineKind::LibFuzzer, 60);
        let mut baseline = current.clone();
        baseline.harness_id = Uuid::new_v4();
        assert!(auto_revert_baseline_compatible(&baseline, &current));

        baseline.engine = EngineKind::AflPlusPlus;
        assert!(!auto_revert_baseline_compatible(&baseline, &current));
        baseline = current.clone();
        baseline.duration = Some(Duration::from_hours(1));
        assert!(!auto_revert_baseline_compatible(&baseline, &current));
        baseline = current.clone();
        baseline.max_cpus = 4;
        assert!(!auto_revert_baseline_compatible(&baseline, &current));
        baseline = current.clone();
        baseline.sanitizer = Sanitizer::Undefined;
        assert!(!auto_revert_baseline_compatible(&baseline, &current));
        baseline = current.clone();
        baseline.env.clear();
        assert!(!auto_revert_baseline_compatible(&baseline, &current));
        baseline = current.clone();
        baseline.extra_args.clear();
        assert!(!auto_revert_baseline_compatible(&baseline, &current));
        baseline = current.clone();
        baseline.input_timeout = Some(Duration::from_millis(250));
        assert!(
            !auto_revert_baseline_compatible(&baseline, &current),
            "a different per-input timeout is a different experimental setup"
        );
        baseline = current.clone();
        baseline.cmplog = true;
        assert!(
            !auto_revert_baseline_compatible(&baseline, &current),
            "a CmpLog run is a different experimental setup (redqueen solving \
             changes both throughput and what the queue explores)"
        );
    }

    #[test]
    fn cmplog_splits_the_comparison_key() {
        let target = Uuid::new_v4();
        let baseline = config(EngineKind::AflPlusPlus, 60);
        let mut current = baseline.clone();
        current.cmplog = true;
        assert_ne!(
            auto_revert_comparison_key(target, &baseline, "context-a"),
            auto_revert_comparison_key(target, &current, "context-a"),
            "a cmplog run must never share a comparison group with a plain run"
        );
    }

    #[test]
    fn run_scoped_profile_destinations_do_not_defeat_comparability() {
        let target = Uuid::new_v4();
        let mut baseline = config(EngineKind::LibFuzzer, 60);
        baseline.env.push((
            "LLVM_PROFILE_FILE".to_owned(),
            "/work/function-coverage/%m.profraw".to_owned(),
        ));
        // A qualification-derived config relocates the profile under its own
        // run output directory; the destination routes this run's evidence and
        // says nothing about the experimental setup.
        let mut current = baseline.clone();
        current.harness_id = Uuid::new_v4();
        for (key, value) in &mut current.env {
            if key == "LLVM_PROFILE_FILE" {
                *value = format!(
                    "/work/runs/{}/out/function-coverage/raw/%m.profraw",
                    Uuid::new_v4()
                );
            }
        }
        assert!(
            auto_revert_baseline_compatible(&baseline, &current),
            "a per-run profile destination must not split comparable runs"
        );
        assert_eq!(
            auto_revert_comparison_key(target, &baseline, "context-a"),
            auto_revert_comparison_key(target, &current, "context-a"),
            "run-scoped profile destinations must share one comparison key"
        );
    }

    #[test]
    fn profile_collection_presence_does_not_split_baselines() {
        // A harness built before function-coverage collection existed (or with
        // it configured off) carries no profile entry at all. Whether a run
        // retains a function profile changes where evidence lands, never the
        // measured experiment, so presence alone must not split baselines.
        let baseline = config(EngineKind::LibFuzzer, 60);
        let mut current = baseline.clone();
        current.harness_id = Uuid::new_v4();
        current.env.push((
            "LLVM_PROFILE_FILE".to_owned(),
            "/work/function-coverage/%m.profraw".to_owned(),
        ));
        assert!(auto_revert_baseline_compatible(&baseline, &current));
    }

    #[test]
    fn operator_environment_differences_still_break_comparability() {
        let target = Uuid::new_v4();
        let baseline = config(EngineKind::LibFuzzer, 60);
        let mut current = baseline.clone();
        current.env.clear();
        current.env.push(("MODE".to_owned(), "relaxed".to_owned()));
        assert!(!auto_revert_baseline_compatible(&baseline, &current));
        assert_ne!(
            auto_revert_comparison_key(target, &baseline, "context-a"),
            auto_revert_comparison_key(target, &current, "context-a")
        );
    }

    #[test]
    fn per_run_seeds_do_not_affect_comparability() {
        // Every fresh run derives a unique seed from its run id, so comparing
        // seeds would make every pair of runs incomparable and auto-revert
        // could never fire. The revision gate in `auto_revert_decision`
        // attributes a coverage change to the harness; seed randomness is
        // run-to-run noise, not a setup difference.
        let target = Uuid::new_v4();
        let mut baseline = config(EngineKind::LibFuzzer, 60);
        baseline.seed = Some(7);
        let mut current = baseline.clone();
        current.seed = Some(42);
        assert!(auto_revert_baseline_compatible(&baseline, &current));
        assert_eq!(
            auto_revert_comparison_key(target, &baseline, "context-a"),
            auto_revert_comparison_key(target, &current, "context-a")
        );
    }

    #[test]
    fn comparison_key_groups_only_the_same_target_and_run_context() {
        let target = Uuid::new_v4();
        let current = config(EngineKind::LibFuzzer, 60);
        let mut other_revision = current.clone();
        other_revision.harness_id = Uuid::new_v4();
        assert_eq!(
            auto_revert_comparison_key(target, &current, "context-a"),
            auto_revert_comparison_key(target, &other_revision, "context-a")
        );

        assert_ne!(
            auto_revert_comparison_key(target, &current, "context-a"),
            auto_revert_comparison_key(Uuid::new_v4(), &current, "context-a")
        );
        other_revision.duration = Some(Duration::from_mins(10));
        assert_ne!(
            auto_revert_comparison_key(target, &current, "context-a"),
            auto_revert_comparison_key(target, &other_revision, "context-a")
        );
        // A different sanitizer is a different binary: its coverage never
        // groups with this run's.
        let mut other_sanitizer = current.clone();
        other_sanitizer.sanitizer = Sanitizer::Undefined;
        assert_ne!(
            auto_revert_comparison_key(target, &current, "context-a"),
            auto_revert_comparison_key(target, &other_sanitizer, "context-a")
        );
        assert_ne!(
            auto_revert_comparison_key(target, &current, "context-a"),
            auto_revert_comparison_key(target, &current, "context-b")
        );
    }

    #[test]
    fn fires_when_changed_harness_drops_coverage_past_threshold() {
        // 1000 -> 700 edges is a 30% drop with a changed revision.
        let drop = auto_revert_decision("old", "new", 1000, 700, 20.0);
        assert!(matches!(drop, Some(p) if (p - 30.0).abs() < f64::EPSILON));
    }

    #[test]
    fn does_not_fire_when_harness_unchanged() {
        // Same revision: a coverage dip is noise, not a revision regression.
        assert!(auto_revert_decision("same", "same", 1000, 100, 20.0).is_none());
    }

    #[test]
    fn does_not_fire_below_threshold() {
        // 1000 -> 900 is only a 10% drop; threshold is 20%.
        assert!(auto_revert_decision("old", "new", 1000, 900, 20.0).is_none());
    }

    #[test]
    fn does_not_fire_when_coverage_held_or_improved() {
        assert!(auto_revert_decision("old", "new", 1000, 1000, 20.0).is_none());
        assert!(auto_revert_decision("old", "new", 1000, 1200, 20.0).is_none());
    }

    #[test]
    fn does_not_fire_without_a_baseline() {
        assert!(auto_revert_decision("old", "new", 0, 0, 20.0).is_none());
    }

    #[test]
    fn fires_exactly_at_threshold() {
        let drop = auto_revert_decision("old", "new", 100, 80, 20.0);
        assert!(matches!(drop, Some(p) if (p - 20.0).abs() < f64::EPSILON));
    }
}

#[cfg(test)]
mod sandbox_build_tests {
    #[test]
    fn sandbox_build_argv_matches_the_documented_command() {
        let argv = super::sandbox_build_argv("linux/arm64");
        assert_eq!(
            argv,
            [
                "build",
                "--platform",
                "linux/arm64",
                "-t",
                hf_runtime::SANDBOX_IMAGE,
                "-f",
                "docker/sandbox/Dockerfile",
                ".",
            ]
        );
    }

    #[test]
    fn build_sandbox_image_refuses_a_tree_without_the_dockerfile_before_contacting_docker() {
        let root = tempfile::tempdir().unwrap();

        let error = super::build_sandbox_image(root.path(), "linux/arm64").unwrap_err();

        assert!(
            error.to_string().contains("docker/sandbox/Dockerfile"),
            "{error}"
        );
    }
}

#[cfg(test)]
mod kvm_selection_tests {
    use super::kvm_accelerates;

    #[test]
    fn kvm_accelerates_only_a_native_guest_on_a_host_with_the_device() {
        assert!(kvm_accelerates("linux/amd64", "linux/amd64", true));
        assert!(kvm_accelerates("x86_64", "linux/amd64", true));
        assert!(
            !kvm_accelerates("linux/amd64", "linux/amd64", false),
            "no device node on the host"
        );
        assert!(
            !kvm_accelerates("linux/arm64", "linux/amd64", true),
            "KVM cannot run a foreign architecture"
        );
        assert!(!kvm_accelerates("riscv64", "linux/amd64", true));
    }
}

#[cfg(test)]
mod live_peak_tests {
    use super::with_live_peak;

    /// A live honggfuzz campaign on `utf8_decoder` showed a 6,005 exec/s peak
    /// in the Run view, while history stored the 2,953 whole-run average from
    /// the terminal statistics row as its "peak".
    #[test]
    fn the_stored_peak_is_the_highest_rate_the_run_showed() {
        let series = std::sync::Mutex::new(vec![
            (1.0, 11, 1792.0),
            (30.0, 13, 6005.0),
            (59.0, 13, 5645.0),
        ]);
        assert_eq!(with_live_peak(Some(2953.0), &series), Some(6005.0));
        assert_eq!(with_live_peak(None, &series), Some(6005.0));
        let empty = std::sync::Mutex::new(Vec::new());
        assert_eq!(with_live_peak(Some(2953.0), &empty), Some(2953.0));
        assert_eq!(with_live_peak(None, &empty), None);
    }
}

#[cfg(test)]
mod terminal_metrics_tests {
    use super::{staging::RunArtifacts, terminal_run_metrics};
    use hf_core::engine::{EngineKind, EngineStats, FuzzProgress};
    use hf_core::runtime::CommandTermination;
    use std::path::PathBuf;

    fn artifacts(out: PathBuf) -> RunArtifacts {
        RunArtifacts {
            input_host: PathBuf::new(),
            binary_host: PathBuf::new(),
            source_host: PathBuf::new(),
            corpus_host: PathBuf::new(),
            initial_corpus_host: PathBuf::new(),
            source_context_host: PathBuf::new(),
            corpus_relative: PathBuf::new(),
            binary_container: String::new(),
            corpus_container: String::new(),
            output_host: out,
            output_container: String::new(),
            output_relative: PathBuf::new(),
            source_sha256: String::new(),
            binary_sha256: String::new(),
            cmplog_binary_host: None,
            cmplog_binary_sha256: None,
        }
    }

    fn result(progress: Vec<FuzzProgress>) -> hf_engine::runner::RunResult {
        hf_engine::runner::RunResult {
            progress,
            termination: CommandTermination::Completed,
        }
    }

    /// The final row of a real honggfuzz run on `utf8_decoder`: 3280 crashing
    /// executions, 2972 saved inputs. Only two crash files are on disk here, and
    /// the ingest walk stops at its artifact cap on a real tree, so the saved
    /// figure must come from the engine's own counter, as AFL++
    /// `saved_crashes` does. The run used to report the 1024-file cap.
    #[tokio::test]
    async fn honggfuzz_retained_crashes_come_from_its_saved_counter() {
        let out = tempfile::tempdir().unwrap();
        std::fs::write(
            out.path().join(hf_core::engine::HONGGFUZZ_STATS_FILE),
            "# unix_time, last_cov_update, total_exec, exec_per_sec, crashes, unique_crashes, hangs, edge_cov, block_cov\n\
             1794462734, 1794462732, 153111, 2510, 3280, 2972, 0, 13, 0\n",
        )
        .unwrap();
        for pc in ["aaaae2b61e00", "aaaaafca1e00"] {
            std::fs::write(
                out.path().join(format!(
                    "SIGABRT.PC.{pc}.STACK.1f57aa010.CODE.-6.ADDR.0.INSTR.ldr.fuzz"
                )),
                b"\xc3",
            )
            .unwrap();
        }

        let metrics = terminal_run_metrics(
            EngineKind::Honggfuzz,
            &artifacts(out.path().to_path_buf()),
            &result(Vec::new()),
        )
        .await
        .unwrap();

        assert_eq!(
            metrics.crashes, 2972,
            "honggfuzz saved 2972 crashing inputs"
        );
        assert_eq!(metrics.edges, 13);
        assert_eq!(metrics.execs_total, Some(153_111));
    }

    #[tokio::test]
    async fn libfuzzer_timeout_artifacts_count_as_hangs() {
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("timeout-da39a3ee"), b"slow input").unwrap();
        std::fs::write(out.path().join("crash-00cd"), b"crash input").unwrap();

        let metrics = terminal_run_metrics(
            EngineKind::LibFuzzer,
            &artifacts(out.path().to_path_buf()),
            &result(Vec::new()),
        )
        .await
        .unwrap();

        assert_eq!(metrics.hangs, Some(1), "the timeout-* artifact is a hang");
        // The timeout artifact remains a finding for the crash count too;
        // hangs are an additional, distinct reading.
        assert_eq!(metrics.crashes, 2);
    }

    #[tokio::test]
    async fn honggfuzz_timeout_ticks_peak_into_hangs() {
        let out = tempfile::tempdir().unwrap();
        let progress = vec![
            FuzzProgress::Stats(EngineStats {
                hangs: Some(1),
                ..EngineStats::default()
            }),
            FuzzProgress::Stats(EngineStats {
                hangs: Some(3),
                ..EngineStats::default()
            }),
            FuzzProgress::Stats(EngineStats {
                hangs: Some(2),
                ..EngineStats::default()
            }),
        ];

        let metrics = terminal_run_metrics(
            EngineKind::Honggfuzz,
            &artifacts(out.path().to_path_buf()),
            &result(progress),
        )
        .await
        .unwrap();

        assert_eq!(
            metrics.hangs,
            Some(3),
            "the peak of a cumulative counter is its final value"
        );
        assert_eq!(metrics.crashes, 0);
    }

    #[tokio::test]
    async fn afl_terminal_saved_hangs_reach_the_summary() {
        let out = tempfile::tempdir().unwrap();
        let instance = out.path().join("default");
        std::fs::create_dir_all(&instance).unwrap();
        std::fs::write(
            instance.join("fuzzer_stats"),
            b"start_time : 100\nlast_update : 200\nsaved_hangs : 4\nsaved_crashes : 0\n",
        )
        .unwrap();

        let metrics = terminal_run_metrics(
            EngineKind::AflPlusPlus,
            &artifacts(out.path().to_path_buf()),
            &result(Vec::new()),
        )
        .await
        .unwrap();

        assert_eq!(metrics.hangs, Some(4));
    }

    #[tokio::test]
    async fn engines_without_hang_evidence_report_none() {
        let out = tempfile::tempdir().unwrap();
        std::fs::write(out.path().join("crash-00cd"), b"crash input").unwrap();

        let metrics = terminal_run_metrics(
            EngineKind::LibFuzzer,
            &artifacts(out.path().to_path_buf()),
            &result(Vec::new()),
        )
        .await
        .unwrap();
        assert_eq!(
            metrics.hangs,
            Some(0),
            "libFuzzer's artifact scan is a complete measurement, so zero hangs is Some(0)"
        );

        let out = tempfile::tempdir().unwrap();
        let metrics = terminal_run_metrics(
            EngineKind::Honggfuzz,
            &artifacts(out.path().to_path_buf()),
            &result(Vec::new()),
        )
        .await
        .unwrap();
        assert_eq!(
            metrics.hangs, None,
            "no Timeouts tick was ever observed, so no count is invented"
        );
    }

    /// An engine that reports several crashes while persisting fewer
    /// artifacts must not have its terminal count collapsed to one: the
    /// reported peak is a source the retained metric takes the max over.
    #[tokio::test]
    async fn reported_crash_counts_peak_instead_of_collapsing_to_a_flag() {
        let out = tempfile::tempdir().unwrap();
        let progress = vec![
            FuzzProgress::CrashesFound(1),
            FuzzProgress::CrashesFound(7),
            FuzzProgress::CrashesFound(3),
        ];

        let metrics = terminal_run_metrics(
            EngineKind::LibFuzzer,
            &artifacts(out.path().to_path_buf()),
            &result(progress),
        )
        .await
        .unwrap();

        assert_eq!(metrics.crashes, 7, "the peak reported count is retained");
    }
}

#[cfg(test)]
mod target_revision_workspace_tests {
    use super::{prepare_configured_workspace_root, ServiceContainer};

    /// A fresh install has an empty workspace root. Taking the first target
    /// revision lease must leave a root that later stages still accept: the
    /// first harness build used to fail with "workspace root is non-empty and
    /// has no ownership manifest" because the lease created the target
    /// directory before the root had its manifest.
    #[tokio::test]
    async fn first_target_revision_leaves_a_managed_workspace_root() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let previous = std::env::var_os("HF_WORKSPACE_DIR");
        let fresh = tempfile::tempdir().unwrap();
        let root = fresh.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        std::env::set_var("HF_WORKSPACE_DIR", &root);
        let project = tempfile::tempdir().unwrap();
        let container = ServiceContainer::stubbed();

        let outcome = async {
            let _operation = container.acquire_workspace_operation().await?;
            let _revision = container
                .acquire_target_revision(project.path(), "parser.c::parse")
                .await?;
            prepare_configured_workspace_root()
        }
        .await;

        match previous {
            Some(value) => std::env::set_var("HF_WORKSPACE_DIR", value),
            None => std::env::remove_var("HF_WORKSPACE_DIR"),
        }
        outcome.expect("the first harness build accepts the workspace root");
        assert!(
            root.join(".oxfuzz-workspace.json").is_file(),
            "the workspace root carries its ownership manifest"
        );
    }

    /// Another process working on the target holds its revision file. The
    /// refusal says so: it used to say the workspace could not be cleared,
    /// which is what a whole-root cleanup is told.
    #[tokio::test]
    async fn a_target_held_by_another_process_is_named_as_busy() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let previous = std::env::var_os("HF_WORKSPACE_DIR");
        let fresh = tempfile::tempdir().unwrap();
        let root = fresh.path().join("workspace");
        std::fs::create_dir(&root).unwrap();
        std::env::set_var("HF_WORKSPACE_DIR", &root);
        let project = tempfile::tempdir().unwrap();
        let container = ServiceContainer::stubbed();

        let outcome = async {
            let _operation = container.acquire_workspace_operation().await?;
            // Take and release the lease once so the workspace exists, then
            // hold its file the way another process would.
            drop(
                container
                    .acquire_target_revision(project.path(), "parse")
                    .await?,
            );
            let workspace =
                std::fs::canonicalize(super::workspace_dir(project.path(), "parse")).unwrap();
            let other_process = super::workspace::target_revision_lock_file(&workspace)?;
            other_process.try_lock().unwrap();
            container
                .acquire_target_revision(project.path(), "parse")
                .await
                .map(|_| ())
        }
        .await;

        match previous {
            Some(value) => std::env::set_var("HF_WORKSPACE_DIR", value),
            None => std::env::remove_var("HF_WORKSPACE_DIR"),
        }
        match outcome {
            Err(hf_core::error::ClassifiedError::Validation(message)) => {
                assert_eq!(message, super::TARGET_REVISION_BUSY_MESSAGE);
            }
            other => panic!("expected the target to be refused as busy, got {other:?}"),
        }
    }
}
