//! Campaign execution, replay, and cooperative cancellation.
mod replay_settings;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use hf_core::engine::{EngineKind, FuzzProgress, FuzzRunConfig};
use hf_core::error::ClassifiedError;
use hf_core::harness::{Harness, HarnessStatus};
use hf_core::runtime::SandboxOptions;
use hf_core::target::TargetLanguage;
use hf_guardrails::{Action, Decision};
use hf_storage::{AutoRevertEvent, RunKind, RunRecord, RunStatus, Store};
use sha2::{Digest as _, Sha256};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::crash_inputs::is_regular_file;
use super::guards::{
    close_run_journal, ensure_run_journal_durable, ActiveRunGuard, PersistedRunGuard,
};
use super::harness_workspace::{
    build_workspace_dictionary, harness_binary_name, harness_cmplog_binary_name,
    read_user_dictionary, USER_DICTIONARY_FILE,
};
use super::output_budget::{monitor_run_output, run_artifacts_within_budget};
use super::policy::CurrentHarnessEvidence;
use super::project_identity::canonical_project_root;
use super::project_identity::{qualified_target_selector, select_target_candidate};
use super::staging::{
    captured_run_context_digests, resolve_run_sandbox_image, retain_run_context,
    run_sandbox_options, stage_replay_artifacts, stage_run_artifacts, verify_run_artifacts,
    verify_staged_qualification, ReplayProvenance, RunArtifacts,
};
use super::target_source::read_target_definition;
use super::workspace::{
    prepare_configured_workspace_root, prepare_target_workspace, run_output_relative,
    workspace_dir, workspace_relative_record,
};
use super::workspace_file::replace_workspace_file;
use super::{
    auto_revert_baseline_compatible, auto_revert_decision, ensure_workspace_directory,
    merge_run_discoveries, persist_terminal_run_evidence, resolve_fuzzing_run, syz_kvm_usable,
    syzkaller_manager_command, terminal_run_metrics, AiPolicy, AutoRevertOutcome, CampaignOutcome,
    CoverageFeedback, FuzzRunOptions, LlmProviderBridge, RefineProposal, RunCancelOutcome,
    RunControlStatus, RunLifecycleStatus, RunSummary, ServiceContainer, SyzkallerRunOpts,
    SyzkallerSummary, TerminalRunMetrics,
};

/// Inputs selected explicitly for a seeded campaign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplayInputs {
    /// Reproduce the verified historical execution inputs.
    Retained,
    /// Test the current promoted harness and corpus with the original seed.
    Current,
}

/// Settings presented to an operator before starting a new replay campaign.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayReview {
    /// Original retained run.
    pub run_id: Uuid,
    /// Canonical owning project.
    pub project: PathBuf,
    /// Exact retained target selector.
    pub target: String,
    /// Retained engine, admitted by current policy.
    pub engine: EngineKind,
    /// Decimal text preserves all 64 seed bits in browser clients.
    pub seed: String,
    /// Retained requested duration.
    pub duration_secs: u64,
    /// Retained memory limit, admitted by current policy.
    pub max_mem_mb: String,
    /// Retained CPU limit, admitted by current policy.
    pub max_cpus: u32,
    /// Digest binding the exact retained files and execution settings.
    pub input_manifest_sha256: Option<String>,
    /// Historical replay or an explicitly requested current-input experiment.
    pub inputs: ReplayInputs,
}

struct RunLaunch {
    project: PathBuf,
    target: String,
    resolved: crate::config::ResolvedFuzzingRun,
    replay: Option<ReplayProvenance>,
}

pub(crate) struct CampaignRunLimits {
    pub(crate) iterations: usize,
    pub(crate) time: Option<std::time::Duration>,
}

/// A campaign that stopped on an error, with the fuzzing it had already done.
///
/// The scheduler charges that work to the schedule's budget; an error alone
/// would let a campaign that fuzzed for hours before its triage failed cost
/// nothing.
#[derive(Debug)]
pub(crate) struct CampaignFailure {
    pub(crate) error: ClassifiedError,
    /// Iterations whose fuzzing step finished before the error.
    pub(crate) iterations_run: usize,
}

impl CampaignFailure {
    /// The error alone, for callers with no budget to charge. The work the
    /// campaign had done is logged so it is not lost.
    fn into_error(self) -> ClassifiedError {
        if self.iterations_run > 0 {
            tracing::warn!(
                iterations_run = self.iterations_run,
                "campaign stopped on an error after fuzzing"
            );
        }
        self.error
    }
}

impl std::fmt::Display for CampaignFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl From<ClassifiedError> for CampaignFailure {
    /// An error raised before any iteration fuzzed.
    fn from(error: ClassifiedError) -> Self {
        Self {
            error,
            iterations_run: 0,
        }
    }
}

fn notify_run_subscriber(callback: impl FnOnce()) {
    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(callback)).is_err() {
        tracing::warn!("fuzz run subscriber panicked");
    }
}

/// How often file-backed engine metrics are sampled during a run.
/// AFL++ and the pinned honggfuzz sandbox flush once a second.
const ENGINE_STATS_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(2);

/// Drive `run` to completion while streaming AFL++ `fuzzer_stats` snapshots.
///
/// AFL++ reports its status through the stats file in the run-owned output
/// tree rather than stdout, and the tree is bind-mounted to the host, so the
/// live status line cannot come from the engine's output stream. Poll the
/// bind-mounted file every `poll_interval`; each *changed* snapshot becomes
/// the live events of `AflFuzzerStats::live_progress_events` (edges, exec/s,
/// new-crash delta, then the full [`FuzzProgress::Stats`]) through the same
/// callback the engine stream uses, so the run tiles and campaign telemetry
/// see the same signals other engines print on stdout. Poll failures (a mid-write snapshot, a not-yet-flushed file)
/// are logged and retried on the next tick -- they never fail the run.
async fn poll_afl_stats_while<F, S>(
    run: F,
    output: &Path,
    poll_interval: std::time::Duration,
    emit: &S,
) -> F::Output
where
    F: std::future::Future,
    S: Fn(FuzzProgress) + ?Sized,
{
    // Pre-launch baseline: a resumed run's output tree already holds the
    // donor's `fuzzer_stats`, and AFL++ restores `saved_crashes`
    // cumulatively, so only growth past this mark was found by this run.
    // `run` is pinned below but not yet polled, so the read precedes launch.
    let baseline_path = output.to_path_buf();
    let mut reported_crashes =
        tokio::task::spawn_blocking(move || hf_engine::afl::read_fuzzer_stats(&baseline_path))
            .await
            .ok()
            .and_then(Result::ok)
            .flatten()
            .and_then(|stats| stats.saved_crashes)
            .unwrap_or(0);
    tokio::pin!(run);
    let mut interval = tokio::time::interval(poll_interval);
    let mut last: Option<hf_engine::afl::AflFuzzerStats> = None;
    loop {
        tokio::select! {
            result = &mut run => return result,
            _ = interval.tick() => {
                let path = output.to_path_buf();
                let read = tokio::task::spawn_blocking(move || {
                    hf_engine::afl::read_fuzzer_stats(&path)
                })
                .await;
                let snapshot = match read {
                    Ok(Ok(snapshot)) => snapshot,
                    Ok(Err(error)) => {
                        // A snapshot torn mid-write or replaced between stat
                        // and read: skipped, retried on the next tick.
                        tracing::debug!("AFL++ fuzzer_stats poll skipped: {error}");
                        continue;
                    }
                    Err(error) => {
                        // The blocking task itself failed to join.
                        tracing::debug!("AFL++ fuzzer_stats poll task failed: {error}");
                        continue;
                    }
                };
                let Some(stats) = snapshot else {
                    continue;
                };
                if last.as_ref() == Some(&stats) {
                    continue;
                }
                for event in stats.live_progress_events(reported_crashes) {
                    emit(event);
                }
                reported_crashes = reported_crashes.max(stats.saved_crashes.unwrap_or(0));
                last = Some(stats);
            }
        }
    }
}

struct PreparedUserspaceRun {
    config: FuzzRunConfig,
    record: RunRecord,
    artifacts: RunArtifacts,
    sandbox: SandboxOptions,
    persistence: PersistedRunGuard,
}

struct SyzkallerInputs {
    manager_cfg: Option<String>,
    kernel_image: Option<String>,
    disk_image: Option<String>,
    ssh_key: Option<String>,
}

/// The durable registration of a kernel campaign: its run id, workspace
/// identity, store handle, and the guard that closes the record out.
struct KernelRunRegistration {
    run_id: Uuid,
    project_root: PathBuf,
    target_label: String,
    kernel_workspace: PathBuf,
    store: Arc<hf_storage::Store>,
    guard: PersistedRunGuard,
}

fn syzkaller_inputs(
    opts: &SyzkallerRunOpts,
    on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
) -> Option<SyzkallerInputs> {
    let nonempty = |value: &Option<String>| {
        value
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
    };
    let inputs = SyzkallerInputs {
        manager_cfg: nonempty(&opts.manager_cfg),
        kernel_image: nonempty(&opts.kernel_image),
        disk_image: nonempty(&opts.disk_image),
        ssh_key: nonempty(&opts.ssh_key),
    };
    if inputs.manager_cfg.is_some() || inputs.kernel_image.is_some() && inputs.disk_image.is_some()
    {
        return Some(inputs);
    }
    for line in [
        format!(
            "syzkaller (kernel fuzzing) -- project: {}",
            opts.project.display()
        ),
        "No campaign artifacts provided. syzkaller drives a VM against a".to_owned(),
        "KCOV-instrumented kernel; it needs one of:".to_owned(),
        "  (a) a kernel image (bzImage) + a rootfs disk image, or".to_owned(),
        "  (b) an existing syz-manager config (manager.cfg).".to_owned(),
        "Build a KCOV kernel + rootfs per the setup guide, then select them above:".to_owned(),
        "https://github.com/google/syzkaller/blob/master/docs/linux/setup.md".to_owned(),
    ] {
        on_progress(FuzzProgress::LogLine(line));
    }
    on_progress(FuzzProgress::Done);
    None
}

fn syzkaller_runtime_limits(
    resolved: &crate::config::ResolvedFuzzingRun,
    vm_count: Option<u32>,
) -> (u64, hf_core::runtime::ResourceLimits) {
    let vm_estimate = vm_count
        .unwrap_or(2)
        .clamp(1, crate::syzkaller::MAX_VM_COUNT);
    let teardown_grace_secs =
        hf_engine::runner::SANDBOX_TIMEOUT_HEADROOM_SECS.saturating_mul(u64::from(vm_estimate));
    let inner_kill_after_secs = (teardown_grace_secs / 2).max(1);
    let limits = hf_core::runtime::ResourceLimits {
        max_mem_mb: resolved.max_mem_mb,
        max_cpus: resolved.max_cpus,
        max_duration_secs: resolved.duration_secs.saturating_add(teardown_grace_secs),
        env: std::collections::HashMap::new(),
        ptrace: false,
    };
    (inner_kill_after_secs, limits)
}

async fn retain_syzkaller_run_evidence(
    stage_root: PathBuf,
    kernel_workspace: &Path,
    run_id: Uuid,
) -> Result<Vec<String>, ClassifiedError> {
    let evidence_dir =
        match ensure_workspace_directory(kernel_workspace, &run_output_relative(run_id)) {
            Ok(directory) => directory,
            Err(error) => {
                return Ok(vec![format!(
                    "Warning: could not prepare the syzkaller evidence directory: {error}"
                )]);
            }
        };
    let evidence = tokio::task::spawn_blocking(move || {
        crate::syzkaller::retain_campaign_evidence(&stage_root, &evidence_dir)
    })
    .await;
    match evidence.map_err(|error| {
        ClassifiedError::Internal(format!("join syzkaller evidence task: {error}"))
    })? {
        Ok(Some(path)) => Ok(vec![format!(
            "Retained syzkaller crash reproducers and corpus under {}.",
            path.display()
        )]),
        Ok(None) => Ok(Vec::new()),
        Err(error) => Ok(vec![format!(
            "Warning: could not retain syzkaller campaign evidence: {error}"
        )]),
    }
}

fn userspace_harness_binary(workspace: &Path, target: &str) -> Result<PathBuf, ClassifiedError> {
    let name = harness_binary_name(target);
    let binary = workspace.join(&name);
    if !is_regular_file(&binary) {
        return Err(ClassifiedError::Validation(format!(
            "Compiled harness '{name}' not found -- compile the harness first."
        )));
    }
    Ok(binary)
}

/// The more severe of two iteration endings: a cancellation outranks a
/// wall-clock expiry, which outranks a normal exit. A campaign reports the
/// worst ending any of its iterations had, so a timed-out first iteration is
/// not hidden by a clean last one.
fn worse_termination(
    earlier: hf_core::runtime::CommandTermination,
    later: hf_core::runtime::CommandTermination,
) -> hf_core::runtime::CommandTermination {
    use hf_core::runtime::CommandTermination::{Cancelled, Completed, TimedOut};
    match (earlier, later) {
        (Cancelled, _) | (_, Cancelled) => Cancelled,
        (TimedOut, _) | (_, TimedOut) => TimedOut,
        (Completed, Completed) => Completed,
    }
}

fn verify_current_run_harness(
    target: &str,
    resolved: &crate::config::ResolvedFuzzingRun,
    qualified: &Harness,
) -> Result<(), ClassifiedError> {
    super::fuzz::verify_prepared_harness(qualified)?;
    crate::campaign_allocation::verify_granted_harness(qualified, resolved.duration_secs)?;
    // The sanitizer is baked into the harness binary at build time, so the
    // run records the harness's own sanitizer -- never the configured
    // default. An explicit per-run request (`--sanitizer`) is a constraint
    // on which harness may run: a mismatch means the binary in the
    // workspace is not the build the operator asked for.
    if let Some(requested) = resolved.sanitizer {
        if requested != qualified.sanitizer {
            return Err(sanitizer_mismatch(
                target,
                qualified,
                resolved.engine,
                requested,
            ));
        }
    }
    Ok(())
}

/// The harness binary carries one sanitizer; a run that asked for another is
/// refused with the reason first and the command-line remedy after the mark.
fn sanitizer_mismatch(
    target: &str,
    qualified: &Harness,
    engine: EngineKind,
    requested: hf_core::target::Sanitizer,
) -> ClassifiedError {
    ClassifiedError::Validation(format!(
        "the promoted harness for '{target}' was built with sanitizer '{}' but this run \
         requested '{}'{}rebuild and re-promote it with `oxfuzz harness --target {target} \
         --engine {} --sanitizer {}`, or drop --sanitizer to run the existing harness",
        qualified.sanitizer.as_str(),
        requested.as_str(),
        super::fuzz::REMEDIATION_MARK,
        engine.as_str(),
        requested.as_str(),
    ))
}

/// Resolve the AFL++ `CmpLog` companion for a run that opted in, failing loud
/// when the promoted harness revision never built one or the workspace
/// companion no longer matches the recorded build digest (stale or tampered).
/// The remedy always names the build that produces the companion.
fn require_cmplog_companion(
    target: &str,
    harness: &Harness,
    workspace: &Path,
) -> Result<PathBuf, ClassifiedError> {
    let rebuild = format!(
        "{}rebuild it with `oxfuzz harness --target {target} --engine afl++ --cmplog`",
        super::fuzz::REMEDIATION_MARK
    );
    let companion = harness.cmplog.as_ref().ok_or_else(|| {
        ClassifiedError::Validation(format!(
            "CmpLog needs a companion binary, but the promoted harness for \
             '{target}' was built without one{rebuild}"
        ))
    })?;
    let recorded = companion.binary_sha256.as_deref().ok_or_else(|| {
        ClassifiedError::Validation(format!(
            "CmpLog needs a completed companion build, but the harness revision \
             for '{target}' records none{rebuild}"
        ))
    })?;
    let path = workspace.join(harness_cmplog_binary_name(target));
    if !is_regular_file(&path) {
        return Err(ClassifiedError::Validation(format!(
            "CmpLog needs the companion binary {} built alongside the harness, \
             but it is missing{rebuild}",
            path.display()
        )));
    }
    let actual = super::staging::sha256_file(&path)?;
    if actual != recorded {
        return Err(ClassifiedError::Validation(format!(
            "CmpLog needs the recorded companion build, but {} no longer matches \
             the digest recorded at build time (stale or tampered){rebuild}",
            path.display()
        )));
    }
    Ok(path)
}

fn report_syzkaller_launch(
    target_triple: &str,
    duration_secs: u64,
    provided_config: bool,
    use_kvm: bool,
    sizing: Option<&str>,
    log: &dyn Fn(&str),
) {
    if let Some(sizing) = sizing {
        log(sizing);
    }
    if provided_config {
        log("Validated and rewrote the provided manager.cfg into isolated staging.");
    } else {
        log(&format!(
            "Synthesized an isolated qemu manager.cfg ({target_triple})."
        ));
    }
    log(&format!(
        "Launching syz-manager in the sandbox for {duration_secs}s..."
    ));
    if use_kvm {
        log(
            "Note: qemu uses KVM acceleration (/dev/kvm passed through) -- expect good exec rates.",
        );
    } else {
        log("Note: qemu runs under TCG emulation inside Docker (no KVM on this host) -- expect low exec rates.");
    }
}

/// Exit status of a process ended by `SIGKILL` (128 + 9). Nothing in a
/// campaign sends it but the kernel's out-of-memory killer, the inner
/// `timeout --kill-after` escalation, and the sandbox deadline; the deadline
/// is reported as a timeout, not as this status.
const SANDBOX_KILLED_EXIT_CODE: i32 = 137;

/// What to do about a syz-manager failure whose cause the bare line does not
/// say, appended to it. `None` for a line with no known remedy.
fn syzkaller_failure_hint(detail: &str) -> Option<&'static str> {
    detail.contains("coverage is not supported").then_some(
        "the guest did not answer syz-manager's coverage check. Either the kernel lacks \
         KCOV (build it with CONFIG_KCOV=y and debugfs) or, under TCG emulation without \
         KVM, the VMs were too slow to answer in time: run the campaign while the host is \
         otherwise idle, or with fewer VMs (--vms 1)",
    )
}

/// The error a failed syz-manager run reports: its exit code, its last
/// stderr line and, when one is known, what to do about it.
///
/// Status 137 has two sources that look alike: the kernel's out-of-memory
/// killer, and `timeout --kill-after` escalating to `SIGKILL` because
/// syz-manager ignored `SIGTERM` at the end of the campaign window. A kill
/// that arrives only after the whole window elapsed is attributed to the
/// escalation, an earlier one to the memory limit; the message says so as a
/// likelihood, since the exit status alone cannot prove either.
fn syzkaller_failure_message(
    result: &hf_core::runtime::CommandResult,
    budget_mb: u64,
    ran_secs: u64,
    duration_secs: u64,
) -> String {
    let exit_code = result.exit_code;
    let detail = result.stderr.lines().last().unwrap_or("no error output");
    if exit_code == SANDBOX_KILLED_EXIT_CODE {
        if ran_secs >= duration_secs {
            return format!(
                "syz-manager was force-killed (exit {exit_code}) after running {ran_secs}s of \
                 its {duration_secs}s campaign: it did not stop after the end-of-campaign \
                 SIGTERM and `timeout` escalated to SIGKILL. A kill at the memory budget of \
                 {budget_mb} MiB looks the same, so if the VMs were busy raise \
                 fuzzing.sandbox.max_mem_mb or request fewer VMs. Last output: {detail}"
            );
        }
        return format!(
            "the sandbox killed the campaign (exit {exit_code}) after {ran_secs}s of its \
             {duration_secs}s window; a kill that syz-manager did not report itself, before \
             the window ended, is what exceeding the sandbox memory budget of {budget_mb} MiB \
             looks like. Raise fuzzing.sandbox.max_mem_mb or request fewer VMs, then run it \
             again. Last output: {detail}"
        );
    }
    match syzkaller_failure_hint(detail) {
        Some(hint) => format!("syz-manager exited with {exit_code}: {detail} ({hint})"),
        None => format!("syz-manager exited with {exit_code}: {detail}"),
    }
}

/// The status a userspace run that ended with `termination` is stored with,
/// reported to lifecycle subscribers and announced by its scheduler event.
///
/// The sandbox cap is a backstop over the fuzzer's own self-limit, and nothing
/// enforces that limit but the fuzzer itself, so reaching the cap can mean a
/// slow shutdown or a wedged harness. The run's evidence is kept either way;
/// the status keeps the overrun visible rather than reporting a campaign that
/// never finished as `Done`. A kernel campaign differs: an inner `timeout`
/// bounds it, so its outer deadline is only a slow teardown
/// ([`syzkaller_terminal_status`]).
fn userspace_terminal_status(termination: hf_core::runtime::CommandTermination) -> RunStatus {
    match termination {
        hf_core::runtime::CommandTermination::Cancelled => RunStatus::Cancelled,
        hf_core::runtime::CommandTermination::TimedOut => RunStatus::Failed,
        hf_core::runtime::CommandTermination::Completed => RunStatus::Done,
    }
}

fn syzkaller_terminal_status(termination: hf_core::runtime::CommandTermination) -> RunStatus {
    if termination == hf_core::runtime::CommandTermination::Cancelled {
        RunStatus::Cancelled
    } else {
        RunStatus::Done
    }
}

/// Executions per second derived from syz-manager's cumulative `executed`
/// counter between consecutive status lines, and the peak of those rates (the
/// figure the `execs` column holds for every other engine).
#[derive(Debug, Default)]
struct CumulativeRate {
    last: Option<(std::time::Instant, u64)>,
    peak: Option<f64>,
}

impl CumulativeRate {
    /// Record a counter reading; the rate since the previous one, if any.
    fn observe(&mut self, now: std::time::Instant, executed: u64) -> Option<f64> {
        let rate = self.last.and_then(|(time, previous)| {
            let elapsed = now.duration_since(time).as_secs_f64();
            (elapsed > 0.0 && executed >= previous).then(|| (executed - previous) as f64 / elapsed)
        });
        if let Some(rate) = rate {
            self.peak = Some(self.peak.map_or(rate, |peak| peak.max(rate)));
        }
        self.last = Some((now, executed));
        rate
    }
}

/// Whether `corpus` holds one regular, non-empty file an engine can start from.
fn holds_usable_seed(corpus: &Path) -> Result<bool, ClassifiedError> {
    let entries = std::fs::read_dir(corpus)
        .map_err(|error| ClassifiedError::Internal(format!("read corpus: {error}")))?;
    for entry in entries {
        let metadata = entry
            .and_then(|entry| std::fs::symlink_metadata(entry.path()))
            .map_err(|error| ClassifiedError::Internal(format!("read corpus: {error}")))?;
        if metadata.is_file() && metadata.len() > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod usable_seed_tests {
    #[test]
    fn only_a_non_empty_regular_file_is_a_usable_seed() {
        let corpus = tempfile::tempdir().unwrap();
        let usable = || super::holds_usable_seed(corpus.path()).unwrap();
        assert!(!usable(), "an empty corpus");
        std::fs::write(corpus.path().join("empty"), "").unwrap();
        std::fs::create_dir(corpus.path().join("directory")).unwrap();
        assert!(!usable(), "AFL++ ignores empty files");
        std::fs::write(corpus.path().join("seed"), "A").unwrap();
        assert!(usable());
    }
}

impl ServiceContainer {
    fn register_active_run(&self, run_id: Uuid) -> (CancellationToken, ActiveRunGuard) {
        let cancel = self.operation_cancel_token();
        if let Ok(mut runs) = self.active_runs.lock() {
            runs.insert(run_id, cancel.clone());
        }
        let guard = ActiveRunGuard {
            active_runs: Arc::clone(&self.active_runs),
            run_id,
        };
        (cancel, guard)
    }

    /// Draft a targeted refined harness in response to a coverage plateau, as a
    /// proposal only. Returns `None` (no proposal) when refinement is not
    /// applicable: no LLM provider, no uncovered frontier (non-C target or full
    /// coverage), or the compile action is not already policy-allowed (so we
    /// never block a headless campaign on an approval prompt, nor compile
    /// without an Allow decision). The proposal compiles in its own workspace
    /// and stays `Compiled`: the promoted revision remains active, so the next
    /// campaign runs unchanged, and the proposal reaches a campaign only after
    /// a human adopts, qualifies and promotes it.
    async fn propose_refine_on_plateau(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
    ) -> Option<RefineProposal> {
        self.provider_pool()?;
        if !matches!(
            self.guardrails.policy().evaluate(&Action::CompileHarness),
            Decision::Allow
        ) {
            return None;
        }
        // Populate the frontier cache once; `harness_refine` reuses it (same
        // signature) rather than re-running the expensive coverage pipeline.
        let frontier_locations = self.coverage_uncovered(project, target).await.len();
        if frontier_locations == 0 {
            return None;
        }
        // Two corrective passes is enough for a targeted re-draft; keep it small
        // so a plateau does not turn into a long repair loop.
        match self
            .harness_refine_proposal(project, target, engine, lang, 2, AiPolicy::Auto)
            .await
        {
            Ok(outcome) => Some(RefineProposal {
                frontier_locations,
                compiled: outcome.status == HarnessStatus::Compiled,
                harness_id: Some(outcome.harness_id),
                note: format!(
                    "coverage plateaued; proposed refined harness {} for {frontier_locations} \
                     uncovered location(s); the promoted harness stays active until the \
                     proposal is adopted, qualified and promoted",
                    outcome.harness_id
                ),
            }),
            Err(error) => {
                tracing::warn!(%error, "coverage-plateau refine proposal failed");
                Some(RefineProposal {
                    frontier_locations,
                    compiled: false,
                    harness_id: None,
                    note: format!("coverage plateaued; refine proposal failed: {error}"),
                })
            }
        }
    }

    /// Evaluate the auto-revert policy for a just-finished run and, if it
    /// triggered, restore the most recent comparable (last-good) harness revision.
    ///
    /// The policy fires only when it is enabled and this run's harness revision
    /// differs from a comparable finished run for the same target *and* this
    /// run's peak edge coverage dropped by at least the configured percentage
    /// versus a prior run with the same target, engine, budget, resources,
    /// sanitizer, corpus location, environment, and engine arguments. The
    /// restore reuses [`Self::revert_harness_from_run`], so exact-artifact
    /// activation is HITL-gated exactly like a manual revert -- a denied approval
    /// simply leaves the harness unchanged. Returns the outcome only when the
    /// revert applied.
    pub(super) async fn maybe_auto_revert(
        &self,
        project: &Path,
        target: &str,
        this_run_id: Uuid,
        this_edges: u64,
        this_rev: Option<&str>,
        this_binary: Option<&str>,
    ) -> Option<AutoRevertOutcome> {
        let policy = match self.effective_auto_revert_policy(project).await {
            Ok(policy) => policy,
            Err(error) => {
                tracing::warn!(%error, "auto-revert could not read its effective policy");
                return None;
            }
        };
        if !policy.enabled {
            return None;
        }
        let store = self.store.as_ref()?;
        // Without a recorded revision we cannot attribute a change to a harness.
        let this_rev = this_rev.filter(|r| !r.is_empty())?;
        // The most recent comparable finished run for this same target, before
        // this one, that recorded edge coverage and a harness revision.
        let key = project.to_string_lossy().to_string();
        let mut runs = match store.list_runs(Some(&key)).await {
            Ok(runs) => runs,
            Err(error) => {
                tracing::warn!(%error, "auto-revert could not read comparable runs");
                return None;
            }
        };
        runs.sort_by_key(|r| std::cmp::Reverse(r.started_at));
        let this_run = runs.iter().find(|r| r.id == this_run_id).cloned()?;
        let this_config = this_run.config.as_ref()?;
        if this_run.status != RunStatus::Done || this_run.kind != RunKind::Campaign {
            return None;
        }
        let this_context = this_run
            .context_rev
            .as_deref()
            .filter(|value| !value.is_empty())?;
        let this_harness_id = this_run.config.as_ref()?.harness_id;
        // Resolve the target through the run's persisted harness rather than
        // re-discovering it as C. This keeps C++, Rust, and future language runs
        // eligible for the same rollback policy.
        let target_id = match self.run_target_id(store, &this_run).await {
            Ok(Some(target_id)) => target_id,
            Ok(None) => return None,
            Err(error) => {
                tracing::warn!(%error, "auto-revert could not resolve the current run target");
                return None;
            }
        };
        let mut prev = None;
        for r in runs {
            if r.id == this_run_id
                || r.status != RunStatus::Done
                || r.kind != RunKind::Campaign
                || r.edges.is_none()
                || r.harness_rev.is_none()
                || r.harness_rev.as_deref() == Some(this_rev)
                || r.context_rev.as_deref() != Some(this_context)
            {
                continue;
            }
            if r.started_at >= this_run.started_at {
                continue;
            }
            let Some(previous_config) = r.config.as_ref() else {
                continue;
            };
            if !auto_revert_baseline_compatible(previous_config, this_config) {
                continue;
            }
            let candidate_target = match self.run_target_id(store, &r).await {
                Ok(candidate_target) => candidate_target,
                Err(error) => {
                    tracing::warn!(%error, "auto-revert could not resolve a baseline run target");
                    return None;
                }
            };
            if candidate_target == Some(target_id) {
                prev = Some(r);
                break;
            }
        }
        let prev = prev?;
        let prev_rev = prev.harness_rev.clone().unwrap_or_default();
        let prev_edges = prev.edges.unwrap_or(0);
        let drop_pct = auto_revert_decision(
            &prev_rev,
            this_rev,
            prev_edges,
            this_edges,
            policy.threshold_pct,
        )?;

        let prev_id = prev.id.to_string();
        let outcome = |reverted: bool| AutoRevertOutcome {
            reverted_to_run: prev_id.clone(),
            from_rev: this_rev.to_owned(),
            to_rev: prev_rev.clone(),
            previous_edges: prev_edges,
            regressed_edges: this_edges,
            drop_pct,
            reverted,
        };

        // Notify-only: report the regression (journal + surfaced outcome) but do
        // not touch the harness. This is the safe default for headless/scheduled
        // campaigns, which run permissively and would otherwise mutate unattended.
        if policy.notify_only {
            let detail = format!(
                "coverage dropped {drop_pct:.1}% ({this_edges} < {prev_edges} edges) after harness {this_rev}; comparable last-good {prev_rev} is run {prev_id} (notify-only, not restored)"
            );
            tracing::warn!("auto-revert (notify-only): {detail}");
            self.run_journal
                .note(this_run_id, "auto-revert-notify", &detail);
            let out = outcome(false);
            self.persist_auto_revert_event(project, target, this_run_id, &out)
                .await;
            return Some(out);
        }

        // Regression confirmed: restore the comparable baseline's harness. The
        // recompile is HITL-gated inside `harness_compile`; if approval is denied
        // the active canonical revision and binary remain unchanged.
        let this_binary = this_binary.filter(|digest| !digest.is_empty())?;
        match self
            .revert_harness_from_run_if_current(
                &prev_id,
                Some(CurrentHarnessEvidence {
                    id: this_harness_id,
                    source_sha256: this_rev,
                    binary_sha256: this_binary,
                }),
            )
            .await
        {
            Ok(_) => {
                let detail = format!(
                    "coverage dropped {drop_pct:.1}% ({this_edges} < {prev_edges} edges) after harness {this_rev} -> restored comparable baseline {prev_rev} from run {prev_id}"
                );
                tracing::warn!("auto-revert: {detail}");
                self.run_journal.note(this_run_id, "auto-revert", &detail);
                let out = outcome(true);
                self.persist_auto_revert_event(project, target, this_run_id, &out)
                    .await;
                Some(out)
            }
            Err(e) => {
                tracing::warn!("auto-revert declined or failed: {e}");
                None
            }
        }
    }

    /// Persist an auto-revert firing to the durable audit trail (best-effort).
    async fn persist_auto_revert_event(
        &self,
        project: &Path,
        target: &str,
        this_run_id: Uuid,
        out: &AutoRevertOutcome,
    ) {
        let Some(store) = self.store.as_ref() else {
            return;
        };
        let ev = AutoRevertEvent {
            id: Uuid::new_v4().to_string(),
            ts: Utc::now().to_rfc3339(),
            project_root: project.to_string_lossy().to_string(),
            target: target.to_owned(),
            run_id: this_run_id.to_string(),
            from_rev: out.from_rev.clone(),
            to_rev: out.to_rev.clone(),
            previous_edges: out.previous_edges,
            regressed_edges: out.regressed_edges,
            drop_pct: out.drop_pct,
            reverted: out.reverted,
        };
        if let Err(e) = store.record_auto_revert_event(&ev).await {
            tracing::warn!("failed to record auto-revert event: {e}");
        }
    }

    /// Store `text` as the operator's dictionary for `target`. Every later run
    /// of the target puts these tokens ahead of the ones extracted from
    /// source. Returns the number of distinct tokens stored.
    ///
    /// # Errors
    /// Returns [`ClassifiedError::Validation`] naming the line when `text` is
    /// not a dictionary the engines accept, and `ClassifiedError` when the
    /// workspace cannot be prepared or written.
    pub async fn set_user_dictionary(
        &self,
        project: &Path,
        target: &str,
        text: &str,
    ) -> Result<usize, ClassifiedError> {
        let tokens = hf_engine::dict::parse_user_dict(text)
            .map_err(|error| ClassifiedError::Validation(format!("invalid dictionary: {error}")))?;
        // Stored normalized: the file an engine later reads is the one this
        // parser produced, not the operator's bytes.
        self.write_user_dictionary(project, target, &hf_engine::dict::render_dict(&tokens))
            .await?;
        Ok(tokens.len())
    }

    /// Remove the operator's dictionary for `target`; later runs use only the
    /// tokens extracted from source.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when the workspace cannot be prepared or
    /// written.
    pub async fn clear_user_dictionary(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<(), ClassifiedError> {
        if read_user_dictionary(&workspace_dir(project, target)).is_none() {
            return Ok(());
        }
        self.write_user_dictionary(project, target, "").await
    }

    /// The operator's stored dictionary for `target`, in engine format, or
    /// `None` when none is set.
    #[must_use]
    pub fn user_dictionary(&self, project: &Path, target: &str) -> Option<String> {
        read_user_dictionary(&workspace_dir(project, target))
    }

    async fn write_user_dictionary(
        &self,
        project: &Path,
        target: &str,
        body: &str,
    ) -> Result<(), ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let workspace = prepare_target_workspace(project, target)?;
        replace_workspace_file(
            &workspace,
            Path::new(USER_DICTIONARY_FILE),
            std::io::Cursor::new(body.as_bytes()),
            None,
        )
        .map_err(|error| {
            ClassifiedError::Internal(format!("could not store the user dictionary: {error}"))
        })?;
        Ok(())
    }

    /// Build the engine dictionary flags for a run: extract the static
    /// dictionary from the target sources, augment it with LLM-proposed tokens
    /// under `policy`, and return the engine-specific `-dict`/`-x`/`-w` args
    /// (empty when no dictionary was built).
    ///
    /// # Errors
    /// Returns the [`AiPolicy::Require`] errors of
    /// [`Self::augment_dictionary_llm`] so they fail run staging.
    async fn build_run_dictionary_args(
        &self,
        project: &Path,
        target: &str,
        workspace: &Path,
        engine: EngineKind,
        policy: AiPolicy,
    ) -> Result<Vec<String>, ClassifiedError> {
        let dict_name = "fuzzer.dict";
        let Some(dict_path) = build_workspace_dictionary(workspace, dict_name) else {
            return Ok(Vec::new());
        };
        // Best-effort and provider-gated; a failure leaves the static
        // dictionary in place (Require makes the specified failures errors).
        self.augment_dictionary_llm(project, target, &dict_path, policy)
            .await?;
        Ok(hf_engine::dict::dict_run_args(
            engine,
            &format!("/work/{dict_name}"),
        ))
    }

    /// Merge LLM-proposed dictionary tokens into the static dictionary at
    /// `dict_path`: format keywords / magic sequences the lexical scan may
    /// miss. The prompt names the target's own definition and the tokens the
    /// static dictionary already contains, is retained in
    /// `dictionary_llm_drafts` before dispatch, and its response after
    /// (Engineering Protocol 2.13). The latest completed draft for the same
    /// static dictionary is reused without a provider call; every failure
    /// leaves the static dictionary intact.
    ///
    /// `policy`: `Off` skips augmentation entirely (no dispatch, no rows);
    /// `Require` turns a missing provider, an unresolvable target, or a
    /// retention/storage failure into an `Err` so run staging fails instead of
    /// silently staging the static dictionary; `Auto` keeps the silent skips.
    /// A failed model call stays a warned skip under every policy: the static
    /// dictionary is a valid run input and the failure is not one of the
    /// silent outcomes `Require` exists to refuse.
    ///
    /// # Errors
    /// Returns a `ClassifiedError` only under [`AiPolicy::Require`].
    async fn augment_dictionary_llm(
        &self,
        project: &Path,
        target: &str,
        dict_path: &Path,
        policy: AiPolicy,
    ) -> Result<(), ClassifiedError> {
        use hf_core::provider::{ChatRequest, LlmProvider as _};
        use hf_core::types::Message;

        if policy == AiPolicy::Off {
            return Ok(());
        }
        // Without a store the model-visible prompt cannot be retained, so no
        // augmentation happens (Engineering Protocol 2.13): the static
        // dictionary stays as extracted.
        let Some(store) = self.store() else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Storage(
                    "dictionary augmentation was required but no persistent store is \
                     configured to retain the prompt"
                        .to_owned(),
                ));
            }
            return Ok(());
        };
        let Some(pool) = self.provider_pool() else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Provider(
                    "dictionary augmentation was required but no LLM provider is \
                     configured; configure one in providers.toml or set HF_PROVIDER_API_KEY"
                        .to_owned(),
                ));
            }
            return Ok(());
        };
        // The dictionary sits in the target's workspace, which a build of the
        // target can write while the model is asked below: it is read here,
        // and replaced after, without following a link at its name.
        let staged = dict_path.parent().zip(dict_path.file_name());
        let read_staged = || -> Option<String> {
            use std::io::Read as _;
            let (workspace, name) = staged?;
            let mut text = String::new();
            super::workspace_file::open_workspace_file(workspace, Path::new(name))
                .ok()?
                .read_to_string(&mut text)
                .ok()?;
            Some(text)
        };
        let Some(static_text) = read_staged() else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Storage(format!(
                    "dictionary augmentation was required but the staged dictionary at \
                     '{}' could not be read",
                    dict_path.display()
                )));
            }
            return Ok(());
        };
        let mut tokens = hf_engine::dict::parse_dict(&static_text);
        // An uncanonicalizable root cannot key the durable draft.
        let Ok(root) = canonical_project_root(project) else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Storage(
                    "dictionary augmentation was required but the project root could not \
                     be canonicalized to key the retained prompt"
                        .to_owned(),
                ));
            }
            return Ok(());
        };
        let candidate = match self
            .resolve_target_candidate_any_language(project, target)
            .await
        {
            Ok(Some(candidate)) => candidate,
            // An unresolvable target has no definition to show the model.
            Ok(None) => {
                if policy == AiPolicy::Require {
                    return Err(ClassifiedError::Validation(format!(
                        "dictionary augmentation was required but target '{target}' could \
                         not be resolved"
                    )));
                }
                return Ok(());
            }
            Err(error) => {
                if policy == AiPolicy::Require {
                    return Err(ClassifiedError::Validation(format!(
                        "dictionary augmentation was required but target '{target}' could \
                         not be resolved: {error}"
                    )));
                }
                tracing::warn!("dictionary target '{target}' resolution failed: {error}");
                return Ok(());
            }
        };
        // An unreadable definition leaves the static dictionary as extracted.
        let Some(definition) = read_target_definition(&root, &candidate) else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Validation(format!(
                    "dictionary augmentation was required but the definition of target \
                     '{target}' could not be read"
                )));
            }
            return Ok(());
        };
        let project_root = root.to_string_lossy().into_owned();
        let signature = format!("{:x}", Sha256::digest(static_text.as_bytes()));
        let reused = match store
            .latest_completed_dictionary_llm_draft(&project_root, target, &signature)
            .await
        {
            Ok(draft) => draft,
            Err(error) => {
                // A failed reuse lookup degrades to a fresh dispatch; the
                // insert below fails loudly if the store stays broken.
                tracing::warn!("dictionary draft reuse lookup failed: {error}");
                None
            }
        };
        let llm_tokens = if let Some(response) = reused.and_then(|draft| draft.response) {
            hf_engine::dict::parse_dict(&response)
        } else {
            let prompt = hf_prompt::render_dictionary_prompt(target, &definition.excerpt, &tokens);
            if prompt.len() > hf_storage::MAX_DICTIONARY_LLM_DRAFT_BYTES {
                if policy == AiPolicy::Require {
                    return Err(ClassifiedError::Storage(format!(
                        "dictionary augmentation was required but the prompt for '{target}' \
                         exceeds the retained size"
                    )));
                }
                tracing::warn!(
                    "dictionary prompt for '{target}' exceeds the retained size; augmentation skipped"
                );
                return Ok(());
            }
            let record = hf_storage::DictionaryLlmDraftRecord {
                id: Uuid::new_v4(),
                project_root,
                target: target.to_owned(),
                static_dict_sha256: signature,
                prompt,
                response: None,
                created_at: Utc::now(),
                completed_at: None,
            };
            if let Err(error) = store.begin_dictionary_llm_draft(&record).await {
                if policy == AiPolicy::Require {
                    return Err(ClassifiedError::Storage(format!(
                        "dictionary augmentation was required but the prompt for '{target}' \
                         could not be retained: {error}"
                    )));
                }
                tracing::warn!(
                    "dictionary prompt for '{target}' not retained; augmentation skipped: {error}"
                );
                return Ok(());
            }
            let provider = LlmProviderBridge::new(pool)
                .with_diagnostics(Arc::clone(&self.diagnostics), "dict_gen");
            let request = ChatRequest::from_messages(vec![Message::user(record.prompt.clone())]);
            let response = match provider.chat_completion(&request).await {
                Ok(response) => response.text().to_owned(),
                Err(error) => {
                    tracing::warn!("LLM dictionary generation for '{target}' failed: {error}");
                    return Ok(());
                }
            };
            if let Err(error) = store
                .complete_dictionary_llm_draft(record.id, &response, Utc::now())
                .await
            {
                if policy == AiPolicy::Require {
                    return Err(ClassifiedError::Storage(format!(
                        "dictionary augmentation was required but the response for '{target}' \
                         could not be retained: {error}"
                    )));
                }
                // The prompt is retained; only the raw response is
                // missing. The parsed tokens still merge below.
                tracing::warn!("dictionary response for '{target}' not retained: {error}");
            }
            hf_engine::dict::parse_dict(&response)
        };
        if llm_tokens.is_empty() {
            return Ok(());
        }
        let mut seen: std::collections::HashSet<Vec<u8>> = tokens.iter().cloned().collect();
        let mut added = 0usize;
        for token in llm_tokens {
            if seen.insert(token.clone()) {
                tokens.push(token);
                added += 1;
            }
        }
        if added == 0 {
            return Ok(());
        }
        let merged = hf_engine::dict::render_dict(&tokens);
        let written = match staged {
            Some((workspace, name)) => super::workspace_file::replace_workspace_file(
                workspace,
                Path::new(name),
                std::io::Cursor::new(merged.into_bytes()),
                None,
            )
            .map(|_| ()),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the staged dictionary has no file name",
            )),
        };
        match written {
            Ok(()) => {
                tracing::info!("merged {added} LLM-proposed dictionary token(s) for '{target}'");
            }
            Err(error) => {
                if policy == AiPolicy::Require {
                    return Err(ClassifiedError::Storage(format!(
                        "dictionary augmentation was required but the augmented dictionary \
                         could not be staged: {error}"
                    )));
                }
                tracing::warn!("failed to write augmented dictionary: {error}");
            }
        }
        Ok(())
    }

    /// Run a fuzzer to termination and notify event-driven schedules about the
    /// outcome: `run.completed` on success (cancellation included), `run.failed`
    /// when a started run terminates with a failure -- an error, or a run the
    /// sandbox wall-clock cap stopped, which keeps its summary but is stored
    /// `Failed`. Errors before the run becomes durable are rejections, not run
    /// failures, and emit nothing.
    ///
    /// `policy` governs the run's LLM dictionary augmentation (see
    /// [`Self::augment_dictionary_llm`]).
    async fn run_fuzzer_with_started(
        &self,
        project: &Path,
        target: &str,
        resolved: crate::config::ResolvedFuzzingRun,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
        on_started: &(dyn Fn(Uuid) + Send + Sync),
        replay: Option<ReplayProvenance>,
        policy: AiPolicy,
    ) -> Result<RunSummary, ClassifiedError> {
        let engine = resolved.engine;
        // Capture the run id once the run is durable so a failure event can
        // name it.
        let started_run = std::sync::Arc::new(std::sync::Mutex::new(None));
        let captured = std::sync::Arc::clone(&started_run);
        let replay_note = replay.clone();
        let tracked_started = move |run_id: Uuid| {
            if let Ok(mut slot) = captured.lock() {
                *slot = Some(run_id);
            }
            if let Some(provenance) = &replay_note {
                self.run_journal.note(
                    run_id,
                    "replay",
                    &format!(
                        "replays run {} with seed {}",
                        provenance.original_run_id, provenance.seed
                    ),
                );
            }
            on_started(run_id);
        };
        let result = self
            .run_fuzzer_with_started_inner(
                project,
                target,
                resolved,
                on_progress,
                &tracked_started,
                replay,
                policy,
            )
            .await;
        match &result {
            Ok(summary) if userspace_terminal_status(summary.termination) == RunStatus::Failed => {
                self.emit_scheduler_event(
                    crate::scheduler::EVENT_RUN_FAILED,
                    serde_json::json!({
                        "project": project.display().to_string(),
                        "target": target,
                        "run_id": summary.run_id.to_string(),
                        "engine": engine.as_str(),
                        "error": "the sandbox wall-clock cap stopped the run before the fuzzer ended it",
                    }),
                )
                .await;
            }
            Ok(summary) => {
                self.emit_scheduler_event(
                    crate::scheduler::EVENT_RUN_COMPLETED,
                    serde_json::json!({
                        "project": project.display().to_string(),
                        "target": target,
                        "run_id": summary.run_id.to_string(),
                        "engine": engine.as_str(),
                        "edges": summary.edges,
                        "execs": summary.execs,
                        "execs_total": summary.execs_total,
                        "crashes": summary.crashes,
                        "hangs": summary.hangs,
                        "termination": summary.termination,
                    }),
                )
                .await;
            }
            Err(error) => {
                let run_id = started_run.lock().ok().and_then(|slot| *slot);
                if let Some(run_id) = run_id {
                    self.emit_scheduler_event(
                        crate::scheduler::EVENT_RUN_FAILED,
                        serde_json::json!({
                            "project": project.display().to_string(),
                            "target": target,
                            "run_id": run_id.to_string(),
                            "engine": engine.as_str(),
                            "error": error.to_string(),
                        }),
                    )
                    .await;
                }
            }
        }
        result
    }

    async fn prepare_userspace_run(
        &self,
        project: &Path,
        target: &str,
        resolved: crate::config::ResolvedFuzzingRun,
        qualified: &Harness,
        workspace: &Path,
        corpus_dir: PathBuf,
        replay: Option<ReplayProvenance>,
        policy: AiPolicy,
    ) -> Result<PreparedUserspaceRun, ClassifiedError> {
        verify_current_run_harness(target, &resolved, qualified)?;
        let engine = resolved.engine;
        // CmpLog is a build-and-run pair: the run opts in, and the promoted
        // harness revision must carry the recorded companion build. Checked
        // before any staging so an opted-in run without one fails fast.
        // `resolved.cmplog` is already false for non-AFL++ engines (policy
        // resolution), and replays skip this check: their companion arrives
        // with the retained inputs, not from the live workspace.
        let cmplog_companion = if resolved.cmplog {
            Some(require_cmplog_companion(target, qualified, workspace)?)
        } else {
            None
        };
        let historical = replay
            .as_ref()
            .is_some_and(|value| value.inputs == ReplayInputs::Retained);
        let extra_args = if historical {
            Vec::new()
        } else {
            self.build_run_dictionary_args(project, target, workspace, engine, policy)
                .await?
        };
        let mut config = FuzzRunConfig {
            harness_id: qualified.id,
            engine,
            duration: Some(std::time::Duration::from_secs(resolved.duration_secs)),
            max_mem_mb: resolved.max_mem_mb,
            max_cpus: resolved.max_cpus,
            seed_corpus: Some(corpus_dir),
            sanitizer: qualified.sanitizer,
            env: Vec::new(),
            extra_args,
            seed: resolved.seed,
            replay_of: None,
            input_manifest_sha256: None,
            input_timeout: Some(std::time::Duration::from_millis(resolved.timeout_ms)),
            resume: resolved.resume,
            cmplog: resolved.cmplog,
            stdin_input: super::triage::CrashReplay::of_source(Some(&qualified.source))
                .stdin_input(engine),
            fuzz_test: super::go_corpus::fuzz_test_of(engine, &qualified.source)?,
        };
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("fuzz runs require the persistent service store".to_owned())
        })?;
        if !historical
            && engine == EngineKind::LibFuzzer
            && approved_with_known_findings(store, qualified).await?
        {
            super::continue_past_known_findings(&mut config);
        }
        #[cfg(feature = "proof-carrying")]
        super::function_coverage::configure(&mut config, qualified, false);
        let mut record = RunRecord::new(
            project.to_string_lossy().to_string(),
            engine,
            None,
            Utc::now(),
        );
        replay_settings::assign_replay_settings(record.id, replay.as_ref(), &mut config);
        let (artifacts, sandbox_image) = if let Some(provenance) = replay
            .as_ref()
            .filter(|value| value.inputs == ReplayInputs::Retained)
        {
            let original = store
                .get_run(provenance.original_run_id)
                .await?
                .ok_or_else(|| ClassifiedError::Validation("replay run disappeared".to_owned()))?;
            let retained = original.config.ok_or_else(|| {
                ClassifiedError::Validation("replay config disappeared".to_owned())
            })?;
            if retained.input_manifest_sha256 != provenance.input_manifest_sha256 {
                return Err(ClassifiedError::Validation(
                    "Replay inputs changed. Review the replay again.".to_owned(),
                ));
            }
            let (artifacts, image) = stage_replay_artifacts(
                workspace,
                record.id,
                provenance.original_run_id,
                &retained,
            )?;
            config = retained;
            config.replay_of = Some(provenance.original_run_id);
            config.input_manifest_sha256 = None;
            // A replay re-executes the exact retained inputs on a fresh output
            // tree: it must not continue the session the original run resumed,
            // or the "same inputs" claim stops meaning anything.
            config.resume = false;
            (
                artifacts,
                hf_core::runtime::ImmutableImageReference::from_sha256_id(image)?,
            )
        } else {
            let image = resolve_run_sandbox_image(self.runtime.as_ref()).await?;
            self.verify_harness_dispatch_image(project, qualified, Some(image.reference()))
                .await?;
            let artifacts = stage_run_artifacts(
                workspace,
                record.id,
                &qualified.source,
                &workspace.join(harness_binary_name(target)),
                cmplog_companion.as_deref(),
            )?;
            (artifacts, image)
        };
        // The staged run root exists and nothing durable references it yet:
        // every failure below removes it through this one guard instead of a
        // hand-copied cleanup block, and the disarm at the reservation hands
        // ownership to the run's own lifecycle.
        let mut staged_run_root = super::guards::StagedRunRootGuard::new(&artifacts);
        if !historical {
            super::retained_inputs::capture_workspace(
                workspace,
                &artifacts.input_host.join("workspace"),
            )?;
        }
        super::managed_mutator::stage(
            qualified,
            &artifacts,
            &mut config,
            sandbox_image.reference(),
            historical,
            false,
        )?;
        let context = captured_run_context_digests(
            &artifacts.source_context_host,
            &artifacts.initial_corpus_host,
            sandbox_image.sha256(),
        )?;
        retain_run_context(&mut record, context);
        verify_staged_qualification(qualified, &artifacts)?;
        verify_run_artifacts(&artifacts)?;
        if engine == EngineKind::GoNative {
            // Go reads its corpus only from its own encoded fuzz cache.
            super::go_corpus::stage_seeds(
                &artifacts.corpus_host,
                &artifacts.output_host,
                &qualified.source,
            )?;
        }
        // AFL++ session resume: continue the newest compatible output tree
        // (same project workspace, engine, harness binary) inside this run's
        // own fresh output directory. The tree is staged before the run row is
        // inserted, so a failure leaves no persisted run behind; the outcome
        // (donor or cold start) is journaled once the run is durable.
        let mut resumed_from = None;
        if engine == EngineKind::AflPlusPlus && config.resume {
            let donor = super::staging::afl_resume_donor(
                store,
                workspace,
                &record.project_root,
                &artifacts.binary_sha256,
                record.id,
            )
            .await?;
            if let Some((donor_run, donor_tree)) = donor {
                super::staging::copy_afl_resume_tree(&donor_tree, &artifacts.output_host)?;
                resumed_from = Some(donor_run);
            }
        }
        let previous_run_id = replay
            .as_ref()
            .filter(|value| value.inputs == ReplayInputs::Retained)
            .map(|value| value.original_run_id);
        super::retained_inputs::stage_run_mountpoints(
            &artifacts.input_host,
            record.id,
            previous_run_id,
        )?;
        #[cfg(feature = "proof-carrying")]
        super::function_coverage::stage_input_workspace(
            &config,
            &artifacts.input_host.join("workspace"),
            historical,
        )?;
        super::retained_inputs::seal(
            &artifacts.input_host,
            sandbox_image.reference(),
            &mut config,
        )?;
        record.config = Some(config.clone());
        let mut sandbox = run_sandbox_options(
            &artifacts,
            Some(sandbox_image.reference().to_owned()),
            engine,
        );
        sandbox
            .extra_mounts
            .push(hf_core::runtime::SandboxMount::read_only(
                artifacts.input_host.clone(),
                format!("/work/runs/{}/input", record.id),
            ));
        #[cfg(feature = "proof-carrying")]
        super::function_coverage::prepare(&config, &artifacts, &mut sandbox)?;
        record.status = RunStatus::Running;
        record.harness_rev = Some(artifacts.source_sha256.clone());
        record.binary_rev = Some(artifacts.binary_sha256.clone());
        record.evidence_dir = Some(workspace_relative_record(&artifacts.output_relative));
        let run_id = record.id;
        store
            .insert_run(&record)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        // The reservation references the staged tree: it is durable run
        // evidence now, and the failures below mark the run rather than
        // removing what it references.
        staged_run_root.disarm();
        self.run_journal.open_run(run_id, project, target, engine);
        if config.cmplog {
            // Cost visibility (roadmap P2 guardrail note): CmpLog runs the
            // companion on interesting inputs, so throughput drops; the run is
            // the same authorized sandboxed run, so no new approval exists.
            self.run_journal.note(
                run_id,
                "afl-cmplog",
                "CmpLog/redqueen active: afl-fuzz drives the recorded companion binary via -c; \
                 expect lower exec/s on interesting inputs",
            );
        }
        match resumed_from {
            Some(donor) => {
                tracing::info!(%run_id, %donor, "resuming AFL++ session tree");
                self.run_journal.note(
                    run_id,
                    "afl-resume",
                    &format!("continues the AFL++ session output tree of run {donor}"),
                );
            }
            None if engine == EngineKind::AflPlusPlus && config.resume => {
                tracing::info!(%run_id, "resume requested but no prior AFL++ session; cold start");
                self.run_journal.note(
                    run_id,
                    "afl-resume",
                    "resume requested, but no compatible prior AFL++ session exists; cold start",
                );
            }
            None => {}
        }
        if let Err(error) = ensure_run_journal_durable(&self.run_journal) {
            store
                .set_run_status(run_id, RunStatus::Failed, Some(Utc::now()))
                .await
                .map_err(|status_error| ClassifiedError::Storage(status_error.to_string()))?;
            return Err(error);
        }
        let persistence = PersistedRunGuard::new(
            Arc::clone(store),
            Some(Arc::clone(&self.run_journal)),
            run_id,
        );
        if let Err(error) = store
            .set_run_harness_source(run_id, &qualified.source)
            .await
        {
            let failure_recorded = store
                .set_run_status(run_id, RunStatus::Failed, Some(Utc::now()))
                .await;
            if failure_recorded.is_ok() {
                self.run_journal.close_run(run_id);
            }
            return Err(ClassifiedError::Storage(error.to_string()));
        }
        Ok(PreparedUserspaceRun {
            config,
            record,
            artifacts,
            sandbox,
            persistence,
        })
    }
    /// Reconcile the caller's target spelling with the workspace that holds
    /// the active harness.
    ///
    /// Harness workspaces are keyed by the spelling the promoting flow used,
    /// so a harness promoted under a file-qualified selector
    /// (`src/parser.c::parse`, the work-order and disambiguation flows) is
    /// invisible to a bare-symbol run unless the spelling is resolved first.
    /// The exact spelling wins when its workspace holds the marker (replays
    /// and re-runs keep their retained selector); otherwise the resolved
    /// candidate's qualified spelling is probed. Anything unresolved passes
    /// through unchanged so the run's own admission error names what the
    /// caller actually asked for.
    async fn resolve_run_target_selector(&self, project: &Path, target: &str) -> String {
        if crate::container::workspace::workspace_has_active_harness(project, target) {
            return target.to_owned();
        }
        let Some(store) = self.store.as_ref() else {
            return target.to_owned();
        };
        // Swallowed: a store read failure here must not preempt the run's own
        // admission error, which names the requested target.
        let Ok(targets) = store.list_targets(&project.to_string_lossy()).await else {
            return target.to_owned();
        };
        match select_target_candidate(&targets, target) {
            Ok(Some(candidate)) => {
                let qualified = qualified_target_selector(candidate);
                if qualified != target
                    && crate::container::workspace::workspace_has_active_harness(
                        project, &qualified,
                    )
                {
                    qualified
                } else {
                    target.to_owned()
                }
            }
            _ => target.to_owned(),
        }
    }

    async fn run_fuzzer_with_started_inner(
        &self,
        project: &Path,
        target: &str,
        resolved: crate::config::ResolvedFuzzingRun,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
        on_started: &(dyn Fn(Uuid) + Send + Sync),
        replay: Option<ReplayProvenance>,
        policy: AiPolicy,
    ) -> Result<RunSummary, ClassifiedError> {
        const MAX_RAW_COVERAGE_SAMPLES: usize = 10_000;
        let workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();
        // A promoted harness may live under a file-qualified selector while
        // the caller asked for the bare symbol (or vice versa); the whole run
        // pipeline keys its workspace off this spelling, so resolve it once
        // here.
        let resolved_target = self.resolve_run_target_selector(project, target).await;
        let target = resolved_target.as_str();

        #[cfg(feature = "campaign-health")]
        let campaign_health_settings = crate::config::effective_campaign_health_settings()
            .map_err(|error| {
                ClassifiedError::Validation(format!("campaign health settings: {error}"))
            })?;

        let (engine, duration_secs) = (resolved.engine, resolved.duration_secs);

        let target_revision = self.acquire_target_revision(project, target).await?;
        let historical = replay
            .as_ref()
            .is_some_and(|value| value.inputs == ReplayInputs::Retained);
        let qualified = self
            .campaign_harness(project, target, engine, replay.as_ref())
            .await?;
        self.authorize_recorded(
            Action::RunFuzzer {
                engine: format!("{engine:?}"),
                duration_secs,
            },
            "run_fuzzer",
            Some(project),
        )
        .await?;
        ensure_run_journal_durable(&self.run_journal)?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = ensure_workspace_directory(&workspace, Path::new("corpus"))?;

        if !historical {
            userspace_harness_binary(&workspace, target)?;
            if engine == EngineKind::AflPlusPlus && !holds_usable_seed(&corpus_dir)? {
                // AFL++ aborts on a corpus without one non-empty file, and a
                // target fuzzed for the first time has none.
                self.generate_seeds_locked(project, target).await?;
            }
        }

        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("fuzz runs require the persistent service store".to_owned())
        })?;
        let PreparedUserspaceRun {
            config: run_cfg,
            record: run_record,
            artifacts,
            sandbox,
            persistence: mut persisted_run,
        } = self
            .prepare_userspace_run(
                project,
                target,
                resolved,
                &qualified,
                &workspace,
                corpus_dir.clone(),
                replay,
                policy,
            )
            .await?;
        let run_id = run_record.id;

        // Register a cancellation token so `request_run_cancel(run_id)` can stop this
        // run cooperatively. `ActiveRunGuard` removes it again when this scope
        // ends -- crucially, even if the `run_fuzzer` future is dropped/aborted
        // (e.g. wrapped in a `timeout`) rather than returning normally. A plain
        // post-await removal would leak the entry on abort, leaving a phantom
        // run that `active_run_ids` reports and `request_run_cancel` can never clear.
        let (cancel, _active_run_guard) = self.register_active_run(run_id);
        #[cfg(feature = "campaign-health")]
        if !self
            .campaign_telemetry
            .prepare_with_limit(run_id, campaign_health_settings.max_live_samples)
        {
            return Err(ClassifiedError::Internal(format!(
                "campaign telemetry run '{run_id}' could not be prepared"
            )));
        }
        #[cfg(feature = "campaign-health")]
        let campaign_health_monitor = crate::container::health_monitor::RunHealthMonitor::start(
            self.clone(),
            Arc::clone(&self.campaign_telemetry),
            run_id,
            std::time::Duration::from_secs(campaign_health_settings.assessment_interval_secs),
            campaign_health_settings,
        );
        // The run is durable and cancellable at this point. Non-blocking
        // presentation transports may now return the exact UUID; no engine
        // process has been launched yet.
        on_started(run_id);

        // Watch edge readings for stagnation while forwarding every event.
        // A malformed oxfuzz.toml fails here like it already did at the
        // fuzzing-settings preflight that admitted this run.
        let feedback = CoverageFeedback::new(
            run_id,
            crate::config::coverage_stagnation_policy()
                .map_err(|error| ClassifiedError::Validation(format!("oxfuzz.toml: {error}")))?,
            on_progress,
        );
        // Accumulate an intra-run coverage/throughput time series live, so the
        // run's coverage curve can be charted later. Each fuzzer stats line emits
        // an EdgesCovered then an ExecsPerSec event; pair them and stamp the
        // elapsed time.
        let series: std::sync::Arc<std::sync::Mutex<Vec<(f64, u64, f64)>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let last_edges = std::sync::atomic::AtomicU64::new(0);
        let run_started = std::time::Instant::now();
        let series_w = std::sync::Arc::clone(&series);
        #[cfg(feature = "campaign-health")]
        let campaign_telemetry = Arc::clone(&self.campaign_telemetry);
        let watched = |p: FuzzProgress| {
            use std::sync::atomic::Ordering::Relaxed;
            match &p {
                FuzzProgress::EdgesCovered(v) => {
                    feedback.on_edges(*v);
                    last_edges.store(*v, Relaxed);
                }
                FuzzProgress::ExecsPerSec(v) => {
                    let t = run_started.elapsed().as_secs_f64();
                    let e = last_edges.load(Relaxed);
                    if let Ok(mut s) = series_w.lock() {
                        if s.len() < MAX_RAW_COVERAGE_SAMPLES {
                            s.push((t, e, *v));
                        } else if let Some(last) = s.last_mut() {
                            *last = (t, e, *v);
                        }
                    }
                }
                _ => {}
            }
            #[cfg(feature = "campaign-health")]
            campaign_telemetry.observe_progress(run_id, &p, Utc::now());
            on_progress(p);
        };
        #[cfg(feature = "campaign-health")]
        let managed_invocation = self.campaign_telemetry.register_invocation(run_id)?;
        let output_monitor_stop = CancellationToken::new();
        let output_budget_exceeded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let output_monitor = tokio::spawn(monitor_run_output(
            artifacts.output_host.clone(),
            artifacts.corpus_host.clone(),
            super::output_budget::MAX_RUN_OUTPUT_FILE_BYTES,
            cancel.clone(),
            output_monitor_stop.clone(),
            Arc::clone(&output_budget_exceeded),
        ));
        // Stream progress live: `on_progress` fires for each output line and
        // stat as the fuzzer runs, not post-hoc.
        let run_result = self
            .stream_engine_run(
                engine, historical, project, &qualified, &run_cfg, &artifacts, &sandbox, &cancel,
                &watched,
            )
            .await;
        #[cfg(feature = "campaign-health")]
        managed_invocation.finish();
        output_monitor_stop.cancel();
        // Swallowed: the monitor's only output is the `output_budget_exceeded`
        // flag; its join result carries nothing the flag does not.
        let _ = output_monitor.await;
        if let Err(error) = super::output_budget::drop_afl_variable_links(&artifacts.output_host) {
            // The markers are tolerated where they are; only a later resume of
            // this tree refuses them, and says so.
            tracing::warn!(%run_id, %error, "AFL++ variable-input markers were not removed");
        }
        if !run_artifacts_within_budget(&artifacts, super::output_budget::MAX_RUN_OUTPUT_FILE_BYTES)
            .await
        {
            output_budget_exceeded.store(true, std::sync::atomic::Ordering::Release);
        }
        if output_budget_exceeded.load(std::sync::atomic::Ordering::Acquire) {
            let primary = ClassifiedError::Sandbox(
                "fuzz run corpus/output exceeded its retained-evidence budget".to_owned(),
            );
            let error =
                Self::teardown_failed_run(store, &self.run_journal, run_id, true, primary).await;
            #[cfg(feature = "campaign-health")]
            campaign_health_monitor.finish().await;
            return Err(error);
        }
        let result = match run_result {
            Ok(result) => result,
            Err(error) => {
                let error =
                    Self::teardown_failed_run(store, &self.run_journal, run_id, true, error).await;
                #[cfg(feature = "campaign-health")]
                campaign_health_monitor.finish().await;
                return Err(error);
            }
        };
        // A run the runtime force-stopped -- cancelled, or killed at the sandbox
        // wall-clock cap -- measured real coverage but did not run its full
        // budget. Its evidence is persisted exactly like a clean run's; what it
        // is not is a fair regression baseline.
        let truncated = result.termination != hf_core::runtime::CommandTermination::Completed;
        let engine_elapsed = run_started.elapsed();

        // Keep the retained corpus immutable throughout execution. Engines
        // write only to this run's disposable snapshot/output; after the
        // sandbox exits, bounded corpus APIs preflight those discoveries and
        // atomically merge unique inputs into the live corpus.
        let retained = match merge_run_discoveries(engine, &artifacts, &corpus_dir).await {
            Ok(corpus) => corpus,
            Err(error) => {
                let error =
                    Self::teardown_failed_run(store, &self.run_journal, run_id, true, error).await;
                #[cfg(feature = "campaign-health")]
                campaign_health_monitor.finish().await;
                return Err(error);
            }
        };
        // persist_corpus derives the target from the explicit `qualified.target_id`
        // argument and `retained.entries`, never `retained.target_id`, so no
        // identity copy is needed here.
        if let Err(error) = self.persist_corpus(qualified.target_id, &retained).await {
            let error =
                Self::teardown_failed_run(store, &self.run_journal, run_id, true, error).await;
            #[cfg(feature = "campaign-health")]
            campaign_health_monitor.finish().await;
            return Err(error);
        }

        #[cfg(feature = "proof-carrying")]
        self.close_function_coverage(&run_record, &artifacts, &cancel)
            .await;
        // Best-effort edge-set capture for AFL++ runs: journaled on failure,
        // never fails the run; closeout or `runs capture-edges` can retry.
        #[cfg(feature = "run-closeout")]
        self.close_run_edge_set(&run_record, target, &cancel).await;

        // Summarize from the parsed events. Live streaming already forwarded
        // them to `on_progress`, so do not re-emit here.
        let mut metrics = match terminal_run_metrics(engine, &artifacts, &result).await {
            Ok(metrics) => metrics,
            Err(error) => {
                let error =
                    Self::teardown_failed_run(store, &self.run_journal, run_id, true, error).await;
                #[cfg(feature = "campaign-health")]
                campaign_health_monitor.finish().await;
                return Err(error);
            }
        };
        metrics.execs = super::with_live_peak(metrics.execs, &series);
        if let Err(error) =
            persist_terminal_run_evidence(store, run_record.id, &metrics, &series).await
        {
            let error =
                Self::teardown_failed_run(store, &self.run_journal, run_id, true, error).await;
            #[cfg(feature = "campaign-health")]
            campaign_health_monitor.finish().await;
            return Err(error);
        }
        let TerminalRunMetrics {
            edges,
            execs,
            execs_total,
            crashes,
            hangs,
            afl_stats,
        } = metrics;
        // The poller's last tick can lag AFL++'s final fuzzer_stats flush by
        // up to the poll interval; emit the terminal snapshot so the run
        // closes on the exact final counters.
        if let Some(stats) = afl_stats {
            watched(FuzzProgress::Stats(stats.to_engine_stats()));
        }
        let status = userspace_terminal_status(result.termination);
        let status_update = store
            .set_run_status(run_record.id, status, Some(Utc::now()))
            .await;
        if let Err(error) = status_update {
            #[cfg(feature = "campaign-health")]
            campaign_health_monitor.finish().await;
            return Err(ClassifiedError::Storage(error.to_string()));
        }
        if let Err(error) = close_run_journal(&self.run_journal, run_id) {
            let error =
                Self::teardown_failed_run(store, &self.run_journal, run_id, false, error).await;
            #[cfg(feature = "campaign-health")]
            campaign_health_monitor.finish().await;
            persisted_run.disarm();
            return Err(error);
        }
        persisted_run.disarm();
        #[cfg(feature = "campaign-health")]
        campaign_health_monitor.finish().await;
        let auto_revert = if truncated {
            None
        } else {
            drop((target_revision, workspace_operation));
            self.maybe_auto_revert(
                project,
                target,
                run_id,
                edges,
                run_record.harness_rev.as_deref(),
                run_record.binary_rev.as_deref(),
            )
            .await
        };
        Ok(RunSummary {
            run_id,
            edges,
            execs,
            execs_total,
            crashes,
            hangs,
            termination: result.termination,
            stagnation: feedback.proposal(),
            auto_revert,
            cmplog: run_cfg.cmplog,
            stopped_at_first_crash: super::stopped_at_first_crash(
                engine,
                run_cfg.max_cpus,
                run_cfg.duration,
                crashes,
                result.termination == hf_core::runtime::CommandTermination::Completed,
                engine_elapsed,
            ),
        })
    }

    /// The one failure teardown every post-reservation exit of
    /// `run_fuzzer_with_started_inner` shares.
    ///
    /// Marks the durable row `Failed`, closes its recovery journal when the row
    /// update landed, and surfaces the status-write failure only when it
    /// preempts the primary error -- the error the operator needs first.
    /// `close_journal` is `false` only on the exit whose journal close already
    /// failed, so it is not attempted twice. Callers stop the campaign health
    /// monitor after this: the monitor is feature-gated and consumed by
    /// `finish`, which a shared helper cannot express for both builds.
    async fn teardown_failed_run(
        store: &Store,
        journal: &crate::recovery::RunJournal,
        run_id: Uuid,
        close_journal: bool,
        primary: ClassifiedError,
    ) -> ClassifiedError {
        let status_update = store
            .set_run_status(run_id, RunStatus::Failed, Some(Utc::now()))
            .await;
        if close_journal && status_update.is_ok() {
            journal.close_run(run_id);
        }
        match status_update {
            Ok(()) => primary,
            Err(status_error) => ClassifiedError::Storage(status_error.to_string()),
        }
    }

    /// Execute the sandboxed engine run, streaming every parsed progress event
    /// through `watched` as it happens.
    ///
    /// AFL++ keeps its status in the bind-mounted `fuzzer_stats` file rather
    /// than stdout, so its run is additionally wrapped in a host-side poll of
    /// that file ([`poll_afl_stats_while`]) to stream the same live stats
    /// snapshots the other engines produce from their output.
    async fn stream_engine_run(
        &self,
        engine: EngineKind,
        historical: bool,
        project: &Path,
        qualified: &Harness,
        run_cfg: &FuzzRunConfig,
        artifacts: &RunArtifacts,
        sandbox: &SandboxOptions,
        cancel: &CancellationToken,
        watched: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<hf_engine::runner::RunResult, ClassifiedError> {
        let runner = hf_engine::runner::EngineRunner::new();
        let run = async {
            if !historical {
                self.verify_harness_dispatch_image(project, qualified, sandbox.image.as_deref())
                    .await?;
            }
            super::retained_inputs::verify(&artifacts.input_host, run_cfg)?;
            runner
                .run_streaming_opts(
                    engine,
                    run_cfg,
                    &artifacts.binary_container,
                    &artifacts.corpus_container,
                    &artifacts.output_container,
                    self.runtime.as_ref(),
                    &artifacts.input_host.join("workspace"),
                    sandbox,
                    cancel,
                    watched,
                )
                .await
        };
        if engine == EngineKind::AflPlusPlus {
            poll_afl_stats_while(
                run,
                &artifacts.output_host,
                ENGINE_STATS_POLL_INTERVAL,
                watched,
            )
            .await
        } else if engine == EngineKind::Honggfuzz {
            super::honggfuzz_stats::poll(
                run,
                &artifacts.output_host,
                ENGINE_STATS_POLL_INTERVAL,
                watched,
            )
            .await
        } else {
            run.await
        }
    }

    /// Run an approved fuzzing campaign end to end: discover (and pick the best
    /// target when none is given) -> require the active harness to have passed
    /// smoke qualification and explicit promotion -> seed the corpus -> loop
    /// [run -> triage -> feed crashes back] until a crash is found or
    /// `max_iterations` is reached.
    ///
    /// This is the coded orchestration the scheduler and "just fuzz this" flows
    /// use, so a scheduled campaign runs the whole pipeline rather than a single
    /// fixed run. Each iteration is bounded by `duration_secs`.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if discovery finds no target or any mandatory
    /// qualification, persistence, run, or triage step fails.
    pub async fn run_campaign(
        &self,
        project: &Path,
        target: Option<&str>,
        engine: EngineKind,
        lang: TargetLanguage,
        duration_secs: u64,
        timeout_ms: Option<u64>,
        resume: Option<bool>,
        sanitizer: Option<hf_core::target::Sanitizer>,
        cmplog: Option<bool>,
        seed: Option<u64>,
        max_iterations: usize,
    ) -> Result<CampaignOutcome, ClassifiedError> {
        let sink = |_: FuzzProgress| {};
        self.run_campaign_with_limits(
            project,
            target,
            engine,
            lang,
            duration_secs,
            timeout_ms,
            resume,
            sanitizer,
            cmplog,
            seed,
            CampaignRunLimits {
                iterations: max_iterations.max(1),
                time: None,
            },
            &sink,
        )
        .await
        .map_err(CampaignFailure::into_error)
    }

    /// Like [`Self::run_campaign`], but reports campaign-level progress:
    /// a [`FuzzProgress::LogLine`] marker at each iteration boundary plus every
    /// structured event from each iteration's run (stats snapshots, edge/rate
    /// samples, crash signals, completion).
    ///
    /// Raw engine output lines are deliberately not forwarded: a
    /// multi-iteration campaign would otherwise stream thousands of engine
    /// status lines past the one-line status renderer. [`Self::run_fuzzer`]
    /// provides the raw live view.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::run_campaign`].
    pub async fn run_campaign_observed(
        &self,
        project: &Path,
        target: Option<&str>,
        engine: EngineKind,
        lang: TargetLanguage,
        duration_secs: u64,
        timeout_ms: Option<u64>,
        resume: Option<bool>,
        sanitizer: Option<hf_core::target::Sanitizer>,
        cmplog: Option<bool>,
        seed: Option<u64>,
        max_iterations: usize,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<CampaignOutcome, ClassifiedError> {
        self.run_campaign_with_limits(
            project,
            target,
            engine,
            lang,
            duration_secs,
            timeout_ms,
            resume,
            sanitizer,
            cmplog,
            seed,
            CampaignRunLimits {
                iterations: max_iterations.max(1),
                time: None,
            },
            on_progress,
        )
        .await
        .map_err(CampaignFailure::into_error)
    }

    pub(crate) async fn run_campaign_with_limits(
        &self,
        project: &Path,
        target: Option<&str>,
        engine: EngineKind,
        lang: TargetLanguage,
        duration_secs: u64,
        timeout_ms: Option<u64>,
        resume: Option<bool>,
        sanitizer: Option<hf_core::target::Sanitizer>,
        cmplog: Option<bool>,
        seed: Option<u64>,
        limits: CampaignRunLimits,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<CampaignOutcome, CampaignFailure> {
        // A language without a harness build path can never have the promoted
        // harness a campaign requires; refuse before target selection so the
        // failure names the capability gap rather than "compile the harness
        // first" for a target that can never compile (Engineering Protocol
        // 2.16).
        if !lang.harnessable() {
            return Err(ClassifiedError::Validation(format!(
                "harness generation is not yet available for {} targets; harnessable languages: {}",
                lang.as_str(),
                TargetLanguage::harnessable_ids()
            ))
            .into());
        }
        // Likewise for an engine that does not run the language: no harness
        // of that language can exist under it, so name the engine that does.
        if !engine.supports_language(lang) && engine != EngineKind::Syzkaller {
            let driver = lang.default_engine().map_or_else(String::new, |driver| {
                format!(
                    " ({} targets run under --engine {})",
                    lang.as_str(),
                    driver.as_str()
                )
            });
            return Err(ClassifiedError::Validation(format!(
                "engine '{}' cannot drive {} targets{driver}",
                engine.as_str(),
                lang.as_str()
            ))
            .into());
        }
        let started = tokio::time::Instant::now();
        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();
        // `resume` resolves once and applies to every iteration: iteration N
        // continues the output tree iteration N-1 produced, which is exactly
        // what a long AFL++ campaign wants from session resume. The sanitizer
        // constraint resolves once too: every iteration runs the same promoted
        // harness revision. CmpLog likewise resolves once: every iteration
        // drives the same recorded companion. An explicit seed likewise
        // survives every iteration; omitted, each iteration's run derives
        // its own run-id seed.
        let resolved = resolve_fuzzing_run(
            engine,
            duration_secs,
            None,
            timeout_ms,
            resume,
            sanitizer,
            cmplog,
            seed,
        )?;
        let engine = resolved.engine;
        // 1. Choose a target: the caller's, else the top-ranked candidate.
        let inv = self.discover(project, lang).await?;
        let target = match target.filter(|t| !t.is_empty()) {
            Some(t) => t.to_owned(),
            None => {
                #[cfg(feature = "semgrep-enrichment")]
                {
                    let effective = self.effective_inventory(inv, lang).await?;
                    effective
                        .candidates
                        .first()
                        .map(|candidate| candidate.candidate.symbol.clone())
                        .ok_or_else(|| {
                            ClassifiedError::Validation("no fuzzable targets discovered".to_owned())
                        })?
                }
                #[cfg(not(feature = "semgrep-enrichment"))]
                {
                    inv.ranked()
                        .first()
                        .map(|candidate| candidate.symbol.clone())
                        .ok_or_else(|| {
                            ClassifiedError::Validation("no fuzzable targets discovered".to_owned())
                        })?
                }
            }
        };

        // 2. Scheduled/agent campaigns may use only a revision a human already
        // approved. Generation, smoke, and promotion are deliberately separate
        // workbench operations.
        //
        // The admission lookup keys its workspace off the target spelling, so
        // resolve the bare symbol the same way a direct run does: a harness
        // promoted under a file-qualified selector must be admitted from a
        // bare-symbol request (`oxfuzz campaign --target parse`), otherwise
        // the qualified workspace is invisible to the campaign.
        let target = self.resolve_run_target_selector(project, &target).await;
        let harness = self.active_harness(project, &target, engine).await?;
        if harness.language != lang || harness.status != HarnessStatus::Promoted {
            return Err(ClassifiedError::Validation(format!(
                "campaign target '{target}' needs a smoke-qualified, explicitly promoted {lang:?} harness"
            ))
            .into());
        }
        self.verify_harness_build_inputs(project, &harness, true)
            .await?;
        self.generate_seeds_llm_with_campaign_harness(
            project,
            &target,
            lang,
            super::fuzz::LLM_SEED_COUNT,
            Some(&harness),
        )
        .await?;

        // 3. Run -> triage loop, stopping on the first crash or the iteration cap.
        // Forward each iteration's structured events to the campaign sink, but
        // not the raw engine output lines: a multi-iteration campaign would
        // otherwise stream thousands of status lines. `run_fuzzer` provides
        // the raw live view.
        let forward = |progress: FuzzProgress| {
            if !matches!(progress, FuzzProgress::LogLine(_)) {
                on_progress(progress);
            }
        };
        let mut edges = 0u64;
        let mut crashes = 0usize;
        let mut iterations = 0usize;
        let mut auto_reverts = 0usize;
        let mut hangs: Option<u64> = None;
        let mut termination = hf_core::runtime::CommandTermination::Completed;
        let mut last_stagnation: Option<hf_coverage::StagnationProposal> = None;
        let cap = limits.iterations;
        while iterations < cap {
            let mut iteration_run = resolved;
            if let Some(time) = limits.time {
                let remaining = time.as_secs().saturating_sub(started.elapsed().as_secs());
                if remaining == 0 {
                    break;
                }
                iteration_run.duration_secs = iteration_run.duration_secs.min(remaining);
            }
            iterations += 1;
            on_progress(FuzzProgress::LogLine(format!(
                "--- campaign iteration {iterations}/{cap}: fuzzing for {}s ---",
                iteration_run.duration_secs
            )));
            let summary = self
                .run_fuzzer_with_started(
                    project,
                    &target,
                    iteration_run,
                    &forward,
                    &|_| {},
                    None,
                    AiPolicy::Auto,
                )
                .await
                .map_err(|error| CampaignFailure {
                    error,
                    iterations_run: iterations - 1,
                })?;
            termination = worse_termination(termination, summary.termination);
            edges = edges.max(summary.edges);
            // Hang findings are per run; the campaign total sums its
            // iterations. Engines that never report a hang count keep `None`.
            if let Some(value) = summary.hangs {
                hangs = Some(hangs.map_or(value, |total| total.saturating_add(value)));
            }
            last_stagnation = summary.stagnation.clone();
            // An iteration whose harness revision regressed coverage against a
            // comparable earlier run trips the auto-revert policy (armed via
            // config), which restores the last-good harness or, in
            // notify-only mode, flags it. Count either so history shows it.
            if summary.auto_revert.is_some() {
                auto_reverts += 1;
            }

            if summary.termination == hf_core::runtime::CommandTermination::Cancelled {
                break;
            }

            // The run gave the target back when it ended. Another process
            // that takes it for a moment must not turn a finished campaign
            // into a failed one, so this triage waits for it.
            let triaged = self
                .triage_run_waiting(
                    project,
                    &target,
                    summary.run_id,
                    AiPolicy::Auto,
                    super::triage::TargetWait::UntilFree,
                )
                .await
                .map_err(|error| CampaignFailure {
                    error,
                    iterations_run: iterations,
                })?;
            crashes = triaged.len();
            // Swallowed: feeding this iteration's crash reproducers back
            // into the corpus is enrichment, not the campaign's result --
            // triage above already persisted every finding, and run
            // closeout re-absorbs on its own schedule, so a failed absorb
            // must not fail the campaign.
            let _ = self
                .corpus_absorb_crashes_for_run(project, &target, summary.run_id)
                .await;

            if crashes > 0 || iterations >= cap {
                break;
            }
        }

        // Coverage-driven loop: if the campaign plateaued on coverage without
        // finding a crash, PROPOSE a targeted refined harness aimed at the
        // uncovered frontier. HITL (Engineering Protocol 2.12): the proposal is left
        // `Compiled`, never promoted or auto-run, and it is only attempted when
        // the compile action is already policy-allowed -- otherwise the plateau
        // is surfaced for a human to trigger refinement through the normal
        // approval path, so the campaign never blocks here.
        let refine = if limits.time.is_none_or(|time| started.elapsed() < time)
            && crashes == 0
            && termination != hf_core::runtime::CommandTermination::Cancelled
            && last_stagnation == Some(hf_coverage::StagnationProposal::NewHarness)
        {
            self.propose_refine_on_plateau(project, &target, engine, lang)
                .await
        } else {
            None
        };

        Ok(CampaignOutcome {
            target,
            harness_status: harness.status,
            crashes,
            edges,
            iterations,
            auto_reverts,
            hangs,
            termination,
            refine,
        })
    }

    /// Reserve and launch a fuzz campaign in a service-owned background task.
    ///
    /// The returned UUID is already persisted, recovery-journaled, and
    /// registered for cooperative cancellation. Progress and lifecycle sinks
    /// always receive that same service-owned id. A request future may be
    /// dropped after this method returns without aborting the campaign.
    /// # Errors
    /// Returns a [`ClassifiedError`] when preflight or durable reservation
    /// fails. Errors after reservation are reflected in the persisted run and
    /// delivered as a [`RunLifecycleStatus::Failed`] lifecycle callback.
    pub async fn start_fuzzer(
        &self,
        project: PathBuf,
        target: String,
        engine: EngineKind,
        duration_secs: u64,
        seed: Option<u64>,
        options: FuzzRunOptions,
        ai: AiPolicy,
        on_progress: Arc<dyn Fn(Uuid, FuzzProgress) + Send + Sync + 'static>,
        on_status: Arc<dyn Fn(Uuid, RunLifecycleStatus) + Send + Sync + 'static>,
    ) -> Result<Uuid, ClassifiedError> {
        let resolved = resolve_fuzzing_run(
            engine,
            duration_secs,
            options.cpus,
            options.timeout_ms,
            options.resume,
            options.sanitizer,
            options.cmplog,
            seed,
        )?;
        self.start_run_launch(
            RunLaunch {
                project,
                target,
                resolved,
                replay: None,
            },
            ai,
            on_progress,
            on_status,
        )
        .await
    }

    /// Start a reviewed replay with service-owned progress and cancellation.
    ///
    /// # Errors
    /// Rejects changed review settings, unavailable evidence, or failed admission.
    pub async fn start_replay(
        &self,
        review: ReplayReview,
        on_progress: Arc<dyn Fn(Uuid, FuzzProgress) + Send + Sync + 'static>,
        on_status: Arc<dyn Fn(Uuid, RunLifecycleStatus) + Send + Sync + 'static>,
    ) -> Result<Uuid, ClassifiedError> {
        let launch = self.reviewed_replay(review).await?;
        // A replay reuses the recorded dictionary; there is nothing to augment.
        self.start_run_launch(launch, AiPolicy::Auto, on_progress, on_status)
            .await
    }

    async fn start_run_launch(
        &self,
        launch: RunLaunch,
        ai: AiPolicy,
        on_progress: Arc<dyn Fn(Uuid, FuzzProgress) + Send + Sync + 'static>,
        on_status: Arc<dyn Fn(Uuid, RunLifecycleStatus) + Send + Sync + 'static>,
    ) -> Result<Uuid, ClassifiedError> {
        let RunLaunch {
            project,
            target,
            resolved,
            replay,
        } = launch;
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
        let active_id = Arc::new(std::sync::Mutex::new(None));
        let container = self.clone();

        tokio::spawn({
            async move {
                let progress_sink = {
                    let active_id = Arc::clone(&active_id);
                    let on_progress = Arc::clone(&on_progress);
                    move |progress| {
                        if let Ok(id) = active_id.lock() {
                            if let Some(id) = *id {
                                notify_run_subscriber(|| on_progress(id, progress));
                            }
                        }
                    }
                };
                let started_sink = {
                    let active_id = Arc::clone(&active_id);
                    let started_tx = Arc::clone(&started_tx);
                    let on_status = Arc::clone(&on_status);
                    move |run_id| {
                        if let Ok(mut id) = active_id.lock() {
                            *id = Some(run_id);
                        }
                        notify_run_subscriber(|| on_status(run_id, RunLifecycleStatus::Running));
                        if let Ok(mut sender) = started_tx.lock() {
                            if let Some(sender) = sender.take() {
                                // The caller may have disconnected; the service still owns the run.
                                let _ = sender.send(Ok(run_id));
                            }
                        }
                    }
                };

                let result = container
                    .run_fuzzer_with_started(
                        &project,
                        &target,
                        resolved,
                        &progress_sink,
                        &started_sink,
                        replay,
                        ai,
                    )
                    .await;
                match result {
                    Ok(summary) => {
                        let status = RunLifecycleStatus::from(userspace_terminal_status(
                            summary.termination,
                        ));
                        notify_run_subscriber(|| on_status(summary.run_id, status));
                    }
                    Err(error) => {
                        let run_id = active_id.lock().ok().and_then(|id| *id);
                        if let Some(run_id) = run_id {
                            tracing::error!(%run_id, %error, "background fuzz run failed");
                            // The status names no reason; the run's output does.
                            for line in error.to_string().lines() {
                                progress_sink(FuzzProgress::LogLine(line.to_owned()));
                            }
                            notify_run_subscriber(|| on_status(run_id, RunLifecycleStatus::Failed));
                        } else if let Ok(mut sender) = started_tx.lock() {
                            if let Some(sender) = sender.take() {
                                // A disconnected caller cannot receive the startup error.
                                let _ = sender.send(Err(error));
                            }
                        }
                    }
                }
            }
        });

        started_rx.await.map_err(|_| {
            ClassifiedError::Internal(
                "background fuzz task ended before durable reservation".to_owned(),
            )
        })?
    }

    /// Read the durable lifecycle state for one run.
    ///
    /// # Errors
    /// Returns a [`ClassifiedError`] when persistence is unavailable or the
    /// stored row cannot be decoded.
    pub async fn run_control_status(
        &self,
        run_id: Uuid,
    ) -> Result<Option<RunControlStatus>, ClassifiedError> {
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("run control requires the persistent service store".into())
        })?;
        let Some(run) = store
            .get_run(run_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
        else {
            return Ok(None);
        };
        let active = self
            .active_runs
            .lock()
            .map_err(|_| ClassifiedError::Internal("active-run registry is poisoned".into()))?
            .contains_key(&run_id);
        Ok(Some(RunControlStatus {
            run_id,
            status: run.status.into(),
            active,
            started_at: run.started_at.to_rfc3339(),
            ended_at: run.ended_at.map(|ended_at| ended_at.to_rfc3339()),
        }))
    }

    /// Request cooperative cancellation for one durable run.
    ///
    /// # Errors
    /// Returns a [`ClassifiedError`] when run state cannot be read or the
    /// active-run registry is unavailable.
    pub async fn request_run_cancel(
        &self,
        run_id: Uuid,
    ) -> Result<RunCancelOutcome, ClassifiedError> {
        let Some(status) = self.run_control_status(run_id).await? else {
            return Ok(RunCancelOutcome::NotFound);
        };
        if status.status != RunLifecycleStatus::Running || !status.active {
            return Ok(RunCancelOutcome::Inactive);
        }
        let runs = self
            .active_runs
            .lock()
            .map_err(|_| ClassifiedError::Internal("active-run registry is poisoned".into()))?;
        let Some(token) = runs.get(&run_id) else {
            return Ok(RunCancelOutcome::Inactive);
        };
        if token.is_cancelled() {
            return Ok(RunCancelOutcome::Inactive);
        }
        token.cancel();
        Ok(RunCancelOutcome::Accepted)
    }

    /// Cancel every in-flight fuzz run, returning how many were signalled.
    ///
    /// Used for a blanket stop (e.g. a CLI Ctrl-C) where the caller does not
    /// track individual run ids.
    pub fn cancel_all_runs(&self) -> usize {
        let Ok(runs) = self.active_runs.lock() else {
            return 0;
        };
        for token in runs.values() {
            token.cancel();
        }
        runs.len()
    }

    /// The ids of fuzz runs currently in flight.
    #[must_use]
    pub fn active_run_ids(&self) -> Vec<Uuid> {
        self.active_runs
            .lock()
            .map(|runs| runs.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Run a fuzz campaign via `hf-engine::runner::EngineRunner`.
    ///
    /// `on_progress` is called for each parsed `FuzzProgress` event so the
    /// caller can stream it to the UI. `policy` governs the run's LLM
    /// dictionary augmentation (see `augment_dictionary_llm`).
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the engine is not supported or the
    /// sandboxed command returns a non-zero exit code.
    pub async fn run_fuzzer(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        duration_secs: u64,
        requested_cpus: Option<u32>,
        timeout_ms: Option<u64>,
        resume: Option<bool>,
        sanitizer: Option<hf_core::target::Sanitizer>,
        cmplog: Option<bool>,
        seed: Option<u64>,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
        policy: AiPolicy,
    ) -> Result<RunSummary, ClassifiedError> {
        let resolved = resolve_fuzzing_run(
            engine,
            duration_secs,
            requested_cpus,
            timeout_ms,
            resume,
            sanitizer,
            cmplog,
            seed,
        )?;
        self.run_fuzzer_with_started(
            project,
            target,
            resolved,
            on_progress,
            &|_| {},
            None,
            policy,
        )
        .await
    }

    /// Run a userspace campaign and expose its service-created durable id
    /// before any progress callback is admitted. `policy` governs the run's
    /// LLM dictionary augmentation (see `augment_dictionary_llm`).
    ///
    /// # Errors
    /// Returns the same errors as [`Self::run_fuzzer`].
    pub async fn run_fuzzer_observed(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        duration_secs: u64,
        requested_cpus: Option<u32>,
        timeout_ms: Option<u64>,
        resume: Option<bool>,
        sanitizer: Option<hf_core::target::Sanitizer>,
        cmplog: Option<bool>,
        seed: Option<u64>,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
        on_started: &(dyn Fn(Uuid) + Send + Sync),
        policy: AiPolicy,
    ) -> Result<RunSummary, ClassifiedError> {
        let resolved = resolve_fuzzing_run(
            engine,
            duration_secs,
            requested_cpus,
            timeout_ms,
            resume,
            sanitizer,
            cmplog,
            seed,
        )?;
        self.run_fuzzer_with_started(
            project,
            target,
            resolved,
            on_progress,
            on_started,
            None,
            policy,
        )
        .await
    }

    /// Re-execute a campaign with its verified retained execution inputs.
    ///
    /// The promoted source/binary, starting corpus, dictionary, workspace files,
    /// image, seed, and execution settings are copied into a new run. Current
    /// policy must admit the recorded settings. The active harness is unchanged.
    /// Older runs without an input manifest cannot be reproduced through this API.
    /// Identical inputs do not imply deterministic engine or thread scheduling.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the run or its harness/target is unknown,
    /// the run has no recorded config, or the replayed run itself fails.
    pub async fn replay_run(
        &self,
        run_id: Uuid,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<RunSummary, ClassifiedError> {
        let (_, launch) = self.resolve_replay(run_id, ReplayInputs::Retained).await?;
        self.run_fuzzer_with_started(
            &launch.project,
            &launch.target,
            launch.resolved,
            on_progress,
            &|_| {},
            launch.replay,
            // A replay reuses the recorded dictionary; nothing is augmented.
            AiPolicy::Auto,
        )
        .await
    }

    /// Read replay settings without starting work or granting execution approval.
    ///
    /// # Errors
    /// Rejects missing retained evidence and settings denied by current policy.
    pub async fn replay_review(&self, run_id: Uuid) -> Result<ReplayReview, ClassifiedError> {
        self.replay_review_with_inputs(run_id, None).await
    }

    /// Review a historical replay or a seeded experiment using current inputs.
    ///
    /// # Errors
    /// Rejects unavailable inputs, missing seeds, and settings denied by current policy.
    pub async fn replay_review_with_inputs(
        &self,
        run_id: Uuid,
        inputs: Option<ReplayInputs>,
    ) -> Result<ReplayReview, ClassifiedError> {
        self.resolve_replay(run_id, inputs.unwrap_or(ReplayInputs::Retained))
            .await
            .map(|(review, _)| review)
    }

    /// Execute the exact reviewed settings through normal sandbox and promotion checks.
    ///
    /// # Errors
    /// Rejects stale settings, unavailable evidence, denied execution, or runtime failure.
    pub async fn replay_run_reviewed(
        &self,
        review: ReplayReview,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
        on_started: &(dyn Fn(Uuid) + Send + Sync),
    ) -> Result<RunSummary, ClassifiedError> {
        let launch = self.reviewed_replay(review).await?;
        self.run_fuzzer_with_started(
            &launch.project,
            &launch.target,
            launch.resolved,
            on_progress,
            on_started,
            launch.replay,
            // A replay reuses the recorded dictionary; nothing is augmented.
            AiPolicy::Auto,
        )
        .await
    }

    async fn reviewed_replay(&self, review: ReplayReview) -> Result<RunLaunch, ClassifiedError> {
        let (current, launch) = self.resolve_replay(review.run_id, review.inputs).await?;
        if current != review {
            return Err(ClassifiedError::Validation(
                "Replay settings changed. Review the replay again before starting.".to_owned(),
            ));
        }
        Ok(launch)
    }

    async fn resolve_replay(
        &self,
        run_id: Uuid,
        inputs: ReplayInputs,
    ) -> Result<(ReplayReview, RunLaunch), ClassifiedError> {
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("fuzz runs require the persistent service store".to_owned())
        })?;
        let original = store
            .get_run(run_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .ok_or_else(|| ClassifiedError::Validation(format!("run not found: {run_id}")))?;
        if original.kind != RunKind::Campaign
            || original.ended_at.is_none()
            || original.engine == EngineKind::Syzkaller
        {
            return Err(ClassifiedError::Validation(
                "Replay requires a terminal userspace campaign".to_owned(),
            ));
        }
        let config = original.config.clone().ok_or_else(|| {
            ClassifiedError::Validation(format!("run {run_id} has no recorded config to replay"))
        })?;
        let input_manifest_sha256 = if inputs == ReplayInputs::Retained {
            Some(config.input_manifest_sha256.clone().ok_or_else(|| {
                ClassifiedError::Validation(
                    "immutable replay is unavailable: this run has no input manifest".to_owned(),
                )
            })?)
        } else {
            None
        };
        if config.engine != original.engine {
            return Err(ClassifiedError::Validation(
                "retained replay engine disagrees with its configuration".to_owned(),
            ));
        }
        let project = canonical_project_root(Path::new(&original.project_root))?;
        let harness = store
            .get_harness(config.harness_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "run {run_id} references a harness that no longer exists"
                ))
            })?;
        let target = store
            .list_targets(&original.project_root)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .into_iter()
            .find(|candidate| candidate.id == harness.target_id)
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "run {run_id} references a target that no longer exists"
                ))
            })?;

        let target = super::project_identity::retained_run_target_selector(&original, &target)?;

        let mut resolved = resolve_fuzzing_run(
            original.engine,
            config.duration.map_or(3600, |duration| duration.as_secs()),
            None,
            // The recorded per-input timeout replays exactly, subject to the
            // current policy range (a saturated conversion cannot pass the
            // range check, so a corrupt duration fails loud here).
            config
                .input_timeout
                .map(|timeout| u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)),
            // Replay pins `Some(false)`: a policy-level `default_resume` must
            // not turn an exact re-execution into a session continuation.
            Some(false),
            // Replay likewise carries no sanitizer constraint: a retained
            // replay re-executes the recorded config (sanitizer included)
            // verbatim, and a current-input rerun follows the current harness.
            None,
            // CmpLog replays exactly like the sanitizer: the recorded config's
            // `cmplog` governs, and the retained inputs carry the companion.
            None,
            // Replay never carries an explicit seed request: the original
            // run's recorded seed governs (see `ReplayProvenance`).
            None,
        )?;
        if config.max_mem_mb > resolved.max_mem_mb || config.max_cpus > resolved.max_cpus {
            return Err(ClassifiedError::Validation(
                "recorded replay resource limits exceed current policy".to_owned(),
            ));
        }
        resolved.max_mem_mb = config.max_mem_mb;
        resolved.max_cpus = config.max_cpus;
        if inputs == ReplayInputs::Retained {
            let input = super::workspace::resolve_workspace_directory(
                &workspace_dir(&project, &target),
                &PathBuf::from("runs").join(run_id.to_string()).join("input"),
            )?;
            let image = super::retained_inputs::verify(&input, &config)?;
            let image = hf_core::runtime::ImmutableImageReference::from_sha256_id(image)?;
            if original.sandbox_rev.as_deref()
                != Some(&format!(
                    "{}{}",
                    super::EXACT_DOCKER_IMAGE_REV_PREFIX,
                    image.sha256()
                ))
            {
                return Err(ClassifiedError::Validation(
                    "replay image differs from retained run provenance".to_owned(),
                ));
            }
        }
        let seed = config.seed.ok_or_else(|| {
            ClassifiedError::Validation("immutable replay requires a recorded seed".to_owned())
        })?;
        let review = ReplayReview {
            run_id,
            project: project.clone(),
            target: target.clone(),
            engine: resolved.engine,
            seed: seed.to_string(),
            duration_secs: resolved.duration_secs,
            max_mem_mb: resolved.max_mem_mb.to_string(),
            max_cpus: resolved.max_cpus,
            input_manifest_sha256: input_manifest_sha256.clone(),
            inputs,
        };
        Ok((
            review,
            RunLaunch {
                project,
                target,
                resolved,
                replay: Some(ReplayProvenance {
                    original_run_id: run_id,
                    seed,
                    input_manifest_sha256,
                    inputs,
                }),
            },
        ))
    }

    async fn campaign_harness(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        replay: Option<&ReplayProvenance>,
    ) -> Result<Harness, ClassifiedError> {
        let historical = replay.filter(|value| value.inputs == ReplayInputs::Retained);
        let qualified = if let Some(provenance) = historical {
            self.replay_harness(provenance).await?
        } else {
            self.active_harness_locked(project, target, engine).await?
        };
        if qualified.status != HarnessStatus::Promoted {
            return Err(ClassifiedError::Validation(format!(
                "active harness '{target}' is {:?}; run smoke qualification and explicitly promote it before starting a full campaign",
                qualified.status
            )));
        }
        if historical.is_none() {
            self.verify_harness_qualification_locked(project, target, &qualified)
                .await?;
        }
        Ok(qualified)
    }

    async fn replay_harness(
        &self,
        provenance: &ReplayProvenance,
    ) -> Result<Harness, ClassifiedError> {
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation("replay requires persistent storage".to_owned())
        })?;
        let original = store
            .get_run(provenance.original_run_id)
            .await?
            .ok_or_else(|| ClassifiedError::Validation("replay run disappeared".to_owned()))?;
        let config = original
            .config
            .as_ref()
            .ok_or_else(|| ClassifiedError::Validation("replay config disappeared".to_owned()))?;
        if config.input_manifest_sha256 != provenance.input_manifest_sha256 {
            return Err(ClassifiedError::Validation(
                "Replay inputs changed. Review the replay again.".to_owned(),
            ));
        }
        let harness = store.get_harness(config.harness_id).await?.ok_or_else(|| {
            ClassifiedError::Validation("historical harness is missing".to_owned())
        })?;
        self.verify_harness_qualification_record(&harness).await?;
        let (_, source, binary) = super::staging::qualification_evidence(&harness)?;
        if original.harness_rev.as_deref() != Some(source)
            || original.binary_rev.as_deref() != Some(binary)
        {
            return Err(ClassifiedError::Validation(
                "historical run does not match promoted qualification".to_owned(),
            ));
        }
        Ok(harness)
    }

    /// Run a syzkaller kernel-fuzzing campaign through the sandbox.
    ///
    /// syzkaller fuzzes an OS kernel by mutating syscall sequences inside a
    /// managed VM whose kernel is built with KCOV coverage. User-selected
    /// artifacts are copied into a unique service-owned directory, manager
    /// paths are rewritten to those staged copies, and `syz-manager` progress
    /// is streamed to `on_progress`.
    ///
    /// qemu runs with the standard capability and privilege hardening, no
    /// container network, and at most the `/dev/kvm` device. The selected
    /// rootfs is never mounted writable; qemu receives a disposable copy.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if Docker is unavailable, an artifact path is
    /// invalid, or the sandbox run fails.
    pub async fn run_syzkaller(
        &self,
        opts: &SyzkallerRunOpts,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<SyzkallerSummary, ClassifiedError> {
        self.run_syzkaller_observed(opts, on_progress, &|_| {})
            .await
    }

    /// Run a syzkaller campaign and expose its durable cancellable id before
    /// any campaign progress callback is admitted.
    ///
    /// # Errors
    /// Returns the same errors as [`Self::run_syzkaller`].
    pub async fn run_syzkaller_observed(
        &self,
        opts: &SyzkallerRunOpts,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
        on_started: &(dyn Fn(Uuid) + Send + Sync),
    ) -> Result<SyzkallerSummary, ClassifiedError> {
        self.run_syzkaller_observed_with_environment(
            opts,
            on_progress,
            on_started,
            hf_runtime::docker_daemon_ready(),
            None,
        )
        .await
    }

    async fn run_syzkaller_observed_with_environment(
        &self,
        opts: &SyzkallerRunOpts,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
        on_started: &(dyn Fn(Uuid) + Send + Sync),
        docker_ready: bool,
        workspace_override: Option<PathBuf>,
    ) -> Result<SyzkallerSummary, ClassifiedError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        let _workspace_operation = self.acquire_workspace_operation().await?;

        let resolved = resolve_fuzzing_run(
            EngineKind::Syzkaller,
            opts.duration_secs,
            None,
            None,
            None,
            None,
            // Kernel campaigns have no CmpLog companion concept.
            None,
            // The operator seed knob is a userspace-engine concern.
            None,
        )?;
        let duration_secs = resolved.duration_secs;
        #[cfg(feature = "campaign-health")]
        let campaign_health_settings = crate::config::effective_campaign_health_settings()
            .map_err(|error| {
                ClassifiedError::Validation(format!("campaign health settings: {error}"))
            })?;

        self.authorize_recorded(
            Action::RunFuzzer {
                engine: "Syzkaller".to_owned(),
                duration_secs,
            },
            "run_syzkaller",
            None,
        )
        .await?;

        let platform = match opts.arch.as_deref() {
            Some(arch) => hf_runtime::norm_platform(arch).ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "unknown sandbox architecture '{arch}'; expected amd64/x86_64 or arm64/aarch64"
                ))
            })?,
            None => hf_runtime::host_platform(),
        };
        let target_triple = format!("linux/{}", hf_runtime::platform_short(&platform));

        let log = |s: &str| on_progress(FuzzProgress::LogLine(s.to_owned()));
        let Some(inputs) = syzkaller_inputs(opts, on_progress) else {
            return Ok(SyzkallerSummary::default());
        };

        if !docker_ready {
            return Err(ClassifiedError::Sandbox(
                "Docker daemon not running -- cannot launch syz-manager.".to_owned(),
            ));
        }

        // Use KVM when the host can (native-arch Linux with /dev/kvm); this is
        // orders of magnitude faster than TCG emulation. It drives both the
        // synthesized qemu args and the sole device passthrough below.
        let use_kvm = syz_kvm_usable(&platform);

        // A kernel campaign becomes a real run here, not a local id: without a
        // persisted record its crashes can never reach triage, which loads the
        // run before anything else. Inserted after the artifact and daemon
        // gates above, both of which return before a campaign starts -- a run
        // that never launched should not appear in history.
        let registration = self.persist_kernel_run_record(opts).await?;
        let store = registration.store.clone();
        let project_root = registration.project_root.clone();
        let target_label = registration.target_label.clone();
        let kernel_workspace = registration.kernel_workspace.clone();
        let run_id = registration.run_id;
        let mut persisted_run = registration.guard;

        let provided_config = inputs.manager_cfg.is_some();
        let workspace_root = match workspace_override {
            Some(root) => root,
            None => prepare_configured_workspace_root()?,
        };
        let stage_request = crate::syzkaller::SyzkallerStageRequest {
            workspace_root,
            run_id,
            target_triple: target_triple.clone(),
            manager_cfg: inputs.manager_cfg.map(PathBuf::from),
            kernel_image: inputs.kernel_image.map(PathBuf::from),
            disk_image: inputs.disk_image.map(PathBuf::from),
            ssh_key: inputs.ssh_key.map(PathBuf::from),
            vm_count: opts.vm_count,
            use_kvm,
            // Size the VM fan-out to the same budget the container is given so
            // the swap-less cgroup cannot OOM-kill qemu.
            container_mem_mb: resolved.max_mem_mb,
            max_cpus: resolved.max_cpus,
        };
        // Rootfs images can be several GiB. Keep the copy off the async runtime
        // while retaining a guard that removes staging on completion or abort.
        let stage =
            tokio::task::spawn_blocking(move || crate::syzkaller::prepare_stage(&stage_request))
                .await
                .map_err(|error| {
                    ClassifiedError::Internal(format!("join syzkaller staging task: {error}"))
                })??;
        let workspace = stage.root.clone();
        let sandbox_opts = crate::syzkaller::sandbox_options(&stage, &platform, use_kvm);

        // A graceful multi-VM syz-manager teardown scales with the VM count, so
        // the outer Docker deadline reuses the engine sandbox headroom per VM
        // rather than a flat 30s -- a slow shutdown that tripped the old margin
        // was classified as TimedOut and discarded the whole campaign summary.
        // The inner `timeout --kill-after` force-kills syz-manager well before
        // this backstop, so reaching it is genuinely exceptional. The count is
        // the staged config's, which a supplied manager.cfg can set itself.
        let vm_count = stage.effective_vm_count().or(opts.vm_count);
        let (inner_kill_after_secs, limits) = syzkaller_runtime_limits(&resolved, vm_count);
        // Cross-line state for the streaming callback.
        let peak_edges = AtomicU64::new(0);
        let last_execs = AtomicU64::new(0);
        let crash_tally =
            std::sync::Mutex::new(hf_engine::progress::SyzkallerCrashTally::default());
        let exec_rate_state = std::sync::Mutex::new(CumulativeRate::default());
        #[cfg(feature = "campaign-health")]
        let campaign_telemetry = Arc::clone(&self.campaign_telemetry);
        let emit_progress = |progress: FuzzProgress| {
            #[cfg(feature = "campaign-health")]
            campaign_telemetry.observe_progress(run_id, &progress, Utc::now());
            on_progress(progress);
        };
        let on_line = |line: &str| {
            // Crashes come from status-line counters (older managers) and from
            // `VM <n>: crash:` reports (the bundled one); the tally merges them.
            let observed = match crash_tally.lock() {
                Ok(mut tally) => tally.observe(line),
                Err(_) => hf_engine::progress::SyzkallerLine {
                    status: hf_engine::progress::parse_syzkaller_status(line)
                        .map(|(cover, executed, _)| (cover, executed)),
                    new_crashes: 0,
                },
            };
            if observed.new_crashes > 0 {
                emit_progress(FuzzProgress::CrashesFound(
                    u32::try_from(observed.new_crashes).unwrap_or(u32::MAX),
                ));
            }
            if let Some((cover, executed)) = observed.status {
                peak_edges.fetch_max(cover, Ordering::Relaxed);
                last_execs.store(executed, Ordering::Relaxed);
                emit_progress(FuzzProgress::EdgesCovered(cover));
                // syzkaller reports a cumulative execution count; convert it to a
                // per-second rate before emitting on the rate channel so the
                // throughput chart does not render a monotonically climbing total.
                if let Ok(mut state) = exec_rate_state.lock() {
                    if let Some(rate) = state.observe(std::time::Instant::now(), executed) {
                        emit_progress(FuzzProgress::ExecsPerSec(rate));
                    }
                }
                emit_progress(FuzzProgress::LogLine(line.to_owned()));
            } else if !line.trim().is_empty() {
                emit_progress(FuzzProgress::LogLine(line.to_owned()));
            }
        };

        // What the campaign reached so far; a failed run keeps it too.
        let figures = || hf_storage::RunStats {
            edges: Some(peak_edges.load(Ordering::Relaxed)),
            // A poisoned lock only means a progress callback panicked; no
            // rate is then claimed for the run.
            execs_per_sec: exec_rate_state.lock().ok().and_then(|state| state.peak),
            execs_total: Some(last_execs.load(Ordering::Relaxed)),
            crashes: crash_tally.lock().map_or(0, |tally| tally.total()),
        };

        // Register the cancellation token so the UI Stop button (which fires
        // `cancel_all_runs`) and `request_run_cancel` can tear down a long KVM campaign.
        // `ActiveRunGuard` removes it again even if this future is aborted.
        let (cancel, _active_run_guard) = self.register_active_run(run_id);
        #[cfg(feature = "campaign-health")]
        if !self
            .campaign_telemetry
            .prepare_with_limit(run_id, campaign_health_settings.max_live_samples)
        {
            return Err(ClassifiedError::Internal(format!(
                "campaign telemetry run '{run_id}' could not be prepared"
            )));
        }
        #[cfg(feature = "campaign-health")]
        let campaign_health_monitor = crate::container::health_monitor::RunHealthMonitor::start(
            self.clone(),
            Arc::clone(&self.campaign_telemetry),
            run_id,
            std::time::Duration::from_secs(campaign_health_settings.assessment_interval_secs),
            campaign_health_settings,
        );
        let running_update = store.set_run_status(run_id, RunStatus::Running, None).await;
        if let Err(error) = running_update {
            #[cfg(feature = "campaign-health")]
            campaign_health_monitor.finish().await;
            return Err(ClassifiedError::Storage(error.to_string()));
        }
        on_started(run_id);
        // After admission: a note with no run id is attributed to no run, and
        // the desktop shows only attributed output.
        report_syzkaller_launch(
            &target_triple,
            duration_secs,
            provided_config,
            use_kvm,
            stage
                .sizing_note(opts.vm_count, resolved.max_mem_mb)
                .as_deref(),
            &log,
        );
        let cmd = syzkaller_manager_command(
            crate::syzkaller::CONTAINER_MANAGER_CONFIG,
            duration_secs,
            inner_kill_after_secs,
        );
        let writable_monitor =
            crate::syzkaller::WritableBudgetMonitor::start(&stage, cancel.clone());
        #[cfg(feature = "campaign-health")]
        let managed_invocation = self.campaign_telemetry.register_invocation(run_id)?;
        let campaign_started = std::time::Instant::now();
        let run_result = self
            .runtime
            .run_command_streaming_opts(&cmd, &workspace, &limits, &sandbox_opts, &cancel, &on_line)
            .await;
        #[cfg(feature = "campaign-health")]
        managed_invocation.finish();
        // Always stop the monitor, but surface a genuine run failure (Docker
        // died, container setup error) ahead of the budget verdict: otherwise a
        // real failure that also happened to trip the scratch budget would be
        // reported as a generic budget error, hiding the root cause.
        let within_budget = writable_monitor.finish().await;
        // Every exit from here on is terminal for a run that is already durable,
        // so each one records a status. A `Running` row left behind would make
        // the campaign look live forever and would fail triage's terminal-run
        // check with no explanation.
        let result = match run_result {
            Ok(result) => result,
            Err(error) => {
                let status_update = self.fail_syzkaller_run(run_id, &figures()).await;
                if status_update.is_ok() {
                    match close_run_journal(&self.run_journal, run_id) {
                        Ok(()) => persisted_run.disarm(),
                        Err(journal_error) => tracing::warn!(
                            %run_id,
                            %journal_error,
                            "failed to close failed syzkaller run journal"
                        ),
                    }
                }
                #[cfg(feature = "campaign-health")]
                campaign_health_monitor.finish().await;
                status_update?;
                return Err(error);
            }
        };
        if !within_budget {
            let status_update = self.fail_syzkaller_run(run_id, &figures()).await;
            if status_update.is_ok() {
                match close_run_journal(&self.run_journal, run_id) {
                    Ok(()) => persisted_run.disarm(),
                    Err(journal_error) => tracing::warn!(
                        %run_id,
                        %journal_error,
                        "failed to close failed syzkaller run journal"
                    ),
                }
            }
            #[cfg(feature = "campaign-health")]
            campaign_health_monitor.finish().await;
            status_update?;
            return Err(ClassifiedError::Sandbox(
                "syzkaller scratch/workdir exceeded its 4 GiB growth or 100000-entry budget"
                    .to_owned(),
            ));
        }

        // GNU `timeout` uses 124 when the requested campaign budget expires;
        // that is the normal bounded completion path. Any other non-zero exit
        // for a genuinely Completed process means the manager or its container
        // setup failed and must not be presented as a successful campaign.
        match result.termination {
            hf_core::runtime::CommandTermination::Completed
                if result.exit_code != 0 && result.exit_code != 124 =>
            {
                let message = syzkaller_failure_message(
                    &result,
                    resolved.max_mem_mb,
                    campaign_started.elapsed().as_secs(),
                    duration_secs,
                );
                let status_update = self.fail_syzkaller_run(run_id, &figures()).await;
                if status_update.is_ok() {
                    match close_run_journal(&self.run_journal, run_id) {
                        Ok(()) => persisted_run.disarm(),
                        Err(journal_error) => tracing::warn!(
                            %run_id,
                            %journal_error,
                            "failed to close failed syzkaller run journal"
                        ),
                    }
                }
                #[cfg(feature = "campaign-health")]
                campaign_health_monitor.finish().await;
                status_update?;
                return Err(ClassifiedError::Sandbox(message));
            }
            hf_core::runtime::CommandTermination::TimedOut => {
                // The inner `timeout --kill-after` already bounds the campaign;
                // reaching the outer deadline means a slow multi-VM teardown, not
                // a failure. Streaming already captured the coverage/crash
                // metrics, so treat it as a bounded completion instead of
                // discarding the summary.
                log("syz-manager reached the sandbox teardown backstop; treating the streamed campaign as complete.");
            }
            _ => {}
        }

        // Lift crash reproducers and the corpus database out of the disposable
        // staging workdir before the stage guard drops (and deletes) it, so
        // found crashes reach retained evidence and the corpus can be reused.
        // Best-effort: a copy hiccup is logged, never a reason to discard a
        // valid campaign summary.
        // Into the run-owned output directory, so `run_output_dir` resolves the
        // campaign's crashes from the persisted `evidence_dir` exactly as it
        // does for a userspace run. The old sibling `syzkaller/evidence/<id>`
        // tree was unreachable from triage.
        for message in
            retain_syzkaller_run_evidence(workspace.clone(), &kernel_workspace, run_id).await?
        {
            log(&message);
        }

        if matches!(
            result.termination,
            hf_core::runtime::CommandTermination::Completed
                | hf_core::runtime::CommandTermination::TimedOut
        ) {
            emit_progress(FuzzProgress::Done);
        }
        let reached = figures();
        let summary = SyzkallerSummary {
            edges: reached.edges.unwrap_or(0),
            execs: reached.execs_per_sec,
            execs_total: reached.execs_total.unwrap_or(0),
            crashes: reached.crashes,
            exit_code: Some(result.exit_code),
            termination: Some(result.termination),
            run_id: Some(run_id),
            project_root,
            target: target_label,
        };
        // Stats before the terminal status, for the same reason a userspace run
        // does it in that order: a `Done` record whose numbers were lost reads
        // as a campaign that found nothing.
        if let Some(store) = self.store.as_ref() {
            let stats_update = store.set_run_stats(run_id, &reached).await;
            if let Err(error) = stats_update {
                if let Err(status_error) = self.fail_syzkaller_run(run_id, &figures()).await {
                    tracing::warn!(%run_id, %status_error, "failed to retain failed syzkaller status");
                }
                #[cfg(feature = "campaign-health")]
                campaign_health_monitor.finish().await;
                return Err(ClassifiedError::Storage(error.to_string()));
            }
        }
        let terminal_status = syzkaller_terminal_status(result.termination);
        let status_update = self.finish_syzkaller_run(run_id, terminal_status).await;
        let journal_update = if status_update.is_ok() {
            close_run_journal(&self.run_journal, run_id)
        } else {
            Ok(())
        };
        #[cfg(feature = "campaign-health")]
        campaign_health_monitor.finish().await;
        status_update?;
        journal_update?;
        persisted_run.disarm();
        Ok(summary)
    }

    /// Persist a kernel campaign's run record (Pending) and open its journal
    /// entry.
    ///
    /// # Errors
    /// Returns a validation error without the persistent store, or a storage
    /// error when the insert fails.
    async fn persist_kernel_run_record(
        &self,
        opts: &SyzkallerRunOpts,
    ) -> Result<KernelRunRegistration, ClassifiedError> {
        let store = self.store.as_ref().ok_or_else(|| {
            ClassifiedError::Validation(
                "syzkaller campaigns require the persistent service store".to_owned(),
            )
        })?;
        let project_root = canonical_project_root(&opts.project)?;
        let target_label = crate::container::syzkaller_target_label(opts);
        let kernel_workspace =
            super::workspace::prepare_target_workspace(&project_root, &target_label)?;
        let mut run_record = RunRecord::new(
            project_root.to_string_lossy().to_string(),
            EngineKind::Syzkaller,
            None,
            Utc::now(),
        );
        let run_id = run_record.id;
        run_record.status = RunStatus::Pending;
        // No harness and no binary: a kernel campaign fuzzes an instrumented
        // image, so `harness_rev`/`binary_rev` stay unset and triage skips the
        // digest checks that exist to pin a userspace harness.
        run_record.evidence_dir = Some(workspace_relative_record(&run_output_relative(run_id)));
        store
            .insert_run(&run_record)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        self.run_journal
            .open_run(run_id, &project_root, &target_label, EngineKind::Syzkaller);
        let guard = PersistedRunGuard::new(
            Arc::clone(store),
            Some(Arc::clone(&self.run_journal)),
            run_id,
        );
        ensure_run_journal_durable(&self.run_journal)?;
        Ok(KernelRunRegistration {
            run_id,
            project_root,
            target_label,
            kernel_workspace,
            store: Arc::clone(store),
            guard,
        })
    }

    /// Record a terminal status for a syzkaller campaign.
    ///
    /// Kept separate because `run_syzkaller` has four terminal exits and each
    /// one must leave the run out of `Running`; inlining the write at each site
    /// is how one of them ends up forgotten.
    /// End a kernel run as failed, keeping the figures it reached: a campaign
    /// killed after half an hour did cover what it covered. Losing the
    /// figures is logged and does not hide the failure itself.
    async fn fail_syzkaller_run(
        &self,
        run_id: Uuid,
        reached: &hf_storage::RunStats,
    ) -> Result<(), ClassifiedError> {
        if let Some(store) = self.store.as_ref() {
            if let Err(error) = store.set_run_stats(run_id, reached).await {
                tracing::warn!(%run_id, %error, "failed to retain a failed kernel run's figures");
            }
        }
        self.finish_syzkaller_run(run_id, RunStatus::Failed).await
    }

    async fn finish_syzkaller_run(
        &self,
        run_id: Uuid,
        status: RunStatus,
    ) -> Result<(), ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(());
        };
        store
            .set_run_status(run_id, status, Some(Utc::now()))
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))
    }
}

/// Whether the exact revision a campaign is about to run was approved with
/// known smoke findings (`oxfuzz harness --promote-with-findings` or the
/// desktop Harness step), as opposed to a clean promotion.
async fn approved_with_known_findings(
    store: &Store,
    qualified: &Harness,
) -> Result<bool, ClassifiedError> {
    let Ok((_, source_sha256, binary_sha256)) = super::staging::qualification_evidence(qualified)
    else {
        return Ok(false);
    };
    Ok(store
        .harness_approval(qualified.id, source_sha256, binary_sha256)
        .await?
        .is_some_and(|approval| {
            approval.approval_kind == hf_storage::HarnessApprovalKind::KnownFindings
        }))
}

#[cfg(test)]
mod syzkaller_failure_hint_tests {
    #[test]
    fn a_failed_coverage_check_names_both_causes() {
        // A 6.12 arm64 KCOV kernel failed this check under TCG while the host
        // was loaded, and passed it with the same command on an idle host.
        let hint = super::syzkaller_failure_hint(
            "2026/11/28 01:19:48 [FATAL] coverage is not supported: call 0 failed with errno 998",
        )
        .expect("a hint");
        assert!(
            hint.contains("CONFIG_KCOV") && hint.contains("--vms 1"),
            "{hint}"
        );
        assert_eq!(super::syzkaller_failure_hint("some other failure"), None);
        assert_eq!(
            super::syzkaller_failure_message(&failed(1, "some other failure"), 4096, 10, 60),
            "syz-manager exited with 1: some other failure"
        );
    }

    fn failed(exit_code: i32, stderr: &str) -> hf_core::runtime::CommandResult {
        hf_core::runtime::CommandResult {
            exit_code,
            stdout: String::new(),
            stderr: stderr.to_owned(),
            workspace: std::path::PathBuf::new(),
            termination: hf_core::runtime::CommandTermination::Completed,
        }
    }

    #[test]
    fn a_kill_after_the_whole_window_is_not_reported_as_a_memory_kill_alone() {
        let escalated = super::syzkaller_failure_message(&failed(137, ""), 4096, 61, 60);
        assert!(
            escalated.contains("SIGKILL") && escalated.contains("timeout"),
            "{escalated}"
        );
        assert!(
            escalated.contains("4096"),
            "memory stays a stated possibility"
        );

        let early = super::syzkaller_failure_message(&failed(137, ""), 4096, 12, 60);
        assert!(
            early.contains("memory budget") && !early.contains("escalated"),
            "{early}"
        );
    }

    #[test]
    fn teardown_grace_scales_with_the_vm_count_it_is_given() {
        let resolved = crate::config::ResolvedFuzzingRun {
            engine: hf_core::engine::EngineKind::Syzkaller,
            duration_secs: 60,
            max_mem_mb: 8192,
            max_cpus: 4,
            timeout_ms: 1000,
            resume: false,
            cmplog: false,
            sanitizer: None,
            seed: None,
        };
        let (_, one) = super::syzkaller_runtime_limits(&resolved, Some(1));
        let (_, three) = super::syzkaller_runtime_limits(&resolved, Some(3));
        assert!(three.max_duration_secs > one.max_duration_secs);
    }
}

#[cfg(test)]
mod kernel_workspace_tests {
    use super::*;

    #[tokio::test]
    async fn first_kernel_run_retains_corpus_without_a_harness_workspace() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let workspace = directory.path().join("workspace");
        let store = Arc::new(
            hf_storage::Store::connect(directory.path().join("kernel.db"))
                .await
                .unwrap(),
        );
        let service = ServiceContainer::new(Arc::new(hf_runtime::adapter::StubRuntime), None)
            .with_store(store);
        let options = SyzkallerRunOpts {
            project,
            arch: Some("arm64".to_owned()),
            duration_secs: 60,
            kernel_image: Some("kernel".to_owned()),
            disk_image: None,
            ssh_key: None,
            manager_cfg: None,
            vm_count: Some(1),
        };
        let previous = std::env::var_os("HF_WORKSPACE_DIR");
        std::env::set_var("HF_WORKSPACE_DIR", &workspace);
        let registration = service.persist_kernel_run_record(&options).await;
        match previous {
            Some(value) => std::env::set_var("HF_WORKSPACE_DIR", value),
            None => std::env::remove_var("HF_WORKSPACE_DIR"),
        }
        let mut registration = registration.unwrap();
        registration.guard.disarm();
        assert!(
            registration.kernel_workspace.is_dir(),
            "first kernel admission creates its retained workspace"
        );
        assert!(workspace.join(".oxfuzz-workspace.json").is_file());
        let stage = directory.path().join("stage");
        std::fs::create_dir_all(stage.join("workdir")).unwrap();
        std::fs::write(stage.join("workdir/corpus.db"), b"kernel corpus").unwrap();
        let messages = retain_syzkaller_run_evidence(
            stage,
            &registration.kernel_workspace,
            registration.run_id,
        )
        .await
        .unwrap();
        assert!(
            messages
                .iter()
                .all(|message| !message.starts_with("Warning:")),
            "{messages:?}"
        );
        let output = registration
            .kernel_workspace
            .join(run_output_relative(registration.run_id));
        assert_eq!(
            std::fs::read(output.join("corpus.db")).unwrap(),
            b"kernel corpus"
        );
    }
}

#[cfg(all(test, feature = "campaign-health"))]
mod syzkaller_health_lifecycle_tests {
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use super::*;

    struct CancelledKernelRuntime;

    struct FailingKernelRuntime;

    /// Streams one status line, then ends the way a container the kernel
    /// killed ends: status 137 with nothing further said.
    struct KilledKernelRuntime;

    #[async_trait::async_trait]
    impl hf_core::runtime::RuntimeAdapter for KilledKernelRuntime {
        async fn run_command(
            &self,
            _cmd: &[String],
            _cwd: &Path,
            _limits: &hf_core::runtime::ResourceLimits,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            unreachable!("syzkaller uses the streaming runtime method")
        }

        async fn run_command_streaming_opts(
            &self,
            _cmd: &[String],
            cwd: &Path,
            _limits: &hf_core::runtime::ResourceLimits,
            _opts: &hf_core::runtime::SandboxOptions,
            _cancel: &CancellationToken,
            on_line: &hf_core::runtime::LineSink<'_>,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            on_line(
                "candidates=0 corpus=12 coverage=5822 exec total=1234 (20/sec) pending=0 reproducing=0",
            );
            Ok(hf_core::runtime::CommandResult {
                exit_code: 137,
                stdout: String::new(),
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: hf_core::runtime::CommandTermination::Completed,
            })
        }

        async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
            Ok(())
        }

        async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
            Ok(String::new())
        }
    }

    #[async_trait::async_trait]
    impl hf_core::runtime::RuntimeAdapter for CancelledKernelRuntime {
        async fn run_command(
            &self,
            _cmd: &[String],
            _cwd: &Path,
            _limits: &hf_core::runtime::ResourceLimits,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            unreachable!("syzkaller uses the streaming runtime method")
        }

        async fn run_command_streaming_opts(
            &self,
            _cmd: &[String],
            cwd: &Path,
            _limits: &hf_core::runtime::ResourceLimits,
            _opts: &hf_core::runtime::SandboxOptions,
            cancel: &CancellationToken,
            _on_line: &hf_core::runtime::LineSink<'_>,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            cancel.cancelled().await;
            Ok(hf_core::runtime::CommandResult {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: hf_core::runtime::CommandTermination::Cancelled,
            })
        }

        async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
            Ok(())
        }

        async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
            Ok(String::new())
        }
    }

    #[async_trait::async_trait]
    impl hf_core::runtime::RuntimeAdapter for FailingKernelRuntime {
        async fn run_command(
            &self,
            _cmd: &[String],
            _cwd: &Path,
            _limits: &hf_core::runtime::ResourceLimits,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            unreachable!("syzkaller uses the streaming runtime method")
        }

        async fn run_command_streaming_opts(
            &self,
            _cmd: &[String],
            _cwd: &Path,
            _limits: &hf_core::runtime::ResourceLimits,
            _opts: &hf_core::runtime::SandboxOptions,
            _cancel: &CancellationToken,
            _on_line: &hf_core::runtime::LineSink<'_>,
        ) -> Result<hf_core::runtime::CommandResult, ClassifiedError> {
            Err(ClassifiedError::Sandbox("kernel runtime failed".to_owned()))
        }

        async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
            Ok(())
        }

        async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
            Ok(String::new())
        }
    }

    /// A configuration directory whose sandbox budget hosts one emulated
    /// guest; the default budget is refused before a kernel run is admitted.
    /// Restores the previous directory on drop. Callers hold the workspace
    /// environment gate.
    struct KernelBudgetConfig {
        previous: Option<std::ffi::OsString>,
        _directory: tempfile::TempDir,
    }

    impl KernelBudgetConfig {
        fn install() -> Self {
            let directory = tempfile::tempdir().unwrap();
            std::fs::write(
                directory.path().join("oxfuzz.toml"),
                "[fuzzing.sandbox]\nmax_mem_mb = 4096\n",
            )
            .unwrap();
            let previous = std::env::var_os("HF_CONFIG_DIR");
            std::env::set_var("HF_CONFIG_DIR", directory.path());
            Self {
                previous,
                _directory: directory,
            }
        }
    }

    impl Drop for KernelBudgetConfig {
        fn drop(&mut self) {
            match self.previous.take() {
                Some(value) => std::env::set_var("HF_CONFIG_DIR", value),
                None => std::env::remove_var("HF_CONFIG_DIR"),
            }
        }
    }

    fn write_manager_config(directory: &Path) -> PathBuf {
        for (name, contents) in [
            ("kernel", b"kernel".as_slice()),
            ("rootfs.img", b"rootfs".as_slice()),
            ("id_rsa", b"key".as_slice()),
        ] {
            std::fs::write(directory.join(name), contents).unwrap();
        }
        let config = serde_json::json!({
            "target": "linux/amd64",
            "http": "127.0.0.1:56741",
            "workdir": "workdir",
            "image": "rootfs.img",
            "sshkey": "id_rsa",
            "syzkaller": "/opt/syzkaller",
            "type": "qemu",
            "vm": {
                "count": 1,
                "kernel": "kernel",
                "qemu_args": "-machine pc,accel=tcg -cpu max"
            }
        });
        let path = directory.join("manager.cfg");
        std::fs::write(&path, serde_json::to_vec(&config).unwrap()).unwrap();
        path
    }

    #[tokio::test]
    async fn admitted_syzkaller_run_has_exact_id_cancellation_and_health_cleanup() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let _budget = KernelBudgetConfig::install();
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let project = std::fs::canonicalize(project).unwrap();
        let artifacts = directory.path().join("artifacts");
        std::fs::create_dir(&artifacts).unwrap();
        let manager_cfg = write_manager_config(&artifacts);
        let workspace = directory.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let store = Arc::new(
            hf_storage::Store::connect(directory.path().join("kernel.db"))
                .await
                .unwrap(),
        );
        let service = ServiceContainer::new(Arc::new(CancelledKernelRuntime), None)
            .with_store(Arc::clone(&store));
        let options = SyzkallerRunOpts {
            project,
            arch: Some("amd64".to_owned()),
            duration_secs: 60,
            kernel_image: None,
            disk_image: None,
            ssh_key: None,
            manager_cfg: Some(manager_cfg.to_string_lossy().into_owned()),
            vm_count: Some(1),
        };
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let started_tx = Mutex::new(Some(started_tx));
        let runner_service = service.clone();
        let runner = tokio::spawn(async move {
            runner_service
                .run_syzkaller_observed_with_environment(
                    &options,
                    &|_| {},
                    &|run_id| {
                        if let Some(sender) = started_tx.lock().unwrap().take() {
                            let _receiver_dropped = sender.send(run_id);
                        }
                    },
                    true,
                    Some(workspace),
                )
                .await
        });
        let run_id = tokio::time::timeout(std::time::Duration::from_secs(5), started_rx)
            .await
            .expect("started callback")
            .expect("started id");
        assert_eq!(service.active_run_ids(), vec![run_id]);
        assert_eq!(
            service.request_run_cancel(run_id).await.unwrap(),
            crate::container::RunCancelOutcome::Accepted
        );

        let summary = tokio::time::timeout(std::time::Duration::from_secs(5), runner)
            .await
            .expect("kernel run returned")
            .expect("kernel task joined")
            .expect("cooperative cancellation retains a summary");
        assert_eq!(summary.run_id, Some(run_id));
        assert_eq!(
            summary.termination,
            Some(hf_core::runtime::CommandTermination::Cancelled)
        );
        assert_eq!(
            store.get_run(run_id).await.unwrap().unwrap().status,
            RunStatus::Cancelled
        );
        let telemetry = store.run_telemetry(run_id).await.unwrap().unwrap();
        assert_eq!(telemetry.managed_invocations_expected, 0);
        assert_eq!(telemetry.managed_invocations_alive, 0);
        assert!(service.live_campaign_telemetry(run_id).is_none());
    }

    /// A kernel campaign the sandbox killed: the operator is told it was
    /// killed and which budget to raise, the run keeps the figures it reached,
    /// and every launch note is attributed to the admitted run (a note sent
    /// before admission has no run id and the desktop drops it).
    #[tokio::test]
    async fn a_killed_kernel_campaign_names_the_memory_budget_and_keeps_its_figures() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let _budget = KernelBudgetConfig::install();
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let project = std::fs::canonicalize(project).unwrap();
        let artifacts = directory.path().join("artifacts");
        std::fs::create_dir(&artifacts).unwrap();
        let manager_cfg = write_manager_config(&artifacts);
        let workspace = directory.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let store = Arc::new(
            hf_storage::Store::connect(directory.path().join("kernel.db"))
                .await
                .unwrap(),
        );
        let service = ServiceContainer::new(Arc::new(KilledKernelRuntime), None)
            .with_store(Arc::clone(&store));
        let options = SyzkallerRunOpts {
            project,
            arch: Some("amd64".to_owned()),
            duration_secs: 60,
            kernel_image: None,
            disk_image: None,
            ssh_key: None,
            manager_cfg: Some(manager_cfg.to_string_lossy().into_owned()),
            vm_count: Some(1),
        };
        let started = Mutex::new(None);
        let events = Mutex::new(Vec::new());

        let error = service
            .run_syzkaller_observed_with_environment(
                &options,
                &|progress| {
                    if let FuzzProgress::LogLine(line) = progress {
                        events.lock().unwrap().push(line);
                    }
                },
                &|run_id| {
                    *started.lock().unwrap() = Some(run_id);
                    events.lock().unwrap().push("<admitted>".to_owned());
                },
                true,
                Some(workspace),
            )
            .await
            .unwrap_err();

        let message = error.to_string();
        assert!(message.contains("killed"), "{message}");
        assert!(
            message.contains("fuzzing.sandbox.max_mem_mb") && message.contains("4096"),
            "{message}"
        );
        let events = events.lock().unwrap().clone();
        assert_eq!(events.first().map(String::as_str), Some("<admitted>"));
        assert!(
            events
                .iter()
                .any(|line| line.contains("Launching syz-manager")),
            "{events:?}"
        );
        let run_id = started.lock().unwrap().expect("admitted run id");
        let run = store.get_run(run_id).await.unwrap().unwrap();
        assert_eq!(run.status, RunStatus::Failed);
        assert_eq!(run.edges, Some(5822));
        assert_eq!(run.execs_total, Some(1234));
    }

    #[tokio::test]
    async fn admitted_syzkaller_runtime_failure_retains_final_health_before_returning_error() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let _budget = KernelBudgetConfig::install();
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let project = std::fs::canonicalize(project).unwrap();
        let artifacts = directory.path().join("artifacts");
        std::fs::create_dir(&artifacts).unwrap();
        let manager_cfg = write_manager_config(&artifacts);
        let workspace = directory.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let store = Arc::new(
            hf_storage::Store::connect(directory.path().join("kernel.db"))
                .await
                .unwrap(),
        );
        let service = ServiceContainer::new(Arc::new(FailingKernelRuntime), None)
            .with_store(Arc::clone(&store));
        let options = SyzkallerRunOpts {
            project,
            arch: Some("amd64".to_owned()),
            duration_secs: 60,
            kernel_image: None,
            disk_image: None,
            ssh_key: None,
            manager_cfg: Some(manager_cfg.to_string_lossy().into_owned()),
            vm_count: Some(1),
        };
        let started = Mutex::new(None);

        let error = service
            .run_syzkaller_observed_with_environment(
                &options,
                &|_| {},
                &|run_id| *started.lock().unwrap() = Some(run_id),
                true,
                Some(workspace),
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("kernel runtime failed"),
            "{error}"
        );
        let run_id = started.lock().unwrap().expect("admitted run id");
        assert_eq!(
            store.get_run(run_id).await.unwrap().unwrap().status,
            RunStatus::Failed
        );
        assert!(store
            .list_campaign_health_events(Some(run_id), 20)
            .await
            .unwrap()
            .iter()
            .any(|event| event.condition == "run_failed"));
        let telemetry = store.run_telemetry(run_id).await.unwrap().unwrap();
        assert_eq!(telemetry.managed_invocations_expected, 0);
        assert_eq!(telemetry.managed_invocations_alive, 0);
        assert!(service.live_campaign_telemetry(run_id).is_none());
    }
}

#[cfg(test)]
mod live_syzkaller_tests {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// Run a real syzkaller campaign in the sandbox against operator-built
    /// artifacts, under emulation where the host has no KVM, and show that a
    /// guest boots, programs execute, coverage is collected, the run is
    /// recorded as completed, and its corpus is retained.
    ///
    /// `OXFUZZ_KERNEL_ARTIFACTS` names a directory holding the kernel
    /// (`Image` or `bzImage`), `rootfs.img` and `rootfs.id_rsa`, built as
    /// `docs/guides/SYZKALLER_SETUP.md` describes. `OXFUZZ_KERNEL_SECONDS`
    /// overrides the 900 second campaign.
    #[tokio::test]
    #[ignore = "requires Docker, the pinned sandbox image and OXFUZZ_KERNEL_ARTIFACTS"]
    async fn live_syzkaller_boots_executes_programs_and_records_the_campaign() {
        assert!(hf_runtime::docker_daemon_ready());
        let artifacts = PathBuf::from(
            std::env::var("OXFUZZ_KERNEL_ARTIFACTS")
                .expect("OXFUZZ_KERNEL_ARTIFACTS names the kernel artifact directory"),
        );
        let kernel = ["Image", "bzImage"]
            .iter()
            .map(|name| artifacts.join(name))
            .find(|path| path.is_file())
            .expect("the artifact directory holds Image or bzImage");
        let duration_secs = std::env::var("OXFUZZ_KERNEL_SECONDS")
            .ok()
            .and_then(|value| value.parse().ok())
            .unwrap_or(900);
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let project = std::fs::canonicalize(project).unwrap();
        let workspace = directory.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let workspace = std::fs::canonicalize(workspace).unwrap();
        let store = Arc::new(
            hf_storage::Store::connect(directory.path().join("kernel.db"))
                .await
                .unwrap(),
        );
        let runtime = hf_runtime::docker::DockerRuntime::new(
            hf_runtime::RuntimeConfig::default(),
            directory.path(),
        );
        let service = ServiceContainer::new(Arc::new(runtime), None).with_store(Arc::clone(&store));
        let options = SyzkallerRunOpts {
            project: project.clone(),
            arch: None,
            duration_secs,
            kernel_image: Some(kernel.to_string_lossy().into_owned()),
            disk_image: Some(artifacts.join("rootfs.img").to_string_lossy().into_owned()),
            ssh_key: Some(
                artifacts
                    .join("rootfs.id_rsa")
                    .to_string_lossy()
                    .into_owned(),
            ),
            manager_cfg: None,
            vm_count: Some(1),
        };
        let started = Mutex::new(None);
        // Retained evidence goes under the configured workspace root; keep it
        // out of the operator's own application data.
        let previous = std::env::var_os("HF_WORKSPACE_DIR");
        std::env::set_var("HF_WORKSPACE_DIR", &workspace);

        let summary = service
            .run_syzkaller_observed_with_environment(
                &options,
                &|progress| {
                    if let FuzzProgress::LogLine(line) = progress {
                        println!("{line}");
                    }
                },
                &|run_id| *started.lock().unwrap() = Some(run_id),
                true,
                Some(workspace),
            )
            .await
            .unwrap();
        println!("summary: {summary:?}");

        let run_id = started.lock().unwrap().expect("the campaign was admitted");
        assert_eq!(summary.run_id, Some(run_id));
        assert_eq!(summary.project_root, project);
        assert!(summary.execs_total > 0, "the guest executed programs");
        assert!(summary.edges > 0, "the kernel reported coverage");
        let run = store.get_run(run_id).await.unwrap().unwrap();
        assert_eq!(run.engine, EngineKind::Syzkaller);
        assert_eq!(run.status, RunStatus::Done);
        let retained = workspace_dir(&project, &summary.target).join(run_output_relative(run_id));
        match previous {
            Some(value) => std::env::set_var("HF_WORKSPACE_DIR", value),
            None => std::env::remove_var("HF_WORKSPACE_DIR"),
        }
        assert!(
            retained.starts_with(std::fs::canonicalize(directory.path()).unwrap()),
            "evidence stays inside the test directory: {}",
            retained.display()
        );
        assert!(
            retained.join("corpus.db").is_file(),
            "the campaign corpus is retained under {}",
            retained.display()
        );
    }
}

#[cfg(all(test, unix, feature = "semgrep-enrichment"))]
mod semgrep_ranking_consumer_tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use chrono::Utc;
    use hf_storage::Store;

    use super::*;

    async fn semgrep_run_count(store: &Store) -> i64 {
        sqlx::query_scalar("SELECT COUNT(*) FROM semgrep_enrichment_runs")
            .fetch_one(store.pool())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn campaign_uses_overlay_only_for_implicit_target_selection() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("parser.c"),
            "int parse_complex(const unsigned char *data, int size) {\n\
             if (size > 2 && data[0] == 1) { return data[1]; }\n\
             return 0;\n\
             }\n\
             int parse_simple(const unsigned char *data, int size) {\n\
             return size > 0 ? data[0] : 0;\n\
             }\n",
        )
        .unwrap();
        let project = std::fs::canonicalize(root.path()).unwrap();
        let inventory = hf_discovery::discover(&project, TargetLanguage::C)
            .await
            .unwrap();
        assert!(inventory.candidates.len() >= 2);
        let base_first = inventory.ranked()[0].clone();
        let boosted = inventory
            .ranked()
            .into_iter()
            .find(|candidate| candidate.id != base_first.id)
            .unwrap()
            .clone();
        assert!(base_first.fit_score < 1.0);
        let store = Arc::new(
            Store::connect(root.path().join("campaign.db"))
                .await
                .unwrap(),
        );
        store.save_inventory(&inventory, Utc::now()).await.unwrap();
        let service = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
            .with_store(Arc::clone(&store));
        service
            .semgrep_test_publish_inventory(&inventory, HashMap::from([(boosted.id, 0.2)]))
            .await
            .unwrap();
        let before = semgrep_run_count(&store).await;

        let implicit = service
            .run_campaign(
                &project,
                None,
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                1,
                None,
                None,
                None,
                None,
                None,
                1,
            )
            .await
            .unwrap_err()
            .to_string();
        let explicit = service
            .run_campaign(
                &project,
                Some(&base_first.symbol),
                EngineKind::LibFuzzer,
                TargetLanguage::C,
                1,
                None,
                None,
                None,
                None,
                None,
                1,
            )
            .await
            .unwrap_err()
            .to_string();

        assert!(
            implicit.contains(&format!("'{}'", boosted.symbol)),
            "implicit target error did not name boosted candidate: {implicit}"
        );
        assert!(
            explicit.contains(&format!("'{}'", base_first.symbol)),
            "explicit target changed under overlay: {explicit}"
        );
        assert_eq!(semgrep_run_count(&store).await, before);
    }
}

#[cfg(test)]
mod cmplog_companion_tests {
    use super::super::harness_workspace::harness_cmplog_binary_name;
    use super::require_cmplog_companion;
    use hf_core::engine::EngineKind;
    use hf_core::harness::{BuildCommand, CmpLogCompanion, Harness, HarnessStatus};
    use hf_core::target::{Sanitizer, TargetLanguage};
    use sha2::{Digest as _, Sha256};
    use uuid::Uuid;

    fn harness(cmplog: Option<CmpLogCompanion>) -> Harness {
        Harness {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            engine: EngineKind::AflPlusPlus,
            source: "int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n){return 0;}".into(),
            language: TargetLanguage::C,
            build_cmd: BuildCommand {
                compiler: "afl-clang-fast".into(),
                args: Vec::new(),
                output: "fuzz_parse".into(),
                extra_flags: Vec::new(),
            },
            sanitizer: Sanitizer::Address,
            status: HarnessStatus::Promoted,
            smoke_run: None,
            cmplog,
            custom_mutator: None,
        }
    }

    fn companion_record(digest: Option<String>) -> CmpLogCompanion {
        CmpLogCompanion {
            build_cmd: BuildCommand {
                compiler: "afl-clang-fast".into(),
                args: Vec::new(),
                output: "fuzz_parse.cmplog".into(),
                extra_flags: Vec::new(),
            },
            binary_sha256: digest,
        }
    }

    #[test]
    fn a_companionless_revision_fails_loud_naming_the_build() {
        let workspace = tempfile::tempdir().unwrap();
        let error =
            require_cmplog_companion("parse", &harness(None), workspace.path()).unwrap_err();
        let message = error.to_string();
        assert!(message.contains("CmpLog"), "{message}");
        assert_flags_only_in_remediation(&message);
        assert!(
            message.contains("oxfuzz harness --target parse --engine afl++ --cmplog"),
            "{message}"
        );
    }

    /// The desktop app shows only what precedes the remediation mark, so a
    /// command-line flag may appear only after it.
    fn assert_flags_only_in_remediation(message: &str) {
        let (reason, remediation) = message
            .split_once(super::super::fuzz::REMEDIATION_MARK)
            .unwrap_or_else(|| panic!("no remediation mark in: {message}"));
        assert!(!reason.contains("--") && !reason.contains('`'), "{reason}");
        assert!(remediation.contains("oxfuzz harness"), "{remediation}");
    }

    #[test]
    fn a_missing_companion_file_fails_loud() {
        let workspace = tempfile::tempdir().unwrap();
        let harness = harness(Some(companion_record(Some("ab".repeat(32)))));
        let error = require_cmplog_companion("parse", &harness, workspace.path()).unwrap_err();
        assert!(error.to_string().contains("missing"), "{error}");
        assert_flags_only_in_remediation(&error.to_string());
    }

    #[test]
    fn a_digest_mismatch_fails_loud() {
        let workspace = tempfile::tempdir().unwrap();
        let companion = workspace.path().join(harness_cmplog_binary_name("parse"));
        std::fs::write(&companion, b"stale companion").unwrap();
        let harness = harness(Some(companion_record(Some("ab".repeat(32)))));
        let error = require_cmplog_companion("parse", &harness, workspace.path()).unwrap_err();
        assert!(error.to_string().contains("stale or tampered"), "{error}");
        assert_flags_only_in_remediation(&error.to_string());
    }

    #[test]
    fn a_sanitizer_mismatch_keeps_its_flags_in_the_remediation() {
        let error = super::sanitizer_mismatch(
            "parse",
            &harness(None),
            EngineKind::AflPlusPlus,
            Sanitizer::Undefined,
        );
        assert_flags_only_in_remediation(&error.to_string());
    }

    #[test]
    fn the_recorded_companion_resolves() {
        let workspace = tempfile::tempdir().unwrap();
        let companion = workspace.path().join(harness_cmplog_binary_name("parse"));
        std::fs::write(&companion, b"reviewed companion").unwrap();
        let digest = format!("{:x}", Sha256::digest(b"reviewed companion"));
        let harness = harness(Some(companion_record(Some(digest))));
        let resolved = require_cmplog_companion("parse", &harness, workspace.path())
            .expect("the recorded companion resolves");
        assert_eq!(resolved, companion);
    }
}

#[cfg(test)]
mod dictionary_llm_tests {
    use super::AiPolicy;
    use super::ServiceContainer;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// Counts dispatches and refuses each one: any provider call in these
    /// tests is a failure, not an answer source.
    struct RefusingPool {
        calls: AtomicUsize,
    }

    #[async_trait::async_trait]
    impl hf_core::provider::ProviderPool for RefusingPool {
        async fn chat_completion(
            &self,
            _request: &hf_core::provider::ChatRequest,
            _route: &hf_core::provider::RouteRequest,
        ) -> Result<hf_core::provider::ChatResponse, hf_core::provider::ProviderError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(hf_core::provider::ProviderError::Other {
                message: "no dispatch is expected here".to_owned(),
            })
        }
        async fn chat_completion_stream(
            &self,
            _request: &hf_core::provider::ChatRequest,
            _route: &hf_core::provider::RouteRequest,
        ) -> Result<hf_core::provider::ChatStreamResponse, hf_core::provider::ProviderError>
        {
            Err(hf_core::provider::ProviderError::Other {
                message: "streaming is unused".to_owned(),
            })
        }
        fn report_error(
            &self,
            _provider_id: &hf_core::types::ProviderId,
            _error: &hf_core::provider::ProviderError,
        ) {
        }
        async fn provider_statuses(&self) -> Vec<hf_core::provider::ProviderStatus> {
            Vec::new()
        }
        async fn freeze(&self, _provider_id: &hf_core::types::ProviderId, _reason: String) {}
        async fn thaw(
            &self,
            _provider_id: &hf_core::types::ProviderId,
        ) -> Result<(), hf_core::provider::ProviderError> {
            Ok(())
        }
    }

    /// Without a store the model-visible prompt cannot be retained, so no
    /// augmentation happens: the static dictionary stays as extracted
    /// (Engineering Protocol 2.13).
    #[tokio::test]
    async fn augment_without_a_store_leaves_the_static_dictionary_untouched() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("parse.c"),
            "#include <string.h>\nint parse_entry(const unsigned char *data, size_t size) { return size < 4 || memcmp(data, \"IHDR\", 4) == 0; }\n",
        )
        .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let static_dict = "\"IHDR\"\n";
        let dict_path = workspace.path().join("fuzzer.dict");
        std::fs::write(&dict_path, static_dict).unwrap();
        let pool = Arc::new(RefusingPool {
            calls: AtomicUsize::new(0),
        });
        let service = ServiceContainer::new(
            Arc::new(hf_runtime::StubRuntime),
            Some(pool.clone() as Arc<dyn hf_core::provider::ProviderPool>),
        );

        service
            .augment_dictionary_llm(project.path(), "parse_entry", &dict_path, AiPolicy::Auto)
            .await
            .expect("auto keeps the silent skip without a store");

        assert_eq!(
            pool.calls.load(Ordering::SeqCst),
            0,
            "no dispatch without a retained prompt"
        );
        assert_eq!(
            std::fs::read_to_string(&dict_path).unwrap(),
            static_dict,
            "the static dictionary is untouched"
        );
    }

    /// `Off` skips augmentation entirely: no dispatch and no retained row,
    /// even with a pool and a store configured.
    #[tokio::test]
    async fn augment_with_off_never_dispatches() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("parse.c"),
            "#include <string.h>\nint parse_entry(const unsigned char *data, size_t size) { return size < 4 || memcmp(data, \"IHDR\", 4) == 0; }\n",
        )
        .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let static_dict = "\"IHDR\"\n";
        let dict_path = workspace.path().join("fuzzer.dict");
        std::fs::write(&dict_path, static_dict).unwrap();
        let pool = Arc::new(RefusingPool {
            calls: AtomicUsize::new(0),
        });
        let store = Arc::new(
            hf_storage::Store::connect(workspace.path().join("policy.db"))
                .await
                .unwrap(),
        );
        let service = ServiceContainer::new(
            Arc::new(hf_runtime::StubRuntime),
            Some(pool.clone() as Arc<dyn hf_core::provider::ProviderPool>),
        )
        .with_store(store);

        service
            .augment_dictionary_llm(project.path(), "parse_entry", &dict_path, AiPolicy::Off)
            .await
            .expect("off is not an error");

        assert_eq!(
            pool.calls.load(Ordering::SeqCst),
            0,
            "off dispatches nothing"
        );
        assert_eq!(
            std::fs::read_to_string(&dict_path).unwrap(),
            static_dict,
            "the static dictionary is untouched"
        );
    }

    /// `Require` without a provider is an error for run staging, not a silent
    /// static dictionary.
    #[tokio::test]
    async fn augment_with_require_without_a_pool_is_an_error() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("parse.c"),
            "#include <string.h>\nint parse_entry(const unsigned char *data, size_t size) { return size < 4 || memcmp(data, \"IHDR\", 4) == 0; }\n",
        )
        .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let dict_path = workspace.path().join("fuzzer.dict");
        std::fs::write(&dict_path, "\"IHDR\"\n").unwrap();
        let store = Arc::new(
            hf_storage::Store::connect(workspace.path().join("policy.db"))
                .await
                .unwrap(),
        );
        let service =
            ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None).with_store(store);

        let error = service
            .augment_dictionary_llm(project.path(), "parse_entry", &dict_path, AiPolicy::Require)
            .await
            .expect_err("a required augmentation without a provider must fail loud");
        assert!(
            error.to_string().contains("no LLM provider"),
            "the error names the missing model: {error}"
        );
    }

    /// `Require` with an unresolvable target is an error for run staging.
    #[tokio::test]
    async fn augment_with_require_on_an_unresolvable_target_is_an_error() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("parse.c"),
            "#include <string.h>\nint parse_entry(const unsigned char *data, size_t size) { return size < 4 || memcmp(data, \"IHDR\", 4) == 0; }\n",
        )
        .unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let dict_path = workspace.path().join("fuzzer.dict");
        std::fs::write(&dict_path, "\"IHDR\"\n").unwrap();
        let pool = Arc::new(RefusingPool {
            calls: AtomicUsize::new(0),
        });
        let store = Arc::new(
            hf_storage::Store::connect(workspace.path().join("policy.db"))
                .await
                .unwrap(),
        );
        let service = ServiceContainer::new(
            Arc::new(hf_runtime::StubRuntime),
            Some(pool.clone() as Arc<dyn hf_core::provider::ProviderPool>),
        )
        .with_store(store);

        let error = service
            .augment_dictionary_llm(
                project.path(),
                "no_such_target",
                &dict_path,
                AiPolicy::Require,
            )
            .await
            .expect_err("a required augmentation of nothing must fail loud");
        assert!(
            error.to_string().contains("could not be resolved"),
            "the error names the unresolvable target: {error}"
        );
        assert_eq!(
            pool.calls.load(Ordering::SeqCst),
            0,
            "an unresolvable target is refused before dispatch"
        );
    }
}

#[cfg(test)]
mod allocation_preparation_tests {
    use super::*;
    use sha2::{Digest, Sha256};
    #[tokio::test]
    async fn userspace_preparation_rejects_a_harness_changed_after_admission() {
        let root = tempfile::tempdir().unwrap();
        let harness = hf_core::harness::Harness {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            engine: EngineKind::LibFuzzer,
            source: "changed source".into(),
            language: TargetLanguage::C,
            sanitizer: hf_core::target::Sanitizer::Address,
            status: HarnessStatus::Promoted,
            smoke_run: None,
            custom_mutator: None,
            cmplog: None,
            build_cmd: hf_core::harness::BuildCommand {
                compiler: "clang".into(),
                args: Vec::new(),
                output: root.path().join("unused"),
                extra_flags: Vec::new(),
            },
        };
        let grant = crate::campaign_allocation::AllocationGrant {
            id: Uuid::new_v4(),
            plan_id: Uuid::new_v4(),
            schedule_id: "schedule".into(),
            created_at: Utc::now().to_rfc3339(),
            duration_secs: 10,
            candidate: crate::campaign_allocation::AllocationCandidate {
                target: "a.c::parse".into(),
                dispatch_target: "parse".into(),
                target_id: harness.target_id,
                harness_id: harness.id,
                engine: "libfuzzer".into(),
                language: "c".into(),
                source_sha256: "a".repeat(64),
            },
        };
        let service = ServiceContainer::stubbed();
        let result = crate::campaign_allocation::with_grant(
            &grant,
            service.prepare_userspace_run(
                root.path(),
                "parse",
                resolve_fuzzing_run(
                    EngineKind::LibFuzzer,
                    10,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                )
                .unwrap(),
                &harness,
                root.path(),
                root.path().join("corpus"),
                None,
                crate::AiPolicy::Auto,
            ),
        )
        .await;
        let Err(error) = result else {
            panic!("changed harness was prepared");
        };
        assert!(
            error
                .to_string()
                .contains("active harness changed since allocation approval"),
            "{error}"
        );
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }
    #[tokio::test]
    async fn userspace_preparation_enforces_one_attempt_and_granted_seconds() {
        let root = tempfile::tempdir().unwrap();
        let harness = hf_core::harness::Harness {
            id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            engine: EngineKind::LibFuzzer,
            source: "approved source".into(),
            language: TargetLanguage::C,
            sanitizer: hf_core::target::Sanitizer::Address,
            status: HarnessStatus::Promoted,
            smoke_run: None,
            custom_mutator: None,
            cmplog: None,
            build_cmd: hf_core::harness::BuildCommand {
                compiler: "clang".into(),
                args: Vec::new(),
                output: root.path().join("unused"),
                extra_flags: Vec::new(),
            },
        };
        let grant = crate::campaign_allocation::AllocationGrant {
            id: Uuid::new_v4(),
            plan_id: Uuid::new_v4(),
            schedule_id: "schedule".into(),
            created_at: Utc::now().to_rfc3339(),
            duration_secs: 10,
            candidate: crate::campaign_allocation::AllocationCandidate {
                target: "a.c::parse".into(),
                dispatch_target: "parse".into(),
                target_id: harness.target_id,
                harness_id: harness.id,
                engine: "libfuzzer".into(),
                language: "c".into(),
                source_sha256: format!("{:x}", Sha256::digest(harness.source.as_bytes())),
            },
        };
        let service = ServiceContainer::stubbed();
        crate::campaign_allocation::with_grant(&grant, async {
            let result = service
                .prepare_userspace_run(
                    root.path(),
                    "parse",
                    resolve_fuzzing_run(
                        EngineKind::LibFuzzer,
                        11,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap(),
                    &harness,
                    root.path(),
                    root.path().join("corpus"),
                    None,
                    crate::AiPolicy::Auto,
                )
                .await;
            let Err(error) = result else {
                panic!("over-budget run prepared");
            };
            assert!(
                error.to_string().contains("exceeds allocation duration"),
                "{error}"
            );
        })
        .await;
        crate::campaign_allocation::with_grant(&grant, async {
            let first = service
                .prepare_userspace_run(
                    root.path(),
                    "parse",
                    resolve_fuzzing_run(
                        EngineKind::LibFuzzer,
                        10,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap(),
                    &harness,
                    root.path(),
                    root.path().join("corpus"),
                    None,
                    crate::AiPolicy::Auto,
                )
                .await;
            assert!(first.is_err());
            let second = service
                .prepare_userspace_run(
                    root.path(),
                    "parse",
                    resolve_fuzzing_run(
                        EngineKind::LibFuzzer,
                        10,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                    )
                    .unwrap(),
                    &harness,
                    root.path(),
                    root.path().join("corpus"),
                    None,
                    crate::AiPolicy::Auto,
                )
                .await;
            let Err(error) = second else {
                panic!("grant reused");
            };
            assert!(error.to_string().contains("already attempted"), "{error}");
        })
        .await;
    }
}

#[cfg(test)]
mod afl_stats_polling_tests {
    use super::poll_afl_stats_while;
    use hf_core::engine::FuzzProgress;
    use hf_core::error::ClassifiedError;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    fn recorded(events: &Arc<Mutex<Vec<FuzzProgress>>>) -> impl Fn(FuzzProgress) + '_ {
        move |progress| {
            events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(progress);
        }
    }

    fn execs_totals(events: &[FuzzProgress]) -> Vec<u64> {
        events
            .iter()
            .filter_map(|progress| match progress {
                FuzzProgress::Stats(stats) => stats.execs_total,
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn poller_streams_each_changed_snapshot_until_the_run_ends() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path();
        std::fs::create_dir(output.join("default")).unwrap();
        std::fs::write(
            output.join("default/fuzzer_stats"),
            "execs_done : 100\nexecs_per_sec : 50\n",
        )
        .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = recorded(&events);
        let writer = output.to_path_buf();
        let run = async move {
            // Mid-run, AFL++ flushes a newer snapshot into the bind mount.
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::fs::write(
                writer.join("default/fuzzer_stats"),
                "execs_done : 200\nexecs_per_sec : 80\n",
            )
            .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok::<_, ClassifiedError>(7)
        };

        let result = poll_afl_stats_while(run, output, Duration::from_millis(10), &sink).await;

        assert_eq!(result.unwrap(), 7, "the run's own result passes through");
        let totals = execs_totals(&events.lock().unwrap());
        assert_eq!(
            totals.first(),
            Some(&100),
            "the initial snapshot: {totals:?}"
        );
        assert!(
            totals.contains(&200),
            "the mid-run flush must be observed: {totals:?}"
        );
        // Snapshots are de-duplicated: the unchanged file is not re-emitted
        // on every tick.
        assert_eq!(
            totals.iter().filter(|total| **total == 100).count(),
            1,
            "an unchanged snapshot must not be re-emitted: {totals:?}"
        );
    }

    #[tokio::test]
    async fn poller_emits_nothing_until_afl_flushes_the_first_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = recorded(&events);
        let run = async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            Ok::<_, ClassifiedError>(())
        };

        poll_afl_stats_while(run, dir.path(), Duration::from_millis(10), &sink)
            .await
            .unwrap();

        assert!(
            events.lock().unwrap().is_empty(),
            "no fuzzer_stats file means no stats events"
        );
    }

    #[tokio::test]
    async fn poller_drives_the_live_tile_signals_and_counts_each_crash_once() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path();
        // A fresh run: no stats file exists before launch.
        std::fs::create_dir(output.join("default")).unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = recorded(&events);
        let writer = output.to_path_buf();
        let run = async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            std::fs::write(
                writer.join("default/fuzzer_stats"),
                "execs_done : 100\nexecs_per_sec : 50\nedges_found : 4\nsaved_crashes : 1\n",
            )
            .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::fs::write(
                writer.join("default/fuzzer_stats"),
                "execs_done : 300\nexecs_per_sec : 90\nedges_found : 9\nsaved_crashes : 3\n",
            )
            .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok::<_, ClassifiedError>(())
        };

        poll_afl_stats_while(run, output, Duration::from_millis(10), &sink)
            .await
            .unwrap();

        let events = events.lock().unwrap();
        let edges: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                FuzzProgress::EdgesCovered(v) => Some(*v),
                _ => None,
            })
            .collect();
        let rates: Vec<f64> = events
            .iter()
            .filter_map(|e| match e {
                FuzzProgress::ExecsPerSec(v) => Some(*v),
                _ => None,
            })
            .collect();
        let crashes: Vec<u32> = events
            .iter()
            .filter_map(|e| match e {
                FuzzProgress::CrashesFound(v) => Some(*v),
                _ => None,
            })
            .collect();
        assert_eq!(edges, vec![4, 9], "{events:?}");
        assert_eq!(rates, vec![50.0, 90.0], "{events:?}");
        assert_eq!(
            crashes,
            vec![1, 2],
            "deltas sum to the saved-crash total, never double counting: {events:?}"
        );
    }

    #[tokio::test]
    async fn poller_does_not_report_a_resumed_donors_crashes_as_new() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path();
        std::fs::create_dir(output.join("default")).unwrap();
        // The donor run's copied stats: 5 crashes already saved.
        std::fs::write(
            output.join("default/fuzzer_stats"),
            "execs_done : 100\nsaved_crashes : 5\n",
        )
        .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = recorded(&events);
        let writer = output.to_path_buf();
        let run = async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            // AFL++ restored 5 and this run found 2 more.
            std::fs::write(
                writer.join("default/fuzzer_stats"),
                "execs_done : 300\nsaved_crashes : 7\n",
            )
            .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok::<_, ClassifiedError>(())
        };

        poll_afl_stats_while(run, output, Duration::from_millis(10), &sink)
            .await
            .unwrap();

        let crashes: Vec<u32> = events
            .lock()
            .unwrap()
            .iter()
            .filter_map(|e| match e {
                FuzzProgress::CrashesFound(v) => Some(*v),
                _ => None,
            })
            .collect();
        assert_eq!(crashes, vec![2], "only this run's crashes: {crashes:?}");
    }

    #[tokio::test]
    async fn poller_survives_a_malformed_snapshot_and_recovers_on_the_next_tick() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path();
        std::fs::create_dir(output.join("default")).unwrap();
        // A mid-write or corrupt snapshot must not fail the run.
        std::fs::write(
            output.join("default/fuzzer_stats"),
            "execs_done : garbage\n",
        )
        .unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = recorded(&events);
        let writer = output.to_path_buf();
        let run = async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            std::fs::write(writer.join("default/fuzzer_stats"), "execs_done : 42\n").unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok::<_, ClassifiedError>(())
        };

        poll_afl_stats_while(run, output, Duration::from_millis(10), &sink)
            .await
            .unwrap();

        assert_eq!(
            execs_totals(&events.lock().unwrap()),
            vec![42],
            "only the valid snapshot is emitted"
        );
    }
}

#[cfg(test)]
mod cumulative_rate_tests {
    use std::time::{Duration, Instant};

    use super::CumulativeRate;

    /// syz-manager reports a cumulative count; the stored figure is the peak
    /// rate between status lines, never the count itself.
    #[test]
    fn peak_is_the_highest_rate_between_readings_not_the_count() {
        let start = Instant::now();
        let mut rate = CumulativeRate::default();
        assert_eq!(rate.observe(start, 1_000), None, "one reading is no rate");
        assert_eq!(
            rate.observe(start + Duration::from_secs(2), 1_400),
            Some(200.0)
        );
        assert_eq!(
            rate.observe(start + Duration::from_secs(3), 1_500),
            Some(100.0)
        );
        assert_eq!(rate.peak, Some(200.0));
    }
}

#[cfg(test)]
mod campaign_termination_tests {
    use super::worse_termination;
    use hf_core::runtime::CommandTermination::{Cancelled, Completed, TimedOut};

    #[test]
    fn a_timed_out_iteration_is_not_hidden_by_a_later_clean_one() {
        assert_eq!(worse_termination(TimedOut, Completed), TimedOut);
        assert_eq!(worse_termination(Completed, TimedOut), TimedOut);
        assert_eq!(worse_termination(Completed, Completed), Completed);
    }

    #[test]
    fn a_cancellation_outranks_every_other_ending() {
        assert_eq!(worse_termination(TimedOut, Cancelled), Cancelled);
        assert_eq!(worse_termination(Cancelled, Completed), Cancelled);
    }
}

#[cfg(test)]
mod campaign_failure_tests {
    use super::CampaignFailure;
    use hf_core::error::ClassifiedError;

    #[test]
    fn an_error_before_any_iteration_carries_no_work() {
        let failure = CampaignFailure::from(ClassifiedError::Validation("no target".to_owned()));
        assert_eq!(failure.iterations_run, 0);
    }

    #[test]
    fn a_failure_prints_as_its_error_so_callers_keep_their_message() {
        let failure = CampaignFailure {
            error: ClassifiedError::Validation("triage failed".to_owned()),
            iterations_run: 2,
        };
        assert_eq!(failure.to_string(), failure.error.to_string());
        assert_eq!(
            failure.into_error().to_string(),
            "validation error: triage failed"
        );
    }
}
