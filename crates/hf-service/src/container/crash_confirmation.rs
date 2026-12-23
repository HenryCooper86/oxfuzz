//! Independent, bounded replay evidence for native minimizer output.

use std::io::Read;
use std::path::Path;

use hf_core::crash::{
    Crash, CrashKind, CrashOrigin, CrashReplayObservation, CrashReproduction, FaultAccess,
    FaultFrame,
};
use hf_core::error::ClassifiedError;
use hf_core::runtime::{CommandTermination, ResourceLimits, SandboxOptions};
use sha2::{Digest, Sha256};

use super::harness_workspace::container_input_path;
use super::ServiceContainer;

const MAX_REPLAY_LOG_BYTES: usize = 32 * 1024;
/// Replays of the crash input that must agree before controls are meaningful.
const CONTROL_BASELINE_RUNS: usize = 2;

#[derive(Debug, PartialEq, Eq)]
struct FailureIdentity {
    kind: CrashKind,
    signature: String,
    origin: CrashOrigin,
    class: String,
    /// The project's frames, for a class whose signature does not locate it.
    project_stack: Vec<FaultFrame>,
}

/// Whether the innermost frames of a `class` are the runtime's or an
/// allocator's. The signature is made of those, so in one program it can be the
/// same for every abort, every leak and every allocation above the limit.
fn needs_project_stack(class: &str) -> bool {
    matches!(class, "sigabrt" | "abrt" | "memory-leak" | OUT_OF_MEMORY)
}

/// The class of an allocation above libFuzzer's limit.
const OUT_OF_MEMORY: &str = "out-of-memory";

fn semantic_class(kind: CrashKind, log: &str) -> Option<String> {
    let lower = log.to_ascii_lowercase();
    match kind {
        CrashKind::Asan => {
            // A signal is announced by a bare `DEADLYSIGNAL` banner before the
            // line that names it, which is the only one a finding's title has.
            let mut classes = lower.lines().filter_map(|line| {
                let (_, detail) = line.split_once("addresssanitizer:")?;
                detail.split_whitespace().next()
            });
            let first = classes.next()?;
            let class = if first == "deadlysignal" {
                classes.next().unwrap_or(first)
            } else {
                first
            };
            [
                "heap-buffer-overflow",
                "stack-buffer-overflow",
                "global-buffer-overflow",
                "heap-use-after-free",
                "stack-use-after-return",
                "stack-use-after-scope",
                "double-free",
                "alloc-dealloc-mismatch",
                "new-delete-type-mismatch",
                "use-after-poison",
                "container-overflow",
                "heap-buffer-underflow",
                "stack-buffer-underflow",
                "global-buffer-underflow",
                "allocation-size-too-big",
                "stack-overflow",
                "segv",
                "abrt",
                "bus",
                "fpe",
                "ill",
                "deadlysignal",
                "negative-size-param",
                "memcpy-param-overlap",
            ]
            .contains(&class)
            .then(|| class.to_owned())
        }
        CrashKind::Leak if lower.contains("leaksanitizer: detected memory leak") => {
            Some("memory-leak".to_owned())
        }
        CrashKind::Ubsan => {
            let detail = lower.lines().find_map(|line| {
                line.split_once("runtime error:")
                    .map(|(_, detail)| detail.trim_start())
            })?;
            [
                "signed integer overflow",
                "unsigned integer overflow",
                "load of misaligned address",
                "store to misaligned address",
                "member access within misaligned address",
                "reference binding to misaligned address",
                "load of null pointer",
                "store to null pointer",
                "member access within null pointer",
                "reference binding to null pointer",
                "division by zero",
                "shift exponent",
                "left shift of negative value",
                "execution reached an unreachable program point",
            ]
            .into_iter()
            .find(|category| {
                detail
                    .strip_prefix(category)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with([' ', ':']))
            })
            .map(str::to_owned)
        }
        CrashKind::Msan if lower.contains("memorysanitizer: use-of-uninitialized-value") => {
            Some("use-of-uninitialized-value".to_owned())
        }
        CrashKind::Tsan if lower.contains("threadsanitizer: data race") => {
            Some("data-race".to_owned())
        }
        CrashKind::Segv if lower.contains("sigsegv") || lower.contains("segv on") => {
            Some("segv".to_owned())
        }
        // libFuzzer reports an allocation above its limit with the stack that
        // made it: `out-of-memory (malloc(N))` in its log, `out of memory:
        // malloc(N)` in the title a finding keeps. The limit reached across
        // many inputs (`used: ...`) names no allocation, and a kill at the
        // sandbox limit prints nothing; neither is a failure to compare.
        CrashKind::Other
            if lower.contains("libfuzzer: out-of-memory (malloc(")
                || lower.starts_with("out of memory: malloc(") =>
        {
            Some(OUT_OF_MEMORY.to_owned())
        }
        // libFuzzer does not name the signal it caught; the kind is `Abort`
        // because the stack goes through `abort`.
        CrashKind::Abort
            if lower.contains("sigabrt") || lower.contains("libfuzzer: deadly signal") =>
        {
            Some("sigabrt".to_owned())
        }
        _ => None,
    }
}

fn log_identity(log: &str) -> Option<FailureIdentity> {
    if log.len() > MAX_REPLAY_LOG_BYTES || !hf_crash::looks_like_crash(log) {
        return None;
    }
    let (kind, signature, _) = hf_crash::classify(log);
    if signature.is_empty() {
        return None;
    }
    let class = semantic_class(kind, log)?;
    let project_stack = if needs_project_stack(&class) {
        Some(hf_crash::project_stack(log)).filter(|frames| !frames.is_empty())?
    } else {
        Vec::new()
    };
    Some(FailureIdentity {
        kind,
        signature,
        origin: hf_crash::crash_origin(log),
        class,
        project_stack,
    })
}

fn failure_identity(observation: &CrashReplayObservation) -> Option<FailureIdentity> {
    if observation.termination != Some(CommandTermination::Completed)
        || observation.exit_code.is_none_or(|code| code == 0)
        || observation.error.is_some()
    {
        return None;
    }
    log_identity(&observation.log)
}

/// The failure a finding's replays are compared with.
struct Reference {
    identity: FailureIdentity,
    /// The direction CASR classified an access violation by. The sanitizer
    /// calls a wild read and a wild write alike `SEGV`, so a replay has to
    /// repeat the direction as well.
    access: Option<FaultAccess>,
}

impl Reference {
    fn matches(&self, observation: &CrashReplayObservation) -> bool {
        failure_identity(observation).as_ref() == Some(&self.identity)
            && (self.access.is_none() || logged_access(&observation.log) == self.access)
    }
}

/// Whether the fault `log` reports was a read or a write.
fn logged_access(log: &str) -> Option<FaultAccess> {
    hf_crash::fault_facts(log)?.access
}

/// Whether `log` is the sanitizer output behind a CASR classification: CASR
/// names the class as `heap-buffer-overflow(read)` and the faulting source
/// position as its crash line, and both must be what the log reports. An access
/// violation is `SourceAv` or `DestAv` to CASR and `SEGV` to the sanitizer, which
/// gives the direction on a line of its own. CASR's `AbortSignal` and
/// `memory-leaks` are its names for the abort and the leak a log reports.
fn describes_casr_classification(
    casr: &hf_core::crash::CasrReport,
    identity: &FailureIdentity,
    log: &str,
) -> bool {
    let access = hf_crash::access_violation(&casr.severity_short);
    let class = match casr.severity_short.as_str() {
        _ if access.is_some() || hf_crash::control_flow_violation(&casr.severity_short) => "segv",
        "AbortSignal" => "sigabrt",
        "memory-leaks" => "memory-leak",
        short => short.split('(').next().unwrap_or(short),
    };
    let same_class = identity.class == class && (access.is_none() || logged_access(log) == access);
    same_class && !casr.crashline.is_empty() && log.contains(&casr.crashline)
}

/// Whether the layer a log blames is the one a finding is stored under. A fault
/// in a harness the project ships is stored as the target's, though its log
/// places it in the harness file.
fn origin_agrees(stored: CrashOrigin, logged: CrashOrigin) -> bool {
    stored == CrashOrigin::Unknown
        || stored == logged
        || (stored == CrashOrigin::Target && logged == CrashOrigin::Harness)
}

/// The failure a finding's replays must reproduce: the identity of its
/// retained classification log, provided that log agrees with the persisted
/// classification. A CASR finding is classified by CASR's own description
/// rather than by a signature of the log, so it is compared on that
/// description.
fn reference_identity(crash: &Crash, evidence: &CrashReproduction) -> Option<Reference> {
    let log = evidence.reference_log.as_deref()?;
    let identity = log_identity(log)?;
    let classified_alike = if let Some(casr) = &crash.casr {
        describes_casr_classification(casr, &identity, log)
    } else {
        // A finding an earlier release saved is signed as that release did.
        let signed_alike = identity.signature == crash.stack_signature
            || hf_crash::earlier_signature(log).as_ref() == Some(&crash.stack_signature);
        signed_alike && semantic_class(crash.kind, &crash.summary).as_ref() == Some(&identity.class)
    };
    let access = crash
        .casr
        .as_ref()
        .and_then(|casr| hf_crash::access_violation(&casr.severity_short));
    // The stored kind of an access violation or a control-flow fault only
    // restates CASR's class, which was compared above: `Segv`, or `Other` in a row an earlier release wrote,
    // where the kind of the log is the sanitizer that caught the signal.
    let signal = access.is_some()
        || crash
            .casr
            .as_ref()
            .is_some_and(|casr| hf_crash::control_flow_violation(&casr.severity_short));
    let same_kind = signal || identity.kind == crash.kind;
    if !classified_alike || !same_kind || !origin_agrees(crash.origin, identity.origin) {
        return None;
    }
    Some(Reference { identity, access })
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn valid_artifact_paths(crash: &Crash, evidence: &CrashReproduction) -> bool {
    let Some(minimized) = evidence.candidate_input.parent() else {
        return false;
    };
    let Some(triage) = minimized.parent() else {
        return false;
    };
    let Some(run) = triage.parent() else {
        return false;
    };
    let expected_run = crash.run_id.to_string();
    let paths = [&evidence.original_input, &evidence.candidate_input];
    paths.iter().all(|path| {
        path.is_absolute()
            && !path.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
    }) && minimized
        .file_name()
        .is_some_and(|name| name == "minimized")
        && triage.file_name().is_some_and(|name| name == "triage")
        && run
            .file_name()
            .is_some_and(|name| name == expected_run.as_str())
        && run
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == "runs")
        && evidence.original_input.starts_with(run.join("out"))
        && evidence.original_input != run.join("out")
        && evidence
            .candidate_input
            .file_name()
            .is_some_and(|name| name == format!("{}.min", crash.id).as_str())
        && crash.input_path
            == if crash.minimized {
                &evidence.candidate_input
            } else {
                &evidence.original_input
            }
            .as_path()
}

/// The replays of one input that ran, counted for a reader.
pub(crate) struct ReplayTally {
    pub(crate) ran: usize,
    /// How many ended in a fault of any kind.
    pub(crate) faulted: usize,
    /// How many showed the finding's own fault. `None` when no retained log
    /// identifies that fault, so a replay cannot be compared with it.
    pub(crate) same: Option<usize>,
}

impl ReplayTally {
    /// `3 of 3 replays showed the same fault`, or what can be said without a
    /// log to compare with. `None` when no replay ran.
    pub(crate) fn describe(&self) -> Option<String> {
        let Self { ran, faulted, same } = self;
        match same {
            _ if *ran == 0 => None,
            Some(same) => Some(format!("{same} of {ran} replays showed the same fault")),
            None => Some(format!(
                "{faulted} of {ran} replays ended in a fault; no retained log identifies the \
                 original one to compare them with"
            )),
        }
    }
}

/// Count the replays of `observations`, one of the two sets `crash` retains.
pub(crate) fn tally_replays(
    crash: &Crash,
    evidence: &CrashReproduction,
    observations: &[CrashReplayObservation],
) -> ReplayTally {
    let reference = reference_identity(crash, evidence);
    let ran = || observations.iter().filter(|seen| seen.error.is_none());
    ReplayTally {
        ran: ran().count(),
        faulted: ran()
            .filter(|seen| hf_crash::looks_like_crash(&seen.log))
            .count(),
        same: reference.map(|reference| ran().filter(|seen| reference.matches(seen)).count()),
    }
}

/// Whether the input a finding names faults every time it is replayed.
///
/// `None` leaves the question open: no replay ran, some could not run, or every
/// replay faulted and nothing identifies the original fault.
pub(crate) fn measured_reproduction(crash: &Crash) -> Option<bool> {
    let evidence = crash.reproduction.as_ref()?;
    let replayed = evidence.candidate.iter().any(|seen| seen.error.is_none());
    let observations = if crash.minimized && replayed {
        &evidence.candidate
    } else {
        &evidence.original
    };
    let tally = tally_replays(crash, evidence, observations);
    if tally.ran == 0 {
        return None;
    }
    if tally.same.unwrap_or(tally.faulted) < tally.ran {
        return Some(false);
    }
    (tally.same.is_some() && tally.ran == observations.len()).then_some(true)
}

/// Recomputed support for retained observations; saved flags never establish a match.
pub(crate) struct ReproductionAssessment {
    pub(crate) original_matches: usize,
    pub(crate) candidate_matches: usize,
    pub(crate) confirmed: bool,
    pub(crate) reason: &'static str,
}

pub(crate) fn assess_reproduction(
    crash: &Crash,
    evidence: &CrashReproduction,
) -> ReproductionAssessment {
    let reference = reference_identity(crash, evidence);
    let matches = |observation: &CrashReplayObservation| {
        reference
            .as_ref()
            .is_some_and(|reference| reference.matches(observation))
    };
    let original_matches = evidence
        .original
        .iter()
        .filter(|observation| matches(observation))
        .count();
    let candidate_matches = evidence
        .candidate
        .iter()
        .filter(|observation| matches(observation))
        .count();
    let provenance = evidence.version == 1
        && evidence.run_id == crash.run_id
        && evidence.crash_id == crash.id
        && valid_artifact_paths(crash, evidence)
        && [
            &evidence.original_sha256,
            &evidence.candidate_sha256,
            &evidence.binary_sha256,
        ]
        .into_iter()
        .all(|digest| valid_digest(digest))
        && hf_core::runtime::ImmutableImageReference::from_sha256_id(&evidence.image).is_ok();
    let count = evidence.requested_runs as usize;
    let complete = (2..=10).contains(&evidence.requested_runs)
        && evidence.original.len() == count
        && evidence.candidate.len() == count;
    let consistent_flags = evidence
        .original
        .iter()
        .chain(&evidence.candidate)
        .all(|observation| observation.matches_reference == matches(observation));
    let reason = if !provenance {
        "Replay artifact attribution is invalid or incomplete."
    } else if reference.is_none() {
        "No comparable retained classification log binds these replays to this finding."
    } else if !complete {
        "The requested replay observations are incomplete."
    } else if !consistent_flags {
        "Saved matching flags contradict the actual replay outcomes."
    } else if !evidence.any_replay_ran() {
        "No replay could run, so reproduction was not tested."
    } else if original_matches != count || candidate_matches != count {
        "At least one replay did not reproduce the classified reference failure."
    } else if !evidence.confirmed {
        "The retained operation did not confirm these observations."
    } else {
        "All requested replays reproduced the classified reference failure."
    };
    ReproductionAssessment {
        original_matches,
        candidate_matches,
        confirmed: provenance
            && reference.is_some()
            && complete
            && consistent_flags
            && evidence.confirmed
            && original_matches == count
            && candidate_matches == count,
        reason,
    }
}

/// What control-input replay showed about a confirmed failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ControlOutcome {
    /// Every control reproduced the failure.
    InputIndependent,
    /// Some controls reproduced it and the others exited cleanly.
    SizeOrContentSensitive,
    /// Every control exited cleanly.
    InputDependent,
    /// The retained evidence cannot support a determination.
    Inconclusive,
}

/// Recomputed support for retained control observations.
pub(crate) struct ControlAssessment {
    pub(crate) outcome: ControlOutcome,
    pub(crate) reason: &'static str,
}

impl ControlAssessment {
    const fn inconclusive(reason: &'static str) -> Self {
        Self {
            outcome: ControlOutcome::Inconclusive,
            reason,
        }
    }
}

fn exited_cleanly(observation: &CrashReplayObservation) -> bool {
    observation.termination == Some(CommandTermination::Completed)
        && observation.exit_code == Some(0)
        && observation.error.is_none()
        && !hf_crash::looks_like_crash(&observation.log)
}

/// The one failure every baseline replay produced, if they agree.
fn consistent_baseline(baseline: &[CrashReplayObservation]) -> Option<FailureIdentity> {
    if baseline.len() != CONTROL_BASELINE_RUNS {
        return None;
    }
    let first = failure_identity(baseline.first()?)?;
    baseline[1..]
        .iter()
        .all(|observation| failure_identity(observation).as_ref() == Some(&first))
        .then_some(first)
}

/// Assess retained control replay; `None` when no control evidence is retained.
///
/// Every match is recomputed from the retained logs and every digest from the
/// control's kind and length, so a saved flag or digest cannot establish a
/// result.
pub(crate) fn assess_controls(crash: &Crash) -> Option<ControlAssessment> {
    let controls = crash.control_replay.as_ref()?;
    if controls.input_path != crash.input_path {
        return Some(ControlAssessment::inconclusive(
            "The retained control evidence does not describe this crash's input.",
        ));
    }
    Some(assess_control_evidence(crash, controls))
}

/// What the control inputs established about `crash`, in words. `None` when no
/// control ran or the controls settled nothing.
pub(crate) fn control_finding(crash: &Crash) -> Option<&'static str> {
    assess_controls(crash)
        .filter(|controls| controls.outcome != ControlOutcome::Inconclusive)
        .map(|controls| controls.reason)
}

/// Assess one control record on its own terms. A hold reads this rather than
/// [`assess_controls`], so an interrupted re-triage that changes which input
/// the crash names cannot release a fault the evidence still shows as
/// input-independent.
pub(crate) fn assess_control_evidence(
    crash: &Crash,
    controls: &hf_core::crash::CrashControlReplay,
) -> ControlAssessment {
    if controls.version != 1
        || crash.origin != CrashOrigin::Target
        || !valid_digest(&controls.input_sha256)
        || !valid_digest(&controls.binary_sha256)
        || hf_core::runtime::ImmutableImageReference::from_sha256_id(&controls.image).is_err()
    {
        return ControlAssessment::inconclusive(
            "The retained control evidence does not describe this crash's input.",
        );
    }
    let Some(reference) = consistent_baseline(&controls.baseline)
        .filter(|identity| identity.origin == CrashOrigin::Target)
    else {
        return ControlAssessment::inconclusive(
            "The crash did not reproduce one consistent target failure before the controls.",
        );
    };
    if !controls
        .baseline
        .iter()
        .all(|observation| observation.matches_reference)
    {
        return ControlAssessment::inconclusive(
            "A saved matching flag contradicts the retained baseline.",
        );
    }
    let limit = hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes;
    let Some(input_len) = usize::try_from(controls.input_len)
        .ok()
        .filter(|_| controls.input_len <= limit)
    else {
        return ControlAssessment::inconclusive("The retained input length is invalid.");
    };
    if !controls
        .observations
        .iter()
        .map(|control| control.kind)
        .eq(hf_core::crash::CrashControlKind::ALL)
    {
        return ControlAssessment::inconclusive(
            "The retained control observations are incomplete.",
        );
    }
    let mut reproduced = 0;
    for control in &controls.observations {
        let digest = format!("{:x}", Sha256::digest(control.kind.input(input_len)));
        if control.input_sha256 != digest {
            return ControlAssessment::inconclusive(
                "A retained control digest does not match its specified bytes.",
            );
        }
        if digest == controls.input_sha256 {
            return ControlAssessment::inconclusive(
                "A control is identical to the crashing input.",
            );
        }
        let matches = failure_identity(&control.observation).as_ref() == Some(&reference);
        if control.observation.matches_reference != matches {
            return ControlAssessment::inconclusive(
                "A saved matching flag contradicts the retained control outcome.",
            );
        }
        if matches {
            reproduced += 1;
        } else if !exited_cleanly(&control.observation) {
            return ControlAssessment::inconclusive(
                "A control timed out, failed to run, or produced a different failure.",
            );
        }
    }
    if reproduced == controls.observations.len() {
        ControlAssessment {
            outcome: ControlOutcome::InputIndependent,
            reason: "Every benign control input reproduced the same failure.",
        }
    } else if reproduced == 0 {
        ControlAssessment {
            outcome: ControlOutcome::InputDependent,
            reason: "No benign control input reproduced the failure.",
        }
    } else {
        ControlAssessment {
            outcome: ControlOutcome::SizeOrContentSensitive,
            reason: "Some benign control inputs reproduced the failure; the others exited cleanly.",
        }
    }
}

fn read_bounded_input(path: &Path) -> Result<Vec<u8>, ClassifiedError> {
    let limit = hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes;
    let file = std::fs::File::open(path).map_err(|e| ClassifiedError::Storage(e.to_string()))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| ClassifiedError::Storage(e.to_string()))?;
    if bytes.len() as u64 > limit {
        return Err(ClassifiedError::Validation(
            "crash replay input is oversized".to_owned(),
        ));
    }
    Ok(bytes)
}

fn input_digest(path: &Path) -> Result<String, ClassifiedError> {
    Ok(format!("{:x}", Sha256::digest(read_bounded_input(path)?)))
}

fn bounded_log(stdout: &str, stderr: &str) -> String {
    let mut log = String::new();
    for part in [stderr, "\n", stdout] {
        let mut end = part.len().min(MAX_REPLAY_LOG_BYTES - log.len());
        while !part.is_char_boundary(end) {
            end -= 1;
        }
        log.push_str(&part[..end]);
    }
    log
}

fn replay_limits(
    policy: &crate::config::TriageSettings,
    replay: super::triage::CrashReplay,
) -> ResourceLimits {
    ResourceLimits {
        max_mem_mb: 2048,
        max_cpus: 1,
        max_duration_secs: policy.replay_timeout_secs,
        env: replay.env(),
        ptrace: false,
    }
}

fn replay_sandbox(image: &hf_core::runtime::ImmutableImageReference) -> SandboxOptions {
    SandboxOptions {
        workspace_read_only: true,
        image: Some(image.reference().to_owned()),
        ..SandboxOptions::default()
    }
}

impl ServiceContainer {
    async fn replay_observation(
        &self,
        command: &[String],
        workspace: &Path,
        limits: &ResourceLimits,
        sandbox: &SandboxOptions,
    ) -> CrashReplayObservation {
        match self
            .runtime
            .run_command_opts(command, workspace, limits, sandbox)
            .await
        {
            Ok(result) => CrashReplayObservation {
                exit_code: Some(result.exit_code),
                termination: Some(result.termination),
                log: bounded_log(&result.stdout, &result.stderr),
                matches_reference: false,
                error: None,
            },
            Err(error) => CrashReplayObservation {
                exit_code: None,
                termination: None,
                log: String::new(),
                matches_reference: false,
                error: Some(bounded_log("", &error.to_string())),
            },
        }
    }

    /// Replay controls for each target-origin crash, whether or not it was
    /// minimized: an input-independent fault can minimize to an empty input,
    /// which the minimization path rejects. A failure to stage leaves the crash
    /// without control evidence, because this experiment is optional.
    #[cfg(feature = "control-replay")]
    pub(super) async fn replay_triaged_controls(
        &self,
        workspace: &Path,
        run: &hf_storage::RunRecord,
        engine: hf_core::engine::EngineKind,
        binary: &Path,
        image: &hf_core::runtime::ImmutableImageReference,
        policy: &crate::config::TriageSettings,
        crashes: &mut [Crash],
    ) -> Result<(), ClassifiedError> {
        use hf_core::engine::EngineKind;

        if !matches!(engine, EngineKind::LibFuzzer | EngineKind::AflPlusPlus) {
            return Ok(());
        }
        for crash in crashes
            .iter_mut()
            .take(crate::crash_minimization::MAX_CRASH_MINIMIZATIONS)
            .filter(|crash| crash.origin == CrashOrigin::Target)
        {
            match self
                .replay_crash_controls(workspace, run, binary, image, policy, crash)
                .await
            {
                Ok(mut controls) => {
                    // An experiment that could not finish says nothing new, so
                    // it must not replace evidence that is holding this crash.
                    let inconclusive = assess_control_evidence(crash, &controls).outcome
                        == ControlOutcome::Inconclusive;
                    if inconclusive && crash.control_replay.is_some() {
                        tracing::warn!(
                            crash_id = %crash.id,
                            "crash control replay was inconclusive; keeping retained evidence"
                        );
                        continue;
                    }
                    controls.usage_review = crash
                        .control_replay
                        .as_ref()
                        .and_then(|retained| retained.usage_review.clone());
                    crash.control_replay = Some(controls);
                }
                Err(error) => {
                    tracing::warn!(
                        crash_id = %crash.id,
                        "crash control replay could not be staged: {error}"
                    );
                    continue;
                }
            }
            if let Some(store) = &self.store {
                store
                    .upsert_crash(crash)
                    .await
                    .map_err(|e| ClassifiedError::Storage(e.to_string()))?;
            }
        }
        Ok(())
    }

    /// Replay the crash input, then each control when the baseline agrees.
    ///
    /// # Errors
    /// Returns an error when the input changes or controls cannot be staged.
    /// A replay that fails to run is retained as an observation instead.
    #[cfg(feature = "control-replay")]
    async fn replay_crash_controls(
        &self,
        workspace: &Path,
        run: &hf_storage::RunRecord,
        binary: &Path,
        image: &hf_core::runtime::ImmutableImageReference,
        policy: &crate::config::TriageSettings,
        crash: &Crash,
    ) -> Result<hf_core::crash::CrashControlReplay, ClassifiedError> {
        let input = read_bounded_input(&crash.input_path)?;
        let input_sha256 = format!("{:x}", Sha256::digest(&input));
        // The baseline and each control run as the finding's own replay.
        let feed = super::triage::CrashReplay::of_run(workspace, run)?.reproducing(crash);
        let limits = replay_limits(policy, feed);
        let sandbox = replay_sandbox(image);
        let binary_path = container_input_path(workspace, binary);
        let command = feed.command(
            &binary_path,
            &container_input_path(workspace, &crash.input_path),
            input.len() as u64,
        );
        let mut baseline = Vec::with_capacity(CONTROL_BASELINE_RUNS);
        for _ in 0..CONTROL_BASELINE_RUNS {
            baseline.push(
                self.replay_observation(&command, workspace, &limits, &sandbox)
                    .await,
            );
        }
        if input_digest(&crash.input_path)? != input_sha256 {
            return Err(ClassifiedError::Validation(
                "crash control input changed during replay".to_owned(),
            ));
        }
        let reference = consistent_baseline(&baseline);
        for observation in &mut baseline {
            observation.matches_reference = reference.is_some();
        }
        let mut replay = hf_core::crash::CrashControlReplay {
            version: 1,
            input_path: crash.input_path.clone(),
            input_sha256,
            input_len: input.len() as u64,
            binary_sha256: run.binary_rev.clone().ok_or_else(|| {
                ClassifiedError::Validation("missing retained binary identity".to_owned())
            })?,
            image: image.reference().to_owned(),
            baseline,
            observations: Vec::new(),
            usage_review: None,
        };
        let Some(reference) = reference else {
            return Ok(replay);
        };
        let staged =
            crate::crash_minimization::stage_controls(workspace, run.id, crash.id, input.len())?;
        for control in staged.inputs() {
            // Every control is staged at the size of the crash input.
            let command = feed.command(&binary_path, &control.container_path, input.len() as u64);
            let mut observation = self
                .replay_observation(&command, workspace, &limits, &sandbox)
                .await;
            observation.matches_reference =
                failure_identity(&observation).as_ref() == Some(&reference);
            replay
                .observations
                .push(hf_core::crash::CrashControlObservation {
                    kind: control.kind,
                    input_sha256: control.sha256.clone(),
                    observation,
                });
        }
        super::staging::run_binary_path(workspace, run, "")?;
        Ok(replay)
    }

    pub(super) async fn confirm_minimized_crash(
        &self,
        workspace: &Path,
        run: &hf_storage::RunRecord,
        binary: &Path,
        inputs: (&Path, &Path),
        image: &hf_core::runtime::ImmutableImageReference,
        policy: &crate::config::TriageSettings,
        crash: &Crash,
        reference_log: Option<&str>,
    ) -> Result<CrashReproduction, ClassifiedError> {
        let retained_binary = super::staging::run_binary_path(workspace, run, "")?;
        if retained_binary != binary {
            return Err(ClassifiedError::Validation(
                "crash confirmation requires the retained run binary".to_owned(),
            ));
        }
        let mut evidence = CrashReproduction {
            version: 1,
            run_id: run.id,
            crash_id: crash.id,
            requested_runs: policy.confirmation_runs,
            reference_log: reference_log.map(|log| bounded_log("", log)),
            original_input: inputs.0.to_path_buf(),
            original_sha256: input_digest(inputs.0)?,
            candidate_input: inputs.1.to_path_buf(),
            candidate_sha256: input_digest(inputs.1)?,
            binary_sha256: run.binary_rev.clone().ok_or_else(|| {
                ClassifiedError::Validation("missing retained binary identity".to_owned())
            })?,
            image: image.reference().to_owned(),
            original: Vec::new(),
            candidate: Vec::new(),
            confirmed: false,
        };
        // Both inputs are replayed as the finding's own: a minimized
        // out-of-memory input shows under the limit of its original.
        let replay =
            super::triage::CrashReplay::of_run(workspace, run)?.reproducing_input(inputs.0);
        let limits = replay_limits(policy, replay);
        let sandbox = replay_sandbox(image);
        for (input, observations) in [
            (inputs.0, &mut evidence.original),
            (inputs.1, &mut evidence.candidate),
        ] {
            let command = replay.command(
                &container_input_path(workspace, binary),
                &container_input_path(workspace, input),
                super::triage::replay_input_len(input),
            );
            for _ in 0..policy.confirmation_runs {
                observations.push(
                    self.replay_observation(&command, workspace, &limits, &sandbox)
                        .await,
                );
            }
        }
        if input_digest(inputs.0)? != evidence.original_sha256
            || input_digest(inputs.1)? != evidence.candidate_sha256
        {
            return Err(ClassifiedError::Validation(
                "crash confirmation input changed during replay".to_owned(),
            ));
        }
        let reference = reference_identity(crash, &evidence);
        for observation in evidence.original.iter_mut().chain(&mut evidence.candidate) {
            observation.matches_reference = reference
                .as_ref()
                .is_some_and(|reference| reference.matches(observation));
        }
        // Seed the operation flag from the saved observations before the
        // authoritative assessment: assess_reproduction reads
        // `evidence.confirmed` as the retained operation's own verdict, so
        // this store is load-bearing, not dead.
        evidence.confirmed = evidence
            .original
            .iter()
            .chain(&evidence.candidate)
            .all(|observation| observation.matches_reference);
        evidence.confirmed = assess_reproduction(crash, &evidence).confirmed;
        super::staging::run_binary_path(workspace, run, "")?;
        Ok(evidence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AFL++'s own `persistent_demo_new.c` ends in `abort()`. Under `ASan` that
    /// is reported as its own class, and the replays of one such input agree.
    #[test]
    fn a_signal_class_under_asan_establishes_failure_identity() {
        for class in ["ABRT", "FPE", "ILL", "BUS", "SEGV"] {
            let log = format!(
                "AddressSanitizer:DEADLYSIGNAL\n\
                 =================================================================\n\
                 ==1==ERROR: AddressSanitizer: {class} on unknown address 0x1 (pc 0x2 T0)\n\
                     #0 0x2 in parse /work/parse.c:9:7\n"
            );
            let identity = log_identity(&log).expect(class);
            assert_eq!(identity.class, class.to_ascii_lowercase());
            let (_, _, summary) = hf_crash::classify(&log);
            assert_eq!(
                semantic_class(CrashKind::Asan, &summary),
                Some(class.to_ascii_lowercase()),
                "the title a finding keeps names the same class"
            );
        }
    }

    /// libFuzzer's report of an allocation above its limit, as a real build
    /// prints it (fuzz-sandbox 0.2.4): the allocator's frames lead, and the
    /// allocation site of the program follows them.
    fn out_of_memory_log(bytes: u64, site: &str) -> String {
        format!(
            "==6== ERROR: libFuzzer: out-of-memory (malloc({bytes}))\n\
             \x20  To change the out-of-memory limit use -rss_limit_mb=<N>\n\n\
             \x20   #0 0xaaaa01 in __sanitizer_print_stack_trace (/work/fuzz+0x6d2b0)\n\
             \x20   #1 0xaaaa02 in fuzzer::PrintStackTrace() (/work/fuzz+0x5c0a8)\n\
             \x20   #2 0xaaaa03 in fuzzer::Fuzzer::HandleMalloc(unsigned long) (/work/fuzz+0x4f0d4)\n\
             \x20   #3 0xaaaa04 in fuzzer::MallocHook(void const volatile*, unsigned long) (/work/fuzz+0x4f02c)\n\
             \x20   #4 0xaaaa05 in __asan::asan_malloc(unsigned long, __sanitizer::BufferedStackTrace*) (/work/fuzz+0x6cb2c)\n\
             \x20   #5 0xaaaa06 in malloc (/work/fuzz+0x10a4f8)\n\
             \x20   #6 0xaaaa07 in {site}\n\
             \x20   #7 0xaaaa08 in LLVMFuzzerTestOneInput /work/harness.c:4:3\n\
             \x20   #8 0xaaaa09 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/work/fuzz+0x52fcc)\n\n\
             SUMMARY: libFuzzer: out-of-memory\n"
        )
    }

    /// An allocation above libFuzzer's limit is a failure a replay can
    /// repeat. It had no class, so no replay of an out-of-memory finding ever
    /// counted, on its own input or on a minimized one. The size is the
    /// input's and may change when the input is minimized; the place the
    /// program allocates from is what makes two reports the same failure.
    #[test]
    fn an_allocation_above_the_limit_establishes_failure_identity() {
        let reference = out_of_memory_log(1_677_721_600, "parse_record /work/parse.c:10:15");
        let identity = log_identity(&reference).expect("an identity");
        assert_eq!(identity.class, "out-of-memory");
        assert!(!identity.project_stack.is_empty(), "{identity:?}");
        let (kind, _, summary) = hf_crash::classify(&reference);
        assert_eq!(
            semantic_class(kind, &summary),
            Some("out-of-memory".to_owned()),
            "the title a finding keeps names the same class: {summary}"
        );
        // A minimized input may ask for another size at the same place.
        let minimized = out_of_memory_log(68_518_150_144, "parse_record /work/parse.c:10:15");
        assert_eq!(log_identity(&minimized).as_ref(), Some(&identity));
        // Another allocation site is another failure.
        let elsewhere = out_of_memory_log(1_677_721_600, "read_table /work/table.c:44:9");
        assert_ne!(log_identity(&elsewhere).as_ref(), Some(&identity));
        // The memory limit reached across many inputs names no allocation,
        // and a kill at the sandbox limit prints nothing to compare.
        let used = "==6== ERROR: libFuzzer: out-of-memory (used: 2100Mb; limit: 2048Mb)\n\
                    \x20   #0 0xaaaa07 in parse_record /work/parse.c:10:15\n\
                    SUMMARY: libFuzzer: out-of-memory\n";
        assert!(log_identity(used).is_none());
        assert!(log_identity(&format!("\n{}\n", hf_crash::OOM_KILL_MARKER)).is_none());
    }

    #[test]
    fn unknown_categories_cannot_establish_failure_identity() {
        for log in [
            "ERROR: AddressSanitizer: unknown-class\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2",
            "parser.c:1:1: runtime error: unknown category\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2",
            "parser.c:1:1: runtime error: signed integer overflowing\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2",
        ] {
            let observation = CrashReplayObservation {
                exit_code: Some(1),
                termination: Some(CommandTermination::Completed),
                log: log.to_owned(),
                matches_reference: true,
                error: None,
            };
            assert!(failure_identity(&observation).is_none());
        }
    }

    const CASR_LOG: &str = "==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x502000000033\nREAD of size 1\n    #0 0xaaaa in decode_utf8 /work/utf8.c:31:27\n    #1 0xbbbb in LLVMFuzzerTestOneInput /work/harness.c:7:11";

    /// A finding classified by CASR, with replays of the original and the
    /// minimized candidate that all print `replay_log`.
    fn casr_finding(reference_log: Option<&str>, replay_log: &str) -> Crash {
        let run_id = uuid::Uuid::new_v4();
        let id = uuid::Uuid::new_v4();
        let run = std::env::temp_dir().join("runs").join(run_id.to_string());
        let original = run.join("out/crash-original");
        let observation = CrashReplayObservation {
            exit_code: Some(1),
            termination: Some(CommandTermination::Completed),
            log: replay_log.to_owned(),
            matches_reference: true,
            error: None,
        };
        Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: Some(CrashReproduction {
                version: 1,
                run_id,
                crash_id: id,
                requested_runs: 2,
                reference_log: reference_log.map(str::to_owned),
                original_input: original.clone(),
                original_sha256: "a".repeat(64),
                candidate_input: run.join("triage/minimized").join(format!("{id}.min")),
                candidate_sha256: "b".repeat(64),
                binary_sha256: "c".repeat(64),
                image: format!("sha256:{}", "d".repeat(64)),
                original: vec![observation.clone(), observation.clone()],
                candidate: vec![observation.clone(), observation],
                confirmed: true,
            }),
            id,
            run_id,
            target_id: uuid::Uuid::new_v4(),
            input_path: original,
            stack_signature: "/work/utf8.c:31:27".to_owned(),
            kind: CrashKind::Asan,
            summary: "heap-buffer-overflow(read) at /work/utf8.c:31:27".to_owned(),
            minimized: false,
            bug_report: None,
            origin: CrashOrigin::Target,
            casr: Some(hf_core::crash::CasrReport {
                severity: hf_core::crash::CrashSeverity::NotExploitable,
                severity_short: "heap-buffer-overflow(read)".to_owned(),
                crashline: "/work/utf8.c:31:27".to_owned(),
                stack: vec!["#0 0xaaaa in decode_utf8 /work/utf8.c:31:27".to_owned()],
                cluster: None,
            }),
        }
    }

    fn assessed(crash: &Crash) -> ReproductionAssessment {
        assess_reproduction(crash, crash.reproduction.as_ref().unwrap())
    }

    #[test]
    fn a_casr_finding_is_confirmed_against_the_sanitizer_log_of_its_report() {
        let replay = format!("INFO: Seed: 1\n{CASR_LOG}");
        let assessment = assessed(&casr_finding(Some(CASR_LOG), &replay));
        assert!(assessment.confirmed, "{}", assessment.reason);
        assert_eq!(assessment.candidate_matches, 2);
    }

    /// A harness the project ships is the code under test: its fault is stored
    /// as the target's, while the log places it in `harness.cc`. libFuzzer's
    /// own `fuzz_me.cc` reproduced every time and was never confirmed.
    #[test]
    fn a_fault_in_a_shipped_harness_is_confirmed_by_its_replays() {
        let log = CASR_LOG.replace("/work/utf8.c", "/work/harness.cc");
        assert_eq!(hf_crash::crash_origin(&log), CrashOrigin::Harness);
        let mut crash = casr_finding(Some(&log), &log);
        let casr = crash.casr.as_mut().unwrap();
        casr.crashline = "/work/harness.cc:31:27".to_owned();
        let assessment = assessed(&crash);
        assert!(assessment.confirmed, "{}", assessment.reason);
        // Any other disagreement still contradicts the stored finding.
        crash.origin = CrashOrigin::Runtime;
        assert!(!assessed(&crash).confirmed);
        let mut target = casr_finding(Some(CASR_LOG), CASR_LOG);
        target.origin = CrashOrigin::Harness;
        assert!(!assessed(&target).confirmed);
    }

    #[test]
    fn a_casr_finding_without_a_sanitizer_log_stays_unconfirmed() {
        let assessment = assessed(&casr_finding(None, CASR_LOG));
        assert!(!assessment.confirmed);
        assert!(assessment.reason.contains("No comparable retained"));
    }

    #[test]
    fn a_log_that_does_not_describe_the_casr_classification_cannot_confirm_it() {
        // The same failure everywhere, but at another line than CASR reported.
        let elsewhere = CASR_LOG.replace("utf8.c:31:27", "utf8.c:12:3");
        assert!(!assessed(&casr_finding(Some(&elsewhere), &elsewhere)).confirmed);
        // Another class of fault than CASR reported.
        let other = CASR_LOG.replace("heap-buffer-overflow", "heap-use-after-free");
        assert!(!assessed(&casr_finding(Some(&other), &other)).confirmed);
        // Replays that fail differently from the report's own log.
        let moved = CASR_LOG.replace("decode_utf8", "another_function");
        assert!(!assessed(&casr_finding(Some(CASR_LOG), &moved)).confirmed);
    }

    /// `CASR`'s captured report of a wild write in honggfuzz's `badcode1.c`.
    const WILD_WRITE_LOG: &str = "==398==ERROR: AddressSanitizer: SEGV on unknown address 0xaae69b668311dd60 (pc 0xaaaaaabb261c bp 0xfffffffff780 sp 0xfffffffff6c0 T0)\n==398==The signal is caused by a WRITE memory access.\n    #0 0xaaaaaabb261c in output /work/targets/badcode1.c:22:1\n    #1 0xaaaaaabb2250 in LLVMFuzzerTestOneInput /work/harness.c:44:3";

    /// A finding CASR names `short`, whose replays all print `replay_log`.
    fn address_fault(short: &str, reference_log: &str, replay_log: &str) -> Crash {
        let mut crash = casr_finding(Some(reference_log), replay_log);
        "/work/targets/badcode1.c:22:1".clone_into(&mut crash.stack_signature);
        crash.kind = hf_crash::kind_from_short(short);
        crash.summary = format!("{short} at /work/targets/badcode1.c:22:1");
        let casr = crash.casr.as_mut().unwrap();
        short.clone_into(&mut casr.severity_short);
        "/work/targets/badcode1.c:22:1".clone_into(&mut casr.crashline);
        crash
    }

    /// CASR says `DestAv` where the sanitizer says `SEGV`, caused by a `WRITE`.
    #[test]
    fn an_address_fault_is_confirmed_by_the_signal_and_direction_of_its_log() {
        // A replay announces the signal first and faults at other addresses.
        let replay = |log: &str| {
            format!("AddressSanitizer:DEADLYSIGNAL\n{log}").replace("0xaae69b668311dd60", "0x7f")
        };
        let read = WILD_WRITE_LOG.replace("a WRITE", "a READ");
        for (short, log) in [
            ("DestAv", WILD_WRITE_LOG),
            ("DestAvNearNull", WILD_WRITE_LOG),
            ("SourceAv", &read),
            ("SourceAvNearNull", &read),
        ] {
            let mut crash = address_fault(short, log, &replay(log));
            let assessment = assessed(&crash);
            assert!(assessment.confirmed, "{short}: {}", assessment.reason);
            assert_eq!(measured_reproduction(&crash), Some(true), "{short}");
            // Rows written before CASR's names were known are stored as `Other`.
            crash.kind = CrashKind::Other;
            assert!(assessed(&crash).confirmed, "{short}");
        }
    }

    #[test]
    fn an_address_fault_is_not_confirmed_by_another_fault() {
        let read = WILD_WRITE_LOG.replace("a WRITE", "a READ");
        let unknown = WILD_WRITE_LOG.replace("a WRITE", "an UNKNOWN");
        let overflow = WILD_WRITE_LOG.replace("SEGV", "heap-buffer-overflow");
        let elsewhere = WILD_WRITE_LOG.replace("badcode1.c:22:1", "badcode1.c:9:3");
        // The report's own log contradicts what CASR called it.
        for log in [&read, &unknown, &overflow, &elsewhere] {
            assert!(
                !assessed(&address_fault("DestAv", log, log)).confirmed,
                "{log}"
            );
        }
        // The replays fault in the same frames, but not the same way.
        for log in [&read, &unknown, &overflow] {
            let crash = address_fault("DestAv", WILD_WRITE_LOG, log);
            let assessment = assessed(&crash);
            assert!(!assessment.confirmed, "{log}");
            assert_eq!(assessment.original_matches, 0, "{log}");
            assert_eq!(measured_reproduction(&crash), Some(false), "{log}");
        }
        // A control-flow fault names no direction, so another class of fault
        // at the same line does not confirm it.
        let other = address_fault("CallAv", overflow.as_str(), overflow.as_str());
        assert!(!assessed(&other).confirmed);
    }

    /// CASR's control-flow classes are signals, like the pair above, with no
    /// direction: the sanitizer reports them as `SEGV` and the replays agree.
    #[test]
    fn a_control_flow_fault_is_confirmed_by_the_signal_of_its_log() {
        let log = WILD_WRITE_LOG
            .replace(
                "==398==The signal is caused by a WRITE memory access.\n",
                "",
            )
            .replace("0xaae69b668311dd60", "0x4141414141414141");
        for short in [
            "CallAv",
            "CallAvNearNull",
            "ReturnAv",
            "BranchAv",
            "SegFaultOnPc",
        ] {
            let crash = address_fault(short, &log, &log);
            assert_eq!(crash.kind, CrashKind::Segv, "{short}");
            let assessment = assessed(&crash);
            assert!(assessment.confirmed, "{short}: {}", assessment.reason);
            assert_eq!(measured_reproduction(&crash), Some(true), "{short}");
        }
    }

    /// `ASan` names a read before the start of a buffer an underflow, and
    /// `kind_from_short` files CASR's name for it under `Asan`.
    #[test]
    fn a_buffer_underflow_is_confirmed_by_replays_that_report_it() {
        let log = CASR_LOG.replace("heap-buffer-overflow", "stack-buffer-underflow");
        let mut crash = casr_finding(Some(&log), &log);
        "stack-buffer-underflow(read)".clone_into(&mut crash.casr.as_mut().unwrap().severity_short);
        assert_eq!(
            crash.kind,
            hf_crash::kind_from_short("stack-buffer-underflow(read)")
        );
        let assessment = assessed(&crash);
        assert!(assessment.confirmed, "{}", assessment.reason);
    }

    /// An abort as libFuzzer reports it: its own handler comes first, so the
    /// innermost frames are the same for every abort in a program.
    fn libfuzzer_abort(site: &str) -> String {
        format!(
            "==22== ERROR: libFuzzer: deadly signal\n    #0 0xa1 in __sanitizer_print_stack_trace (/work/h+0x1)\n    #1 0xa2 in fuzzer::PrintStackTrace() (/work/h+0x2)\n    #2 0xa3 in fuzzer::Fuzzer::CrashCallback() (/work/h+0x3)\n    #3 0xa4 in raise (/lib/aarch64-linux-gnu/libc.so.6+0x3cb38)\n    #4 0xa5 in abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc)\n    #5 0xa6 in parse {site}\n    #6 0xa7 in LLVMFuzzerTestOneInput /work/harness.c:5:5\n\nNOTE: libFuzzer has rudimentary signal handlers.\n      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\nSUMMARY: libFuzzer: deadly signal"
        )
    }

    /// The same abort as `ASan` reports it with `handle_abort=1`.
    fn asan_abort(site: &str) -> String {
        format!(
            "==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1 (pc 0x2 T0)\n    #0 0xb1  (/lib/aarch64-linux-gnu/libc.so.6+0x874b8)\n    #1 0xb2 in raise (/lib/aarch64-linux-gnu/libc.so.6+0x3cb38)\n    #2 0xb3 in abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc)\n    #3 0xb4 in parse {site}\n    #4 0xb5 in LLVMFuzzerTestOneInput /work/harness.c:5:5"
        )
    }

    /// A leak of memory the project allocates through wrappers, as in libexif.
    fn leak(caller: &str) -> String {
        format!(
            "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 40 byte(s) in 1 object(s) allocated from:\n    #0 0xc1 in calloc (/work/h+0x1)\n    #1 0xc2 in mem_alloc_func /work/mem.c:15:9\n    #2 0xc3 in mem_alloc /work/mem.c:79:28\n    #3 0xc4 in {caller}\n    #4 0xc5 in LLVMFuzzerTestOneInput /work/harness.c:5:5\n\nSUMMARY: AddressSanitizer: 40 byte(s) leaked in 1 allocation(s)."
        )
    }

    /// A finding CASR names `short` at `line`, replayed as `replay_log`.
    fn casr_named(short: &str, line: &str, reference_log: &str, replay_log: &str) -> Crash {
        let mut crash = address_fault(short, reference_log, replay_log);
        line.clone_into(&mut crash.stack_signature);
        crash.summary = format!("{short} at {line}");
        line.clone_into(&mut crash.casr.as_mut().unwrap().crashline);
        crash
    }

    #[test]
    fn a_leak_is_confirmed_by_replays_that_leak_the_same_allocation() {
        let (own, other) = (
            leak("content_new /work/content.c:59:12"),
            leak("tag_new /work/tag.c:20:7"),
        );
        let finding = |log: &str, replay: &str| {
            assessed(&casr_named("memory-leaks", "/work/mem.c:15:9", log, replay))
        };
        let assessment = finding(&own, &own.replace("==9==", "==77=="));
        assert!(assessment.confirmed, "{}", assessment.reason);
        assert_eq!(finding(&own, &other).original_matches, 0);
        assert!(!finding(WILD_WRITE_LOG, WILD_WRITE_LOG).confirmed);
    }

    #[test]
    fn a_libfuzzer_abort_is_confirmed_by_replays_that_abort_at_the_same_place() {
        let (own, other) = (
            libfuzzer_abort("/work/parse.c:15:22"),
            libfuzzer_abort("/work/parse.c:16:22"),
        );
        let finding = |log: &str, replay: &str| {
            assessed(&casr_named(
                "AbortSignal",
                "/work/parse.c:15:22",
                log,
                replay,
            ))
        };
        let assessment = finding(&own, &format!("INFO: Seed: 1\n{own}"));
        assert!(assessment.confirmed, "{}", assessment.reason);
        assert_eq!(finding(&own, &other).original_matches, 0);
        // A deadly signal that is not an abort, and a stack that names no
        // project code, establish nothing.
        let other_signal = own.replace(" in abort (", " in handler (");
        assert!(!finding(&other_signal, &other_signal).confirmed);
        let stripped = own
            .lines()
            .filter(|line| !line.contains("/work/parse.c") && !line.contains("/work/harness.c"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(log_identity(&stripped).is_none());
    }

    /// Without CASR the finding is classified from the replay log itself.
    #[test]
    fn aborts_at_different_places_do_not_confirm_each_other_without_casr() {
        for abort in [libfuzzer_abort, asan_abort] {
            let (own, other) = (abort("/work/parse.c:15:22"), abort("/work/parse.c:16:22"));
            for (replay, confirmed) in [(&own, true), (&other, false)] {
                let mut crash = casr_finding(Some(&own), replay);
                crash.casr = None;
                (crash.kind, crash.stack_signature, crash.summary) = hf_crash::classify(&own);
                assert_eq!(assessed(&crash).confirmed, confirmed, "{replay}");
            }
        }
    }

    /// A confirmation saved by an earlier release names the signature that
    /// release computed, and stands until the run is triaged again.
    #[test]
    fn a_saved_abort_or_leak_stays_confirmed_under_its_earlier_signature() {
        for log in [
            asan_abort("/work/parse.c:15:22"),
            leak("tag_new /work/tag.c:20:7"),
        ] {
            let mut crash = casr_finding(Some(&log), &log);
            crash.casr = None;
            (crash.kind, _, crash.summary) = hf_crash::classify(&log);
            crash.stack_signature = hf_crash::earlier_signature(&log).unwrap_or_default();
            assert!(assessed(&crash).confirmed, "{}", assessed(&crash).reason);
            crash.stack_signature = "another finding".to_owned();
            assert!(!assessed(&crash).confirmed);
        }
    }

    /// libexif's wild read minimized to an input with a different bug: the
    /// finding reproduces, and the minimized input still does not stand for it.
    #[test]
    fn a_minimized_input_with_another_bug_does_not_confirm_an_address_fault() {
        let mut crash = address_fault("DestAv", WILD_WRITE_LOG, WILD_WRITE_LOG);
        for replay in &mut crash.reproduction.as_mut().unwrap().candidate {
            CASR_LOG.clone_into(&mut replay.log);
            replay.matches_reference = false;
        }
        let assessment = assessed(&crash);
        assert_eq!(assessment.original_matches, 2);
        assert_eq!(assessment.candidate_matches, 0);
        assert!(!assessment.confirmed);
        assert_eq!(measured_reproduction(&crash), Some(true));
    }

    #[test]
    fn msan_and_tsan_reports_have_a_semantic_class() {
        assert_eq!(
            semantic_class(
                CrashKind::Msan,
                "==14==WARNING: MemorySanitizer: use-of-uninitialized-value"
            )
            .as_deref(),
            Some("use-of-uninitialized-value")
        );
        assert_eq!(
            semantic_class(
                CrashKind::Tsan,
                "WARNING: ThreadSanitizer: data race (pid=45)"
            )
            .as_deref(),
            Some("data-race")
        );
        // A kind without its own report text has no class to compare.
        assert_eq!(semantic_class(CrashKind::Msan, "SIGABRT"), None);
    }
}
