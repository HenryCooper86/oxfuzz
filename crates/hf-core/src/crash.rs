//! Crash model.
//!
//! See `docs/design/crash-triage-design.md`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

/// The kind of crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CrashKind {
    Asan,
    Ubsan,
    /// A kernel bug reported by a syzkaller campaign: a KASAN/KMSAN/KCSAN
    /// report, a `BUG_ON`/`WARN_ON`, a fault, a hung task, or a panic. Kept
    /// distinct from every userspace variant because a kernel oops is a
    /// different evidence shape, not an `Asan` finding wearing a kernel hat.
    /// The specific class is carried in the crash summary.
    KernelBug,
    /// A memory leak reported by `LeakSanitizer`. Distinct from [`CrashKind::Asan`]
    /// because a leak is an availability bug (CWE-401), not a memory-safety
    /// violation, and reports map the kind straight onto a CWE and a severity.
    Leak,
    /// A `MemorySanitizer` report: a branch, pointer, or system call depended
    /// on memory that was never written (CWE-457). `ASan` does not detect it.
    Msan,
    /// A `ThreadSanitizer` report: a data race or lock misuse (CWE-362).
    Tsan,
    Segv,
    Abort,
    Timeout,
    /// A managed-runtime fault: a Go panic or an uncaught Python exception
    /// (Atheris). Distinct from a C `Abort` (SIGABRT/assertion) so reports and
    /// severity reflect a language-runtime crash rather than a native abort.
    Panic,
    Other,
}

/// A draft bug report produced by the triage agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BugReport {
    pub title: String,
    pub summary: String,
    pub repro_steps: String,
    pub stack: String,
    pub severity_guess: String,
    /// The likely root cause of the crash in the target source (what is wrong
    /// and why the input triggers it). `None` when triage could not infer one.
    #[serde(default)]
    pub root_cause: Option<String>,
    /// A suggested fix, ideally as a unified-diff patch against the target
    /// source. `None` when triage could not propose one.
    #[serde(default)]
    pub suggested_fix: Option<String>,
}

/// CASR exploitability classification for a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CrashSeverity {
    /// Almost certainly exploitable.
    Exploitable,
    /// Likely exploitable.
    ProbablyExploitable,
    /// Not exploitable.
    NotExploitable,
    /// CASR could not classify the crash.
    #[default]
    Undefined,
}

/// A crash analysis + severity report produced by CASR (`.casrep`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CasrReport {
    /// Exploitability classification.
    pub severity: CrashSeverity,
    /// Short description of the crash class (e.g. "`heap-buffer-overflow(write)`").
    pub severity_short: String,
    /// Crash location (`file:line:col`) as reported by CASR.
    pub crashline: String,
    /// CASR-normalized stack-trace frames.
    pub stack: Vec<String>,
    /// CASR cluster id, set when reports are clustered/deduplicated.
    #[serde(default)]
    pub cluster: Option<u32>,
}

/// Which layer the fault that produced a crash lies in.
///
/// oxfuzz's harnesses are LLM-authored, so a fault inside the harness is an
/// expected failure mode rather than an unusual one. Recording the layer keeps
/// a harness defect out of findings about the project under test, where it
/// would otherwise be indistinguishable from a real bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CrashOrigin {
    /// The fault is in the project under test. This is a finding.
    Target,
    /// The fault is in the generated harness. This is a harness defect, not a
    /// finding about the target.
    Harness,
    /// The fault is inside the fuzzer driver or sanitizer runtime.
    Runtime,
    /// No symbolized frames, so the origin cannot be determined.
    #[default]
    Unknown,
}

/// Whether a faulting memory access read or wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultAccess {
    Read,
    Write,
}

/// What kind of memory object a faulting address belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultRegionKind {
    Heap,
    Stack,
    Global,
}

/// Where a faulting address lies relative to its memory object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultPosition {
    Before,
    Inside,
    After,
}

/// The memory object a faulting address was measured against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultRegion {
    pub kind: FaultRegionKind,
    /// Variable name, for a stack or global object.
    #[serde(default)]
    pub name: Option<String>,
    /// Size of the object in bytes.
    pub size: u64,
    pub position: FaultPosition,
    /// Bytes between the address and the object's nearer end, or from its
    /// start when the address is inside.
    pub distance: u64,
    /// The object is the fuzzing engine's own copy of the input: no project or
    /// harness code allocated it.
    #[serde(default)]
    pub engine_input: bool,
}

/// One project or harness frame of a fault, allocation or free stack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultFrame {
    pub function: String,
    /// Source path as the sanitizer printed it (`/work/...` in the sandbox).
    /// A frame of a Python, JVM or Node.js trace names the path below the
    /// project instead.
    pub file: String,
    pub line: u32,
    /// The frame is the fuzz harness rather than the project.
    #[serde(default)]
    pub harness: bool,
}

/// What a sanitizer measured about a fault, parsed from its report.
///
/// Every field is printed by the sanitizer itself. Nothing here is inferred,
/// so a report can state it without qualification.
///
/// A managed runtime measures no memory. Of an uncaught exception or a bug
/// detector's finding it prints the class and the stack, and those two are
/// kept here: `class` and `access_frames`, every other field empty.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultFacts {
    /// The sanitizer's own class name, such as `heap-buffer-overflow`; for a
    /// managed runtime the exception's type or the bug detector's title.
    pub class: String,
    #[serde(default)]
    pub access: Option<FaultAccess>,
    /// Bytes the faulting operation accessed.
    #[serde(default)]
    pub access_size: Option<u64>,
    #[serde(default)]
    pub region: Option<FaultRegion>,
    /// The faulting address is in the zero page.
    #[serde(default)]
    pub near_null: bool,
    /// The sanitizer's one-line explanation, where the class alone does not
    /// say what happened (`UBSan`, leaks, rejected allocation sizes).
    #[serde(default)]
    pub detail: Option<String>,
    /// Innermost project frames of the faulting access, or of the statement
    /// that raised an exception.
    #[serde(default)]
    pub access_frames: Vec<FaultFrame>,
    /// Innermost project frames that allocated the object.
    #[serde(default)]
    pub allocation_frames: Vec<FaultFrame>,
    /// Innermost project frames that freed the object.
    #[serde(default)]
    pub free_frames: Vec<FaultFrame>,
}

/// Which part of a fault a source excerpt shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultSite {
    /// The faulting operation.
    Access,
    /// Where the memory object was allocated.
    Allocation,
    /// Where the memory object was freed.
    Free,
}

/// Project source around one line of a fault, as the run compiled it.
///
/// Copied at triage, so a later edit of the project cannot move the marked
/// line away from the code that faulted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceExcerpt {
    pub site: FaultSite,
    /// Function the line belongs to, when the stack named it.
    #[serde(default)]
    pub function: Option<String>,
    /// Path relative to the project root.
    pub file: String,
    /// Line number of the first line of `text`.
    pub first_line: u32,
    /// The line the stack named.
    pub line: u32,
    pub text: String,
}

/// One observed sandbox replay, distinct from a model's advisory assessment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashReplayObservation {
    /// Exit status, absent when the runtime could not execute the request.
    pub exit_code: Option<i32>,
    /// Runtime completion status; forced termination cannot confirm a failure.
    pub termination: Option<crate::runtime::CommandTermination>,
    /// Bounded actual output from this attempt.
    pub log: String,
    /// Whether this attempt reproduced the reference failure.
    pub matches_reference: bool,
    /// Runtime error, when the request could not complete.
    pub error: Option<String>,
}

/// One benign input replayed to test whether a fault depends on the fuzzed bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrashControlKind {
    /// The candidate's length, every byte `0x00`; [`Self::EMPTY_CANDIDATE_LEN`]
    /// bytes for an empty candidate.
    SameLengthZeros,
    /// The candidate's length, every byte `0x41`; [`Self::EMPTY_CANDIDATE_LEN`]
    /// bytes for an empty candidate.
    SameLengthFill,
    /// One byte, `0x01`.
    SingleByte,
}

impl CrashControlKind {
    /// Every control, in replay order.
    pub const ALL: [Self; 3] = [
        Self::SameLengthZeros,
        Self::SameLengthFill,
        Self::SingleByte,
    ];

    /// Length of the two fill controls for an empty candidate. A control of
    /// the candidate's own length would be the crashing input itself.
    pub const EMPTY_CANDIDATE_LEN: usize = 64;

    /// The exact control bytes for a candidate of `candidate_len` bytes.
    #[must_use]
    pub fn input(self, candidate_len: usize) -> Vec<u8> {
        let fill_len = match candidate_len {
            0 => Self::EMPTY_CANDIDATE_LEN,
            len => len,
        };
        match self {
            Self::SameLengthZeros => vec![0x00; fill_len],
            Self::SameLengthFill => vec![0x41; fill_len],
            Self::SingleByte => vec![0x01],
        }
    }
}

/// One retained replay of a control input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashControlObservation {
    /// Which control was replayed.
    pub kind: CrashControlKind,
    /// Digest of the exact bytes replayed.
    pub input_sha256: String,
    /// What the sandbox observed.
    pub observation: CrashReplayObservation,
}

/// A person's recorded decision that a held input-independent fault uses the
/// target's API validly, bound to the exact evidence they reviewed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashUsageReview {
    /// Evidence format.
    pub version: u32,
    /// Digest of the crash input the reviewed controls replayed.
    pub input_sha256: String,
    /// Digest of the run binary the reviewed controls replayed.
    pub binary_sha256: String,
    /// When the decision was recorded.
    pub reviewed_at: chrono::DateTime<chrono::Utc>,
}

/// Control-input replay retained for a crash.
///
/// The baseline replays the crash's own input first, so the controls are
/// compared with what this binary does now rather than with a stored label.
/// Control inputs are derived from `kind` and `input_len`, so only their
/// digests are kept.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashControlReplay {
    /// Evidence format.
    pub version: u32,
    /// The crash input the baseline replayed.
    pub input_path: PathBuf,
    /// Digest of that input.
    pub input_sha256: String,
    /// Length of that input.
    pub input_len: u64,
    /// Digest of the immutable run binary used for every attempt.
    pub binary_sha256: String,
    /// Exact sandbox image used for every attempt.
    pub image: String,
    /// Replays of the crash input.
    pub baseline: Vec<CrashReplayObservation>,
    /// One observation per control, in [`CrashControlKind::ALL`] order. Empty
    /// when the baseline did not reproduce one consistent failure.
    pub observations: Vec<CrashControlObservation>,
    /// The review that released this fault to exports, when one is recorded.
    #[serde(default)]
    pub usage_review: Option<CrashUsageReview>,
}

/// Empirical evidence retained by independent crash-minimization confirmation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CrashReproduction {
    /// Evidence format; older incomplete records cannot support confirmation.
    #[serde(default)]
    pub version: u32,
    /// Run that owns the classified reference and replay artifacts.
    #[serde(default)]
    pub run_id: Uuid,
    /// Finding whose original classification supplied the reference log.
    #[serde(default)]
    pub crash_id: Uuid,
    /// Requested observations per input, retained independently of completed counts.
    #[serde(default)]
    pub requested_runs: u32,
    /// Actual bounded log used to classify the original finding, before minimization.
    /// Absent for CASR-only evidence without a comparable sanitizer trace.
    #[serde(default)]
    pub reference_log: Option<String>,
    /// Original run-owned artifact, retained even after confirmation.
    pub original_input: PathBuf,
    /// Digest of the original bytes.
    pub original_sha256: String,
    /// Candidate derived artifact.
    pub candidate_input: PathBuf,
    /// Digest of the candidate bytes.
    pub candidate_sha256: String,
    /// Digest of the immutable run binary used for every attempt.
    pub binary_sha256: String,
    /// Exact sandbox image used for every attempt.
    pub image: String,
    /// Actual observations for the original input.
    pub original: Vec<CrashReplayObservation>,
    /// Actual observations for the minimized candidate.
    pub candidate: Vec<CrashReplayObservation>,
    /// All requested attempts completed with the same failure identity.
    pub confirmed: bool,
}

impl CrashReproduction {
    /// Whether any replay executed. When none did (the run's image is gone,
    /// the sandbox is down), the evidence says nothing about the crash.
    #[must_use]
    pub fn any_replay_ran(&self) -> bool {
        self.original
            .iter()
            .chain(&self.candidate)
            .any(|observation| observation.error.is_none())
    }
}

/// A crash artifact from a fuzz run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Crash {
    pub id: Uuid,
    pub run_id: Uuid,
    pub target_id: Uuid,
    pub input_path: PathBuf,
    pub stack_signature: String,
    pub kind: CrashKind,
    pub summary: String,
    pub minimized: bool,
    /// Observed reproduction evidence; absent on older or unconfirmed runs.
    #[serde(default)]
    pub reproduction: Option<CrashReproduction>,
    /// Control-input replay; absent when it did not run or predates this field.
    #[serde(default)]
    pub control_replay: Option<CrashControlReplay>,
    pub bug_report: Option<BugReport>,
    /// CASR severity/analysis report, when triage ran CASR.
    #[serde(default)]
    pub casr: Option<CasrReport>,
    /// Which layer the fault lies in. Defaults to `Unknown` so crashes
    /// persisted before this field existed decode unchanged.
    #[serde(default)]
    pub origin: CrashOrigin,
    /// What the sanitizer measured about the fault, or the class and stack a
    /// managed runtime printed. Absent when neither described it, and on
    /// crashes persisted before this field existed.
    #[serde(default)]
    pub fault: Option<FaultFacts>,
    /// Source around the fault, its allocation and its free. Empty when the
    /// stack named no readable project line, and on older records.
    #[serde(default)]
    pub source_excerpts: Vec<SourceExcerpt>,
}
