//! hf-crash: Crash ingestion, dedup, minimization, bug report drafting.
//!
//! See `docs/design/crash-triage-design.md`.

pub mod casr;
pub mod classify;
pub mod dedup;
pub mod fault_facts;
pub mod frames;
pub mod go_corpus;
pub mod ingest;
pub mod kernel;
mod managed;
pub mod minimize;
#[cfg(feature = "remediation-handoff")]
pub mod remediation;
pub mod report;

pub use casr::{
    access_violation, casr_command, casrep_sanitizer_log, cluster_from_path,
    control_flow_violation, kind_from_short, parse_casrep, severity_from_str,
};
pub use classify::{
    classify, earlier_signature, leak_signature, looks_like_crash, replay_reports_fault,
    OOM_KILL_MARKER,
};
pub use dedup::{bug_keys, dedup, identity_keys, run_independent_signature};
pub use fault_facts::{fault_facts, project_stack, readable_report, sanitizer_report};
pub use frames::{
    crash_origin, fault_location, frame_origin, parse_frames, root_target_frame, FrameOrigin,
    StackFrame,
};
pub use ingest::{
    ingest, ingest_for_engine, is_timeout_artifact, CrashIngestResult, MAX_AGGREGATE_REPORT_BYTES,
    MAX_CRASH_ARTIFACTS, MAX_SANITIZER_REPORT_BYTES,
};
pub use minimize::{
    build_minimize_args, build_minimize_args_under, build_minimize_args_with_timeout,
    AFL_TMIN_DEFAULT_TIMEOUT,
};
pub use report::bug_report_from_response;
