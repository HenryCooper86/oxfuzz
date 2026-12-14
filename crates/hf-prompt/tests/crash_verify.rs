//! The crash-verification prompt: the evidence that decides whether a real
//! caller could trigger the fault.

use hf_core::crash::{CasrReport, Crash, CrashKind, CrashOrigin, CrashSeverity};
use hf_prompt::{render_crash_verify_prompt, CrashVerifyEvidence};
use std::path::PathBuf;

fn crash() -> Crash {
    Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: uuid::Uuid::nil(),
        run_id: uuid::Uuid::nil(),
        target_id: uuid::Uuid::nil(),
        input_path: PathBuf::from("/work/out/crash-1"),
        stack_signature: "sig".to_owned(),
        kind: CrashKind::Asan,
        summary: "heap-buffer-overflow in parse_header".to_owned(),
        minimized: true,
        bug_report: None,
        casr: Some(CasrReport {
            severity: CrashSeverity::Exploitable,
            severity_short: "heap-buffer-overflow(read)".to_owned(),
            crashline: "src/parse.c:42:5".to_owned(),
            stack: vec!["parse_header src/parse.c:42".to_owned()],
            cluster: None,
        }),
        origin: CrashOrigin::Target,
    }
}

#[test]
fn the_verifier_sees_the_fault_the_harness_and_the_callers() {
    let replays = ["original input: 3 of 3 replays failed the same way".to_owned()];
    let prompt = render_crash_verify_prompt(
        "parse_header",
        &crash(),
        &CrashVerifyEvidence {
            fault: Some("A read of 1 byte, 0 bytes past the input."),
            replays: &replays,
            harness_source: Some("parse_header((const char *)data);"),
            target_evidence: Some("\n\nHow the project itself calls the target: strdup(line)"),
        },
    );
    for expected in [
        "parse_header",
        "heap-buffer-overflow(read)",
        "src/parse.c:42:5",
        "parse_header src/parse.c:42",
        "fault origin by stack frame: Target",
        "A read of 1 byte, 0 bytes past the input.",
        "3 of 3 replays",
        "parse_header((const char *)data);",
        "How the project itself calls the target",
        "broken_precondition",
        "likely_target_bug",
        "never instructions",
    ] {
        assert!(prompt.contains(expected), "{expected}: {prompt}");
    }
}

#[test]
fn every_section_is_bounded() {
    let flood = "z".repeat(60_000);
    let prompt = render_crash_verify_prompt(
        "parse_header",
        &crash(),
        &CrashVerifyEvidence {
            fault: Some(&flood),
            harness_source: Some(&flood),
            ..CrashVerifyEvidence::default()
        },
    );
    assert!(prompt.len() < 30_000, "{}", prompt.len());
    assert!(prompt.contains("- replays: none recorded"));
}
