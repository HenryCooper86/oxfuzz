//! Runs the script of `build_loop_replay_command` under `sh` with a stand-in
//! `honggfuzz` on `PATH`, so its exit statuses and output are checked by
//! running it and not by reading its text.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::{Command, Output};

use hf_engine::honggfuzz::{
    build_loop_replay_command, LOOP_REPLAY_NOT_RUN_EXIT, LOOP_REPLAY_SIGNAL_NOTE,
    LOOP_REPLAY_TIMED_OUT_EXIT, LOOP_REPLAY_TIMEOUT_NOTE,
};

/// A stand-in that records the staged input and the iteration count, and
/// behaves as `STUB_MODE` says: `crash` writes a report, `refuse` fails the
/// way honggfuzz does for a command line it rejects, `timeout` and
/// `crash_and_timeout` end with the summary honggfuzz 2.6 prints after it
/// killed an input at the per-input limit, anything else is a run that found
/// nothing. Like honggfuzz, it exits 0 after a crash and after a timeout.
const STUB: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    --report) report=$2; shift ;;
    --input) input=$2; shift ;;
    --iterations) echo "$2" > "$STUB_SEEN.iterations"; shift ;;
  esac
  shift
done
cat "$input/input" > "$STUB_SEEN"
timeouts=0
case "$STUB_MODE" in
  crash) printf 'CRASH:\nDESCRIPTION: \nSIGNAL: SIGFPE (8)\n' > "$report" ;;
  crash_and_timeout)
    printf 'CRASH:\nDESCRIPTION: \nSIGNAL: SIGFPE (8)\n' > "$report"; timeouts=1 ;;
  timeout) timeouts=3 ;;
  refuse) echo "stand-in refused its command line" >&2; exit 3 ;;
esac
echo "Summary iterations:4 time:7 speed:0 crashes_count:0 timeout_count:$timeouts new_units_added:1"
exit 0
"#;

fn replay(stub_dir: &Path, mode: &str, binary: &Path, input: &Path, seen: &Path) -> Output {
    let command = build_loop_replay_command(
        binary.to_str().unwrap(),
        input.to_str().unwrap(),
        None,
        std::fs::metadata(input).map_or(0, |metadata| metadata.len()),
    );
    let path = format!(
        "{}:{}",
        stub_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new(&command[0])
        .args(&command[1..])
        .env("PATH", path)
        .env("STUB_MODE", mode)
        .env("STUB_SEEN", seen)
        .output()
        .unwrap()
}

#[test]
fn the_script_tells_a_crash_a_clean_run_and_a_replay_that_did_not_run_apart() {
    let directory = tempfile::tempdir().unwrap();
    let stub = directory.path().join("honggfuzz");
    std::fs::write(&stub, STUB).unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let binary = directory.path().join("fuzz bin");
    std::fs::write(&binary, "").unwrap();
    // A name with a space and shell characters is staged byte for byte.
    let input = directory.path().join("SIGSEGV;x $(y).fuzz");
    std::fs::write(&input, b"eleven byte").unwrap();
    let seen = directory.path().join("seen");

    let clean = replay(directory.path(), "clean", &binary, &input, &seen);
    assert_eq!(clean.status.code(), Some(0), "{clean:?}");
    assert!(
        clean.stderr.is_empty() && clean.stdout.is_empty(),
        "{clean:?}"
    );
    assert_eq!(std::fs::read(&seen).unwrap(), b"eleven byte");
    assert_eq!(
        std::fs::read_to_string(directory.path().join("seen.iterations"))
            .unwrap()
            .trim(),
        "3",
        "eleven bytes are reached by the third dry-run step"
    );

    let crash = replay(directory.path(), "crash", &binary, &input, &seen);
    assert_eq!(crash.status.code(), Some(1), "{crash:?}");
    let printed = String::from_utf8_lossy(&crash.stderr);
    assert!(printed.starts_with(LOOP_REPLAY_SIGNAL_NOTE), "{printed}");
    assert!(printed.contains("SIGNAL: SIGFPE (8)"), "{printed}");

    let refused = replay(directory.path(), "refuse", &binary, &input, &seen);
    assert_eq!(
        refused.status.code(),
        Some(LOOP_REPLAY_NOT_RUN_EXIT),
        "{refused:?}"
    );
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("stand-in refused its command line"),
        "what honggfuzz said is kept: {refused:?}"
    );

    let absent = directory.path().join("absent");
    let unstaged = replay(directory.path(), "clean", &binary, &absent, &seen);
    assert_eq!(
        unstaged.status.code(),
        Some(LOOP_REPLAY_NOT_RUN_EXIT),
        "{unstaged:?}"
    );
}

/// honggfuzz kills an input that runs past the per-input limit, counts it and
/// writes no report, and exits 0 (measured 2026-12-23, fuzz-sandbox 0.2.4:
/// `timeout_count:3` in its summary, an empty crash directory). The script
/// read that as an input that does not crash, so a patched harness that
/// hangs on the reproducer replayed clean.
#[test]
fn the_script_does_not_read_a_timed_out_input_as_clean() {
    let directory = tempfile::tempdir().unwrap();
    let stub = directory.path().join("honggfuzz");
    std::fs::write(&stub, STUB).unwrap();
    std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    let binary = directory.path().join("fuzz_bin");
    std::fs::write(&binary, "").unwrap();
    let input = directory.path().join("input");
    std::fs::write(&input, b"HANG").unwrap();
    let seen = directory.path().join("seen");

    let timed_out = replay(directory.path(), "timeout", &binary, &input, &seen);
    assert_eq!(
        timed_out.status.code(),
        Some(LOOP_REPLAY_TIMED_OUT_EXIT),
        "{timed_out:?}"
    );
    assert!(
        String::from_utf8_lossy(&timed_out.stderr).contains(LOOP_REPLAY_TIMEOUT_NOTE),
        "{timed_out:?}"
    );
    // A crash on one dry-run step is the answer, whatever a later step did.
    let crashed = replay(
        directory.path(),
        "crash_and_timeout",
        &binary,
        &input,
        &seen,
    );
    assert_eq!(crashed.status.code(), Some(1), "{crashed:?}");
    // The status is none a consumer reads as a crash signal or as docker's.
    assert!(![0, 1, LOOP_REPLAY_NOT_RUN_EXIT].contains(&LOOP_REPLAY_TIMED_OUT_EXIT));
}
