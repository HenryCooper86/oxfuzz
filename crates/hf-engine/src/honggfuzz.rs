//! honggfuzz engine adapter.
//!
//! See `docs/standards/ENGINE_ADAPTER_STANDARD.md`.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use hf_core::engine::{EngineStats, FuzzRunConfig, HONGGFUZZ_STATS_FILE};
use hf_core::error::ClassifiedError;

/// Bounded container shared memory for honggfuzz's fixed-size feedback file.
pub const SHARED_MEMORY_MB: u32 = 192;
/// Per-file ceiling that admits the feedback file and limits scratch writes.
pub const SHARED_MEMORY_BYTES: u64 = SHARED_MEMORY_MB as u64 * 1024 * 1024;

const MAX_STATS_TAIL_BYTES: u64 = 4096;

/// Latest complete honggfuzz CSV row, including its engine timestamp.
#[derive(Debug, Clone, PartialEq)]
pub struct HonggfuzzStats {
    /// Unix timestamp of this observation, in seconds.
    pub observed_at: u64,
    /// Engine-reported metrics; CSV throughput is the whole-run average.
    pub stats: EngineStats,
    /// Crashing inputs honggfuzz saved (its `unique_crashes` column): the
    /// files it wrote, which the crash directory holds.
    pub saved_crashes: u64,
}

/// Read the last complete CSV row without loading an unbounded statistics file.
/// Missing files and an unfinished first row yield no observation.
///
/// # Errors
/// Returns an I/O error for unsafe paths, malformed complete rows or read failures.
pub fn read_stats(output: &Path) -> std::io::Result<Option<HonggfuzzStats>> {
    let mut file = match open_stats(output) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::other(
            "honggfuzz statistics must be a regular file",
        ));
    }
    let start = file.metadata()?.len().saturating_sub(MAX_STATS_TAIL_BYTES);
    file.seek(SeekFrom::Start(start))?;
    let mut tail = Vec::new();
    file.take(MAX_STATS_TAIL_BYTES).read_to_end(&mut tail)?;
    let mut rows = tail.split_inclusive(|byte| *byte == b'\n');
    if start > 0 {
        rows.next(); // The seek may have landed inside the oldest row.
    }
    let Some(row) = rows.rfind(|row| row.ends_with(b"\n") && !row.starts_with(b"#")) else {
        return Ok(None);
    };
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid honggfuzz statistics row",
        )
    };
    let text = std::str::from_utf8(row).map_err(|_| invalid())?;
    let values = text
        .split(',')
        .map(|value| value.trim().parse::<u64>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let [observed_at, last_coverage, executions, average, _crashes, saved, hangs, edges, _blocks] =
        values.as_slice()
    else {
        return Err(invalid());
    };
    Ok(Some(HonggfuzzStats {
        observed_at: *observed_at,
        stats: EngineStats {
            execs_total: Some(*executions),
            execs_per_sec: Some(*average as f64),
            edges_covered: Some(*edges),
            hangs: Some(*hangs),
            last_find_age_secs: Some(observed_at.saturating_sub(*last_coverage)),
            ..EngineStats::default()
        },
        saved_crashes: *saved,
    }))
}

#[cfg(unix)]
fn open_stats(output: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{open, openat, Mode, OFlags};
    let directory = open(
        output,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let file = openat(
        directory,
        HONGGFUZZ_STATS_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(file.into())
}

#[cfg(not(unix))]
fn open_stats(output: &Path) -> std::io::Result<std::fs::File> {
    let path = output.join(HONGGFUZZ_STATS_FILE);
    if !std::fs::symlink_metadata(output)?.is_dir() || !std::fs::symlink_metadata(&path)?.is_file()
    {
        return Err(std::io::Error::other(
            "honggfuzz statistics require a real directory and file",
        ));
    }
    std::fs::File::open(path)
}

/// Construct the `honggfuzz` argument list for a fuzz run.
///
/// honggfuzz has no user-specified RNG seed (its RNG is seeded from
/// arc4random//dev/urandom with no flag or env override), so a recorded
/// `cfg.seed` is deliberately not translated into an invented flag here.
///
/// # Errors
/// Currently infallible; the shared adapter signature is fallible because
/// other engines validate flag combinations (see AFL++'s resume rule).
pub fn build_run_args(
    cfg: &FuzzRunConfig,
    binary: &str,
    corpus: &str,
    out: &str,
) -> Result<Vec<String>, ClassifiedError> {
    let duration = cfg.duration.map_or(0, |d| d.as_secs());
    let mut args = vec!["honggfuzz".to_owned()];
    if duration > 0 {
        args.push(format!("--run_time={duration}"));
    }
    args.push("--threads".to_owned());
    args.push(cfg.max_cpus.to_string());
    args.push("--input".to_owned());
    args.push(corpus.to_owned());
    args.push("--output".to_owned());
    args.push(out.to_owned());
    // Runtime feedback uses bounded container shared memory. Crash artifacts
    // and the report stay in the run output so triage can retain them.
    args.push("--workspace".to_owned());
    args.push("/dev/shm".to_owned());
    args.push("--crashdir".to_owned());
    args.push(out.to_owned());
    args.push("--report".to_owned());
    args.push(format!("{out}/HONGGFUZZ.REPORT.TXT"));
    // honggfuzz tries to turn ASLR off with `personality(ADDR_NO_RANDOMIZE)`,
    // which the container's default seccomp profile denies without an error.
    // Believing ASLR is off, it names each saved crash by its PC, so one bug
    // was saved thousands of times. Telling it ASLR stays on makes it name a
    // crash by its stack hash, which is what uniqueness means here.
    args.push("--linux_keep_aslr".to_owned());
    // Keep the target's memory below the sandbox's. honggfuzz turns this into
    // the sanitizer's `soft_rss_limit_mb`; with its default
    // `allocator_may_return_null=1`, allocations then fail inside the target.
    // Without it a target that grows past the sandbox gets honggfuzz itself
    // killed (exit 137) and the run's results discarded. A quarter of the
    // allocation is left for honggfuzz, its corpus, and the shared memory.
    if let Some((rss, _)) = target_memory_caps_mb(cfg) {
        args.push("--rlimit_rss".to_owned());
        args.push(rss.to_string());
    }
    // `cfg.env` is deliberately absent from the argument list: both callers pass
    // the same map through `ResourceLimits.env`, which the sandbox renders onto
    // the container. An `env K=V` wrapper here would be a second home for one
    // meaning and would displace the fuzzer program from argv[0].
    args.extend(cfg.extra_args.iter().cloned());
    // Keep telemetry in the retained run output even when extra args name a
    // different statistics destination (honggfuzz uses the final occurrence).
    args.push("--statsfile".to_owned());
    args.push(format!("{out}/{HONGGFUZZ_STATS_FILE}"));
    // The explicit per-input timeout follows `extra_args` so it wins under
    // honggfuzz's last-occurrence-wins parsing (`case 't'` reassigns
    // `timing.tmOut`). honggfuzz takes whole seconds (its `-t`/`--timeout`
    // default is 1s in the pinned 2.6 release), so a sub-second budget rounds
    // up, never to 0.
    if let Some(timeout) = cfg.input_timeout {
        args.push(format!("--timeout={}", crate::timeout_secs_ceil(timeout)));
    }
    args.push("--".to_owned());
    args.push(binary.to_owned());
    Ok(args)
}

/// The per-target-process memory caps of a honggfuzz run, in MiB: the soft
/// RSS limit and the largest single allocation. Each `--threads` worker runs
/// its own target process in the one sandbox, so the sandbox allocation is
/// split between them; three quarters of a share for RSS and half for one
/// allocation leaves room for honggfuzz itself. `None` without a memory
/// allocation.
#[must_use]
pub fn target_memory_caps_mb(cfg: &FuzzRunConfig) -> Option<(u64, u64)> {
    let share = process_memory_share_mb(cfg.max_mem_mb, cfg.max_cpus)?;
    Some(((share * 3 / 4).max(1), (share / 2).max(1)))
}

/// The share of the sandbox allocation one of `processes` target processes
/// gets, in MiB; `None` without a memory allocation.
pub(crate) fn process_memory_share_mb(max_mem_mb: u64, processes: u32) -> Option<u64> {
    (max_mem_mb != 0).then(|| max_mem_mb / u64::from(processes.max(1)))
}

/// Arguments that run one retained input, unmutated, under honggfuzz.
///
/// The standalone driver of a honggfuzz binary reads an input into a buffer
/// larger than the input, so a short over-read exits cleanly there. Only
/// honggfuzz poisons the bytes after the input. A fault is recorded in
/// `<out>/HONGGFUZZ.REPORT.TXT`; honggfuzz itself exits 0 either way.
///
/// honggfuzz's dry run feeds a seed file as growing prefixes (4, 8, 16, ...
/// bytes) before the whole file, one iteration each, so `input_len` (the
/// input's size in bytes) sets the iteration count that reaches the whole
/// input; see [`replay_iterations`]. A fault on a shorter prefix ends the
/// replay early and counts as the input still crashing.
///
/// `input_timeout` is the per-input timeout the run was fuzzed under, so an
/// input that hung or crashed there is judged by the same clock; `None` (a run
/// persisted before timeouts were recorded) keeps
/// [`REPLAY_DEFAULT_TIMEOUT_SECS`].
#[must_use]
pub fn build_replay_args(
    binary: &str,
    input_dir: &str,
    out: &str,
    input_timeout: Option<std::time::Duration>,
    input_len: u64,
) -> Vec<String> {
    let timeout = input_timeout.map_or(REPLAY_DEFAULT_TIMEOUT_SECS, crate::timeout_secs_ceil);
    let iterations = replay_iterations(input_len);
    [
        "honggfuzz",
        "--input",
        input_dir,
        "--output",
        out,
        "--workspace",
        "/dev/shm",
        "--crashdir",
        out,
        "--report",
        &format!("{out}/HONGGFUZZ.REPORT.TXT"),
        "--threads",
        "1",
        "--iterations",
        &iterations.to_string(),
        "--mutations_per_run",
        "0",
        "--timeout",
        &timeout.to_string(),
        "--exit_upon_crash",
        "--linux_keep_aslr",
        "--",
        binary,
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The number of honggfuzz dry-run iterations that reach the whole of an
/// input of `input_len` bytes.
///
/// The dry run reads a seed file as a 4-byte prefix first and doubles the
/// prefix each iteration until a read is shorter than requested (honggfuzz
/// `input_prepareStaticFile`), so the whole input first runs at the step whose
/// prefix size reaches `input_len`.
#[must_use]
pub fn replay_iterations(input_len: u64) -> u64 {
    let mut prefix: u64 = 4;
    let mut steps = 1;
    while prefix < input_len {
        prefix = prefix.saturating_mul(2);
        steps += 1;
    }
    steps
}

/// The replay timeout in seconds when the run recorded none.
pub const REPLAY_DEFAULT_TIMEOUT_SECS: u64 = 5;

/// The exit status of [`build_loop_replay_command`] when the replay did not
/// run: the input could not be staged, or honggfuzz itself failed. It tells
/// that apart from a crash (1) and from an input that no longer crashes (0).
pub const LOOP_REPLAY_NOT_RUN_EXIT: i32 = 125;

/// The line [`build_loop_replay_command`] prints above honggfuzz's own report,
/// which it prints when no sanitizer reported the crash. That report names a
/// plain signal only on its `SIGNAL:` line, and a reader that looks for a
/// fault in the text would miss a `SIGFPE`, `SIGILL` or `SIGBUS` there.
pub const LOOP_REPLAY_SIGNAL_NOTE: &str =
    "honggfuzz recorded a crash without a sanitizer report (deadly signal); its report follows";

/// How many inputs honggfuzz stopped at the per-input timeout, from the
/// summary it prints as the last line of its log (`Summary iterations:...
/// timeout_count:N ...`). `None` for a log without that line.
///
/// honggfuzz kills such an input, counts it, saves no file and writes no
/// report, and still exits 0: the count is all that tells a run that hung
/// from a clean one (measured 2026-12-24, fuzz-sandbox 0.2.4, honggfuzz 2.6).
#[must_use]
pub fn summary_timeouts(log: &str) -> Option<u64> {
    log.lines()
        .rev()
        .find_map(|line| line.trim_start().strip_prefix("Summary "))?
        .split_whitespace()
        .find_map(|field| field.strip_prefix("timeout_count:"))?
        .parse()
        .ok()
}

/// The exit status of [`build_loop_replay_command`] when honggfuzz stopped the
/// input at the per-input timeout and recorded no crash. The replay then
/// shows neither a crash nor a clean run: honggfuzz kills such an input,
/// counts it and writes no report. The status is `timeout(1)`'s.
pub const LOOP_REPLAY_TIMED_OUT_EXIT: i32 = 124;

/// The line [`build_loop_replay_command`] prints when it exits
/// [`LOOP_REPLAY_TIMED_OUT_EXIT`].
pub const LOOP_REPLAY_TIMEOUT_NOTE: &str =
    "honggfuzz stopped the input at the per-input timeout; the replay shows no result";

/// One command that replays `input` on a harness that owns its honggfuzz loop
/// (`HF_ITER`), and prints the fault.
///
/// Such a harness gets its input from honggfuzz alone: run by itself it stops
/// in `HonggfuzzFetchData` before it reads anything, whatever it is given as
/// an argument or on standard input. So the replay is the dry run of
/// [`build_replay_args`], staged in a temporary directory inside the
/// container, which leaves a read-only workspace untouched.
///
/// A crash prints the sanitizer's report (honggfuzz keeps it in its workspace
/// as `HF.sanitizer.log.<pid>`), or [`LOOP_REPLAY_SIGNAL_NOTE`] and
/// honggfuzz's own report when no sanitizer wrote one, and exits 1. An input
/// that does not crash exits 0 and prints nothing. An input honggfuzz stopped
/// at the per-input timeout, on any dry-run step and without a crash, exits
/// [`LOOP_REPLAY_TIMED_OUT_EXIT`]: honggfuzz 2.6 reports it only as
/// `timeout_count` in the summary line of its log, which the script reads.
/// [`LOOP_REPLAY_NOT_RUN_EXIT`] means the replay did not run.
///
/// `binary` and `input` are passed as positional parameters, never as script
/// text. `input_timeout` and `input_len` are as in [`build_replay_args`].
#[must_use]
pub fn build_loop_replay_command(
    binary: &str,
    input: &str,
    input_timeout: Option<std::time::Duration>,
    input_len: u64,
) -> Vec<String> {
    let honggfuzz = build_replay_args(
        "\"$0\"",
        "\"$d/in\"",
        "\"$d/out\"",
        input_timeout,
        input_len,
    )
    .join(" ");
    let not_run = LOOP_REPLAY_NOT_RUN_EXIT;
    let timed_out = LOOP_REPLAY_TIMED_OUT_EXIT;
    let script = format!(
        "d=$(mktemp -d) && mkdir \"$d/in\" \"$d/out\" && cp -- \"$1\" \"$d/in/input\" \
         || exit {not_run}\n\
         {honggfuzz} >\"$d/log\" 2>&1 || {{ cat \"$d/log\" >&2; exit {not_run}; }}\n\
         cat /dev/shm/HF.sanitizer.log.* >&2 2>/dev/null && exit 1\n\
         if [ -s \"$d/out\"/HONGGFUZZ.REPORT.TXT ]; then\n\
         echo \"{LOOP_REPLAY_SIGNAL_NOTE}\" >&2\n\
         cat \"$d/out\"/HONGGFUZZ.REPORT.TXT >&2\n\
         exit 1\n\
         fi\n\
         grep -q 'timeout_count:[1-9]' \"$d/log\" || exit 0\n\
         echo \"{LOOP_REPLAY_TIMEOUT_NOTE}\" >&2\n\
         exit {timed_out}"
    );
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        script,
        binary.to_owned(),
        input.to_owned(),
    ]
}

/// The honggfuzz engine adapter. See [`build_run_args`] and the
/// [`EngineAdapter`](crate::registry::EngineAdapter) impl in `registry`.
pub struct Honggfuzz;

#[cfg(test)]
mod replay_args_tests {
    use super::{
        build_loop_replay_command, build_replay_args, replay_iterations, summary_timeouts,
        LOOP_REPLAY_NOT_RUN_EXIT, LOOP_REPLAY_TIMED_OUT_EXIT,
    };

    #[test]
    fn a_replay_runs_the_input_once_without_mutating_it() {
        let args = build_replay_args("/work/fuzz", "/work/replay/in", "/work/replay/out", None, 4);
        assert_eq!(args[0], "honggfuzz");
        let joined = args.join(" ");
        for expected in [
            "--input /work/replay/in",
            "--crashdir /work/replay/out",
            "--report /work/replay/out/HONGGFUZZ.REPORT.TXT",
            "--threads 1",
            "--mutations_per_run 0",
            "--exit_upon_crash",
            "--linux_keep_aslr",
        ] {
            assert!(
                joined.contains(expected),
                "{expected} missing from {joined}"
            );
        }
        assert_eq!(&args[args.len() - 2..], ["--", "/work/fuzz"]);
        let timeout = |args: &[String]| {
            let at = args
                .iter()
                .position(|a| a == "--timeout")
                .expect("--timeout");
            args[at + 1].clone()
        };
        assert_eq!(timeout(&args), "5", "no recorded timeout keeps the default");
    }

    /// The summary honggfuzz 2.6 printed for a run of a target that spins on
    /// one input (measured 2026-12-24, fuzz-sandbox 0.2.4): it exits 0 and
    /// saves no file for such an input.
    #[test]
    fn the_summary_says_how_many_inputs_ran_past_the_timeout() {
        let hung = "Summary iterations:20 time:13 speed:1 crashes_count:0 timeout_count:6 \
                    new_units_added:13 slowest_unit_ms:2105 guard_nb:6 \
                    branch_coverage_percent:50 peak_rss_mb:6";
        assert_eq!(summary_timeouts(hung), Some(6));
        let log = format!(
            "Launching verifier for HASH\n{}\n",
            hung.replace(":6 new", ":0 new")
        );
        assert_eq!(summary_timeouts(&log), Some(0));
        // A log without the summary does not say, and a target's own output
        // is not the summary.
        assert_eq!(summary_timeouts(""), None);
        assert_eq!(summary_timeouts("timeout_count:3"), None);
        assert_eq!(
            summary_timeouts("Summary iterations:1 timeout_count:x"),
            None
        );
    }

    #[test]
    fn a_replay_uses_the_timeout_the_run_was_fuzzed_under() {
        let args = build_replay_args(
            "/work/fuzz",
            "/work/replay/in",
            "/work/replay/out",
            Some(std::time::Duration::from_millis(2500)),
            4,
        );
        let at = args
            .iter()
            .position(|a| a == "--timeout")
            .expect("--timeout");
        assert_eq!(args[at + 1], "3", "sub-second budgets round up");
    }

    #[test]
    fn a_replay_runs_enough_dry_run_steps_to_reach_the_whole_input() {
        // honggfuzz's dry run reads a seed as 4, 8, 16, ... byte prefixes,
        // one iteration each, until a read is shorter than requested.
        for (len, steps) in [
            (0, 1),
            (1, 1),
            (4, 1),
            (5, 2),
            (64, 5),
            (65, 6),
            (71, 6),
            (1 << 20, 19),
            (u64::MAX, 63),
        ] {
            assert_eq!(replay_iterations(len), steps, "input of {len} bytes");
        }
    }

    #[test]
    fn a_replay_passes_the_iterations_its_input_needs() {
        let args = build_replay_args(
            "/work/fuzz",
            "/work/replay/in",
            "/work/replay/out",
            None,
            71,
        );
        let at = args
            .iter()
            .position(|a| a == "--iterations")
            .expect("--iterations");
        assert_eq!(args[at + 1], "6");
    }

    #[test]
    fn a_loop_replay_is_one_shell_command_that_takes_the_binary_and_input_as_parameters() {
        let command = build_loop_replay_command("/work/fuzz bin", "/work/out/SIGSEGV;x", None, 71);
        assert_eq!(command.len(), 5, "{command:?}");
        assert_eq!(&command[..2], ["sh", "-c"]);
        // The two paths are positional parameters, never script text: a name
        // with a space or a shell character cannot change the script.
        assert_eq!(&command[3..], ["/work/fuzz bin", "/work/out/SIGSEGV;x"]);
        let script = &command[2];
        assert!(!script.contains("/work/"), "{script}");
        assert!(script.contains("cp -- \"$1\" \"$d/in/input\""), "{script}");
        assert!(script.contains("-- \"$0\""), "{script}");
    }

    #[test]
    fn a_loop_replay_runs_the_same_dry_run_as_a_replay_through_honggfuzz() {
        let timeout = Some(std::time::Duration::from_millis(2500));
        let script = build_loop_replay_command("/work/fuzz", "/work/in", timeout, 71)[2].clone();
        let through = build_replay_args("\"$0\"", "\"$d/in\"", "\"$d/out\"", timeout, 71).join(" ");
        assert!(script.contains(&through), "{through} missing from {script}");
        for expected in ["--iterations 6", "--timeout 3", "--mutations_per_run 0"] {
            assert!(
                script.contains(expected),
                "{expected} missing from {script}"
            );
        }
    }

    #[test]
    fn a_loop_replay_prints_the_fault_and_tells_a_crash_from_a_replay_that_did_not_run() {
        let script = build_loop_replay_command("/work/fuzz", "/work/in", None, 4)[2].clone();
        // The sanitizer's own report first, honggfuzz's report without one.
        let sanitizer = script
            .find("cat /dev/shm/HF.sanitizer.log.* >&2")
            .expect("sanitizer log");
        let report = script
            .find("cat \"$d/out\"/HONGGFUZZ.REPORT.TXT >&2")
            .expect("report");
        assert!(sanitizer < report, "{script}");
        assert_eq!(
            script
                .matches(&format!("exit {LOOP_REPLAY_NOT_RUN_EXIT}"))
                .count(),
            2,
            "staging and honggfuzz itself each have a way out: {script}"
        );
        // A crash is answered before the timeout count is read, and a run
        // with neither a report nor a timeout is the clean one.
        let crashed = script.rfind("exit 1\nfi").expect("crash exit");
        let clean = script
            .find("grep -q 'timeout_count:[1-9]' \"$d/log\" || exit 0")
            .expect("timeout count");
        assert!(report < crashed && crashed < clean, "{script}");
        assert!(
            script
                .trim_end()
                .ends_with(&format!("exit {LOOP_REPLAY_TIMED_OUT_EXIT}")),
            "{script}"
        );
    }
}
