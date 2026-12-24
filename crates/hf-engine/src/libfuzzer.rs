//! libFuzzer engine adapter.
//!
//! See `docs/standards/ENGINE_ADAPTER_STANDARD.md`.

use hf_core::engine::{EngineKind, FuzzRunConfig};
use hf_core::error::ClassifiedError;

/// Construct the libFuzzer argument list for a fuzz run.
///
/// libFuzzer runs the harness binary directly (no separate `fuzz` binary),
/// so the first element is the harness binary path itself.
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
    let mut args = vec![binary.to_owned()];
    if duration > 0 {
        args.push(format!("-max_total_time={duration}"));
    }
    // Leak detection is left at libFuzzer's default (on). Memory leaks are a bug
    // class the triage pipeline explicitly ingests (`leak-*` artifacts), and the
    // smoke step also runs with leak detection on, so a run must match. A caller
    // that wants it off can append `-detect_leaks=0` via `cfg.extra_args`, which
    // libFuzzer honors (last occurrence wins).
    // libFuzzer writes crashes to the corpus dir by default; use -artifact_prefix
    // to direct them to the out dir. The trailing slash is REQUIRED: libFuzzer
    // concatenates `{prefix}{type}-{hash}`, so without it an artifact lands at
    // `/work/outcrash-...` (workspace root) instead of `/work/out/crash-...`,
    // and triage -- which scans `out/` -- never finds it.
    args.push(format!("-artifact_prefix={}/", out.trim_end_matches('/')));
    // Comparison feedback (value profile): libFuzzer tracks partial progress on
    // each `memcmp`/integer comparison, so it can incrementally solve magic-value
    // and checksum gates that otherwise wall off most of the target. This is one
    // of the highest-yield coverage settings; complements the extracted
    // dictionary. Placed before `extra_args` so a caller can override with
    // `-use_value_profile=0` (libFuzzer takes the last occurrence).
    args.push("-use_value_profile=1".to_owned());
    // Final counters (`stat::number_of_executed_units`, the average rate) are
    // printed on exit and from the crash handler, so a run that crashes before
    // its first pulse line still reports how many inputs it executed.
    args.push("-print_final_stats=1".to_owned());
    // An allocation above one runs libFuzzer's own multi-process mode: the
    // parent coordinates N children over the shared corpus directory,
    // continues after a child crash with `-ignore_crashes=1` (artifacts still land through
    // `-artifact_prefix`), and stops at `-max_total_time`. One CPU keeps the
    // historical single-process argv, because fork mode is a different
    // execution model even at N=1. Like the flag above, emitted before
    // `extra_args` so a caller can override it.
    if cfg.max_cpus > 1 {
        args.push(format!("-fork={}", cfg.max_cpus));
        // Without this the fork-mode parent stops all jobs at the first child
        // crash (libFuzzer's `-ignore_crashes` defaults to 0), so the
        // continuation fork mode is chosen for would never happen.
        args.push("-ignore_crashes=1".to_owned());
        // Fork children misreport leaks: after fork(2), heap chunks held only
        // by the parent's other threads are unreachable in the child, so both
        // libFuzzer's in-loop check and the exit-time LeakSanitizer report
        // leaks a single-process run of the same binary does not have. Leak
        // detection stays ON for single-process runs, where leak findings are
        // real and triage ingests `leak-*` artifacts. The exit-time check
        // additionally needs ASAN_OPTIONS in the sandbox environment; the
        // runner sets it for fork runs.
        args.push("-detect_leaks=0".to_owned());
    }
    args.extend(rss_limit_arg(cfg, cfg.max_cpus));
    args.push(corpus.to_owned());
    // `cfg.env` is deliberately absent from the argument list: both callers pass
    // the same map through `ResourceLimits.env`, which the sandbox renders onto
    // the container. An `env K=V` wrapper here would be a second home for one
    // meaning and would displace the fuzzer program from argv[0].
    args.extend(cfg.extra_args.iter().cloned());
    // `-seed=N` pins the RNG seed; libFuzzer's default (-seed=0) is "generate
    // a random seed", so the flag is emitted only when a seed was recorded.
    // It follows `extra_args` because libFuzzer applies the last occurrence
    // of a repeated flag: the recorded seed is the reproducibility contract
    // (what replay re-executes), so the escape hatch must not silently
    // override it.
    if let Some(seed) = cfg.seed {
        args.push(format!("-seed={}", crate::seed::engine_seed(seed)));
    }
    // The explicit per-input timeout is emitted after `extra_args`: libFuzzer
    // applies the last occurrence of a repeated flag, so a configured timeout
    // is never silently overridden by the escape hatch. libFuzzer takes whole
    // seconds, so a sub-second budget rounds up (never to 0, which libFuzzer
    // reads as "no timeout").
    if let Some(timeout) = cfg.input_timeout {
        args.push(format!("-timeout={}", crate::timeout_secs_ceil(timeout)));
    }
    Ok(args)
}

/// Whether a run of `cfg` looks for leaks while it fuzzes, as
/// [`build_run_args`] starts it: fork mode (an allocation above one CPU)
/// turns leak detection off, and a `-detect_leaks=` among the caller's own
/// arguments wins, since libFuzzer applies the last occurrence. An
/// `ASAN_OPTIONS` in the run's environment that sets `detect_leaks=0` turns
/// it off whatever the flag says: the sanitizer then finds nothing for
/// libFuzzer to report.
///
/// A run that does not look for leaks has no leak among its findings, so a
/// replay of its binary must not report one in place of the crash.
#[must_use]
pub fn detects_leaks(cfg: &FuzzRunConfig) -> bool {
    let sanitizer_looks = !cfg.env.iter().any(|(name, value)| {
        name == "ASAN_OPTIONS"
            && value
                .split([':', ',', ' '])
                .any(|option| option == "detect_leaks=0")
    });
    let libfuzzer_looks = cfg
        .extra_args
        .iter()
        .rev()
        .find_map(|arg| arg.strip_prefix("-detect_leaks="))
        .map_or(cfg.max_cpus <= 1, |value| value != "0");
    sanitizer_looks && libfuzzer_looks
}

/// The allocation limit, in MiB, a run of `cfg` holds its target to, as
/// [`build_run_args`] and the launchers start it. `None` when the run has no
/// memory limit (`-rss_limit_mb=0`), or the service gave it none and
/// libFuzzer's default applied.
///
/// libFuzzer checks single allocations from its allocation hook, which it
/// installs only while its own leak detection is on. Such a run applies the
/// last `-malloc_limit_mb` it is given, and without one (or with 0) its
/// memory limit: the caller's own `-rss_limit_mb` or the one derived from the
/// sandbox allocation. It saves an input that asks for more in one allocation
/// as `oom-`. A run without the hook (fork mode, `-detect_leaks=0`) applies
/// no `-malloc_limit_mb`, and saves an input as `oom-` only for memory in use
/// above its memory limit, which is then the answer. Either way a replay of
/// the input shows an allocation only under a limit no higher than this one.
#[must_use]
pub fn allocation_limit_mb(cfg: &FuzzRunConfig) -> Option<u64> {
    let checks_single_allocations =
        last_given(cfg, "-detect_leaks=").map_or(run_processes(cfg) <= 1, |value| value != "0");
    last_given(cfg, "-malloc_limit_mb=")
        .map(megabytes)
        .filter(|limit| checks_single_allocations && *limit != 0)
        .or_else(|| memory_limit_mb(cfg))
}

/// The memory limit, in MiB, a run of `cfg` holds each of its processes to
/// (`-rss_limit_mb`), as [`build_run_args`] and the launchers start it: the
/// caller's own flag, or the one derived from the sandbox allocation. `None`
/// when the run has no memory limit (`-rss_limit_mb=0`), or the service gave
/// it none and libFuzzer's default applied. libFuzzer saves an input as
/// `oom-` when the memory in use goes above it.
#[must_use]
pub fn memory_limit_mb(cfg: &FuzzRunConfig) -> Option<u64> {
    last_given(cfg, "-rss_limit_mb=")
        .map(megabytes)
        .or_else(|| {
            crate::honggfuzz::process_memory_share_mb(cfg.max_mem_mb, run_processes(cfg))
                .map(|share| (share * 3 / 4).max(1))
        })
        .filter(|limit| *limit != 0)
}

/// The value of the last `flag` among the caller's own arguments, which is
/// the one libFuzzer applies.
fn last_given<'a>(cfg: &'a FuzzRunConfig, flag: &str) -> Option<&'a str> {
    cfg.extra_args
        .iter()
        .rev()
        .find_map(|arg| arg.strip_prefix(flag))
}

/// A size flag's value in MiB. libFuzzer reads one it cannot parse as 0.
fn megabytes(value: &str) -> u64 {
    value.parse().unwrap_or(0)
}

/// How many processes share the memory of a run of `cfg`. Fork mode is
/// libFuzzer's own; a launcher runs one process.
fn run_processes(cfg: &FuzzRunConfig) -> u32 {
    if cfg.engine == EngineKind::LibFuzzer {
        cfg.max_cpus
    } else {
        1
    }
}

/// `-rss_limit_mb=<n>` keeping each of `processes` libFuzzer processes below
/// its share of the sandbox memory, derived as honggfuzz derives `--rlimit_rss`
/// (three quarters of the share, leaving room for the parent and the corpus).
/// libFuzzer's own default limit (2048 MB) equals the default sandbox limit, so
/// without it the kernel kills the container before libFuzzer can report the
/// out-of-memory input; in fork mode every child would also be allowed that
/// much inside one cgroup. Emitted before `extra_args`, so an explicit
/// `-rss_limit_mb` there wins.
fn rss_limit_arg(cfg: &FuzzRunConfig, processes: u32) -> Option<String> {
    let share = crate::honggfuzz::process_memory_share_mb(cfg.max_mem_mb, processes)?;
    Some(format!("-rss_limit_mb={}", (share * 3 / 4).max(1)))
}

/// The argument list of an engine whose launcher hands its argv to an
/// embedded libFuzzer and runs one process per run (Atheris: one
/// interpreter; Jazzer: one JVM; Jazzer.js: one Node.js process). `program` is the executable harness
/// artifact. libFuzzer's fork and job modes re-execute the binary they were
/// started as, which for these launchers is not the harness, so the flags
/// that select them are refused and `cfg.max_cpus` adds no workers.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] when `extra_args` asks for fork,
/// job, or merge mode.
pub(crate) fn build_single_process_args(
    engine: &str,
    cfg: &FuzzRunConfig,
    program: &str,
    corpus: &str,
    out: &str,
) -> Result<Vec<String>, ClassifiedError> {
    if let Some(flag) = cfg.extra_args.iter().find(|flag| {
        ["-fork=", "-jobs=", "-workers=", "-merge="]
            .iter()
            .any(|prefix| flag.starts_with(prefix))
    }) {
        return Err(ClassifiedError::Validation(format!(
            "the {engine} engine runs one process per run; '{flag}' is not supported"
        )));
    }
    let duration = cfg.duration.map_or(0, |d| d.as_secs());
    let mut args = vec![program.to_owned()];
    if duration > 0 {
        args.push(format!("-max_total_time={duration}"));
    }
    // The trailing slash is required: libFuzzer concatenates
    // `{prefix}crash-{hash}`.
    args.push(format!("-artifact_prefix={}/", out.trim_end_matches('/')));
    // Both launchers report comparisons to libFuzzer's value profile.
    args.push("-use_value_profile=1".to_owned());
    args.push("-print_final_stats=1".to_owned());
    args.extend(rss_limit_arg(cfg, 1));
    args.push(corpus.to_owned());
    args.extend(cfg.extra_args.iter().cloned());
    if let Some(seed) = cfg.seed {
        args.push(format!("-seed={}", crate::seed::engine_seed(seed)));
    }
    if let Some(timeout) = cfg.input_timeout {
        args.push(format!("-timeout={}", crate::timeout_secs_ceil(timeout)));
    }
    Ok(args)
}

/// The libFuzzer engine adapter. See [`build_run_args`] and the
/// [`EngineAdapter`](crate::registry::EngineAdapter) impl in `registry`.
pub struct LibFuzzer;
