//! Engine runner: orchestrates build + run + progress parsing.
//!
//! The `EngineRunner` is engine-agnostic: it delegates argument construction
//! to the per-engine `build_run_args` functions and parses stdout uniformly.

use std::path::Path;

use hf_core::engine::{EngineKind, FuzzProgress, FuzzRunConfig};
use hf_core::error::ClassifiedError;
use hf_core::runtime::{CommandTermination, RuntimeAdapter};

/// Extra wall-clock seconds the sandbox is allowed beyond the fuzzer's own
/// `-max_total_time`, covering corpus loading and sanitizer shutdown. Shared
/// with the smoke-qualification path in `hf-harness` so a non-crashing harness
/// that runs its full time budget is not killed at the sandbox cap before its
/// activity can be measured.
pub const SANDBOX_TIMEOUT_HEADROOM_SECS: u64 = 60;

/// Default run duration (seconds) applied when a `FuzzRunConfig` carries no
/// explicit duration, so the fuzzer always gets a self-limit and exits cleanly
/// within the sandbox window rather than being killed at the wall-clock cap.
const DEFAULT_RUN_SECS: u64 = 3600;
#[derive(Default)]
struct ProgressAggregate {
    peak_edges: u64,
    peak_execs: f64,
    crashes: u64,
    /// The largest cumulative execution counter a status line reported.
    /// libFuzzer keeps no statistics file, so this is its only total.
    execs_total: Option<u64>,
}

impl ProgressAggregate {
    fn observe_event(&mut self, event: &FuzzProgress) {
        match event {
            FuzzProgress::EdgesCovered(edges) => self.peak_edges = self.peak_edges.max(*edges),
            FuzzProgress::ExecsPerSec(execs) => self.peak_execs = self.peak_execs.max(*execs),
            // Generic engine logs often emit several lines for one finding
            // (sanitizer, SUMMARY, artifact path). Preserve the durable fact
            // that at least one finding occurred; the service counts distinct
            // run-owned artifact files for the exact total.
            FuzzProgress::CrashesFound(_) => self.crashes = self.crashes.max(1),
            // A Stats snapshot restates the scalar EdgesCovered/ExecsPerSec
            // events parsed from the same engine line; the aggregate keeps
            // peaking only the dedicated scalar events, so the run summary is
            // unchanged whether or not a line carried a snapshot. Only the
            // cumulative execution counter, which no scalar event carries, is
            // kept from it. Stats carries no crash counter.
            FuzzProgress::Stats(stats) => {
                if let Some(total) = stats.execs_total {
                    self.execs_total = Some(self.execs_total.map_or(total, |seen| seen.max(total)));
                }
            }
            FuzzProgress::LogLine(_) | FuzzProgress::Done => {}
        }
    }

    fn observe_syzkaller(&mut self, cover: u64, crashes: u64) {
        self.peak_edges = self.peak_edges.max(cover);
        self.crashes = self.crashes.max(crashes);
    }

    fn progress(&self, done: bool) -> Vec<FuzzProgress> {
        let mut progress = Vec::new();
        if self.peak_edges > 0 {
            progress.push(FuzzProgress::EdgesCovered(self.peak_edges));
        }
        if self.peak_execs > 0.0 {
            progress.push(FuzzProgress::ExecsPerSec(self.peak_execs));
        }
        if self.crashes > 0 {
            progress.push(FuzzProgress::CrashesFound(
                u32::try_from(self.crashes).unwrap_or(u32::MAX),
            ));
        }
        if let Some(total) = self.execs_total {
            progress.push(FuzzProgress::Stats(hf_core::engine::EngineStats {
                execs_total: Some(total),
                ..hf_core::engine::EngineStats::default()
            }));
        }
        if done {
            progress.push(FuzzProgress::Done);
        }
        progress
    }
}

/// The result of a fuzz run.
pub struct RunResult {
    pub progress: Vec<FuzzProgress>,
    /// The runtime-owned reason the command stopped.
    pub termination: CommandTermination,
}

/// Default per-file write ceiling for a fuzz run's sandbox.
const DEFAULT_RUN_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// The largest file a fuzz run of `engine` may write in its sandbox.
///
/// The limit bounds scratch writes by untrusted code; it is raised only for
/// the engines whose own fixed-size shared-memory file needs more.
#[must_use]
pub const fn run_file_size_limit_bytes(engine: EngineKind) -> u64 {
    match engine {
        EngineKind::Honggfuzz => crate::honggfuzz::SHARED_MEMORY_BYTES,
        EngineKind::GoNative => crate::go_native::SHARED_MEMORY_BYTES,
        _ => DEFAULT_RUN_FILE_BYTES,
    }
}

/// The `ASAN_OPTIONS` honggfuzz 2.6 sets for a target when none is preset
/// (`kSAN_REGULAR` in its `sanitizers.c`). A preset replaces them wholesale
/// ("Not overriding it!"), so a preset that adds limits repeats them.
const HONGGFUZZ_ASAN_DEFAULTS: &str = "symbolize=1:detect_leaks=0:disable_coredump=0:\
detect_odr_violation=0:allocator_may_return_null=1:allow_user_segv_handler=0:handle_segv=2:\
handle_sigbus=2:handle_abort=2:handle_sigill=2:handle_sigfpe=2:abort_on_error=1";

/// Assemble the sandbox environment for one engine run from the typed config.
///
/// `cfg.env` passes through untouched except for the runner-owned keys:
///
/// - libFuzzer fork-mode children run the exit-time `LeakSanitizer`, which
///   misreports the forked snapshot of the parent's heap as leaked (the
///   adapter also passes `-detect_leaks=0`). An operator-provided `ASAN_OPTIONS`
///   wins outright: merging sanitizer options we cannot interpret would
///   silently change what the operator asked to measure.
/// - A run over a `TSan` build gets `TSAN_OPTIONS=halt_on_error=1` (unless the
///   operator set `TSAN_OPTIONS`): by default a report does not stop the
///   process, and the artifact libFuzzer writes later is not the racing input.
///   honggfuzz also gets `abort_on_error=1`, because it records a crash by
///   signal and a `TSan` exit carries none. libFuzzer must not get it: the
///   abort hangs a libFuzzer binary in the pinned sandbox image.
/// - A libFuzzer run over a `UBSan` build gets `UBSAN_OPTIONS=print_stacktrace=1`
///   (unless the operator set `UBSAN_OPTIONS`): the binary already aborts on a
///   finding (`-fno-sanitize-recover=undefined` at compile time), and the
///   frames make the dedup signature work. This key is libFuzzer-scoped by
///   design: AFL++ and honggfuzz auto-configure `abort_on_error` when they
///   detect sanitizer instrumentation, and a preset `UBSAN_OPTIONS` suppresses
///   that, turning the `UBSan` `Die()` (exit code 1, no signal) into a non-crash
///   those signal-based engines never save (verified against the pinned
///   sandbox: AFL++ 4.09c saved 0 crashes with a preset, 1 without).
/// - A honggfuzz run over an `ASan` build caps each target process's single
///   allocations and soft RSS limit at its share of the sandbox memory (see
///   [`crate::honggfuzz::target_memory_caps_mb`]; unless the
///   operator set `ASAN_OPTIONS`): a target that allocates past the sandbox
///   gets honggfuzz itself killed and the run discarded. honggfuzz keeps a
///   preset instead of its defaults, so the preset repeats them.
/// - AFL++ session resume is environment-driven: `cfg.resume` injects
///   `AFL_AUTORESUME=1`, so afl-fuzz continues the output tree the service
///   copied into this run's staging instead of refusing the existing tree.
///   A hand-set `AFL_AUTORESUME` in `cfg.env` is rejected as a second source
///   of resume truth, in both resume states.
/// - AFL++ discards a seed that crashes the target and, when every seed
///   crashes, aborts ("We need at least one valid input seed that does not
///   crash!") with nothing saved. `AFL_CRASHING_SEEDS_AS_NEW_CRASH=1` (AFL++
///   4.09c) saves such a seed as a crash instead, so it is triaged as a finding.
///   An explicit value in `cfg.env` is kept.
/// - AFL++ 4.09c rewrites `fuzzer_stats` only at startup and at exit unless
///   `AFL_FUZZER_STATS_UPDATE_INTERVAL` is set; the live run tiles are driven
///   from that file, so AFL++ runs refresh it every second (`=1`). An
///   explicit value in `cfg.env` is kept.
/// - afl-fuzz refuses to start when the kernel's `core_pattern` begins with
///   a pipe. A container shares the host kernel's setting and cannot change
///   it, and a WSL 2 kernel and common Linux distributions pipe core dumps by
///   default. `AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1` is the documented
///   override. Its cost is the one afl-fuzz warns about: on such a host a
///   crash whose core-dump handler is slow can be recorded as a hang, which
///   the run keeps under `hangs` rather than losing. An explicit value in
///   `cfg.env` is kept.
///
/// This is the one definition of an engine run's environment: the harness
/// smoke qualification uses it too, so smoke and campaign runs agree.
///
/// # Errors
/// Returns `ClassifiedError::Validation` for a hand-set `AFL_AUTORESUME`.
pub fn run_env(
    engine: EngineKind,
    cfg: &FuzzRunConfig,
) -> Result<std::collections::HashMap<String, String>, ClassifiedError> {
    let mut env: std::collections::HashMap<String, String> = cfg.env.iter().cloned().collect();
    if engine == EngineKind::LibFuzzer && cfg.max_cpus > 1 && !env.contains_key("ASAN_OPTIONS") {
        env.insert("ASAN_OPTIONS".to_owned(), "detect_leaks=0".to_owned());
    }
    if engine == EngineKind::LibFuzzer
        && cfg.sanitizer == hf_core::target::Sanitizer::Undefined
        && !env.contains_key("UBSAN_OPTIONS")
    {
        env.insert("UBSAN_OPTIONS".to_owned(), "print_stacktrace=1".to_owned());
    }
    if cfg.sanitizer == hf_core::target::Sanitizer::Thread && !env.contains_key("TSAN_OPTIONS") {
        let options = match engine {
            EngineKind::LibFuzzer => Some("halt_on_error=1"),
            EngineKind::Honggfuzz => Some("halt_on_error=1:abort_on_error=1"),
            EngineKind::AflPlusPlus
            | EngineKind::Syzkaller
            | EngineKind::GoNative
            | EngineKind::Atheris
            | EngineKind::Jazzer
            | EngineKind::JazzerJs => None,
        };
        if let Some(options) = options {
            env.insert("TSAN_OPTIONS".to_owned(), options.to_owned());
        }
    }
    if engine == EngineKind::Honggfuzz
        && cfg.sanitizer == hf_core::target::Sanitizer::Address
        && !env.contains_key("ASAN_OPTIONS")
    {
        if let Some((rss, allocation)) = crate::honggfuzz::target_memory_caps_mb(cfg) {
            env.insert(
                "ASAN_OPTIONS".to_owned(),
                format!(
                    "{HONGGFUZZ_ASAN_DEFAULTS}:soft_rss_limit_mb={rss}:max_allocation_size_mb={allocation}"
                ),
            );
        }
    }
    if engine == EngineKind::AflPlusPlus {
        if env.contains_key("AFL_AUTORESUME") {
            return Err(ClassifiedError::Validation(
                "AFL_AUTORESUME must not be set through the run environment: AFL++ session \
                 resume is owned by the typed run config (`FuzzRunConfig.resume`, CLI \
                 `--resume`)"
                    .to_owned(),
            ));
        }
        if cfg.resume {
            env.insert("AFL_AUTORESUME".to_owned(), "1".to_owned());
        }
        env.entry("AFL_CRASHING_SEEDS_AS_NEW_CRASH".to_owned())
            .or_insert_with(|| "1".to_owned());
        env.entry("AFL_FUZZER_STATS_UPDATE_INTERVAL".to_owned())
            .or_insert_with(|| "1".to_owned());
        env.entry("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned())
            .or_insert_with(|| "1".to_owned());
    }
    if engine == EngineKind::GoNative {
        // A compiled Go test binary downloads nothing, but it can start `go`
        // subprocesses if the code under test does; keep those offline and
        // on the pinned toolchain, exactly as the build was.
        for (name, value) in [
            ("GOPROXY", "off"),
            ("GOSUMDB", "off"),
            ("GOTOOLCHAIN", "local"),
        ] {
            env.insert(name.to_owned(), value.to_owned());
        }
    }
    Ok(env)
}

/// An engine-agnostic runner that executes fuzz commands via a
/// `RuntimeAdapter` and parses progress events.
pub struct EngineRunner;

impl EngineRunner {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Default for EngineRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl EngineRunner {
    /// Run a fuzz campaign, collecting progress events from the output.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the engine is not supported or the
    /// sandboxed command returns a non-zero exit code.
    pub async fn run(
        &self,
        engine: EngineKind,
        cfg: &FuzzRunConfig,
        binary: &str,
        corpus: &str,
        out: &str,
        rt: &dyn RuntimeAdapter,
        workspace: &Path,
    ) -> Result<RunResult, ClassifiedError> {
        let cancel = tokio_util::sync::CancellationToken::new();
        self.run_streaming(
            engine,
            cfg,
            binary,
            corpus,
            out,
            rt,
            workspace,
            &cancel,
            &|_| {},
        )
        .await
    }

    /// Run a fuzz campaign, invoking `on_progress` for each event **as the
    /// fuzzer produces it** (live), in addition to returning the final result.
    ///
    /// Each output line is forwarded as a [`FuzzProgress::LogLine`] for a live
    /// terminal view, plus any structured stats it carries (edges, exec/s,
    /// crashes). A closing [`FuzzProgress::Done`] is emitted on success.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the engine is not supported or the
    /// sandboxed command returns a non-zero exit code.
    pub async fn run_streaming(
        &self,
        engine: EngineKind,
        cfg: &FuzzRunConfig,
        binary: &str,
        corpus: &str,
        out: &str,
        rt: &dyn RuntimeAdapter,
        workspace: &Path,
        cancel: &tokio_util::sync::CancellationToken,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<RunResult, ClassifiedError> {
        self.run_streaming_opts(
            engine,
            cfg,
            binary,
            corpus,
            out,
            rt,
            workspace,
            &hf_core::runtime::SandboxOptions::default(),
            cancel,
            on_progress,
        )
        .await
    }

    /// Run a fuzz campaign with an explicit sandbox mount/profile contract.
    ///
    /// A force-stopped run -- cancelled, or killed at the sandbox wall-clock
    /// cap -- is returned as `Ok` carrying the progress it had measured and the
    /// termination that stopped it; only a clean completion emits `Done`.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the engine is unsupported or a completed
    /// engine process reports an invalid exit.
    pub async fn run_streaming_opts(
        &self,
        engine: EngineKind,
        cfg: &FuzzRunConfig,
        binary: &str,
        corpus: &str,
        out: &str,
        rt: &dyn RuntimeAdapter,
        workspace: &Path,
        sandbox: &hf_core::runtime::SandboxOptions,
        cancel: &tokio_util::sync::CancellationToken,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<RunResult, ClassifiedError> {
        // A run with no explicit duration would otherwise get no self-limit
        // flag (`-max_total_time`/`-V`/`--run_time`) from the adapter and run
        // forever, only to be killed at the sandbox wall-clock cap -- which
        // keeps its coverage but is recorded as a failed run rather than a
        // finished campaign. Fill in a concrete default so the adapter bounds
        // the fuzzer and both layers agree: the fuzzer exits cleanly within the
        // sandbox window.
        let default_duration = std::time::Duration::from_secs(DEFAULT_RUN_SECS);
        let effective_cfg = if cfg.duration.is_some() {
            std::borrow::Cow::Borrowed(cfg)
        } else {
            let mut c = cfg.clone();
            c.duration = Some(default_duration);
            std::borrow::Cow::Owned(c)
        };
        let cfg = effective_cfg.as_ref();

        crate::managed_mutator::validate(engine, cfg, workspace, sandbox)?;
        let args = crate::registry::adapter_for(engine).build_run_args(cfg, binary, corpus, out)?;
        // The sandbox wall-clock timeout must exceed the fuzzer's own run time:
        // a libFuzzer `-max_total_time=N` campaign also spends time loading the
        // corpus and running ASan leak detection at exit, so without headroom
        // the container is killed as "command timed out" right at the finish.
        // The effective duration is always `Some` (filled just above when
        // absent), so the headroom is computed unconditionally from it; a
        // fallback to the bare default would drop the headroom and reintroduce
        // the kill-at-finish race this cap exists to prevent.
        let max_duration_secs = cfg
            .duration
            .unwrap_or(default_duration)
            .as_secs()
            .saturating_add(SANDBOX_TIMEOUT_HEADROOM_SECS);
        let env = run_env(engine, cfg)?;
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: cfg.max_mem_mb,
            max_cpus: cfg.max_cpus,
            max_duration_secs,
            env,
            ptrace: false,
        };

        // syz-manager reports absolute counters on its status lines, so it needs
        // dedicated parsing rather than the generic per-line event extraction
        // (which would miscount each `crashes N` token as a fresh finding).
        let is_syzkaller = engine == EngineKind::Syzkaller;
        let syz_crashes = std::sync::Mutex::new(crate::progress::SyzkallerCrashTally::default());
        let aggregate = std::sync::Mutex::new(ProgressAggregate::default());
        let saw_line = std::sync::atomic::AtomicBool::new(false);
        let saw_completion = std::sync::atomic::AtomicBool::new(false);
        let saw_go_failing_input = std::sync::atomic::AtomicBool::new(false);

        let on_line = |line: &str| {
            use std::sync::atomic::Ordering::Relaxed;

            saw_line.store(true, Relaxed);
            if engine == EngineKind::GoNative
                && line
                    .trim_start()
                    .starts_with(crate::go_native::FAILING_INPUT_LINE)
            {
                saw_go_failing_input.store(true, Relaxed);
            }
            if line_signals_completion(line) {
                saw_completion.store(true, Relaxed);
            }
            if !(engine == EngineKind::AflPlusPlus && crate::afl::is_test_case_chatter(line)) {
                on_progress(FuzzProgress::LogLine(line.to_owned()));
            }
            if is_syzkaller {
                // Structured syzkaller progress comes from status lines and
                // crash reports; emit coverage live and a crash event per
                // newly-seen crash.
                let Ok(mut tally) = syz_crashes.lock() else {
                    return;
                };
                let observed = tally.observe(line);
                let total = tally.total();
                drop(tally);
                if let Ok(mut aggregate) = aggregate.lock() {
                    aggregate
                        .observe_syzkaller(observed.status.map_or(0, |(cover, _)| cover), total);
                }
                if let Some((cover, _executed)) = observed.status {
                    on_progress(FuzzProgress::EdgesCovered(cover));
                }
                for _ in 0..observed.new_crashes {
                    on_progress(FuzzProgress::CrashesFound(1));
                }
                return;
            }
            for event in crate::progress::parse_progress_events(line) {
                if let Ok(mut aggregate) = aggregate.lock() {
                    aggregate.observe_event(&event);
                }
                on_progress(event);
            }
        };
        let result = rt
            .run_command_streaming_opts(&args, workspace, &limits, sandbox, cancel, &on_line)
            .await?;

        if !saw_line.load(std::sync::atomic::Ordering::Relaxed) {
            for line in result.stdout.lines().chain(result.stderr.lines()) {
                on_line(line);
            }
        }
        let aggregate = aggregate
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        // The runtime's typed terminal outcome is authoritative. A token can be
        // cancelled just after a process exits, and a forced stop has no useful
        // exit code, so inferring either state from those values is racy.
        //
        // A forced stop -- cancelled, or killed at the wall-clock cap -- is
        // truncated, not empty: every edge count and exec rate in `aggregate`
        // was parsed from the fuzzer's own stats lines long before the stop. Erroring here
        // would discard all of it (and, upstream, the run's corpus discoveries
        // and coverage curve with it), so both keep their partial progress and
        // report the termination that produced it. `progress(false)` withholds
        // the closing `Done`, which is what marks the run as not cleanly
        // completed; the service records a wall-clock kill as a failed run.
        match result.termination {
            termination @ (CommandTermination::Cancelled | CommandTermination::TimedOut) => {
                return Ok(RunResult {
                    progress: aggregate.progress(false),
                    termination,
                });
            }
            CommandTermination::Completed => {}
        }

        // libFuzzer exit codes: 0 = clean exit, 77 = crash/leak/OOM found
        // (the default -error_exitcode), 70 = timeout (the default
        // -timeout_exitcode). All three are valid fuzzing outcomes -- a crash,
        // OOM, or timeout is a finding to triage, not an engine failure, so they
        // must not be turned into an error (which would discard the run's
        // coverage). `saw_completion` stays as a fallback for an engine that
        // exits with some other code but printed an anchored terminal line
        // (see [`line_signals_completion`]).
        //
        // A Go test binary exits 1 for every failure, including one that has
        // nothing to do with a finding (a missing cache directory, a pattern
        // that matches no fuzz test). It is a valid fuzzing outcome only when
        // Go also reported the failing input it saved.
        let go_finding = engine == EngineKind::GoNative
            && result.exit_code == 1
            && saw_go_failing_input.load(std::sync::atomic::Ordering::Relaxed);
        let is_valid_outcome = result.exit_code == 0
            || result.exit_code == 70
            || result.exit_code == 77
            || go_finding
            || (!exit_code_means_killed_or_unstarted(result.exit_code)
                && saw_completion.load(std::sync::atomic::Ordering::Relaxed));
        if !is_valid_outcome {
            return Err(ClassifiedError::Engine(format!(
                "fuzz run exited {} : {}",
                result.exit_code,
                failure_reason(&result.stdout, &result.stderr)
            )));
        }
        let progress = aggregate.progress(true);
        on_progress(FuzzProgress::Done);
        Ok(RunResult {
            progress,
            termination: CommandTermination::Completed,
        })
    }
}

/// Whether an exit status says the process never ran or was killed: 125-127
/// are the container runtime's own failures (125 daemon error, 126 not
/// executable, 127 not found) and 128+n is death by signal n (137 is SIGKILL,
/// typically the cgroup OOM killer). A completion line printed earlier, for
/// instance by a sanitizer in a surviving fork-mode child, must not turn such
/// an exit into a finished run.
const fn exit_code_means_killed_or_unstarted(exit_code: i32) -> bool {
    exit_code >= 125
}

/// Longest failure reason carried in an engine error.
const MAX_FAILURE_REASON_CHARS: usize = 500;

/// Why a failed engine run stopped, for the error the operator reads.
///
/// libFuzzer and honggfuzz write diagnostics to stderr, so its head is used
/// when present. AFL++ prints its abort reason at the end of stdout and leaves
/// stderr empty, so otherwise the reason is the tail of stdout with terminal
/// color sequences removed.
fn failure_reason(stdout: &str, stderr: &str) -> String {
    if !stderr.trim().is_empty() {
        return stderr.chars().take(MAX_FAILURE_REASON_CHARS).collect();
    }
    let mut kept: Vec<String> = Vec::new();
    let mut budget = MAX_FAILURE_REASON_CHARS;
    for line in stdout.lines().rev() {
        let line = strip_terminal_colors(line);
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let cost = line.chars().count() + 1;
        if cost > budget {
            break;
        }
        budget -= cost;
        kept.push(line.to_owned());
    }
    kept.reverse();
    kept.join("\n")
}

/// Remove ANSI CSI sequences (`ESC [ ... final-byte`) from one line.
fn strip_terminal_colors(line: &str) -> String {
    let mut plain = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch != '\u{1b}' {
            plain.push(ch);
            continue;
        }
        if chars.next() == Some('[') {
            for code in chars.by_ref() {
                if ('@'..='~').contains(&code) {
                    break;
                }
            }
        }
    }
    plain
}

/// Whether one engine-stdout line is an anchored terminal completion marker.
///
/// The sandbox interleaves the target binary's own output with the engine's,
/// and target prose routinely contains "done", "summary", or "finished"
/// ("parsing input done", "summary of frames", AFL++'s "cycles done : N").
/// A bare substring over any of those words would validate a failed engine
/// exit as a finished campaign, so the completion signal is anchored to the
/// shapes engines actually print at the end of a bounded campaign:
///
/// - libFuzzer's `Done <N> runs in <T> seconds` line (and the bare `DONE`
///   sentinel a run closes with), and
/// - a sanitizer/UBSan report's closing `SUMMARY:` line, which starts the
///   line in full capitals, and
/// - libFuzzer's fork-mode parent closing line `INFO: exiting: <code> time:
///   <T>s`. With `-ignore_crashes=1` the parent fuzzes for the whole budget
///   and then exits with the last job's status (1 after an ignored crash).
///
/// The anchors are engine-specific shapes but need no engine parameter: no
/// other engine prints either form, and the sanitizer `SUMMARY:` can close a
/// finding under any driver.
fn line_signals_completion(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("SUMMARY:") {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("INFO: exiting: ") {
        let mut fields = rest.split_whitespace();
        let code = fields
            .next()
            .is_some_and(|code| code.parse::<i32>().is_ok());
        let time = fields.next() == Some("time:")
            && fields
                .next()
                .and_then(|value| value.strip_suffix('s'))
                .is_some_and(|secs| secs.parse::<u64>().is_ok());
        return code && time;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "done" {
        return true;
    }
    // `Done ` followed by a digit: libFuzzer's closing line. The digit guard
    // rejects prose like "done parsing" while keeping "Done 4096 runs ...".
    lower
        .strip_prefix("done ")
        .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
}
