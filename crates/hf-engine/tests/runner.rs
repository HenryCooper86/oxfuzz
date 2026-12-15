//! Tests for the `EngineRunner` that orchestrates build + run + progress.

use hf_core::engine::{EngineKind, FuzzProgress, FuzzRunConfig};
use hf_core::error::ClassifiedError;
use hf_core::runtime::{CommandResult, CommandTermination, ResourceLimits, RuntimeAdapter};
use hf_core::target::Sanitizer;
use hf_engine::runner::{EngineRunner, RunResult};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

/// A mock runtime that returns canned stdout for any command.
struct MockRuntime {
    exit_code: i32,
    stdout: String,
    termination: CommandTermination,
}

#[async_trait::async_trait]
impl RuntimeAdapter for MockRuntime {
    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        Ok(CommandResult {
            exit_code: self.exit_code,
            stdout: self.stdout.clone(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: self.termination,
        })
    }
    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }
    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }
}

fn run_config(engine: EngineKind, duration_secs: u64) -> FuzzRunConfig {
    FuzzRunConfig {
        harness_id: Uuid::new_v4(),
        engine,
        duration: Some(Duration::from_secs(duration_secs)),
        max_mem_mb: 2048,
        max_cpus: 1,
        seed_corpus: Some(PathBuf::from("/work/corpus")),
        sanitizer: Sanitizer::Address,
        env: Vec::new(),
        extra_args: Vec::new(),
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

/// Captures the resource limits the runner applied, so tests can assert the
/// sandbox environment a run receives.
struct LimitCapturingRuntime {
    limits: std::sync::Mutex<Option<ResourceLimits>>,
}

#[async_trait::async_trait]
impl RuntimeAdapter for LimitCapturingRuntime {
    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        *self.limits.lock().unwrap() = Some(limits.clone());
        Ok(CommandResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: CommandTermination::Completed,
        })
    }
    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }
    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }
}

/// libpng under honggfuzz: one decoded image allocated past the 2 GiB
/// sandbox before the sanitizer's periodic RSS check ran, and the kernel
/// killed honggfuzz with the run. An `ASan` run caps single allocations and RSS
/// below the sandbox. honggfuzz keeps a preset `ASAN_OPTIONS` instead of its
/// own defaults, so the preset carries those defaults verbatim (crash
/// detection depends on `abort_on_error=1` and the `handle_*=2` flags).
#[test]
fn honggfuzz_asan_runs_cap_memory_below_the_sandbox_and_keep_its_defaults() {
    let mut cfg = run_config(EngineKind::Honggfuzz, 10);
    cfg.max_mem_mb = 2048;
    let env = hf_engine::runner::run_env(EngineKind::Honggfuzz, &cfg).expect("env resolves");
    let options = env.get("ASAN_OPTIONS").expect("ASan options are set");
    for expected in [
        "allocator_may_return_null=1",
        "handle_segv=2",
        "handle_abort=2",
        "abort_on_error=1",
        "symbolize=1",
        "detect_leaks=0",
        "max_allocation_size_mb=1024",
        "soft_rss_limit_mb=1536",
    ] {
        assert!(
            options.split(':').any(|o| o == expected),
            "{expected} in {options}"
        );
    }

    // Each honggfuzz thread runs its own target process: the sandbox is
    // shared, so the caps are per process (two threads at 4 GiB were killed
    // with whole-sandbox caps).
    let mut threads = run_config(EngineKind::Honggfuzz, 10);
    threads.max_mem_mb = 4096;
    threads.max_cpus = 2;
    let env = hf_engine::runner::run_env(EngineKind::Honggfuzz, &threads).expect("env resolves");
    let options = env.get("ASAN_OPTIONS").expect("ASan options are set");
    assert!(options.contains(":soft_rss_limit_mb=1536:"), "{options}");
    assert!(
        options.ends_with(":max_allocation_size_mb=1024"),
        "{options}"
    );

    // An operator-provided ASAN_OPTIONS wins outright.
    cfg.env
        .push(("ASAN_OPTIONS".to_owned(), "detect_leaks=1".to_owned()));
    let env = hf_engine::runner::run_env(EngineKind::Honggfuzz, &cfg).expect("env resolves");
    assert_eq!(
        env.get("ASAN_OPTIONS").map(String::as_str),
        Some("detect_leaks=1")
    );

    // Other sanitizers and engines are left to their own defaults.
    let mut ubsan = run_config(EngineKind::Honggfuzz, 10);
    ubsan.sanitizer = Sanitizer::Undefined;
    let env = hf_engine::runner::run_env(EngineKind::Honggfuzz, &ubsan).expect("env resolves");
    assert!(!env.contains_key("ASAN_OPTIONS"), "{env:?}");
    let env = hf_engine::runner::run_env(
        EngineKind::AflPlusPlus,
        &run_config(EngineKind::AflPlusPlus, 10),
    )
    .expect("env resolves");
    assert!(!env.contains_key("ASAN_OPTIONS"), "{env:?}");
}

#[tokio::test]
async fn libfuzzer_fork_runs_disable_the_exit_time_leak_sanitizer() {
    let runtime = LimitCapturingRuntime {
        limits: std::sync::Mutex::new(None),
    };
    let mut cfg = run_config(EngineKind::LibFuzzer, 10);
    cfg.max_cpus = 4;
    EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &cfg,
            "/work/h",
            "/work/corpus",
            "/work/out",
            &runtime,
            Path::new("/work"),
        )
        .await
        .expect("fork run completes");
    let limits = runtime
        .limits
        .lock()
        .unwrap()
        .clone()
        .expect("captured limits");
    assert_eq!(
        limits.env.get("ASAN_OPTIONS").map(String::as_str),
        Some("detect_leaks=0"),
        "fork children run the exit-time LeakSanitizer and misreport the forked heap snapshot: {limits:?}"
    );

    // Single-process runs keep the environment untouched: leak findings are
    // real there and triage ingests leak artifacts.
    let runtime = LimitCapturingRuntime {
        limits: std::sync::Mutex::new(None),
    };
    let cfg = run_config(EngineKind::LibFuzzer, 10);
    EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &cfg,
            "/work/h",
            "/work/corpus",
            "/work/out",
            &runtime,
            Path::new("/work"),
        )
        .await
        .expect("single-process run completes");
    let limits = runtime
        .limits
        .lock()
        .unwrap()
        .clone()
        .expect("captured limits");
    assert!(!limits.env.contains_key("ASAN_OPTIONS"));

    // An operator-provided ASAN_OPTIONS wins outright.
    let runtime = LimitCapturingRuntime {
        limits: std::sync::Mutex::new(None),
    };
    let mut cfg = run_config(EngineKind::LibFuzzer, 10);
    cfg.max_cpus = 4;
    cfg.env
        .push(("ASAN_OPTIONS".to_owned(), "abort_on_error=1".to_owned()));
    EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &cfg,
            "/work/h",
            "/work/corpus",
            "/work/out",
            &runtime,
            Path::new("/work"),
        )
        .await
        .expect("fork run completes");
    let limits = runtime
        .limits
        .lock()
        .unwrap()
        .clone()
        .expect("captured limits");
    assert_eq!(
        limits.env.get("ASAN_OPTIONS").map(String::as_str),
        Some("abort_on_error=1")
    );
}

/// A `UBSan` build still aborts on a finding (the binary is compiled
/// `-fno-sanitize-recover=undefined`), but its default report carries no stack
/// frames, which the dedup signature feeds on. For the direct libFuzzer run the
/// runner adds `UBSAN_OPTIONS=print_stacktrace=1` unless the operator set
/// `UBSAN_OPTIONS` outright.
///
/// The runner must NEVER set `UBSAN_OPTIONS` for AFL++ or honggfuzz: both engines
/// auto-configure `abort_on_error` when they detect sanitizer instrumentation,
/// and a preset `UBSAN_OPTIONS` suppresses that, turning the `UBSan` `Die()` (exit
/// code 1, no signal) into a non-crash those signal-based engines never save.
/// Verified against the pinned sandbox image (AFL++ 4.09c, honggfuzz 2.6).
#[tokio::test]
async fn ubsan_runs_set_print_stacktrace_for_libfuzzer_only() {
    async fn captured_env(
        engine: EngineKind,
        cfg: &FuzzRunConfig,
    ) -> std::collections::HashMap<String, String> {
        let runtime = LimitCapturingRuntime {
            limits: std::sync::Mutex::new(None),
        };
        EngineRunner::new()
            .run(
                engine,
                cfg,
                "/work/h",
                "/work/corpus",
                "/work/out",
                &runtime,
                Path::new("/work"),
            )
            .await
            .expect("run completes");
        let limits = runtime
            .limits
            .lock()
            .unwrap()
            .clone()
            .expect("captured limits");
        limits.env
    }

    let mut cfg = run_config(EngineKind::LibFuzzer, 10);
    cfg.sanitizer = Sanitizer::Undefined;
    let env = captured_env(EngineKind::LibFuzzer, &cfg).await;
    assert_eq!(
        env.get("UBSAN_OPTIONS").map(String::as_str),
        Some("print_stacktrace=1"),
        "UBSan reports need frames for the dedup signature: {env:?}"
    );

    // An operator-provided UBSAN_OPTIONS wins outright (the runner does not
    // merge sanitizer options it cannot interpret).
    let mut cfg = run_config(EngineKind::LibFuzzer, 10);
    cfg.sanitizer = Sanitizer::Undefined;
    cfg.env
        .push(("UBSAN_OPTIONS".to_owned(), "abort_on_error=1".to_owned()));
    let env = captured_env(EngineKind::LibFuzzer, &cfg).await;
    assert_eq!(
        env.get("UBSAN_OPTIONS").map(String::as_str),
        Some("abort_on_error=1")
    );

    // AFL++ and honggfuzz auto-configure their sanitizer environment; a preset
    // UBSAN_OPTIONS would suppress it and silently drop UBSan findings.
    for engine in [EngineKind::AflPlusPlus, EngineKind::Honggfuzz] {
        let mut cfg = run_config(engine, 10);
        cfg.sanitizer = Sanitizer::Undefined;
        let env = captured_env(engine, &cfg).await;
        assert!(
            !env.contains_key("UBSAN_OPTIONS"),
            "{engine:?} owns its sanitizer environment: {env:?}"
        );
    }

    // An ASan build gets no UBSan environment.
    let cfg = run_config(EngineKind::LibFuzzer, 10);
    let env = captured_env(EngineKind::LibFuzzer, &cfg).await;
    assert!(!env.contains_key("UBSAN_OPTIONS"));
}

/// `cfg.env` is copied into the sandbox environment by the runner. AFL++
/// session resume is the runner's own env knob: `FuzzRunConfig.resume` injects
/// `AFL_AUTORESUME=1` so afl-fuzz continues a copied-forward output tree, and
/// a hand-set `AFL_AUTORESUME` in `cfg.env` is a second source of resume truth
/// and rejected.
/// Without `halt_on_error=1` a `TSan` report does not stop the process, and
/// the artifact libFuzzer later writes is not the racing input (verified in
/// sandbox image 0.2.2: the artifact was the empty input).
#[test]
fn tsan_runs_halt_on_the_first_report() {
    let mut cfg = run_config(EngineKind::LibFuzzer, 10);
    cfg.sanitizer = Sanitizer::Thread;
    let env = hf_engine::runner::run_env(EngineKind::LibFuzzer, &cfg).expect("env resolves");
    assert_eq!(
        env.get("TSAN_OPTIONS").map(String::as_str),
        Some("halt_on_error=1")
    );

    // An operator-provided TSAN_OPTIONS wins outright.
    cfg.env
        .push(("TSAN_OPTIONS".to_owned(), "history_size=7".to_owned()));
    let env = hf_engine::runner::run_env(EngineKind::LibFuzzer, &cfg).expect("env resolves");
    assert_eq!(
        env.get("TSAN_OPTIONS").map(String::as_str),
        Some("history_size=7")
    );

    // honggfuzz records a crash by signal, so its TSan runs also abort.
    let mut cfg = run_config(EngineKind::Honggfuzz, 10);
    cfg.sanitizer = Sanitizer::Thread;
    let env = hf_engine::runner::run_env(EngineKind::Honggfuzz, &cfg).expect("env resolves");
    assert_eq!(
        env.get("TSAN_OPTIONS").map(String::as_str),
        Some("halt_on_error=1:abort_on_error=1")
    );

    // Other sanitizers get no TSan environment.
    let cfg = run_config(EngineKind::LibFuzzer, 10);
    let env = hf_engine::runner::run_env(EngineKind::LibFuzzer, &cfg).expect("env resolves");
    assert!(!env.contains_key("TSAN_OPTIONS"), "{env:?}");
}

#[tokio::test]
async fn afl_resume_injects_autoresume_and_rejects_a_hand_set_one() {
    async fn captured_env(
        cfg: &FuzzRunConfig,
    ) -> Result<std::collections::HashMap<String, String>, ClassifiedError> {
        let runtime = LimitCapturingRuntime {
            limits: std::sync::Mutex::new(None),
        };
        EngineRunner::new()
            .run(
                EngineKind::AflPlusPlus,
                cfg,
                "/work/h",
                "/work/corpus",
                "/work/out",
                &runtime,
                Path::new("/work"),
            )
            .await?;
        let env = runtime
            .limits
            .lock()
            .unwrap()
            .clone()
            .expect("captured limits")
            .env;
        Ok(env)
    }

    let resumed = captured_env(&FuzzRunConfig {
        resume: true,
        ..run_config(EngineKind::AflPlusPlus, 10)
    })
    .await
    .expect("a resume run completes");
    assert_eq!(
        resumed.get("AFL_AUTORESUME").map(String::as_str),
        Some("1"),
        "resume must set AFL_AUTORESUME=1: {resumed:?}"
    );

    let cold = captured_env(&run_config(EngineKind::AflPlusPlus, 10))
        .await
        .expect("a cold run completes");
    assert!(
        !cold.contains_key("AFL_AUTORESUME"),
        "a cold run must not enable resume: {cold:?}"
    );

    for resume in [false, true] {
        let mut cfg = run_config(EngineKind::AflPlusPlus, 10);
        cfg.resume = resume;
        cfg.env.push(("AFL_AUTORESUME".to_owned(), "1".to_owned()));
        let error = captured_env(&cfg)
            .await
            .expect_err("a hand-set AFL_AUTORESUME is a second resume source");
        assert!(
            error.to_string().contains("AFL_AUTORESUME"),
            "the error must name the smuggled variable: {error}"
        );
    }

    // The knob belongs to AFL++; other engines never see it.
    let libfuzzer = {
        let runtime = LimitCapturingRuntime {
            limits: std::sync::Mutex::new(None),
        };
        EngineRunner::new()
            .run(
                EngineKind::LibFuzzer,
                &run_config(EngineKind::LibFuzzer, 10),
                "/work/h",
                "/work/corpus",
                "/work/out",
                &runtime,
                Path::new("/work"),
            )
            .await
            .expect("libfuzzer run completes");
        let env = runtime
            .limits
            .lock()
            .unwrap()
            .clone()
            .expect("captured limits")
            .env;
        env
    };
    assert!(!libfuzzer.contains_key("AFL_AUTORESUME"));
}

/// AFL++ discards a seed that crashes the target and, when every seed
/// crashes, aborts without saving anything, so the crash is lost. The run
/// environment keeps crashing seeds as findings; other engines report a
/// crashing input on their own and never see the variable.
#[test]
fn afl_runs_keep_crashing_seeds_as_crashes() {
    let afl = hf_engine::runner::run_env(
        EngineKind::AflPlusPlus,
        &run_config(EngineKind::AflPlusPlus, 10),
    )
    .unwrap();
    assert_eq!(
        afl.get("AFL_CRASHING_SEEDS_AS_NEW_CRASH")
            .map(String::as_str),
        Some("1"),
        "{afl:?}"
    );

    // An operator's explicit value is theirs to keep.
    let mut cfg = run_config(EngineKind::AflPlusPlus, 10);
    cfg.env
        .push(("AFL_CRASHING_SEEDS_AS_NEW_CRASH".to_owned(), "0".to_owned()));
    let explicit = hf_engine::runner::run_env(EngineKind::AflPlusPlus, &cfg).unwrap();
    assert_eq!(
        explicit
            .get("AFL_CRASHING_SEEDS_AS_NEW_CRASH")
            .map(String::as_str),
        Some("0")
    );

    for engine in [EngineKind::LibFuzzer, EngineKind::Honggfuzz] {
        let env = hf_engine::runner::run_env(engine, &run_config(engine, 10)).unwrap();
        assert!(
            !env.contains_key("AFL_CRASHING_SEEDS_AS_NEW_CRASH"),
            "{engine:?}: {env:?}"
        );
    }
}

/// AFL++ 4.09c rewrites `fuzzer_stats` only at startup and at exit unless
/// `AFL_FUZZER_STATS_UPDATE_INTERVAL` is set (verified in the pinned sandbox
/// image: without it, every mid-run read of a 20 s run saw the startup
/// snapshot). The live run tiles are driven from that file, so AFL++ runs
/// refresh it every second; an operator's explicit value is kept.
#[test]
fn afl_runs_refresh_fuzzer_stats_every_second() {
    let afl = hf_engine::runner::run_env(
        EngineKind::AflPlusPlus,
        &run_config(EngineKind::AflPlusPlus, 10),
    )
    .unwrap();
    assert_eq!(
        afl.get("AFL_FUZZER_STATS_UPDATE_INTERVAL")
            .map(String::as_str),
        Some("1"),
        "{afl:?}"
    );

    let mut cfg = run_config(EngineKind::AflPlusPlus, 10);
    cfg.env.push((
        "AFL_FUZZER_STATS_UPDATE_INTERVAL".to_owned(),
        "5".to_owned(),
    ));
    let explicit = hf_engine::runner::run_env(EngineKind::AflPlusPlus, &cfg).unwrap();
    assert_eq!(
        explicit
            .get("AFL_FUZZER_STATS_UPDATE_INTERVAL")
            .map(String::as_str),
        Some("5")
    );

    let libfuzzer = hf_engine::runner::run_env(
        EngineKind::LibFuzzer,
        &run_config(EngineKind::LibFuzzer, 10),
    )
    .unwrap();
    assert!(!libfuzzer.contains_key("AFL_FUZZER_STATS_UPDATE_INTERVAL"));
}

/// afl-fuzz refuses to start when the kernel's `core_pattern` begins with a
/// pipe, with a fatal error that names the setting. A container shares the
/// host kernel's setting and cannot change it, and a WSL 2 kernel and common
/// Linux distributions pipe core dumps by default (seen on a Windows Server
/// 2025 host on 2026-11-22, where no AFL++ session started). AFL++ runs
/// therefore carry the documented override; an operator's explicit value is
/// kept.
#[test]
fn afl_runs_start_on_a_host_that_pipes_core_dumps() {
    let afl = hf_engine::runner::run_env(
        EngineKind::AflPlusPlus,
        &run_config(EngineKind::AflPlusPlus, 10),
    )
    .unwrap();
    assert_eq!(
        afl.get("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES")
            .map(String::as_str),
        Some("1"),
        "{afl:?}"
    );

    let mut cfg = run_config(EngineKind::AflPlusPlus, 10);
    cfg.env.push((
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES".to_owned(),
        "0".to_owned(),
    ));
    let explicit = hf_engine::runner::run_env(EngineKind::AflPlusPlus, &cfg).unwrap();
    assert_eq!(
        explicit
            .get("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES")
            .map(String::as_str),
        Some("0")
    );

    let libfuzzer = hf_engine::runner::run_env(
        EngineKind::LibFuzzer,
        &run_config(EngineKind::LibFuzzer, 10),
    )
    .unwrap();
    assert!(!libfuzzer.contains_key("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES"));
}

#[tokio::test]
async fn runner_libfuzzer_parses_progress_and_coverage() {
    let rt = MockRuntime {
        exit_code: 0,
        stdout: "INFO: 512 edges covered.\n#256: 3000 execs/sec\nINFO: 1024 edges covered.\nDONE\n"
            .to_owned(),
        termination: CommandTermination::Completed,
    };
    let runner = EngineRunner::new();
    let result = runner
        .run(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .expect("run should succeed");
    let RunResult {
        progress,
        termination,
    } = result;
    assert_eq!(termination, CommandTermination::Completed);
    assert!(!progress.is_empty(), "should have progress events");
    assert!(
        progress
            .iter()
            .any(|e| matches!(e, hf_core::engine::FuzzProgress::Done)),
        "should have Done event"
    );
    assert!(
        progress
            .iter()
            .any(|e| matches!(e, hf_core::engine::FuzzProgress::EdgesCovered(1024))),
        "should report the max edge count: {progress:?}"
    );
    assert!(progress.iter().any(|event| {
        matches!(event, hf_core::engine::FuzzProgress::ExecsPerSec(value) if (*value - 3000.0).abs() < f64::EPSILON)
    }));
}

#[tokio::test]
async fn runner_retains_late_metrics_after_log_capture_is_truncated() {
    let mut stdout = "noise line\n".repeat(220_000);
    stdout.push_str(
        "#999 cov: 4096 ft: 10 corp: 1/1b exec/s: 777\nAddressSanitizer: crash-abc\nDONE\n",
    );
    let rt = MockRuntime {
        exit_code: 77,
        stdout,
        termination: CommandTermination::Completed,
    };

    let result = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .unwrap();

    assert!(result
        .progress
        .iter()
        .any(|e| matches!(e, hf_core::engine::FuzzProgress::EdgesCovered(4096))));
    assert!(result.progress.iter().any(|event| {
        matches!(event, hf_core::engine::FuzzProgress::ExecsPerSec(value) if (*value - 777.0).abs() < f64::EPSILON)
    }));
    assert!(result
        .progress
        .iter()
        .any(|event| matches!(event, hf_core::engine::FuzzProgress::CrashesFound(1))));
}

#[tokio::test]
async fn cancelled_run_returns_ok_instead_of_erroring() {
    use tokio_util::sync::CancellationToken;

    // A non-zero exit with no DONE/SUMMARY normally fails the run.
    let rt = MockRuntime {
        exit_code: 1,
        stdout: String::new(),
        termination: CommandTermination::Completed,
    };
    let runner = EngineRunner::new();

    // Without cancellation, that exit is treated as a failure.
    let token = CancellationToken::new();
    let failed = runner
        .run_streaming(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
            &token,
            &|_| {},
        )
        .await;
    assert!(
        failed.is_err(),
        "a bad exit should error when not cancelled"
    );

    // When the run was cancelled, the same outcome is accepted: cancellation is
    // a user action, not an engine failure.
    let token = CancellationToken::new();
    token.cancel();
    let cancelled = runner
        .run_streaming(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
            &token,
            &|_| {},
        )
        .await;
    assert!(cancelled.is_ok(), "a cancelled run should not error");
}

/// Without its UI, AFL++ prints one line per queue entry it starts on --
/// hundreds per second. They carry no progress the stats events lack, and
/// forwarding each one floods the live log every presentation layer renders.
#[tokio::test]
async fn afl_per_test_case_lines_are_not_forwarded_to_the_live_log() {
    let rt = MockRuntime {
        exit_code: 0,
        stdout: "[+] All set and ready to roll!\n\u{1b}[1;94m[*] \u{1b}[0mFuzzing test case #53 (64 total, 0 crashes saved, state: started :-), mode=explore, perf_score=459, exec_us=3, hits=0, map=9, ascii=0, run_time=0:00:00:46)...\u{1b}[0m\n[*] Fuzzing test case #54 (64 total, 0 crashes saved)...\n[+] We're done here. Have a nice day!\n".to_owned(),
        termination: CommandTermination::Completed,
    };
    let lines = std::sync::Mutex::new(Vec::new());
    let result = EngineRunner::new()
        .run_streaming(
            EngineKind::AflPlusPlus,
            &run_config(EngineKind::AflPlusPlus, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
            &tokio_util::sync::CancellationToken::new(),
            &|event| {
                if let FuzzProgress::LogLine(line) = event {
                    lines.lock().unwrap().push(line);
                }
            },
        )
        .await;
    assert!(result.is_ok(), "{:?}", result.err());
    let lines = lines.into_inner().unwrap();
    assert_eq!(
        lines,
        vec![
            "[+] All set and ready to roll!".to_owned(),
            "[+] We're done here. Have a nice day!".to_owned(),
        ]
    );
}

#[tokio::test]
async fn runner_afl_parses_progress() {
    let rt = MockRuntime {
        exit_code: 0,
        stdout: "execs : 1000\ncov: 500\nDONE\n".to_owned(),
        termination: CommandTermination::Completed,
    };
    let runner = EngineRunner::new();
    let result = runner
        .run(
            EngineKind::AflPlusPlus,
            &run_config(EngineKind::AflPlusPlus, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .expect("run should succeed");
    assert!(result
        .progress
        .iter()
        .any(|e| matches!(e, hf_core::engine::FuzzProgress::EdgesCovered(500))));
}

#[tokio::test]
async fn runner_accepts_libfuzzer_timeout_exit_without_a_summary_line() {
    // libFuzzer's default -timeout_exitcode is 70. A timed-out unit is a
    // finding to triage, not an engine failure, and the process may exit 70
    // without printing a "summary" line, so exit 70 must be a valid outcome on
    // its own (not only rescued by the fragile summary-substring fallback).
    let rt = MockRuntime {
        exit_code: 70,
        // Output carries progress but none of done/summary/finished, so the
        // saw_completion fallback is not what rescues this run.
        stdout: "#4096 cov: 120 ft: 300 exec/s: 900 rss: 90Mb\n".to_owned(),
        termination: CommandTermination::Completed,
    };
    let result = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .expect("a libFuzzer timeout (exit 70) is a valid outcome, not an engine error");
    assert!(
        result
            .progress
            .iter()
            .any(|e| matches!(e, hf_core::engine::FuzzProgress::EdgesCovered(120))),
        "coverage must be preserved: {:?}",
        result.progress
    );
}

#[tokio::test]
async fn a_go_failure_is_a_finding_only_when_go_saved_the_failing_input() {
    // A Go test binary exits 1 for a fuzz failure and for every setup error.
    let run = |stdout: &str| {
        let rt = MockRuntime {
            exit_code: 1,
            stdout: stdout.to_owned(),
            termination: CommandTermination::Completed,
        };
        async move {
            EngineRunner::new()
                .run(
                    EngineKind::GoNative,
                    &run_config(EngineKind::GoNative, 60),
                    "/work/runs/r/input/harness",
                    "/work/runs/r/corpus",
                    "/work/runs/r/out",
                    &rt,
                    &PathBuf::from("/work"),
                )
                .await
        }
    };
    let finding = run("\
fuzz: elapsed: 1s, execs: 75889 (140728/sec), new interesting: 3 (total: 4)
--- FAIL: FuzzParse (0.54s)
        testing.go:1927: panic: runtime error: index out of range [235] with length 21
    Failing input written to testdata/fuzz/FuzzParse/4f85edf10c3c3e2c
FAIL
")
    .await
    .expect("a saved failing input is a finding, not an engine error");
    assert!(
        finding.progress.iter().any(
            |e| matches!(e, hf_core::engine::FuzzProgress::ExecsPerSec(rate) if *rate > 140_000.0)
        ),
        "the run keeps its measured rate: {:?}",
        finding.progress
    );
    let setup = run("testing: -test.fuzzcachedir must be set if -test.fuzz is set\nFAIL\n").await;
    assert!(
        setup.is_err(),
        "a setup failure must not be recorded as a finished run"
    );
    let no_test = run("testing: warning: no fuzz tests to fuzz\nFAIL\n").await;
    assert!(no_test.is_err());
}

#[test]
fn go_runs_stay_offline_on_the_pinned_toolchain() {
    let env =
        hf_engine::runner::run_env(EngineKind::GoNative, &run_config(EngineKind::GoNative, 60))
            .unwrap();
    assert_eq!(env.get("GOPROXY").map(String::as_str), Some("off"));
    assert_eq!(env.get("GOSUMDB").map(String::as_str), Some("off"));
    assert_eq!(env.get("GOTOOLCHAIN").map(String::as_str), Some("local"));
    let other = hf_engine::runner::run_env(
        EngineKind::LibFuzzer,
        &run_config(EngineKind::LibFuzzer, 60),
    )
    .unwrap();
    assert!(!other.contains_key("GOPROXY"));
}

#[tokio::test]
async fn runner_rejects_target_noise_lines_on_a_failed_exit() {
    // The sandbox interleaves the target binary's own stdout with the
    // engine's. A harness that prints "done", "summary", or "finished" (or
    // AFL++ status text like "cycles done") must not flip the completion
    // fallback and record a failed engine exit as a finished campaign.
    let rt = MockRuntime {
        exit_code: 1,
        stdout: "\
parsing input done
summary of frames so far: 12
finished first pass
cycles done : 4
"
        .to_owned(),
        termination: CommandTermination::Completed,
    };
    let cfg = run_config(EngineKind::LibFuzzer, 60);
    let workspace = PathBuf::from("/work");
    let outcome = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &cfg,
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &workspace,
        )
        .await;
    assert!(
        outcome.is_err(),
        "target-printed done/summary/finished noise must not validate exit 1"
    );
}

#[tokio::test]
async fn runner_accepts_a_libfuzzer_done_line_on_an_unlisted_exit() {
    // libFuzzer ends a bounded campaign with `Done <N> runs in <T> seconds`.
    // An exit code outside the enumerated set is still a completed campaign
    // when that anchored terminal line was printed.
    let rt = MockRuntime {
        exit_code: 1,
        stdout: "#4096 pulse cov: 120 exec/s: 900\nDone 4096 runs in 60 seconds\n".to_owned(),
        termination: CommandTermination::Completed,
    };
    let cfg = run_config(EngineKind::LibFuzzer, 60);
    let result = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &cfg,
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .expect("an anchored libFuzzer Done line completes the campaign");
    assert!(result
        .progress
        .iter()
        .any(|e| matches!(e, FuzzProgress::Done)));
}

#[tokio::test]
async fn runner_accepts_a_libfuzzer_fork_parent_exit_line_on_an_unlisted_exit() {
    // In fork mode with `-ignore_crashes=1` the parent fuzzes for the whole
    // budget and then exits with the last job's status (1 after an ignored
    // ASan crash), closing with `INFO: exiting: <code> time: <T>s`. That is a
    // finished campaign, not an engine failure that discards its coverage.
    let rt = MockRuntime {
        exit_code: 1,
        stdout: "#26503612: cov: 216 ft: 395 corp: 80 exec/s: 0 oom/timeout/crash: 0/0/2454 \
                 time: 180s job: 2455 dft_time: 0\n\
                 INFO: fuzzed for 180 seconds, wrapping up soon\n\
                 INFO: exiting: 1 time: 180s\n"
            .to_owned(),
        termination: CommandTermination::Completed,
    };
    let mut cfg = run_config(EngineKind::LibFuzzer, 180);
    cfg.max_cpus = 2;
    let result = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &cfg,
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .expect("the fork parent's closing line completes the campaign");
    assert!(result
        .progress
        .iter()
        .any(|e| matches!(e, FuzzProgress::Done)));
}

#[tokio::test]
async fn runner_rejects_exiting_prose_without_the_fork_parent_shape() {
    // Target output such as "INFO: exiting: shutting down" is not the
    // parent's closing line; exit 1 stays an engine failure.
    let rt = MockRuntime {
        exit_code: 1,
        stdout: "INFO: exiting: shutting down the parser\nexiting: 1 time: 3s\n".to_owned(),
        termination: CommandTermination::Completed,
    };
    let cfg = run_config(EngineKind::LibFuzzer, 60);
    let outcome = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &cfg,
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await;
    assert!(
        outcome.is_err(),
        "unanchored exiting prose must not validate exit 1"
    );
}

#[tokio::test]
async fn runner_accepts_a_sanitizer_summary_line_on_an_unlisted_exit() {
    // A sanitizer report ends with a line starting `SUMMARY:`; the prose
    // word "summary" inside target output is not that line.
    let rt = MockRuntime {
        exit_code: 1,
        stdout: "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n\
                  SUMMARY: AddressSanitizer: heap-buffer-overflow\n"
            .to_owned(),
        termination: CommandTermination::Completed,
    };
    let cfg = run_config(EngineKind::LibFuzzer, 60);
    let result = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &cfg,
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .expect("an anchored sanitizer SUMMARY: line completes the campaign");
    assert!(result
        .progress
        .iter()
        .any(|e| matches!(e, FuzzProgress::Done)));
}

#[tokio::test]
async fn a_killed_or_unstarted_exit_is_never_a_clean_completion() {
    // A sanitizer line echoed by a surviving fork-mode child must not turn a
    // container kill (137), a launch failure (125-127) or a fatal signal
    // (128+n) into a finished run.
    for code in [125, 126, 127, 134, 137, 139] {
        let rt = MockRuntime {
            exit_code: code,
            stdout: "SUMMARY: AddressSanitizer: heap-buffer-overflow\n".to_owned(),
            termination: CommandTermination::Completed,
        };
        let result = EngineRunner::new()
            .run(
                EngineKind::LibFuzzer,
                &run_config(EngineKind::LibFuzzer, 60),
                "/work/fuzz_bin",
                "/work/corpus",
                "/work/out",
                &rt,
                &PathBuf::from("/work"),
            )
            .await;
        assert!(result.is_err(), "exit {code} must fail the run");
    }
}

#[tokio::test]
async fn runner_returns_error_on_nonzero_exit() {
    let rt = MockRuntime {
        exit_code: 1,
        stdout: String::new(),
        termination: CommandTermination::Completed,
    };
    let runner = EngineRunner::new();
    let result = runner
        .run(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await;
    assert!(result.is_err(), "should fail on non-zero exit");
}

/// AFL++ reports why it aborted on stdout, not stderr. The error must carry
/// that reason; an empty message leaves the operator with nothing to act on.
#[tokio::test]
async fn a_failed_exit_reports_the_engine_reason_printed_on_stdout() {
    let rt = MockRuntime {
        exit_code: 1,
        stdout: "afl-fuzz++4.09c\n[*] Attempting dry run\n\n[-] PROGRAM ABORT : No usable test cases in '/work/corpus'\n         Location : read_testcases(), src/afl-fuzz-init.c:1234\n".to_owned(),
        termination: CommandTermination::Completed,
    };
    let result = EngineRunner::new()
        .run(
            EngineKind::AflPlusPlus,
            &run_config(EngineKind::AflPlusPlus, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await;
    let Err(error) = result else {
        panic!("a nonzero exit without a completion line is an engine failure");
    };
    let error = error.to_string();
    assert!(error.contains("fuzz run exited 1"), "{error}");
    assert!(
        error.contains("PROGRAM ABORT : No usable test cases"),
        "{error}"
    );
}

/// A run killed at the sandbox wall-clock cap keeps the coverage it measured.
///
/// The edge counts and exec rates come from the fuzzer's own stats lines and
/// were parsed long before the cap fired, so discarding them loses real
/// evidence. Cancellation already keeps its partial progress; a wall-clock kill
/// holds the same kind of evidence and is treated the same way here. The run is
/// still not a clean completion -- `termination` says so, and no closing `Done`
/// is emitted -- which is what the service records the run as failed on.
#[tokio::test]
async fn runner_keeps_the_coverage_of_a_run_the_sandbox_timed_out() {
    let rt = MockRuntime {
        exit_code: 0,
        stdout: "cov: 100\nDONE\n".to_owned(),
        termination: CommandTermination::TimedOut,
    };

    let result = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .expect("a wall-clock kill retains the run's measured evidence");

    assert_eq!(result.termination, CommandTermination::TimedOut);
    assert!(
        result
            .progress
            .iter()
            .any(|event| matches!(event, FuzzProgress::EdgesCovered(100))),
        "the parsed edge count must survive the kill: {:?}",
        result.progress
    );
    assert!(
        !result
            .progress
            .iter()
            .any(|event| matches!(event, FuzzProgress::Done)),
        "a timed-out run is not a clean completion: {:?}",
        result.progress
    );
}

#[tokio::test]
async fn runner_preserves_runtime_cancellation_without_a_token_race() {
    let rt = MockRuntime {
        exit_code: -1,
        stdout: "cov: 100\n".to_owned(),
        termination: CommandTermination::Cancelled,
    };

    let result = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .expect("runtime cancellation is retained as a terminal result");

    assert_eq!(result.termination, CommandTermination::Cancelled);
}

#[tokio::test]
async fn runner_forwards_the_read_only_execution_profile() {
    use std::sync::atomic::{AtomicBool, Ordering};

    struct OptionsRuntime {
        saw_read_only: AtomicBool,
    }

    #[async_trait::async_trait]
    impl RuntimeAdapter for OptionsRuntime {
        async fn run_command(
            &self,
            _cmd: &[String],
            cwd: &Path,
            _limits: &ResourceLimits,
        ) -> Result<CommandResult, ClassifiedError> {
            Ok(CommandResult {
                exit_code: 0,
                stdout: "cov: 1\nDONE\n".to_owned(),
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: CommandTermination::Completed,
            })
        }

        async fn run_command_streaming_opts(
            &self,
            _cmd: &[String],
            cwd: &Path,
            _limits: &ResourceLimits,
            opts: &hf_core::runtime::SandboxOptions,
            _cancel: &tokio_util::sync::CancellationToken,
            _on_line: &hf_core::runtime::LineSink<'_>,
        ) -> Result<CommandResult, ClassifiedError> {
            self.saw_read_only
                .store(opts.workspace_read_only, Ordering::SeqCst);
            self.run_command(&[], cwd, &ResourceLimits::default()).await
        }

        async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
            Ok(())
        }

        async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
            Ok(String::new())
        }
    }

    let runtime = OptionsRuntime {
        saw_read_only: AtomicBool::new(false),
    };
    let sandbox = hf_core::runtime::SandboxOptions {
        workspace_read_only: true,
        ..hf_core::runtime::SandboxOptions::default()
    };
    let cancel = tokio_util::sync::CancellationToken::new();
    EngineRunner::new()
        .run_streaming_opts(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/bin",
            "/work/corpus",
            "/work/runs/id/out",
            &runtime,
            &PathBuf::from("/work"),
            &sandbox,
            &cancel,
            &|_| {},
        )
        .await
        .unwrap();

    assert!(runtime.saw_read_only.load(Ordering::SeqCst));
}

#[test]
fn the_run_file_limit_admits_each_engines_shared_memory_file() {
    use hf_engine::runner::run_file_size_limit_bytes;
    assert_eq!(
        run_file_size_limit_bytes(EngineKind::LibFuzzer),
        64 * 1024 * 1024
    );
    assert_eq!(
        run_file_size_limit_bytes(EngineKind::Honggfuzz),
        hf_engine::honggfuzz::SHARED_MEMORY_BYTES
    );
    // Go's fuzz coordinator truncates a 100 MiB shared-memory file per
    // worker; the default 64 MiB limit fails the run before its first input.
    assert!(run_file_size_limit_bytes(EngineKind::GoNative) >= 100 * 1024 * 1024);
}

/// libFuzzer keeps no statistics file, so the run's execution total comes
/// only from its status lines; the run result must keep it (a fork-mode
/// campaign showed "Total executions: Unknown").
#[tokio::test]
async fn a_libfuzzer_run_result_keeps_the_cumulative_execution_total() {
    let rt = MockRuntime {
        exit_code: 0,
        stdout: "#1204512: cov: 411 ft: 900 corp: 70 exec/s: 459957 oom/timeout/crash: 0/0/12 time: 2s job: 3 dft_time: 0\n\
                 #26503612: cov: 436 ft: 1200 corp: 80 exec/s: 384333 oom/timeout/crash: 0/0/461 time: 57s job: 461 dft_time: 0\n\
                 INFO: exiting: 0 time: 60s\n"
            .to_owned(),
        termination: CommandTermination::Completed,
    };
    let result = EngineRunner::new()
        .run(
            EngineKind::LibFuzzer,
            &run_config(EngineKind::LibFuzzer, 60),
            "/work/fuzz_bin",
            "/work/corpus",
            "/work/out",
            &rt,
            &PathBuf::from("/work"),
        )
        .await
        .unwrap();
    let totals: Vec<u64> = result
        .progress
        .iter()
        .filter_map(|event| match event {
            FuzzProgress::Stats(stats) => stats.execs_total,
            _ => None,
        })
        .collect();
    assert_eq!(totals, vec![26_503_612], "{:?}", result.progress);
}
