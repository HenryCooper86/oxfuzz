//! Tests for engine run-argument construction.

use hf_core::engine::{EngineKind, FuzzRunConfig};
use hf_core::target::Sanitizer;
use std::path::PathBuf;
use std::time::Duration;
use uuid::Uuid;

fn cfg(engine: EngineKind, duration_secs: u64) -> FuzzRunConfig {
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

/// A run that crashes before libFuzzer's first pulse line reports no execution
/// total unless it prints its final counters (`stat::number_of_executed_units`),
/// which it does on exit and from its crash handler.
#[test]
fn libfuzzer_prints_final_stats_so_short_runs_report_their_executions() {
    let args = hf_engine::libfuzzer::build_run_args(
        &cfg(EngineKind::LibFuzzer, 60),
        "/work/fuzz_bin",
        "/work/corpus",
        "/work/out",
    )
    .unwrap();
    let corpus = args
        .iter()
        .position(|a| a == "/work/corpus")
        .expect("corpus");
    let stats = args
        .iter()
        .position(|a| a == "-print_final_stats=1")
        .expect("-print_final_stats=1");
    assert!(
        stats < corpus,
        "a flag, before the corpus argument: {args:?}"
    );
}

#[test]
fn libfuzzer_enables_value_profile_comparison_feedback() {
    let c = cfg(EngineKind::LibFuzzer, 3600);
    let args =
        hf_engine::libfuzzer::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    let joined = args.join(" ");
    assert!(
        joined.contains("-use_value_profile=1"),
        "libFuzzer must enable value-profile comparison feedback: {joined}"
    );
    // Overridable: a caller's extra_args wins (libFuzzer takes the last one).
    let off = FuzzRunConfig {
        extra_args: vec!["-use_value_profile=0".to_owned()],
        ..cfg(EngineKind::LibFuzzer, 3600)
    };
    let off_args =
        hf_engine::libfuzzer::build_run_args(&off, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    let default_at = off_args.iter().position(|a| a == "-use_value_profile=1");
    let override_at = off_args.iter().position(|a| a == "-use_value_profile=0");
    assert!(
        matches!((default_at, override_at), (Some(d), Some(o)) if d < o),
        "an override must appear after the default so it wins: {off_args:?}"
    );
}

#[test]
fn libfuzzer_args_have_max_total_time() {
    let c = cfg(EngineKind::LibFuzzer, 3600);
    let args =
        hf_engine::libfuzzer::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    let joined = args.join(" ");
    assert!(
        joined.contains("-max_total_time=3600"),
        "libFuzzer must set -max_total_time: {joined}"
    );
    assert!(
        joined.contains("/work/corpus"),
        "libFuzzer must include corpus dir: {joined}"
    );
    assert!(
        joined.contains("/work/fuzz_bin"),
        "libFuzzer must include the binary: {joined}"
    );
}

#[test]
fn afl_args_have_input_and_output_dirs() {
    let c = cfg(EngineKind::AflPlusPlus, 3600);
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    let joined = args.join(" ");
    assert!(
        joined.contains("-i") && joined.contains("/work/corpus"),
        "AFL++ must set -i corpus: {joined}"
    );
    assert!(
        joined.contains("-o") && joined.contains("/work/out"),
        "AFL++ must set -o out: {joined}"
    );
    assert!(
        joined.contains("-V") && joined.contains("3600"),
        "AFL++ must set -V duration: {joined}"
    );
    assert!(
        joined.contains("/work/fuzz_bin"),
        "AFL++ must include the binary: {joined}"
    );
    assert_eq!(
        args.iter()
            .skip_while(|arg| arg.as_str() != "--")
            .skip(1)
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["/work/fuzz_bin", "@@"],
        "AFL++ must use the generated harness's file-input contract"
    );
}

#[test]
fn afl_input_delivery_is_identical_across_lifecycle_builders() {
    use hf_engine::afl::{build_reproduction_args, build_target_args, AflInput};

    let fuzz_target = build_target_args("/work/fuzz_bin", AflInput::FuzzerFile);
    let replay_target =
        build_target_args("/work/fuzz_bin", AflInput::ConcreteFile("/work/crash-1"));
    assert_eq!(fuzz_target, ["/work/fuzz_bin", "@@"]);
    assert_eq!(
        replay_target,
        build_reproduction_args("/work/fuzz_bin", "/work/crash-1")
    );

    // afl-cmin distills a corpus, so it fuzzes from a file placeholder like
    // afl-fuzz/afl-tmin, never a concrete input path.
    let cmin = hf_engine::cmin::build_cmin_args(
        "/work/corpus",
        "/work/out",
        Duration::from_millis(1000),
        1,
        "/work/fuzz_bin",
        hf_engine::afl::AflDelivery::File,
    );
    let cmin_separator = cmin.iter().position(|arg| arg == "--").unwrap();
    assert_eq!(&cmin[cmin_separator + 1..], fuzz_target);

    // The `afl-tmin` minimizer command is built by `hf_crash::minimize::
    // build_minimize_args` (the single source), tested in hf-crash.
}

#[test]
fn afl_cmin_argv_matches_the_pinned_afl_cmin_interface() {
    // afl-cmin as shipped by the sandbox image (Ubuntu afl++ 4.09c-1ubuntu3,
    // /usr/bin/afl-cmin): `afl-cmin [options] -- /path/to/target_app [...]`.
    let args = hf_engine::cmin::build_cmin_args(
        "/work/runs/x/corpus",
        "/work/runs/x/out",
        Duration::from_millis(1000),
        1,
        "/work/runs/x/input/harness",
        hf_engine::afl::AflDelivery::File,
    );
    assert_eq!(
        args.iter().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "afl-cmin",
            "-i",
            "/work/runs/x/corpus",
            "-o",
            "/work/runs/x/out",
            "-m",
            "none",
            "-t",
            "1000",
            "--",
            "/work/runs/x/input/harness",
            "@@",
        ],
        "the single-CPU argv must be byte-identical"
    );
}

#[test]
fn afl_cmin_threads_the_configured_input_timeout_in_exact_milliseconds() {
    let args = hf_engine::cmin::build_cmin_args(
        "/work/corpus",
        "/work/out",
        Duration::from_millis(250),
        1,
        "/work/fuzz_bin",
        hf_engine::afl::AflDelivery::File,
    );
    let flag = args.iter().position(|arg| arg == "-t").expect("-t flag");
    assert_eq!(
        args.get(flag + 1).map(String::as_str),
        Some("250"),
        "afl-cmin takes the exact millisecond budget like afl-fuzz -t: {args:?}"
    );
}

#[test]
fn afl_cmin_disables_the_memory_limit_for_sanitizer_builds() {
    // Promoted harnesses are sanitizer builds (ASan by default); a megabyte
    // cap kills the shadow-memory reservation. `-m none` is explicit rather
    // than inherited from the script's own default.
    let args = hf_engine::cmin::build_cmin_args(
        "/work/corpus",
        "/work/out",
        Duration::from_millis(1000),
        1,
        "/work/fuzz_bin",
        hf_engine::afl::AflDelivery::File,
    );
    let flag = args.iter().position(|arg| arg == "-m").expect("-m flag");
    assert_eq!(args.get(flag + 1).map(String::as_str), Some("none"));
}

#[test]
fn afl_cmin_parallelizes_only_above_one_cpu() {
    // afl-cmin 4.09c rejects `-T 1` ("must be between 1 and nproc" reads
    // strictly greater than one), so a one-CPU allocation keeps the sequential
    // default path and a larger one fans out showmap workers.
    let sequential = hf_engine::cmin::build_cmin_args(
        "/work/corpus",
        "/work/out",
        Duration::from_millis(1000),
        1,
        "/work/fuzz_bin",
        hf_engine::afl::AflDelivery::File,
    );
    assert!(
        !sequential.iter().any(|arg| arg == "-T"),
        "one CPU must not emit -T: {sequential:?}"
    );
    let parallel = hf_engine::cmin::build_cmin_args(
        "/work/corpus",
        "/work/out",
        Duration::from_millis(1000),
        3,
        "/work/fuzz_bin",
        hf_engine::afl::AflDelivery::File,
    );
    let flag = parallel
        .iter()
        .position(|arg| arg == "-T")
        .expect("-T flag");
    assert_eq!(parallel.get(flag + 1).map(String::as_str), Some("3"));
    let separator = parallel.iter().position(|arg| arg == "--").expect("--");
    assert!(flag < separator, "-T belongs before the target argv");
}

#[test]
fn afl_single_cpu_keeps_the_single_instance_argv() {
    let c = cfg(EngineKind::AflPlusPlus, 3600);
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    assert_eq!(
        args.iter().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "afl-fuzz",
            "-i",
            "/work/corpus",
            "-o",
            "/work/out",
            "-V",
            "3600",
            "--",
            "/work/fuzz_bin",
            "@@",
        ],
        "one CPU must keep the single-instance argv byte-identical"
    );
}

#[test]
fn afl_multi_cpu_orchestrates_primary_and_secondaries() {
    let mut c = cfg(EngineKind::AflPlusPlus, 300);
    c.max_cpus = 3;
    c.seed = Some(42);
    c.extra_args = vec!["-x".to_owned(), "/work/fuzzer.dict".to_owned()];
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();

    assert_eq!(args.first().map(String::as_str), Some("bash"));
    assert_eq!(args.get(1).map(String::as_str), Some("-c"));
    let script = args.get(2).expect("coordinator script").as_str();

    // One primary, N-1 secondaries, all sharing one output tree. Every
    // instance reads the same staged corpus. (A run opted into `resume`
    // instead continues a copied-forward tree under AFL_AUTORESUME; the argv
    // is identical either way -- see afl_resume_keeps_the_argv_identical_to_a_cold_start.)
    assert_eq!(script.matches("-M main").count(), 1, "{script}");
    assert_eq!(script.matches("-S s1").count(), 1, "{script}");
    assert_eq!(script.matches("-S s2").count(), 1, "{script}");
    assert_eq!(script.matches("-i '/work/corpus'").count(), 3, "{script}");
    // Only the primary pins the recorded RNG seed.
    assert_eq!(script.matches("-s 42").count(), 1, "{script}");
    // Every instance carries the time budget, the dictionary, and the
    // generated harness's file-input contract.
    assert_eq!(script.matches("-V 300").count(), 3, "{script}");
    assert_eq!(
        script.matches("'-x' '/work/fuzzer.dict'").count(),
        3,
        "{script}"
    );
    assert_eq!(
        script.matches("-- '/work/fuzz_bin' @@").count(),
        3,
        "{script}"
    );
    // A cooperative Stop must reach every instance so AFL can flush
    // fuzzer_stats, the wrapper must log each worker's exit, and it must
    // exit with the primary's status.
    assert!(
        script.contains("trap 'kill -TERM $(jobs -p) 2>/dev/null' TERM INT"),
        "coordinator must forward TERM/INT: {script}"
    );
    assert!(
        script.contains("afl-worker $job exited $?"),
        "coordinator must surface worker exit statuses: {script}"
    );
    assert!(
        script.contains("wait \"$primary\"") && script.contains("exit \"$status\""),
        "coordinator must propagate the primary exit status: {script}"
    );
}

#[test]
fn honggfuzz_args_have_run_time() {
    let c = cfg(EngineKind::Honggfuzz, 3600);
    let args =
        hf_engine::honggfuzz::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    let joined = args.join(" ");
    assert!(
        joined.contains("--run_time=3600"),
        "honggfuzz must set --run_time: {joined}"
    );
    assert!(
        joined.contains("/work/fuzz_bin"),
        "honggfuzz must include the binary: {joined}"
    );
    assert!(
        joined.contains("--input") && joined.contains("/work/corpus"),
        "honggfuzz must set --input corpus: {joined}"
    );
    // Crashes and the report must be directed into the run's `out` dir, or
    // triage (which only scans `out`) never finds honggfuzz crashes.
    let crashdir = args
        .iter()
        .position(|a| a == "--crashdir")
        .expect("--crashdir");
    assert_eq!(
        args.get(crashdir + 1).map(String::as_str),
        Some("/work/out")
    );
    let workspace = args
        .iter()
        .position(|a| a == "--workspace")
        .expect("--workspace");
    assert_eq!(
        args.get(workspace + 1).map(String::as_str),
        Some("/dev/shm")
    );
    let report = args.iter().position(|a| a == "--report").expect("--report");
    assert_eq!(
        args.get(report + 1).map(String::as_str),
        Some("/work/out/HONGGFUZZ.REPORT.TXT")
    );
    let stats = args
        .iter()
        .position(|a| a == "--statsfile")
        .expect("--statsfile");
    assert_eq!(args[stats + 1], "/work/out/honggfuzz.stats");
}

/// honggfuzz names a saved crash by PC unless it believes ASLR is off. The
/// sandbox's default seccomp profile denies `personality(ADDR_NO_RANDOMIZE)`,
/// so ASLR stays on and every crash of one bug got a new PC and a new file
/// (2972 files of one stack in a 60 s run). `--linux_keep_aslr` states the
/// truth, and honggfuzz then names a crash by its stack hash.
#[test]
fn honggfuzz_keeps_aslr_so_crashes_deduplicate_by_stack() {
    let args = hf_engine::honggfuzz::build_run_args(
        &cfg(EngineKind::Honggfuzz, 10),
        "/work/fuzz_bin",
        "/work/corpus",
        "/work/out",
    )
    .unwrap();
    let separator = args.iter().position(|a| a == "--").expect("--");
    let keep = args
        .iter()
        .position(|a| a == "--linux_keep_aslr")
        .expect("--linux_keep_aslr");
    assert!(
        keep < separator,
        "the flag belongs to honggfuzz, not the target"
    );
}

#[test]
fn honggfuzz_caps_target_memory_below_the_sandbox_limit() {
    // libpng under honggfuzz: a decoded image grew past the 2 GiB sandbox,
    // the kernel killed honggfuzz itself (exit 137), and the run's coverage
    // was discarded. `--rlimit_rss` also sets the sanitizer's soft RSS limit,
    // so allocations fail inside the target before the sandbox is exhausted.
    let mut run = cfg(EngineKind::Honggfuzz, 10);
    run.max_mem_mb = 2048;
    let args =
        hf_engine::honggfuzz::build_run_args(&run, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    let separator = args.iter().position(|a| a == "--").expect("--");
    let at = args
        .iter()
        .position(|a| a == "--rlimit_rss")
        .expect("--rlimit_rss");
    assert!(at < separator);
    assert_eq!(args[at + 1], "1536");

    // Per target process: two threads split the sandbox.
    run.max_mem_mb = 4096;
    run.max_cpus = 2;
    let args =
        hf_engine::honggfuzz::build_run_args(&run, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    let at = args
        .iter()
        .position(|a| a == "--rlimit_rss")
        .expect("--rlimit_rss");
    assert_eq!(args[at + 1], "1536");
}

#[test]
fn honggfuzz_workers_follow_the_resolved_cpu_limit() {
    for cpus in [1, 2] {
        let mut c = cfg(EngineKind::Honggfuzz, 10);
        c.max_cpus = cpus;
        let args =
            hf_engine::honggfuzz::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
                .unwrap();
        let threads = args
            .iter()
            .position(|arg| arg == "--threads")
            .expect("--threads");
        assert_eq!(args.get(threads + 1), Some(&cpus.to_string()));
    }
}

/// `cfg.env` reaches the fuzzer through the sandbox environment, never through
/// the argument list.
///
/// Both `build_run_args` callers -- `hf_engine::runner` and the harness smoke
/// step -- copy the same map into `ResourceLimits.env`, which the Docker
/// adapter renders as `--env=K=V` on every sandboxed command. An `env K=V`
/// wrapper in the argument list would be a second home for one meaning
/// (Engineering Protocol 2.18), and it would displace the fuzzer program from argv[0].
///
/// The surviving home is covered by `hf-runtime`'s `docker_args` tests, which
/// assert the `--env=` rendering and the defaults-plus-overrides overlay.
#[test]
fn engine_args_leave_the_environment_to_the_sandbox() {
    let pair = ("ASAN_OPTIONS".to_owned(), "abort_on_error=1".to_owned());

    let mut libfuzzer = cfg(EngineKind::LibFuzzer, 60);
    libfuzzer.env.push(pair.clone());
    let mut afl = cfg(EngineKind::AflPlusPlus, 60);
    afl.env.push(pair.clone());
    let mut honggfuzz = cfg(EngineKind::Honggfuzz, 60);
    honggfuzz.env.push(pair);

    for (label, args, program) in [
        (
            "libfuzzer",
            hf_engine::libfuzzer::build_run_args(
                &libfuzzer,
                "/work/fuzz_bin",
                "/work/corpus",
                "/work/out",
            )
            .unwrap(),
            "/work/fuzz_bin",
        ),
        (
            "afl",
            hf_engine::afl::build_run_args(&afl, "/work/fuzz_bin", "/work/corpus", "/work/out")
                .unwrap(),
            "afl-fuzz",
        ),
        (
            "honggfuzz",
            hf_engine::honggfuzz::build_run_args(
                &honggfuzz,
                "/work/fuzz_bin",
                "/work/corpus",
                "/work/out",
            )
            .unwrap(),
            "honggfuzz",
        ),
    ] {
        assert_eq!(
            args.first().map(String::as_str),
            Some(program),
            "{label} must keep its program at argv[0], not an env wrapper: {args:?}"
        );
        assert!(
            !args.iter().any(|arg| arg == "env"),
            "{label} must not wrap the command in `env`: {args:?}"
        );
        assert!(
            !args.iter().any(|arg| arg.contains("ASAN_OPTIONS")),
            "{label} must not carry the environment in its argument list: {args:?}"
        );
    }
}

#[test]
fn libfuzzer_fork_follows_the_resolved_cpu_allocation() {
    // One CPU keeps the historical single-process argv: fork mode is a
    // different execution model even at N=1 (parent-coordinated children,
    // crash-resistant continuation), so the default allocation must not
    // opt a run into it.
    let single = cfg(EngineKind::LibFuzzer, 3600);
    let args = hf_engine::libfuzzer::build_run_args(
        &single,
        "/work/fuzz_bin",
        "/work/corpus",
        "/work/out",
    )
    .unwrap();
    assert!(
        !args.iter().any(|arg| arg.starts_with("-fork=")),
        "one CPU must keep the single-process argv: {args:?}"
    );
    assert!(
        !args.iter().any(|arg| arg == "-detect_leaks=0"),
        "single-process runs keep leak detection on: {args:?}"
    );
    assert!(
        !args.iter().any(|arg| arg.starts_with("-ignore_crashes")),
        "a single-process run stops at its first crash: {args:?}"
    );

    // An allocation above one becomes libFuzzer's own multi-process mode.
    let mut parallel = cfg(EngineKind::LibFuzzer, 3600);
    parallel.max_cpus = 4;
    let args = hf_engine::libfuzzer::build_run_args(
        &parallel,
        "/work/fuzz_bin",
        "/work/corpus",
        "/work/out",
    )
    .unwrap();
    assert!(
        args.contains(&"-fork=4".to_owned()),
        "a 4-CPU allocation must run libFuzzer fork mode: {args:?}"
    );
    assert!(
        args.contains(&"-detect_leaks=0".to_owned()),
        "fork children misreport the forked heap snapshot as leaked; leak detection must be off in fork mode: {args:?}"
    );
    // Fork mode exists for crash-resistant continuation, but libFuzzer's
    // parent stops every job at the first child crash unless told to ignore
    // it; without the flag a campaign ends at its first finding.
    assert!(
        args.contains(&"-ignore_crashes=1".to_owned()),
        "fork mode must continue after a child crash: {args:?}"
    );

    // Overridable: a caller's extra_args wins (libFuzzer takes the last one).
    parallel.extra_args.push("-fork=2".to_owned());
    let overridden = hf_engine::libfuzzer::build_run_args(
        &parallel,
        "/work/fuzz_bin",
        "/work/corpus",
        "/work/out",
    )
    .unwrap();
    let default_at = overridden.iter().position(|a| a == "-fork=4");
    let override_at = overridden.iter().position(|a| a == "-fork=2");
    assert!(
        matches!((default_at, override_at), (Some(d), Some(o)) if d < o),
        "an override must appear after the default so it wins: {overridden:?}"
    );
}

#[test]
fn extra_args_are_appended() {
    let mut c = cfg(EngineKind::LibFuzzer, 60);
    c.extra_args.push("-dict=/work/json.dict".to_owned());
    let args =
        hf_engine::libfuzzer::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    let joined = args.join(" ");
    assert!(
        joined.contains("-dict=/work/json.dict"),
        "extra_args must be appended: {joined}"
    );
}

#[test]
fn libfuzzer_maps_input_timeout_to_seconds_rounding_up() {
    let mut c = cfg(EngineKind::LibFuzzer, 60);
    c.input_timeout = Some(Duration::from_millis(1500));
    let args =
        hf_engine::libfuzzer::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    assert!(
        args.contains(&"-timeout=2".to_owned()),
        "1500ms must round up to whole seconds: {args:?}"
    );

    // A sub-second budget becomes one second, never zero: libFuzzer reads
    // `-timeout=0` as "no timeout".
    c.input_timeout = Some(Duration::from_millis(1));
    let args =
        hf_engine::libfuzzer::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    assert!(
        args.contains(&"-timeout=1".to_owned()),
        "a sub-second budget must not round down to 0: {args:?}"
    );
}

#[test]
fn afl_maps_input_timeout_to_exact_milliseconds() {
    let mut c = cfg(EngineKind::AflPlusPlus, 60);
    c.input_timeout = Some(Duration::from_millis(250));
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    let flag = args.iter().position(|a| a == "-t").expect("-t flag");
    assert_eq!(
        args.get(flag + 1).map(String::as_str),
        Some("250"),
        "AFL++ takes the exact millisecond budget: {args:?}"
    );

    // The multi-instance coordinator must hand every instance the same budget.
    c.max_cpus = 3;
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    let script = args.get(2).expect("coordinator script").as_str();
    assert_eq!(
        script.matches("-t 250").count(),
        3,
        "every afl-fuzz instance carries the per-input timeout: {script}"
    );
}

#[test]
fn honggfuzz_maps_input_timeout_to_seconds_rounding_up() {
    // honggfuzz 2.6 (pinned in docker/sandbox/Dockerfile) takes the per-input
    // timeout as `--timeout`/`-t` in whole seconds (cmdline.c: `case 't':
    // hfuzz->timing.tmOut = atol(optarg)`; help text "Timeout in seconds").
    let mut c = cfg(EngineKind::Honggfuzz, 60);
    c.input_timeout = Some(Duration::from_millis(1500));
    let args =
        hf_engine::honggfuzz::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    assert!(
        args.contains(&"--timeout=2".to_owned()),
        "1500ms must round up to whole seconds: {args:?}"
    );
}

#[test]
fn absent_input_timeout_emits_no_engine_flag() {
    for engine in [
        EngineKind::LibFuzzer,
        EngineKind::AflPlusPlus,
        EngineKind::Honggfuzz,
    ] {
        let c = cfg(engine, 60);
        let args = hf_engine::adapter_for(engine)
            .build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
        let joined = args.join(" ");
        assert!(
            !joined.contains("-timeout=")
                && !joined.contains("--timeout=")
                && !args.iter().any(|a| a == "-t"),
            "{engine:?} without an explicit timeout must keep the engine default: {joined}"
        );
    }
}

#[test]
fn explicit_input_timeout_wins_over_extra_args() {
    // extra_args is the escape hatch when no timeout is configured; an
    // explicit one must not be silently overridden by it. All three engines
    // apply the last occurrence of a repeated flag, so the explicit flag is
    // emitted after extra_args.
    let mut libfuzzer = cfg(EngineKind::LibFuzzer, 60);
    libfuzzer.input_timeout = Some(Duration::from_millis(3000));
    libfuzzer.extra_args.push("-timeout=9".to_owned());
    let args = hf_engine::libfuzzer::build_run_args(
        &libfuzzer,
        "/work/fuzz_bin",
        "/work/corpus",
        "/work/out",
    )
    .unwrap();
    let explicit = args.iter().rposition(|a| a == "-timeout=3").unwrap();
    let hatch = args.iter().position(|a| a == "-timeout=9").unwrap();
    assert!(
        hatch < explicit,
        "the explicit timeout must follow extra_args so it wins: {args:?}"
    );

    let mut afl = cfg(EngineKind::AflPlusPlus, 60);
    afl.input_timeout = Some(Duration::from_millis(3000));
    afl.extra_args.extend(["-t".to_owned(), "9".to_owned()]);
    let args = hf_engine::afl::build_run_args(&afl, "/work/fuzz_bin", "/work/corpus", "/work/out")
        .unwrap();
    let explicit = args.iter().rposition(|a| a == "-t").unwrap();
    let hatch = args.iter().position(|a| a == "-t").unwrap();
    assert!(
        hatch < explicit && args.get(explicit + 1).map(String::as_str) == Some("3000"),
        "the explicit timeout must follow extra_args so it wins: {args:?}"
    );

    let mut honggfuzz = cfg(EngineKind::Honggfuzz, 60);
    honggfuzz.input_timeout = Some(Duration::from_millis(3000));
    honggfuzz.extra_args.push("--timeout=9".to_owned());
    let args = hf_engine::honggfuzz::build_run_args(
        &honggfuzz,
        "/work/fuzz_bin",
        "/work/corpus",
        "/work/out",
    )
    .unwrap();
    let explicit = args.iter().rposition(|a| a == "--timeout=3").unwrap();
    let hatch = args.iter().position(|a| a == "--timeout=9").unwrap();
    assert!(
        hatch < explicit,
        "the explicit timeout must follow extra_args so it wins: {args:?}"
    );
}

#[test]
fn libfuzzer_seed_follows_extra_args_so_the_recorded_seed_wins() {
    // `FuzzRunConfig.seed` is the recorded reproducibility contract; a
    // hand-passed `-seed=` in the escape hatch must not silently override it.
    // libFuzzer applies the last occurrence of a repeated flag, so the
    // recorded seed is emitted after `extra_args`.
    // 2^63+1. libFuzzer keeps the low 32 bits of `-seed` (it prints `Seed: 1`
    // for this value), and Jazzer refuses anything wider, so the argv carries
    // those bits; the full value stays recorded in the run config.
    let wide = 9_223_372_036_854_775_809_u64;
    let mut c = cfg(EngineKind::LibFuzzer, 60);
    c.seed = Some(wide);
    c.extra_args.push("-seed=9".to_owned());
    let args =
        hf_engine::libfuzzer::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    let recorded = args.iter().rposition(|a| a == "-seed=1").unwrap();
    let hatch = args.iter().position(|a| a == "-seed=9").unwrap();
    assert!(
        hatch < recorded,
        "the recorded seed must follow extra_args so it wins: {args:?}"
    );
}

#[test]
fn afl_rejects_a_hand_passed_seed_flag_in_extra_args() {
    // `-s` is owned by the typed `FuzzRunConfig.seed` (what the run records
    // and what replay re-executes). A hand-passed one is rejected in both
    // seed states and in the multi-cpu coordinator shape, where it would
    // otherwise re-seed the deliberately seedless secondaries.
    for extra_args in [
        vec!["-s".to_owned(), "9".to_owned()],
        vec!["-s9".to_owned()],
        vec![
            "-x".to_owned(),
            "/work/d.dict".to_owned(),
            "-s".to_owned(),
            "9".to_owned(),
        ],
    ] {
        for seed in [None, Some(9_u64)] {
            let mut c = cfg(EngineKind::AflPlusPlus, 60);
            c.seed = seed;
            c.extra_args = extra_args.clone();
            let error =
                hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
                    .expect_err("a hand-passed AFL++ -s must be rejected");
            assert!(
                error.to_string().contains("seed"),
                "the error must name the owned seed path: {error}"
            );
        }
    }

    let mut parallel = cfg(EngineKind::AflPlusPlus, 60);
    parallel.max_cpus = 3;
    parallel.seed = Some(42);
    parallel.extra_args = vec!["-s".to_owned(), "9".to_owned()];
    assert!(
        hf_engine::afl::build_run_args(&parallel, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .is_err(),
        "the coordinator shape rejects a hand-passed -s too"
    );
}

#[test]
fn engine_seed_knobs_map_the_recorded_seed_honestly() {
    // AFL++'s fixed-seed knob is `-s <seed>` on the single-instance argv (the
    // multi-cpu coordinator test covers its primary-only placement).
    let wide = 9_223_372_036_854_775_809_u64; // 2^63+1: every bit must survive
    let mut afl = cfg(EngineKind::AflPlusPlus, 60);
    afl.seed = Some(wide);
    let args = hf_engine::afl::build_run_args(&afl, "/work/fuzz_bin", "/work/corpus", "/work/out")
        .unwrap();
    let flag = args.iter().position(|arg| arg == "-s").expect("-s flag");
    assert_eq!(
        args.get(flag + 1),
        Some(&wide.to_string()),
        "afl-fuzz must receive the recorded seed verbatim: {args:?}"
    );

    // honggfuzz has no user-specified RNG seed (its RNG is seeded from
    // arc4random//dev/urandom). The adapter records the seed in the run
    // config but MUST NOT invent a flag the engine does not have.
    let mut honggfuzz = cfg(EngineKind::Honggfuzz, 60);
    honggfuzz.seed = Some(wide);
    let args = hf_engine::honggfuzz::build_run_args(
        &honggfuzz,
        "/work/fuzz_bin",
        "/work/corpus",
        "/work/out",
    )
    .unwrap();
    assert!(
        !args.iter().any(|arg| arg.contains("seed")),
        "no invented seed flag may reach honggfuzz: {args:?}"
    );
}

#[test]
fn syzkaller_ignores_input_timeout() {
    // syz-manager has no per-input timeout knob in its manager config; the
    // adapter must not fabricate one.
    let mut c = cfg(EngineKind::Syzkaller, 60);
    c.input_timeout = Some(Duration::from_millis(500));
    let with =
        hf_engine::syzkaller::build_run_args(&c, "/work/manager.cfg", "/work/corpus", "/work/out")
            .unwrap();
    c.input_timeout = None;
    let without =
        hf_engine::syzkaller::build_run_args(&c, "/work/manager.cfg", "/work/corpus", "/work/out")
            .unwrap();
    assert_eq!(
        with, without,
        "syzkaller argv must not invent a timeout flag"
    );
}

#[test]
fn go_native_drives_the_compiled_test_binary_with_fixed_flags() {
    let mut c = cfg(EngineKind::GoNative, 300);
    c.max_cpus = 4;
    let args = hf_engine::go_native::build_run_args(
        &c,
        "/work/runs/r/input/harness",
        "/work/runs/r/corpus",
        "/work/runs/r/out",
    )
    .unwrap();
    assert_eq!(
        args.iter().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "/work/runs/r/input/harness",
            "-test.run=^Fuzz",
            "-test.fuzz=^Fuzz",
            // Go keeps its own encoded corpus; the run corpus stays flat.
            "-test.fuzzcachedir=/work/runs/r/out/go-fuzz-cache",
            "-test.fuzzminimizetime=0",
            "-test.parallel=4",
            "-test.fuzztime=300s",
        ],
        "{args:?}"
    );
}

/// A binary built with a project's own test files can hold several fuzz
/// tests; Go refuses `-test.fuzz` when the pattern matches more than one, and
/// `-test.run=^Fuzz` would run the seeds of every one of them.
#[test]
fn go_native_selects_the_recorded_fuzz_test_by_its_exact_name() {
    let mut c = cfg(EngineKind::GoNative, 60);
    c.fuzz_test = Some("FuzzReverse".to_owned());
    let args = hf_engine::go_native::build_run_args(&c, "/work/h", "/work/c", "/work/o").unwrap();
    assert_eq!(
        &args[1..3],
        ["-test.run=^FuzzReverse$", "-test.fuzz=^FuzzReverse$"],
        "{args:?}"
    );
    // The name becomes a pattern: anything but a plain test name is refused.
    for forged in ["FuzzA|FuzzB", "Reverse", "FuzzA$ -test.v", "Fuzzy"] {
        c.fuzz_test = Some(forged.to_owned());
        let error = hf_engine::go_native::build_run_args(&c, "/work/h", "/work/c", "/work/o")
            .expect_err("a name that is not a fuzz test name must be refused");
        assert!(
            error.to_string().contains("not a Go fuzz test name"),
            "{error}"
        );
    }
}

#[test]
fn go_native_always_bounds_workers_and_zero_duration_omits_fuzztime() {
    let c = cfg(EngineKind::GoNative, 0);
    let args =
        hf_engine::go_native::build_run_args(&c, "/work/h", "/work/corpus", "/work/out").unwrap();
    assert_eq!(
        args.iter().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "/work/h",
            "-test.run=^Fuzz",
            "-test.fuzz=^Fuzz",
            "-test.fuzzcachedir=/work/out/go-fuzz-cache",
            "-test.fuzzminimizetime=0",
            "-test.parallel=1",
        ],
        "the sandbox wall-clock cap bounds an unbounded run: {args:?}"
    );
}

#[test]
fn go_native_refuses_extra_arguments_that_restate_its_own_flags() {
    // A second -test.fuzz or cache directory would change what is fuzzed or
    // where its inputs go without the run record saying so.
    for owned in [
        "-test.fuzz=^FuzzOther$",
        "--test.fuzzcachedir=/tmp/x",
        "-test.fuzzminimizetime=60s",
        "-test.parallel=64",
    ] {
        let mut c = cfg(EngineKind::GoNative, 60);
        c.extra_args = vec![owned.to_owned()];
        let error = hf_engine::go_native::build_run_args(&c, "/work/h", "/work/c", "/work/o")
            .expect_err("an owned flag must be refused");
        assert!(error.to_string().contains("sets -test."), "{error}");
    }
    let mut c = cfg(EngineKind::GoNative, 60);
    c.extra_args = vec!["-test.v".to_owned()];
    let args = hf_engine::go_native::build_run_args(&c, "/work/h", "/work/c", "/work/o").unwrap();
    assert_eq!(args.last().map(String::as_str), Some("-test.v"));
}

#[test]
fn go_native_replays_one_saved_input_without_fuzzing() {
    let args = hf_engine::go_native::build_replay_args("/work/h", "FuzzParse", "4f85edf10c3c3e2c");
    assert_eq!(
        args,
        [
            "/work/h",
            "-test.run=^FuzzParse$/^4f85edf10c3c3e2c$",
            "-test.v"
        ]
    );
    assert!(!args.iter().any(|argument| argument.contains("-test.fuzz")));
}

#[test]
fn afl_resume_keeps_the_argv_identical_to_a_cold_start() {
    // Resume is environment-driven: the runner injects AFL_AUTORESUME=1 for a
    // run whose config opted in and whose service staging copied a prior
    // session tree forward. The argv must not change between cold start and
    // resume, in either the single-instance or the coordinator form.
    let mut c = cfg(EngineKind::AflPlusPlus, 300);
    let cold =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    c.resume = true;
    let resumed =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    assert_eq!(cold, resumed, "single-instance argv must not change");

    c.max_cpus = 3;
    let resumed =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    c.resume = false;
    let cold =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    assert_eq!(cold, resumed, "coordinator argv must not change");
}

#[test]
fn afl_rejects_a_hand_passed_resume_in_extra_args() {
    // `-i -` (either token form) is AFL++'s in-place resume. The typed
    // `FuzzRunConfig.resume` is the only source of resume truth, so a
    // hand-passed resume is rejected in both states: without `resume` it would
    // be a hidden resume, and with it the flag would duplicate the adapter's
    // own `-i` (afl-fuzz refuses multiple `-i` options).
    for extra_args in [
        vec!["-i".to_owned(), "-".to_owned()],
        vec!["-i-".to_owned()],
        vec![
            "-x".to_owned(),
            "/work/d.dict".to_owned(),
            "-i".to_owned(),
            "-".to_owned(),
        ],
    ] {
        for resume in [false, true] {
            let mut c = cfg(EngineKind::AflPlusPlus, 60);
            c.resume = resume;
            c.extra_args = extra_args.clone();
            let error =
                hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
                    .expect_err("a hand-passed AFL++ resume must be rejected");
            assert!(
                error.to_string().contains("resume"),
                "the error must name the owned resume path: {error}"
            );
        }
    }
}

#[test]
fn afl_resume_accepts_unrelated_extra_args() {
    let mut c = cfg(EngineKind::AflPlusPlus, 60);
    c.resume = true;
    c.extra_args = vec!["-x".to_owned(), "/work/fuzzer.dict".to_owned()];
    let args = hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
        .expect("a resume run keeps ordinary extra args");
    let joined = args.join(" ");
    assert!(
        joined.contains("-i") && joined.contains("/work/corpus"),
        "{joined}"
    );
}

#[test]
fn afl_cmplog_points_the_single_instance_at_the_companion_binary() {
    // The CmpLog companion path is derived from the staged main binary by the
    // one shared suffix rule; the service stages the companion there.
    let mut c = cfg(EngineKind::AflPlusPlus, 300);
    c.cmplog = true;
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    let flag = args.iter().position(|arg| arg == "-c").expect("-c flag");
    assert_eq!(
        args.get(flag + 1).map(String::as_str),
        Some("/work/fuzz_bin.cmplog"),
        "-c names the CmpLog companion of the staged binary: {args:?}"
    );
    let separator = args.iter().position(|arg| arg == "--").expect("--");
    assert!(
        flag < separator,
        "-c belongs before the target argv: {args:?}"
    );
    // extra_args stays overridable for other flags, but `-c` follows them so
    // the typed config wins under afl-fuzz's last-occurrence-wins parsing.
    assert_eq!(
        args.iter()
            .skip(separator + 1)
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["/work/fuzz_bin", "@@"],
        "the file-input contract is unchanged: {args:?}"
    );
}

#[test]
fn afl_cmplog_runs_on_secondaries_only_in_parallel_mode() {
    // AFL++ 4.09c (docs/fuzzing_in_depth.md 3c): the -M primary fuzzes the
    // plain build; CmpLog/redqueen belongs to -S secondaries.
    let mut c = cfg(EngineKind::AflPlusPlus, 300);
    c.max_cpus = 3;
    c.cmplog = true;
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    let script = args.get(2).expect("coordinator script").as_str();

    let primary = script
        .lines()
        .find(|line| line.contains("-M main"))
        .unwrap();
    assert!(
        !primary.contains("-c "),
        "the primary never runs CmpLog: {primary}"
    );
    let secondaries: Vec<&str> = script
        .lines()
        .filter(|line| line.contains("-S s"))
        .collect();
    assert_eq!(secondaries.len(), 2, "{script}");
    for secondary in secondaries {
        assert!(
            secondary.contains("-c '/work/fuzz_bin.cmplog'"),
            "every secondary carries the CmpLog companion: {secondary}"
        );
    }
}

#[test]
fn afl_rejects_a_hand_passed_cmplog_flag_in_extra_args() {
    // `-c` (bare or with an attached value) is owned by the typed
    // `FuzzRunConfig.cmplog`, which stages the recorded companion binary of the
    // harness revision; a hand-passed one is a second source of CmpLog truth.
    for extra_args in [
        vec!["-c".to_owned(), "/tmp/evil".to_owned()],
        vec!["-c/tmp/evil".to_owned()],
        vec![
            "-x".to_owned(),
            "/work/d.dict".to_owned(),
            "-c".to_owned(),
            "/tmp/evil".to_owned(),
        ],
    ] {
        for cmplog in [false, true] {
            let mut c = cfg(EngineKind::AflPlusPlus, 60);
            c.cmplog = cmplog;
            c.extra_args = extra_args.clone();
            let error =
                hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out")
                    .expect_err("a hand-passed AFL++ -c must be rejected");
            assert!(
                error.to_string().contains("cmplog"),
                "the error must name the owned CmpLog path: {error}"
            );
        }
    }
}

#[test]
fn a_go_exit_without_a_saved_input_is_a_failed_run_not_a_finding() {
    use hf_engine::go_native::failed_without_finding;
    // The run that hit the sandbox file-size limit before its first input.
    let setup = "--- FAIL: FuzzParse (0.00s)\n    truncate /tmp/fuzz-1: file too large\nFAIL\n";
    assert!(failed_without_finding(1, setup));
    let finding = "--- FAIL: FuzzParse (0.69s)\n    Failing input written to \
                   testdata/fuzz/FuzzParse/03ed8df3b537de0f\nFAIL\n";
    assert!(!failed_without_finding(1, finding));
    assert!(!failed_without_finding(0, "PASS\n"));
}

/// Atheris and Jazzer start one executable harness artifact with libFuzzer's
/// own flags, as one process whatever the CPU allocation.
#[test]
fn atheris_and_jazzer_start_the_artifact_as_one_libfuzzer_process() {
    type Builder = fn(
        &FuzzRunConfig,
        &str,
        &str,
        &str,
    ) -> Result<Vec<String>, hf_core::error::ClassifiedError>;
    let builders: [(EngineKind, &str, Builder); 3] = [
        (
            EngineKind::Atheris,
            "atheris",
            hf_engine::atheris::build_run_args,
        ),
        (
            EngineKind::Jazzer,
            "jazzer",
            hf_engine::jazzer::build_run_args,
        ),
        (
            EngineKind::JazzerJs,
            "jazzer-js",
            hf_engine::jazzerjs::build_run_args,
        ),
    ];
    for (engine, name, build) in builders {
        let mut c = cfg(engine, 300);
        c.max_cpus = 4;
        c.seed = Some(7);
        c.input_timeout = Some(Duration::from_millis(1500));
        c.extra_args = vec!["-max_len=64".to_owned()];
        let args = build(
            &c,
            "/work/runs/r/input/harness",
            "/work/runs/r/corpus",
            "/work/runs/r/out/",
        )
        .unwrap();
        assert_eq!(
            args.iter().map(String::as_str).collect::<Vec<_>>(),
            vec![
                "/work/runs/r/input/harness",
                "-max_total_time=300",
                "-artifact_prefix=/work/runs/r/out/",
                "-use_value_profile=1",
                "-print_final_stats=1",
                "-rss_limit_mb=1536",
                "/work/runs/r/corpus",
                "-max_len=64",
                "-seed=7",
                "-timeout=2",
            ],
            "{name}: {args:?}"
        );

        for flag in ["-fork=2", "-jobs=4", "-workers=2", "-merge=1"] {
            let mut refused = cfg(engine, 60);
            refused.extra_args = vec![flag.to_owned()];
            let error = build(&refused, "/work/h", "/work/corpus", "/work/out")
                .unwrap_err()
                .to_string();
            assert!(
                error.contains(&format!("the {name} engine runs one process per run")),
                "{error}"
            );
            assert!(error.contains(flag), "{error}");
        }
    }
    assert!(hf_engine::atheris::exited_outside_fuzzing(1));
    assert!(hf_engine::jazzer::exited_outside_fuzzing(1));
    for finished in [0, 70, 77] {
        assert!(!hf_engine::atheris::exited_outside_fuzzing(finished));
        assert!(!hf_engine::jazzer::exited_outside_fuzzing(finished));
    }
}

#[test]
fn a_jazzer_run_passes_a_seed_jazzer_accepts() {
    // JSON-java under Jazzer: the agent refused `-seed=3549391019218961329`
    // ("exceeds range of unsigned int") and the smoke run never started.
    // libFuzzer uses the same low 32 bits, 2508325809, for that seed.
    let mut c = cfg(EngineKind::Jazzer, 60);
    c.seed = Some(3_549_391_019_218_961_329);
    let args =
        hf_engine::jazzer::build_run_args(&c, "/work/fuzz", "/work/corpus", "/work/out").unwrap();
    assert!(args.iter().any(|a| a == "-seed=2508325809"), "{args:?}");
    // Low bits of zero would read as "random": one keeps it fixed.
    c.seed = Some(1 << 32);
    let args =
        hf_engine::jazzer::build_run_args(&c, "/work/fuzz", "/work/corpus", "/work/out").unwrap();
    assert!(args.iter().any(|a| a == "-seed=1"), "{args:?}");
}

/// The target argv of an `afl-fuzz` command.
fn afl_target(args: &[String]) -> Vec<&str> {
    args.iter()
        .skip_while(|arg| arg.as_str() != "--")
        .skip(1)
        .map(String::as_str)
        .collect()
}

/// A harness that owns its AFL++ loop may read standard input (AFL++'s own
/// `persistent_demo.c` does). Given only `@@` it received nothing: a million
/// executions, three edges, no finding. Without `@@` afl-fuzz feeds standard
/// input, and it still writes each input to its current-input file, whose
/// path serves a harness that opens the file it is given.
#[test]
fn afl_feeds_a_loop_owning_harness_on_stdin_and_names_the_current_input_file() {
    let mut c = cfg(EngineKind::AflPlusPlus, 60);
    c.stdin_input = true;
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    assert_eq!(
        afl_target(&args),
        ["/work/fuzz_bin", "/work/out/default/.cur_input"]
    );
    assert!(
        !args.iter().any(|arg| arg == "@@" || arg == "-f"),
        "{args:?}"
    );
}

#[test]
fn afl_parallel_instances_each_name_their_own_current_input_file() {
    let mut c = cfg(EngineKind::AflPlusPlus, 60);
    c.stdin_input = true;
    c.max_cpus = 3;
    let args =
        hf_engine::afl::build_run_args(&c, "/work/fuzz_bin", "/work/corpus", "/work/out").unwrap();
    let script = args.join(" ");
    assert!(!script.contains("@@"), "{script}");
    for instance in ["main", "s1", "s2"] {
        assert!(
            script.contains(&format!(
                "-- '/work/fuzz_bin' '/work/out/{instance}/.cur_input' &"
            )),
            "{instance}: {script}"
        );
    }
}

/// The corpus tools follow the run: `afl-cmin` in standard-input mode, and the
/// batch `afl-showmap` form redirects each input as well as naming it. A
/// distillation that fed such a harness nothing would keep one input.
#[test]
fn afl_corpus_tools_feed_a_loop_owning_harness_on_stdin() {
    use hf_engine::afl::AflDelivery;

    let cmin = hf_engine::cmin::build_cmin_args(
        "/work/corpus",
        "/work/out",
        Duration::from_millis(1000),
        1,
        "/work/fuzz_bin",
        AflDelivery::StdinAndFile,
    );
    assert_eq!(afl_target(&cmin), ["/work/fuzz_bin"]);
    let driver = hf_engine::cmin::build_cmin_args(
        "/work/corpus",
        "/work/out",
        Duration::from_millis(1000),
        1,
        "/work/fuzz_bin",
        AflDelivery::File,
    );
    assert_eq!(afl_target(&driver), ["/work/fuzz_bin", "@@"]);

    let inputs = ["/work/corpus/a".to_owned()];
    let batch = hf_engine::showmap::build_showmap_batch_args(
        "/work/fuzz_bin",
        "/maps",
        10,
        &inputs,
        AflDelivery::StdinAndFile,
    );
    assert!(
        batch[2].contains("-- \"$binary\" \"$input\" <\"$input\""),
        "{}",
        batch[2]
    );
    let plain = hf_engine::showmap::build_showmap_batch_args(
        "/work/fuzz_bin",
        "/maps",
        10,
        &inputs,
        AflDelivery::File,
    );
    assert!(!plain[2].contains("<\"$input\""), "{}", plain[2]);
}

#[test]
fn libfuzzer_rss_limit_is_derived_from_the_sandbox_memory_per_child() {
    // The default sandbox limit equals libFuzzer's own 2048 MB rss limit, so
    // the kernel would kill the container before libFuzzer could report an
    // out-of-memory input. The limit is the per-process share honggfuzz uses.
    let rss = |args: &[String]| -> Vec<String> {
        args.iter()
            .filter(|a| a.starts_with("-rss_limit_mb="))
            .cloned()
            .collect()
    };
    let mut run = cfg(EngineKind::LibFuzzer, 60);
    run.max_mem_mb = 2048;
    let args =
        hf_engine::libfuzzer::build_run_args(&run, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    assert_eq!(rss(&args), ["-rss_limit_mb=1536"]);

    // Fork mode: each of the children gets its share of the one cgroup.
    run.max_mem_mb = 4096;
    run.max_cpus = 2;
    let args =
        hf_engine::libfuzzer::build_run_args(&run, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    assert_eq!(rss(&args), ["-rss_limit_mb=1536"]);

    // An explicit user value follows the derived one and wins.
    run.extra_args = vec!["-rss_limit_mb=512".to_owned()];
    let args =
        hf_engine::libfuzzer::build_run_args(&run, "/work/fuzz_bin", "/work/corpus", "/work/out")
            .unwrap();
    assert_eq!(rss(&args), ["-rss_limit_mb=1536", "-rss_limit_mb=512"]);

    // Single-process launchers get the same limit.
    let mut run = cfg(EngineKind::Atheris, 60);
    run.max_mem_mb = 2048;
    let args =
        hf_engine::atheris::build_run_args(&run, "/work/fuzz.py", "/work/corpus", "/work/out")
            .unwrap();
    assert_eq!(rss(&args), ["-rss_limit_mb=1536"]);
}

/// libFuzzer saves an input as `oom-` when one allocation is above the limit
/// of the run, and a replay shows that fault only under a limit no higher. The
/// limit must follow the argv the run was started with: `-malloc_limit_mb`
/// when the caller gave one, else the memory limit, which libFuzzer also
/// applies to a single allocation (measured 2026-12-23, fuzz-sandbox 0.2.4:
/// under `-rss_limit_mb=384` a 500 MiB allocation is saved as `oom-`).
#[test]
fn libfuzzer_allocation_limit_follows_the_run_arguments() {
    let limit = hf_engine::libfuzzer::allocation_limit_mb;
    let mut run = cfg(EngineKind::LibFuzzer, 60);
    run.max_mem_mb = 2048;
    assert_eq!(limit(&run), Some(1536));
    // Four processes share the sandbox memory.
    run.max_cpus = 4;
    assert_eq!(limit(&run), Some(384));
    // A launcher runs one process whatever the CPU allocation.
    let mut launcher = cfg(EngineKind::Atheris, 60);
    launcher.max_mem_mb = 2048;
    launcher.max_cpus = 4;
    assert_eq!(limit(&launcher), Some(1536));
    // The caller's own flags come last, and libFuzzer applies the last.
    run.extra_args = vec!["-rss_limit_mb=512".to_owned()];
    assert_eq!(limit(&run), Some(512));
    // libFuzzer applies `-malloc_limit_mb` from its allocation hook, which it
    // installs only while its own leak detection is on. Fork mode turns that
    // off, so such a run is held to its memory limit alone, and a replay
    // under the lower number would report an allocation the run allowed.
    let both = ["-rss_limit_mb=512", "-malloc_limit_mb=100"].map(str::to_owned);
    run.extra_args = both.to_vec();
    assert_eq!(limit(&run), Some(512));
    run.extra_args.push("-detect_leaks=1".to_owned());
    assert_eq!(limit(&run), Some(100));
    let mut single = cfg(EngineKind::LibFuzzer, 60);
    single.max_mem_mb = 2048;
    single.extra_args = both.to_vec();
    assert_eq!(limit(&single), Some(100));
    single.extra_args.push("-detect_leaks=0".to_owned());
    assert_eq!(limit(&single), Some(512));

    // The memory limit of a run does not depend on its limit on one
    // allocation.
    let memory = hf_engine::libfuzzer::memory_limit_mb;
    single.extra_args = both.to_vec();
    assert_eq!(memory(&single), Some(512));
    single.extra_args = vec!["-malloc_limit_mb=100".to_owned()];
    assert_eq!(memory(&single), Some(1536));
    single.max_cpus = 4;
    assert_eq!(memory(&single), Some(384));
    single.extra_args = vec!["-rss_limit_mb=0".to_owned()];
    assert_eq!(memory(&single), None);
    // `-malloc_limit_mb=0` is libFuzzer's "same as the memory limit".
    run.extra_args = ["-malloc_limit_mb=0", "-rss_limit_mb=512"]
        .map(str::to_owned)
        .to_vec();
    assert_eq!(limit(&run), Some(512));
    // No memory limit: no allocation is too big for libFuzzer.
    run.extra_args = vec!["-rss_limit_mb=0".to_owned()];
    assert_eq!(limit(&run), None);
    // Without a sandbox allocation the run gets no flag from the service.
    let mut unlimited = cfg(EngineKind::LibFuzzer, 60);
    unlimited.max_mem_mb = 0;
    assert_eq!(limit(&unlimited), None);

    // The answer agrees with the flag the run is started with.
    let mut started = cfg(EngineKind::LibFuzzer, 60);
    started.max_mem_mb = 2048;
    started.max_cpus = 4;
    let args =
        hf_engine::libfuzzer::build_run_args(&started, "/work/fuzz_bin", "/work/corpus", "/out")
            .unwrap();
    assert!(
        args.contains(&format!("-rss_limit_mb={}", limit(&started).unwrap())),
        "{args:?}"
    );
}

/// A replay of a run's binary looks for leaks only if the run did, so the
/// answer must follow the argv the run was started with: fork mode turns
/// leak detection off, and a caller's own flag wins as libFuzzer applies it
/// (the last occurrence).
#[test]
fn libfuzzer_leak_detection_follows_the_run_arguments() {
    let single = cfg(EngineKind::LibFuzzer, 60);
    assert!(hf_engine::libfuzzer::detects_leaks(&single));

    let mut parallel = cfg(EngineKind::LibFuzzer, 60);
    parallel.max_cpus = 4;
    assert!(!hf_engine::libfuzzer::detects_leaks(&parallel));

    // One CPU that continues past known findings runs fork mode by flag.
    let mut continued = cfg(EngineKind::LibFuzzer, 60);
    continued.extra_args = ["-fork=1", "-ignore_crashes=1", "-detect_leaks=0"]
        .map(str::to_owned)
        .to_vec();
    assert!(!hf_engine::libfuzzer::detects_leaks(&continued));

    let mut forced_on = cfg(EngineKind::LibFuzzer, 60);
    forced_on.max_cpus = 4;
    forced_on.extra_args = vec!["-detect_leaks=1".to_owned()];
    assert!(hf_engine::libfuzzer::detects_leaks(&forced_on));

    // The sanitizer is asked not to look, whatever libFuzzer's flag says.
    let mut environment_off = cfg(EngineKind::LibFuzzer, 60);
    environment_off.env = vec![(
        "ASAN_OPTIONS".to_owned(),
        "abort_on_error=1:detect_leaks=0".to_owned(),
    )];
    assert!(!hf_engine::libfuzzer::detects_leaks(&environment_off));
    let mut environment_on = cfg(EngineKind::LibFuzzer, 60);
    environment_on.env = vec![("ASAN_OPTIONS".to_owned(), "detect_leaks=1".to_owned())];
    assert!(hf_engine::libfuzzer::detects_leaks(&environment_on));

    for config in [&single, &parallel, &continued, &forced_on] {
        let args =
            hf_engine::libfuzzer::build_run_args(config, "/work/fuzz_bin", "/work/corpus", "/out")
                .unwrap();
        let last = args
            .iter()
            .rev()
            .find_map(|arg| arg.strip_prefix("-detect_leaks="));
        assert_eq!(
            hf_engine::libfuzzer::detects_leaks(config),
            last != Some("0"),
            "{args:?}"
        );
    }
}
