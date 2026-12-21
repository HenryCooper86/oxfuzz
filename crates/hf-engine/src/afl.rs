//! AFL++ engine adapter.
//!
//! See `docs/standards/ENGINE_ADAPTER_STANDARD.md`.

use std::io::Read;
use std::path::{Path, PathBuf};

use hf_core::engine::{FuzzProgress, FuzzRunConfig};
use hf_core::error::ClassifiedError;

/// Maximum accepted size of one run-owned AFL++ `fuzzer_stats` snapshot.
pub const MAX_FUZZER_STATS_BYTES: usize = 64 * 1024;

const AFL_INPUT_PLACEHOLDER: &str = "@@";
/// The per-instance statistics snapshot filename in an AFL++ output tree; the
/// service's resume-staging donor check keys on it too.
pub const AFL_FUZZER_STATS_FILE: &str = "fuzzer_stats";

/// Suffix distinguishing a `CmpLog` companion binary from the main harness
/// binary it was built alongside (`<binary>.cmplog`). The one home for the
/// naming rule: the AFL++ adapter derives the `-c` path from the staged
/// binary, and `hf-service` stages the recorded companion under exactly this
/// name in the run's retained inputs.
pub const CMPLOG_BINARY_SUFFIX: &str = ".cmplog";

/// The `CmpLog` companion binary path for a staged main binary. `CmpLog` needs a
/// second build of the same source compiled with `AFL_LLVM_CMPLOG=1` (see
/// `docs/standards/ENGINE_ADAPTER_STANDARD.md`); afl-fuzz receives it through
/// `-c` and runs redqueen input-to-state solving over it.
#[must_use]
pub fn cmplog_binary_path(binary: &str) -> String {
    format!("{binary}{CMPLOG_BINARY_SUFFIX}")
}

/// How a harness receives its input from the AFL++ tools
/// (`docs/standards/ENGINE_ADAPTER_STANDARD.md` section 3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AflDelivery {
    /// The generated harness: `LLVMFuzzerTestOneInput` behind AFL++'s
    /// libFuzzer-compatible driver, always given an input file.
    File,
    /// A harness that owns its AFL++ loop. It is built without the driver and
    /// may read standard input, so it is fed there, and is also given the
    /// input file wherever one exists.
    StdinAndFile,
}

impl AflDelivery {
    /// The delivery a run configuration records.
    #[must_use]
    pub fn of_run(cfg: &FuzzRunConfig) -> Self {
        if cfg.stdin_input {
            Self::StdinAndFile
        } else {
            Self::File
        }
    }
}

/// The name `afl-fuzz` gives its only instance when no `-M`/`-S` names one.
const AFL_DEFAULT_INSTANCE: &str = "default";

/// The file `afl-fuzz` writes every input to in standard-input mode, for the
/// instance named `instance` under the output directory `out`. Naming it on
/// the target command line serves a harness that opens the file it is given;
/// `-f` cannot be used for this, because it turns standard-input mode off.
fn current_input_file(out: &str, instance: &str) -> String {
    format!("{}/{instance}/.cur_input", out.trim_end_matches('/'))
}

/// One input as the target of an AFL++ lifecycle command receives it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AflInput<'a> {
    /// AFL++ replaces `@@` with its current input file.
    FuzzerFile,
    /// A concrete input file used for replay or coverage measurement.
    ConcreteFile(&'a str),
    /// No argument: the tool feeds standard input (`afl-cmin`).
    FuzzerStdin,
}

/// Build the target portion shared by all AFL++ lifecycle commands.
#[must_use]
pub fn build_target_args(binary: &str, input: AflInput<'_>) -> Vec<String> {
    match input {
        AflInput::FuzzerFile => vec![binary.to_owned(), AFL_INPUT_PLACEHOLDER.to_owned()],
        AflInput::ConcreteFile(path) => vec![binary.to_owned(), path.to_owned()],
        AflInput::FuzzerStdin => vec![binary.to_owned()],
    }
}

/// The target portion of an `afl-fuzz` instance named `instance`.
fn build_fuzz_target_args(
    binary: &str,
    delivery: AflDelivery,
    out: &str,
    instance: &str,
) -> Vec<String> {
    match delivery {
        AflDelivery::File => build_target_args(binary, AflInput::FuzzerFile),
        // Omitting `@@` selects standard-input mode; the literal path is the
        // file afl-fuzz keeps current for this instance.
        AflDelivery::StdinAndFile => build_target_args(
            binary,
            AflInput::ConcreteFile(&current_input_file(out, instance)),
        ),
    }
}

/// Build a direct AFL++ harness replay command.
#[must_use]
pub fn build_reproduction_args(binary: &str, input: &str) -> Vec<String> {
    build_target_args(binary, AflInput::ConcreteFile(input))
}

/// Construct the `afl-fuzz` argument list for a fuzz run.
///
/// Returns the full command tail: `["afl-fuzz", "-i", corpus, "-o", out, ...]`.
/// The caller (`EngineRunner`) wraps this in a `docker run` invocation.
/// An allocation of one keeps this single-instance argv; an allocation above
/// one returns a `bash -c` multi-instance coordinator command instead.
///
/// Session resume is deliberately not an argv concern: the runner injects
/// `AFL_AUTORESUME=1` when `cfg.resume` is set, and the service stages the
/// continued output tree; the argv stays identical to a cold start. The AFL++
/// in-place resume flag (`-i -`, either token form) is owned by that typed
/// path and is rejected in `cfg.extra_args` in both resume states: without
/// `resume` it would be a hidden second resume source, and with it the flag
/// would duplicate this builder's own `-i`, which afl-fuzz refuses
/// ("Multiple -i options not supported").
///
/// `CmpLog` is an argv concern: `cfg.cmplog` appends `-c <binary>.cmplog`
/// naming the staged companion binary (derived by [`cmplog_binary_path`]).
/// The companion's provenance is the harness revision's recorded build; a
/// hand-passed `-c` in `cfg.extra_args` is rejected in both cmplog states,
/// since it would be a second, unrecorded source of `CmpLog` truth.
///
/// The RNG seed (`afl-fuzz -s`) is likewise owned by the typed
/// `FuzzRunConfig.seed` -- the value the run records and a replay
/// re-executes -- so a hand-passed `-s` in `cfg.extra_args` is rejected in
/// both seed states rather than allowed to override it.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] when `cfg.extra_args` carries a
/// hand-passed `-i -` / `-i-`, `-c`, or `-s`.
pub fn build_run_args(
    cfg: &FuzzRunConfig,
    binary: &str,
    corpus: &str,
    out: &str,
) -> Result<Vec<String>, ClassifiedError> {
    reject_hand_passed_resume(&cfg.extra_args)?;
    reject_hand_passed_cmplog(&cfg.extra_args)?;
    reject_hand_passed_seed(&cfg.extra_args)?;
    if cfg.max_cpus > 1 {
        return Ok(build_parallel_run_args(cfg, binary, corpus, out));
    }
    let duration = cfg.duration.map_or(0, |d| d.as_secs());
    let mut args = vec![
        "afl-fuzz".to_owned(),
        "-i".to_owned(),
        corpus.to_owned(),
        "-o".to_owned(),
        out.to_owned(),
    ];
    if duration > 0 {
        args.push("-V".to_owned());
        args.push(duration.to_string());
    }
    // `afl-fuzz -s <seed>` pins the RNG seed (there is no AFL_SEED env var).
    if let Some(seed) = cfg.seed {
        args.push("-s".to_owned());
        args.push(seed.to_string());
    }
    // `cfg.env` is deliberately absent from the argument list: both callers pass
    // the same map through `ResourceLimits.env`, which the sandbox renders onto
    // the container. An `env K=V` wrapper here would be a second home for one
    // meaning and would displace the fuzzer program from argv[0].
    // Extra args (e.g. -dict=...).
    args.extend(cfg.extra_args.iter().cloned());
    // The explicit per-input timeout follows `extra_args` so it wins under
    // afl-fuzz's last-occurrence-wins flag parsing. AFL++ takes exact
    // milliseconds; its auto-calculated default is deliberately not used --
    // practitioners pin the first knob on a new target explicitly.
    if let Some(timeout) = cfg.input_timeout {
        args.push("-t".to_owned());
        args.push(crate::timeout_millis(timeout).to_string());
    }
    // The CmpLog companion likewise follows `extra_args`: the typed config
    // owns `-c`, and a single instance is both primary and secondary, so the
    // secondaries-only parallel rule does not apply to it.
    if cfg.cmplog {
        args.push("-c".to_owned());
        args.push(cmplog_binary_path(binary));
    }
    // The binary and its input, by the recorded delivery: the AFL-substituted
    // file for a driver harness, standard input plus the current-input file
    // for a harness that owns its loop.
    args.push("--".to_owned());
    args.extend(build_fuzz_target_args(
        binary,
        AflDelivery::of_run(cfg),
        out,
        AFL_DEFAULT_INSTANCE,
    ));
    Ok(args)
}

/// Reject a hand-passed AFL++ `CmpLog` flag (`-c <binary>`, bare or with an
/// attached value) in the escape hatch. `FuzzRunConfig.cmplog` is the single
/// source of `CmpLog` truth: the companion is the harness revision's recorded
/// build, staged into the run's retained inputs by the service, and a
/// hand-passed path would bypass both (Engineering Protocol 2.19). Rejected in
/// both cmplog states, exactly like the resume rule.
fn reject_hand_passed_cmplog(extra_args: &[String]) -> Result<(), ClassifiedError> {
    for arg in extra_args {
        if arg == "-c" || (arg.starts_with("-c") && arg.len() > 2) {
            return Err(ClassifiedError::Validation(
                "extra_args must not carry the AFL++ CmpLog flag (`-c`): the CmpLog companion \
                 is owned by the typed run config (`FuzzRunConfig.cmplog`, CLI `--cmplog`), \
                 which stages the harness revision's recorded companion binary"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Reject a hand-passed AFL++ in-place resume (`-i -` or `-i-`) in the escape
/// hatch. `FuzzRunConfig.resume` is the single source of resume truth; this is
/// the enforcement (Engineering Protocol 2.19), applied by every caller because
/// the builder itself refuses.
fn reject_hand_passed_resume(extra_args: &[String]) -> Result<(), ClassifiedError> {
    let mut previous_is_input_flag = false;
    for arg in extra_args {
        let resume = (previous_is_input_flag && arg == "-") || arg == "-i-";
        if resume {
            return Err(ClassifiedError::Validation(
                "extra_args must not carry the AFL++ in-place resume (`-i -`): session \
                 resume is owned by the typed run config (`FuzzRunConfig.resume`, CLI \
                 `--resume`), which stages the continued output tree and sets \
                 AFL_AUTORESUME"
                    .to_owned(),
            ));
        }
        previous_is_input_flag = arg == "-i";
    }
    Ok(())
}

/// Reject a hand-passed AFL++ RNG seed (`-s <seed>`, bare or with an attached
/// value) in the escape hatch. `FuzzRunConfig.seed` is the single source of
/// seed truth -- it is what the run records and what a replay re-executes --
/// so a hand-passed `-s` would be a second, unrecorded source. Rejected in
/// both seed states, exactly like the resume and `CmpLog` rules; in the
/// multi-cpu coordinator it would additionally re-seed the deliberately
/// seedless secondaries.
fn reject_hand_passed_seed(extra_args: &[String]) -> Result<(), ClassifiedError> {
    for arg in extra_args {
        if arg == "-s" || (arg.starts_with("-s") && arg.len() > 2) {
            return Err(ClassifiedError::Validation(
                "extra_args must not carry the AFL++ RNG seed flag (`-s`): the seed is owned by \
                 the typed run config (`FuzzRunConfig.seed`, CLI `--seed`), which the run \
                 records and a replay re-executes"
                    .to_owned(),
            ));
        }
    }
    Ok(())
}

/// Build the multi-instance coordinator command for an allocation above one.
///
/// AFL++ has no single-process multi-core mode: parallelism is N `afl-fuzz`
/// processes sharing one `-o` output tree. The sandbox executes one argv, so
/// the adapter emits a `bash -c` coordinator: the primary runs under `-M
/// main` with the recorded RNG seed, secondaries under `-S sK`, and every
/// instance reads the same staged corpus (each keeps its own queue under
/// the shared output tree; AFL++ syncs discoveries between instances) and
/// carries the time budget and dictionary. Session resume does not change
/// this script: with `FuzzRunConfig.resume` the service copies the most recent
/// compatible output tree into the run's staging and the runner sets
/// `AFL_AUTORESUME=1`, so every instance whose prior directory survived
/// resumes it in place (per `handle_existing_out_dir`, keyed on the instance's
/// `fuzzer_stats`) and any new `--cpus`-grown instance cold-starts from the
/// staged corpus. `-i -` cannot express that mix: it FATALs on an instance
/// whose directory is missing ("Resume attempted but old output directory not
/// found"). `CmpLog` is per-instance by design (AFL++ 4.09c,
/// `docs/fuzzing_in_depth.md` 3c): the `-M` primary fuzzes the plain build and
/// never carries `-c`; every `-S` secondary of a cmplog run gets the companion
/// (the coordinator runs homogeneous workers -- the one-or-two-secondaries
/// guidance exists to reserve cores for OTHER variations this coordinator
/// does not have). The TERM/INT trap forwards a cooperative
/// Stop to all instances so AFL can flush `fuzzer_stats`; the coordinator
/// logs every worker's exit status and exits with the primary's status,
/// with the sandbox wall-clock cap as the hard backstop, exactly as for a
/// single instance. This is argv construction, not a new authority: the
/// coordinator runs inside the same sandboxed container with the same
/// resource limits.
fn build_parallel_run_args(
    cfg: &FuzzRunConfig,
    binary: &str,
    corpus: &str,
    out: &str,
) -> Vec<String> {
    use std::fmt::Write as _;

    let duration = cfg.duration.map_or(0, |d| d.as_secs());
    let delivery = AflDelivery::of_run(cfg);
    let instance = |line: &mut String, role: &str, seed: Option<u64>, cmplog: bool| {
        write!(
            line,
            "afl-fuzz -i {} -o {}",
            shell_quote(corpus),
            shell_quote(out)
        )
        .expect("String formatting is infallible");
        if duration > 0 {
            write!(line, " -V {duration}").expect("String formatting is infallible");
        }
        if let Some(seed) = seed {
            write!(line, " -s {seed}").expect("String formatting is infallible");
        }
        write!(line, " {role}").expect("String formatting is infallible");
        for arg in &cfg.extra_args {
            write!(line, " {}", shell_quote(arg)).expect("String formatting is infallible");
        }
        // Same per-input timeout as the single-instance argv, per instance and
        // after `extra_args` so the explicit value wins.
        if let Some(timeout) = cfg.input_timeout {
            write!(line, " -t {}", crate::timeout_millis(timeout))
                .expect("String formatting is infallible");
        }
        if cmplog {
            write!(line, " -c {}", shell_quote(&cmplog_binary_path(binary)))
                .expect("String formatting is infallible");
        }
        // `role` is `-M <name>` or `-S <name>`; the name is the instance's
        // directory under the output tree.
        let name = role.rsplit(' ').next().unwrap_or(AFL_DEFAULT_INSTANCE);
        line.push_str(" --");
        for arg in build_fuzz_target_args(binary, delivery, out, name) {
            // `@@` is afl-fuzz's own placeholder and stays unquoted.
            if arg == AFL_INPUT_PLACEHOLDER {
                write!(line, " {arg}").expect("String formatting is infallible");
            } else {
                write!(line, " {}", shell_quote(&arg)).expect("String formatting is infallible");
            }
        }
        line.push_str(" &");
    };

    let mut script = String::new();
    // The primary keeps the plain build even for a cmplog run: AFL++ 4.09c's
    // multi-core guidance puts CmpLog on secondaries.
    instance(&mut script, "-M main", cfg.seed, false);
    script.push_str("\nprimary=$!\n");
    for worker in 1..cfg.max_cpus {
        instance(&mut script, &format!("-S s{worker}"), None, cfg.cmplog);
        script.push('\n');
    }
    script.push_str("trap 'kill -TERM $(jobs -p) 2>/dev/null' TERM INT\n");
    script.push_str(
        "wait \"$primary\"\nstatus=$?\n\
         for job in $(jobs -p); do\n\
         \x20   wait \"$job\"\n\
         \x20   echo \"afl-worker $job exited $?\"\n\
         done\n\
         exit \"$status\"\n",
    );
    vec!["bash".to_owned(), "-c".to_owned(), script]
}

/// Quote one word for the coordinator script. Container-internal paths and
/// engine flags are plain, but quoting unconditionally keeps a pathological
/// value from becoming shell syntax.
fn shell_quote(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// Exact terminal metrics parsed from one AFL++ `fuzzer_stats` snapshot.
///
/// Fields are optional because AFL++ may omit a metric while an instance is
/// starting. `Some(0)` is kept distinct from a missing key. Key spellings are
/// the ones `afl-fuzz` writes (`afl-fuzz-stats.c`); the classic-AFL aliases
/// `paths_total` and `unique_hangs` are accepted for the AFL++ keys
/// `corpus_count` and `saved_hangs`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct AflFuzzerStats {
    pub execs_per_sec: Option<f64>,
    pub edges_found: Option<u64>,
    pub total_edges: Option<u64>,
    pub saved_crashes: Option<u64>,
    pub execs_done: Option<u64>,
    pub cycles_done: Option<u64>,
    pub corpus_count: Option<u64>,
    /// Bitmap stability percentage, stored without the `%` suffix.
    pub stability_pct: Option<f64>,
    pub saved_hangs: Option<u64>,
    pub start_time_epoch: Option<u64>,
    pub last_update_epoch: Option<u64>,
    /// AFL++ writes `last_find : 0` until the first find; the zero is
    /// normalized to `None` here so "no find yet" cannot masquerade as a
    /// 1970 timestamp.
    pub last_find_epoch: Option<u64>,
    pub run_time_secs: Option<u64>,
}

/// Failure to read or parse a run-owned AFL++ statistics snapshot.
#[derive(Debug, thiserror::Error)]
pub enum AflStatsError {
    #[error("cannot read AFL++ fuzzer_stats: {0}")]
    Io(#[from] std::io::Error),
    #[error("unsafe AFL++ fuzzer_stats path: {0}")]
    UnsafePath(PathBuf),
    #[error("AFL++ fuzzer_stats exceeds {max} bytes ({actual} bytes)")]
    TooLarge { actual: u64, max: usize },
    #[error("AFL++ fuzzer_stats is not UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("invalid AFL++ fuzzer_stats value for {key}: {value}")]
    InvalidValue { key: &'static str, value: String },
    #[error("AFL++ run-wide fuzzer_stats sum overflows for {key}")]
    AggregateOverflow { key: &'static str },
}

/// Whether `line` is AFL++'s per-queue-entry console line.
///
/// With `AFL_NO_UI` set AFL++ prints "Fuzzing test case #N (...)" each time it
/// starts on a queue entry -- hundreds of lines per second on a fast target.
/// The periodic `fuzzer_stats` snapshot already reports everything they say,
/// so the live log omits them; the run's captured output keeps them.
#[must_use]
pub fn is_test_case_chatter(line: &str) -> bool {
    line.contains("Fuzzing test case #")
}

/// Parse a bounded AFL++ `fuzzer_stats` snapshot.
///
/// Only exact, documented keys are accepted. Unknown fields are ignored, but
/// a malformed value for a recognized key rejects the snapshot so callers do
/// not mistake corrupt evidence for a real zero.
///
/// # Errors
/// Returns [`AflStatsError`] for oversized, non-UTF-8, or malformed input.
pub fn parse_fuzzer_stats(contents: &[u8]) -> Result<AflFuzzerStats, AflStatsError> {
    if contents.len() > MAX_FUZZER_STATS_BYTES {
        return Err(AflStatsError::TooLarge {
            actual: contents.len() as u64,
            max: MAX_FUZZER_STATS_BYTES,
        });
    }

    let text = std::str::from_utf8(contents)?;
    let mut stats = AflFuzzerStats::default();
    for line in text.lines() {
        let Some((key, raw_value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim();
        let value = raw_value.trim();
        match key {
            "execs_per_sec" => {
                let parsed = value
                    .parse::<f64>()
                    .map_err(|_| invalid_value("execs_per_sec", value))?;
                if !parsed.is_finite() || parsed.is_sign_negative() {
                    return Err(invalid_value("execs_per_sec", value));
                }
                stats.execs_per_sec = Some(parsed);
            }
            "edges_found" => stats.edges_found = Some(parse_u64("edges_found", value)?),
            "total_edges" => stats.total_edges = Some(parse_u64("total_edges", value)?),
            "saved_crashes" => {
                stats.saved_crashes = Some(parse_u64("saved_crashes", value)?);
            }
            "execs_done" => stats.execs_done = Some(parse_u64("execs_done", value)?),
            "cycles_done" => stats.cycles_done = Some(parse_u64("cycles_done", value)?),
            "corpus_count" | "paths_total" => {
                stats.corpus_count = Some(parse_u64("corpus_count", value)?);
            }
            "stability" => stats.stability_pct = Some(parse_pct("stability", value)?),
            "saved_hangs" | "unique_hangs" => {
                stats.saved_hangs = Some(parse_u64("saved_hangs", value)?);
            }
            "start_time" => stats.start_time_epoch = Some(parse_u64("start_time", value)?),
            "last_update" => stats.last_update_epoch = Some(parse_u64("last_update", value)?),
            "last_find" => {
                let epoch = parse_u64("last_find", value)?;
                stats.last_find_epoch = (epoch > 0).then_some(epoch);
            }
            "run_time" => stats.run_time_secs = Some(parse_u64("run_time", value)?),
            _ => {}
        }
    }
    // An instance still calibrating divides its first execs by almost no time.
    // Dropped here, where its own run time is known: merged with an instance
    // that has started, the rate would look measured.
    if stats.run_time_secs == Some(0) {
        stats.execs_per_sec = None;
    }
    Ok(stats)
}

/// Read the run-wide AFL++ statistics from one run output root.
///
/// Every top-level instance directory (`<run_output>/<instance>/`, e.g.
/// `default` for a single-instance run or `main`/`s1`/... for a multi-worker
/// run) may hold one `fuzzer_stats` snapshot. Snapshots are aggregated
/// run-wide: per-instance execution streams (`execs_per_sec`, `execs_done`,
/// `saved_crashes`, `saved_hangs`, `corpus_count`) are summed; the shared
/// coverage bitmap and progress markers (`edges_found`, `total_edges`,
/// `cycles_done`, `run_time`, `last_update`, `last_find`) take the most
/// advanced value; `stability` takes the least stable instance, which bounds
/// the run's stability claim; `start_time` takes the earliest instance. A
/// field is absent only when no instance reported it; an instance whose
/// snapshot has not flushed yet simply contributes nothing to the sums.
/// Output roots, instance directories, and snapshots must be real
/// directories/files rather than symlinks. A missing snapshot returns
/// `Ok(None)` because AFL++ may not have flushed it yet.
///
/// # Errors
/// Returns [`AflStatsError`] for I/O failures, unsafe paths, invalid data, or
/// run-wide sums that exceed the metric's numeric range.
pub fn read_fuzzer_stats(run_output: &Path) -> Result<Option<AflFuzzerStats>, AflStatsError> {
    require_real_directory(run_output)?;

    // Deterministic order so repeated reads of one output tree aggregate
    // identically (floating-point sums are order-sensitive).
    let mut instance_dirs: Vec<PathBuf> = Vec::new();
    for entry in std::fs::read_dir(run_output)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_symlink() {
            return Err(AflStatsError::UnsafePath(entry.path()));
        }
        if file_type.is_dir() {
            instance_dirs.push(entry.path());
        }
    }
    instance_dirs.sort();

    let mut aggregate: Option<AflFuzzerStats> = None;
    for instance in instance_dirs {
        require_real_directory(&instance)?;
        let path = instance.join(AFL_FUZZER_STATS_FILE);
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => metadata,
            Ok(_) => return Err(AflStatsError::UnsafePath(path)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if metadata.len() > MAX_FUZZER_STATS_BYTES as u64 {
            return Err(AflStatsError::TooLarge {
                actual: metadata.len(),
                max: MAX_FUZZER_STATS_BYTES,
            });
        }

        // The fuzzer is running and owns this directory: the file checked
        // above can be a link by now, so it is opened without following one
        // and what was opened is checked again.
        let Some(snapshot) = open_snapshot(&instance, &path)? else {
            continue;
        };
        if !snapshot.metadata()?.is_file() {
            return Err(AflStatsError::UnsafePath(path));
        }
        let mut contents = Vec::with_capacity(metadata.len() as usize);
        snapshot
            .take((MAX_FUZZER_STATS_BYTES + 1) as u64)
            .read_to_end(&mut contents)?;
        let stats = parse_fuzzer_stats(&contents)?;
        aggregate = match aggregate {
            None => Some(stats),
            Some(current) => Some(current.merged_run_wide(&stats)?),
        };
    }
    Ok(aggregate)
}

impl AflFuzzerStats {
    /// Merge one instance snapshot into the run-wide aggregate.
    fn merged_run_wide(&self, next: &Self) -> Result<Self, AflStatsError> {
        Ok(Self {
            execs_per_sec: sum_optional_rate(self.execs_per_sec, next.execs_per_sec)?,
            saved_crashes: sum_optional_count(
                "saved_crashes",
                self.saved_crashes,
                next.saved_crashes,
            )?,
            execs_done: sum_optional_count("execs_done", self.execs_done, next.execs_done)?,
            saved_hangs: sum_optional_count("saved_hangs", self.saved_hangs, next.saved_hangs)?,
            corpus_count: sum_optional_count("corpus_count", self.corpus_count, next.corpus_count)?,
            edges_found: self.edges_found.max(next.edges_found),
            total_edges: self.total_edges.max(next.total_edges),
            cycles_done: self.cycles_done.max(next.cycles_done),
            run_time_secs: self.run_time_secs.max(next.run_time_secs),
            last_update_epoch: self.last_update_epoch.max(next.last_update_epoch),
            last_find_epoch: self.last_find_epoch.max(next.last_find_epoch),
            start_time_epoch: min_optional(self.start_time_epoch, next.start_time_epoch),
            stability_pct: min_optional(self.stability_pct, next.stability_pct),
        })
    }

    /// The live progress events one snapshot contributes to a running campaign.
    ///
    /// afl-fuzz run without a terminal prints no periodic status lines, so the
    /// stats file is the only live source. It is projected onto the same scalar
    /// events every other engine's stdout parsing produces (`EdgesCovered`,
    /// `ExecsPerSec`, `CrashesFound`), which the run tiles and campaign
    /// telemetry already consume, followed by the full [`FuzzProgress::Stats`]
    /// snapshot. `reported_crashes` is the crash total already announced for
    /// this run: only the increase is emitted, so the deltas the presentation
    /// layer sums equal `saved_crashes` and never double count.
    #[must_use]
    pub fn live_progress_events(&self, reported_crashes: u64) -> Vec<FuzzProgress> {
        let mut events = Vec::with_capacity(4);
        if let Some(edges) = self.edges_found {
            events.push(FuzzProgress::EdgesCovered(edges));
        }
        // The startup snapshot (run_time 0) divides a few calibration execs by
        // almost no time; its rate is not a measurement.
        let measured = self.run_time_secs != Some(0);
        if let Some(rate) = self
            .execs_per_sec
            .filter(|rate| measured && rate.is_finite())
        {
            events.push(FuzzProgress::ExecsPerSec(rate));
        }
        if let Some(saved) = self.saved_crashes.filter(|saved| *saved > reported_crashes) {
            events.push(FuzzProgress::CrashesFound(
                u32::try_from(saved - reported_crashes).unwrap_or(u32::MAX),
            ));
        }
        events.push(FuzzProgress::Stats(self.to_engine_stats()));
        events
    }

    /// Project the snapshot onto the engine-neutral stats event.
    ///
    /// Derived values use only the snapshot's own timestamps, so the
    /// projection stays deterministic: the find age is `last_update` minus
    /// `last_find` (absent until the first find), and uptime is `run_time`,
    /// falling back to `last_update` minus `start_time` on snapshots flushed
    /// before `run_time` appears.
    #[must_use]
    pub fn to_engine_stats(&self) -> hf_core::engine::EngineStats {
        let elapsed = |later: Option<u64>, earlier: Option<u64>| match (later, earlier) {
            (Some(later), Some(earlier)) => Some(later.saturating_sub(earlier)),
            _ => None,
        };
        hf_core::engine::EngineStats {
            execs_total: self.execs_done,
            execs_per_sec: self.execs_per_sec,
            edges_covered: self.edges_found,
            cycles_done: self.cycles_done,
            corpus_count: self.corpus_count,
            stability_pct: self.stability_pct,
            hangs: self.saved_hangs,
            last_find_age_secs: elapsed(self.last_update_epoch, self.last_find_epoch),
            uptime_secs: self
                .run_time_secs
                .or_else(|| elapsed(self.last_update_epoch, self.start_time_epoch)),
        }
    }
}

fn min_optional<T: PartialOrd>(current: Option<T>, next: Option<T>) -> Option<T> {
    match (current, next) {
        (Some(a), Some(b)) => Some(if a < b { a } else { b }),
        (Some(a), None) | (None, Some(a)) => Some(a),
        (None, None) => None,
    }
}

fn sum_optional_rate(
    current: Option<f64>,
    next: Option<f64>,
) -> Result<Option<f64>, AflStatsError> {
    match (current, next) {
        (Some(a), Some(b)) => {
            let sum = a + b;
            if !sum.is_finite() {
                return Err(AflStatsError::AggregateOverflow {
                    key: "execs_per_sec",
                });
            }
            Ok(Some(sum))
        }
        _ => Ok(current.or(next)),
    }
}

fn sum_optional_count(
    key: &'static str,
    current: Option<u64>,
    next: Option<u64>,
) -> Result<Option<u64>, AflStatsError> {
    match (current, next) {
        (Some(a), Some(b)) => a
            .checked_add(b)
            .map(Some)
            .ok_or(AflStatsError::AggregateOverflow { key }),
        _ => Ok(current.or(next)),
    }
}

/// Open the snapshot of one instance directory without following a link at
/// either step. `None` when the snapshot is not there.
#[cfg(unix)]
fn open_snapshot(instance: &Path, path: &Path) -> Result<Option<std::fs::File>, AflStatsError> {
    use rustix::fs::{open, openat, Mode, OFlags};
    use rustix::io::Errno;
    let opened = open(
        instance,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .and_then(|directory| {
        openat(
            directory,
            AFL_FUZZER_STATS_FILE,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
    });
    match opened {
        Ok(file) => Ok(Some(file.into())),
        Err(Errno::NOENT) => Ok(None),
        // What a link in place of the directory or the file gives.
        Err(Errno::LOOP | Errno::NOTDIR | Errno::MLINK) => {
            Err(AflStatsError::UnsafePath(path.to_path_buf()))
        }
        Err(error) => Err(std::io::Error::from(error).into()),
    }
}

#[cfg(not(unix))]
fn open_snapshot(_instance: &Path, path: &Path) -> Result<Option<std::fs::File>, AflStatsError> {
    match std::fs::File::open(path) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn require_real_directory(path: &Path) -> Result<(), AflStatsError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(()),
        Ok(_) => Err(AflStatsError::UnsafePath(path.to_path_buf())),
        Err(error) => Err(error.into()),
    }
}

fn parse_u64(key: &'static str, value: &str) -> Result<u64, AflStatsError> {
    value.parse().map_err(|_| invalid_value(key, value))
}

/// Parse an AFL++ percentage value (`96.50%`), stripped of its `%` suffix.
fn parse_pct(key: &'static str, value: &str) -> Result<f64, AflStatsError> {
    let number = value.strip_suffix('%').unwrap_or(value).trim();
    let parsed = number
        .parse::<f64>()
        .map_err(|_| invalid_value(key, value))?;
    if !parsed.is_finite() || parsed.is_sign_negative() {
        return Err(invalid_value(key, value));
    }
    Ok(parsed)
}

fn invalid_value(key: &'static str, value: &str) -> AflStatsError {
    AflStatsError::InvalidValue {
        key,
        value: value.to_owned(),
    }
}

/// The AFL++ engine adapter. See [`build_run_args`] and the
/// [`EngineAdapter`](crate::registry::EngineAdapter) impl in `registry`.
pub struct AflPlusPlus;

#[cfg(all(test, unix))]
mod snapshot_tests {
    use super::*;

    /// The checks before the open can pass for a file the fuzzer then
    /// replaces: the open itself must not follow a link.
    #[test]
    fn the_snapshot_is_opened_without_following_a_link() {
        let root = tempfile::tempdir().unwrap();
        let instance = root.path().join("default");
        std::fs::create_dir(&instance).unwrap();
        let outside = root.path().join("outside");
        std::fs::write(&outside, "execs_done : 7\n").unwrap();
        let path = instance.join(AFL_FUZZER_STATS_FILE);
        assert!(open_snapshot(&instance, &path).unwrap().is_none());

        std::os::unix::fs::symlink(&outside, &path).unwrap();
        assert!(matches!(
            open_snapshot(&instance, &path),
            Err(AflStatsError::UnsafePath(_))
        ));

        let linked = root.path().join("linked");
        std::os::unix::fs::symlink(&instance, &linked).unwrap();
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "execs_done : 7\n").unwrap();
        assert!(matches!(
            open_snapshot(&linked, &linked.join(AFL_FUZZER_STATS_FILE)),
            Err(AflStatsError::UnsafePath(_))
        ));
        assert!(open_snapshot(&instance, &path).unwrap().is_some());
    }
}
