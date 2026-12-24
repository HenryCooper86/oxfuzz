use clap::{Parser, Subcommand};
use std::path::PathBuf;

/// AI fuzzing agent.
/// Which harness generator to use, as a command-line value.
///
/// Mirrors [`hf_service::AiPolicy`]: the CLI parses, the service decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum AiOption {
    /// Use the model where it is available; carry on without it otherwise.
    Auto,
    /// Require the model: an unavailable one is an error, not a silent
    /// downgrade to whatever answers instead.
    Require,
    /// Never call a model, even when one is configured.
    Off,
}

#[derive(Parser)]
#[command(name = "oxfuzz", version, about)]
pub(crate) struct Cli {
    /// Read configuration from this directory, ahead of `HF_CONFIG_DIR`, the
    /// per-user config dir, and the enclosing source tree. `oxfuzz init`
    /// materializes fresh config files into it.
    #[arg(long, global = true, value_name = "DIR")]
    pub(crate) config: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Commands,
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Import native custom-mutator source or inspect its retained qualification.
    #[cfg(feature = "managed-mutators")]
    Mutator(MutatorArgs),
    /// Inspect durable spending for the configured model-budget workflow.
    #[cfg(feature = "model-budgets")]
    ModelBudget,
    /// Initialize configuration.
    Init,
    /// Check whether the mandatory sandbox and at least one fuzzing engine are ready.
    Doctor(DoctorArgs),
    /// Diagnose and configure project builds.
    Build(BuildArgs),
    /// Discover fuzzing targets in a project.
    Discover(DiscoverArgs),
    /// Generate a harness for a target.
    Harness(HarnessArgs),
    /// Run a fuzz campaign.
    Run(RunArgs),
    /// List, inspect, and stop fuzz runs.
    Runs(RunsArgs),
    /// Run an approved campaign: discover -> require promoted harness -> seed
    /// -> run -> triage, end to end.
    Campaign(CampaignArgs),
    /// Point-and-go onboarding: discover -> harness -> smoke -> promote
    /// (human approval) -> campaign, in one command.
    Fuzz(FuzzArgs),
    /// Triage crashes from a run.
    Triage(TriageArgs),
    /// Manage the fuzzing corpus for a target.
    Corpus(CorpusArgs),
    /// Report line/function/region coverage for a target's corpus.
    Coverage(CoverageArgs),
    /// Audit which claims about a finished run its retained evidence supports.
    /// Reads only; starts no build, run, or coverage measurement.
    #[cfg(feature = "campaign-trust")]
    Trust(TrustArgs),
    /// Rank entry points no retained coverage measurement has ever covered.
    /// Reads cached measurements; never triggers one.
    #[cfg(feature = "unreached-surface")]
    Unreached(UnreachedArgs),
    /// Attribute every discovered target against retained coverage and order
    /// the result for the next harness: untouched first, partial frontier
    /// next, saturated last. Reads cached measurements; never triggers one.
    #[cfg(feature = "unreached-surface")]
    Attribution(AttributionArgs),
    /// Report campaign health conditions for a run. Reads retained state;
    /// never stops, restarts, or resizes a campaign.
    #[cfg(feature = "campaign-health")]
    Health(HealthArgs),
    /// Run the post-run analysis chain for a finished run: triage, minimize,
    /// corpus absorb, edge set, disposition, trust report. Resumes at
    /// the first step that never finished.
    #[cfg(feature = "run-closeout")]
    Closeout(CloseoutArgs),
    /// Manage durable harness work orders.
    #[cfg(feature = "harness-work-order")]
    WorkOrder(WorkOrderArgs),
    /// CI gate: short fuzz of an already promoted harness + triage; write
    /// SARIF and exit non-zero if any crash is found. Intended for PR pipelines.
    Ci(CiArgs),
    /// Export the latest run's crashes as SARIF (`GitHub` code scanning).
    Sarif(SarifArgs),
    /// Export a self-contained reproduction bundle (harness + crash input +
    /// REPRODUCE.md) for a crash from the target's latest run.
    Repro(ReproArgs),
    /// Push the latest run's triaged crashes to `DefectDojo` as findings.
    Defectdojo(DefectdojoArgs),
    /// Draft or file one crash as an issue in the configured `GitHub` or
    /// `GitLab` repository.
    Issue(IssueArgs),
    /// Show, set, or clear your own fuzzing dictionary for a target.
    Dict(DictArgs),
    /// Fuzz a Linux kernel with syzkaller in sandboxed qemu VMs.
    Kernel(KernelArgs),
    /// Fuzz an existing Linux binary without source (AFL++ QEMU mode).
    #[cfg(feature = "binary-only-fuzzing")]
    Binary(BinaryArgs),
    /// Draft or file one finding of a binary-only session as an issue.
    #[cfg(feature = "binary-only-fuzzing")]
    BinaryIssue(BinaryIssueArgs),
    /// Find the first commit at which a triaged crash input crashes.
    #[cfg(feature = "crash-bisection")]
    Bisect(BisectArgs),
    /// Alert the configured webhook about the latest run's crashes.
    #[cfg(feature = "crash-alerts")]
    Notify(NotifyArgs),
    /// Export a reproducibility/evidence bundle for hand-off and CI artifacts.
    Export(ExportArgs),
    /// Replay stored crashes against the current harness (regression check).
    ///
    /// Exits non-zero when a stored crash still reproduces.
    Regress(RegressArgs),
    /// Ingest a document (PDF/Office/HTML/...) into the project knowledge base.
    Ingest(IngestArgs),
    /// Compose a detailed Markdown campaign report for a target.
    Report(ReportArgs),
    /// Start the web server (REST API).
    Serve(ServeArgs),
    /// Authorize a running server to act on work restored after a restart.
    ///
    /// A scheduler starts disarmed on every process start: recovery restores
    /// what it was doing, and missed occurrences a catch-up or backfill policy
    /// would replay are held rather than fired. This releases them.
    Arm(ArmArgs),
    /// Launch the TUI (terminal user interface).
    Tui(TuiArgs),
    /// Run one autonomous agent turn over a project (the same agent loop the
    /// GUI and web API use). Requires an LLM provider (see `providers.toml`).
    Agent(AgentArgs),
    /// Knowledge-base operations (see also `ingest`).
    Knowledge(KnowledgeArgs),
    /// Campaign scheduling for headless recurring runs.
    Schedule(ScheduleArgs),
    /// Chat session management.
    Session(SessionArgs),
    /// Inspect and manage LLM providers. With no subcommand, list provider
    /// ids with their frozen/healthy state.
    Providers(ProvidersArgs),
    /// Guardrail policy audit trail.
    Policy(PolicyArgs),
    /// Sandboxed automotive protocol analysis and replay preparation.
    #[cfg(feature = "automotive-scapy")]
    Automotive(AutomotiveArgs),
}

/// Check whether the mandatory sandbox and at least one fuzzing engine are ready.
#[derive(clap::Args)]
pub(crate) struct DoctorArgs {
    /// Check this engine and its current campaign policy instead of any engine.
    #[arg(long)]
    pub(crate) engine: Option<String>,
    /// Validate this duration against campaign policy.
    #[arg(long, requires = "engine")]
    pub(crate) duration: Option<String>,
    /// Require configured model access without contacting a provider.
    #[arg(long, requires = "engine")]
    pub(crate) require_provider: bool,
    /// Build the sandbox image from the source checkout's
    /// `docker/sandbox/Dockerfile` (the same build the desktop app runs on
    /// first launch), then re-probe. Fails loud when Docker is unavailable or
    /// no source checkout is found.
    #[arg(long, conflicts_with = "engine")]
    pub(crate) build_image: bool,
    /// Emit the service-owned status as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Diagnose and configure project builds.
#[derive(clap::Args)]
pub(crate) struct BuildArgs {
    #[command(subcommand)]
    pub(crate) command: BuildCommand,
}

/// Discover fuzzing targets in a project.
#[derive(clap::Args)]
pub(crate) struct DiscoverArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target language (c, cpp, rust, go, python, java, javascript).
    #[arg(long)]
    pub(crate) lang: String,
    /// Assess target candidates with a configured AI provider when available.
    #[arg(long)]
    pub(crate) rank: bool,
    /// How `--rank` may use the model: `auto` warns and keeps heuristic
    /// scores when none is configured, `require` fails instead.
    #[arg(long, value_enum, default_value_t = AiOption::Auto)]
    pub(crate) ai: AiOption,
    /// Opt-in analyzers compiled in by their own feature flags.
    #[cfg(any(feature = "clang-analysis", feature = "semgrep-enrichment"))]
    #[command(flatten)]
    pub(crate) analyzers: DiscoverAnalyzerArgs,
    /// Print the inventory as JSON. JSON is also the default whenever stdout
    /// is not a terminal; on a terminal the default is a ranked table.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Opt-in discovery analyzers. Each flag exists only when its feature is
/// compiled in, and the two are mutually exclusive.
#[cfg(any(feature = "clang-analysis", feature = "semgrep-enrichment"))]
#[derive(clap::Args)]
pub(crate) struct DiscoverAnalyzerArgs {
    /// Analyze C/C++ calls and types with the sandboxed Clang helper.
    #[cfg(feature = "clang-analysis")]
    #[arg(long, conflicts_with_all = ["rank", "ai"])]
    #[cfg_attr(feature = "semgrep-enrichment", arg(conflicts_with = "semgrep"))]
    pub(crate) clang: bool,
    /// Enrich persisted C/C++ targets with advisory Semgrep signals.
    #[cfg(feature = "semgrep-enrichment")]
    #[arg(long)]
    pub(crate) semgrep: bool,
}

/// Generate a harness for a target.
#[derive(clap::Args)]
pub(crate) struct HarnessArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// The fuzzing engine: libfuzzer, afl++ or honggfuzz for C, C++ and
    /// Rust targets; go-native, atheris, jazzer or jazzer-js for Go, Python,
    /// Java and JavaScript targets (see `--lang`).
    ///
    /// Syzkaller kernel campaigns have no harness: start one with
    /// `oxfuzz kernel` or the desktop application, each behind operator
    /// approval.
    #[arg(long)]
    pub(crate) engine: String,
    /// Target language: c (default), cpp, rust, go, python, java, or
    /// javascript. Go, Python, Java and JavaScript use their own engines
    /// (go-native, atheris, jazzer, jazzer-js), which the operator enables
    /// under `[fuzzing] enabled_engines`.
    #[arg(long, default_value = "c")]
    pub(crate) lang: String,
    #[command(flatten)]
    pub(crate) draft: HarnessDraftArgs,
    /// How this command may use the model, across every step that can reach
    /// one: the draft, the compile and smoke repairs, and `--refine`'s
    /// reshape. `off` never calls a model -- the template drafts, and repair
    /// attempts are skipped; `require` fails rather than silently
    /// substituting the template or skipping a repair. `off` on `--refine`
    /// is refused by the operation itself: refinement has no model-free
    /// path.
    #[arg(long, value_enum, default_value_t = AiOption::Auto)]
    pub(crate) ai: AiOption,
    /// Auto-repair: on a compile failure, or a smoke run in which the fuzzer
    /// never reached the harness (or the harness hung), feed the diagnostics
    /// back to the LLM and retry up to N times before giving up (0 = no
    /// repair). Each repaired revision is reviewed and approved again before
    /// it runs.
    #[arg(long, default_value_t = 0)]
    pub(crate) repair: usize,
    /// Coverage-guided refinement: reshape the EXISTING harness to reach the
    /// target's still-uncovered reachable functions, then recompile.
    #[arg(long)]
    pub(crate) refine: bool,
    /// Adopt a stored harness revision of this target, such as the refine
    /// proposal a campaign printed after a coverage plateau: recompile its
    /// exact source as the new active revision, then smoke-qualify it. The
    /// revision keeps its sanitizer, `CmpLog` setup and shape, and still needs
    /// review and explicit promotion.
    #[arg(
        long,
        value_name = "HARNESS_ID",
        conflicts_with_all = ["refine", "draft_only", "persistent", "cmplog", "sanitizer"]
    )]
    pub(crate) adopt: Option<uuid::Uuid>,
    #[command(flatten)]
    pub(crate) promotion: HarnessPromotionArgs,
    /// Smoke-qualify WITHOUT the independent LLM pre-execution review, for
    /// offline work or hosts without a provider key. The bypass is persisted
    /// as a marked review record and a guardrail audit row, and human
    /// promotion is still required; without the model review, only the
    /// 17-rule lexical lint and your own approval stand between the generated
    /// harness and the sandbox. See `docs/guides/SAFETY_MODEL.md`.
    #[arg(long)]
    pub(crate) no_llm_review: bool,
    #[command(flatten)]
    pub(crate) build: HarnessBuildArgs,
}

/// How `oxfuzz harness` approves a revision for full campaigns: after a clean
/// smoke run, or with the crashes its smoke run found kept as known findings.
#[derive(Debug, clap::Args)]
pub(crate) struct HarnessPromotionArgs {
    /// Explicitly approve the revision for full campaigns after a clean
    /// persisted smoke run.
    #[arg(long)]
    pub(crate) promote: bool,
    /// Approve the active revision for full campaigns while keeping the
    /// crashes its smoke run found as known findings. Nothing is drafted,
    /// compiled or run: it promotes the revision the last `oxfuzz harness`
    /// smoke-qualified, after you inspected those crashes with `oxfuzz
    /// triage`. Refused unless that smoke run crashed; a clean smoke run is
    /// approved with `--promote`. The approval is recorded as a known-findings
    /// approval, so the revision is never reported as crash-free.
    #[arg(
        long,
        conflicts_with_all = [
            "promote", "refine", "adopt", "draft_only", "json", "repair",
            "no_llm_review", "persistent", "cmplog", "sanitizer"
        ]
    )]
    pub(crate) promote_with_findings: bool,
}

/// The build-variant selection of `oxfuzz harness`: which sanitizer the
/// harness binary is built with, whether an AFL++ `CmpLog` companion is
/// built alongside it, and whether the harness is drafted in AFL++
/// persistent mode. All three are baked into the harness revision's recorded
/// build.
#[derive(clap::Args)]
pub(crate) struct HarnessBuildArgs {
    /// Sanitizer for the built harness: `address` (default), `undefined`
    /// (`UBSan`, halt-on-error), `thread` (`TSan`; C and C++ on libFuzzer and
    /// honggfuzz), or `memory` (`MSan`; C on every userspace engine, C++ on
    /// libFuzzer and honggfuzz). Baked into the
    /// harness binary; runs over the promoted harness record its sanitizer. Overrides the configured
    /// `fuzzing.default_sanitizer` for this build.
    #[arg(long)]
    pub(crate) sanitizer: Option<String>,
    /// AFL++ only: also build the `CmpLog` companion binary
    /// (`AFL_LLVM_CMPLOG=1`) for redqueen input-to-state solving; a
    /// `run`/`campaign`/`fuzz --cmplog` then drives it via `afl-fuzz -c`.
    #[arg(long)]
    pub(crate) cmplog: bool,
    /// AFL++ only: draft the harness in persistent mode -- it owns `main` and
    /// the forkserver loop (`__AFL_INIT` + `__AFL_LOOP(N)`) with an explicit
    /// per-iteration state reset, for stateful or slow-to-initialize targets.
    /// The build links no libFuzzer driver. See
    /// `docs/standards/HARNESS_STANDARD.md` (persistent mode).
    #[arg(long)]
    pub(crate) persistent: bool,
}

/// Controls for emitting harness drafts without execution.
#[derive(clap::Args)]
pub(crate) struct HarnessDraftArgs {
    /// Emit the draft as JSON; never compile, refine, repair or promote.
    #[arg(long, requires = "draft_only", conflicts_with_all = ["repair", "refine", "promote"])]
    pub(crate) json: bool,
    /// Skip compile and smoke fuzz (draft only).
    #[arg(long)]
    pub(crate) draft_only: bool,
}

/// Run a fuzz campaign.
#[derive(clap::Args)]
pub(crate) struct RunArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol. Required unless `--replay` is given (the recorded
    /// run carries its target).
    #[arg(long, required_unless_present = "replay")]
    pub(crate) target: Option<String>,
    /// Fuzzing engine. Required unless `--replay` is given.
    #[arg(long, required_unless_present = "replay")]
    pub(crate) engine: Option<String>,
    /// Target language (c, cpp, rust, go, python, java, javascript). Omitted,
    /// the run uses the active harness's own language. An explicit value cannot
    /// combine with `--replay`: the recorded run carries its own language.
    #[arg(long, conflicts_with = "replay")]
    pub(crate) lang: Option<String>,
    /// Duration (e.g. 60m). Defaults to the configured fuzzing duration. A
    /// replay runs the recorded duration, so this cannot combine with
    /// `--replay`.
    #[arg(long, conflicts_with = "replay")]
    pub(crate) duration: Option<String>,
    /// CPU allocation for this run (engine workers where the engine supports
    /// them). Must not exceed the configured `fuzzing.sandbox.max_cpus`;
    /// omitted means the configured allocation. A replay runs the recorded
    /// allocation, so this cannot combine with `--replay`.
    #[arg(long, conflicts_with = "replay")]
    pub(crate) cpus: Option<u32>,
    /// Per-input timeout in milliseconds: one input running longer is a hang
    /// finding (AFL++ `-t`, libFuzzer `-timeout`, honggfuzz `--timeout`).
    /// Overrides the configured `fuzzing.default_timeout_ms` for this run.
    #[arg(long, conflicts_with = "replay")]
    pub(crate) timeout_ms: Option<u64>,
    /// RNG seed for this run (libFuzzer `-seed=`, `afl-fuzz -s`). Omitted, the
    /// service derives a fresh nonzero seed from the run id. Zero is refused
    /// for libFuzzer, which reads `-seed=0` as "generate a random seed".
    /// Engines without a fixed-seed knob (honggfuzz) record the seed without
    /// dispatching an invented flag. A fixed seed does not promise
    /// deterministic coverage.
    #[arg(long, conflicts_with = "replay")]
    pub(crate) seed: Option<u64>,
    /// AFL++ only: continue the most recent compatible AFL++ session (same
    /// target and harness binary) instead of cold-starting -- the prior output
    /// tree is copied into this run's staging and afl-fuzz resumes it in place
    /// (`AFL_AUTORESUME`). With no prior session this run cold-starts.
    /// Overrides the configured `fuzzing.default_resume`.
    #[arg(long, conflicts_with = "replay")]
    pub(crate) resume: bool,
    /// Assert the sanitizer the promoted harness was built with
    /// (`address`|`undefined`|`memory`|`thread`): a mismatch fails before any
    /// engine starts,
    /// telling you to rebuild the harness with that sanitizer. Omitted means
    /// unconstrained -- the run records the harness's own sanitizer.
    #[arg(long, conflicts_with = "replay")]
    pub(crate) sanitizer: Option<String>,
    /// AFL++ only: drive the promoted harness's recorded `CmpLog` companion
    /// (`afl-fuzz -c`) so redqueen input-to-state solving cracks magic-byte
    /// and multi-byte comparisons. Requires a harness built with
    /// `oxfuzz harness --cmplog`; the run fails before launch otherwise.
    /// Trades throughput for comparison solving.
    #[arg(long, conflicts_with = "replay")]
    pub(crate) cmplog: bool,
    /// Replay a persisted run with its recorded engine, duration, and
    /// deterministic seed.
    #[arg(long)]
    pub(crate) replay: Option<String>,
    /// Store this dictionary file for the target before the run (the same
    /// operation as `oxfuzz dict --set`); its tokens lead the run dictionary
    /// of this and every later run.
    #[arg(long, value_name = "FILE", conflicts_with = "replay")]
    pub(crate) dict: Option<PathBuf>,
    /// How this run may use the model. It reaches two places: the LLM seed
    /// corpus and the run dictionary. `off` calls no model at all (heuristic
    /// seeds, no dictionary enrichment); `require` refuses to start when no
    /// provider is configured or all are frozen, and a failed dictionary
    /// enrichment then fails the run instead of silently degrading it. A
    /// replay consults no model, so the flag cannot combine with it.
    #[arg(
        long,
        value_enum,
        default_value_t = AiOption::Auto,
        conflicts_with = "replay"
    )]
    pub(crate) ai: AiOption,
}

/// List, inspect, and stop fuzz runs.
#[derive(clap::Args)]
pub(crate) struct RunsArgs {
    #[command(subcommand)]
    pub(crate) op: RunsOp,
}

#[derive(Subcommand)]
pub(crate) enum RunsOp {
    /// List persisted runs, newest first.
    List {
        /// Restrict the listing to this project root.
        #[arg(long)]
        project: Option<PathBuf>,
        /// Show only runs still in flight (pending or running).
        #[arg(long)]
        active: bool,
        /// Emit the service-owned rows as JSON.
        #[arg(long)]
        json: bool,
        /// Maximum number of rows to print.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Show one run's full record and latest persisted metrics.
    Status {
        /// Run UUID, or an unambiguous prefix of one.
        id: String,
        /// Emit the service-owned detail view as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Cooperatively cancel a running run owned by this process.
    Stop {
        /// Run UUID, or an unambiguous prefix of one.
        id: String,
    },
    /// Compare two runs' retained covered edge sets: exact counts of edges
    /// only the baseline covered (lost), only the other covered (gained),
    /// shared, and in the union, plus a capped sample of the lost/gained edge
    /// ids. Both runs need a captured edge set: AFL++ campaign runs capture
    /// one at run end and at closeout; `runs capture-edges` captures one on
    /// demand while the run's retained corpus and binary are still staged.
    #[cfg(feature = "run-closeout")]
    Diff {
        /// Baseline run UUID, or an unambiguous prefix of one.
        a: String,
        /// Run to compare against the baseline (UUID or prefix).
        b: String,
        /// Emit the service-owned report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Capture a terminal AFL++ campaign run's covered edge set now, by
    /// replaying its retained corpus through afl-showmap in the sandbox. A run
    /// that already retains a set is reported without re-measurement.
    #[cfg(feature = "run-closeout")]
    CaptureEdges {
        /// Run UUID, or an unambiguous prefix of one.
        id: String,
        /// Emit the service-owned capture view as JSON.
        #[arg(long)]
        json: bool,
    },
}

/// Run an approved campaign: discover -> require promoted harness -> seed
/// -> run -> triage, end to end.
#[derive(clap::Args)]
pub(crate) struct CampaignArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol to fuzz. Omit to auto-pick the top-ranked target.
    #[arg(long)]
    pub(crate) target: Option<String>,
    /// Fuzzing engine.
    #[arg(long, default_value = "libfuzzer")]
    pub(crate) engine: String,
    /// Target language: c (default), cpp, rust, go, python, java, or
    /// javascript. Go, Python, Java and JavaScript campaigns use their own
    /// engines, which the operator enables under `[fuzzing] enabled_engines`.
    #[arg(long, default_value = "c")]
    pub(crate) lang: String,
    /// Per-iteration fuzz duration in seconds.
    #[arg(long, default_value_t = 60)]
    pub(crate) duration_secs: u64,
    /// Per-input timeout in milliseconds for each campaign iteration: one
    /// input running longer is a hang finding (AFL++ `-t`, libFuzzer
    /// `-timeout`, honggfuzz `--timeout`). Overrides the configured
    /// `fuzzing.default_timeout_ms`.
    #[arg(long)]
    pub(crate) timeout_ms: Option<u64>,
    /// RNG seed applied to every iteration of this campaign (libFuzzer
    /// `-seed=`, `afl-fuzz -s`). Omitted, each iteration's run derives a
    /// fresh nonzero seed from its run id. Zero is refused for libFuzzer,
    /// which reads `-seed=0` as "generate a random seed"; honggfuzz records
    /// the seed without a flag. A fixed seed does not promise deterministic
    /// coverage.
    #[arg(long)]
    pub(crate) seed: Option<u64>,
    /// AFL++ only: continue the most recent compatible AFL++ session (same
    /// target and harness binary) instead of cold-starting. Applies to every
    /// iteration: iteration N continues the output tree iteration N-1
    /// produced. Overrides the configured `fuzzing.default_resume`.
    #[arg(long)]
    pub(crate) resume: bool,
    /// Assert the sanitizer the promoted harness was built with
    /// (`address`|`undefined`|`memory`|`thread`): a mismatch fails before any
    /// iteration starts.
    /// Omitted means unconstrained -- each iteration records the harness's own
    /// sanitizer.
    #[arg(long)]
    pub(crate) sanitizer: Option<String>,
    /// AFL++ only: every iteration drives the promoted harness's recorded
    /// `CmpLog` companion (`afl-fuzz -c`). Requires a harness built with
    /// `oxfuzz harness --cmplog`; the campaign fails before launch otherwise.
    #[arg(long)]
    pub(crate) cmplog: bool,
    /// Max run -> triage iterations.
    #[arg(long, default_value_t = 3)]
    pub(crate) iterations: usize,
    /// How the campaign may use the model. It reaches one in four places:
    /// seed generation, the run dictionary, triage bug reports, and the
    /// coverage-plateau harness refine. (Target auto-pick is a
    /// deterministic fit-score sort, not a model call.) `off` calls no
    /// model at all; `require` refuses to start when none is configured or
    /// all are frozen, but cannot promise a mid-run outage did not degrade
    /// a step, since each one warns and continues by design.
    #[arg(long, value_enum, default_value_t = AiOption::Auto)]
    pub(crate) ai: AiOption,
}

/// Point-and-go onboarding: discover -> harness -> smoke -> promote -> campaign.
///
/// One command runs the whole pipeline. The only pause is the human promotion
/// gate: after the harness is drafted, compiled, and smoke-qualified, promoting
/// it asks for approval (on a terminal, an interactive y/n/always prompt), and
/// a denial stops the pipeline before any campaign -- `oxfuzz fuzz` never falls
/// back to running an un-promoted harness. Re-running on a project whose target
/// already has a promoted harness for the engine reuses that revision (no
/// re-draft, no re-approval) unless `--fresh` forces a full re-qualification.
#[derive(clap::Args)]
pub(crate) struct FuzzArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol. Omit to auto-pick the highest-fit candidate the engine
    /// can drive; languages without a harness path (go, python) are never
    /// auto-picked.
    #[arg(long)]
    pub(crate) target: Option<String>,
    /// Frozen UTF-8 harness source; compile exactly these bytes without drafting or repair.
    #[arg(long, requires_all = ["target", "harness_sha256"])]
    pub(crate) harness_source: Option<PathBuf>,
    /// Expected lowercase SHA-256 of the frozen source bytes.
    #[arg(long, requires_all = ["target", "harness_source"])]
    pub(crate) harness_sha256: Option<String>,
    /// Fuzzing engine.
    #[arg(long, default_value = "libfuzzer")]
    pub(crate) engine: String,
    /// Target language (c, cpp, rust, go, python, java, javascript). Omit to scan every
    /// discoverable language and let the picked candidate carry its own.
    #[arg(long)]
    pub(crate) lang: Option<String>,
    /// Per-iteration fuzz duration in seconds.
    #[arg(long, default_value_t = 60)]
    pub(crate) duration_secs: u64,
    /// Max run -> triage iterations.
    #[arg(long, default_value_t = 3)]
    pub(crate) iterations: usize,
    /// Per-input timeout in milliseconds for each campaign iteration: one
    /// input running longer is a hang finding (AFL++ `-t`, libFuzzer
    /// `-timeout`, honggfuzz `--timeout`). Overrides the configured
    /// `fuzzing.default_timeout_ms`.
    #[arg(long)]
    pub(crate) timeout_ms: Option<u64>,
    /// RNG seed applied to every iteration of the campaign stage (libFuzzer
    /// `-seed=`, `afl-fuzz -s`). Omitted, each iteration's run derives a
    /// fresh nonzero seed from its run id. Zero is refused for libFuzzer,
    /// which reads `-seed=0` as "generate a random seed"; honggfuzz records
    /// the seed without a flag. A fixed seed does not promise deterministic
    /// coverage.
    #[arg(long)]
    pub(crate) seed: Option<u64>,
    /// Sanitizer for a freshly built harness, and the asserted sanitizer of a
    /// reused promoted one: `address` (default), `undefined` (`UBSan`,
    /// halt-on-error), `thread` (C and C++ on libFuzzer and honggfuzz), or
    /// `memory` (C on every userspace engine, C++ on libFuzzer and
    /// honggfuzz). A promoted harness built with the other sanitizer is
    /// not reused -- the pipeline drafts and qualifies a fresh revision.
    /// Overrides the configured `fuzzing.default_sanitizer` for this pipeline.
    #[arg(long)]
    pub(crate) sanitizer: Option<String>,
    /// How the pipeline may use the model: harness drafting, campaign seed
    /// generation, the run dictionary, and triage bug reports. (Target
    /// auto-pick is a deterministic fit-score sort, not a model call.)
    /// `off` calls no model at all; `require` refuses to start when none is
    /// configured or all are frozen, but cannot promise a mid-run outage did
    /// not degrade a step, since each one warns and continues by design.
    #[arg(long, value_enum, default_value_t = AiOption::Auto)]
    pub(crate) ai: AiOption,
    /// AFL++ only: build a fresh harness with its `CmpLog` companion and drive
    /// it (`afl-fuzz -c`) in every campaign iteration. A promoted harness
    /// without a recorded companion is rebuilt, not reused.
    #[arg(long)]
    pub(crate) cmplog: bool,
    #[command(flatten)]
    pub(crate) switches: FuzzSwitchArgs,
    /// Emit the pipeline outcome as JSON on stdout; stage headers and the live
    /// status line move to stderr so stdout stays machine-readable.
    #[arg(long)]
    pub(crate) json: bool,
}

/// The behavior switches of the onboarding pipeline (`oxfuzz fuzz`), grouped
/// so the command surface stays readable.
#[derive(clap::Args)]
pub(crate) struct FuzzSwitchArgs {
    /// Smoke-qualify WITHOUT the independent LLM pre-execution review, for
    /// offline work or hosts without a provider key. The bypass is persisted
    /// as a marked review record and a guardrail audit row, and human
    /// promotion is still required; without the model review, only the
    /// 17-rule lexical lint and your own approval stand between the generated
    /// harness and the sandbox. See `docs/guides/SAFETY_MODEL.md`.
    #[arg(long)]
    pub(crate) no_llm_review: bool,
    /// Re-draft and re-qualify even when a promoted harness for the chosen
    /// target and engine already exists.
    #[arg(long)]
    pub(crate) fresh: bool,
    /// AFL++ only: continue the most recent compatible AFL++ session (same
    /// target and harness binary) instead of cold-starting. Applies to every
    /// campaign iteration. Overrides the configured `fuzzing.default_resume`.
    #[arg(long)]
    pub(crate) resume: bool,
}

/// Triage crashes from a run.
#[derive(clap::Args)]
pub(crate) struct TriageArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// How triage may use the model. It reaches two places: the bug-report
    /// drafts and the advisory per-crash verification verdicts. `off`
    /// ingests and persists crashes with no model calls; `require` makes a
    /// missing provider or a failed verdict call fail the command instead
    /// of silently omitting verdicts.
    #[arg(long, value_enum, default_value_t = AiOption::Auto)]
    pub(crate) ai: AiOption,
    /// Record that you reviewed this held input-independent finding and the
    /// harness uses the API validly, releasing it to SARIF and `DefectDojo`.
    /// Runs no triage.
    #[arg(long, value_name = "FINDING_ID", conflicts_with_all = ["hold_usage", "repair_harness"])]
    pub(crate) accept_usage: Option<uuid::Uuid>,
    /// Withdraw a recorded usage review, holding the finding again. Runs no
    /// triage.
    #[arg(long, value_name = "FINDING_ID", conflicts_with = "repair_harness")]
    pub(crate) hold_usage: Option<uuid::Uuid>,
    /// Ask the model to repair the harness behind this finding. A changed
    /// harness compiles as a proposal that replaces nothing; adopt it with
    /// `oxfuzz harness --adopt`. Runs no triage.
    #[arg(long, value_name = "FINDING_ID")]
    pub(crate) repair_harness: Option<uuid::Uuid>,
}

/// Manage the fuzzing corpus for a target.
#[derive(clap::Args)]
pub(crate) struct CorpusArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// Operation to run on the corpus.
    #[arg(long, value_enum)]
    pub(crate) op: CorpusOp,
    /// Target language the target was discovered under (c, cpp, rust, go,
    /// python, java, javascript). Defaults to c. The LLM seed and regeneration paths discover
    /// and resolve the target in this language.
    #[arg(long, default_value = "c")]
    pub(crate) lang: String,
    /// Source directory for `import` (an external corpus, e.g. OSS-Fuzz).
    /// Only `--op import` reads it.
    #[arg(long)]
    pub(crate) from: Option<PathBuf>,
}

/// A corpus operation selectable with `oxfuzz corpus --op`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum CorpusOp {
    Seed,
    Llmseed,
    Grow,
    Prune,
    Cprune,
    AflCmin,
    Survival,
    Regen,
    #[value(alias = "cmin")]
    Minimize,
    Absorb,
    #[cfg(feature = "concolic-enrichment")]
    Concolic,
    Import,
    List,
}

/// Report line/function/region coverage for a target's corpus.
#[derive(clap::Args)]
pub(crate) struct CoverageArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// Also write the line-by-line coverage as an lcov tracefile (for
    /// `genhtml`, Codecov, or an editor gutter).
    #[arg(long, value_name = "FILE")]
    pub(crate) lcov: Option<PathBuf>,
    /// Also write the line-by-line coverage as one self-contained HTML page.
    #[arg(long, value_name = "FILE")]
    pub(crate) html: Option<PathBuf>,
}

/// Audit which claims about a finished run its retained evidence supports.
/// Reads only; starts no build, run, or coverage measurement.
#[cfg(feature = "campaign-trust")]
#[derive(clap::Args)]
pub(crate) struct TrustArgs {
    /// Run identifier to audit.
    #[arg(long)]
    pub(crate) run: String,
}

/// Rank entry points no retained coverage measurement has ever covered.
/// Reads cached measurements; never triggers one.
#[cfg(feature = "unreached-surface")]
#[derive(clap::Args)]
pub(crate) struct UnreachedArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Source language.
    #[arg(long, default_value = "c")]
    pub(crate) lang: String,
}

/// Attribute every discovered target against retained coverage and order
/// the result for the next harness: untouched first, partial frontier
/// next, saturated last. Reads cached measurements; never triggers one.
#[cfg(feature = "unreached-surface")]
#[derive(clap::Args)]
pub(crate) struct AttributionArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Source language.
    #[arg(long, default_value = "c")]
    pub(crate) lang: String,
}

/// Report campaign health conditions for a run. Reads retained state;
/// never stops, restarts, or resizes a campaign.
#[cfg(feature = "campaign-health")]
#[derive(clap::Args)]
pub(crate) struct HealthArgs {
    /// Run identifier to assess.
    #[arg(long)]
    pub(crate) run: String,
}

/// Run the post-run analysis chain for a finished run: triage, minimize,
/// corpus absorb, edge set, disposition, trust report. Resumes at
/// the first step that never finished.
#[cfg(feature = "run-closeout")]
#[derive(clap::Args)]
pub(crate) struct CloseoutArgs {
    /// Run identifier to close out.
    #[arg(long)]
    pub(crate) run: String,
}

/// Manage durable harness work orders.
#[cfg(feature = "harness-work-order")]
#[derive(clap::Args)]
pub(crate) struct WorkOrderArgs {
    #[command(subcommand)]
    pub(crate) command: crate::work_order::WorkOrderCommand,
}

/// CI gate: short fuzz of an already promoted harness + triage; write SARIF
/// and exit non-zero if any crash is found. Intended for PR pipelines.
#[derive(clap::Args)]
pub(crate) struct CiArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// Fuzzing engine. Defaults to libfuzzer.
    #[arg(long, default_value = "libfuzzer")]
    pub(crate) engine: String,
    /// Fuzz duration (e.g. 120s, 5m). Defaults to 120s.
    #[arg(long, default_value = "120s")]
    pub(crate) duration: String,
    /// SARIF output path. Defaults to `oxfuzz.sarif`.
    #[arg(long, default_value = "oxfuzz.sarif")]
    pub(crate) sarif: PathBuf,
    /// How the gate may use the model. It reaches one in two places: the
    /// run dictionary and triage bug reports. (Its seeds are the heuristic
    /// generator, not the model.) `off` calls no model at all; `require`
    /// refuses to start when none is configured or all are frozen. `off` is
    /// the exact side of this flag: a CI gate that must not spend tokens
    /// wants it.
    #[arg(long, value_enum, default_value_t = AiOption::Auto)]
    pub(crate) ai: AiOption,
}

/// Export the latest run's crashes as SARIF (`GitHub` code scanning).
#[derive(clap::Args)]
pub(crate) struct SarifArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// Write SARIF to this file instead of stdout.
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
}

/// Export a self-contained reproduction bundle (harness + crash input +
/// REPRODUCE.md) for a crash from the target's latest run.
#[derive(clap::Args)]
pub(crate) struct ReproArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// Fuzzing engine. Defaults to libfuzzer.
    #[arg(long, default_value = "libfuzzer")]
    pub(crate) engine: String,
    /// Target language (c, cpp, rust, go, python, java, javascript). Defaults to c.
    #[arg(long, default_value = "c")]
    pub(crate) lang: String,
    /// Crash id (or unique prefix) to bundle; defaults to the first crash.
    #[arg(long)]
    pub(crate) crash: Option<String>,
    /// Output directory for the bundle.
    #[arg(long, default_value = "oxfuzz_repro")]
    pub(crate) out: PathBuf,
}

/// Push the latest run's triaged crashes to `DefectDojo` as findings.
#[derive(clap::Args)]
pub(crate) struct DefectdojoArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol (used as the `DefectDojo` test title). Optional.
    #[arg(long)]
    pub(crate) target: Option<String>,
    /// Only verify the configured URL + token; do not push.
    #[arg(long)]
    pub(crate) test: bool,
}

/// Draft or file one crash as an issue in the repository named by
/// `config/issue_tracker.toml`.
#[derive(clap::Args)]
pub(crate) struct IssueArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Crash id (the full UUID `oxfuzz triage` prints). Required unless
    /// `--test` is given.
    #[arg(long, required_unless_present = "test")]
    pub(crate) crash: Option<String>,
    /// Print the issue title, labels, body, and a prefilled new-issue URL
    /// without filing anything.
    #[arg(long, conflicts_with = "test")]
    pub(crate) draft: bool,
    /// Only verify the configured repository and token; file nothing.
    #[arg(long)]
    pub(crate) test: bool,
}

/// Run a syzkaller kernel campaign in the sandbox. The kernel image must be
/// built with coverage (KCOV) for the sandbox image's architecture, and the
/// rootfs must accept the SSH key. Without `/dev/kvm` the VMs run under
/// emulation, which is correct but slow.
#[derive(clap::Args)]
pub(crate) struct KernelArgs {
    /// Project directory the campaign is recorded against.
    pub(crate) project: PathBuf,
    /// The coverage-instrumented kernel image (`bzImage`, or `Image` on
    /// arm64).
    #[arg(long, required_unless_present = "manager_cfg")]
    pub(crate) kernel_image: Option<PathBuf>,
    /// The rootfs disk image the VMs boot. It is copied before a VM writes
    /// to it.
    #[arg(long, required_unless_present = "manager_cfg")]
    pub(crate) rootfs: Option<PathBuf>,
    /// The SSH private key that logs in to the rootfs as root.
    #[arg(long)]
    pub(crate) ssh_key: Option<PathBuf>,
    /// An existing syz-manager configuration. Its paths and VM sizing are
    /// rewritten to the managed ones; `--kernel-image`, `--rootfs` and
    /// `--ssh-key` override what it names.
    #[arg(long)]
    pub(crate) manager_cfg: Option<PathBuf>,
    /// Number of fuzzing VMs, at most four. Defaults to two.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=4))]
    pub(crate) vms: Option<u32>,
    /// Kernel architecture (`amd64` or `arm64`). Defaults to the sandbox
    /// platform.
    #[arg(long)]
    pub(crate) arch: Option<String>,
    /// How long to fuzz (for example 30m, 1h).
    #[arg(long, default_value = "1h")]
    pub(crate) duration: String,
    /// Print the result as JSON; progress goes to standard error.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Fuzz an uninstrumented Linux ELF executable in the sandbox with AFL++
/// QEMU mode, then keep and replay the crashing inputs. The binary must be
/// built for the sandbox image's architecture.
#[cfg(feature = "binary-only-fuzzing")]
#[derive(clap::Args)]
pub(crate) struct BinaryArgs {
    /// Project directory the session belongs to.
    pub(crate) project: PathBuf,
    /// The ELF executable to fuzz.
    #[arg(long)]
    pub(crate) binary: PathBuf,
    /// How the target takes its input.
    #[command(flatten)]
    pub(crate) input: BinaryInputFlags,
    /// A flat directory of seed inputs.
    #[arg(long)]
    pub(crate) seeds: Option<PathBuf>,
    /// A flat directory of shared objects the target loads.
    #[arg(long)]
    pub(crate) libs: Option<PathBuf>,
    /// How long to fuzz (for example 60s, 10m, 1h).
    #[arg(long, default_value = "60s")]
    pub(crate) duration: String,
    /// Per-input timeout in milliseconds.
    #[arg(long, default_value_t = 1000)]
    pub(crate) timeout_ms: u64,
    /// An AFL++ dictionary file (`name="token"` lines) passed to the fuzzer.
    #[arg(long = "dict")]
    pub(crate) dictionary: Option<PathBuf>,
    /// Seed the corpus from an earlier session of the same binary (its id).
    #[arg(long)]
    pub(crate) continue_from: Option<uuid::Uuid>,
    /// Split multi-byte comparisons in the emulator (`AFL_COMPCOV_LEVEL=2`).
    #[arg(long)]
    pub(crate) compcov: bool,
    /// Persistent mode: loop on this function (a name such as main, or a
    /// module offset such as 0x9d8) instead of a process per input. File
    /// input only.
    #[arg(long, value_name = "ENTRY")]
    pub(crate) persistent: Option<String>,
    /// Inputs per process in persistent mode.
    #[arg(long, default_value_t = 1000, requires = "persistent")]
    pub(crate) persistent_iterations: u32,
    /// In persistent mode, also restore writable memory each iteration.
    #[arg(long, requires = "persistent")]
    pub(crate) restore_memory: bool,
    /// One argument the target runs with, after its program name; repeat it
    /// for several, in order. For file input `@@` marks where the input file
    /// goes, as in `--arg -D --arg -j --arg @@`; without one the file comes
    /// last. Fuzzing, replay, and minimization all use the same arguments.
    #[arg(long = "arg", value_name = "ARG", allow_hyphen_values = true)]
    pub(crate) target_args: Vec<String>,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

/// How an `oxfuzz binary` target takes its input. With no flag it reads the
/// file named by its one argument.
#[cfg(feature = "binary-only-fuzzing")]
#[derive(clap::Args, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BinaryInputFlags {
    /// The target reads its input from standard input instead of from the
    /// file named by its one argument.
    #[arg(long)]
    pub(crate) stdin: bool,
    /// The target is a server: deliver the input as the first connection it
    /// accepts on a stream socket, or as the datagrams it receives on a
    /// datagram socket. Dynamically linked targets only.
    #[arg(long, conflicts_with = "stdin")]
    pub(crate) socket: bool,
    /// The target is a server (as with `--socket`) and the input is a
    /// sequence of messages separated by the bytes FF FE FD FC. Each message
    /// is sent after the server has read the one before, so a stateful
    /// exchange can be fuzzed step by step.
    #[arg(long, conflicts_with = "stdin")]
    pub(crate) messages: bool,
}

/// Draft or file one finding of an `oxfuzz binary` session as an issue in
/// the repository named by `config/issue_tracker.toml`. The finding is read
/// from the session's own report; a finding whose stack signature was
/// already filed returns that issue.
#[cfg(feature = "binary-only-fuzzing")]
#[derive(clap::Args)]
pub(crate) struct BinaryIssueArgs {
    /// Project directory the session belongs to.
    pub(crate) project: PathBuf,
    /// The `report.json` in the session directory `oxfuzz binary` printed.
    #[arg(long)]
    pub(crate) report: PathBuf,
    /// The finding, by at least 8 hex digits of its input sha256.
    #[arg(long)]
    pub(crate) finding: String,
    /// Print the issue title, labels, body, and a prefilled new-issue URL
    /// without filing anything.
    #[arg(long)]
    pub(crate) draft: bool,
}

/// Bisect a triaged crash over git history: build the promoted harness
/// against each tested commit in the sandbox and replay the crash input.
/// History is read as stored objects; the checkout is not changed.
#[cfg(feature = "crash-bisection")]
#[derive(clap::Args)]
pub(crate) struct BisectArgs {
    /// Project root path (a git repository).
    pub(crate) project: PathBuf,
    /// Target symbol the crash belongs to.
    #[arg(long)]
    pub(crate) target: String,
    /// Crash id (the full UUID `oxfuzz triage` prints).
    #[arg(long)]
    pub(crate) crash: String,
    /// A revision at which the input does not crash.
    #[arg(long)]
    pub(crate) good: String,
    /// A revision at which the input crashes.
    #[arg(long, default_value = "HEAD")]
    pub(crate) bad: String,
    /// Print the result as JSON.
    #[arg(long)]
    pub(crate) json: bool,
}

/// Manage the operator-supplied fuzzing dictionary of a target. With neither
/// `--set` nor `--clear`, prints the stored dictionary.
#[derive(clap::Args)]
pub(crate) struct DictArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// Dictionary file in AFL++/libFuzzer format (`"token"` or
    /// `name="token"` per line; `\\`, `\"`, `\xNN` escapes). Its tokens lead
    /// the dictionary of every later run of the target.
    #[arg(long, value_name = "FILE", conflicts_with = "clear")]
    pub(crate) set: Option<PathBuf>,
    /// Remove the stored dictionary.
    #[arg(long)]
    pub(crate) clear: bool,
}

/// Alert the webhook named by `config/notifications.toml` when the latest run
/// of a target has crashes. The alert carries the project directory name, the
/// target, and the crash count.
#[cfg(feature = "crash-alerts")]
#[derive(clap::Args)]
pub(crate) struct NotifyArgs {
    /// Project root path. Required unless `--test` is given.
    #[arg(required_unless_present = "test")]
    pub(crate) project: Option<PathBuf>,
    /// Target symbol whose latest run is reported. Required unless `--test`
    /// is given.
    #[arg(long, required_unless_present = "test")]
    pub(crate) target: Option<String>,
    /// Only post a connection test that carries no project data.
    #[arg(long)]
    pub(crate) test: bool,
}

/// Export a reproducibility/evidence bundle for hand-off and CI artifacts.
#[derive(clap::Args)]
pub(crate) struct ExportArgs {
    /// Optional project root; omit to export all persisted projects.
    pub(crate) project: Option<PathBuf>,
    /// Output JSON bundle path.
    #[arg(short, long, default_value = "oxfuzz_export.json")]
    pub(crate) output: PathBuf,
}

/// Replay stored crashes against the current harness (regression check).
///
/// Exits non-zero when a stored crash still reproduces, so it can gate CI.
#[derive(clap::Args)]
pub(crate) struct RegressArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
}

/// Ingest a document (PDF/Office/HTML/...) into the project knowledge base.
#[derive(clap::Args)]
pub(crate) struct IngestArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Document file to convert and index.
    #[arg(long)]
    pub(crate) file: PathBuf,
}

/// Compose a detailed Markdown campaign report for a target.
#[derive(clap::Args)]
pub(crate) struct ReportArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target symbol.
    #[arg(long)]
    pub(crate) target: String,
    /// Write the report to this file instead of stdout.
    #[arg(long)]
    pub(crate) out: Option<PathBuf>,
    /// Report language: en or zh. Defaults to en.
    ///
    /// Named `--report-lang` rather than `--lang` because `--lang` already
    /// means the target's source language on `discover` and `harness`.
    #[arg(long, default_value = "en")]
    pub(crate) report_lang: String,
}

/// Start the web server (REST API).
#[derive(clap::Args)]
pub(crate) struct ServeArgs {
    /// IP address to listen on. Non-loopback addresses require `HF_WEB_TOKEN`.
    #[arg(long, default_value = "127.0.0.1")]
    pub(crate) host: std::net::IpAddr,
    /// Port to listen on.
    #[arg(long, default_value = "8081")]
    pub(crate) port: u16,
}

/// Authorize a running server to act on work restored after a restart.
///
/// A scheduler starts disarmed on every process start: recovery restores
/// what it was doing, and missed occurrences a catch-up or backfill policy
/// would replay are held rather than fired. This releases them.
#[derive(clap::Args)]
pub(crate) struct ArmArgs {
    /// Base URL of the running oxfuzz server.
    #[arg(long, default_value = "http://127.0.0.1:8081")]
    pub(crate) url: String,
    /// Withdraw authorization instead of granting it.
    #[arg(long, conflicts_with = "status")]
    pub(crate) off: bool,
    /// Report whether the server is armed, changing nothing.
    #[arg(long)]
    pub(crate) status: bool,
}

/// Launch the TUI (terminal user interface).
#[derive(clap::Args)]
pub(crate) struct TuiArgs {
    /// Project root path.
    pub(crate) project: PathBuf,
    /// Target language (c, cpp, rust, go, python, java, javascript).
    #[arg(long, default_value = "c")]
    pub(crate) lang: hf_service::TargetLanguage,
}

/// Run one autonomous agent turn over a project (the same agent loop the
/// GUI and web API use). Requires an LLM provider (see `providers.toml`).
#[derive(clap::Args)]
pub(crate) struct AgentArgs {
    /// The user message / instruction for the agent.
    pub(crate) message: String,
    /// Project root the agent operates on.
    #[arg(long)]
    pub(crate) project: Option<PathBuf>,
    /// Agent definition id (default: the orchestrator).
    #[arg(long)]
    pub(crate) agent: Option<String>,
}

/// Knowledge-base operations (see also `ingest`).
#[derive(clap::Args)]
pub(crate) struct KnowledgeArgs {
    #[command(subcommand)]
    pub(crate) op: KnowledgeOp,
}

/// Campaign scheduling for headless recurring runs.
#[derive(clap::Args)]
pub(crate) struct ScheduleArgs {
    #[command(subcommand)]
    pub(crate) op: ScheduleOp,
}

/// Chat session management.
#[derive(clap::Args)]
pub(crate) struct SessionArgs {
    #[command(subcommand)]
    pub(crate) op: SessionOp,
}

/// Inspect and manage LLM providers. With no subcommand, list provider
/// ids with their frozen/healthy state.
#[derive(clap::Args)]
pub(crate) struct ProvidersArgs {
    #[command(subcommand)]
    pub(crate) op: Option<ProvidersOp>,
}

/// Guardrail policy audit trail.
#[derive(clap::Args)]
pub(crate) struct PolicyArgs {
    #[command(subcommand)]
    pub(crate) op: PolicyOp,
}

/// Sandboxed automotive protocol analysis and replay preparation.
#[cfg(feature = "automotive-scapy")]
#[derive(clap::Args)]
pub(crate) struct AutomotiveArgs {
    #[command(subcommand)]
    pub(crate) op: AutomotiveOp,
}

#[cfg(feature = "automotive-scapy")]
#[derive(Subcommand)]
pub(crate) enum AutomotiveOp {
    /// Print the validated automotive policy as JSON.
    Settings,
    /// Enable the runtime automotive policy without changing its limits.
    Enable,
    /// Disable the runtime automotive policy.
    Disable,
    /// Inspect capabilities of the configured pinned sidecar.
    Capabilities { project: PathBuf },
    /// Analyze an immutable PCAP capture.
    Analyze {
        project: PathBuf,
        #[arg(long)]
        protocol: String,
        #[arg(long)]
        capture: PathBuf,
    },
    /// Import and analyze a CAN log offline (`candump`, `vector_asc`, `crtd`,
    /// `gvret_csv`), optionally decoding signals with a DBC database. Prints JSON.
    Import {
        capture: PathBuf,
        #[arg(long, default_value = "candump")]
        format: String,
        #[arg(long)]
        dbc: Option<PathBuf>,
    },
    /// Compare two CAN logs of the same format offline and report per-id
    /// differences. Prints JSON.
    Diff {
        first: PathBuf,
        second: PathBuf,
        #[arg(long, default_value = "candump")]
        format: String,
    },
    /// Run a bounded, read-only live capture ("monitor"/sniffer) on an
    /// allowlisted virtual CAN interface. Retains the captured evidence.
    ///
    /// The bus is private to the run and starts empty, so `--simulator` is
    /// required.
    Monitor {
        project: PathBuf,
        #[arg(long, default_value = "vcan0")]
        interface: String,
        #[arg(long, default_value = "can")]
        protocol: String,
        /// How long to listen, in seconds (10 by default).
        #[arg(long)]
        seconds: Option<u64>,
        /// Program in the project that answers on the private virtual bus
        /// (`.py`, or a Linux executable). It gets the interface as its first
        /// argument and must print READY once it is listening.
        #[arg(long, value_name = "FILE")]
        simulator: Option<PathBuf>,
    },
    /// Run a read-only UDS ECU/service discovery scan on a virtual CAN
    /// interface. Only read-only discovery services are permitted. Prints JSON.
    ///
    /// The bus is private to the run and starts empty, so `--simulator` is
    /// required.
    Scan {
        project: PathBuf,
        #[arg(long, default_value = "vcan0")]
        interface: String,
        /// Comma-separated request arbitration ids (hex `0x` accepted).
        #[arg(long, default_value = "0x7e0")]
        request_ids: String,
        /// Comma-separated read-only service ids (hex `0x` accepted).
        #[arg(long, default_value = "0x3e,0x22")]
        services: String,
        /// Program in the project that answers on the private virtual bus
        /// (`.py`, or a Linux executable). It gets the interface as its first
        /// argument and must print READY once it is listening.
        #[arg(long, value_name = "FILE")]
        simulator: Option<PathBuf>,
    },
    /// Generate a deterministic field-aware mutation artifact.
    Mutate {
        project: PathBuf,
        #[arg(long)]
        protocol: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long, default_value_t = 64)]
        count: u32,
        #[arg(long, default_value_t = 0)]
        seed: u64,
        #[arg(long, default_value = "application/octet-stream")]
        media_type: String,
    },
    /// Build a typed replay plan without contacting an interface.
    Plan {
        project: PathBuf,
        #[arg(long)]
        protocol: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long, default_value = "virtual_can")]
        mode: String,
        #[arg(long, default_value_t = 0)]
        seed: u64,
    },
    /// Execute a typed replay plan only on an allowlisted virtual CAN interface.
    ///
    /// A plan with a step that expects a frame needs `--simulator`.
    Replay {
        project: PathBuf,
        #[arg(long)]
        plan: PathBuf,
        #[arg(long, default_value = "vcan0")]
        interface: String,
        /// Program in the project that answers on the private virtual bus
        /// (`.py`, or a Linux executable). It gets the interface as its first
        /// argument and must print READY once it is listening.
        #[arg(long, value_name = "FILE")]
        simulator: Option<PathBuf>,
    },
    /// List retained automotive evidence for a project.
    Operations {
        project: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Read one retained automotive operation by its service-owned id.
    Operation {
        project: PathBuf,
        #[arg(long)]
        id: uuid::Uuid,
    },
    /// Promote one verified operation artifact into the protocol-state corpus.
    ///
    /// The typed promotion request (project binding, state signature) is read
    /// from `--request`; `--input-artifact` or `--output-artifact` selects the
    /// artifact the operation's evidence names.
    PromoteState {
        project: PathBuf,
        #[arg(long)]
        operation: uuid::Uuid,
        #[arg(long)]
        request: PathBuf,
        #[arg(long, conflicts_with = "output_artifact")]
        input_artifact: Option<String>,
        #[arg(long)]
        output_artifact: Option<String>,
    },
    /// List promoted protocol-state corpus entries for a project.
    StateCorpus {
        project: PathBuf,
        #[arg(long, default_value_t = 50)]
        limit: u32,
    },
    /// Compose an evidence-backed automotive campaign report.
    Report {
        project: PathBuf,
        /// Append a grounded provider interpretation when a provider is configured.
        #[arg(long)]
        ai: bool,
        /// Export format used with --output: md, html, pdf, or docx.
        #[arg(long, default_value = "md")]
        format: String,
        /// Write the report to a file instead of printing Markdown to stdout.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Report language: en or zh. Defaults to en.
        ///
        /// Named `--report-lang` rather than `--lang` because `--lang` already
        /// means the target's source language on `discover` and `harness`, and
        /// to match `oxfuzz report`.
        #[arg(long, default_value = "en")]
        report_lang: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum KnowledgeOp {
    /// Index a project's source files into its BM25 knowledge base.
    Index { project: PathBuf },
    /// Search a project's knowledge base.
    Search {
        project: PathBuf,
        query: String,
        #[arg(long, default_value = "10")]
        limit: usize,
    },
}

/// The optional settings of `schedule create`, boxed to keep the command small.
#[derive(clap::Args)]
pub(crate) struct ScheduleSettingsArgs {
    /// Event triggers only: ignore events this many seconds after a fire.
    #[arg(long)]
    pub(crate) debounce_secs: Option<u64>,
    /// Event triggers only: payload path to filter on, such as
    /// payload.target (with --filter-pattern).
    #[arg(long)]
    pub(crate) filter_field: Option<String>,
    /// Event triggers only: glob the filtered value must match.
    #[arg(long)]
    pub(crate) filter_pattern: Option<String>,
    /// Maximum runs admitted per rolling hour (0 = unlimited).
    #[arg(long)]
    pub(crate) max_executions_per_hour: Option<u32>,
}

#[derive(Subcommand)]
pub(crate) enum ScheduleOp {
    /// List scheduled campaigns.
    List,
    /// Inspect or acknowledge ambiguous one-time occurrences.
    Recovery {
        #[command(subcommand)]
        op: ScheduleRecoveryOp,
    },
    /// Show recent campaign execution history.
    History {
        #[arg(long, default_value = "20")]
        limit: usize,
    },
    /// Create a scheduled campaign.
    Create {
        /// Display name.
        name: String,
        #[arg(long)]
        project: PathBuf,
        /// Promoted target to fuzz. Omit (or empty) for a portfolio campaign that
        /// rotates through every promoted target in the project.
        #[arg(long, default_value = "")]
        target: String,
        #[arg(long, default_value = "libfuzzer")]
        engine: String,
        /// Target language of the promoted harness: c | cpp | rust | go | python.
        #[arg(long, default_value = "c")]
        lang: String,
        /// Trigger kind: interval | cron | once | event.
        #[arg(long)]
        trigger_kind: String,
        /// Trigger value: interval seconds, a cron expr, an RFC3339 time, or an
        /// event type (crash.found, run.completed, run.failed).
        #[arg(long)]
        trigger_value: String,
        /// Per-run duration (e.g. 30m, 1h).
        #[arg(long, default_value = "1h")]
        duration: String,
        /// Budget: stop after this many completed runs.
        #[arg(long)]
        max_runs: Option<u32>,
        /// Budget: stop after this much cumulative fuzz time (seconds).
        #[arg(long)]
        max_total_secs: Option<u64>,
        #[command(flatten)]
        settings: Box<ScheduleSettingsArgs>,
    },
    /// Delete a scheduled campaign by id.
    Delete { id: String },
    /// Enable a scheduled campaign by id.
    Enable { id: String },
    /// Disable a scheduled campaign by id.
    Disable { id: String },
}

#[derive(Subcommand)]
pub(crate) enum ScheduleRecoveryOp {
    /// List one-time occurrences requiring operator acknowledgement.
    List,
    /// Record an unknown prior outcome as cancelled. This does not terminate a process.
    Acknowledge { occurrence_id: String },
}

#[derive(Subcommand)]
pub(crate) enum SessionOp {
    /// Create a new chat session, printing its id.
    New {
        #[arg(long)]
        title: Option<String>,
    },
    /// Print a session's transcript.
    History { id: String },
    /// List a session's per-turn checkpoints.
    Checkpoints { id: String },
    /// List the branches in a session's tree.
    Branches { id: String },
    /// Roll back the last turn of a session.
    Rollback { id: String },
}

#[derive(Subcommand)]
pub(crate) enum ProvidersOp {
    /// Thaw a frozen provider after a verifying health check.
    Thaw {
        /// Provider id (see `oxfuzz providers`).
        id: String,
    },
}

#[derive(Subcommand)]
pub(crate) enum PolicyOp {
    /// List recorded guardrail authorization decisions, newest first.
    Decisions {
        #[arg(long, default_value = "50")]
        limit: usize,
    },
}

#[cfg(test)]
mod config_flag_tests {
    use clap::Parser as _;

    use super::Cli;

    #[test]
    fn config_flag_is_global_on_both_sides_of_a_subcommand() {
        let before = Cli::try_parse_from(["oxfuzz", "--config", "/conf", "runs", "list"]).unwrap();
        assert_eq!(
            before.config.as_deref(),
            Some(std::path::Path::new("/conf"))
        );

        let after = Cli::try_parse_from(["oxfuzz", "runs", "list", "--config", "/conf"]).unwrap();
        assert_eq!(after.config.as_deref(), Some(std::path::Path::new("/conf")));
    }

    #[test]
    fn config_flag_defaults_to_none() {
        let parsed = Cli::try_parse_from(["oxfuzz", "runs", "list"]).unwrap();
        assert_eq!(parsed.config, None);
    }

    #[test]
    fn config_flag_requires_a_value() {
        assert!(Cli::try_parse_from(["oxfuzz", "--config"]).is_err());
    }
}

#[cfg(test)]
mod harness_help_tests {
    use clap::CommandFactory as _;
    use clap::Parser as _;

    use super::{Cli, Commands};

    #[test]
    fn generated_harness_help_lists_only_userspace_engines() {
        let mut command = Cli::command();
        let harness = command
            .find_subcommand_mut("harness")
            .expect("harness subcommand");
        let help = harness.render_long_help().to_string();

        // Every harness engine is named, syzkaller is not one of them.
        for engine in [
            "libfuzzer, afl++ or honggfuzz",
            "go-native, atheris, jazzer or jazzer-js",
        ] {
            assert!(help.contains(engine), "{help}");
        }
        assert!(!help.contains("libfuzzer, syzkaller"), "{help}");
        assert!(!help.contains("run_syzkaller"), "{help}");
        assert!(help.contains("oxfuzz kernel"), "{help}");
        assert!(help.contains("desktop application"), "{help}");
        assert!(help.contains("operator approval"), "{help}");
    }

    #[test]
    fn harness_help_names_the_bypass_flag_and_its_residual_risk() {
        let mut command = Cli::command();
        let harness = command
            .find_subcommand_mut("harness")
            .expect("harness subcommand");
        let help = harness.render_long_help().to_string();

        assert!(help.contains("--no-llm-review"), "{help}");
        // The flag help must carry the risk: what still checks the harness,
        // and that promotion stays human.
        assert!(help.contains("lint"), "{help}");
        assert!(help.contains("promotion"), "{help}");
    }

    #[test]
    fn the_review_bypass_flag_defaults_off_and_parses_explicitly() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
            "--no-llm-review",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs { no_llm_review, .. }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert!(no_llm_review);

        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs { no_llm_review, .. }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert!(!no_llm_review, "the bypass is never the default");
    }
}

#[cfg(test)]
mod ai_option_tests {
    use clap::CommandFactory as _;
    use clap::Parser as _;

    use super::{AiOption, Cli, Commands};

    /// Every command that can reach a model takes the same flag, with the same
    /// default, so one word does not mean three things.
    #[test]
    fn every_ai_capable_command_defaults_to_auto() {
        let harness = Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs { ai, .. }) = harness.command else {
            panic!("expected harness");
        };
        assert_eq!(ai, AiOption::Auto);

        let campaign = Cli::try_parse_from(["oxfuzz", "campaign", "/p"]).unwrap();
        let Commands::Campaign(crate::args::CampaignArgs { ai, .. }) = campaign.command else {
            panic!("expected campaign");
        };
        assert_eq!(ai, AiOption::Auto);

        let ci = Cli::try_parse_from(["oxfuzz", "ci", "/p", "--target", "t"]).unwrap();
        let Commands::Ci(crate::args::CiArgs { ai, .. }) = ci.command else {
            panic!("expected ci");
        };
        assert_eq!(ai, AiOption::Auto);

        let discover = Cli::try_parse_from(["oxfuzz", "discover", "/p", "--lang", "c"]).unwrap();
        let Commands::Discover(crate::args::DiscoverArgs { ai, .. }) = discover.command else {
            panic!("expected discover");
        };
        assert_eq!(ai, AiOption::Auto);
        let run = Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
        ])
        .unwrap();
        let Commands::Run(crate::args::RunArgs { ai, .. }) = run.command else {
            panic!("expected run");
        };
        assert_eq!(ai, AiOption::Auto);

        let triage = Cli::try_parse_from(["oxfuzz", "triage", "/p", "--target", "t"]).unwrap();
        let Commands::Triage(crate::args::TriageArgs { ai, .. }) = triage.command else {
            panic!("expected triage");
        };
        assert_eq!(ai, AiOption::Auto);
    }

    #[test]
    fn a_usage_review_names_one_finding_and_one_decision() {
        let id = uuid::Uuid::from_u128(7).to_string();
        let accepted = Cli::try_parse_from([
            "oxfuzz",
            "triage",
            "/p",
            "--target",
            "t",
            "--accept-usage",
            &id,
        ])
        .unwrap();
        let Commands::Triage(crate::args::TriageArgs {
            accept_usage,
            hold_usage,
            ..
        }) = accepted.command
        else {
            panic!("expected triage");
        };
        assert_eq!(accept_usage, Some(uuid::Uuid::from_u128(7)));
        assert_eq!(hold_usage, None);

        assert!(Cli::try_parse_from([
            "oxfuzz",
            "triage",
            "/p",
            "--target",
            "t",
            "--accept-usage",
            &id,
            "--hold-usage",
            &id,
        ])
        .is_err());
    }

    #[test]
    fn a_harness_repair_names_one_finding_and_excludes_a_usage_decision() {
        let id = uuid::Uuid::from_u128(9).to_string();
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "triage",
            "/p",
            "--target",
            "t",
            "--repair-harness",
            &id,
        ])
        .unwrap();
        let Commands::Triage(crate::args::TriageArgs { repair_harness, .. }) = parsed.command
        else {
            panic!("expected triage");
        };
        assert_eq!(repair_harness, Some(uuid::Uuid::from_u128(9)));
        for decision in ["--accept-usage", "--hold-usage"] {
            assert!(Cli::try_parse_from([
                "oxfuzz",
                "triage",
                "/p",
                "--target",
                "t",
                "--repair-harness",
                &id,
                decision,
                &id,
            ])
            .is_err());
        }
    }

    #[test]
    fn the_three_choices_parse_on_the_composite_commands() {
        for (value, expected) in [
            ("auto", AiOption::Auto),
            ("require", AiOption::Require),
            ("off", AiOption::Off),
        ] {
            let campaign =
                Cli::try_parse_from(["oxfuzz", "campaign", "/p", "--ai", value]).unwrap();
            let Commands::Campaign(crate::args::CampaignArgs { ai, .. }) = campaign.command else {
                panic!("expected campaign");
            };
            assert_eq!(ai, expected, "campaign --ai {value}");

            let ci = Cli::try_parse_from(["oxfuzz", "ci", "/p", "--target", "t", "--ai", value])
                .unwrap();
            let Commands::Ci(crate::args::CiArgs { ai, .. }) = ci.command else {
                panic!("expected ci");
            };
            assert_eq!(ai, expected, "ci --ai {value}");
        }

        // A value outside the three is refused rather than silently defaulted.
        assert!(Cli::try_parse_from(["oxfuzz", "campaign", "/p", "--ai", "maybe"]).is_err());
    }

    #[test]
    fn the_three_choices_parse_on_run_and_triage() {
        for (value, expected) in [
            ("auto", AiOption::Auto),
            ("require", AiOption::Require),
            ("off", AiOption::Off),
        ] {
            let run = Cli::try_parse_from([
                "oxfuzz",
                "run",
                "/p",
                "--target",
                "t",
                "--engine",
                "libfuzzer",
                "--ai",
                value,
            ])
            .unwrap();
            let Commands::Run(crate::args::RunArgs { ai, .. }) = run.command else {
                panic!("expected run");
            };
            assert_eq!(ai, expected, "run --ai {value}");

            let triage =
                Cli::try_parse_from(["oxfuzz", "triage", "/p", "--target", "t", "--ai", value])
                    .unwrap();
            let Commands::Triage(crate::args::TriageArgs { ai, .. }) = triage.command else {
                panic!("expected triage");
            };
            assert_eq!(ai, expected, "triage --ai {value}");
        }

        // A value outside the three is refused rather than silently
        // defaulted, and a policy cannot combine with `--replay`: a replay
        // reuses the recorded dictionary and inputs, so no step consults a
        // model the policy could govern, and silently ignoring an explicit
        // token decision is what `--ai` exists to prevent.
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
            "--ai",
            "maybe",
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--replay",
            "00000000-0000-4000-8000-000000000000",
            "--ai",
            "off",
        ])
        .is_err());
    }

    #[test]
    fn an_explicit_ai_policy_parses_alongside_repair_and_refine() {
        // The repair/refine policy decision moved into the operations
        // (Engineering Protocol 2.19): the parser accepts the combination
        // and the service decides -- `--refine --ai off` fails there,
        // naming refinement as a model-only operation.
        let base = [
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
        ];
        for extra in [&["--repair", "2"][..], &["--refine"][..]] {
            for (value, expected) in [("off", AiOption::Off), ("require", AiOption::Require)] {
                let mut argv = base.to_vec();
                argv.extend_from_slice(extra);
                argv.extend_from_slice(&["--ai", value]);
                let parsed = Cli::try_parse_from(argv).unwrap();
                let Commands::Harness(crate::args::HarnessArgs { ai, .. }) = parsed.command else {
                    panic!("expected harness");
                };
                assert_eq!(ai, expected, "--ai {value} with {extra:?}");
            }
        }

        // The flag's help must not advertise a parser-side refusal the
        // operations now own.
        let mut command = Cli::command();
        let harness = command
            .find_subcommand_mut("harness")
            .expect("harness subcommand");
        let ai_help = harness
            .get_arguments()
            .find(|arg| arg.get_id() == "ai")
            .expect("harness --ai argument")
            .get_help()
            .expect("--ai help text")
            .to_string();
        assert!(
            !ai_help.contains("does not combine"),
            "the repair/refine refusal is service-owned: {ai_help}"
        );
    }
}

#[cfg(all(test, not(feature = "semgrep-enrichment")))]
mod semgrep_absence_tests {
    use clap::Parser as _;

    use super::Cli;

    #[test]
    fn cli_omits_semgrep_opt_in_without_the_feature() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "discover",
            "/tmp/project",
            "--lang",
            "c",
            "--semgrep",
        ]);
        assert!(parsed.is_err());
    }
}

#[cfg(all(test, feature = "build-doctor"))]
mod build_surface_tests {
    use super::*;

    #[test]
    fn profile_set_accepts_every_supported_build_system() {
        for system in ["cmake", "make", "meson", "autotools", "bazel"] {
            let parsed = Cli::try_parse_from([
                "oxfuzz",
                "build",
                "profile",
                "set",
                "/project",
                "--component-root",
                ".",
                "--build-system",
                system,
                "--compile-database-path",
                "build/compile_commands.json",
            ]);
            assert!(parsed.is_ok(), "rejected --build-system {system}");
        }
    }

    #[test]
    fn build_commands_accept_explicit_reviewed_inputs() {
        for args in [
            vec!["oxfuzz", "build", "diagnose", "/project", "--json"],
            vec!["oxfuzz", "build", "profile", "show", "/project", "--json"],
            vec!["oxfuzz", "build", "profile", "clear", "/project"],
            vec![
                "oxfuzz", "build", "history", "/project", "--limit", "3", "--json",
            ],
            vec![
                "oxfuzz",
                "build",
                "run",
                "/project",
                "--expected-profile-sha256",
                "reviewed-digest",
            ],
            vec![
                "oxfuzz",
                "build",
                "profile",
                "set",
                "/project",
                "--component-root",
                "parser",
                "--build-system",
                "cmake",
                "--compile-database-path",
                "build/compile_commands.json",
                "--define",
                "BUILD_TESTING=OFF",
                "--dependency",
                "command:clang",
                "--dependency",
                "pkg_config:zlib",
            ],
        ] {
            assert!(Cli::try_parse_from(&args).is_ok(), "{args:?}");
        }
        assert!(Cli::try_parse_from(["oxfuzz", "build", "run", "/project"]).is_err());
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "build",
            "profile",
            "set",
            "/project",
            "--build-system",
            "meson"
        ])
        .is_err());
    }
}

#[derive(Subcommand)]
pub(crate) enum BuildCommand {
    /// Diagnose current build prerequisites without building the project.
    Diagnose {
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Read or explicitly change the optional build profile.
    Profile {
        #[command(subcommand)]
        command: BuildProfileCommand,
    },
    /// Read retained diagnosis and build output.
    History {
        project: PathBuf,
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Execute the exact previously reviewed profile in the sandbox.
    Run {
        project: PathBuf,
        #[arg(long)]
        expected_profile_sha256: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum BuildProfileCommand {
    /// Display the retained configuration.
    Show {
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Validate and save an explicit configuration.
    Set {
        project: PathBuf,
        #[arg(long)]
        component_root: String,
        #[arg(long, value_enum)]
        build_system: ProfileSystemArg,
        #[arg(long)]
        compile_database_path: String,
        /// Repeat `NAME=VALUE` for each `CMake` definition.
        #[arg(long = "define")]
        definitions: Vec<String>,
        /// Repeat `command:NAME` or `pkg_config:MODULE`.
        #[arg(long = "dependency")]
        dependencies: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Remove the current profile, retaining operation history.
    Clear {
        project: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum ProfileSystemArg {
    Cmake,
    Make,
    Meson,
    Autotools,
    Bazel,
}

#[cfg(all(test, not(feature = "build-doctor")))]
mod build_read_feature_off_tests {
    use super::*;
    #[test]
    fn profile_show_is_available_without_build_doctor() {
        assert!(
            Cli::try_parse_from(["oxfuzz", "build", "profile", "show", "/project", "--json"])
                .is_ok()
        );
    }
}

#[cfg(test)]
mod runs_cli_tests {
    use clap::Parser as _;

    use super::{Cli, Commands, RunsOp};

    #[test]
    fn runs_list_parses_defaults_and_all_filters() {
        let bare = Cli::try_parse_from(["oxfuzz", "runs", "list"]).unwrap();
        let Commands::Runs(crate::args::RunsArgs {
            op:
                RunsOp::List {
                    project,
                    active,
                    json,
                    limit,
                },
        }) = bare.command
        else {
            panic!("expected runs list");
        };
        assert!(project.is_none());
        assert!(!active);
        assert!(!json);
        assert_eq!(limit, 20);

        let filtered = Cli::try_parse_from([
            "oxfuzz",
            "runs",
            "list",
            "--project",
            "/p",
            "--active",
            "--json",
            "--limit",
            "5",
        ])
        .unwrap();
        let Commands::Runs(crate::args::RunsArgs {
            op:
                RunsOp::List {
                    project,
                    active,
                    json,
                    limit,
                },
        }) = filtered.command
        else {
            panic!("expected runs list");
        };
        assert_eq!(project.as_deref(), Some(std::path::Path::new("/p")));
        assert!(active);
        assert!(json);
        assert_eq!(limit, 5);
    }

    #[test]
    fn runs_status_and_stop_take_a_run_id() {
        let status = Cli::try_parse_from(["oxfuzz", "runs", "status", "a1b2c3d4"]).unwrap();
        let Commands::Runs(crate::args::RunsArgs {
            op: RunsOp::Status { id, json },
        }) = status.command
        else {
            panic!("expected runs status");
        };
        assert_eq!(id, "a1b2c3d4");
        assert!(!json);

        let status_json =
            Cli::try_parse_from(["oxfuzz", "runs", "status", "a1b2c3d4", "--json"]).unwrap();
        assert!(matches!(
            status_json.command,
            Commands::Runs(crate::args::RunsArgs {
                op: RunsOp::Status { json: true, .. }
            })
        ));

        let stop = Cli::try_parse_from(["oxfuzz", "runs", "stop", "a1b2c3d4"]).unwrap();
        let Commands::Runs(crate::args::RunsArgs {
            op: RunsOp::Stop { id },
        }) = stop.command
        else {
            panic!("expected runs stop");
        };
        assert_eq!(id, "a1b2c3d4");
    }

    #[test]
    fn runs_requires_a_subcommand() {
        assert!(Cli::try_parse_from(["oxfuzz", "runs"]).is_err());
        assert!(Cli::try_parse_from(["oxfuzz", "runs", "status"]).is_err());
        assert!(Cli::try_parse_from(["oxfuzz", "runs", "stop"]).is_err());
    }

    #[cfg(feature = "run-closeout")]
    #[test]
    fn runs_diff_and_capture_edges_parse() {
        let diff = Cli::try_parse_from(["oxfuzz", "runs", "diff", "a1b2c3d4", "e5f6a7b8"]).unwrap();
        let Commands::Runs(crate::args::RunsArgs {
            op: RunsOp::Diff { a, b, json },
        }) = diff.command
        else {
            panic!("expected runs diff");
        };
        assert_eq!(a, "a1b2c3d4");
        assert_eq!(b, "e5f6a7b8");
        assert!(!json);

        let diff_json =
            Cli::try_parse_from(["oxfuzz", "runs", "diff", "a1b2c3d4", "e5f6a7b8", "--json"])
                .unwrap();
        assert!(matches!(
            diff_json.command,
            Commands::Runs(crate::args::RunsArgs {
                op: RunsOp::Diff { json: true, .. }
            })
        ));

        let capture =
            Cli::try_parse_from(["oxfuzz", "runs", "capture-edges", "a1b2c3d4", "--json"]).unwrap();
        let Commands::Runs(crate::args::RunsArgs {
            op: RunsOp::CaptureEdges { id, json },
        }) = capture.command
        else {
            panic!("expected runs capture-edges");
        };
        assert_eq!(id, "a1b2c3d4");
        assert!(json);

        assert!(Cli::try_parse_from(["oxfuzz", "runs", "diff", "only-one"]).is_err());
        assert!(Cli::try_parse_from(["oxfuzz", "runs", "capture-edges"]).is_err());
    }
}

#[cfg(test)]
mod fuzz_cli_tests {
    use clap::Parser as _;

    use super::{AiOption, Cli, Commands};

    #[test]
    fn fuzz_prepared_source_requires_hash_and_target() {
        let hash = "a".repeat(64);
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "fuzz",
            "/p",
            "--target",
            "parse",
            "--harness-source",
            "/frozen.c",
            "--harness-sha256",
            &hash
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "fuzz",
            "/p",
            "--harness-source",
            "/frozen.c",
            "--harness-sha256",
            &hash
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "fuzz",
            "/p",
            "--target",
            "parse",
            "--harness-source",
            "/frozen.c"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "fuzz",
            "/p",
            "--target",
            "parse",
            "--harness-sha256",
            &hash
        ])
        .is_err());
    }

    #[test]
    fn fuzz_parses_with_only_a_project_and_sensible_defaults() {
        let parsed = Cli::try_parse_from(["oxfuzz", "fuzz", "/p"]).unwrap();
        let Commands::Fuzz(crate::args::FuzzArgs {
            harness_source: _,
            harness_sha256: _,
            project,
            target,
            engine,
            lang,
            duration_secs,
            iterations,
            timeout_ms,
            seed,
            sanitizer: _,
            ai,
            cmplog,
            switches:
                crate::args::FuzzSwitchArgs {
                    no_llm_review,
                    fresh,
                    resume,
                },
            json,
        }) = parsed.command
        else {
            panic!("expected fuzz");
        };
        assert_eq!(project, std::path::PathBuf::from("/p"));
        assert_eq!(target, None, "no target: the pipeline auto-picks");
        assert_eq!(engine, "libfuzzer");
        assert_eq!(lang, None, "no lang: the pipeline auto-detects");
        assert_eq!(duration_secs, 60);
        assert_eq!(iterations, 3);
        assert_eq!(timeout_ms, None);
        assert_eq!(seed, None, "no seed: each run derives its own");
        assert!(!resume, "resume is opt-in");
        assert!(!cmplog, "cmplog is opt-in");
        assert_eq!(ai, AiOption::Auto);
        assert!(!no_llm_review, "the review bypass is never the default");
        assert!(!fresh, "reuse is the default; --fresh opts out");
        assert!(!json);
    }

    #[test]
    fn fuzz_parses_every_flag() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "fuzz",
            "/p",
            "--target",
            "parse_entry",
            "--engine",
            "afl++",
            "--lang",
            "c",
            "--duration-secs",
            "120",
            "--iterations",
            "5",
            "--timeout-ms",
            "250",
            "--sanitizer",
            "undefined",
            "--ai",
            "require",
            "--no-llm-review",
            "--fresh",
            "--cmplog",
            "--json",
        ])
        .unwrap();
        let Commands::Fuzz(crate::args::FuzzArgs {
            target,
            engine,
            lang,
            duration_secs,
            iterations,
            timeout_ms,
            sanitizer,
            ai,
            cmplog,
            switches:
                crate::args::FuzzSwitchArgs {
                    no_llm_review,
                    fresh,
                    resume,
                },
            json,
            ..
        }) = parsed.command
        else {
            panic!("expected fuzz");
        };
        assert_eq!(target.as_deref(), Some("parse_entry"));
        assert_eq!(engine, "afl++");
        assert_eq!(lang.as_deref(), Some("c"));
        assert_eq!(duration_secs, 120);
        assert_eq!(iterations, 5);
        assert_eq!(timeout_ms, Some(250));
        assert_eq!(sanitizer.as_deref(), Some("undefined"));
        assert!(!resume);
        assert!(cmplog);
        assert_eq!(ai, AiOption::Require);
        assert!(no_llm_review);
        assert!(fresh);
        assert!(json);
    }

    #[test]
    fn fuzz_rejects_an_unknown_ai_mode() {
        assert!(Cli::try_parse_from(["oxfuzz", "fuzz", "/p", "--ai", "maybe"]).is_err());
    }

    #[test]
    fn fuzz_help_documents_the_pipeline_and_the_human_gate() {
        use clap::CommandFactory as _;

        let mut command = Cli::command();
        let fuzz = command
            .find_subcommand_mut("fuzz")
            .expect("fuzz subcommand");
        let help = fuzz.render_long_help().to_string();

        assert!(help.contains("discover"), "{help}");
        assert!(help.contains("promote"), "{help}");
        assert!(help.contains("--no-llm-review"), "{help}");
        assert!(help.contains("--fresh"), "{help}");
    }
}

#[cfg(test)]
mod resume_cli_tests {
    use clap::Parser as _;

    use super::{Cli, Commands};

    #[test]
    fn run_campaign_and_fuzz_accept_resume_and_default_it_off() {
        let parsed = Cli::try_parse_from([
            "oxfuzz", "run", "/p", "--target", "t", "--engine", "afl++", "--resume",
        ])
        .unwrap();
        let Commands::Run(crate::args::RunArgs { resume, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert!(resume);

        let parsed =
            Cli::try_parse_from(["oxfuzz", "run", "/p", "--target", "t", "--engine", "afl++"])
                .unwrap();
        let Commands::Run(crate::args::RunArgs { resume, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert!(
            !resume,
            "resume is opt-in; omitted means the config default"
        );

        let parsed = Cli::try_parse_from(["oxfuzz", "campaign", "/p", "--resume"]).unwrap();
        let Commands::Campaign(crate::args::CampaignArgs { resume, .. }) = parsed.command else {
            panic!("expected campaign");
        };
        assert!(resume);

        let parsed = Cli::try_parse_from(["oxfuzz", "fuzz", "/p", "--resume"]).unwrap();
        let Commands::Fuzz(crate::args::FuzzArgs { switches, .. }) = parsed.command else {
            panic!("expected fuzz");
        };
        assert!(switches.resume);
    }

    #[test]
    fn replay_conflicts_with_resume() {
        // Replay pins the recorded run configuration; continuing a session
        // would contradict the exact re-execution the replay promises.
        assert!(
            Cli::try_parse_from(["oxfuzz", "run", "/p", "--replay", "a1b2c3d4", "--resume",])
                .is_err()
        );
    }

    #[test]
    fn replay_conflicts_with_duration() {
        // A replay runs the recorded duration; a requested one would be
        // silently dropped, so it must be rejected up front.
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--replay",
            "a1b2c3d4",
            "--duration",
            "30m",
        ])
        .is_err());
    }

    #[test]
    fn replay_conflicts_with_cpus() {
        // Same identity rule: the recorded CPU allocation is re-executed.
        assert!(Cli::try_parse_from([
            "oxfuzz", "run", "/p", "--replay", "a1b2c3d4", "--cpus", "4",
        ])
        .is_err());
    }

    #[test]
    fn replay_rejects_an_explicit_lang_but_keeps_the_default() {
        // The replay carries the recorded run's own language, so an explicit
        // `--lang` cannot combine with it; omitting `--lang` must stay accepted
        // so `--replay` alone parses, and non-replay runs resolve the language
        // from the active harness.
        assert!(Cli::try_parse_from([
            "oxfuzz", "run", "/p", "--replay", "a1b2c3d4", "--lang", "cpp"
        ])
        .is_err());
        let parsed = Cli::try_parse_from(["oxfuzz", "run", "/p", "--replay", "a1b2c3d4"]).unwrap();
        let Commands::Run(crate::args::RunArgs { lang, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert_eq!(lang, None);

        let explicit = Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--target",
            "ParseFrame",
            "--engine",
            "go-native",
            "--lang",
            "go",
        ])
        .unwrap();
        let Commands::Run(crate::args::RunArgs { lang, .. }) = explicit.command else {
            panic!("expected run");
        };
        assert_eq!(lang.as_deref(), Some("go"));
    }
}

#[cfg(test)]
mod corpus_op_and_tui_lang_tests {
    use clap::Parser as _;

    use super::{Cli, Commands, CorpusOp};

    fn corpus_op(op: &str) -> Result<CorpusOp, clap::Error> {
        let parsed = Cli::try_parse_from(["oxfuzz", "corpus", "/p", "--target", "t", "--op", op])?;
        let Commands::Corpus(args) = parsed.command else {
            panic!("expected corpus");
        };
        Ok(args.op)
    }

    #[test]
    fn corpus_op_accepts_the_documented_spellings_and_rejects_others() {
        assert_eq!(corpus_op("afl-cmin").unwrap(), CorpusOp::AflCmin);
        assert_eq!(corpus_op("minimize").unwrap(), CorpusOp::Minimize);
        assert_eq!(corpus_op("cmin").unwrap(), CorpusOp::Minimize);
        assert_eq!(corpus_op("llmseed").unwrap(), CorpusOp::Llmseed);
        assert!(corpus_op("bogus").is_err());
    }

    #[test]
    fn tui_takes_a_language_and_defaults_to_c() {
        let tui_lang = |argv: &[&str]| {
            let parsed = Cli::try_parse_from(argv).unwrap();
            let Commands::Tui(args) = parsed.command else {
                panic!("expected tui");
            };
            args.lang
        };
        assert_eq!(
            tui_lang(&["oxfuzz", "tui", "/p"]),
            hf_service::TargetLanguage::C
        );
        assert_eq!(
            tui_lang(&["oxfuzz", "tui", "/p", "--lang", "rust"]),
            hf_service::TargetLanguage::Rust
        );
        assert!(Cli::try_parse_from(["oxfuzz", "tui", "/p", "--lang", "cobol"]).is_err());
    }
}

#[cfg(test)]
mod corpus_lang_tests {
    use clap::Parser as _;

    use super::{Cli, Commands};

    #[test]
    fn corpus_accepts_lang_and_defaults_to_c() {
        let parsed = Cli::try_parse_from([
            "oxfuzz", "corpus", "/p", "--target", "t", "--op", "llmseed", "--lang", "cpp",
        ])
        .unwrap();
        let Commands::Corpus(crate::args::CorpusArgs { lang, .. }) = parsed.command else {
            panic!("expected corpus");
        };
        assert_eq!(lang, "cpp");

        let parsed =
            Cli::try_parse_from(["oxfuzz", "corpus", "/p", "--target", "t", "--op", "seed"])
                .unwrap();
        let Commands::Corpus(crate::args::CorpusArgs { lang, .. }) = parsed.command else {
            panic!("expected corpus");
        };
        assert_eq!(lang, "c");
    }
}

#[cfg(test)]
mod cmplog_cli_tests {
    use clap::Parser as _;

    use super::{Cli, Commands};

    #[test]
    fn harness_adopt_takes_a_revision_id_and_refuses_identity_flags() {
        let id = "6f2c1f2e-8a0e-4c2b-9d4e-0d1f6b3a9c11";
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
            "--adopt",
            id,
            "--repair",
            "2",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs { adopt, repair, .. }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert_eq!(adopt.map(|uuid| uuid.to_string()).as_deref(), Some(id));
        assert_eq!(
            repair, 2,
            "--repair still budgets smoke repairs of the adopted revision"
        );

        // The adopted revision fixes the source, sanitizer, CmpLog and shape,
        // so flags that would choose them are refused rather than ignored.
        for conflicting in [
            &["--refine"][..],
            &["--draft-only"],
            &["--persistent"],
            &["--cmplog"],
            &["--sanitizer", "undefined"],
        ] {
            let mut argv = vec![
                "oxfuzz",
                "harness",
                "/p",
                "--target",
                "t",
                "--engine",
                "libfuzzer",
                "--adopt",
                id,
            ];
            argv.extend_from_slice(conflicting);
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "--adopt must refuse {conflicting:?}"
            );
        }
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
            "--adopt",
            "not-a-uuid",
        ])
        .is_err());
    }

    #[cfg(feature = "binary-only-fuzzing")]
    #[test]
    fn binary_takes_target_arguments_in_order_including_dashes() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "binary",
            "/p",
            "--binary",
            "/p/tiffinfo",
            "--arg",
            "-D",
            "--arg",
            "-j",
            "--arg",
            "@@",
        ])
        .unwrap();
        let Commands::Binary(crate::args::BinaryArgs { target_args, .. }) = parsed.command else {
            panic!("expected binary");
        };
        assert_eq!(target_args, ["-D", "-j", "@@"]);
    }

    #[test]
    fn harness_promote_with_findings_acts_alone_on_the_active_revision() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
            "--promote-with-findings",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs {
            promotion:
                crate::args::HarnessPromotionArgs {
                    promote_with_findings,
                    promote,
                },
            ..
        }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert!(promote_with_findings);
        assert!(!promote);

        // It drafts, compiles and runs nothing, so every flag that would
        // shape a new revision or a smoke run is refused rather than ignored.
        for conflicting in [
            &["--promote"][..],
            &["--refine"],
            &["--adopt", "6f2c1f2e-8a0e-4c2b-9d4e-0d1f6b3a9c11"],
            &["--draft-only"],
            &["--json"],
            &["--repair", "1"],
            &["--no-llm-review"],
            &["--persistent"],
            &["--cmplog"],
            &["--sanitizer", "undefined"],
        ] {
            let mut argv = vec![
                "oxfuzz",
                "harness",
                "/p",
                "--target",
                "t",
                "--engine",
                "libfuzzer",
                "--promote-with-findings",
            ];
            argv.extend_from_slice(conflicting);
            assert!(
                Cli::try_parse_from(&argv).is_err(),
                "--promote-with-findings must refuse {conflicting:?}"
            );
        }
    }

    #[test]
    fn harness_run_campaign_and_fuzz_accept_cmplog_and_default_it_off() {
        let parsed = Cli::try_parse_from([
            "oxfuzz", "harness", "/p", "--target", "t", "--engine", "afl++", "--cmplog",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs {
            build: crate::args::HarnessBuildArgs { cmplog, .. },
            ..
        }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert!(cmplog);

        let parsed = Cli::try_parse_from([
            "oxfuzz", "run", "/p", "--target", "t", "--engine", "afl++", "--cmplog",
        ])
        .unwrap();
        let Commands::Run(crate::args::RunArgs { cmplog, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert!(cmplog);

        // Omitted means off everywhere: CmpLog is a per-invocation opt-in.
        let parsed =
            Cli::try_parse_from(["oxfuzz", "run", "/p", "--target", "t", "--engine", "afl++"])
                .unwrap();
        let Commands::Run(crate::args::RunArgs { cmplog, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert!(!cmplog, "cmplog is opt-in");

        let parsed = Cli::try_parse_from(["oxfuzz", "campaign", "/p", "--cmplog"]).unwrap();
        let Commands::Campaign(crate::args::CampaignArgs { cmplog, .. }) = parsed.command else {
            panic!("expected campaign");
        };
        assert!(cmplog);

        let parsed = Cli::try_parse_from(["oxfuzz", "fuzz", "/p", "--cmplog"]).unwrap();
        let Commands::Fuzz(crate::args::FuzzArgs { cmplog, .. }) = parsed.command else {
            panic!("expected fuzz");
        };
        assert!(cmplog);
    }

    #[test]
    fn replay_conflicts_with_cmplog() {
        // Replay re-executes the recorded run configuration, companion binary
        // included, so a CmpLog request cannot combine with it.
        assert!(
            Cli::try_parse_from(["oxfuzz", "run", "/p", "--replay", "a1b2c3d4", "--cmplog",])
                .is_err()
        );
    }
}

#[cfg(test)]
mod sanitizer_cli_tests {
    use clap::Parser as _;

    use super::{Cli, Commands};

    #[test]
    fn harness_run_campaign_and_fuzz_accept_sanitizer() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
            "--sanitizer",
            "undefined",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs {
            build: crate::args::HarnessBuildArgs { sanitizer, .. },
            ..
        }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert_eq!(sanitizer.as_deref(), Some("undefined"));

        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--target",
            "t",
            "--engine",
            "afl++",
            "--sanitizer",
            "address",
        ])
        .unwrap();
        let Commands::Run(crate::args::RunArgs { sanitizer, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert_eq!(sanitizer.as_deref(), Some("address"));

        let parsed =
            Cli::try_parse_from(["oxfuzz", "campaign", "/p", "--sanitizer", "undefined"]).unwrap();
        let Commands::Campaign(crate::args::CampaignArgs { sanitizer, .. }) = parsed.command else {
            panic!("expected campaign");
        };
        assert_eq!(sanitizer.as_deref(), Some("undefined"));

        let parsed =
            Cli::try_parse_from(["oxfuzz", "fuzz", "/p", "--sanitizer", "undefined"]).unwrap();
        let Commands::Fuzz(crate::args::FuzzArgs { sanitizer, .. }) = parsed.command else {
            panic!("expected fuzz");
        };
        assert_eq!(sanitizer.as_deref(), Some("undefined"));
    }

    #[test]
    fn sanitizer_defaults_to_none_so_the_config_applies() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs {
            build: crate::args::HarnessBuildArgs { sanitizer, .. },
            ..
        }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert_eq!(
            sanitizer, None,
            "no flag: `fuzzing.default_sanitizer` applies"
        );

        let parsed =
            Cli::try_parse_from(["oxfuzz", "run", "/p", "--target", "t", "--engine", "afl++"])
                .unwrap();
        let Commands::Run(crate::args::RunArgs { sanitizer, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert_eq!(sanitizer, None, "no flag: no run-side constraint");
    }
}

#[cfg(test)]
mod timeout_cli_tests {
    use clap::Parser as _;

    use super::{Cli, Commands};

    #[test]
    fn run_accepts_a_per_input_timeout_and_defaults_to_none() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--target",
            "t",
            "--engine",
            "afl++",
            "--timeout-ms",
            "250",
        ])
        .unwrap();
        let Commands::Run(crate::args::RunArgs { timeout_ms, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert_eq!(timeout_ms, Some(250));

        // Omitted means the configured `fuzzing.default_timeout_ms` applies.
        let parsed =
            Cli::try_parse_from(["oxfuzz", "run", "/p", "--target", "t", "--engine", "afl++"])
                .unwrap();
        let Commands::Run(crate::args::RunArgs { timeout_ms, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert_eq!(timeout_ms, None);
    }

    #[test]
    fn campaign_accepts_a_per_input_timeout() {
        let parsed =
            Cli::try_parse_from(["oxfuzz", "campaign", "/p", "--timeout-ms", "5000"]).unwrap();
        let Commands::Campaign(crate::args::CampaignArgs { timeout_ms, .. }) = parsed.command
        else {
            panic!("expected campaign");
        };
        assert_eq!(timeout_ms, Some(5000));

        let parsed = Cli::try_parse_from(["oxfuzz", "campaign", "/p"]).unwrap();
        let Commands::Campaign(crate::args::CampaignArgs { timeout_ms, .. }) = parsed.command
        else {
            panic!("expected campaign");
        };
        assert_eq!(timeout_ms, None);
    }

    #[test]
    fn replay_conflicts_with_a_per_input_timeout_override() {
        // Replay pins the recorded run configuration; silently dropping an
        // explicit timeout there would be a lie about what ran.
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--replay",
            "a1b2c3d4",
            "--timeout-ms",
            "5",
        ])
        .is_err());
    }

    #[test]
    fn timeout_ms_rejects_non_numeric_values() {
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--target",
            "t",
            "--engine",
            "afl++",
            "--timeout-ms",
            "fast",
        ])
        .is_err());
    }
}

#[cfg(test)]
mod seed_cli_tests {
    use clap::Parser as _;

    use super::{Cli, Commands};

    /// 2^63+1: above the JavaScript safe-integer range and above `i64::MAX`.
    /// The CLI parses argv text straight into `u64`, so every bit survives.
    const WIDE_SEED: &str = "9223372036854775809";

    #[test]
    fn run_campaign_and_fuzz_accept_a_seed_and_default_it_to_none() {
        let parsed = Cli::try_parse_from([
            "oxfuzz", "run", "/p", "--target", "t", "--engine", "afl++", "--seed", WIDE_SEED,
        ])
        .unwrap();
        let Commands::Run(crate::args::RunArgs { seed, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert_eq!(seed, Some(9_223_372_036_854_775_809));

        let parsed =
            Cli::try_parse_from(["oxfuzz", "campaign", "/p", "--seed", WIDE_SEED]).unwrap();
        let Commands::Campaign(crate::args::CampaignArgs { seed, .. }) = parsed.command else {
            panic!("expected campaign");
        };
        assert_eq!(seed, Some(9_223_372_036_854_775_809));

        let parsed = Cli::try_parse_from(["oxfuzz", "fuzz", "/p", "--seed", WIDE_SEED]).unwrap();
        let Commands::Fuzz(crate::args::FuzzArgs { seed, .. }) = parsed.command else {
            panic!("expected fuzz");
        };
        assert_eq!(seed, Some(9_223_372_036_854_775_809));

        // Omitted: the service derives a fresh nonzero seed from the run id.
        let parsed =
            Cli::try_parse_from(["oxfuzz", "run", "/p", "--target", "t", "--engine", "afl++"])
                .unwrap();
        let Commands::Run(crate::args::RunArgs { seed, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert_eq!(seed, None);

        let parsed = Cli::try_parse_from(["oxfuzz", "campaign", "/p"]).unwrap();
        let Commands::Campaign(crate::args::CampaignArgs { seed, .. }) = parsed.command else {
            panic!("expected campaign");
        };
        assert_eq!(seed, None);

        let parsed = Cli::try_parse_from(["oxfuzz", "fuzz", "/p"]).unwrap();
        let Commands::Fuzz(crate::args::FuzzArgs { seed, .. }) = parsed.command else {
            panic!("expected fuzz");
        };
        assert_eq!(seed, None);
    }

    #[test]
    fn replay_conflicts_with_an_explicit_seed() {
        // Replay re-executes the recorded run configuration, deterministic
        // seed included; a CLI seed cannot combine with it.
        assert!(Cli::try_parse_from([
            "oxfuzz", "run", "/p", "--replay", "a1b2c3d4", "--seed", "7"
        ])
        .is_err());
    }

    #[test]
    fn seed_rejects_non_numeric_and_out_of_range_values() {
        for bad in ["fast", "-1", "18446744073709551616"] {
            assert!(
                Cli::try_parse_from([
                    "oxfuzz",
                    "run",
                    "/p",
                    "--target",
                    "t",
                    "--engine",
                    "libfuzzer",
                    "--seed",
                    bad,
                ])
                .is_err(),
                "seed must reject {bad:?}"
            );
        }
        // u64::MAX itself is a valid seed.
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--target",
            "t",
            "--engine",
            "libfuzzer",
            "--seed",
            "18446744073709551615",
        ])
        .is_ok());
    }
}

#[cfg(test)]
mod demo_cli_tests {
    use super::Cli;
    use clap::Parser as _;

    #[test]
    fn draft_json_requires_a_nonexecuting_draft() {
        let base = [
            "oxfuzz",
            "harness",
            "/tmp/project",
            "--target",
            "parse",
            "--engine",
            "libfuzzer",
        ];
        let mut args = base.to_vec();
        args.extend(["--draft-only", "--json"]);
        assert!(Cli::try_parse_from(&args).is_ok());
        for flag in ["--refine", "--promote"] {
            let mut invalid = args.clone();
            invalid.push(flag);
            assert!(Cli::try_parse_from(invalid).is_err());
        }
        let mut invalid = args.clone();
        invalid.extend(["--repair", "1"]);
        assert!(Cli::try_parse_from(invalid).is_err());
        let mut invalid = base.to_vec();
        invalid.push("--json");
        assert!(Cli::try_parse_from(invalid).is_err());
    }

    #[test]
    fn selected_doctor_accepts_campaign_inputs_and_requires_engine_scope() {
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "doctor",
            "--engine",
            "libfuzzer",
            "--duration",
            "30s",
            "--require-provider",
            "--json"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["oxfuzz", "doctor", "--require-provider"]).is_err());
        assert!(Cli::try_parse_from(["oxfuzz", "doctor", "--duration", "30s"]).is_err());
    }

    #[cfg(feature = "harness-work-order")]
    #[test]
    fn work_order_json_export_excludes_markdown_output() {
        let mut args = vec![
            "oxfuzz",
            "work-order",
            "export",
            "/tmp/project",
            "--target",
            "parse",
            "--engine",
            "libfuzzer",
            "--lang",
            "c",
            "--json",
        ];
        assert!(Cli::try_parse_from(&args).is_ok());
        args.extend(["--out", "packet.md"]);
        assert!(Cli::try_parse_from(args).is_err());
    }
}

#[cfg(test)]
mod persistent_cli_tests {
    use clap::Parser as _;

    use super::{Cli, Commands};

    #[test]
    fn harness_accepts_persistent_and_defaults_it_off() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "harness",
            "/p",
            "--target",
            "t",
            "--engine",
            "afl++",
            "--persistent",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs {
            build: crate::args::HarnessBuildArgs { persistent, .. },
            ..
        }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert!(persistent);

        let parsed = Cli::try_parse_from([
            "oxfuzz", "harness", "/p", "--target", "t", "--engine", "afl++",
        ])
        .unwrap();
        let Commands::Harness(crate::args::HarnessArgs {
            build: crate::args::HarnessBuildArgs { persistent, .. },
            ..
        }) = parsed.command
        else {
            panic!("expected harness");
        };
        assert!(!persistent, "persistent mode is opt-in");
    }

    #[test]
    fn harness_persistent_combines_with_draft_only_and_cmplog() {
        // Draft-only shows the persistent skeleton without compiling; CmpLog is
        // an orthogonal companion build of the same source.
        for extra in [
            vec!["--draft-only"],
            vec!["--cmplog"],
            vec!["--draft-only", "--cmplog"],
        ] {
            let mut argv = vec![
                "oxfuzz",
                "harness",
                "/p",
                "--target",
                "t",
                "--engine",
                "afl++",
                "--persistent",
            ];
            argv.extend(extra.iter().copied());
            assert!(
                Cli::try_parse_from(argv).is_ok(),
                "persistent must combine with {extra:?}"
            );
        }
    }

    #[test]
    fn harness_help_documents_persistent_mode() {
        use clap::CommandFactory as _;

        let mut command = Cli::command();
        let harness = command
            .find_subcommand_mut("harness")
            .expect("harness subcommand");
        let help = harness.render_long_help().to_string();
        assert!(help.contains("--persistent"), "{help}");
        assert!(help.contains("__AFL_LOOP"), "{help}");
    }
}

#[cfg(all(test, feature = "clang-analysis"))]
mod clang_cli_tests {
    use super::*;
    use clap::Parser;
    #[test]
    fn explicit_clang_analysis_conflicts_with_other_discovery_producers() {
        let base = ["oxfuzz", "discover", ".", "--lang", "c", "--clang"];
        assert!(Cli::try_parse_from(base).is_ok());
        for extra in [vec!["--rank"], vec!["--ai", "require"]] {
            let mut args = base.to_vec();
            args.extend(extra);
            assert_eq!(
                Cli::try_parse_from(args)
                    .err()
                    .expect("analysis flags must be rejected")
                    .kind(),
                clap::error::ErrorKind::ArgumentConflict
            );
        }
        #[cfg(feature = "semgrep-enrichment")]
        {
            let mut args = base.to_vec();
            args.push("--semgrep");
            assert_eq!(
                Cli::try_parse_from(args)
                    .err()
                    .expect("analysis flags must be rejected")
                    .kind(),
                clap::error::ErrorKind::ArgumentConflict
            );
        }
    }
}

#[cfg(all(test, not(feature = "clang-analysis")))]
mod clang_disabled_cli_tests {
    use super::*;
    use clap::Parser;
    #[test]
    fn absent_clang_feature_does_not_advertise_or_accept_analysis() {
        assert_eq!(
            Cli::try_parse_from(["oxfuzz", "discover", ".", "--lang", "c", "--clang"])
                .err()
                .expect("analysis flags must be rejected")
                .kind(),
            clap::error::ErrorKind::UnknownArgument
        );
    }
}

#[cfg(all(test, feature = "model-budgets"))]
mod model_budget_cli_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn model_budget_status_command_uses_selected_configuration() {
        let cli = Cli::try_parse_from(["oxfuzz", "--config", "/tmp/trial-config", "model-budget"])
            .unwrap();
        assert_eq!(
            cli.config,
            Some(std::path::PathBuf::from("/tmp/trial-config"))
        );
        assert!(matches!(cli.command, Commands::ModelBudget));
    }
}

#[cfg(all(test, feature = "managed-mutators"))]
mod mutator_cli_tests {
    use super::*;
    #[test]
    fn native_mutator_import_requires_an_explicit_source_file() {
        assert!(Cli::try_parse_from([
            "oxfuzz", "mutator", "/project", "--target", "parse", "attach"
        ])
        .is_err());
        assert!(matches!(
            Cli::try_parse_from([
                "oxfuzz",
                "mutator",
                "/project",
                "--target",
                "parse",
                "attach",
                "--source",
                "mutator.c"
            ])
            .unwrap()
            .command,
            Commands::Mutator(_)
        ));
    }

    #[test]
    fn a_grammar_mutator_needs_its_grammar_file() {
        assert!(Cli::try_parse_from([
            "oxfuzz", "mutator", "/project", "--target", "parse", "grammar"
        ])
        .is_err());
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "mutator",
            "/project",
            "--target",
            "parse",
            "--engine",
            "libfuzzer",
            "grammar",
            "--grammar",
            "json.bnf",
            "--emit",
            "mutator.c",
        ])
        .unwrap();
        let Commands::Mutator(MutatorArgs {
            command: MutatorCommand::Grammar { grammar, emit },
            ..
        }) = parsed.command
        else {
            panic!("expected mutator grammar");
        };
        assert_eq!(grammar, PathBuf::from("json.bnf"));
        assert_eq!(emit, Some(PathBuf::from("mutator.c")));
    }
}

#[cfg(feature = "managed-mutators")]
#[derive(clap::Args)]
pub(crate) struct MutatorArgs {
    pub(crate) project: PathBuf,
    #[arg(long)]
    pub(crate) target: String,
    #[arg(long, default_value = "afl++")]
    pub(crate) engine: String,
    #[command(subcommand)]
    pub(crate) command: MutatorCommand,
}

#[cfg(feature = "managed-mutators")]
#[derive(Subcommand)]
pub(crate) enum MutatorCommand {
    /// Compile a new unpromoted harness revision containing this native source.
    Attach {
        #[arg(long)]
        source: PathBuf,
    },
    /// Generate a native mutator from a BNF grammar and compile a new
    /// unpromoted harness revision containing it. The generated source is
    /// reviewed, qualified and promoted like hand-written source.
    Grammar {
        /// Grammar file: `name = alt | alt ;` rules of quoted terminals and
        /// rule names; the first rule is the start rule.
        #[arg(long)]
        grammar: PathBuf,
        /// Also write the generated mutator source to this file.
        #[arg(long, value_name = "FILE")]
        emit: Option<PathBuf>,
    },
    /// Run the existing independent review and bounded sandbox smoke qualification.
    Qualify,
    /// Approve the exact qualified revision through the existing human gate.
    Promote,
    /// Read source, artifact, image and bounded smoke evidence.
    Status,
}

#[cfg(test)]
mod unread_flag_tests {
    use clap::Parser as _;

    use super::{Cli, Commands};

    #[test]
    fn triage_and_ci_do_not_accept_a_language_they_never_read() {
        // Both work from the promoted harness or the retained run workspace,
        // so a `--lang` value could not change their result (Engineering
        // Protocol 2.16: never accept a setting nothing reads).
        for argv in [
            ["oxfuzz", "triage", "/p", "--target", "t", "--lang", "c"].as_slice(),
            ["oxfuzz", "ci", "/p", "--target", "t", "--lang", "c"].as_slice(),
        ] {
            assert!(
                Cli::try_parse_from(argv).is_err(),
                "{argv:?} must not parse"
            );
        }
        for argv in [
            ["oxfuzz", "triage", "/p", "--target", "t"].as_slice(),
            ["oxfuzz", "ci", "/p", "--target", "t"].as_slice(),
        ] {
            assert!(Cli::try_parse_from(argv).is_ok(), "{argv:?} must parse");
        }
    }

    #[test]
    fn issue_requires_a_crash_unless_testing_the_connection() {
        let id = "6648e1d3-f5c2-4039-a336-5dc336590709";
        let parsed = Cli::try_parse_from(["oxfuzz", "issue", "/p", "--crash", id]).unwrap();
        let Commands::Issue(crate::args::IssueArgs {
            crash, draft, test, ..
        }) = parsed.command
        else {
            panic!("expected issue");
        };
        assert_eq!(crash.as_deref(), Some(id));
        assert!(!draft && !test);

        let parsed =
            Cli::try_parse_from(["oxfuzz", "issue", "/p", "--crash", id, "--draft"]).unwrap();
        let Commands::Issue(crate::args::IssueArgs { draft, .. }) = parsed.command else {
            panic!("expected issue");
        };
        assert!(draft);

        assert!(Cli::try_parse_from(["oxfuzz", "issue", "/p", "--test"]).is_ok());
        // Filing needs a crash to file; a draft and a connection test are
        // different operations.
        assert!(Cli::try_parse_from(["oxfuzz", "issue", "/p"]).is_err());
        assert!(Cli::try_parse_from(["oxfuzz", "issue", "/p", "--test", "--draft"]).is_err());
    }

    #[test]
    fn kernel_needs_a_kernel_and_rootfs_unless_a_manager_config_names_them() {
        let parse = |args: &[&str]| {
            Cli::try_parse_from(["oxfuzz", "kernel", "/p"].iter().chain(args)).map(|cli| {
                let Commands::Kernel(args) = cli.command else {
                    panic!("expected kernel");
                };
                args
            })
        };
        let args = parse(&[
            "--kernel-image",
            "/k/Image",
            "--rootfs",
            "/k/rootfs.img",
            "--ssh-key",
            "/k/id_rsa",
            "--vms",
            "1",
            "--duration",
            "30m",
        ])
        .unwrap();
        assert_eq!(
            args.kernel_image.as_deref(),
            Some(std::path::Path::new("/k/Image"))
        );
        assert_eq!(
            args.rootfs.as_deref(),
            Some(std::path::Path::new("/k/rootfs.img"))
        );
        assert_eq!(args.vms, Some(1));
        assert_eq!(args.duration, "30m");
        assert!(!args.json);

        let from_config = parse(&["--manager-cfg", "/k/manager.cfg"]).unwrap();
        assert!(from_config.kernel_image.is_none() && from_config.rootfs.is_none());
        assert_eq!(from_config.duration, "1h");

        assert!(parse(&[]).is_err());
        assert!(parse(&["--kernel-image", "/k/Image"]).is_err());
        assert!(parse(&["--manager-cfg", "/c", "--vms", "0"]).is_err());
        assert!(parse(&["--manager-cfg", "/c", "--vms", "5"]).is_err());
    }

    #[cfg(feature = "binary-only-fuzzing")]
    #[test]
    fn binary_messages_is_a_server_mode_and_excludes_stdin() {
        let messages_of = |args: &[&str]| {
            let Commands::Binary(crate::args::BinaryArgs { input, .. }) = Cli::try_parse_from(
                ["oxfuzz", "binary", "/p", "--binary", "/b"]
                    .iter()
                    .chain(args),
            )
            .unwrap()
            .command
            else {
                panic!("expected binary");
            };
            (input.socket, input.messages)
        };
        assert_eq!(messages_of(&["--socket", "--messages"]), (true, true));
        // Messages imply a server target; `--socket` may be left out.
        assert_eq!(messages_of(&["--messages"]), (false, true));
        assert_eq!(messages_of(&["--socket"]), (true, false));
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "binary",
            "/p",
            "--binary",
            "/b",
            "--stdin",
            "--messages"
        ])
        .is_err());
    }

    #[cfg(feature = "binary-only-fuzzing")]
    #[test]
    fn binary_issue_names_a_session_report_and_a_finding() {
        let parsed = Cli::try_parse_from([
            "oxfuzz",
            "binary-issue",
            "/p",
            "--report",
            "/w/session/report.json",
            "--finding",
            "e87a3081cfe0",
            "--draft",
        ])
        .unwrap();
        let Commands::BinaryIssue(crate::args::BinaryIssueArgs {
            project,
            report,
            finding,
            draft,
        }) = parsed.command
        else {
            panic!("expected binary-issue");
        };
        assert_eq!(project, std::path::PathBuf::from("/p"));
        assert_eq!(report, std::path::PathBuf::from("/w/session/report.json"));
        assert_eq!((finding.as_str(), draft), ("e87a3081cfe0", true));
        // Both the report and the finding are required: neither has a default.
        assert!(Cli::try_parse_from(["oxfuzz", "binary-issue", "/p", "--report", "/r"]).is_err());
        assert!(
            Cli::try_parse_from(["oxfuzz", "binary-issue", "/p", "--finding", "e87a3081"]).is_err()
        );
    }

    #[cfg(feature = "binary-only-fuzzing")]
    #[test]
    fn binary_needs_the_binary_and_defaults_to_file_input() {
        let parsed =
            Cli::try_parse_from(["oxfuzz", "binary", "/p", "--binary", "/b/parser"]).unwrap();
        let Commands::Binary(crate::args::BinaryArgs {
            binary,
            input,
            duration,
            timeout_ms,
            seeds,
            libs,
            json,
            ..
        }) = parsed.command
        else {
            panic!("expected binary");
        };
        assert_eq!(binary, std::path::PathBuf::from("/b/parser"));
        assert_eq!(
            (input, duration.as_str(), timeout_ms, json),
            (crate::args::BinaryInputFlags::default(), "60s", 1000, false)
        );
        assert!(seeds.is_none() && libs.is_none());
        assert!(Cli::try_parse_from(["oxfuzz", "binary", "/p"]).is_err());
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "binary",
            "/p",
            "--binary",
            "/b",
            "--stdin",
            "--seeds",
            "/s",
            "--libs",
            "/l",
            "--duration",
            "10m",
            "--timeout-ms",
            "250",
            "--json",
        ])
        .is_ok());
        // A server target takes the input as its first accepted connection;
        // that excludes reading it from standard input.
        let Commands::Binary(crate::args::BinaryArgs { input, .. }) =
            Cli::try_parse_from(["oxfuzz", "binary", "/p", "--binary", "/b", "--socket"])
                .unwrap()
                .command
        else {
            panic!("expected binary");
        };
        assert!(input.socket && !input.stdin);
        assert!(Cli::try_parse_from([
            "oxfuzz", "binary", "/p", "--binary", "/b", "--socket", "--stdin",
        ])
        .is_err());
    }

    #[cfg(feature = "crash-bisection")]
    #[test]
    fn bisect_needs_a_crash_and_a_good_revision() {
        let id = "6648e1d3-f5c2-4039-a336-5dc336590709";
        let parsed = Cli::try_parse_from([
            "oxfuzz", "bisect", "/p", "--target", "f", "--crash", id, "--good", "v1.0",
        ])
        .unwrap();
        let Commands::Bisect(crate::args::BisectArgs {
            good, bad, json, ..
        }) = parsed.command
        else {
            panic!("expected bisect");
        };
        assert_eq!((good.as_str(), bad.as_str(), json), ("v1.0", "HEAD", false));
        assert!(
            Cli::try_parse_from(["oxfuzz", "bisect", "/p", "--target", "f", "--crash", id])
                .is_err()
        );
        assert!(
            Cli::try_parse_from(["oxfuzz", "bisect", "/p", "--target", "f", "--good", "v1"])
                .is_err()
        );
    }

    #[test]
    fn dict_sets_clears_or_shows() {
        let parsed =
            Cli::try_parse_from(["oxfuzz", "dict", "/p", "--target", "f", "--set", "my.dict"])
                .unwrap();
        let Commands::Dict(crate::args::DictArgs { set, clear, .. }) = parsed.command else {
            panic!("expected dict");
        };
        assert_eq!(set.as_deref(), Some(std::path::Path::new("my.dict")));
        assert!(!clear);
        assert!(Cli::try_parse_from(["oxfuzz", "dict", "/p", "--target", "f"]).is_ok());
        assert!(Cli::try_parse_from(["oxfuzz", "dict", "/p", "--target", "f", "--clear"]).is_ok());
        assert!(Cli::try_parse_from([
            "oxfuzz", "dict", "/p", "--target", "f", "--set", "d", "--clear"
        ])
        .is_err());
        // `run --dict` is the same operation, done before the run starts.
        let parsed = Cli::try_parse_from([
            "oxfuzz", "run", "/p", "--target", "f", "--engine", "afl++", "--dict", "my.dict",
        ])
        .unwrap();
        let Commands::Run(crate::args::RunArgs { dict, .. }) = parsed.command else {
            panic!("expected run");
        };
        assert_eq!(dict.as_deref(), Some(std::path::Path::new("my.dict")));
        // A replay reruns retained inputs; it cannot take a new dictionary.
        assert!(Cli::try_parse_from([
            "oxfuzz",
            "run",
            "/p",
            "--replay",
            "6648e1d3-f5c2-4039-a336-5dc336590709",
            "--dict",
            "my.dict"
        ])
        .is_err());
    }

    #[test]
    fn coverage_accepts_line_report_outputs() {
        let parsed = Cli::try_parse_from([
            "oxfuzz", "coverage", "/p", "--target", "f", "--lcov", "c.info", "--html", "c.html",
        ])
        .unwrap();
        let Commands::Coverage(crate::args::CoverageArgs { lcov, html, .. }) = parsed.command
        else {
            panic!("expected coverage");
        };
        assert_eq!(lcov.as_deref(), Some(std::path::Path::new("c.info")));
        assert_eq!(html.as_deref(), Some(std::path::Path::new("c.html")));

        let parsed = Cli::try_parse_from(["oxfuzz", "coverage", "/p", "--target", "f"]).unwrap();
        let Commands::Coverage(crate::args::CoverageArgs { lcov, html, .. }) = parsed.command
        else {
            panic!("expected coverage");
        };
        assert!(lcov.is_none() && html.is_none());
    }

    #[cfg(feature = "crash-alerts")]
    #[test]
    fn notify_needs_a_project_and_target_unless_testing_the_webhook() {
        let parsed =
            Cli::try_parse_from(["oxfuzz", "notify", "/p", "--target", "parse_header"]).unwrap();
        let Commands::Notify(crate::args::NotifyArgs {
            project,
            target,
            test,
        }) = parsed.command
        else {
            panic!("expected notify");
        };
        assert_eq!(project.as_deref(), Some(std::path::Path::new("/p")));
        assert_eq!(target.as_deref(), Some("parse_header"));
        assert!(!test);

        assert!(Cli::try_parse_from(["oxfuzz", "notify", "--test"]).is_ok());
        assert!(Cli::try_parse_from(["oxfuzz", "notify"]).is_err());
        assert!(Cli::try_parse_from(["oxfuzz", "notify", "/p"]).is_err());
    }
}

#[cfg(all(test, feature = "run-closeout"))]
mod closeout_help_tests {
    use clap::CommandFactory as _;

    use super::Cli;

    #[test]
    fn closeout_help_names_the_steps_the_service_runs() {
        let help = Cli::command()
            .find_subcommand("closeout")
            .expect("closeout subcommand")
            .get_about()
            .expect("closeout help text")
            .to_string();
        assert!(help.contains("edge set"), "{help}");
        assert!(!help.contains("blockers"), "{help}");
        assert!(!help.contains("coverage"), "{help}");
    }
}
