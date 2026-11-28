//! One-command onboarding pipeline (`oxfuzz fuzz`): discover -> harness ->
//! smoke -> promote -> campaign, composed from the existing container
//! operations so every presentation layer shares one orchestration
//! (Engineering Protocol 2.9).
//!
//! The pipeline is a composition, not a new code path: target discovery is
//! [`ServiceContainer::discover`], harness work is
//! [`ServiceContainer::harness_generate`] +
//! [`ServiceContainer::harness_smoke_with_review_bypass`], the human gate is
//! [`ServiceContainer::harness_promote`] (which enforces
//! `Action::PromoteHarness` approval, smoke evidence, and digest matches), and
//! the run is [`ServiceContainer::run_campaign_observed`]. Promotion is never
//! skipped for a fresh harness, and a denied promotion stops the pipeline
//! before any campaign rather than falling back to an un-promoted run.

mod prepared;
pub(super) use prepared::verify_prepared_harness;
pub use prepared::{PreparedHarnessSource, MAX_PREPARED_HARNESS_SOURCE_BYTES};

use std::path::Path;

use hf_core::engine::{EngineKind, FuzzProgress};
use hf_core::error::ClassifiedError;
use hf_core::harness::{Harness, HarnessStatus};
use hf_core::target::{TargetCandidate, TargetLanguage};
use uuid::Uuid;

use super::harness::{HarnessBuildObserver, HarnessStep};
use super::project_identity::select_target_candidate;
use super::{AiPolicy, CampaignOutcome, ServiceContainer};
use crate::harness_review::HarnessReviewBypass;
use crate::verification::VerdictLevel;

/// Auto-repair passes granted to the pipeline's compile stage. The standalone
/// `harness` command defaults to no repairs because the operator watches a
/// single draft; the pipeline drafts unattended, so it always repairs before
/// giving up on a target. Owned here (Engineering Protocol 2.15): no CLI flag
/// or config field varies it.
pub const FUZZ_PIPELINE_REPAIRS: usize = 2;

/// LLM seeds requested when a campaign, a run, or `corpus llmseed` seeds a
/// target's corpus. One count for every caller, so a run and a campaign over
/// the same target start from comparable corpora.
pub const LLM_SEED_COUNT: usize = 12;

/// Operator request for the onboarding pipeline. Every field is explicit:
/// `target: None` auto-picks the highest-fit candidate with a working harness
/// path (`TargetLanguage::harnessable`) that the engine can drive, and
/// `lang: None` scans every discoverable language instead of defaulting one.
pub struct FuzzRequest<'a> {
    /// Exact operator-supplied source; never reused, drafted or repaired.
    pub prepared_harness: Option<PreparedHarnessSource>,
    /// Project root path.
    pub project: &'a Path,
    /// Target symbol (or `file::symbol`); `None` auto-picks by fit score.
    pub target: Option<&'a str>,
    /// Fuzzing engine.
    pub engine: EngineKind,
    /// Target language; `None` auto-detects from discovery.
    pub lang: Option<TargetLanguage>,
    /// Per-iteration fuzz duration in seconds.
    pub duration_secs: u64,
    /// Max run -> triage iterations.
    pub iterations: usize,
    /// Per-input timeout override in milliseconds; `None` applies the
    /// configured `fuzzing.default_timeout_ms`.
    pub timeout_ms: Option<u64>,
    /// Per-invocation AFL++ session resume request (the CLI's `--resume`);
    /// `None` applies the configured `fuzzing.default_resume`. Applies to
    /// every campaign iteration: iteration N continues iteration N-1's tree.
    pub resume: Option<bool>,
    /// Per-invocation opt-out of the independent LLM pre-execution review
    /// (the CLI's `--no-llm-review`); the human promotion gate is unaffected.
    pub review_bypass: HarnessReviewBypass,
    /// Force a fresh draft even when a promoted harness already exists for the
    /// target and engine.
    pub fresh: bool,
    /// Sanitizer for a freshly built harness (the CLI's `--sanitizer`);
    /// `None` applies the configured `fuzzing.default_sanitizer`. A promoted
    /// harness built with a DIFFERENT sanitizer is not reused: the request is
    /// honored by drafting and qualifying a fresh revision (the promotion gate
    /// still applies). The same value constrains the campaign stage.
    pub sanitizer: Option<hf_core::target::Sanitizer>,
    /// AFL++ `CmpLog` companion (the CLI's `--cmplog`): a fresh harness builds
    /// the companion, and the campaign drives it via `-c`. A promoted harness
    /// without a recorded companion is not reused for a `CmpLog` request.
    pub cmplog: bool,
    /// Per-invocation campaign seed (the CLI's `--seed`); `None` lets every
    /// iteration's run derive its own run-id seed. An explicit seed survives
    /// every campaign iteration and the persisted run config; engines
    /// without a fixed-seed knob record it without dispatching a flag.
    pub seed: Option<u64>,
}

/// Request for [`ServiceContainer::fuzz_prepare`]: the preparation stages of
/// the onboarding pipeline, without approval or a campaign.
pub struct FuzzPrepareRequest<'a> {
    /// Project root path.
    pub project: &'a Path,
    /// Target symbol (or `file::symbol`); `None` auto-picks by fit score.
    pub target: Option<&'a str>,
    /// Fuzzing engine the harness is built for.
    pub engine: EngineKind,
    /// Target language; `None` auto-detects from discovery.
    pub lang: Option<TargetLanguage>,
    /// Opt-out of the independent LLM pre-execution review.
    pub review_bypass: HarnessReviewBypass,
    /// Draft a fresh harness even when an approved one exists.
    pub fresh: bool,
    /// Sanitizer for a freshly built harness; `None` applies the configured default.
    pub sanitizer: Option<hf_core::target::Sanitizer>,
    /// Build the AFL++ `CmpLog` companion.
    pub cmplog: bool,
}

/// What [`ServiceContainer::fuzz_prepare`] produced: a target with either an
/// already-approved harness or a freshly smoke-tested one awaiting approval.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FuzzPrepared {
    /// The selected target symbol.
    pub target: String,
    /// The target's language.
    pub lang: TargetLanguage,
    /// The engine the harness is built for.
    pub engine: EngineKind,
    /// `true` when an approved harness was reused; nothing was built or run.
    pub harness_reused: bool,
    /// Compile repairs used (0 when reused).
    pub repairs_used: usize,
    /// Smoke repairs used (0 when reused).
    pub smoke_repairs: usize,
    /// Crashes the smoke test of the fresh revision retained (0 when reused).
    /// A nonzero count is a finding, not a preparation failure: the revision
    /// can be approved only through the explicit known-findings approval.
    pub smoke_crashes: u32,
}

/// [`ServiceContainer::fuzz_onboard`] stopped because the smoke test of a
/// fresh revision retained crashes.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SmokeCrashStop {
    /// The target whose smoke test crashed.
    pub target: String,
    /// Crashes the smoke test retained.
    pub crashes: u32,
}

/// Leading text of the error [`ServiceContainer::fuzz_onboard`] returns for a
/// crash-bearing smoke test; [`smoke_crash_stop`] reads it back.
const SMOKE_CRASH_STOP_PREFIX: &str = "fuzz smoke stopped: the qualification run of '";

/// Text between the target and the crash count in that error.
const SMOKE_CRASH_STOP_INFIX: &str = "' found ";

fn smoke_crash_stop_error(target: &str, crashes: u32) -> ClassifiedError {
    ClassifiedError::Validation(format!(
        "{SMOKE_CRASH_STOP_PREFIX}{target}{SMOKE_CRASH_STOP_INFIX}{crashes} crash(es), so the \
         revision cannot be promoted as crash-free. This is likely a real finding: review it \
         with `oxfuzz triage`; approving a crash-bearing revision is a separate, explicit \
         human decision."
    ))
}

/// Whether `error` is the stop [`ServiceContainer::fuzz_onboard`] reports
/// when a smoke test retained crashes, and for which target.
///
/// A presentation layer uses this to report the finding rather than a bare
/// failure. The pipeline's refusal to promote is unchanged either way.
#[must_use]
pub fn smoke_crash_stop(error: &ClassifiedError) -> Option<SmokeCrashStop> {
    let ClassifiedError::Validation(message) = error else {
        return None;
    };
    let rest = message.strip_prefix(SMOKE_CRASH_STOP_PREFIX)?;
    let (target, rest) = rest.split_once(SMOKE_CRASH_STOP_INFIX)?;
    let crashes = rest.split_whitespace().next()?.parse().ok()?;
    Some(SmokeCrashStop {
        target: target.to_owned(),
        crashes,
    })
}

/// Inputs to the shared preparation stages.
struct StageInputs<'a> {
    prepared_harness: Option<&'a PreparedHarnessSource>,
    project: &'a Path,
    target: Option<&'a str>,
    engine: EngineKind,
    lang: Option<TargetLanguage>,
    review_bypass: HarnessReviewBypass,
    fresh: bool,
    sanitizer: Option<hf_core::target::Sanitizer>,
    cmplog: bool,
}

/// The harness the preparation stages ended with.
enum StagedHarness {
    /// An approved revision reused as is; no build or smoke ran.
    Reused(Harness),
    /// A revision built (or supplied) and smoke-tested, awaiting approval.
    Qualified {
        exact_harness_id: Option<Uuid>,
        smoke: crate::verification::SmokeOutcome,
        repairs_used: usize,
        smoke_repairs: usize,
    },
}

/// Result of the shared preparation stages.
struct PreparedStages {
    target: String,
    lang: TargetLanguage,
    harness: StagedHarness,
}

/// A stage boundary of the onboarding pipeline, reported through the stage
/// sink so the operator watches the pipeline advance. Carries the facts the
/// stage acts on (target, engine, reuse); rendering belongs to the
/// presentation layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuzzStage {
    /// Compile the operator-supplied bytes without drafting or repair.
    PreparedHarness {
        target: String,
        engine: EngineKind,
        source_sha256: String,
    },
    /// Scanning the project and picking a target. `lang: None` means the scan
    /// covers every discoverable language.
    Discover {
        /// The requested language, or `None` for auto-detection.
        lang: Option<TargetLanguage>,
    },
    /// Drafting and compiling (with the repair loop), or reusing the promoted
    /// revision when `reused` is set.
    Harness {
        /// The selected target symbol.
        target: String,
        /// The fuzzing engine the harness is built for.
        engine: EngineKind,
        /// `true` when an already-promoted revision is reused and no draft,
        /// compile, or repair runs.
        reused: bool,
    },
    /// A step inside the harness stage (drafting, a compile attempt, a
    /// failure, a repair). Reported between `Harness` and `Smoke` when a
    /// harness is drafted; a reused or supplied harness reports none.
    HarnessStep {
        /// The selected target symbol.
        target: String,
        /// What the harness stage is doing now.
        step: HarnessStep,
    },
    /// Smoke-qualifying the compiled harness (after the pre-execution review).
    Smoke {
        /// The selected target symbol.
        target: String,
        /// The fuzzing engine the harness is built for.
        engine: EngineKind,
    },
    /// The human promotion gate for the smoke-qualified revision.
    Promote {
        /// The selected target symbol.
        target: String,
        /// The fuzzing engine the harness is built for.
        engine: EngineKind,
    },
    /// The bounded campaign over the promoted harness.
    Campaign {
        /// The selected target symbol.
        target: String,
        /// The fuzzing engine driving the campaign.
        engine: EngineKind,
        /// Per-iteration fuzz duration in seconds.
        duration_secs: u64,
        /// Max run -> triage iterations.
        iterations: usize,
    },
}

/// The presentation payload for one [`FuzzStage`], shared by the desktop
/// `fuzz:stage` event and the web SSE event of the same name.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FuzzStageView {
    /// `discover`, `harness`, `smoke`, `approve`, or `campaign`. A
    /// [`FuzzStage::HarnessStep`] is a `harness` stage carrying `step`.
    pub stage: &'static str,
    /// The selected target, once one is picked.
    pub target: Option<String>,
    /// `true` when an approved harness was reused.
    pub reused: bool,
    /// The step inside the harness stage, when this event reports one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<HarnessStep>,
}

impl From<&FuzzStage> for FuzzStageView {
    fn from(stage: &FuzzStage) -> Self {
        let (name, target, reused, step) = match stage {
            FuzzStage::Discover { .. } => ("discover", None, false, None),
            FuzzStage::PreparedHarness { target, .. } => ("harness", Some(target), false, None),
            FuzzStage::Harness { target, reused, .. } => ("harness", Some(target), *reused, None),
            FuzzStage::HarnessStep { target, step } => {
                ("harness", Some(target), false, Some(*step))
            }
            FuzzStage::Smoke { target, .. } => ("smoke", Some(target), false, None),
            FuzzStage::Promote { target, .. } => ("approve", Some(target), false, None),
            FuzzStage::Campaign { target, .. } => ("campaign", Some(target), false, None),
        };
        Self {
            stage: name,
            target: target.cloned(),
            reused,
            step,
        }
    }
}

/// What a completed pipeline produced: the promoted harness revision and the
/// campaign outcome over it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct FuzzOutcome {
    /// Supplied-source provenance; absent when the pipeline selected its source.
    pub prepared_harness_sha256: Option<String>,
    /// The fuzzed target symbol.
    pub target: String,
    /// The target's language (auto-detected unless the request pinned it).
    pub lang: TargetLanguage,
    /// The engine the campaign ran.
    pub engine: EngineKind,
    /// Persisted id of the promoted harness revision the campaign ran.
    pub harness_id: Uuid,
    /// `true` when an already-promoted harness was reused and no draft, smoke,
    /// or promotion ran in this invocation.
    pub harness_reused: bool,
    /// LLM repair passes the compile needed (always 0 for a reused harness).
    pub repairs_used: usize,
    /// Smoke-failure repairs before the harness qualified (always 0 for a
    /// reused or supplied harness).
    pub smoke_repairs: usize,
    /// The campaign outcome (iterations, coverage, crashes, termination).
    pub campaign: CampaignOutcome,
}

/// Shipped harness files named in the "no targets" message.
const MAX_NAMED_FUZZ_ENTRIES: usize = 3;

/// Why discovery found nothing. A project whose C/C++ units are fuzz harnesses
/// (honggfuzz's examples, for instance) has no library code of its own, and
/// saying so beats a later linker failure.
fn no_targets_message(project: &Path) -> String {
    let inputs = hf_harness::project_sources::ProjectLinkInputs::collect(project, &[]);
    let entries = inputs.fuzz_entries();
    if entries.is_empty() {
        return "no fuzzable targets discovered in the project".to_owned();
    }
    let named = entries
        .iter()
        .take(MAX_NAMED_FUZZ_ENTRIES)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    let more = entries.len().saturating_sub(MAX_NAMED_FUZZ_ENTRIES);
    let named = if more > 0 {
        format!("{named} and {more} more")
    } else {
        named
    };
    format!(
        "no fuzzable targets discovered in the project: it is already a fuzz harness ({named}) \
         rather than library code. Build that harness with its own instructions, or open the \
         library it tests as the project"
    )
}

/// Wrap a stage failure with the stage name and a remediation hint, so a
/// failure at any point of the pipeline says both what stopped and what to try
/// next. The underlying error's own text (and classification prefix) is kept.
fn stage_failure(stage: &str, error: &ClassifiedError, remediation: &str) -> ClassifiedError {
    ClassifiedError::Validation(format!(
        "fuzz {stage} failed: {error}; remediation: {remediation}"
    ))
}

/// The promote stage is the human gate (Engineering Protocol 2.12): a denial
/// stops the pipeline before any campaign, and the message must name what was
/// denied and how to approve it.
fn promote_failure(target: &str, error: &ClassifiedError) -> ClassifiedError {
    let text = error.to_string();
    if text.contains("guardrail denied") {
        ClassifiedError::Validation(format!(
            "fuzz stopped at the promote stage: promotion of the smoke-qualified harness for \
             '{target}' was denied ({text}). Nothing was promoted and no fuzzer ran. Answer the \
             approval prompt with 'y', or export HF_AUTO_APPROVE=1 for an unattended run, then \
             re-run `oxfuzz fuzz`."
        ))
    } else {
        stage_failure(
            "promote",
            error,
            "promotion requires a crash-free smoke run of the exact active revision; \
             re-run `oxfuzz fuzz`, or inspect the harness with `oxfuzz harness`",
        )
    }
}

impl ServiceContainer {
    /// Run the whole onboarding pipeline in one operation: discover (and pick)
    /// a target, reuse its promoted harness or draft + compile + smoke + promote
    /// a fresh one, then run a bounded campaign over it.
    ///
    /// Every stage boundary is reported through `on_stage`; campaign progress
    /// flows through `on_progress` exactly as for
    /// [`ServiceContainer::run_campaign_observed`]. A failure at any stage
    /// returns an error naming the stage and a remediation; a denied promotion
    /// stops the pipeline before any campaign.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when discovery finds no usable target, the
    /// harness fails to compile after [`FUZZ_PIPELINE_REPAIRS`] repairs, smoke
    /// qualification fails or finds crashes, promotion is denied, or the
    /// campaign itself fails.
    pub async fn fuzz_onboard(
        &self,
        request: FuzzRequest<'_>,
        on_stage: &(dyn Fn(FuzzStage) + Send + Sync),
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<FuzzOutcome, ClassifiedError> {
        if let Some(source) = &request.prepared_harness {
            source.validate(request.target)?;
        }
        let project = request.project;
        let engine = request.engine;
        super::resolve_fuzzing_run(
            engine,
            request.duration_secs,
            None,
            request.timeout_ms,
            request.resume,
            request.sanitizer,
            request.cmplog.then_some(true),
            request.seed,
        )?;

        let PreparedStages {
            target,
            lang,
            harness: staged,
        } = self
            .prepare_stages(
                StageInputs {
                    prepared_harness: request.prepared_harness.as_ref(),
                    project,
                    target: request.target,
                    engine,
                    lang: request.lang,
                    review_bypass: request.review_bypass,
                    fresh: request.fresh,
                    sanitizer: request.sanitizer,
                    cmplog: request.cmplog,
                },
                on_stage,
                on_progress,
            )
            .await?;

        let (harness, repairs_used, smoke_repairs, harness_reused) = match staged {
            StagedHarness::Reused(harness) => (harness, 0, 0, true),
            StagedHarness::Qualified {
                exact_harness_id,
                smoke,
                repairs_used,
                smoke_repairs,
            } => {
                // This pipeline promotes on one prompt and then starts a
                // campaign, so it never carries a crash-bearing revision
                // forward: that approval is its own explicit decision.
                if smoke.summary.crashes > 0 {
                    return Err(smoke_crash_stop_error(&target, smoke.summary.crashes));
                }
                // Stage 4: the human promotion gate. A denial stops here.
                on_stage(FuzzStage::Promote {
                    target: target.clone(),
                    engine,
                });
                let promoted = match (exact_harness_id, request.prepared_harness.as_ref()) {
                    (Some(id), Some(source)) => {
                        let binary = smoke.summary.binary_sha256.as_deref().ok_or_else(|| {
                            ClassifiedError::Validation(
                                "supplied harness smoke has no binary digest".into(),
                            )
                        })?;
                        self.harness_promote_exact(
                            project,
                            &target,
                            engine,
                            id,
                            &source.sha256,
                            binary,
                        )
                        .await
                        .map_err(ClassifiedError::from)
                    }
                    _ => self.harness_promote(project, &target, engine).await,
                }
                .map_err(|error| promote_failure(&target, &error))?;
                (promoted, repairs_used, smoke_repairs, false)
            }
        };

        // Stage 5: the bounded campaign over the promoted revision. The campaign
        // re-verifies promotion and build inputs itself (Engineering Protocol
        // 2.19), so a stale reuse decision cannot slip an un-promoted harness in.
        on_stage(FuzzStage::Campaign {
            target: target.clone(),
            engine,
            duration_secs: request.duration_secs,
            iterations: request.iterations,
        });
        let campaign_future = self.run_campaign_observed(
            project,
            Some(&target),
            engine,
            lang,
            request.duration_secs,
            request.timeout_ms,
            request.resume,
            request.sanitizer,
            request.cmplog.then_some(true),
            request.seed,
            request.iterations,
            on_progress,
        );
        let campaign = Box::pin(prepared::with_harness(
            &harness,
            request.prepared_harness.as_ref(),
            campaign_future,
        ))
        .await
        .map_err(|error| {
            stage_failure(
                "campaign",
                &error,
                "the harness is promoted; `oxfuzz campaign` reruns just this stage",
            )
        })?;

        Ok(FuzzOutcome {
            prepared_harness_sha256: request
                .prepared_harness
                .as_ref()
                .map(|source| source.sha256.clone()),
            target,
            lang,
            engine,
            harness_id: harness.id,
            harness_reused,
            repairs_used,
            smoke_repairs,
            campaign,
        })
    }

    /// Run the onboarding pipeline's preparation stages only: discover and
    /// pick a target, then reuse its approved harness or draft, compile, and
    /// smoke-test one. Stops before approval: it never approves a harness or
    /// starts a campaign. The GUI's one-click action calls this, then shows
    /// the harness for a person to approve.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when discovery finds no usable target, the
    /// harness fails to compile after repairs, or the smoke test fails. A smoke
    /// test that finds crashes is not an error: see
    /// [`FuzzPrepared::smoke_crashes`].
    pub async fn fuzz_prepare(
        &self,
        request: FuzzPrepareRequest<'_>,
        on_stage: &(dyn Fn(FuzzStage) + Send + Sync),
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<FuzzPrepared, ClassifiedError> {
        let engine = request.engine;
        let PreparedStages {
            target,
            lang,
            harness,
        } = self
            .prepare_stages(
                StageInputs {
                    prepared_harness: None,
                    project: request.project,
                    target: request.target,
                    engine,
                    lang: request.lang,
                    review_bypass: request.review_bypass,
                    fresh: request.fresh,
                    sanitizer: request.sanitizer,
                    cmplog: request.cmplog,
                },
                on_stage,
                on_progress,
            )
            .await?;
        let (harness_reused, repairs_used, smoke_repairs, smoke_crashes) = match harness {
            StagedHarness::Reused(_) => (true, 0, 0, 0),
            StagedHarness::Qualified {
                repairs_used,
                smoke_repairs,
                smoke,
                ..
            } => (false, repairs_used, smoke_repairs, smoke.summary.crashes),
        };
        Ok(FuzzPrepared {
            target,
            lang,
            engine,
            harness_reused,
            repairs_used,
            smoke_repairs,
            smoke_crashes,
        })
    }

    /// The preparation stages shared by [`Self::fuzz_onboard`] and
    /// [`Self::fuzz_prepare`]: discover and pick a target, then reuse its
    /// approved harness or build and smoke-test one. Never approves anything.
    async fn prepare_stages(
        &self,
        inputs: StageInputs<'_>,
        on_stage: &(dyn Fn(FuzzStage) + Send + Sync),
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<PreparedStages, ClassifiedError> {
        let project = inputs.project;
        let engine = inputs.engine;
        // Stage 1: discover targets and pick one (explicit or top-ranked).
        on_stage(FuzzStage::Discover { lang: inputs.lang });
        let (mut target, lang) = self
            .fuzz_pick_target(project, inputs.target, inputs.lang, engine)
            .await
            .map_err(|error| {
                stage_failure(
                    "discover",
                    &error,
                    "pass --lang to force a language scan or --target to name a function; \
                     `oxfuzz discover` lists what the scanners see",
                )
            })?;

        if let (Some(_), Some(selector)) = (&inputs.prepared_harness, inputs.target) {
            target = selector.to_owned();
        }

        // Stage 2: reuse the promoted revision for (target, engine) when one is
        // active, unless the operator asked for a fresh draft. A requested
        // sanitizer the active revision was not built with forces a fresh
        // draft: reusing it would silently fuzz a different build than asked.
        // The same rule covers CmpLog: a CmpLog campaign needs the recorded
        // companion, so a companion-less revision is rebuilt with one.
        let reused = if inputs.fresh || inputs.prepared_harness.is_some() {
            None
        } else {
            self.reusable_promoted_harness(project, &target, engine, lang)
                .await
                .map_err(|error| {
                    stage_failure(
                        "harness",
                        &error,
                        "the retained harness state could not be read; re-run with --fresh to re-draft",
                    )
                })?
                .filter(|harness| {
                    inputs
                        .sanitizer
                        .is_none_or(|requested| requested == harness.sanitizer)
                })
                .filter(|harness| !inputs.cmplog || harness.cmplog.is_some())
        };

        if let Some(harness) = reused {
            on_stage(FuzzStage::Harness {
                target: target.clone(),
                engine,
                reused: true,
            });
            return Ok(PreparedStages {
                target,
                lang,
                harness: StagedHarness::Reused(harness),
            });
        }
        let (repairs_used, exact_harness_id) = if let Some(source) = &inputs.prepared_harness {
            on_stage(FuzzStage::PreparedHarness {
                target: target.clone(),
                engine,
                source_sha256: source.sha256.clone(),
            });
            let compiled = self.harness_compile(source.source.clone(), project, engine, &target, lang, inputs.sanitizer, inputs.cmplog).await
                .map_err(|error| stage_failure("harness", &error, "supplied source is never repaired; fix and review a new source/hash before retrying"))?;
            if compiled.status != HarnessStatus::Compiled {
                return Err(ClassifiedError::Harness(
                    "supplied harness failed to compile; no repair was attempted".into(),
                ));
            }
            (0, Some(compiled.harness_id))
        } else {
            on_stage(FuzzStage::Harness {
                target: target.clone(),
                engine,
                reused: false,
            });
            let on_step = |step: HarnessStep| {
                on_stage(FuzzStage::HarnessStep {
                    target: target.clone(),
                    step,
                });
            };
            let on_line = |line: &str| on_progress(FuzzProgress::LogLine(line.to_owned()));
            let generated = self
                .harness_generate_observed(
                    project,
                    &target,
                    engine,
                    lang,
                    FUZZ_PIPELINE_REPAIRS,
                    inputs.sanitizer,
                    inputs.cmplog,
                    false,
                    // The pipeline's own --ai handling happens in the CLI
                    // (provider detach / preflight); the service calls
                    // stay auto.
                    AiPolicy::Auto,
                    HarnessBuildObserver {
                        on_step: &on_step,
                        on_line: Some(&on_line),
                    },
                )
                .await
                .map_err(|error| {
                    stage_failure(
                        "harness",
                        &error,
                        "for a compile failure, --ai require makes a missing model an explicit \
                     error and the work-order flow authors the harness manually; for a \
                     sandbox error, `oxfuzz doctor` checks the sandbox image",
                    )
                })?;
            (generated.repairs_used, None)
        };

        // Stage 3: smoke qualification behind the pre-execution review.
        on_stage(FuzzStage::Smoke {
            target: target.clone(),
            engine,
        });
        // A supplied source is never repaired; a generated one is repaired
        // from its smoke output within the pipeline's repair budget, and
        // each repaired revision is reviewed and approved again.
        let report_repair = |attempt: usize, diagnostics: &str| {
            on_progress(FuzzProgress::LogLine(format!(
                "smoke repair {attempt}/{FUZZ_PIPELINE_REPAIRS} for '{target}': {}",
                diagnostics.lines().next().unwrap_or_default()
            )));
        };
        let qualified = match exact_harness_id {
            Some(id) => self
                .harness_smoke_exact(project, &target, engine, lang, id, inputs.review_bypass)
                .await
                .map(|smoke| super::QualifiedSmoke {
                    smoke,
                    smoke_repairs: 0,
                }),
            None => {
                self.harness_smoke_with_repair(
                    project,
                    &target,
                    engine,
                    lang,
                    inputs.review_bypass,
                    FUZZ_PIPELINE_REPAIRS,
                    &report_repair,
                    AiPolicy::Auto,
                )
                .await
            }
        }
        .map_err(|error| {
            stage_failure(
                "smoke",
                &error,
                "fix the harness and re-run; without a provider the review gate needs \
                     the explicit --no-llm-review opt-in",
            )
        })?;
        let smoke_repairs = qualified.smoke_repairs;
        let smoke = qualified.smoke;
        // A crash-bearing smoke test is returned as it is: what it means is
        // the caller's decision. Its verdict describes a run that stopped on
        // the crash, so it is not judged as a clean qualification here.
        if smoke.summary.crashes > 0 {
            return Ok(PreparedStages {
                target,
                lang,
                harness: StagedHarness::Qualified {
                    exact_harness_id,
                    smoke,
                    repairs_used,
                    smoke_repairs,
                },
            });
        }
        match smoke.verdict.level {
            VerdictLevel::Pass => {}
            VerdictLevel::Suspect => on_progress(FuzzProgress::LogLine(format!(
                "smoke verdict SUSPECT for '{target}' (verify at the promotion prompt): {}",
                smoke.verdict.reasons.join("; ")
            ))),
            VerdictLevel::Fail => {
                return Err(ClassifiedError::Validation(format!(
                    "fuzz smoke failed for '{target}': {}; fix the harness and re-run",
                    smoke.verdict.reasons.join("; ")
                )));
            }
        }
        Ok(PreparedStages {
            target,
            lang,
            harness: StagedHarness::Qualified {
                exact_harness_id,
                smoke,
                repairs_used,
                smoke_repairs,
            },
        })
    }

    /// Discover candidates and pick the pipeline's target.
    ///
    /// With `lang` set, one scan runs; with `lang: None` every supported
    /// language is scanned and the merged candidates compete. An explicit
    /// `target` is resolved against the discovered candidates (with the
    /// `file::symbol` ambiguity rules of the other commands); otherwise the
    /// highest-fit candidate the engine can drive wins.
    async fn fuzz_pick_target(
        &self,
        project: &Path,
        target: Option<&str>,
        lang: Option<TargetLanguage>,
        engine: EngineKind,
    ) -> Result<(String, TargetLanguage), ClassifiedError> {
        let candidates: Vec<TargetCandidate> = match lang {
            Some(lang) => self.discover(project, lang).await?.candidates,
            None => self.discover_every_language(project).await?,
        };
        if let Some(target) = target {
            let candidate = select_target_candidate(&candidates, target)?.ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "target '{target}' not found among the {} discovered candidate(s)",
                    candidates.len()
                ))
            })?;
            if !candidate.language.harnessable() {
                return Err(ClassifiedError::Validation(format!(
                    "harness generation is not yet available for {} targets; harnessable languages: {}",
                    candidate.language.as_str(),
                    TargetLanguage::harnessable_ids()
                )));
            }
            if !engine.supports_language(candidate.language) {
                return Err(ClassifiedError::Validation(format!(
                    "engine '{}' cannot drive a {:?} harness for '{target}'; \
                     choose an engine that supports {:?}",
                    engine.as_str(),
                    candidate.language,
                    candidate.language
                )));
            }
            return Ok((candidate.symbol.clone(), candidate.language));
        }
        // Auto-pick is a deterministic fit-score sort over the candidates the
        // pipeline can actually fuzz: the language must have a working harness
        // build path (the single `TargetLanguage::harnessable` predicate --
        // discovery scans more languages than it can harness) and the chosen
        // engine must drive it (same rule as `run_campaign`).
        let mut drivable: Vec<&TargetCandidate> = candidates
            .iter()
            .filter(|candidate| {
                candidate.language.harnessable() && engine.supports_language(candidate.language)
            })
            .collect();
        drivable.sort_by(|a, b| {
            b.fit_score
                .partial_cmp(&a.fit_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        let Some(best) =
            prefer_template_buildable(&drivable, |candidate| template_buildable(candidate, engine))
        else {
            if candidates.is_empty() {
                return Err(ClassifiedError::Validation(no_targets_message(project)));
            }
            if !candidates
                .iter()
                .any(|candidate| candidate.language.harnessable())
            {
                let mut languages: Vec<&str> = candidates
                    .iter()
                    .map(|candidate| candidate.language.as_str())
                    .collect();
                languages.sort_unstable();
                languages.dedup();
                return Err(ClassifiedError::Validation(format!(
                    "discovered {} candidate(s), but harness generation is not yet available for \
                     their language(s) ({}); harnessable languages: {}",
                    candidates.len(),
                    languages.join(", "),
                    TargetLanguage::harnessable_ids()
                )));
            }
            // Name the engine that does drive what was found, so a Go
            // project under the default engine is one flag from working.
            let mut hints: Vec<String> = candidates
                .iter()
                .filter_map(|candidate| {
                    let driver = candidate.language.default_engine()?;
                    Some(format!(
                        "{} targets run under --engine {}",
                        candidate.language.as_str(),
                        driver.as_str()
                    ))
                })
                .collect();
            hints.sort_unstable();
            hints.dedup();
            return Err(ClassifiedError::Validation(format!(
                "discovered {} candidate(s), but engine '{}' cannot drive any of their languages \
                 ({})",
                candidates.len(),
                engine.as_str(),
                hints.join("; ")
            )));
        };
        Ok((best.symbol.clone(), best.language))
    }

    /// Scan every supported language and merge the candidates. Languages whose
    /// scanner is unavailable in this build are skipped (the same tolerance
    /// `resolve_target_candidate_any_language` applies); every other discovery
    /// error propagates.
    async fn discover_every_language(
        &self,
        project: &Path,
    ) -> Result<Vec<TargetCandidate>, ClassifiedError> {
        let mut all = Vec::new();
        for language in [
            TargetLanguage::C,
            TargetLanguage::Cpp,
            TargetLanguage::Rust,
            TargetLanguage::Go,
            TargetLanguage::Python,
            TargetLanguage::Java,
            TargetLanguage::JavaScript,
        ] {
            match self.discover(project, language).await {
                Ok(inventory) => all.extend(inventory.candidates),
                Err(ClassifiedError::Validation(message))
                    if message.contains("not yet supported by the scanner") => {}
                Err(error) => return Err(error),
            }
        }
        Ok(all)
    }

    /// The workspace-active harness for (target, engine) when it is already
    /// promoted for the requested language, i.e. exactly the revision
    /// `run_campaign` would admit. `None` means the pipeline drafts and
    /// qualifies a fresh one: anything short of a promoted active revision --
    /// never compiled, stale markers, a draft or smoked-but-unapproved
    /// revision -- is not reusable campaign evidence.
    async fn reusable_promoted_harness(
        &self,
        project: &Path,
        target: &str,
        engine: EngineKind,
        lang: TargetLanguage,
    ) -> Result<Option<Harness>, ClassifiedError> {
        match self.active_harness(project, target, engine).await {
            Ok(harness)
                if harness.status == HarnessStatus::Promoted && harness.language == lang =>
            {
                Ok(Some(harness))
            }
            // A non-promoted active revision is not reusable campaign evidence,
            // and every Validation failure names a way there is no usable
            // active revision at all (never compiled, stale workspace markers,
            // engine mismatch); either way the pipeline drafts and qualifies a
            // fresh one.
            Ok(_) | Err(ClassifiedError::Validation(_)) => Ok(None),
            // Infrastructure failures still propagate.
            Err(error) => Err(error),
        }
    }
}

/// The first of the fit-sorted `drivable` candidates whose harness can be
/// built, or the first one when none can (its draft then names the reason).
///
/// A Go, Python, Java or JavaScript harness is always the fixed signature
/// template, which supports a class of parameter lists: JSON-java's top
/// candidate `XML.stringToValue(String, XMLXsiTypeConverter<?>)` is outside
/// it, and picking it failed the whole one-click flow while
/// `XML.toJSONObject(String)` was right there.
fn prefer_template_buildable<'a>(
    drivable: &[&'a TargetCandidate],
    buildable: impl Fn(&TargetCandidate) -> bool,
) -> Option<&'a TargetCandidate> {
    drivable
        .iter()
        .copied()
        .find(|candidate| buildable(candidate))
        .or_else(|| drivable.first().copied())
}

/// Whether a harness for `candidate` can be drafted without a model: always
/// for C, C++ and Rust (a model or the C template writes any signature), and
/// for the fixed-template languages when their template accepts it.
fn template_buildable(candidate: &TargetCandidate, engine: EngineKind) -> bool {
    match candidate.language {
        TargetLanguage::C | TargetLanguage::Cpp | TargetLanguage::Rust => true,
        TargetLanguage::Go
        | TargetLanguage::Python
        | TargetLanguage::Java
        | TargetLanguage::JavaScript => super::heuristic_draft(
            candidate,
            engine,
            hf_core::target::Sanitizer::Address,
            false,
        )
        .is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use hf_core::engine::EngineKind;

    use super::{FuzzStage, FuzzStageView, HarnessStep};

    fn view(stage: &FuzzStage) -> serde_json::Value {
        serde_json::to_value(FuzzStageView::from(stage)).unwrap()
    }

    #[test]
    fn stage_views_name_the_stage_and_its_target() {
        assert_eq!(
            view(&FuzzStage::Discover { lang: None }),
            serde_json::json!({ "stage": "discover", "target": null, "reused": false })
        );
        assert_eq!(
            view(&FuzzStage::Harness {
                target: "parse".to_owned(),
                engine: EngineKind::LibFuzzer,
                reused: true,
            }),
            serde_json::json!({ "stage": "harness", "target": "parse", "reused": true })
        );
        assert_eq!(
            view(&FuzzStage::Smoke {
                target: "parse".to_owned(),
                engine: EngineKind::LibFuzzer,
            }),
            serde_json::json!({ "stage": "smoke", "target": "parse", "reused": false })
        );
    }

    #[test]
    fn harness_steps_are_harness_stage_views_carrying_the_step() {
        assert_eq!(
            view(&FuzzStage::HarnessStep {
                target: "parse".to_owned(),
                step: HarnessStep::Repairing { repair: 1, max: 2 },
            }),
            serde_json::json!({
                "stage": "harness",
                "target": "parse",
                "reused": false,
                "step": { "kind": "repairing", "repair": 1, "max": 2 },
            })
        );
        assert_eq!(
            view(&FuzzStage::HarnessStep {
                target: "parse".to_owned(),
                step: HarnessStep::Compiling { attempt: 2 },
            })["step"],
            serde_json::json!({ "kind": "compiling", "attempt": 2 })
        );
    }
}

#[cfg(test)]
mod template_pick_tests {
    use hf_core::target::{
        InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
    };
    use std::path::PathBuf;

    fn candidate(symbol: &str, fit: f64) -> TargetCandidate {
        TargetCandidate {
            id: uuid::Uuid::new_v4(),
            project_root: PathBuf::from("/project"),
            language: TargetLanguage::Java,
            symbol: symbol.to_owned(),
            kind: TargetKind::Parser,
            location: SourceLocation {
                file: PathBuf::from("/project/XML.java"),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: None,
            input_surface: InputSurface::Bytes,
            complexity: 1,
            fit_score: fit,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        }
    }

    #[test]
    fn the_best_buildable_candidate_wins_over_a_higher_unbuildable_one() {
        let unbuildable = candidate("XML.stringToValue", 0.9);
        let buildable = candidate("XML.toJSONObject", 0.7);
        let drivable = [&unbuildable, &buildable];
        let picked =
            super::prefer_template_buildable(&drivable, |c| c.symbol == "XML.toJSONObject");
        assert_eq!(picked.unwrap().symbol, "XML.toJSONObject");
        // With nothing buildable the top candidate stays, so its draft error
        // names the reason.
        let picked = super::prefer_template_buildable(&drivable, |_| false);
        assert_eq!(picked.unwrap().symbol, "XML.stringToValue");
        assert!(super::prefer_template_buildable(&[], |_| true).is_none());
    }
}
