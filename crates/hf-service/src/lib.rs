//! hf-service: Business logic and orchestration for `oxfuzz`.
//!
//! See `docs/design/service-orchestration-design.md`.
//!
//! [`ServiceContainer`] is the single canonical service object: every
//! presentation layer (CLI, web, GUI) constructs one via
//! [`ServiceContainer::bootstrap`] and calls methods through it, keeping
//! business logic out of presentation crates (Engineering Protocol 2.9) and routing every
//! build/run through `hf-runtime` sandboxing (Engineering Protocol 2.12).

pub mod advisory;
mod advisory_lock;
pub mod agent;
pub mod approval;
#[cfg(feature = "automotive-scapy")]
pub mod automotive;
#[cfg(feature = "automotive-lab")]
pub mod automotive_lab;
#[cfg(feature = "automotive-scapy")]
pub mod automotive_offline;
#[cfg(feature = "automotive-scapy")]
pub mod automotive_report;
#[cfg(feature = "automotive-scapy")]
pub mod automotive_simulator;
#[cfg(feature = "build-doctor")]
pub mod build_doctor;
pub mod build_profiles;
pub mod campaign_allocation;
#[cfg(feature = "campaign-health")]
pub mod campaign_health;
pub mod campaign_state;
#[cfg(feature = "campaign-trust")]
pub mod campaign_trust;
#[cfg(feature = "change-aware")]
pub mod change_comparison;
#[cfg(feature = "change-aware")]
pub mod change_impact;
pub mod checkpoints;
#[cfg(feature = "clang-analysis")]
pub mod clang_analysis;
#[cfg(feature = "concolic-enrichment")]
pub mod concolic;
pub mod config;
pub mod container;
#[cfg(feature = "coverage-blockers")]
pub mod coverage_blockers;
mod crash_minimization;
pub mod defectdojo;
pub mod defectdojo_lifecycle;
pub mod diagnostics;
#[cfg(feature = "proof-carrying")]
pub mod evidence;
pub mod finding_evidence;
pub mod finding_proof;
#[cfg(feature = "finding-repair")]
pub mod finding_repair;
#[cfg(feature = "triage-disposition")]
pub mod finding_review;
pub mod harness_review;
#[cfg(feature = "harness-tournament")]
pub mod harness_tournament;
#[cfg(feature = "harness-work-order")]
pub mod harness_work_order;
pub mod init;
pub mod issue_tracker;
pub mod knowledge;
pub mod model_budget;
#[cfg(feature = "crash-alerts")]
pub mod notifications;
#[cfg(feature = "oracle-studio")]
pub mod oracle_studio;
// Cross-process ownership of AI discoveries and remediations, the only
// operations whose interrupted-state sweeps need it.
#[cfg(any(feature = "ai-target-ranking", feature = "patch-to-proof"))]
mod process_ownership;
pub mod recovery;
#[cfg(feature = "patch-to-proof")]
pub mod remediation;
#[cfg(feature = "patch-to-proof")]
pub mod remediation_workflow;
pub mod report;
pub mod report_export;
pub mod report_store;
pub mod repro;
mod repro_recipe;
#[cfg(any(
    feature = "campaign-health",
    feature = "campaign-trust",
    feature = "run-closeout"
))]
pub mod run_closeout;
mod run_history_error;
pub use run_history_error::{KeptRun, KeptRunReason, RunClearOutcome, RunHistoryError};
pub mod remote_arm;
pub mod run_comparison;
pub mod sarif;
mod schedule_retirement;
pub mod scheduler;
#[cfg(feature = "semgrep-enrichment")]
pub mod semgrep;
#[cfg(feature = "semgrep-enrichment")]
pub mod semgrep_recovery;
pub mod system;
mod syzkaller;
#[cfg(feature = "test-support")]
pub mod test_support;
#[cfg(feature = "triage-disposition")]
pub mod triage_disposition;
#[cfg(feature = "unreached-surface")]
pub mod unreached_surface;
pub mod verification;
pub mod weakness;
pub mod workbench;
pub mod workflow_approval;

#[cfg(feature = "build-doctor")]
pub use build_profiles::SaveBuildProfileRequest;
pub use build_profiles::{
    BuildDependency, BuildDependencyKind, BuildProfileView, ProfileBuildSystem,
};

pub use verification::{
    Confidence, CrashVerdict, HarnessNextStep, HarnessVerdict, SmokeOutcome, VerdictLevel,
};

pub use hf_agent::{
    AgentDefinition, AgentEvent, AgentRegistry, Autonomy, CollectingSink, EventSink, NullSink,
    TOOL_SPECS,
};
pub use hf_core::crash::Crash;
pub use hf_core::engine::{EngineCapabilities, EngineKind, EngineStats, FuzzProgress};
pub use hf_core::error::ClassifiedError;
pub use hf_core::harness::{DraftGenerator, HarnessStatus};
pub use hf_core::provider::ProviderStatus;
pub use hf_core::retired_engine::{RETIRED_ENGINE_ID, RETIRED_ENGINE_IDS};
pub use hf_core::runtime::{
    CommandResult, CommandTermination, ImmutableImageReference, ResourceLimits, RuntimeAdapter,
};
pub use hf_core::target::{Sanitizer, TargetInventory, TargetLanguage};
pub use hf_core::types::{Message, ProviderId, Role, SessionId};
pub use hf_coverage::CoverageSummaryView;
/// The coverage-plateau proposal a [`RunSummary`] carries.
pub use hf_coverage::StagnationProposal;
pub use hf_guardrails::{
    Action, ApprovalGate, EnvApprovalGate, GuardrailPolicy, Guardrails, RiskTier,
};
pub use hf_runtime::{
    can_run_platform, docker_cli_present, docker_daemon_ready, host_platform, norm_platform,
    platform_short, sandbox_image_arch, sandbox_image_present, scrubbed_command,
};
pub use hf_skills::{SkillDefinition, SkillRegistry, TrustTier};
pub use hf_storage::MAX_CAMPAIGN_HEALTH_EVENT_PAGE_SIZE;

pub use agent::{
    AgentDefinitionView, AgentRegistryInfo, AgentToolDefinition, AgentTurnRequest,
    ChatResponseLanguage, SkillDefinitionView,
};
/// Harness lint findings, re-exported so presentation layers can render them
/// without depending on `hf-harness` directly.
pub use hf_harness::{LintFinding, LintSeverity};

#[cfg(feature = "automotive-lab")]
pub use automotive_lab::{
    plan_sequence, protocol_state_coverage, reset_evidence, simulate_plan, EcuRule, EcuScript,
    LabCoverageRequest, LabPlanRequest, LabResetRequest, LabSimulateRequest, PlanRefusal,
    PlanSimulation, ProtocolStateCoverage, ResetEvidence, ResetOutcome, SequencePlan,
    SequencePlanRequest, StateModel, AUTOMOTIVE_LAB_SCHEMA_VERSION,
};
#[cfg(feature = "build-doctor")]
pub use build_doctor::{
    BuildDependencyStatus, BuildPlan, BuildPlanRunOutcome, BuildPlanRunStatus, BuildPlanStep,
    BuildProfileState, BuildSystem, BuildSystemDiagnosis, BuildSystemStatus, ProjectBuildDiagnosis,
    RunBuildPlanRequest,
};
#[cfg(feature = "campaign-health")]
pub use campaign_health::{
    assess_campaign_health, undelivered, CampaignHealthEventPage, CampaignHealthInput,
    CampaignHealthReport, CampaignHealthSettings, CampaignTelemetryView, HealthCondition,
    HealthEvent, HealthSeverity, MorningHealthSummary, PlateauCheck,
    CAMPAIGN_HEALTH_SCHEMA_VERSION,
};
#[cfg(feature = "campaign-trust")]
pub use campaign_trust::{
    assess_campaign_trust, CampaignTrustInput, CampaignTrustReport, CorpusEvidence,
    CoverageEvidence, GateVerdict, HarnessEvidence, RunEvidence, TriageEvidence, TrustClaim,
    TrustDetermination, TrustGate, CAMPAIGN_TRUST_SCHEMA_VERSION,
};
#[cfg(feature = "change-aware")]
pub use change_comparison::{
    change_comparison_defectdojo_document, ChangeAwarePlanEntry, ChangeImpactRequest,
    ChangeImpactView, PublishComparisonRequest, PublishDestination, PublishedComparison,
    RevisionComparisonRequest, RevisionComparisonView, RevisionRange, CHANGE_AWARE_SCHEMA_VERSION,
};
#[cfg(feature = "concolic-enrichment")]
pub use concolic::{
    content_digest, select_inputs, summarize, ConcolicAvailability, ConcolicOutcome,
    ConcolicStopReason, CONCOLIC_SCHEMA_VERSION,
};
#[cfg(feature = "native-analysis")]
pub use container::AnalyzedInventory;
#[cfg(feature = "harness-work-order")]
pub use container::HarnessWorkOrderExportRequest;
#[cfg(feature = "binary-only-fuzzing")]
pub use container::{
    binary_signal_name, parse_binary_dictionary, BinaryEnd, BinaryExplanation, BinaryFinding,
    BinaryFuzzOutcome, BinaryFuzzRequest, BinaryInput, BinaryPersistent, BinaryProfile,
    BinaryProgress, BinarySeedDraft, BinarySessionSummary, BinaryStage, ElfMachine, Linking,
    MinimizedInput, SeedPreview, BINARY_MAX_PERSISTENT_ITERATIONS, BINARY_MESSAGE_SEPARATOR,
};
pub use container::{
    build_sandbox_image, copy_project_sources, generate_target_seeds, initialize_workspace_root,
    project_workspace_dir, provider_pool_from_config, provider_pool_from_env, repo_root,
    runtime_from_env, smoke_crash_stop, workspace_dir, workspace_root, AgentInstanceSnapshot,
    AgentPoolSnapshot, ArtifactSummary, CompileOutcome, CorpusCapabilities, CorpusCapability,
    CorpusChange, CorpusImportOutcome, CorpusInventory, CoverageSample, EffectiveAutoRevert,
    FuzzOutcome, FuzzPrepareRequest, FuzzPrepared, FuzzRequest, FuzzRunOptions, FuzzStage,
    FuzzStageView, HarnessBuildObserver, HarnessStep, MemorySnapshot, MinimizeOutcome,
    OperationCancelOutcome, PreparedHarnessSource, ProjectSeedImport, ProviderSnapshot,
    QualifiedSmoke, RegressionResult, ReplayInputs, ReplayReview, RunCancelOutcome,
    RunControlStatus, RunDetailView, RunFunctionCoverage, RunHistoryItem, RunLifecycleStatus,
    RunOwnerView, RunSummary, RunTelemetryView, SchedulableTarget, SeedEntry,
    SeedRegenerationOutcome, SeedSurvivalReport, ServiceContainer, SmokeCrashStop, SystemSnapshot,
    SyzkallerRunOpts, SyzkallerSummary, FUZZ_PIPELINE_REPAIRS, LLM_SEED_COUNT,
    MAX_PREPARED_HARNESS_SOURCE_BYTES,
};
pub use container::{AiPolicy, CoverageLineReport, ScanPhase, ScanProgress};
#[cfg(feature = "crash-bisection")]
pub use container::{BisectOutcome, BisectResult, BisectStep, BisectVerdict};
#[cfg(feature = "run-closeout")]
pub use container::{CoverageDiffReport, RunEdgeSetCapture};
#[cfg(feature = "ai-target-ranking")]
pub use container::{RankedDiscoveryResult, RankedDiscoveryStatus, RankedInventoryAdvice};
#[cfg(feature = "coverage-blockers")]
pub use coverage_blockers::{
    CoverageBlocker, CoverageBlockerRequest, CoverageBlockerView, MeasurementStatus,
    NextExperiment, NextExperimentKind, COVERAGE_BLOCKER_SCHEMA_VERSION,
};
pub use defectdojo::{DefectDojoConfig, PushOutcome};
pub use defectdojo_lifecycle::{DefectDojoState, DefectDojoStatus};
#[cfg(feature = "patch-to-proof")]
pub use finding_proof::enrich_fix_verification;
pub use finding_proof::{
    finding_proof_card, finding_usage_review_state, held_for_usage_review,
    CasrExploitabilityDetermination, FindingEvidenceKind, FindingEvidenceReference,
    FindingProofCard, FindingProofClaim, FindingProofStatus, FindingUsageReviewState,
    FixVerificationDetermination, InputDependenceDetermination, ReachabilityDetermination,
    ReproductionDetermination, FINDING_PROOF_SCHEMA_VERSION,
};
#[cfg(feature = "finding-repair")]
pub use finding_repair::FindingHarnessRepair;
#[cfg(feature = "triage-disposition")]
pub use finding_review::{FindingDispositionFilter, FindingReviewFilter, FindingReviewItem};
pub use harness_review::{HarnessReviewBypass, HarnessReviewBypassSource};
#[cfg(feature = "harness-tournament")]
pub use harness_tournament::{
    HarnessCandidateEvidence, HarnessTournamentRequest, HarnessTournamentResult,
    HARNESS_TOURNAMENT_SCHEMA_VERSION,
};
#[cfg(feature = "harness-work-order")]
pub use harness_work_order::{
    build_work_order, quote_posix_arg, render_work_order, sanitize_work_order_diagnostic,
    verify_work_order, work_order_commands, work_order_rules, HarnessWorkOrder,
    HarnessWorkOrderAttempt, HarnessWorkOrderAttemptResult, HarnessWorkOrderError,
    HarnessWorkOrderErrorCode, HarnessWorkOrderErrorKind, HarnessWorkOrderPayload,
    HarnessWorkOrderRanking, HarnessWorkOrderSubmission, ImportHarnessWorkOrderSubmissionRequest,
    WorkOrderArg, WorkOrderCommand, WorkOrderCompileContext, WorkOrderPlaceholder, WorkOrderRule,
    WorkOrderSeedReference, WorkOrderSourceEvidence, WorkOrderStep, WorkOrderSubmissionOrigin,
    WorkOrderTargetEvidence, HARNESS_WORK_ORDER_SCHEMA_VERSION,
};
#[cfg(feature = "ai-target-ranking")]
pub use hf_storage::{AiDiscoveryState as RankedDiscoveryState, AiRankingSource as RankingSource};
pub use hf_storage::{AutoRevertEvent, GuardrailDecisionRecord, ProjectAutoRevert};
#[cfg(feature = "harness-work-order")]
pub use hf_storage::{HarnessWorkOrderAttemptStage, HarnessWorkOrderAttemptStatus};
#[cfg(feature = "patch-to-proof")]
pub use hf_storage::{RemediationOperationStage, RemediationOperationStatus};
pub use init::{
    config_resolution, init_at, init_workspace, set_cli_config_dir, ConfigDirResolution,
    ConfigDirSource, InitReport,
};
pub use issue_tracker::{CreatedIssue, IssueTrackerConfig};
#[cfg(feature = "oracle-studio")]
pub use oracle_studio::{
    OracleKind, OracleProperty, OracleScaffoldRequest, OracleScaffoldView, OracleSpec,
    OracleViolation, ORACLE_SCHEMA_VERSION, ORACLE_VIOLATION_MARKER,
};
#[cfg(feature = "patch-to-proof")]
pub use remediation_workflow::{
    RemediationApprovalView, RemediationApprover, RemediationDraftRequest, RemediationDraftView,
    RemediationOperationView, RemediationStartRequest,
};
pub use report::ReportLanguage;
pub use report_store::{ReportDraft, ReportPublication};
#[cfg(feature = "run-closeout")]
pub use run_closeout::{
    blocked_by, closeout_ladder, consumes, pending_steps, CloseoutAvailability, CloseoutReport,
    CloseoutStep, CloseoutStepRecord, StepOutcome, RUN_CLOSEOUT_SCHEMA_VERSION,
};
#[cfg(feature = "semgrep-enrichment")]
pub use semgrep::{
    SemgrepCancelOutcome, SemgrepFindingView, SemgrepInventoryView, SemgrepOperationState,
    SemgrepOperationView, SemgrepOverlayState, SemgrepTargetView,
};
pub use system::{
    build_sandbox_image_for_host, fuzzing_preflight, sandbox_image_remedy, system_status,
    FuzzingPreflight, SystemStatus,
};
#[cfg(feature = "triage-disposition")]
pub use triage_disposition::{
    triage_disposition, triage_order_key, ClaimCeiling, Disposition, DispositionAction,
    TriageDisposition, TriageOrderKey, TRIAGE_DISPOSITION_SCHEMA_VERSION,
};
#[cfg(feature = "unreached-surface")]
pub use unreached_surface::{
    coverage_attribution, unreached_surface, AttemptHistory, AttributionCandidate, AttributionTier,
    CoverageAttributionRequest, CoverageAttributionView, SurfaceMeasurement, UnreachedCandidate,
    UnreachedSurfaceRequest, UnreachedSurfaceView, COVERAGE_ATTRIBUTION_SCHEMA_VERSION,
    UNREACHED_SURFACE_SCHEMA_VERSION,
};
pub use workbench::{
    CrashReviewItem, HarnessReviewItem, IssueExport, WorkbenchDashboard, WorkbenchReadiness,
    WorkbenchRun, WorkbenchTarget, WorkbenchTotals,
};
