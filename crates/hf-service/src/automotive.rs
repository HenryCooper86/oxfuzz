//! Service-owned automotive protocol orchestration.

use std::collections::{BTreeSet, HashMap};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Duration, Utc};
use hf_automotive::{
    AnalyzeCaptureRequest, ArtifactRef, AutomotiveRequest, CapabilityRequest, LiveMonitorRequest,
    MutationRequest, OperationLimits, ReplayPlanRequest, ReplayRequest, ResponseEnvelope,
    SchemaEnvelope, UdsScanRequest, Validate,
};
use hf_core::error::ClassifiedError;
use hf_core::runtime::{
    ImmutableImageReference, ResourceLimits, SandboxCapability, SandboxMount, SandboxNetworkMode,
    SandboxOptions,
};
use hf_guardrails::Action;
use hf_storage::{
    AutomotiveOperationRecord, AutomotiveOperationStatus, AutomotiveStateCorpusRecord,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::automotive_simulator::{self, AutomotiveSimulatorOutcome, PreparedSimulator};
use crate::config::{AutomotivePhysicalBenchSettings, AutomotiveSettings};
use crate::container::{
    ensure_workspace_directory, initialize_workspace_root_at, project_workspace_dir_at,
};
use crate::ServiceContainer;
pub use hf_automotive::{
    AutomotiveMode, AutomotiveProtocol, AutomotiveResult, ModeConfig, ReplayPlan, StateSignature,
};
use hmac::Mac as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;

const SIDECAR_INPUT_ROOT: &str = "/work/inputs";
const SIDECAR_OUTPUT_ROOT: &str = "/work/output";
const REQUEST_EVIDENCE_FILE: &str = "request.jsonl";
const MAX_REQUEST_EVIDENCE_BYTES: u64 = 1024 * 1024;
const MAX_PROMOTION_ARTIFACT_BYTES: u64 = 1024 * 1024 * 1024;
const SIDECAR_WORKSPACE: &str = "/work";
/// Listening time of a live monitor that names none.
const DEFAULT_MONITOR_WINDOW_SECS: u64 = 10;
/// Time kept between the end of a monitor window and the sandbox deadline, so
/// the capture is returned rather than killed with the container.
const MONITOR_DEADLINE_MARGIN_SECS: u64 = 10;
const APPROVAL_MAX_AGE: Duration = Duration::minutes(15);
const DANGEROUS_UDS_SERVICES: &[u8] = &[
    0x11, 0x27, 0x28, 0x2e, 0x31, 0x34, 0x35, 0x36, 0x37, 0x3d, 0x85,
];

/// Human approval evidence bound to an exact physical-bench request scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomotiveApprovalEvidence {
    /// Correlation id copied into the physical [`ModeConfig`].
    pub approval_id: String,
    /// Operator identity or local desktop attribution. Authenticated data:
    /// covered by [`Self::scope_hmac`], so a minted approval cannot be
    /// relabelled after the fact.
    pub approved_by: String,
    /// Time approval was recorded. Set by the server at mint time and covered
    /// by [`Self::scope_hmac`].
    pub approved_at: DateTime<Utc>,
    /// SHA-256 over the exact command, limits, and physical allowlists. The
    /// pinned sidecar recomputes this unkeyed digest inside the sandbox, so it
    /// stays plain; it is no longer the authorization gate (see
    /// [`Self::scope_hmac`]).
    pub scope_sha256: String,
    /// Keyed binding (HMAC-SHA256, server-held key) over the scope fields
    /// *including* `approval_id`, `approved_by` and `approved_at`. Unlike the
    /// plain scope hash, this cannot be recomputed by a caller, so presenting
    /// self-made evidence fails verification (VULN-010/VULN-012).
    pub scope_hmac: String,
    /// Immutable sidecar image content digest included in the approved scope.
    pub sidecar_image_sha256: String,
}

/// High-level service operation. Filesystem paths remain outside the pure
/// `hf-automotive` contract and are replaced with opaque artifact references
/// before JSONL serialization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", content = "payload", rename_all = "snake_case")]
pub enum AutomotiveCommand {
    /// Inspect the pinned sidecar build.
    Capabilities,
    /// Decode an immutable PCAP capture.
    AnalyzeCapture {
        /// Decoder protocol.
        protocol: AutomotiveProtocol,
        /// Host capture selected by the operator; staged before execution.
        capture_path: PathBuf,
    },
    /// Generate a deterministic field-aware mutation corpus.
    GenerateMutations {
        /// Protocol whose fields constrain mutation.
        protocol: AutomotiveProtocol,
        /// Immutable seed artifact selected by the operator.
        source_path: PathBuf,
        /// Deterministic reproduction seed.
        deterministic_seed: u64,
        /// Number of requested cases.
        mutation_count: u32,
        /// Source media type (`application/octet-stream` or supported JSON).
        media_type: String,
    },
    /// Build a deterministic replay plan from a decoded transcript artifact.
    BuildReplayPlan {
        /// Transcript protocol.
        protocol: AutomotiveProtocol,
        /// Immutable transcript JSON selected by the operator.
        source_path: PathBuf,
        /// Intended later execution mode.
        target_mode: AutomotiveMode,
        /// Deterministic reproduction seed.
        deterministic_seed: u64,
    },
    /// Execute a service-validated replay plan.
    ExecuteReplay {
        /// Exact virtual or physical interface configuration.
        mode: ModeConfig,
        /// Typed plan to execute.
        plan: ReplayPlan,
    },
    /// Perform a bounded, read-only live capture ("monitor"/sniffer).
    LiveMonitor {
        /// Exact virtual or physical interface configuration.
        mode: ModeConfig,
        /// Protocol decoder for captured frames.
        protocol: AutomotiveProtocol,
        /// How long to listen; absent selects the default window.
        #[serde(default)]
        window_secs: Option<u64>,
    },
    /// Perform a read-only UDS ECU/service discovery scan.
    ScanUds {
        /// Exact virtual or physical interface configuration.
        mode: ModeConfig,
        /// Protocol decoder (typically UDS).
        protocol: AutomotiveProtocol,
        /// Request arbitration ids to probe.
        request_ids: Vec<u32>,
        /// Read-only diagnostic service ids to probe.
        services: Vec<u8>,
    },
}

impl AutomotiveCommand {
    fn protocol(&self) -> Option<AutomotiveProtocol> {
        match self {
            Self::Capabilities => None,
            Self::AnalyzeCapture { protocol, .. }
            | Self::GenerateMutations { protocol, .. }
            | Self::BuildReplayPlan { protocol, .. }
            | Self::LiveMonitor { protocol, .. }
            | Self::ScanUds { protocol, .. } => Some(*protocol),
            Self::ExecuteReplay { plan, .. } => Some(plan.protocol),
        }
    }

    fn execution_mode(&self) -> AutomotiveMode {
        match self {
            Self::ExecuteReplay { mode, .. }
            | Self::LiveMonitor { mode, .. }
            | Self::ScanUds { mode, .. } => mode.mode(),
            Self::Capabilities
            | Self::AnalyzeCapture { .. }
            | Self::GenerateMutations { .. }
            | Self::BuildReplayPlan { .. } => AutomotiveMode::OfflinePcap,
        }
    }

    fn operation_name(&self) -> &'static str {
        match self {
            Self::Capabilities => "capabilities",
            Self::AnalyzeCapture { .. } => "analyze_capture",
            Self::GenerateMutations { .. } => "generate_mutations",
            Self::BuildReplayPlan { .. } => "build_replay_plan",
            Self::ExecuteReplay { .. } => "execute_replay",
            Self::LiveMonitor { .. } => "live_monitor",
            Self::ScanUds { .. } => "scan_uds",
        }
    }
}

/// One service-owned automotive operation request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomotiveOperationRequest {
    /// Project to which evidence belongs.
    pub project_root: PathBuf,
    /// Operation and its typed inputs.
    pub command: AutomotiveCommand,
    /// Mandatory scoped evidence for physical-bench execution.
    pub approval: Option<AutomotiveApprovalEvidence>,
    /// Program in the project that answers on the private virtual CAN bus. A
    /// relative path is resolved against the project.
    #[serde(default)]
    pub simulator_path: Option<PathBuf>,
}

/// Successful retained automotive operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomotiveOperationOutcome {
    /// Service-owned durable operation id.
    pub operation_id: Uuid,
    /// Validated sidecar result.
    pub result: AutomotiveResult,
    /// Canonical sidecar transcript digest, when one was produced.
    pub transcript_sha256: Option<String>,
    /// Workspace-relative retained evidence directory.
    pub artifact_dir: String,
    /// How the operation's simulator ended, when it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub simulator: Option<AutomotiveSimulatorOutcome>,
    /// Captured frames a replay plan leaves out because they belong to no UDS
    /// exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub omitted_events: Option<usize>,
}

/// Public, redacted history item for one retained automotive operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomotiveOperationSummary {
    /// Service-owned operation identifier.
    pub id: Uuid,
    /// Canonical project root associated with the evidence.
    pub project_root: String,
    /// Stable operation name.
    pub operation: String,
    /// Stable execution mode.
    pub mode: String,
    /// Primary protocol, when selected.
    pub protocol: Option<String>,
    /// Durable lifecycle state.
    pub status: AutomotiveOperationStatus,
    /// Admission timestamp.
    pub started_at: DateTime<Utc>,
    /// Terminal timestamp, when available.
    pub ended_at: Option<DateTime<Utc>>,
    /// Canonical transcript digest, when produced.
    pub transcript_sha256: Option<String>,
    /// Workspace-relative retained evidence directory.
    pub artifact_dir: String,
    /// Redacted terminal failure, when present.
    pub error: Option<String>,
    /// Validated protocol-state observations retained from the typed result.
    pub state_signatures: Vec<StateSignature>,
    /// Artifact selectors this operation's evidence can promote into the
    /// protocol-state corpus, ready to be handed back verbatim as
    /// [`AutomotiveStatePromotionRequest::artifact`].
    ///
    /// A caller browsing retained history has only this summary, so without it
    /// there is no way to name a valid artifact. Naming one is necessary but
    /// not sufficient: promotion also requires one of `state_signatures` and a
    /// successfully completed operation, both of which it revalidates.
    pub promotable_artifacts: Vec<AutomotiveStateArtifactSource>,
}

/// Service-owned artifact selector for protocol-state corpus promotion.
///
/// Callers choose only an operation-local identifier, never a host path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "location", rename_all = "snake_case", deny_unknown_fields)]
pub enum AutomotiveStateArtifactSource {
    /// Immutable artifact staged as operation input.
    Input {
        /// Safe single-component artifact identifier.
        artifact_id: String,
    },
    /// Sidecar output referenced by the validated operation result.
    Output {
        /// Safe single-component artifact identifier.
        artifact_id: String,
    },
}

impl AutomotiveStateArtifactSource {
    fn directory(&self) -> &'static str {
        match self {
            Self::Input { .. } => "inputs",
            Self::Output { .. } => "output",
        }
    }

    fn artifact_id(&self) -> &str {
        match self {
            Self::Input { artifact_id } | Self::Output { artifact_id } => artifact_id,
        }
    }
}

/// Request to retain an operation artifact for one observed protocol state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomotiveStatePromotionRequest {
    /// Canonicalized project association checked against the source operation.
    pub project_root: PathBuf,
    /// Completed operation that observed the requested state.
    pub source_operation_id: Uuid,
    /// Exact validated state signature retained by that operation.
    pub state_signature: StateSignature,
    /// Input or validated output artifact to copy into the state corpus.
    pub artifact: AutomotiveStateArtifactSource,
}

/// Public, redacted protocol-state corpus entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomotiveStateCorpusEntry {
    /// Canonical project root associated with the evidence.
    pub project_root: String,
    /// Protocol whose state was observed.
    pub protocol: AutomotiveProtocol,
    /// Canonical state signature digest; observations remain in operation evidence.
    pub state_digest: String,
    /// SHA-256 of the retained artifact bytes.
    pub artifact_sha256: String,
    /// Completed operation that supplied the evidence.
    pub source_operation_id: Uuid,
    /// Workspace-relative, digest-addressed retained path.
    pub artifact_path: String,
    /// Time the first identical promotion was persisted.
    pub created_at: DateTime<Utc>,
}

struct PreparedInput {
    artifact: ArtifactRef,
    content: InputContent,
}

/// Where the bytes of a prepared input are until they are staged.
enum InputContent {
    /// Held in memory, for inputs the service also reads back.
    Bytes(Vec<u8>),
    /// Left in the source file and copied in pieces, for captures.
    File(PathBuf),
}

struct PreparedOperation {
    project_root: PathBuf,
    command: AutomotiveCommand,
    domain_request: AutomotiveRequest,
    input: Option<PreparedInput>,
    mode: AutomotiveMode,
    protocol: Option<AutomotiveProtocol>,
    operation_name: &'static str,
    approval: Option<AutomotiveApprovalEvidence>,
    execution_config: Option<String>,
    simulator: Option<PreparedSimulator>,
}

/// Operator request to mint keyed physical-bench approval evidence.
///
/// This is the operator-side mint path (VULN-010): no production code minted
/// approval evidence before, so callers computed the unkeyed scope hash
/// themselves. The mint validates the requested scope against the persisted
/// operator policy, sets `approved_at` server-side, and returns evidence whose
/// `scope_hmac` is computed under the server-held key. Storage stays the
/// existing single-use model: nothing is pre-persisted at mint time, and the
/// atomic `automotive_consumed_approvals` ledger still makes each approval id
/// usable exactly once at execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutomotiveApprovalMintRequest {
    /// Physical interface the approval covers.
    pub interface: String,
    /// Exact replay plan the approval authorizes.
    pub plan: ReplayPlan,
    /// Local operator identity recorded into the keyed evidence. It is bound
    /// into the HMAC, so a minted approval cannot be relabelled later.
    pub approved_by: String,
}

impl ServiceContainer {
    /// Execute an automotive operation using the current persisted operator
    /// policy. Every sidecar call uses `hf-runtime`; no host Python is invoked.
    ///
    /// # Errors
    /// Returns a validation, guardrail, storage, or sandbox error without
    /// executing when any preflight condition is unmet.
    pub async fn execute_automotive(
        &self,
        request: AutomotiveOperationRequest,
    ) -> Result<AutomotiveOperationOutcome, ClassifiedError> {
        let settings =
            crate::config::effective_automotive_settings().map_err(ClassifiedError::Validation)?;
        let workspace = crate::workspace_root();
        let mac_key_dir = approval_mac_key_dir();
        self.execute_automotive_with_context(request, settings, &workspace, &mac_key_dir)
            .await
    }

    /// Mint keyed approval evidence for one exact physical-bench replay scope
    /// (the operator flow; see [`AutomotiveApprovalMintRequest`]). The mint
    /// is written to the policy audit trail.
    ///
    /// # Errors
    /// Returns a validation error when the scope violates the persisted
    /// physical-bench policy, the sidecar image is missing, or the approval
    /// MAC key cannot be loaded.
    pub async fn mint_automotive_physical_bench_approval(
        &self,
        request: AutomotiveApprovalMintRequest,
    ) -> Result<AutomotiveApprovalEvidence, ClassifiedError> {
        let settings =
            crate::config::effective_automotive_settings().map_err(ClassifiedError::Validation)?;
        settings.validate().map_err(ClassifiedError::Validation)?;
        if !settings.enabled {
            return Err(ClassifiedError::Validation(
                "automotive Scapy support is disabled in Settings".to_owned(),
            ));
        }
        require_protocol(&settings, request.plan.protocol)?;
        require_mode(&settings, AutomotiveMode::PhysicalBench)?;
        let policy = &settings.physical_bench;
        validate_physical_scope_policy(&request.interface, &request.plan, policy)?;
        request
            .plan
            .validate()
            .map_err(|error| ClassifiedError::Validation(error.to_string()))?;
        if request.approved_by.trim().is_empty() {
            return Err(ClassifiedError::Validation(
                "approval attribution must not be empty".to_owned(),
            ));
        }
        // Bind to the exact sidecar image the execution will resolve, so a
        // minted approval cannot be replayed against a different image.
        if !self
            .runtime_adapter()
            .image_present(&settings.sidecar_image)
            .await
        {
            return Err(missing_sidecar_image_error(&settings.sidecar_image));
        }
        let sidecar_image = self
            .runtime_adapter()
            .resolve_image_reference(&settings.sidecar_image)
            .await?
            .ok_or_else(|| missing_sidecar_image_error(&settings.sidecar_image))?;
        let image_sha256 = sidecar_image.sha256();
        let mac_key = load_or_create_approval_mac_key(&approval_mac_key_dir())?;
        let limits = operation_limits(&settings)?;
        let approval_id = Uuid::new_v4().to_string();
        let approved_at = Utc::now();
        let scope_sha256 = approval_scope_hash(
            &request.interface,
            &request.plan,
            policy,
            &limits,
            image_sha256,
        )?;
        let scope_hmac = approval_scope_hmac(
            &mac_key,
            &request.interface,
            &request.plan,
            policy,
            &limits,
            image_sha256,
            &approval_id,
            &request.approved_by,
            approved_at,
        )?;
        // The evidence is what lets frames reach real hardware, so who made
        // it and for what is kept with every other approval. The replay that
        // uses it is recorded when it is authorized.
        let approved_by: String = request.approved_by.chars().take(128).collect();
        self.record_guardrail_decision(hf_storage::GuardrailDecisionRecord {
            id: Uuid::new_v4().to_string(),
            decided_at: approved_at,
            action: "automotive_physical_bench".to_owned(),
            risk_tier: hf_guardrails::RiskTier::High.as_str().to_owned(),
            decision: "approved".to_owned(),
            origin: "automotive_approval_mint".to_owned(),
            project: None,
            detail: Some(format!(
                "approval {approval_id} minted by {approved_by} for interface {} (scope \
                 {scope_sha256})",
                request.interface
            )),
        })
        .await;
        Ok(AutomotiveApprovalEvidence {
            approval_id,
            approved_by: request.approved_by,
            approved_at,
            scope_sha256,
            scope_hmac,
            sidecar_image_sha256: image_sha256.to_owned(),
        })
    }
    /// List redacted automotive operation history for one canonical project.
    ///
    /// # Errors
    /// Returns an error for an invalid project, limit, unavailable store, or
    /// malformed retained typed result.
    pub async fn list_automotive_operations(
        &self,
        project_root: &Path,
        limit: u32,
    ) -> Result<Vec<AutomotiveOperationSummary>, ClassifiedError> {
        if !(1..=200).contains(&limit) {
            return Err(ClassifiedError::Validation(
                "automotive operation history limit must be within 1..=200".to_owned(),
            ));
        }
        let project_root = std::fs::canonicalize(project_root).map_err(|error| {
            ClassifiedError::Validation(format!(
                "resolve automotive project {}: {error}",
                project_root.display()
            ))
        })?;
        if !std::fs::metadata(&project_root).is_ok_and(|metadata| metadata.is_dir()) {
            return Err(ClassifiedError::Validation(
                "automotive project root must be a directory".to_owned(),
            ));
        }
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage(
                "automotive operations require durable evidence storage".to_owned(),
            )
        })?;
        store
            .automotive_operations(&project_root.display().to_string(), limit)
            .await?
            .into_iter()
            .map(operation_summary)
            .collect()
    }

    /// Load one redacted automotive operation by its service-owned id.
    ///
    /// # Errors
    /// Returns an error for an unavailable store or malformed retained result.
    pub async fn automotive_operation(
        &self,
        operation_id: Uuid,
    ) -> Result<Option<AutomotiveOperationSummary>, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage(
                "automotive operations require durable evidence storage".to_owned(),
            )
        })?;
        store
            .automotive_operation(operation_id)
            .await?
            .map(operation_summary)
            .transpose()
    }

    /// Promote one verified operation artifact into the protocol-state corpus.
    ///
    /// This corpus records protocol novelty only; it does not update source
    /// coverage, engine corpora, or coverage-regression baselines.
    ///
    /// # Errors
    /// Returns an error unless the source operation completed successfully,
    /// retained the exact validated state signature, owns the selected regular
    /// artifact, and every source/destination path remains below the managed
    /// workspace root.
    pub async fn promote_automotive_state_artifact(
        &self,
        request: AutomotiveStatePromotionRequest,
    ) -> Result<AutomotiveStateCorpusEntry, ClassifiedError> {
        let workspace = crate::workspace_root();
        self.promote_automotive_state_artifact_with_context(request, &workspace)
            .await
    }

    /// List redacted protocol-state corpus entries for one canonical project.
    ///
    /// # Errors
    /// Returns an error for an invalid project or limit, unavailable storage,
    /// or malformed retained data.
    pub async fn list_automotive_state_corpus(
        &self,
        project_root: &Path,
        limit: u32,
    ) -> Result<Vec<AutomotiveStateCorpusEntry>, ClassifiedError> {
        if !(1..=200).contains(&limit) {
            return Err(ClassifiedError::Validation(
                "automotive state corpus limit must be within 1..=200".to_owned(),
            ));
        }
        let project_root = canonical_project_root(project_root)?;
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage(
                "automotive state corpus requires durable evidence storage".to_owned(),
            )
        })?;
        store
            .automotive_state_corpus(&project_root.display().to_string(), limit)
            .await?
            .into_iter()
            .map(state_corpus_entry)
            .collect()
    }

    /// Compose a project-level automotive campaign report from retained
    /// evidence, optionally appending a grounded provider interpretation.
    ///
    /// `language` selects the report's prose. Every technical token -- evidence
    /// citations, pipeline stage identifiers, protocol, bus, ECU and adapter
    /// names, digests, paths and figures -- is byte-identical in either
    /// language, so a reader of one rendering can be pointed at a line of the
    /// other.
    ///
    /// The deterministic fact sheet is always authoritative and remains
    /// available when no provider is configured or provider validation fails.
    /// This operation never invokes the automotive sidecar or contacts an
    /// interface.
    ///
    /// # Errors
    /// Returns an error for invalid project/configuration, unavailable storage,
    /// or malformed retained evidence.
    pub async fn generate_automotive_report(
        &self,
        project_root: &Path,
        include_ai: bool,
        language: crate::report::ReportLanguage,
    ) -> Result<crate::automotive_report::AutomotiveCampaignReport, ClassifiedError> {
        let settings =
            crate::config::effective_automotive_settings().map_err(ClassifiedError::Validation)?;
        self.generate_automotive_report_with_settings(project_root, include_ai, &settings, language)
            .await
    }

    async fn generate_automotive_report_with_settings(
        &self,
        project_root: &Path,
        include_ai: bool,
        settings: &AutomotiveSettings,
        language: crate::report::ReportLanguage,
    ) -> Result<crate::automotive_report::AutomotiveCampaignReport, ClassifiedError> {
        use crate::automotive_report::{
            append_ai_interpretation, render_automotive_report, AutomotiveCampaignReport,
            AutomotiveLabels, AutomotiveReportAiStatus, AutomotiveReportData,
            AutomotiveReportSafetyPosture,
        };

        let project_root = canonical_project_root(project_root)?;
        let project_root_text = project_root.display().to_string();
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage(
                "automotive reporting requires durable evidence storage".to_owned(),
            )
        })?;
        let operations = store
            .automotive_operations(&project_root_text, 200)
            .await?
            .into_iter()
            .map(report_operation)
            .collect::<Result<Vec<_>, _>>()?;
        let state_corpus = store
            .automotive_state_corpus(&project_root_text, 200)
            .await?
            .into_iter()
            .map(state_corpus_entry)
            .collect::<Result<Vec<_>, _>>()?;
        let generated_at = Utc::now().to_rfc3339();
        let project_name = project_root
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| !name.trim().is_empty())
            .unwrap_or("project")
            .to_owned();
        let data = AutomotiveReportData {
            generated_at: generated_at.clone(),
            project_name: project_name.clone(),
            tool_version: env!("CARGO_PKG_VERSION").to_owned(),
            safety: AutomotiveReportSafetyPosture::from_settings(settings),
            operations,
            state_corpus,
        };
        let metrics = data.metrics();
        // Everything downstream resolves from this one value: the deterministic
        // render, the two prompts, the validation of what the model returns and
        // the advisory notice above it. Splitting it would let the prompts ask
        // for one language while validation required another, which rejects
        // every interpretation and falls back without saying why.
        let labels = AutomotiveLabels::for_language(language);
        let facts = render_automotive_report(&data, &labels);
        let mut markdown = facts.clone();
        let mut ai_model = None;
        let ai_status = if !include_ai {
            AutomotiveReportAiStatus::NotRequested
        } else if data.operations.is_empty() {
            AutomotiveReportAiStatus::NotApplicable
        } else if let Some(pool) = self.provider_pool() {
            match self
                .compose_automotive_report_interpretation(&pool, &facts, &data, language)
                .await
            {
                Ok((interpretation, model)) => {
                    markdown = append_ai_interpretation(&facts, &interpretation, &model, &labels);
                    ai_model = Some(model);
                    AutomotiveReportAiStatus::Applied
                }
                Err(error) => {
                    tracing::warn!(
                        "automotive AI report composition failed, retaining fact sheet: {error}"
                    );
                    AutomotiveReportAiStatus::Fallback
                }
            }
        } else {
            AutomotiveReportAiStatus::NotConfigured
        };

        Ok(AutomotiveCampaignReport {
            generated_at,
            project_name,
            ai_status,
            ai_model,
            operation_count: metrics.operation_count,
            failed_operation_count: metrics.failed_operation_count,
            unique_state_count: metrics.unique_state_count,
            promoted_state_count: metrics.promoted_state_count,
            markdown,
        })
    }

    async fn compose_automotive_report_interpretation(
        &self,
        pool: &std::sync::Arc<dyn hf_core::provider::ProviderPool>,
        facts: &str,
        data: &crate::automotive_report::AutomotiveReportData,
        language: crate::report::ReportLanguage,
    ) -> Result<(String, String), ClassifiedError> {
        use hf_core::provider::{ChatRequest, RouteRequest};
        use hf_core::types::Message;

        // One language value reaches the prompts and the validation of what
        // comes back. Asking for one language's headings while requiring
        // another's rejects every interpretation the model returns and falls
        // back to the deterministic report without saying why.
        let messages = vec![
            Message::system(crate::automotive_report::automotive_report_system_prompt(
                language,
            )),
            Message::user(crate::automotive_report::automotive_report_user_prompt(
                facts, data, language,
            )),
        ];
        let response = pool
            .chat_completion(
                &ChatRequest::from_messages(messages),
                &RouteRequest::preferring_tags(vec![
                    "reasoning".to_owned(),
                    "security".to_owned(),
                    "general".to_owned(),
                ]),
            )
            .await?;
        self.diagnostics()
            .record("automotive_report", &response.model, &response.usage)
            .await;
        let interpretation = response.text().trim();
        crate::automotive_report::validate_ai_interpretation(interpretation, data, language)
            .map_err(ClassifiedError::Provider)?;
        Ok((interpretation.to_owned(), response.model))
    }

    async fn promote_automotive_state_artifact_with_context(
        &self,
        request: AutomotiveStatePromotionRequest,
        workspace: &Path,
    ) -> Result<AutomotiveStateCorpusEntry, ClassifiedError> {
        request
            .state_signature
            .validate()
            .map_err(|error| ClassifiedError::Validation(error.to_string()))?;
        validate_artifact_identifier(request.artifact.artifact_id())?;
        let project_root = canonical_project_root(&request.project_root)?;
        // Promotion copies an artifact into the project's retained corpus and
        // persists a row, so it is authorized as the corpus filesystem
        // operation it is. This sits in the executor rather than the public
        // wrapper: `_with_context` is what actually performs the copy, and a
        // guard the direct caller can step around is not a guard
        // (Engineering Protocol 2.19).
        self.authorize_recorded(
            hf_guardrails::Action::CorpusOp,
            "automotive_state_promote",
            Some(&project_root),
        )
        .await
        .map_err(|error| ClassifiedError::Validation(error.to_string()))?;
        let project_root_text = project_root.display().to_string();
        let store = self.store().cloned().ok_or_else(|| {
            ClassifiedError::Storage(
                "automotive state corpus requires durable evidence storage".to_owned(),
            )
        })?;
        let operation = store
            .automotive_operation(request.source_operation_id)
            .await?
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "automotive source operation {} was not found",
                    request.source_operation_id
                ))
            })?;
        let retained_result = validate_promotion_operation(
            &operation,
            &project_root_text,
            &request.state_signature,
            &request.artifact,
        )?;

        let _workspace_lease = self.acquire_workspace_operation_at(workspace).await?;
        let workspace = initialize_workspace_root_at(workspace)?;
        let project_dir = project_workspace_dir_at(&workspace, &project_root);
        let project_relative = project_dir.strip_prefix(&workspace).map_err(|_| {
            ClassifiedError::Internal("automotive project workspace escaped its root".to_owned())
        })?;
        let expected_operation_relative = project_relative
            .join(".service")
            .join("automotive")
            .join(operation.id.to_string());
        if Path::new(&operation.artifact_dir) != expected_operation_relative {
            return Err(ClassifiedError::Storage(format!(
                "automotive operation {} has an invalid retained artifact directory",
                operation.id
            )));
        }
        let source_directory_relative =
            expected_operation_relative.join(request.artifact.directory());
        let operation_directory =
            resolve_existing_workspace_directory(&workspace, &expected_operation_relative)?;
        let source_directory =
            resolve_existing_workspace_directory(&workspace, &source_directory_relative)?;
        let source = resolve_regular_artifact(&source_directory, request.artifact.artifact_id())?;
        let (artifact_sha256, artifact_size) = digest_regular_file(&source)?;
        let input_artifact = match &request.artifact {
            AutomotiveStateArtifactSource::Input { .. } => {
                Some(retained_request_input(&operation_directory, &operation)?)
            }
            AutomotiveStateArtifactSource::Output { .. } => None,
        };
        validate_selected_artifact(
            &retained_result,
            &request.artifact,
            &artifact_sha256,
            artifact_size,
            input_artifact.as_ref(),
        )?;

        let protocol = request.state_signature.protocol;
        let protocol_name = protocol_id(protocol);
        let state_digest = request.state_signature.digest.as_str();
        if let Some(existing) = store
            .automotive_state_corpus_entry(
                &project_root_text,
                protocol_name,
                state_digest,
                &artifact_sha256,
            )
            .await?
        {
            verify_retained_corpus_artifact(&workspace, &existing)?;
            return state_corpus_entry(existing);
        }

        let destination_relative = project_relative
            .join(".service")
            .join("automotive")
            .join("state-corpus")
            .join(protocol_name)
            .join(state_digest);
        let destination_directory = ensure_workspace_directory(&workspace, &destination_relative)?;
        let destination = destination_directory.join(&artifact_sha256);
        copy_verified_create_new(&source, &destination, &artifact_sha256, artifact_size)?;
        let artifact_path = destination
            .strip_prefix(&workspace)
            .map_err(|_| {
                ClassifiedError::Internal(
                    "automotive state corpus destination escaped its workspace".to_owned(),
                )
            })?
            .to_string_lossy()
            .into_owned();
        let persisted = store
            .record_automotive_state_corpus(&AutomotiveStateCorpusRecord {
                project_root: project_root_text,
                protocol: protocol_name.to_owned(),
                state_digest: state_digest.to_owned(),
                artifact_sha256,
                source_operation_id: operation.id,
                artifact_path,
                created_at: Utc::now(),
            })
            .await?;
        verify_retained_corpus_artifact(&workspace, &persisted)?;
        state_corpus_entry(persisted)
    }

    async fn execute_automotive_with_context(
        &self,
        request: AutomotiveOperationRequest,
        settings: AutomotiveSettings,
        workspace: &Path,
        mac_key_dir: &Path,
    ) -> Result<AutomotiveOperationOutcome, ClassifiedError> {
        // Resolve the server-held approval MAC key only on the physical-bench
        // path: loading the module or running non-physical operations must
        // never read or create key material, and the key lives in durable
        // service state beside the database -- never inside the managed
        // workspace this function initializes below.
        let mac_key = if matches!(
            &request.command,
            AutomotiveCommand::ExecuteReplay {
                mode: ModeConfig::PhysicalBench { .. },
                ..
            }
        ) {
            Some(load_or_create_approval_mac_key(mac_key_dir)?)
        } else {
            None
        };
        let mut prepared = preflight(request, &settings, mac_key.as_ref())?;
        let store = self.store().cloned().ok_or_else(|| {
            ClassifiedError::Storage(
                "automotive operations require durable evidence storage".to_owned(),
            )
        })?;
        // Fail fast with an actionable message when the sidecar image has not
        // been built, instead of a raw Docker "no such image" from the sandbox --
        // and, crucially, BEFORE authorizing or claiming a single-use
        // physical-bench approval, so a missing image never burns an approval.
        if !self
            .runtime_adapter()
            .image_present(&settings.sidecar_image)
            .await
        {
            return Err(missing_sidecar_image_error(&settings.sidecar_image));
        }
        let sidecar_image = self
            .runtime_adapter()
            .resolve_image_reference(&settings.sidecar_image)
            .await?
            .ok_or_else(|| missing_sidecar_image_error(&settings.sidecar_image))?;
        validate_resolved_image_approval(
            &prepared,
            &settings,
            sidecar_image.sha256(),
            mac_key.as_ref(),
        )?;
        prepared.execution_config = build_execution_config(
            &prepared.command,
            prepared.approval.as_ref(),
            &settings,
            &command_limits(&prepared.command, &settings)?,
            sidecar_image.sha256(),
        )?;
        self.authorize_recorded(
            action_for(&prepared, &settings, sidecar_image.sha256()),
            "automotive_operation",
            Some(&prepared.project_root),
        )
        .await?;

        let _workspace_lease = self.acquire_workspace_operation_at(workspace).await?;
        let workspace = initialize_workspace_root_at(workspace)?;
        let operation_id = Uuid::new_v4();

        // Single-use physical-bench approval: a human approval authorizes at most
        // one real transmission. Atomically claim it before any workspace setup
        // or bus access, so a repeated or concurrent execution reusing the same
        // approval within its freshness window is rejected here rather than
        // firing a second time on the vehicle. Claiming before the operation
        // record is inserted means a rejected duplicate leaves no spurious row;
        // fail-closed -- a claimed approval whose operation later errors requires
        // a fresh approval (no auto-retry against real hardware).
        if prepared.mode == AutomotiveMode::PhysicalBench {
            // Fail closed: a physical-bench operation must never reach execution
            // without approval evidence to claim. preflight guarantees this, but the
            // single-use gate does not depend on that invariant holding.
            let approval = prepared.approval.as_ref().ok_or_else(|| {
                ClassifiedError::Validation(
                    "physical automotive bench operation reached execution without approval \
                     evidence"
                        .to_owned(),
                )
            })?;
            let claimed_at = Utc::now();
            validate_resolved_image_approval_at(
                &prepared,
                &settings,
                sidecar_image.sha256(),
                mac_key.as_ref(),
                claimed_at,
            )?;
            let claimed = store
                .consume_automotive_approval(
                    &approval.approval_id,
                    &approval.scope_sha256,
                    operation_id,
                    &prepared.project_root.display().to_string(),
                    claimed_at,
                )
                .await?;
            if !claimed {
                return Err(ClassifiedError::Validation(
                    "physical automotive bench approval has already been used; each \
                     physical transmission requires a fresh human approval"
                        .to_owned(),
                ));
            }
        }

        let project_dir = project_workspace_dir_at(&workspace, &prepared.project_root);
        let project_relative = project_dir.strip_prefix(&workspace).map_err(|_| {
            ClassifiedError::Internal("automotive project workspace escaped its root".to_owned())
        })?;
        let operation_relative = project_relative
            .join(".service")
            .join("automotive")
            .join(operation_id.to_string());
        let operation_dir = ensure_workspace_directory(&workspace, &operation_relative)?;
        let input_dir = ensure_workspace_directory(&operation_dir, Path::new("inputs"))?;
        let output_dir = ensure_workspace_directory(&operation_dir, Path::new("output"))?;
        if let Some(input) = &prepared.input {
            stage_input(&input_dir, input)?;
        }

        let request_id = operation_id.to_string();
        let envelope = SchemaEnvelope::new(&request_id, prepared.domain_request.clone());
        envelope
            .validate()
            .map_err(|error| ClassifiedError::Validation(error.to_string()))?;
        let mut encoded = serde_json::to_vec(&envelope).map_err(|error| {
            ClassifiedError::Internal(format!("serialize automotive request: {error}"))
        })?;
        encoded.push(b'\n');
        let request_hash = sha256_bytes(&encoded);
        retain_request_evidence(&operation_dir, &encoded)?;
        let artifact_dir = operation_relative.to_string_lossy().into_owned();
        let approval_json = prepared
            .approval
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|error| {
                ClassifiedError::Internal(format!("serialize automotive approval: {error}"))
            })?;
        let record = AutomotiveOperationRecord {
            id: operation_id,
            project_root: prepared.project_root.display().to_string(),
            operation: prepared.operation_name.to_owned(),
            mode: mode_id(prepared.mode).to_owned(),
            protocol: prepared.protocol.map(protocol_id).map(str::to_owned),
            status: AutomotiveOperationStatus::Running,
            started_at: Utc::now(),
            ended_at: None,
            request_hash,
            transcript_hash: None,
            artifact_dir: artifact_dir.clone(),
            approval_json,
            result_json: None,
            error: None,
        };
        store.insert_automotive_operation(&record).await?;

        let limits = runtime_limits(&settings, &prepared);
        let options = sandbox_options(
            &settings,
            &prepared,
            &sidecar_image,
            &input_dir,
            &output_dir,
            encoded,
        );
        let command = vec![
            "python3".to_owned(),
            "-m".to_owned(),
            "oxfuzz_scapy_automotive".to_owned(),
        ];
        let mut simulator = None;
        let result = match &prepared.simulator {
            None => {
                self.runtime_adapter()
                    .run_command_opts(&command, &operation_dir, &limits, &options)
                    .await
            }
            Some(program) => {
                let outcome = async {
                    let peer = program.stage(&operation_dir, &sidecar_image, SIDECAR_WORKSPACE)?;
                    let (result, report) = self
                        .runtime_adapter()
                        .run_command_with_bus_peer(
                            &command,
                            &operation_dir,
                            &limits,
                            &options,
                            &peer,
                        )
                        .await?;
                    Ok((result, program.retain(&operation_dir, &report)?))
                }
                .await;
                outcome.map(|(result, outcome)| {
                    simulator = Some(outcome);
                    result
                })
            }
        };
        let response = match result {
            Ok(result) => match result.require_completed("automotive sidecar") {
                Ok(result) if matches!(result.exit_code, 0 | 1) => {
                    parse_response(&result.stdout, &request_id).and_then(|response| {
                        if result.exit_code == 1 && response.ok {
                            Err(ClassifiedError::Sandbox(
                                "automotive sidecar returned success with failure exit status"
                                    .to_owned(),
                            ))
                        } else {
                            Ok(response)
                        }
                    })
                }
                Ok(result) => Err(ClassifiedError::Sandbox(format!(
                    "automotive sidecar exited with status {}: {}",
                    result.exit_code,
                    result.stderr.trim()
                ))),
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                persist_failure(&store, operation_id, &error).await;
                return Err(error);
            }
        };
        let result = match response.result {
            Some(result) if response.ok => result,
            _ => {
                let mut message = response.error.map_or_else(
                    || "automotive sidecar returned no result".to_owned(),
                    |error| format!("{}: {}", serde_json_string(&error.code), error.message),
                );
                if let Some(code) = simulator.as_ref().and_then(|ended| ended.exit_code) {
                    // Often the whole reason: a peer that died cannot answer.
                    message = format!(
                        "{message}; the simulator ended during the operation with exit code {code}"
                    );
                }
                let error = ClassifiedError::Validation(message);
                persist_failure(&store, operation_id, &error).await;
                return Err(error);
            }
        };
        retain_failure(
            &store,
            operation_id,
            require_matching_result(&prepared.domain_request, &result),
        )
        .await?;
        retain_failure(
            &store,
            operation_id,
            verify_result_artifacts(&output_dir, &result, settings.limits.max_output_bytes),
        )
        .await?;
        let result_json = retain_failure(
            &store,
            operation_id,
            serde_json::to_string(&result).map_err(|error| {
                ClassifiedError::Internal(format!("serialize automotive result: {error}"))
            }),
        )
        .await?;
        let transcript_sha256 = response
            .transcript_sha256
            .as_ref()
            .map(|digest| digest.as_str().to_owned());
        store
            .complete_automotive_operation(
                operation_id,
                AutomotiveOperationStatus::Done,
                Utc::now(),
                transcript_sha256.as_deref(),
                Some(&result_json),
                None,
            )
            .await?;
        let omitted_events = omitted_events(&result, prepared.input.as_ref());
        Ok(AutomotiveOperationOutcome {
            operation_id,
            result,
            transcript_sha256,
            artifact_dir,
            simulator,
            omitted_events,
        })
    }
}

fn operation_summary(
    record: AutomotiveOperationRecord,
) -> Result<AutomotiveOperationSummary, ClassifiedError> {
    let retained = retained_operation_result(&record)?;
    let state_signatures = retained
        .as_ref()
        .map_or_else(Vec::new, |result| result_state_signatures(result).to_vec());
    let promotable_artifacts = promotable_artifacts(&record, retained.as_ref());
    Ok(AutomotiveOperationSummary {
        id: record.id,
        project_root: record.project_root,
        operation: record.operation,
        mode: record.mode,
        protocol: record.protocol,
        status: record.status,
        started_at: record.started_at,
        ended_at: record.ended_at,
        transcript_sha256: record.transcript_hash,
        artifact_dir: record.artifact_dir,
        // Redact absolute host/workspace paths: this summary is a "redacted history
        // item" returned over the REST API, and execution-phase failures can embed
        // absolute artifact paths.
        error: record
            .error
            .as_deref()
            .map(crate::automotive_report::shareable_error),
        state_signatures,
        promotable_artifacts,
    })
}

/// The artifact selectors promotion accepts for one retained operation.
///
/// The staged input is named by the operation kind through the same
/// `operation_input_artifact_id` map promotion validates against, and the
/// outputs come from the retained typed result. Both are operation-local
/// identifiers; the digest and size each one must still match live in the
/// operation's own evidence, and promotion rereads them from there.
///
/// Empty for an operation with no retained result: there is nothing to promote
/// from a run that never produced one.
fn promotable_artifacts(
    record: &AutomotiveOperationRecord,
    result: Option<&AutomotiveResult>,
) -> Vec<AutomotiveStateArtifactSource> {
    let Some(result) = result else {
        return Vec::new();
    };
    let mut artifacts: Vec<AutomotiveStateArtifactSource> =
        operation_input_artifact_id(&record.operation)
            .map(|artifact_id| AutomotiveStateArtifactSource::Input {
                artifact_id: artifact_id.to_owned(),
            })
            .into_iter()
            .collect();
    artifacts.extend(result_output_artifacts(result).into_iter().map(|artifact| {
        AutomotiveStateArtifactSource::Output {
            artifact_id: artifact.artifact_id.clone(),
        }
    }));
    artifacts
}

fn report_operation(
    record: AutomotiveOperationRecord,
) -> Result<crate::automotive_report::AutomotiveReportOperation, ClassifiedError> {
    for (field, digest) in [
        ("request", Some(record.request_hash.as_str())),
        ("transcript", record.transcript_hash.as_deref()),
    ] {
        if let Some(digest) = digest {
            validate_retained_digest(field, record.id, digest)?;
        }
    }
    let artifact_dir = Path::new(&record.artifact_dir);
    if artifact_dir.is_absolute()
        || !artifact_dir
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ClassifiedError::Storage(format!(
            "automotive operation {} has an invalid retained artifact directory",
            record.id
        )));
    }
    let retained_result = retained_operation_result(&record)?;
    let state_signatures = retained_result
        .as_ref()
        .map_or_else(Vec::new, |result| result_state_signatures(result).to_vec());
    let result_summary = retained_result.as_ref().map(automotive_result_summary);
    let result_complete = retained_result.as_ref().map(automotive_result_complete);
    Ok(crate::automotive_report::AutomotiveReportOperation {
        id: record.id,
        operation: record.operation,
        mode: record.mode,
        protocol: record.protocol,
        status: record.status,
        started_at: record.started_at,
        ended_at: record.ended_at,
        request_sha256: record.request_hash,
        transcript_sha256: record.transcript_hash,
        artifact_dir: record.artifact_dir,
        error: record.error,
        state_signatures,
        result_summary,
        result_complete,
    })
}

fn retained_operation_result(
    record: &AutomotiveOperationRecord,
) -> Result<Option<AutomotiveResult>, ClassifiedError> {
    let Some(retained) = record.result_json.as_deref() else {
        return Ok(None);
    };
    let result: AutomotiveResult = serde_json::from_str(retained).map_err(|error| {
        ClassifiedError::Storage(format!(
            "automotive operation {} has malformed retained result: {error}",
            record.id
        ))
    })?;
    result.validate().map_err(|error| {
        ClassifiedError::Storage(format!(
            "automotive operation {} has invalid retained result: {error}",
            record.id
        ))
    })?;
    Ok(Some(result))
}

fn automotive_result_summary(result: &AutomotiveResult) -> String {
    match result {
        AutomotiveResult::Capabilities(capabilities) => format!(
            "adapter {} {}; {} protocol(s), {} mode(s), {} capability/capabilities",
            capabilities.adapter_name,
            capabilities.adapter_version,
            capabilities.protocols.len(),
            capabilities.modes.len(),
            capabilities.capabilities.len()
        ),
        AutomotiveResult::CaptureAnalysis(analysis) => format!(
            "{} decoded event(s); {} protocol-state signature(s)",
            analysis.event_count,
            analysis.state_signatures.len()
        ),
        AutomotiveResult::Mutations(mutations) => format!(
            "{} deterministic mutation(s); {} retained artifact(s)",
            mutations.generated,
            mutations.artifacts.len()
        ),
        AutomotiveResult::ReplayPlan(plan) => format!(
            "{} typed replay step(s); target mode {}; deterministic seed {}",
            plan.steps.len(),
            mode_id(plan.mode),
            plan.deterministic_seed
        ),
        AutomotiveResult::Replay(replay) => format!(
            "{} of {} replay event(s) executed; {}; {} protocol-state signature(s)",
            replay.executed_events,
            replay.planned_events,
            if replay.completed {
                "complete"
            } else {
                "partial"
            },
            replay.state_signatures.len()
        ),
        AutomotiveResult::UdsScan(scan) => format!(
            "{} discovered ECU(s) on {}",
            scan.ecus.len(),
            mode_id(scan.mode)
        ),
    }
}

fn automotive_result_complete(result: &AutomotiveResult) -> bool {
    match result {
        AutomotiveResult::Replay(replay) => replay.completed,
        AutomotiveResult::Capabilities(_)
        | AutomotiveResult::CaptureAnalysis(_)
        | AutomotiveResult::Mutations(_)
        | AutomotiveResult::ReplayPlan(_)
        | AutomotiveResult::UdsScan(_) => true,
    }
}

fn validate_retained_digest(
    field: &str,
    operation_id: Uuid,
    digest: &str,
) -> Result<(), ClassifiedError> {
    if digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(ClassifiedError::Storage(format!(
            "automotive operation {operation_id} has an invalid retained {field} digest"
        )))
    }
}

fn canonical_project_root(project_root: &Path) -> Result<PathBuf, ClassifiedError> {
    let canonical = std::fs::canonicalize(project_root).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve automotive project {}: {error}",
            project_root.display()
        ))
    })?;
    if !std::fs::metadata(&canonical).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(ClassifiedError::Validation(
            "automotive project root must be a directory".to_owned(),
        ));
    }
    Ok(canonical)
}

fn validate_promotion_operation(
    operation: &AutomotiveOperationRecord,
    project_root: &str,
    state_signature: &StateSignature,
    artifact: &AutomotiveStateArtifactSource,
) -> Result<AutomotiveResult, ClassifiedError> {
    if operation.status != AutomotiveOperationStatus::Done || operation.ended_at.is_none() {
        return Err(ClassifiedError::Validation(format!(
            "automotive source operation {} is not completed",
            operation.id
        )));
    }
    if operation.project_root != project_root {
        return Err(ClassifiedError::Validation(
            "automotive source operation belongs to a different project".to_owned(),
        ));
    }
    let expected_protocol = protocol_id(state_signature.protocol);
    if operation.protocol.as_deref() != Some(expected_protocol) {
        return Err(ClassifiedError::Validation(
            "automotive state protocol does not match the source operation".to_owned(),
        ));
    }
    let retained = operation.result_json.as_deref().ok_or_else(|| {
        ClassifiedError::Storage(format!(
            "completed automotive operation {} has no retained result",
            operation.id
        ))
    })?;
    let result: AutomotiveResult = serde_json::from_str(retained).map_err(|error| {
        ClassifiedError::Storage(format!(
            "automotive operation {} has malformed retained result: {error}",
            operation.id
        ))
    })?;
    result.validate().map_err(|error| {
        ClassifiedError::Storage(format!(
            "automotive operation {} has invalid retained result: {error}",
            operation.id
        ))
    })?;
    if !result_state_signatures(&result).contains(state_signature) {
        return Err(ClassifiedError::Validation(
            "requested state signature was not observed by the source operation".to_owned(),
        ));
    }
    match artifact {
        AutomotiveStateArtifactSource::Input { artifact_id } => {
            let expected = operation_input_artifact_id(&operation.operation).ok_or_else(|| {
                ClassifiedError::Validation(
                    "source operation did not retain an input artifact".to_owned(),
                )
            })?;
            if artifact_id != expected {
                return Err(ClassifiedError::Validation(
                    "input artifact identifier does not belong to the source operation".to_owned(),
                ));
            }
        }
        AutomotiveStateArtifactSource::Output { artifact_id } => {
            if result_output_artifact(&result, artifact_id).is_none() {
                return Err(ClassifiedError::Validation(
                    "output artifact identifier is not referenced by the source result".to_owned(),
                ));
            }
        }
    }
    Ok(result)
}

fn result_state_signatures(result: &AutomotiveResult) -> &[StateSignature] {
    match result {
        AutomotiveResult::CaptureAnalysis(result) => &result.state_signatures,
        AutomotiveResult::Replay(result) => &result.state_signatures,
        AutomotiveResult::Capabilities(_)
        | AutomotiveResult::Mutations(_)
        | AutomotiveResult::ReplayPlan(_)
        | AutomotiveResult::UdsScan(_) => &[],
    }
}

/// Every output artifact one typed result references, in result order.
///
/// The single home for "which outputs does this result own": both the
/// promotable-artifact listing and the by-id lookup promotion validates with
/// read it, so a caller can never be offered a selector that validation would
/// then reject (Engineering Protocol 2.18).
fn result_output_artifacts(result: &AutomotiveResult) -> Vec<&ArtifactRef> {
    match result {
        AutomotiveResult::CaptureAnalysis(result) => vec![&result.transcript],
        AutomotiveResult::UdsScan(result) => vec![&result.transcript],
        AutomotiveResult::Mutations(result) => result.artifacts.iter().collect(),
        AutomotiveResult::Capabilities(_)
        | AutomotiveResult::ReplayPlan(_)
        | AutomotiveResult::Replay(_) => Vec::new(),
    }
}

fn result_output_artifact<'a>(
    result: &'a AutomotiveResult,
    artifact_id: &str,
) -> Option<&'a ArtifactRef> {
    result_output_artifacts(result)
        .into_iter()
        .find(|artifact| artifact.artifact_id == artifact_id)
}

fn operation_input_artifact_id(operation: &str) -> Option<&'static str> {
    match operation {
        "analyze_capture" => Some("capture.pcap"),
        "generate_mutations" => Some("mutation-seed"),
        "build_replay_plan" => Some("transcript.json"),
        _ => None,
    }
}

fn retained_request_input(
    operation_directory: &Path,
    operation: &AutomotiveOperationRecord,
) -> Result<ArtifactRef, ClassifiedError> {
    let request_path = resolve_regular_artifact(operation_directory, REQUEST_EVIDENCE_FILE)?;
    let (bytes, digest) = read_verified_regular_file(&request_path, MAX_REQUEST_EVIDENCE_BYTES)?;
    if digest != operation.request_hash {
        return Err(ClassifiedError::Storage(format!(
            "automotive operation {} request evidence does not match its retained hash",
            operation.id
        )));
    }
    let envelope: SchemaEnvelope<AutomotiveRequest> =
        serde_json::from_slice(&bytes).map_err(|error| {
            ClassifiedError::Storage(format!(
                "automotive operation {} has malformed request evidence: {error}",
                operation.id
            ))
        })?;
    envelope.validate().map_err(|error| {
        ClassifiedError::Storage(format!(
            "automotive operation {} has invalid request evidence: {error}",
            operation.id
        ))
    })?;
    if envelope.request_id != operation.id.to_string() {
        return Err(ClassifiedError::Storage(format!(
            "automotive operation {} request evidence has the wrong correlation id",
            operation.id
        )));
    }
    let input = match envelope.payload {
        AutomotiveRequest::AnalyzeCapture(request) => Some(request.capture),
        AutomotiveRequest::GenerateMutations(request) => Some(request.source),
        AutomotiveRequest::BuildReplayPlan(request) => Some(request.source),
        AutomotiveRequest::Capabilities(_)
        | AutomotiveRequest::ExecuteReplay(_)
        | AutomotiveRequest::LiveMonitor(_)
        | AutomotiveRequest::ScanUds(_) => None,
    }
    .ok_or_else(|| {
        ClassifiedError::Storage(format!(
            "automotive operation {} request evidence has no input artifact",
            operation.id
        ))
    })?;
    let expected_id = operation_input_artifact_id(&operation.operation).ok_or_else(|| {
        ClassifiedError::Storage(format!(
            "automotive operation {} does not admit an input artifact",
            operation.id
        ))
    })?;
    if input.artifact_id != expected_id {
        return Err(ClassifiedError::Storage(format!(
            "automotive operation {} request input does not match its operation kind",
            operation.id
        )));
    }
    Ok(input)
}

fn validate_selected_artifact(
    result: &AutomotiveResult,
    source: &AutomotiveStateArtifactSource,
    digest: &str,
    size: u64,
    input_artifact: Option<&ArtifactRef>,
) -> Result<(), ClassifiedError> {
    let expected = match source {
        AutomotiveStateArtifactSource::Input { artifact_id } => {
            let expected = input_artifact.ok_or_else(|| {
                ClassifiedError::Storage(
                    "automotive source operation has no verified request input".to_owned(),
                )
            })?;
            if expected.artifact_id != *artifact_id {
                return Err(ClassifiedError::Validation(
                    "input artifact is not referenced by the retained request".to_owned(),
                ));
            }
            expected
        }
        AutomotiveStateArtifactSource::Output { artifact_id } => {
            result_output_artifact(result, artifact_id).ok_or_else(|| {
                ClassifiedError::Validation(
                    "output artifact is not referenced by the retained result".to_owned(),
                )
            })?
        }
    };
    if expected.sha256 != digest || expected.size_bytes != size {
        return Err(ClassifiedError::Validation(format!(
            "{} artifact no longer matches its retained digest and size",
            source.directory()
        )));
    }
    Ok(())
}

fn validate_artifact_identifier(artifact_id: &str) -> Result<(), ClassifiedError> {
    let mut bytes = artifact_id.bytes();
    let starts_safely = bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphanumeric());
    if artifact_id.is_empty()
        || artifact_id.len() > 128
        || !starts_safely
        || !bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
        || Path::new(artifact_id).components().count() != 1
    {
        return Err(ClassifiedError::Validation(
            "automotive artifact identifier must be a safe single component".to_owned(),
        ));
    }
    Ok(())
}

fn resolve_existing_workspace_directory(
    workspace: &Path,
    relative: &Path,
) -> Result<PathBuf, ClassifiedError> {
    if relative.as_os_str().is_empty()
        || relative.is_absolute()
        || !relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ClassifiedError::Validation(format!(
            "automotive workspace path is unsafe: {}",
            relative.display()
        )));
    }
    let root = std::fs::canonicalize(workspace).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve automotive workspace {}: {error}",
            workspace.display()
        ))
    })?;
    let mut current = root.clone();
    for component in relative.components() {
        let Component::Normal(name) = component else {
            unreachable!("workspace path was validated")
        };
        current.push(name);
        let metadata = std::fs::symlink_metadata(&current).map_err(|error| {
            ClassifiedError::Validation(format!(
                "inspect automotive workspace directory {}: {error}",
                current.display()
            ))
        })?;
        if !metadata.file_type().is_dir() {
            return Err(ClassifiedError::Validation(format!(
                "automotive workspace path is not a regular directory: {}",
                current.display()
            )));
        }
    }
    let resolved = std::fs::canonicalize(&current).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve automotive workspace directory {}: {error}",
            current.display()
        ))
    })?;
    if !resolved.starts_with(&root) || resolved != current {
        return Err(ClassifiedError::Validation(
            "automotive workspace directory escaped its managed root".to_owned(),
        ));
    }
    Ok(resolved)
}

fn resolve_regular_artifact(
    directory: &Path,
    artifact_id: &str,
) -> Result<PathBuf, ClassifiedError> {
    validate_artifact_identifier(artifact_id)?;
    let candidate = directory.join(artifact_id);
    let metadata = std::fs::symlink_metadata(&candidate).map_err(|error| {
        ClassifiedError::Validation(format!(
            "inspect automotive operation artifact {}: {error}",
            candidate.display()
        ))
    })?;
    if !metadata.file_type().is_file() {
        return Err(ClassifiedError::Validation(
            "automotive operation artifact is not a regular file".to_owned(),
        ));
    }
    let resolved = std::fs::canonicalize(&candidate).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve automotive operation artifact {}: {error}",
            candidate.display()
        ))
    })?;
    if resolved != candidate || !resolved.starts_with(directory) {
        return Err(ClassifiedError::Validation(
            "automotive operation artifact escaped its retained directory".to_owned(),
        ));
    }
    Ok(resolved)
}

fn digest_regular_file(path: &Path) -> Result<(String, u64), ClassifiedError> {
    let before = std::fs::symlink_metadata(path).map_err(|error| {
        ClassifiedError::Validation(format!(
            "inspect automotive artifact {}: {error}",
            path.display()
        ))
    })?;
    if !before.file_type().is_file() || before.len() > MAX_PROMOTION_ARTIFACT_BYTES {
        return Err(ClassifiedError::Validation(format!(
            "automotive artifact must be a regular file no larger than {MAX_PROMOTION_ARTIFACT_BYTES} bytes"
        )));
    }
    let mut file = std::fs::File::open(path).map_err(|error| {
        ClassifiedError::Validation(format!(
            "open automotive artifact {}: {error}",
            path.display()
        ))
    })?;
    if !file.metadata().is_ok_and(|metadata| metadata.is_file()) {
        return Err(ClassifiedError::Validation(
            "automotive artifact changed before verification".to_owned(),
        ));
    }
    let mut hasher = Sha256::new();
    let mut observed = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer).map_err(|error| {
            ClassifiedError::Validation(format!(
                "read automotive artifact {}: {error}",
                path.display()
            ))
        })?;
        if count == 0 {
            break;
        }
        observed = observed.checked_add(count as u64).ok_or_else(|| {
            ClassifiedError::Validation("automotive artifact size overflowed".to_owned())
        })?;
        if observed > MAX_PROMOTION_ARTIFACT_BYTES {
            return Err(ClassifiedError::Validation(format!(
                "automotive artifact exceeds {MAX_PROMOTION_ARTIFACT_BYTES} bytes"
            )));
        }
        hasher.update(&buffer[..count]);
    }
    let after = std::fs::symlink_metadata(path).map_err(|error| {
        ClassifiedError::Validation(format!(
            "reinspect automotive artifact {}: {error}",
            path.display()
        ))
    })?;
    if !after.file_type().is_file() || before.len() != observed || after.len() != observed {
        return Err(ClassifiedError::Validation(
            "automotive artifact changed during verification".to_owned(),
        ));
    }
    Ok((format!("{:x}", hasher.finalize()), observed))
}

fn read_verified_regular_file(
    path: &Path,
    maximum: u64,
) -> Result<(Vec<u8>, String), ClassifiedError> {
    let mut file = std::fs::File::open(path).map_err(|error| {
        ClassifiedError::Storage(format!(
            "open retained automotive evidence {}: {error}",
            path.display()
        ))
    })?;
    let before = file.metadata().map_err(|error| {
        ClassifiedError::Storage(format!(
            "inspect retained automotive evidence {}: {error}",
            path.display()
        ))
    })?;
    if !before.is_file() || before.len() > maximum {
        return Err(ClassifiedError::Storage(format!(
            "retained automotive evidence must be a regular file no larger than {maximum} bytes"
        )));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(before.len()).unwrap_or(0));
    (&mut file)
        .take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| {
            ClassifiedError::Storage(format!(
                "read retained automotive evidence {}: {error}",
                path.display()
            ))
        })?;
    let observed = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let after = file.metadata().map_err(|error| {
        ClassifiedError::Storage(format!(
            "reinspect retained automotive evidence {}: {error}",
            path.display()
        ))
    })?;
    if observed > maximum || before.len() != observed || after.len() != observed {
        return Err(ClassifiedError::Storage(
            "retained automotive evidence changed while it was read".to_owned(),
        ));
    }
    let digest = sha256_bytes(&bytes);
    Ok((bytes, digest))
}

fn copy_verified_create_new(
    source: &Path,
    destination: &Path,
    expected_digest: &str,
    expected_size: u64,
) -> Result<(), ClassifiedError> {
    match std::fs::symlink_metadata(destination) {
        Ok(_) => return verify_file_digest(destination, expected_digest, expected_size),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ClassifiedError::Internal(format!(
                "inspect automotive state corpus destination {}: {error}",
                destination.display()
            )));
        }
    }
    let parent = destination.parent().ok_or_else(|| {
        ClassifiedError::Internal("automotive corpus destination has no parent".to_owned())
    })?;
    let temporary = parent.join(format!(".promotion-{}.tmp", Uuid::new_v4()));
    let copy_result = (|| {
        let mut input = std::fs::File::open(source).map_err(|error| {
            ClassifiedError::Validation(format!(
                "open automotive promotion source {}: {error}",
                source.display()
            ))
        })?;
        if !input.metadata().is_ok_and(|metadata| metadata.is_file()) {
            return Err(ClassifiedError::Validation(
                "automotive promotion source is not a regular file".to_owned(),
            ));
        }
        let mut output = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| {
                ClassifiedError::Internal(format!(
                    "create automotive promotion temporary file {}: {error}",
                    temporary.display()
                ))
            })?;
        let mut hasher = Sha256::new();
        let mut copied = 0_u64;
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = input.read(&mut buffer).map_err(|error| {
                ClassifiedError::Validation(format!(
                    "read automotive promotion source {}: {error}",
                    source.display()
                ))
            })?;
            if count == 0 {
                break;
            }
            copied = copied.checked_add(count as u64).ok_or_else(|| {
                ClassifiedError::Validation("automotive promotion size overflowed".to_owned())
            })?;
            if copied > expected_size {
                return Err(ClassifiedError::Validation(
                    "automotive promotion source changed during copy".to_owned(),
                ));
            }
            hasher.update(&buffer[..count]);
            output.write_all(&buffer[..count]).map_err(|error| {
                ClassifiedError::Internal(format!(
                    "write automotive promotion temporary file {}: {error}",
                    temporary.display()
                ))
            })?;
        }
        output.sync_all().map_err(|error| {
            ClassifiedError::Internal(format!(
                "sync automotive promotion temporary file {}: {error}",
                temporary.display()
            ))
        })?;
        let copied_digest = format!("{:x}", hasher.finalize());
        if copied != expected_size || copied_digest != expected_digest {
            return Err(ClassifiedError::Validation(
                "automotive promotion source changed during copy".to_owned(),
            ));
        }
        match std::fs::hard_link(&temporary, destination) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                verify_file_digest(destination, expected_digest, expected_size)
            }
            Err(error) => Err(ClassifiedError::Internal(format!(
                "publish automotive state corpus artifact {}: {error}",
                destination.display()
            ))),
        }
    })();
    if let Err(error) = std::fs::remove_file(&temporary) {
        if error.kind() != std::io::ErrorKind::NotFound && copy_result.is_ok() {
            return Err(ClassifiedError::Internal(format!(
                "remove automotive promotion temporary file {}: {error}",
                temporary.display()
            )));
        }
    }
    copy_result
}

fn verify_file_digest(
    path: &Path,
    expected_digest: &str,
    expected_size: u64,
) -> Result<(), ClassifiedError> {
    let (digest, size) = digest_regular_file(path)?;
    if digest != expected_digest || size != expected_size {
        return Err(ClassifiedError::Validation(
            "existing automotive state corpus artifact does not match its digest".to_owned(),
        ));
    }
    Ok(())
}

fn verify_retained_corpus_artifact(
    workspace: &Path,
    record: &AutomotiveStateCorpusRecord,
) -> Result<(), ClassifiedError> {
    let relative = Path::new(&record.artifact_path);
    if relative.is_absolute()
        || !relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ClassifiedError::Storage(
            "retained automotive state corpus path is not workspace-relative".to_owned(),
        ));
    }
    let parent = relative.parent().ok_or_else(|| {
        ClassifiedError::Storage(
            "retained automotive state corpus path has no directory".to_owned(),
        )
    })?;
    let file_name = relative
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ClassifiedError::Storage(
                "retained automotive state corpus path has no safe filename".to_owned(),
            )
        })?;
    let directory = resolve_existing_workspace_directory(workspace, parent)?;
    let path = resolve_regular_artifact(&directory, file_name)?;
    let (digest, _) = digest_regular_file(&path)?;
    if digest != record.artifact_sha256 {
        return Err(ClassifiedError::Storage(
            "retained automotive state corpus artifact digest is invalid".to_owned(),
        ));
    }
    Ok(())
}

fn state_corpus_entry(
    record: AutomotiveStateCorpusRecord,
) -> Result<AutomotiveStateCorpusEntry, ClassifiedError> {
    let protocol = serde_json::from_value(serde_json::Value::String(record.protocol.clone()))
        .map_err(|error| {
            ClassifiedError::Storage(format!(
                "retained automotive state corpus protocol is invalid: {error}"
            ))
        })?;
    for (field, digest) in [
        ("state", record.state_digest.as_str()),
        ("artifact", record.artifact_sha256.as_str()),
    ] {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(ClassifiedError::Storage(format!(
                "retained automotive {field} digest is invalid"
            )));
        }
    }
    let artifact_path = Path::new(&record.artifact_path);
    if artifact_path.is_absolute()
        || !artifact_path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ClassifiedError::Storage(
            "retained automotive state corpus path is invalid".to_owned(),
        ));
    }
    Ok(AutomotiveStateCorpusEntry {
        project_root: record.project_root,
        protocol,
        state_digest: record.state_digest,
        artifact_sha256: record.artifact_sha256,
        source_operation_id: record.source_operation_id,
        artifact_path: record.artifact_path,
        created_at: record.created_at,
    })
}

fn preflight(
    request: AutomotiveOperationRequest,
    settings: &AutomotiveSettings,
    mac_key: Option<&[u8; 32]>,
) -> Result<PreparedOperation, ClassifiedError> {
    settings.validate().map_err(ClassifiedError::Validation)?;
    if !settings.enabled {
        return Err(ClassifiedError::Validation(
            "automotive Scapy support is disabled in Settings".to_owned(),
        ));
    }
    let project_root = std::fs::canonicalize(&request.project_root).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve automotive project {}: {error}",
            request.project_root.display()
        ))
    })?;
    if !std::fs::metadata(&project_root).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(ClassifiedError::Validation(
            "automotive project root must be a directory".to_owned(),
        ));
    }
    if let Some(protocol) = request.command.protocol() {
        require_protocol(settings, protocol)?;
    }
    let mode = request.command.execution_mode();
    require_mode(settings, mode)?;
    let limits = command_limits(&request.command, settings)?;
    let operation_name = request.command.operation_name();
    let protocol = request.command.protocol();
    let mut input = None;
    let domain_request = match &request.command {
        AutomotiveCommand::Capabilities => AutomotiveRequest::Capabilities(CapabilityRequest {}),
        AutomotiveCommand::AnalyzeCapture {
            protocol,
            capture_path,
        } => {
            let prepared = read_capture(capture_path, settings.limits.max_input_bytes)?;
            let artifact = prepared.artifact.clone();
            input = Some(prepared);
            AutomotiveRequest::AnalyzeCapture(AnalyzeCaptureRequest {
                protocol: *protocol,
                capture: artifact,
                limits,
            })
        }
        AutomotiveCommand::GenerateMutations {
            protocol,
            source_path,
            deterministic_seed,
            mutation_count,
            media_type,
        } => {
            let prepared = read_input(
                source_path,
                "mutation-seed",
                media_type,
                settings.limits.max_input_bytes,
            )?;
            let artifact = prepared.artifact.clone();
            input = Some(prepared);
            AutomotiveRequest::GenerateMutations(MutationRequest {
                protocol: *protocol,
                source: artifact,
                deterministic_seed: *deterministic_seed,
                mutation_count: *mutation_count,
                limits,
            })
        }
        AutomotiveCommand::BuildReplayPlan {
            protocol,
            source_path,
            target_mode,
            deterministic_seed,
        } => {
            require_mode(settings, *target_mode)?;
            let prepared = read_input(
                source_path,
                "transcript.json",
                "application/vnd.oxfuzz.automotive-transcript+json",
                settings.limits.max_input_bytes,
            )?;
            let artifact = prepared.artifact.clone();
            input = Some(prepared);
            AutomotiveRequest::BuildReplayPlan(ReplayPlanRequest {
                protocol: *protocol,
                source: artifact,
                target_mode: *target_mode,
                deterministic_seed: *deterministic_seed,
                limits,
            })
        }
        AutomotiveCommand::ExecuteReplay { mode, plan } => {
            validate_replay_policy(
                mode,
                plan,
                request.approval.as_ref(),
                settings,
                &limits,
                mac_key,
            )?;
            AutomotiveRequest::ExecuteReplay(ReplayRequest {
                mode: mode.clone(),
                plan: plan.clone(),
                limits,
            })
        }
        AutomotiveCommand::LiveMonitor { mode, protocol, .. } => {
            validate_live_monitor_policy(mode, settings)?;
            AutomotiveRequest::LiveMonitor(LiveMonitorRequest {
                protocol: *protocol,
                mode: mode.clone(),
                limits,
            })
        }
        AutomotiveCommand::ScanUds {
            mode,
            request_ids,
            services,
            ..
        } => {
            validate_uds_scan_policy(mode, services, settings)?;
            AutomotiveRequest::ScanUds(UdsScanRequest {
                mode: mode.clone(),
                request_ids: request_ids.clone(),
                services: services.clone(),
                limits,
            })
        }
    };
    domain_request
        .validate()
        .map_err(|error| ClassifiedError::Validation(error.to_string()))?;
    automotive_simulator::require_usable(&request.command, request.simulator_path.is_some())?;
    let simulator = request
        .simulator_path
        .as_deref()
        .map(|path| {
            PreparedSimulator::read(
                &project_root,
                path,
                &request.command,
                settings.limits.max_input_bytes,
            )
        })
        .transpose()?;
    Ok(PreparedOperation {
        project_root,
        command: request.command,
        domain_request,
        input,
        mode,
        protocol,
        operation_name,
        approval: request.approval,
        execution_config: None,
        simulator,
    })
}

/// The limits of one command: the configured ones, with a live monitor's
/// duration narrowed to its listening window.
fn command_limits(
    command: &AutomotiveCommand,
    settings: &AutomotiveSettings,
) -> Result<OperationLimits, ClassifiedError> {
    let mut limits = operation_limits(settings)?;
    if let AutomotiveCommand::LiveMonitor { window_secs, .. } = command {
        let longest = settings
            .limits
            .max_duration_secs
            .saturating_sub(MONITOR_DEADLINE_MARGIN_SECS)
            .max(1);
        let window = window_secs.unwrap_or(DEFAULT_MONITOR_WINDOW_SECS.min(longest));
        if window == 0 || window > longest {
            return Err(ClassifiedError::Validation(format!(
                "a live monitor window must be between 1 and {longest} seconds"
            )));
        }
        limits.max_duration_ms = window.saturating_mul(1000);
    }
    Ok(limits)
}

fn operation_limits(settings: &AutomotiveSettings) -> Result<OperationLimits, ClassifiedError> {
    Ok(OperationLimits {
        max_events: settings.limits.max_packets,
        max_payload_bytes: u32::try_from(settings.limits.max_payload_bytes).map_err(|_| {
            ClassifiedError::Validation(
                "automotive max payload does not fit the sidecar contract".to_owned(),
            )
        })?,
        max_duration_ms: settings.limits.max_duration_secs.saturating_mul(1000),
        max_rate_per_second: settings.limits.max_rate_per_second,
    })
}

/// Refuse an input that is a link, is not a regular file, or is over
/// `max_input_bytes`, the value of `maximum`.
fn require_input_file(path: &Path, maximum: u64) -> Result<(), ClassifiedError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        ClassifiedError::Validation(format!(
            "inspect automotive input {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.file_type().is_file() || metadata.len() > maximum {
        return Err(ClassifiedError::Validation(format!(
            "automotive input must be a regular file no larger than {maximum} bytes \
             (automotive.limits.max_input_bytes)"
        )));
    }
    Ok(())
}

fn read_input(
    path: &Path,
    artifact_id: &str,
    media_type: &str,
    maximum: u64,
) -> Result<PreparedInput, ClassifiedError> {
    require_input_file(path, maximum)?;
    let bytes = std::fs::read(path).map_err(|error| {
        ClassifiedError::Validation(format!("read automotive input {}: {error}", path.display()))
    })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum {
        return Err(ClassifiedError::Validation(
            "automotive input changed while it was read".to_owned(),
        ));
    }
    Ok(PreparedInput {
        artifact: ArtifactRef {
            artifact_id: artifact_id.to_owned(),
            sha256: sha256_bytes(&bytes),
            media_type: media_type.to_owned(),
            size_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        },
        content: InputContent::Bytes(bytes),
    })
}

/// Describe a capture without holding it in memory. The host does not parse it.
fn read_capture(path: &Path, maximum: u64) -> Result<PreparedInput, ClassifiedError> {
    require_input_file(path, maximum)?;
    let (sha256, size_bytes) = copy_input(path, maximum, &mut std::io::sink())?;
    Ok(PreparedInput {
        artifact: ArtifactRef {
            artifact_id: "capture.pcap".to_owned(),
            sha256,
            media_type: "application/vnd.tcpdump.pcap".to_owned(),
            size_bytes,
        },
        content: InputContent::File(path.to_path_buf()),
    })
}

/// Copy a regular file of at most `maximum` bytes into `destination` in
/// fixed-size pieces, returning the digest and size of what was copied.
fn copy_input(
    path: &Path,
    maximum: u64,
    destination: &mut impl std::io::Write,
) -> Result<(String, u64), ClassifiedError> {
    let read_error = |error: std::io::Error| {
        ClassifiedError::Validation(format!("read automotive input {}: {error}", path.display()))
    };
    let file = std::fs::File::open(path).map_err(read_error)?;
    if !file.metadata().map_err(read_error)?.is_file() {
        return Err(ClassifiedError::Validation(
            "automotive input changed while it was read".to_owned(),
        ));
    }
    let mut source = file.take(maximum.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut copied = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = source.read(&mut buffer).map_err(read_error)?;
        if count == 0 {
            break;
        }
        copied = copied.saturating_add(count as u64);
        if copied > maximum {
            return Err(ClassifiedError::Validation(
                "automotive input changed while it was read".to_owned(),
            ));
        }
        hasher.update(&buffer[..count]);
        destination.write_all(&buffer[..count]).map_err(|error| {
            ClassifiedError::Internal(format!("copy automotive input {}: {error}", path.display()))
        })?;
    }
    Ok((format!("{:x}", hasher.finalize()), copied))
}

/// The actionable error returned when the automotive sidecar image is not
/// available locally: it names the missing image and how to build it.
fn missing_sidecar_image_error(image: &str) -> ClassifiedError {
    ClassifiedError::Sandbox(format!(
        "automotive sidecar image '{image}' is not available. Build it with \
         ./scripts/build-scapy-sidecar.sh and ensure Docker is running, then retry \
         (or set automotive.sidecar_image to an already-built image)."
    ))
}

fn stage_input(directory: &Path, input: &PreparedInput) -> Result<(), ClassifiedError> {
    let destination = directory.join(&input.artifact.artifact_id);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&destination)
        .map_err(|error| {
            ClassifiedError::Internal(format!(
                "create staged automotive input {}: {error}",
                destination.display()
            ))
        })?;
    let write_error = |error: std::io::Error| {
        ClassifiedError::Internal(format!(
            "write staged automotive input {}: {error}",
            destination.display()
        ))
    };
    match &input.content {
        InputContent::Bytes(bytes) => file.write_all(bytes).map_err(write_error)?,
        InputContent::File(source) => {
            let (sha256, size_bytes) = copy_input(source, input.artifact.size_bytes, &mut file)?;
            if size_bytes != input.artifact.size_bytes || sha256 != input.artifact.sha256 {
                return Err(ClassifiedError::Validation(
                    "automotive input changed while it was staged".to_owned(),
                ));
            }
        }
    }
    file.sync_all().map_err(write_error)
}

fn retain_request_evidence(directory: &Path, encoded: &[u8]) -> Result<(), ClassifiedError> {
    let path = directory.join(REQUEST_EVIDENCE_FILE);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|error| {
            ClassifiedError::Internal(format!(
                "create automotive request evidence {}: {error}",
                path.display()
            ))
        })?;
    file.write_all(encoded)
        .and_then(|()| file.sync_all())
        .map_err(|error| {
            ClassifiedError::Internal(format!(
                "write automotive request evidence {}: {error}",
                path.display()
            ))
        })?;
    Ok(())
}

/// How many events of a plan's source transcript are in none of its steps.
fn omitted_events(result: &AutomotiveResult, source: Option<&PreparedInput>) -> Option<usize> {
    let AutomotiveResult::ReplayPlan(plan) = result else {
        return None;
    };
    // Only a replay plan's source is read back, and it is held in memory.
    let InputContent::Bytes(bytes) = &source?.content else {
        return None;
    };
    let transcript: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let events = transcript
        .get(2)
        .or_else(|| transcript.get("events"))?
        .as_array()?;
    events
        .len()
        .checked_sub(plan.steps.len())
        .filter(|omitted| *omitted > 0)
}

fn runtime_limits(settings: &AutomotiveSettings, prepared: &PreparedOperation) -> ResourceLimits {
    let mut env = HashMap::from([
        (
            "OXFUZZ_SCAPY_INPUT_ROOT".to_owned(),
            SIDECAR_INPUT_ROOT.to_owned(),
        ),
        (
            "OXFUZZ_SCAPY_OUTPUT_ROOT".to_owned(),
            SIDECAR_OUTPUT_ROOT.to_owned(),
        ),
    ]);
    if let Some(config) = &prepared.execution_config {
        env.insert(
            "OXFUZZ_SCAPY_EXECUTION_CONFIG_JSON".to_owned(),
            config.clone(),
        );
    }
    ResourceLimits {
        max_mem_mb: settings.limits.max_mem_mb,
        max_cpus: settings.limits.max_cpus,
        max_duration_secs: settings.limits.max_duration_secs,
        env,
        ptrace: false,
    }
}

fn sandbox_options(
    settings: &AutomotiveSettings,
    prepared: &PreparedOperation,
    sidecar_image: &ImmutableImageReference,
    input_dir: &Path,
    output_dir: &Path,
    stdin: Vec<u8>,
) -> SandboxOptions {
    let (network_mode, capabilities) = match prepared.mode {
        AutomotiveMode::OfflinePcap => (SandboxNetworkMode::None, Vec::new()),
        AutomotiveMode::VirtualCan => (
            SandboxNetworkMode::None,
            vec![SandboxCapability::NetAdmin, SandboxCapability::NetRaw],
        ),
        AutomotiveMode::PhysicalBench => {
            (SandboxNetworkMode::Host, vec![SandboxCapability::NetRaw])
        }
    };
    // Docker's `--cap-add` reaches only the container's root: a non-root
    // process starts with an empty effective set, and `no-new-privileges`
    // rules out regaining one through a file capability. The sidecar image
    // runs as uid 65532, so on virtual CAN it held neither capability it was
    // granted and `ip link add ... type vcan` always failed. Virtual CAN
    // therefore runs as the container's root, which with every other
    // capability dropped and no network namespace to reach can create and
    // read the vcan interface and nothing else root usually could. Offline
    // analysis needs no capability and keeps the image's unprivileged user;
    // the physical bench is unchanged pending its own qualification.
    let user = (prepared.mode == AutomotiveMode::VirtualCan)
        .then_some(hf_core::runtime::SandboxUser { uid: 0, gid: 0 });
    SandboxOptions {
        user,
        extra_mounts: vec![
            SandboxMount::read_only(input_dir.to_path_buf(), SIDECAR_INPUT_ROOT),
            SandboxMount::writable(output_dir.to_path_buf(), SIDECAR_OUTPUT_ROOT),
        ],
        image: Some(sidecar_image.reference().to_owned()),
        network_mode,
        workdir: Some(SIDECAR_WORKSPACE.to_owned()),
        capabilities,
        stdin: Some(stdin),
        workspace_read_only: true,
        max_file_size_bytes: Some(settings.limits.max_output_bytes),
        ..SandboxOptions::default()
    }
}

fn parse_response(stdout: &str, request_id: &str) -> Result<ResponseEnvelope, ClassifiedError> {
    let mut lines = stdout.lines().filter(|line| !line.trim().is_empty());
    let line = lines.next().ok_or_else(|| {
        ClassifiedError::Sandbox("automotive sidecar returned no JSONL response".to_owned())
    })?;
    if lines.next().is_some() {
        return Err(ClassifiedError::Sandbox(
            "automotive sidecar returned more than one JSONL response".to_owned(),
        ));
    }
    let response: ResponseEnvelope = serde_json::from_str(line).map_err(|error| {
        ClassifiedError::Sandbox(format!("invalid automotive sidecar response: {error}"))
    })?;
    response
        .validate()
        .map_err(|error| ClassifiedError::Sandbox(error.to_string()))?;
    if response.request_id != request_id {
        return Err(ClassifiedError::Sandbox(
            "automotive sidecar response correlation id does not match".to_owned(),
        ));
    }
    Ok(response)
}

fn require_matching_result(
    request: &AutomotiveRequest,
    result: &AutomotiveResult,
) -> Result<(), ClassifiedError> {
    let matches = matches!(
        (request, result),
        (
            AutomotiveRequest::Capabilities(_),
            AutomotiveResult::Capabilities(_)
        ) | (
            // Both an offline analysis and a live monitor yield a capture analysis.
            AutomotiveRequest::AnalyzeCapture(_) | AutomotiveRequest::LiveMonitor(_),
            AutomotiveResult::CaptureAnalysis(_)
        ) | (
            AutomotiveRequest::GenerateMutations(_),
            AutomotiveResult::Mutations(_)
        ) | (
            AutomotiveRequest::BuildReplayPlan(_),
            AutomotiveResult::ReplayPlan(_)
        ) | (
            AutomotiveRequest::ExecuteReplay(_),
            AutomotiveResult::Replay(_)
        ) | (AutomotiveRequest::ScanUds(_), AutomotiveResult::UdsScan(_))
    );
    if matches {
        Ok(())
    } else {
        Err(ClassifiedError::Sandbox(
            "automotive sidecar result does not match the requested operation".to_owned(),
        ))
    }
}

fn verify_result_artifacts(
    output_dir: &Path,
    result: &AutomotiveResult,
    maximum: u64,
) -> Result<(), ClassifiedError> {
    let artifacts = match result {
        AutomotiveResult::CaptureAnalysis(analysis) => std::slice::from_ref(&analysis.transcript),
        AutomotiveResult::UdsScan(scan) => std::slice::from_ref(&scan.transcript),
        AutomotiveResult::Mutations(mutations) => mutations.artifacts.as_slice(),
        AutomotiveResult::Capabilities(_)
        | AutomotiveResult::ReplayPlan(_)
        | AutomotiveResult::Replay(_) => &[],
    };
    let mut expected = artifacts
        .iter()
        .map(|artifact| artifact.artifact_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut aggregate_bytes = 0_u64;
    let entries = std::fs::read_dir(output_dir).map_err(|error| {
        ClassifiedError::Sandbox(format!("inspect automotive output directory: {error}"))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            ClassifiedError::Sandbox(format!("inspect automotive output entry: {error}"))
        })?;
        let metadata = std::fs::symlink_metadata(entry.path()).map_err(|error| {
            ClassifiedError::Sandbox(format!("inspect automotive output entry: {error}"))
        })?;
        if !metadata.file_type().is_file() {
            return Err(ClassifiedError::Sandbox(
                "automotive output directory contains a non-regular entry".to_owned(),
            ));
        }
        let file_name = entry.file_name();
        let file_name = file_name.to_str().ok_or_else(|| {
            ClassifiedError::Sandbox(
                "automotive output directory contains a non-UTF-8 artifact".to_owned(),
            )
        })?;
        if !expected.remove(file_name) {
            return Err(ClassifiedError::Sandbox(
                "automotive output directory contains an unreferenced artifact".to_owned(),
            ));
        }
        aggregate_bytes = aggregate_bytes.checked_add(metadata.len()).ok_or_else(|| {
            ClassifiedError::Sandbox("automotive output aggregate size overflowed".to_owned())
        })?;
        if aggregate_bytes > maximum {
            return Err(ClassifiedError::Sandbox(format!(
                "automotive output aggregate exceeds {maximum} bytes"
            )));
        }
    }
    if !expected.is_empty() {
        return Err(ClassifiedError::Sandbox(
            "automotive result references a missing output artifact".to_owned(),
        ));
    }
    for artifact in artifacts {
        let path = output_dir.join(&artifact.artifact_id);
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            ClassifiedError::Sandbox(format!(
                "inspect automotive output artifact {}: {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(ClassifiedError::Sandbox(
                "automotive output artifact is not a regular file".to_owned(),
            ));
        }
        if metadata.len() != artifact.size_bytes {
            return Err(ClassifiedError::Sandbox(
                "automotive output artifact does not match its declared size".to_owned(),
            ));
        }
        let bytes = std::fs::read(&path).map_err(|error| {
            ClassifiedError::Sandbox(format!("read automotive output artifact: {error}"))
        })?;
        if sha256_bytes(&bytes) != artifact.sha256 {
            return Err(ClassifiedError::Sandbox(
                "automotive output artifact digest does not match".to_owned(),
            ));
        }
    }
    Ok(())
}

async fn persist_failure(store: &hf_storage::Store, operation_id: Uuid, error: &ClassifiedError) {
    if let Err(storage_error) = store
        .complete_automotive_operation(
            operation_id,
            AutomotiveOperationStatus::Failed,
            Utc::now(),
            None,
            None,
            Some(&error.to_string()),
        )
        .await
    {
        tracing::error!(%operation_id, %storage_error, "failed to persist automotive failure");
    }
}

async fn retain_failure<T>(
    store: &hf_storage::Store,
    operation_id: Uuid,
    result: Result<T, ClassifiedError>,
) -> Result<T, ClassifiedError> {
    match result {
        Ok(value) => Ok(value),
        Err(error) => {
            persist_failure(store, operation_id, &error).await;
            Err(error)
        }
    }
}

fn action_for(
    prepared: &PreparedOperation,
    settings: &AutomotiveSettings,
    sidecar_image_sha256: &str,
) -> Action {
    match prepared.mode {
        AutomotiveMode::OfflinePcap => Action::AutomotiveOffline {
            operation: prepared.operation_name.to_owned(),
        },
        AutomotiveMode::VirtualCan => Action::AutomotiveVirtualCan {
            protocol: prepared.protocol.map_or("unknown", protocol_id).to_owned(),
            duration_secs: settings.limits.max_duration_secs,
            simulator_sha256: prepared
                .simulator
                .as_ref()
                .map(|simulator| simulator.sha256().to_owned()),
        },
        AutomotiveMode::PhysicalBench => {
            let interface = match &prepared.domain_request {
                AutomotiveRequest::ExecuteReplay(ReplayRequest {
                    mode: ModeConfig::PhysicalBench { interface, .. },
                    ..
                }) => interface.clone(),
                _ => "unknown".to_owned(),
            };
            Action::AutomotivePhysicalBench {
                interface,
                protocol: prepared.protocol.map_or("unknown", protocol_id).to_owned(),
                duration_secs: settings.limits.max_duration_secs,
                sidecar_image_sha256: sidecar_image_sha256.to_owned(),
            }
        }
    }
}

fn require_protocol(
    settings: &AutomotiveSettings,
    protocol: AutomotiveProtocol,
) -> Result<(), ClassifiedError> {
    if settings
        .allowed_protocols
        .iter()
        .any(|allowed| allowed == protocol_id(protocol))
    {
        Ok(())
    } else {
        Err(ClassifiedError::Validation(format!(
            "automotive protocol '{}' is disabled in Settings",
            protocol_id(protocol)
        )))
    }
}

fn require_mode(
    settings: &AutomotiveSettings,
    mode: AutomotiveMode,
) -> Result<(), ClassifiedError> {
    if settings
        .allowed_modes
        .iter()
        .any(|allowed| allowed == mode_id(mode))
    {
        Ok(())
    } else {
        Err(ClassifiedError::Validation(format!(
            "automotive mode '{}' is disabled in Settings",
            mode_id(mode)
        )))
    }
}

fn validate_replay_policy(
    mode: &ModeConfig,
    plan: &ReplayPlan,
    approval: Option<&AutomotiveApprovalEvidence>,
    settings: &AutomotiveSettings,
    limits: &OperationLimits,
    mac_key: Option<&[u8; 32]>,
) -> Result<(), ClassifiedError> {
    plan.validate()
        .map_err(|error| ClassifiedError::Validation(error.to_string()))?;
    match mode {
        ModeConfig::OfflinePcap => Err(ClassifiedError::Validation(
            "offline capture mode cannot execute a replay".to_owned(),
        )),
        ModeConfig::VirtualCan { interface } => {
            if !settings
                .virtual_interfaces
                .iter()
                .any(|allowed| allowed == interface)
            {
                return Err(ClassifiedError::Validation(format!(
                    "virtual CAN interface '{interface}' is not allowlisted"
                )));
            }
            let (_, services) = replay_allowlists(plan)?;
            deny_dangerous_services(&services, settings.physical_bench.allow_dangerous_services)
        }
        ModeConfig::PhysicalBench {
            interface,
            approval_id,
        } => validate_physical_policy(
            interface,
            approval_id,
            plan,
            approval,
            &settings.physical_bench,
            limits,
            None,
            mac_key,
        ),
    }
}

/// Validate a live-monitor request. This is a read-only capture, so it needs no
/// arbitration-id/service allowlists (nothing is transmitted). Physical-bench
/// live capture is deferred until it has a purpose-built approval scope (the
/// replay approval scope hashes a plan, which a live capture does not have), so
/// only virtual CAN is admitted here.
fn validate_live_monitor_policy(
    mode: &ModeConfig,
    settings: &AutomotiveSettings,
) -> Result<(), ClassifiedError> {
    match mode {
        ModeConfig::OfflinePcap => Err(ClassifiedError::Validation(
            "offline capture mode cannot run a live monitor".to_owned(),
        )),
        ModeConfig::VirtualCan { interface } => {
            if settings
                .virtual_interfaces
                .iter()
                .any(|allowed| allowed == interface)
            {
                Ok(())
            } else {
                Err(ClassifiedError::Validation(format!(
                    "virtual CAN interface '{interface}' is not allowlisted"
                )))
            }
        }
        ModeConfig::PhysicalBench { .. } => Err(ClassifiedError::Validation(
            "physical-bench live monitor is not yet supported; use a virtual CAN interface"
                .to_owned(),
        )),
    }
}

/// Diagnostic service ids a discovery scan may probe. These are read-only and
/// non-actuating: `TesterPresent` (0x3E), `DiagnosticSessionControl` (0x10 --
/// the sidecar only ever probes the default session), `ReadDataByIdentifier`
/// (0x22), `ReadDTCInformation` (0x19), and `ReadEcuIdentification` (0x1A).
/// Every state-changing, actuating, security, memory, or programming service is
/// denied so a scan can never reset, unlock, write, flash, or actuate an ECU.
const READ_ONLY_UDS_SERVICES: &[u8] = &[0x3E, 0x10, 0x22, 0x19, 0x1A];

/// Validate a UDS discovery scan. Read-only by construction: only virtual CAN is
/// admitted (physical bench is deferred, as for the live monitor) and every
/// probed service id must be on the read-only discovery allowlist.
fn validate_uds_scan_policy(
    mode: &ModeConfig,
    services: &[u8],
    settings: &AutomotiveSettings,
) -> Result<(), ClassifiedError> {
    match mode {
        ModeConfig::OfflinePcap => {
            return Err(ClassifiedError::Validation(
                "offline capture mode cannot run a UDS scan".to_owned(),
            ));
        }
        ModeConfig::VirtualCan { interface } => {
            if !settings
                .virtual_interfaces
                .iter()
                .any(|allowed| allowed == interface)
            {
                return Err(ClassifiedError::Validation(format!(
                    "virtual CAN interface '{interface}' is not allowlisted"
                )));
            }
        }
        ModeConfig::PhysicalBench { .. } => {
            return Err(ClassifiedError::Validation(
                "physical-bench UDS scan is not yet supported; use a virtual CAN interface"
                    .to_owned(),
            ));
        }
    }
    if let Some(denied) = services
        .iter()
        .find(|sid| !READ_ONLY_UDS_SERVICES.contains(sid))
    {
        return Err(ClassifiedError::Validation(format!(
            "UDS scan service 0x{denied:02X} is not a read-only discovery service and is denied"
        )));
    }
    Ok(())
}

fn validate_physical_policy(
    interface: &str,
    approval_id: &str,
    plan: &ReplayPlan,
    approval: Option<&AutomotiveApprovalEvidence>,
    policy: &AutomotivePhysicalBenchSettings,
    limits: &OperationLimits,
    sidecar_image_sha256: Option<&str>,
    mac_key: Option<&[u8; 32]>,
) -> Result<(), ClassifiedError> {
    validate_physical_policy_at(
        interface,
        approval_id,
        plan,
        approval,
        policy,
        limits,
        PhysicalApprovalContext {
            sidecar_image_sha256,
            now: Utc::now(),
            mac_key,
        },
    )
}

#[derive(Clone, Copy)]
struct PhysicalApprovalContext<'a> {
    sidecar_image_sha256: Option<&'a str>,
    now: DateTime<Utc>,
    /// Server-held key verifying the keyed approval binding (VULN-010/012).
    /// `None` only on paths that never verify the binding; a resolved-image
    /// physical-bench context fails closed without it.
    mac_key: Option<&'a [u8; 32]>,
}

/// Policy conformance of the scope itself, independent of any approval
/// evidence. Shared by verification and minting so both admit exactly the
/// same scopes.
fn validate_physical_scope_policy(
    interface: &str,
    plan: &ReplayPlan,
    policy: &AutomotivePhysicalBenchSettings,
) -> Result<(), ClassifiedError> {
    if !policy.enabled || !policy.interfaces.iter().any(|allowed| allowed == interface) {
        return Err(ClassifiedError::Validation(
            "physical automotive bench interface is disabled or not allowlisted".to_owned(),
        ));
    }
    let (arbitration_ids, services) = replay_allowlists(plan)?;
    if !arbitration_ids
        .iter()
        .all(|id| policy.arbitration_ids.contains(id))
    {
        return Err(ClassifiedError::Validation(
            "replay contains a non-allowlisted arbitration id".to_owned(),
        ));
    }
    // The sidecar applies the arbitration allowlist to every step, so an
    // expected reply on another id would be refused after the one-use
    // approval is spent.
    for step in plan
        .steps
        .iter()
        .filter(|step| step.action == hf_automotive::ReplayAction::ExpectResponse)
    {
        let id = step
            .message
            .fields
            .get("arbitration_id")
            .and_then(|value| parse_integer(value))
            .filter(|id| policy.arbitration_ids.contains(id));
        if id.is_none() {
            return Err(ClassifiedError::Validation(
                "replay expects a response on a non-allowlisted arbitration id".to_owned(),
            ));
        }
    }
    if !services
        .iter()
        .all(|service| policy.uds_services.contains(service))
    {
        return Err(ClassifiedError::Validation(
            "replay contains a non-allowlisted UDS service".to_owned(),
        ));
    }
    deny_dangerous_services(&services, policy.allow_dangerous_services)
}

/// Refuse a replay that transmits a dangerous UDS service unless the policy
/// allows them. The sidecar applies the same denial; checking here stops the
/// operation before any container starts.
fn deny_dangerous_services(
    services: &BTreeSet<u8>,
    allow_dangerous_services: bool,
) -> Result<(), ClassifiedError> {
    if !allow_dangerous_services
        && services
            .iter()
            .any(|service| DANGEROUS_UDS_SERVICES.contains(service))
    {
        return Err(ClassifiedError::Validation(
            "replay contains a dangerous UDS service denied by policy".to_owned(),
        ));
    }
    Ok(())
}

fn validate_physical_policy_at(
    interface: &str,
    approval_id: &str,
    plan: &ReplayPlan,
    approval: Option<&AutomotiveApprovalEvidence>,
    policy: &AutomotivePhysicalBenchSettings,
    limits: &OperationLimits,
    context: PhysicalApprovalContext<'_>,
) -> Result<(), ClassifiedError> {
    validate_physical_scope_policy(interface, plan, policy)?;
    let approval = approval.ok_or_else(|| {
        ClassifiedError::Validation("physical automotive bench approval is required".to_owned())
    })?;
    if approval.approval_id != approval_id
        || approval.approval_id.trim().is_empty()
        || approval.approved_by.trim().is_empty()
    {
        return Err(ClassifiedError::Validation(
            "physical automotive bench approval evidence is invalid".to_owned(),
        ));
    }
    validate_approval_freshness_at(approval, context.now)?;
    if let Some(sidecar_image_sha256) = context.sidecar_image_sha256 {
        if approval.sidecar_image_sha256 != sidecar_image_sha256 {
            return Err(ClassifiedError::Validation(
                "physical automotive bench approval image identity does not match".to_owned(),
            ));
        }
        let expected = approval_scope_hash(interface, plan, policy, limits, sidecar_image_sha256)?;
        if approval.scope_sha256 != expected {
            return Err(ClassifiedError::Validation(
                "physical automotive bench approval scope does not match".to_owned(),
            ));
        }
        // The keyed binding is the authorization gate (VULN-010/012): the
        // plain scope hash above is recomputable by any caller, but this HMAC
        // is computed under the server-held key over the scope INCLUDING
        // approved_by/approved_at, so self-made or relabelled evidence fails.
        // Fail closed: a resolved physical-bench image context without the
        // server key can never skip keyed verification.
        let mac_key = context.mac_key.ok_or_else(|| {
            ClassifiedError::Internal(
                "physical automotive bench approval verification requires the server MAC key"
                    .to_owned(),
            )
        })?;
        verify_approval_scope_hmac(
            mac_key,
            interface,
            plan,
            policy,
            limits,
            sidecar_image_sha256,
            approval,
        )?;
    }
    Ok(())
}

fn validate_approval_freshness_at(
    approval: &AutomotiveApprovalEvidence,
    now: DateTime<Utc>,
) -> Result<(), ClassifiedError> {
    if approval.approved_at > now + Duration::minutes(1)
        || now.signed_duration_since(approval.approved_at) > APPROVAL_MAX_AGE
    {
        return Err(ClassifiedError::Validation(
            "physical automotive bench approval has expired".to_owned(),
        ));
    }
    Ok(())
}

fn validate_resolved_image_approval(
    prepared: &PreparedOperation,
    settings: &AutomotiveSettings,
    sidecar_image_sha256: &str,
    mac_key: Option<&[u8; 32]>,
) -> Result<(), ClassifiedError> {
    validate_resolved_image_approval_at(
        prepared,
        settings,
        sidecar_image_sha256,
        mac_key,
        Utc::now(),
    )
}

fn validate_resolved_image_approval_at(
    prepared: &PreparedOperation,
    settings: &AutomotiveSettings,
    sidecar_image_sha256: &str,
    mac_key: Option<&[u8; 32]>,
    now: DateTime<Utc>,
) -> Result<(), ClassifiedError> {
    if let AutomotiveCommand::ExecuteReplay {
        mode: ModeConfig::PhysicalBench {
            interface,
            approval_id,
        },
        plan,
    } = &prepared.command
    {
        validate_physical_policy_at(
            interface,
            approval_id,
            plan,
            prepared.approval.as_ref(),
            &settings.physical_bench,
            &operation_limits(settings)?,
            PhysicalApprovalContext {
                sidecar_image_sha256: Some(sidecar_image_sha256),
                now,
                mac_key,
            },
        )?;
    }
    Ok(())
}

/// The byte at `index` of a lowercase-hex payload, if present.
fn payload_byte(payload_hex: &str, index: usize) -> Option<u8> {
    let start = index * 2;
    payload_hex
        .get(start..start + 2)
        .and_then(|pair| u8::from_str_radix(pair, 16).ok())
}

/// Every UDS service a send may put on the wire, derived from the payload bytes
/// -- never the spoofable `service` metadata field -- and aware of ISO-TP
/// framing. A single frame (`0x0L`, length 1..=7) carries its service in byte 1.
/// A first frame (`0x1L`) and a CAN FD single frame (`0x00`) carry it after a
/// longer header, but the same bytes may instead be an unframed request, so both
/// readings count and all of them must be allowed.
///
/// This is deliberately protocol-label-independent: a dangerous UDS request must
/// not evade the denylist by being labelled `can`/`iso_tp`/etc., or by hiding
/// behind its framing. Empty only for an undecodable/too-short payload.
fn wire_uds_services(payload_hex: &str) -> BTreeSet<u8> {
    let Some(first) = payload_byte(payload_hex, 0) else {
        return BTreeSet::new();
    };
    if first & 0xf0 == 0x00 && (1..=7).contains(&(first & 0x0f)) {
        return payload_byte(payload_hex, 1).into_iter().collect();
    }
    let mut services = BTreeSet::from([first]);
    if first == 0x00 || first & 0xf0 == 0x10 {
        services.extend(payload_byte(payload_hex, 2));
        // A 32-bit first-frame length moves the message to byte 6.
        if first == 0x10 && payload_byte(payload_hex, 1) == Some(0) {
            services.extend(payload_byte(payload_hex, 6));
        }
    }
    services
}

fn replay_allowlists(plan: &ReplayPlan) -> Result<(BTreeSet<u32>, BTreeSet<u8>), ClassifiedError> {
    let mut arbitration_ids = BTreeSet::new();
    let mut services = BTreeSet::new();
    for step in &plan.steps {
        if step.action != hf_automotive::ReplayAction::Send {
            continue;
        }
        let arbitration = step
            .message
            .fields
            .get("arbitration_id")
            .and_then(|value| parse_integer(value))
            .ok_or_else(|| {
                ClassifiedError::Validation(
                    "every transmitted automotive message needs an arbitration_id field".to_owned(),
                )
            })?;
        if arbitration > 0x1fff_ffff {
            return Err(ClassifiedError::Validation(
                "automotive arbitration id is out of range".to_owned(),
            ));
        }
        arbitration_ids.insert(arbitration);
        // Derive the service for EVERY transmitted frame regardless of protocol
        // label, from the wire bytes (framing-aware), so the service allowlist and
        // dangerous-service denylist cannot be evaded by relabelling the protocol
        // or by hiding the service behind the ISO-TP PCI byte.
        let sent = wire_uds_services(&step.message.payload_hex);
        if sent.is_empty() {
            return Err(ClassifiedError::Validation(
                "every transmitted automotive frame needs a decodable service byte".to_owned(),
            ));
        }
        services.extend(sent);
    }
    Ok((arbitration_ids, services))
}

/// Arbitration ids a plan only listens for. They grant no transmission: what
/// is sent is fixed by the plan, and its ids and services are checked by
/// [`replay_allowlists`].
fn expected_arbitration_ids(plan: &ReplayPlan) -> BTreeSet<u32> {
    plan.steps
        .iter()
        .filter(|step| step.action == hf_automotive::ReplayAction::ExpectResponse)
        .filter_map(|step| step.message.fields.get("arbitration_id"))
        .filter_map(|value| parse_integer(value))
        .filter(|id| *id <= 0x1fff_ffff)
        .collect()
}

fn build_execution_config(
    command: &AutomotiveCommand,
    approval: Option<&AutomotiveApprovalEvidence>,
    settings: &AutomotiveSettings,
    limits: &OperationLimits,
    sidecar_image_sha256: &str,
) -> Result<Option<String>, ClassifiedError> {
    let (mode, protocol, plan): (&ModeConfig, AutomotiveProtocol, Option<&ReplayPlan>) =
        match command {
            AutomotiveCommand::ExecuteReplay { mode, plan } => (mode, plan.protocol, Some(plan)),
            AutomotiveCommand::LiveMonitor { mode, protocol, .. }
            | AutomotiveCommand::ScanUds { mode, protocol, .. } => (mode, *protocol, None),
            _ => return Ok(None),
        };
    // Plan-derived send allowlists (validated as a side effect). A live monitor
    // has no plan and transmits nothing, so its send allowlists are empty.
    let (plan_arbitration_ids, plan_services) = match plan {
        Some(plan) => replay_allowlists(plan)?,
        None => (BTreeSet::new(), BTreeSet::new()),
    };
    let (physical_enabled, interface, interface_allowlist) = match mode {
        ModeConfig::OfflinePcap => (false, None, Vec::new()),
        ModeConfig::VirtualCan { interface } => (
            false,
            Some(interface.clone()),
            settings.virtual_interfaces.clone(),
        ),
        ModeConfig::PhysicalBench { interface, .. } => (
            settings.physical_bench.enabled,
            Some(interface.clone()),
            settings.physical_bench.interfaces.clone(),
        ),
    };
    // For physical bench, the config allowlists are the FULL approved policy, not the
    // plan's own ids/services. The sidecar both validates each frame against these and
    // recomputes the approval scope hash from them (`physical_replay_scope_sha256`), so
    // they must match `approval_scope_hash` (which hashes the policy) -- otherwise the
    // single-use approval is consumed and the sidecar then rejects on a scope mismatch,
    // and the sidecar is not an independent policy check. Other modes carry the
    // plan-derived sets (there is no physical policy allowlist for them).
    let (arbitration_id_allowlist, service_allowlist): (Vec<u32>, Vec<u8>) =
        if let AutomotiveCommand::ScanUds {
            request_ids,
            services,
            ..
        } = command
        {
            // A scan carries its already read-only-validated probe sets so the
            // sidecar enforces the same request-id and service allowlists.
            let mut ids = request_ids.clone();
            ids.sort_unstable();
            ids.dedup();
            let mut svc = services.clone();
            svc.sort_unstable();
            svc.dedup();
            (ids, svc)
        } else {
            match mode {
                ModeConfig::PhysicalBench { .. } => {
                    let mut arbitration = settings.physical_bench.arbitration_ids.clone();
                    arbitration.sort_unstable();
                    arbitration.dedup();
                    let mut uds = settings.physical_bench.uds_services.clone();
                    uds.sort_unstable();
                    uds.dedup();
                    (arbitration, uds)
                }
                _ => (
                    // A virtual replay also receives: without the ids it only
                    // listens for, no reply on another id could be accepted.
                    plan_arbitration_ids
                        .iter()
                        .copied()
                        .chain(plan.into_iter().flat_map(expected_arbitration_ids))
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect(),
                    plan_services.iter().copied().collect(),
                ),
            }
        };
    let mut value = serde_json::json!({
        "mode": mode_id(mode.mode()),
        "protocol": protocol_id(protocol),
        "physical_enabled": physical_enabled,
        "interface_allowlist": interface_allowlist,
        "arbitration_id_allowlist": arbitration_id_allowlist,
        "service_allowlist": service_allowlist,
        "allow_dangerous_services": settings.physical_bench.allow_dangerous_services,
        "limits": limits,
        "sidecar_image_sha256": sidecar_image_sha256,
    });
    if let Some(interface) = interface {
        value["interface"] = serde_json::Value::String(interface);
    }
    if let Some(approval) = approval {
        // The pinned sidecar validates approval objects against a strict
        // five-key contract, so the server-held `scope_hmac` is withheld from
        // the sandbox config: it is transport-layer authorization evidence,
        // not sidecar input.
        value["approval"] = serde_json::json!({
            "approval_id": approval.approval_id,
            "approved_by": approval.approved_by,
            "approved_at": approval.approved_at,
            "scope_sha256": approval.scope_sha256,
            "sidecar_image_sha256": approval.sidecar_image_sha256,
        });
    }
    serde_json::to_string(&value).map(Some).map_err(|error| {
        ClassifiedError::Internal(format!("serialize automotive execution policy: {error}"))
    })
}

fn approval_scope_hash(
    interface: &str,
    plan: &ReplayPlan,
    policy: &AutomotivePhysicalBenchSettings,
    limits: &OperationLimits,
    sidecar_image_sha256: &str,
) -> Result<String, ClassifiedError> {
    let bytes = serde_json::to_vec(&approval_scope_value(
        interface,
        plan,
        policy,
        limits,
        sidecar_image_sha256,
    ))
    .map_err(|error| {
        ClassifiedError::Internal(format!("serialize automotive approval scope: {error}"))
    })?;
    Ok(sha256_bytes(&bytes))
}

/// Parse an arbitration id written as plain decimal (no sign, no leading
/// zeros) or `0x` hexadecimal digits. The sidecar re-parses the same string
/// with Python's `int(value, 0)`, so only spellings both accept are admitted.
fn parse_integer(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        return if !hex.is_empty() && hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            u32::from_str_radix(hex, 16).ok()
        } else {
            None
        };
    }
    let well_formed = value.bytes().all(|byte| byte.is_ascii_digit())
        && (value == "0" || !value.starts_with('0'));
    if well_formed {
        value.parse().ok()
    } else {
        None
    }
}

fn protocol_id(protocol: AutomotiveProtocol) -> &'static str {
    match protocol {
        AutomotiveProtocol::Can => "can",
        AutomotiveProtocol::CanFd => "can_fd",
        AutomotiveProtocol::IsoTp => "iso_tp",
        AutomotiveProtocol::Uds => "uds",
        AutomotiveProtocol::Gmlan => "gmlan",
        AutomotiveProtocol::SomeIp => "some_ip",
        AutomotiveProtocol::SomeIpSd => "some_ip_sd",
        AutomotiveProtocol::DoIp => "do_ip",
        AutomotiveProtocol::Obd => "obd",
        AutomotiveProtocol::Ccp => "ccp",
        AutomotiveProtocol::Xcp => "xcp",
        AutomotiveProtocol::BmwHsfz => "bmw_hsfz",
        AutomotiveProtocol::SecOc => "sec_oc",
    }
}

fn mode_id(mode: AutomotiveMode) -> &'static str {
    match mode {
        AutomotiveMode::OfflinePcap => "offline_pcap",
        AutomotiveMode::VirtualCan => "virtual_can",
        AutomotiveMode::PhysicalBench => "physical_bench",
    }
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn serde_json_string(value: &impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

/// HMAC-SHA256 over approval scope plus attribution, under the server-held key.
type ApprovalHmac = hmac::Hmac<Sha256>;

/// Where the approval MAC key lives: durable service state beside the
/// database, outside the managed fuzz workspace (so workspace initialization
/// and adoption never see it) and never part of any project tree a client
/// can write.
fn approval_mac_key_path(state_dir: &Path) -> PathBuf {
    state_dir.join("automotive-approval-mac.key")
}

/// Resolve the durable service-state directory for the approval MAC key: the
/// parent of [`crate::init::database_path`], so the key always sits beside
/// the database the service actually uses.
fn approval_mac_key_dir() -> PathBuf {
    let db_path = crate::init::database_path();
    match db_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Load the server-held approval MAC key, creating it on first use.
///
/// The key is the secret that turns approval evidence from a recomputable
/// digest into proof of server issuance: minting computes the HMAC under it
/// and verification accepts only HMACs made under it. It is generated from
/// the OS RNG (two v4 UUIDs -> 32 bytes, 244 random bits) with owner-only
/// permissions, and never leaves the host.
///
/// # Errors
/// Returns a classified error when the key cannot be read, written or secured.
fn load_or_create_approval_mac_key(state_dir: &Path) -> Result<[u8; 32], ClassifiedError> {
    let path = approval_mac_key_path(state_dir);
    if path.exists() {
        return read_approval_mac_key(&path);
    }
    let directory = path.parent().ok_or_else(|| {
        ClassifiedError::Storage("approval MAC key path has no parent".to_owned())
    })?;
    std::fs::create_dir_all(directory).map_err(|error| {
        ClassifiedError::Storage(format!("create approval MAC key directory: {error}"))
    })?;
    let key: [u8; 32] = concatenate_uuid_bytes(&Uuid::new_v4(), &Uuid::new_v4());
    // The key is written completely to a private temporary file first and then
    // linked into place, so a concurrent reader sees either no key or all of
    // it, and the link never replaces a key another process already stored.
    let temporary = directory.join(format!(
        ".automotive-approval-mac.{}.tmp",
        Uuid::new_v4().simple()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options
        .open(&temporary)
        .and_then(|mut file| {
            std::io::Write::write_all(&mut file, &key)?;
            file.sync_all()
        })
        .map_err(|error| {
            ClassifiedError::Storage(format!(
                "write approval MAC key {}: {error}",
                temporary.display()
            ))
        })?;
    let linked = std::fs::hard_link(&temporary, &path);
    // The temporary name is only a staging path; a leftover would hold a copy
    // of the key, so removal failure is reported rather than ignored.
    std::fs::remove_file(&temporary).map_err(|error| {
        ClassifiedError::Storage(format!(
            "remove temporary approval MAC key {}: {error}",
            temporary.display()
        ))
    })?;
    match linked {
        Ok(()) => Ok(key),
        // Another process won the create race; read its complete key.
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            read_approval_mac_key(&path)
        }
        Err(error) => Err(ClassifiedError::Storage(format!(
            "write approval MAC key {}: {error}",
            path.display()
        ))),
    }
}

/// Read an existing key file; anything but exactly 32 bytes (including an
/// empty file) is refused.
fn read_approval_mac_key(path: &Path) -> Result<[u8; 32], ClassifiedError> {
    let bytes = std::fs::read(path).map_err(|error| {
        ClassifiedError::Storage(format!(
            "approval MAC key {} is unreadable: {error}",
            path.display()
        ))
    })?;
    bytes.try_into().map_err(|_| {
        ClassifiedError::Storage(format!(
            "approval MAC key {} has an unexpected size",
            path.display()
        ))
    })
}

fn concatenate_uuid_bytes(first: &Uuid, second: &Uuid) -> [u8; 32] {
    let mut bytes = [0_u8; 32];
    bytes[..16].copy_from_slice(first.as_bytes());
    bytes[16..].copy_from_slice(second.as_bytes());
    bytes
}

/// The exact approval-scope value shared by the plain scope hash and the keyed
/// binding, so the two can never diverge (2.18).
fn approval_scope_value(
    interface: &str,
    plan: &ReplayPlan,
    policy: &AutomotivePhysicalBenchSettings,
    limits: &OperationLimits,
    sidecar_image_sha256: &str,
) -> serde_json::Value {
    let mut arbitration_ids = policy.arbitration_ids.clone();
    arbitration_ids.sort_unstable();
    arbitration_ids.dedup();
    let mut uds_services = policy.uds_services.clone();
    uds_services.sort_unstable();
    uds_services.dedup();
    serde_json::json!({
        "interface": interface,
        "plan": plan,
        "limits": limits,
        "arbitration_ids": arbitration_ids,
        "uds_services": uds_services,
        "allow_dangerous_services": policy.allow_dangerous_services,
        "sidecar_image_sha256": sidecar_image_sha256,
    })
}

/// The MAC input: the exact scope value plus the attribution fields, so the
/// binding authenticates who approved and when (VULN-012), not only what.
fn approval_mac_input(
    interface: &str,
    plan: &ReplayPlan,
    policy: &AutomotivePhysicalBenchSettings,
    limits: &OperationLimits,
    sidecar_image_sha256: &str,
    approval_id: &str,
    approved_by: &str,
    approved_at: DateTime<Utc>,
) -> Result<Vec<u8>, ClassifiedError> {
    let mut value = approval_scope_value(interface, plan, policy, limits, sidecar_image_sha256);
    let map = value
        .as_object_mut()
        .ok_or_else(|| ClassifiedError::Internal("approval scope must be an object".to_owned()))?;
    map.insert("approval_id".to_owned(), serde_json::json!(approval_id));
    map.insert("approved_by".to_owned(), serde_json::json!(approved_by));
    map.insert("approved_at".to_owned(), serde_json::json!(approved_at));
    serde_json::to_vec(&value)
        .map_err(|error| ClassifiedError::Internal(format!("serialize approval binding: {error}")))
}

/// Compute the keyed binding minted into approval evidence.
fn approval_scope_hmac(
    mac_key: &[u8; 32],
    interface: &str,
    plan: &ReplayPlan,
    policy: &AutomotivePhysicalBenchSettings,
    limits: &OperationLimits,
    sidecar_image_sha256: &str,
    approval_id: &str,
    approved_by: &str,
    approved_at: DateTime<Utc>,
) -> Result<String, ClassifiedError> {
    let mut mac = ApprovalHmac::new_from_slice(mac_key)
        .map_err(|error| ClassifiedError::Internal(format!("approval MAC key: {error}")))?;
    mac.update(&approval_mac_input(
        interface,
        plan,
        policy,
        limits,
        sidecar_image_sha256,
        approval_id,
        approved_by,
        approved_at,
    )?);
    Ok(hex::encode(mac.finalize().into_bytes()))
}

/// Constant-time verification of the keyed approval binding.
///
/// # Errors
/// Returns a validation error when the recorded HMAC is malformed or does not
/// match the server-keyed binding over scope plus attribution.
fn verify_approval_scope_hmac(
    mac_key: &[u8; 32],
    interface: &str,
    plan: &ReplayPlan,
    policy: &AutomotivePhysicalBenchSettings,
    limits: &OperationLimits,
    sidecar_image_sha256: &str,
    approval: &AutomotiveApprovalEvidence,
) -> Result<(), ClassifiedError> {
    let mut mac = ApprovalHmac::new_from_slice(mac_key)
        .map_err(|error| ClassifiedError::Internal(format!("approval MAC key: {error}")))?;
    mac.update(&approval_mac_input(
        interface,
        plan,
        policy,
        limits,
        sidecar_image_sha256,
        &approval.approval_id,
        &approval.approved_by,
        approval.approved_at,
    )?);
    let recorded = hex::decode(&approval.scope_hmac).map_err(|_| {
        ClassifiedError::Validation(
            "physical automotive bench approval binding is malformed".to_owned(),
        )
    })?;
    mac.verify_slice(&recorded).map_err(|_| {
        ClassifiedError::Validation(
            "physical automotive bench approval is not server-issued".to_owned(),
        )
    })
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn virtual_replay_of_a_dangerous_service_is_refused_in_preflight() {
        let mut plan = uds_replay_plan(AutomotiveMode::VirtualCan);
        plan.steps[0].message.payload_hex = "1101".to_owned();
        plan.steps[0]
            .message
            .fields
            .insert("service".to_owned(), "0x11".to_owned());
        let settings = enabled_settings();
        let limits = operation_limits(&settings).unwrap();

        let error = super::validate_replay_policy(&vcan0(), &plan, None, &settings, &limits, None)
            .unwrap_err();

        assert!(error.to_string().contains("dangerous"), "{error}");
    }

    #[test]
    fn concurrent_first_use_of_the_approval_key_yields_one_complete_key() {
        for _ in 0..20 {
            let temp = tempfile::tempdir().unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(8));
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let dir = temp.path().to_path_buf();
                    let barrier = Arc::clone(&barrier);
                    std::thread::spawn(move || {
                        barrier.wait();
                        super::load_or_create_approval_mac_key(&dir)
                    })
                })
                .collect();
            let keys: Vec<[u8; 32]> = handles
                .into_iter()
                .map(|handle| handle.join().unwrap().unwrap())
                .collect();
            assert!(keys.windows(2).all(|pair| pair[0] == pair[1]));
            let stored = std::fs::read(approval_mac_key_path(temp.path())).unwrap();
            assert_eq!(stored, keys[0]);
            let leftovers = std::fs::read_dir(temp.path()).unwrap().count();
            assert_eq!(leftovers, 1, "no staging file remains");
        }
    }

    #[test]
    fn an_empty_approval_key_file_is_never_accepted() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::write(approval_mac_key_path(temp.path()), b"").unwrap();

        let error = super::load_or_create_approval_mac_key(temp.path()).unwrap_err();

        assert!(error.to_string().contains("unexpected size"), "{error}");
    }

    #[test]
    fn arbitration_id_spellings_match_what_the_sidecar_parses_identically() {
        for (text, value) in [
            ("0", Some(0)),
            ("2024", Some(2024)),
            ("0x7E8", Some(0x7e8)),
            ("0X7e8", Some(0x7e8)),
            ("4294967295", Some(u32::MAX)),
            ("0o17", None),
            ("0b1", None),
            ("017", None),
            ("007", None),
            ("1_000", None),
            ("0x1_0", None),
            ("+5", None),
            ("-1", None),
            ("0x+10", None),
            ("0x", None),
            ("", None),
            (" 5", None),
        ] {
            assert_eq!(super::parse_integer(text), value, "{text:?}");
        }
    }
    use std::path::Path;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use chrono::Utc;
    use hf_automotive::{
        ArtifactRef, AutomotiveError, AutomotiveErrorCode, AutomotiveMode, AutomotiveProtocol,
        AutomotiveResult, CaptureAnalysisResult, ModeConfig, MutationResult, OperationLimits,
        ProtocolMessage, ReplayAction, ReplayPlan, ReplayResult, ReplayStep, ResponseEnvelope,
        Sha256Digest, StateSignature, UdsEcu, UdsScanResult, UdsService,
    };
    use hf_core::error::ClassifiedError;
    use hf_core::provider::{
        ChatRequest, ChatResponse, ChatStreamResponse, FinishReason, ProviderError, ProviderPool,
        ProviderStatus, RouteRequest,
    };
    use hf_core::runtime::{
        BusPeer, BusPeerReport, CommandResult, CommandTermination, ImmutableImageReference,
        ResourceLimits, RuntimeAdapter, SandboxCapability, SandboxNetworkMode, SandboxOptions,
    };
    use hf_core::types::{ProviderId, TokenUsage};
    use hf_storage::Store;
    use uuid::Uuid;

    use super::{
        action_for, approval_mac_key_path, approval_scope_hash, approval_scope_hmac,
        build_execution_config, command_limits, omitted_events, operation_limits, preflight,
        read_capture, sha256_bytes, stage_input, validate_approval_freshness_at,
        validate_physical_policy, verify_result_artifacts, wire_uds_services,
        AutomotiveApprovalEvidence, AutomotiveCommand, AutomotiveOperationRequest,
        AutomotiveStateArtifactSource, AutomotiveStatePromotionRequest, InputContent,
        PreparedInput, APPROVAL_MAX_AGE, DEFAULT_MONITOR_WINDOW_SECS, MONITOR_DEADLINE_MARGIN_SECS,
        REQUEST_EVIDENCE_FILE,
    };
    use crate::automotive_report::AutomotiveReportAiStatus;
    use crate::config::AutomotiveSettings;
    use crate::ServiceContainer;

    const IMMUTABLE_SIDECAR_SHA256: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    /// Fixed server-held key for tests: installed into fixture workspaces so
    /// minted test evidence verifies exactly like production evidence.
    const TEST_MAC_KEY: [u8; 32] = [0x42; 32];

    /// Mint approval evidence the way the production mint path does, under the
    /// test key.
    fn minted_approval(
        settings: &AutomotiveSettings,
        limits: &super::OperationLimits,
        plan: &super::ReplayPlan,
        approval_id: &str,
        image_sha256: &str,
    ) -> AutomotiveApprovalEvidence {
        let approved_at = Utc::now();
        AutomotiveApprovalEvidence {
            approval_id: approval_id.to_owned(),
            approved_by: "desktop-operator".to_owned(),
            approved_at,
            scope_sha256: approval_scope_hash(
                "can0",
                plan,
                &settings.physical_bench,
                limits,
                image_sha256,
            )
            .unwrap(),
            scope_hmac: approval_scope_hmac(
                &TEST_MAC_KEY,
                "can0",
                plan,
                &settings.physical_bench,
                limits,
                image_sha256,
                approval_id,
                "desktop-operator",
                approved_at,
            )
            .unwrap(),
            sidecar_image_sha256: image_sha256.to_owned(),
        }
    }

    /// Install the test key into durable service state (beside the test
    /// store's database) where the execute path will load it.
    fn install_test_mac_key(state_dir: &Path) {
        let path = approval_mac_key_path(state_dir);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, TEST_MAC_KEY).unwrap();
    }

    const IMMUTABLE_SIDECAR_IMAGE: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn physical_approval_freshness_is_checked_again_at_claim_time() {
        let first_check = Utc::now();
        let approval = AutomotiveApprovalEvidence {
            approval_id: "approval-near-expiry".to_owned(),
            approved_by: "operator".to_owned(),
            approved_at: first_check - APPROVAL_MAX_AGE + chrono::Duration::seconds(1),
            scope_sha256: "a".repeat(64),
            // Freshness-only test: the binding is never verified here.
            scope_hmac: "0".repeat(64),
            sidecar_image_sha256: IMMUTABLE_SIDECAR_SHA256.to_owned(),
        };

        validate_approval_freshness_at(&approval, first_check)
            .expect("approval is initially fresh");
        let error =
            validate_approval_freshness_at(&approval, first_check + chrono::Duration::seconds(2))
                .expect_err("approval must expire while waiting for final authorization");
        assert!(error.to_string().contains("expired"), "{error}");
    }

    #[derive(Default)]
    struct RecordingRuntime {
        calls: Mutex<Vec<(Vec<String>, ResourceLimits, SandboxOptions)>>,
        response: Mutex<Option<ResponseEnvelope>>,
        output_artifacts: Vec<(String, Vec<u8>)>,
        exit_code: i32,
        /// Simulators the service asked the runtime to run beside a command.
        peers: Mutex<Vec<BusPeer>>,
        /// How those simulators ended.
        peer_report: BusPeerReport,
        /// When set, `image_present` reports the sidecar image as absent, so the
        /// automotive guard fails fast before any sandbox run.
        image_missing: bool,
    }

    impl RecordingRuntime {
        fn with_response(response: &ResponseEnvelope) -> Self {
            Self {
                response: Mutex::new(Some(response.clone())),
                ..Self::default()
            }
        }

        /// A runtime that reports the sidecar image as not built.
        fn with_missing_image() -> Self {
            Self {
                image_missing: true,
                ..Self::default()
            }
        }

        fn with_response_and_output(
            response: &ResponseEnvelope,
            artifact: &ArtifactRef,
            bytes: &[u8],
        ) -> Self {
            Self {
                response: Mutex::new(Some(response.clone())),
                output_artifacts: vec![(artifact.artifact_id.clone(), bytes.to_vec())],
                ..Self::default()
            }
        }

        fn with_response_and_exit(response: &ResponseEnvelope, exit_code: i32) -> Self {
            Self {
                response: Mutex::new(Some(response.clone())),
                exit_code,
                ..Self::default()
            }
        }

        fn calls(&self) -> Vec<(Vec<String>, ResourceLimits, SandboxOptions)> {
            self.calls.lock().unwrap().clone()
        }
    }

    /// A pool that answers with fixed content and records the request it was
    /// handed, so a test can assert what the model was actually asked for.
    ///
    /// Recording is not optional decoration. Without it nothing observes
    /// `automotive_report_system_prompt` or `automotive_report_user_prompt`, and
    /// both can be hardcoded to English with the whole suite green -- which asks
    /// the model in English while validating against Chinese headings, discards
    /// every interpretation and reports a silent `Fallback`.
    struct ReportPool {
        content: String,
        captured: Mutex<Vec<hf_core::types::Message>>,
        routes: Mutex<Vec<RouteRequest>>,
    }

    impl ReportPool {
        fn new(content: impl Into<String>) -> Self {
            Self {
                content: content.into(),
                captured: Mutex::new(Vec::new()),
                routes: Mutex::new(Vec::new()),
            }
        }

        /// The recorded content for one role, or `None` when the pool was never
        /// called -- so a silent fallback cannot masquerade as a pass.
        fn message(&self, role: hf_core::types::Role) -> Option<String> {
            self.captured
                .lock()
                .unwrap()
                .iter()
                .find(|message| message.role == role)
                .map(|message| message.content.clone())
        }
    }

    #[async_trait]
    impl ProviderPool for ReportPool {
        async fn chat_completion(
            &self,
            request: &ChatRequest,
            route: &RouteRequest,
        ) -> Result<ChatResponse, ProviderError> {
            self.captured.lock().unwrap().clone_from(&request.messages);
            self.routes.lock().unwrap().push(route.clone());
            Ok(ChatResponse {
                id: "automotive-report-test".to_owned(),
                model: "grounded-test-model".to_owned(),
                content: Some(self.content.clone()),
                reasoning_content: None,
                tool_calls: Vec::new(),
                usage: TokenUsage::default(),
                finish_reason: FinishReason::Stop,
                raw_request: None,
                raw_response: None,
                provider_id: None,
                generated_images: Vec::new(),
            })
        }

        async fn chat_completion_stream(
            &self,
            _request: &ChatRequest,
            _route: &RouteRequest,
        ) -> Result<ChatStreamResponse, ProviderError> {
            Err(ProviderError::Other {
                message: "streaming is not used for automotive reports".to_owned(),
            })
        }

        fn report_error(&self, _provider_id: &ProviderId, _error: &ProviderError) {}

        async fn provider_statuses(&self) -> Vec<ProviderStatus> {
            Vec::new()
        }

        async fn freeze(&self, _provider_id: &ProviderId, _reason: String) {}

        async fn thaw(&self, _provider_id: &ProviderId) -> Result<(), ProviderError> {
            Ok(())
        }
    }

    #[async_trait]
    impl RuntimeAdapter for RecordingRuntime {
        async fn image_present(&self, _image: &str) -> bool {
            !self.image_missing
        }

        async fn resolve_image_reference(
            &self,
            _image: &str,
        ) -> Result<Option<ImmutableImageReference>, ClassifiedError> {
            if self.image_missing {
                return Ok(None);
            }
            ImmutableImageReference::from_sha256_id(IMMUTABLE_SIDECAR_IMAGE).map(Some)
        }

        async fn run_command(
            &self,
            _cmd: &[String],
            _cwd: &Path,
            _limits: &ResourceLimits,
        ) -> Result<CommandResult, ClassifiedError> {
            panic!("automotive operations must use an explicit sandbox profile")
        }

        async fn run_command_opts(
            &self,
            cmd: &[String],
            cwd: &Path,
            limits: &ResourceLimits,
            options: &SandboxOptions,
        ) -> Result<CommandResult, ClassifiedError> {
            self.calls
                .lock()
                .unwrap()
                .push((cmd.to_vec(), limits.clone(), options.clone()));
            for (artifact_id, bytes) in &self.output_artifacts {
                std::fs::write(cwd.join("output").join(artifact_id), bytes).unwrap();
            }
            let request_id = options
                .stdin
                .as_deref()
                .and_then(|input| serde_json::from_slice::<serde_json::Value>(input).ok())
                .and_then(|value| value["request_id"].as_str().map(str::to_owned));
            let stdout = self
                .response
                .lock()
                .unwrap()
                .clone()
                .map(|mut response| {
                    if let Some(request_id) = request_id {
                        response.request_id = request_id;
                    }
                    format!("{}\n", serde_json::to_string(&response).unwrap())
                })
                .unwrap_or_default();
            Ok(CommandResult {
                exit_code: self.exit_code,
                stdout,
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: CommandTermination::Completed,
            })
        }

        async fn run_command_with_bus_peer(
            &self,
            cmd: &[String],
            cwd: &Path,
            limits: &ResourceLimits,
            options: &SandboxOptions,
            peer: &BusPeer,
        ) -> Result<(CommandResult, BusPeerReport), ClassifiedError> {
            assert!(peer.directory.starts_with(cwd));
            self.peers.lock().unwrap().push(peer.clone());
            let result = self.run_command_opts(cmd, cwd, limits, options).await?;
            Ok((result, self.peer_report.clone()))
        }

        async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
            panic!("service stages automotive evidence before sandbox launch")
        }

        async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
            panic!("service validates automotive evidence after sandbox completion")
        }
    }

    async fn service(
        runtime: Arc<RecordingRuntime>,
        root: &Path,
    ) -> (ServiceContainer, Arc<Store>) {
        let store = Arc::new(Store::connect(root.join("automotive.db")).await.unwrap());
        (
            ServiceContainer::new(runtime, None).with_store(Arc::clone(&store)),
            store,
        )
    }

    fn project_fixture(root: &Path) -> (std::path::PathBuf, std::path::PathBuf) {
        let project = root.join("project");
        std::fs::create_dir_all(&project).unwrap();
        let capture = project.join("diagnostic.pcap");
        std::fs::write(&capture, b"bounded synthetic pcap fixture").unwrap();
        std::fs::write(project.join("ecu.py"), b"print('READY')").unwrap();
        (project, capture)
    }

    /// The simulator in [`project_fixture`], relative to the project.
    fn simulator_fixture() -> std::path::PathBuf {
        "ecu.py".into()
    }

    fn virtual_request(
        project: std::path::PathBuf,
        command: AutomotiveCommand,
        simulator_path: Option<std::path::PathBuf>,
    ) -> AutomotiveOperationRequest {
        AutomotiveOperationRequest {
            project_root: project,
            command,
            approval: None,
            simulator_path,
        }
    }

    fn vcan0() -> ModeConfig {
        ModeConfig::VirtualCan {
            interface: "vcan0".to_owned(),
        }
    }

    fn enabled_settings() -> AutomotiveSettings {
        AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        }
    }

    /// A plan that sends on 0x7e0 and expects a reply on 0x7e8.
    fn request_and_reply_plan() -> ReplayPlan {
        let mut plan = uds_replay_plan(AutomotiveMode::VirtualCan);
        let mut reply = plan.steps[0].clone();
        reply.sequence = 1;
        reply.action = ReplayAction::ExpectResponse;
        reply.message.payload_hex = "0462f190".to_owned();
        reply.message.fields = BTreeMap::from([("arbitration_id".to_owned(), "0x7e8".to_owned())]);
        plan.steps.push(reply);
        plan
    }

    #[tokio::test]
    async fn operations_on_an_empty_bus_are_refused_before_any_approval_or_container() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = project_fixture(temp.path());
        let runtime = Arc::new(RecordingRuntime::default());
        let (service, _) = service(Arc::clone(&runtime), temp.path()).await;
        for command in [
            AutomotiveCommand::LiveMonitor {
                mode: vcan0(),
                protocol: AutomotiveProtocol::Can,
                window_secs: None,
            },
            AutomotiveCommand::ScanUds {
                mode: vcan0(),
                protocol: AutomotiveProtocol::Uds,
                request_ids: vec![0x7e0],
                services: vec![0x3e],
            },
            AutomotiveCommand::ExecuteReplay {
                mode: vcan0(),
                plan: request_and_reply_plan(),
            },
        ] {
            let error = service
                .execute_automotive_with_context(
                    virtual_request(project.clone(), command, None),
                    enabled_settings(),
                    &temp.path().join("workspace"),
                    temp.path(),
                )
                .await
                .unwrap_err();
            assert!(error.to_string().contains("starts empty"), "{error}");
        }
        assert!(runtime.calls().is_empty());
    }

    #[test]
    fn the_approval_names_the_simulator_program() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = project_fixture(temp.path());
        let request = virtual_request(
            project,
            AutomotiveCommand::ExecuteReplay {
                mode: vcan0(),
                plan: request_and_reply_plan(),
            },
            Some(simulator_fixture()),
        );
        let prepared = preflight(request, &enabled_settings(), None).unwrap();
        let label = action_for(&prepared, &enabled_settings(), "image").label();
        let digest = sha256_bytes(b"print('READY')");
        assert!(label.contains(&digest), "{label}");
    }

    #[test]
    fn a_virtual_replay_may_receive_on_an_id_it_never_sends_on() {
        let settings = enabled_settings();
        let command = AutomotiveCommand::ExecuteReplay {
            mode: vcan0(),
            plan: request_and_reply_plan(),
        };
        let limits = command_limits(&command, &settings).unwrap();
        let config: serde_json::Value = serde_json::from_str(
            &build_execution_config(&command, None, &settings, &limits, "image")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            config["arbitration_id_allowlist"],
            serde_json::json!([0x7e0, 0x7e8])
        );
        // Receiving adds no service: only what is sent is listed.
        assert_eq!(config["service_allowlist"], serde_json::json!([0x22]));
    }

    #[test]
    fn a_physical_replay_still_allows_only_the_approved_ids() {
        let mut settings = enabled_settings();
        enable_physical_bench(&mut settings);
        let approved = settings.physical_bench.arbitration_ids.clone();
        let mut plan = request_and_reply_plan();
        plan.mode = AutomotiveMode::PhysicalBench;
        let command = AutomotiveCommand::ExecuteReplay {
            mode: ModeConfig::PhysicalBench {
                interface: "can0".to_owned(),
                approval_id: "a".to_owned(),
            },
            plan,
        };
        let limits = command_limits(&command, &settings).unwrap();
        let config: serde_json::Value = serde_json::from_str(
            &build_execution_config(&command, None, &settings, &limits, "image")
                .unwrap()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            config["arbitration_id_allowlist"],
            serde_json::json!(approved)
        );
    }

    #[test]
    fn a_monitor_window_ends_before_the_sandbox_deadline() {
        let settings = enabled_settings();
        let monitor = |window_secs| AutomotiveCommand::LiveMonitor {
            mode: vcan0(),
            protocol: AutomotiveProtocol::Can,
            window_secs,
        };
        let deadline = settings.limits.max_duration_secs;
        let window = |secs| command_limits(&monitor(secs), &settings).map(|l| l.max_duration_ms);
        assert_eq!(window(None).unwrap(), DEFAULT_MONITOR_WINDOW_SECS * 1000);
        assert_eq!(window(Some(3)).unwrap(), 3000);
        assert!(window(Some(deadline - MONITOR_DEADLINE_MARGIN_SECS)).is_ok());
        assert!(window(Some(deadline)).is_err());
        assert!(window(Some(0)).is_err());
    }

    #[tokio::test]
    async fn a_failed_operation_says_that_its_simulator_ended() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = project_fixture(temp.path());
        let response = ResponseEnvelope::failure(
            "request-placeholder",
            hf_automotive::AutomotiveError {
                code: hf_automotive::AutomotiveErrorCode::AdapterFailure,
                message: "CAN frame receive deadline expired".to_owned(),
                field: None,
                retryable: true,
                details: BTreeMap::new(),
            },
            None,
        );
        let runtime = Arc::new(RecordingRuntime {
            peer_report: BusPeerReport {
                exit_code: Some(139),
                output: "READY".to_owned(),
            },
            ..RecordingRuntime::with_response_and_exit(&response, 1)
        });
        let (service, _) = service(Arc::clone(&runtime), temp.path()).await;
        let error = service
            .execute_automotive_with_context(
                virtual_request(
                    project,
                    AutomotiveCommand::ExecuteReplay {
                        mode: vcan0(),
                        plan: request_and_reply_plan(),
                    },
                    Some(simulator_fixture()),
                ),
                enabled_settings(),
                &temp.path().join("workspace"),
                temp.path(),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("deadline expired"), "{error}");
        assert!(error.contains("exit code 139"), "{error}");
        assert_eq!(runtime.peers.lock().unwrap().len(), 1);
    }

    fn transcript_fixture() -> (Sha256Digest, ArtifactRef, Vec<u8>) {
        let bytes = b"canonical automotive transcript".to_vec();
        let digest = Sha256Digest::parse(sha256_bytes(&bytes)).unwrap();
        let artifact = ArtifactRef {
            artifact_id: "canonical-transcript.json".to_owned(),
            sha256: digest.as_str().to_owned(),
            media_type: "application/vnd.oxfuzz.automotive-transcript+json".to_owned(),
            size_bytes: u64::try_from(bytes.len()).unwrap(),
        };
        (digest, artifact, bytes)
    }

    async fn completed_analysis_with_state(
        root: &Path,
    ) -> (
        ServiceContainer,
        Arc<Store>,
        std::path::PathBuf,
        std::path::PathBuf,
        Uuid,
        StateSignature,
    ) {
        let (project, capture) = project_fixture(root);
        let workspace = root.join("workspace");
        let (transcript, transcript_artifact, transcript_bytes) = transcript_fixture();
        let state = StateSignature::from_observations(
            AutomotiveProtocol::Uds,
            BTreeMap::from([("session".to_owned(), "extended".to_owned())]),
        )
        .unwrap();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::CaptureAnalysis(CaptureAnalysisResult {
                protocol: AutomotiveProtocol::Uds,
                event_count: 1,
                transcript: transcript_artifact.clone(),
                transcript_hash: transcript.clone(),
                state_signatures: vec![state.clone()],
            }),
            Some(transcript),
        );
        let runtime = Arc::new(RecordingRuntime::with_response_and_output(
            &response,
            &transcript_artifact,
            &transcript_bytes,
        ));
        let (service, store) = service(runtime, root).await;
        let outcome = service
            .execute_automotive_with_context(
                AutomotiveOperationRequest {
                    project_root: project.clone(),
                    command: AutomotiveCommand::AnalyzeCapture {
                        protocol: AutomotiveProtocol::Uds,
                        capture_path: capture,
                    },
                    approval: None,
                    simulator_path: None,
                },
                AutomotiveSettings {
                    enabled: true,
                    ..AutomotiveSettings::default()
                },
                &workspace,
                root,
            )
            .await
            .unwrap();
        (
            service,
            store,
            project,
            workspace,
            outcome.operation_id,
            state,
        )
    }

    fn uds_replay_plan(mode: AutomotiveMode) -> ReplayPlan {
        ReplayPlan {
            protocol: AutomotiveProtocol::Uds,
            mode,
            deterministic_seed: 7,
            steps: vec![ReplayStep {
                sequence: 0,
                delay_micros: 0,
                action: ReplayAction::Send,
                message: ProtocolMessage {
                    protocol: AutomotiveProtocol::Uds,
                    payload_hex: "221234".to_owned(),
                    fields: BTreeMap::from([
                        ("arbitration_id".to_owned(), "0x7e0".to_owned()),
                        ("service".to_owned(), "0x22".to_owned()),
                    ]),
                },
            }],
        }
    }

    fn enable_physical_bench(settings: &mut AutomotiveSettings) {
        settings.allowed_modes.push("physical_bench".to_owned());
        settings.limits.max_packets = 1_000;
        settings.physical_bench.enabled = true;
        settings.physical_bench.interfaces = vec!["can0".to_owned()];
        settings.physical_bench.arbitration_ids = vec![0x7e0];
        settings.physical_bench.uds_services = vec![0x22];
    }

    #[tokio::test]
    async fn campaign_report_is_composed_from_retained_service_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let (service, store, project, _, operation_id, _) =
            completed_analysis_with_state(temp.path()).await;
        let failed_id = Uuid::new_v4();
        let started_at = Utc::now();
        store
            .insert_automotive_operation(&hf_storage::AutomotiveOperationRecord {
                id: failed_id,
                project_root: std::fs::canonicalize(&project)
                    .unwrap()
                    .display()
                    .to_string(),
                operation: "execute_replay".to_owned(),
                mode: "virtual_can".to_owned(),
                protocol: Some("uds".to_owned()),
                status: hf_storage::AutomotiveOperationStatus::Running,
                started_at,
                ended_at: None,
                request_hash: "12".repeat(32),
                transcript_hash: None,
                artifact_dir: format!("project/.service/automotive/{failed_id}"),
                approval_json: None,
                result_json: None,
                error: None,
            })
            .await
            .unwrap();
        store
            .complete_automotive_operation(
                failed_id,
                hf_storage::AutomotiveOperationStatus::Failed,
                started_at,
                None,
                None,
                Some("virtual replay transcript failed validation"),
            )
            .await
            .unwrap();

        let report = service
            .generate_automotive_report_with_settings(
                &project,
                false,
                &AutomotiveSettings {
                    enabled: true,
                    ..AutomotiveSettings::default()
                },
                crate::report::ReportLanguage::En,
            )
            .await
            .unwrap();

        assert_eq!(report.ai_status, AutomotiveReportAiStatus::NotRequested);
        assert_eq!(report.operation_count, 2);
        assert_eq!(report.failed_operation_count, 1);
        assert_eq!(report.unique_state_count, 1);
        assert!(report.markdown.contains(&format!("[OP:{operation_id}]")));
        assert!(report.markdown.contains(&format!("[OP:{failed_id}]")));
        assert!(report
            .markdown
            .contains("virtual replay transcript failed validation"));
        assert!(!report.markdown.contains(&project.display().to_string()));
    }

    #[tokio::test]
    async fn campaign_report_appends_only_grounded_ai_interpretation() {
        let temp = tempfile::tempdir().unwrap();
        let (service, _, project, _, operation_id, _) =
            completed_analysis_with_state(temp.path()).await;
        let interpretation = format!(
            "### Evidence-backed interpretation\nThe offline analysis retained validated state evidence \
             [OP:{operation_id}].\n\n### Hypotheses\nNo hypothesis is asserted.\n\n### Missing \
             evidence\nNo virtual replay is retained.\n\n### Recommended next actions\nReview the \
             captured states before deterministic mutation [OP:{operation_id}]."
        );
        let pool = Arc::new(ReportPool::new(interpretation));
        let service = service.with_provider_pool(Arc::clone(&pool) as Arc<dyn ProviderPool>);

        let report = service
            .generate_automotive_report_with_settings(
                &project,
                true,
                &AutomotiveSettings {
                    enabled: true,
                    ..AutomotiveSettings::default()
                },
                crate::report::ReportLanguage::En,
            )
            .await
            .unwrap();

        assert_eq!(report.ai_status, AutomotiveReportAiStatus::Applied);
        assert_eq!(report.ai_model.as_deref(), Some("grounded-test-model"));
        assert!(report.markdown.contains("## AI-Assisted Interpretation"));
        assert!(report
            .markdown
            .contains("Retained evidence and service validation"));
        // The `security` tag the report prefers is one the setup wizard never
        // writes; requiring it would leave every deployment on the fallback.
        let routes = pool.routes.lock().unwrap();
        assert!(
            routes.iter().all(|route| route.required_tags.is_empty()),
            "the report route prefers tags, it does not require them: {routes:?}"
        );
    }

    #[tokio::test]
    async fn campaign_report_falls_back_when_ai_invents_evidence() {
        let temp = tempfile::tempdir().unwrap();
        let (service, _, project, _, _, _) = completed_analysis_with_state(temp.path()).await;
        let service = service.with_provider_pool(Arc::new(ReportPool::new(
            "### Evidence-backed interpretation\nInvented evidence \
             [OP:00000000-0000-0000-0000-000000000001].\n\n### Hypotheses\nNone.\n\n\
             ### Missing evidence\nNone.\n\n### Recommended next actions\nNone.",
        )));

        let report = service
            .generate_automotive_report_with_settings(
                &project,
                true,
                &AutomotiveSettings {
                    enabled: true,
                    ..AutomotiveSettings::default()
                },
                crate::report::ReportLanguage::En,
            )
            .await
            .unwrap();

        assert_eq!(report.ai_status, AutomotiveReportAiStatus::Fallback);
        assert_eq!(report.ai_model, None);
        assert!(!report.markdown.contains("## AI-Assisted Interpretation"));
        assert!(report.markdown.contains("## Evidence Manifest"));
    }

    #[tokio::test]
    async fn the_requested_language_reaches_the_deterministic_renderer() {
        // The whole point of the branch: a caller can now choose. Asserted on
        // the document's own title rather than on any label, so the assertion
        // fails if the parameter stops reaching `AutomotiveLabels::for_language`
        // even though the label set itself is correct.
        let temp = tempfile::tempdir().unwrap();
        let (service, _, project, _, operation_id, _) =
            completed_analysis_with_state(temp.path()).await;
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        let chinese = service
            .generate_automotive_report_with_settings(
                &project,
                false,
                &settings,
                crate::report::ReportLanguage::Zh,
            )
            .await
            .unwrap();
        assert!(
            chinese.markdown.starts_with("# 汽车协议模糊测试活动报告："),
            "the requested language must reach the renderer: {}",
            chinese.markdown
        );
        assert!(!chinese
            .markdown
            .contains("Automotive Fuzzing Campaign Report"));
        // The evidence citation is a technical token: byte-identical either way.
        assert!(chinese.markdown.contains(&format!("[OP:{operation_id}]")));

        let english = service
            .generate_automotive_report_with_settings(
                &project,
                false,
                &settings,
                crate::report::ReportLanguage::En,
            )
            .await
            .unwrap();
        assert!(
            english
                .markdown
                .starts_with("# Automotive Fuzzing Campaign Report: "),
            "the English rendering must not move: {}",
            english.markdown
        );
        assert!(english.markdown.contains(&format!("[OP:{operation_id}]")));
    }

    #[tokio::test]
    async fn a_chinese_campaign_report_accepts_and_frames_a_chinese_interpretation() {
        // One language value has to reach the prompts, the validation of what
        // comes back and the advisory notice around it. Asking for Chinese while
        // validating against English headings would discard this interpretation
        // and report `Fallback` without saying why, so the status is asserted
        // alongside the Chinese framing.
        let temp = tempfile::tempdir().unwrap();
        let (service, _, project, _, operation_id, _) =
            completed_analysis_with_state(temp.path()).await;
        let service = service.with_provider_pool(Arc::new(ReportPool::new(format!(
            "### 基于证据的解读\n离线分析保留了经过校验的状态证据 [OP:{operation_id}]。\n\n\
             ### 假设\n不作任何假设。\n\n\
             ### 缺失的证据\n未保留任何虚拟重放。\n\n\
             ### 建议的后续行动\n在进行确定性变异之前先复核已捕获的状态 [OP:{operation_id}]。"
        ))));

        let report = service
            .generate_automotive_report_with_settings(
                &project,
                true,
                &AutomotiveSettings {
                    enabled: true,
                    ..AutomotiveSettings::default()
                },
                crate::report::ReportLanguage::Zh,
            )
            .await
            .unwrap();

        assert_eq!(report.ai_status, AutomotiveReportAiStatus::Applied);
        assert_eq!(report.ai_model.as_deref(), Some("grounded-test-model"));
        assert!(
            report.markdown.contains("## AI 辅助解读"),
            "{}",
            report.markdown
        );
        assert!(
            report
                .markdown
                .contains("任何情况下均以保留的证据和服务校验为准"),
            "the advisory notice must reach the reader in the report's language: {}",
            report.markdown
        );
        assert!(!report.markdown.contains("## AI-Assisted Interpretation"));
    }

    #[tokio::test]
    async fn the_settings_resolving_entry_point_carries_the_language_through() {
        // `generate_automotive_report` resolves the operator policy and then
        // delegates. That delegation is its own call site, and every assertion
        // above is on the method it delegates to, so a hardcoded language there
        // would go unnoticed.
        let temp = tempfile::tempdir().unwrap();
        let (service, _, project, _, _, _) = completed_analysis_with_state(temp.path()).await;

        let chinese = service
            .generate_automotive_report(&project, false, crate::report::ReportLanguage::Zh)
            .await
            .unwrap();
        assert!(
            chinese.markdown.starts_with("# 汽车协议模糊测试活动报告："),
            "{}",
            chinese.markdown
        );

        let default = service
            .generate_automotive_report(&project, false, crate::report::ReportLanguage::default())
            .await
            .unwrap();
        assert!(
            default
                .markdown
                .starts_with("# Automotive Fuzzing Campaign Report: "),
            "{}",
            default.markdown
        );
    }

    /// Drive the report's provider path in `language` and return the (system,
    /// user) prompts the model was actually handed.
    async fn captured_automotive_report_prompts(
        root: &Path,
        language: crate::report::ReportLanguage,
    ) -> (String, String) {
        let (service, _, project, _, _, _) =
            completed_analysis_with_state(&root.join(format!("prompt_{language:?}"))).await;
        let pool = Arc::new(ReportPool::new("interpretation content is irrelevant here"));
        let service = service.with_provider_pool(Arc::clone(&pool) as Arc<dyn ProviderPool>);
        service
            .generate_automotive_report_with_settings(
                &project,
                true,
                &AutomotiveSettings {
                    enabled: true,
                    ..AutomotiveSettings::default()
                },
                language,
            )
            .await
            .unwrap();
        (
            pool.message(hf_core::types::Role::System)
                .expect("the provider pool must have been asked to compose the interpretation"),
            pool.message(hf_core::types::Role::User)
                .expect("the provider pool must have been asked to compose the interpretation"),
        )
    }

    #[tokio::test]
    async fn the_report_asks_the_model_for_the_requested_language() {
        // The two prompt builders are the only uses of `language` that produce
        // no visible difference in a successful report, so nothing else can see
        // them severed. Asking in English while validating against Chinese
        // headings discards every interpretation and reports a silent
        // `Fallback` -- the exact failure this work exists to prevent, reached
        // from the other side.
        let temp = tempfile::tempdir().unwrap();

        let (zh_system, zh_user) =
            captured_automotive_report_prompts(temp.path(), crate::report::ReportLanguage::Zh)
                .await;
        assert!(
            zh_system.contains("You write the interpretation in Simplified Chinese"),
            "the system prompt does not ask for Chinese: {zh_system}"
        );
        assert!(
            zh_user.contains("Write the entire interpretation in Simplified Chinese"),
            "the user prompt does not ask for Chinese: {zh_user}"
        );
        // The Chinese arm's token rule, as one contiguous phrase that exists
        // only in that block: a translated citation no longer matches the
        // retained evidence it names.
        assert!(
            zh_user.contains(
                "never translated or \
                 transliterated: the evidence citations `[OP:<uuid>]`, `[STATE:<sha256>]` and \
                 `[TRANSCRIPT:<sha256>]`"
            ),
            "the user prompt does not pin the untranslatable citations: {zh_user}"
        );
        // And the four headings requested are the Chinese ones the validator
        // will require.
        assert!(zh_user.contains("### 基于证据的解读"), "{zh_user}");

        let (en_system, en_user) =
            captured_automotive_report_prompts(temp.path(), crate::report::ReportLanguage::En)
                .await;

        // The negative half is not optional: without it a pool that hardcoded
        // `Zh` at both sites would satisfy everything above.
        assert!(
            !en_system.contains("Simplified Chinese"),
            "the English system prompt leaked a language instruction: {en_system}"
        );
        assert!(
            !en_user.contains("Simplified Chinese"),
            "the English user prompt leaked a language instruction: {en_user}"
        );
        assert!(
            !en_user.contains("transliterated"),
            "the English user prompt leaked the Chinese token rule: {en_user}"
        );
        assert!(
            en_user.contains("### Evidence-backed interpretation"),
            "{en_user}"
        );
    }

    #[tokio::test]
    async fn capture_larger_than_the_payload_limit_is_staged_and_analyzed() {
        let temp = tempfile::tempdir().unwrap();
        let (project, capture) = project_fixture(temp.path());
        // Larger than the payload limit and than one read buffer, and not
        // uniform, so a short or reordered copy changes the digest.
        let bytes: Vec<u8> = (0..=250_u8).cycle().take(3 * 1024 * 1024 + 7).collect();
        std::fs::write(&capture, &bytes).unwrap();
        let workspace = temp.path().join("workspace");
        let (transcript, transcript_artifact, transcript_bytes) = transcript_fixture();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::CaptureAnalysis(CaptureAnalysisResult {
                protocol: AutomotiveProtocol::Uds,
                event_count: 1,
                transcript: transcript_artifact.clone(),
                transcript_hash: transcript.clone(),
                state_signatures: Vec::new(),
            }),
            Some(transcript),
        );
        let runtime = Arc::new(RecordingRuntime::with_response_and_output(
            &response,
            &transcript_artifact,
            &transcript_bytes,
        ));
        let (service, _store) = service(Arc::clone(&runtime), temp.path()).await;
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        assert!(bytes.len() as u64 > settings.limits.max_payload_bytes);
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::AnalyzeCapture {
                protocol: AutomotiveProtocol::Uds,
                capture_path: capture,
            },
            approval: None,
            simulator_path: None,
        };

        service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap();

        let calls = runtime.calls();
        assert_eq!(calls.len(), 1);
        let options = &calls[0].2;
        let staged = std::fs::read(options.extra_mounts[0].host_path.join("capture.pcap")).unwrap();
        assert!(
            staged == bytes,
            "the staged capture differs from the source"
        );
        let sent: serde_json::Value =
            serde_json::from_slice(options.stdin.as_deref().unwrap()).unwrap();
        let declared = &sent["payload"]["capture"];
        assert_eq!(declared["size_bytes"], bytes.len() as u64);
        assert_eq!(declared["sha256"], sha256_bytes(&bytes));
    }

    #[tokio::test]
    async fn capture_larger_than_the_input_limit_is_refused_before_the_sandbox() {
        let temp = tempfile::tempdir().unwrap();
        let (project, capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let runtime = Arc::new(RecordingRuntime::default());
        let (service, _store) = service(Arc::clone(&runtime), temp.path()).await;
        let size = std::fs::metadata(&capture).unwrap().len();
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        settings.limits.max_input_bytes = size - 1;
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::AnalyzeCapture {
                protocol: AutomotiveProtocol::Uds,
                capture_path: capture,
            },
            approval: None,
            simulator_path: None,
        };

        let error = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap_err()
            .to_string();

        assert!(error.contains(&format!("{} bytes", size - 1)), "{error}");
        assert!(
            error.contains("automotive.limits.max_input_bytes"),
            "{error}"
        );
        assert!(runtime.calls().is_empty());
    }

    #[test]
    fn a_capture_that_changes_before_staging_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let (_project, capture) = project_fixture(temp.path());
        let original = std::fs::read(&capture).unwrap();
        let prepared = read_capture(&capture, 1024).unwrap();

        // Same size with other bytes, shorter, and longer.
        let mut altered = original.clone();
        altered[0] ^= 1;
        let longer = [original.as_slice(), b"more"].concat();
        for (name, changed) in [
            ("altered", altered.as_slice()),
            ("shorter", &original[1..]),
            ("longer", longer.as_slice()),
        ] {
            std::fs::write(&capture, changed).unwrap();
            let staging = temp.path().join(name);
            std::fs::create_dir(&staging).unwrap();
            let error = stage_input(&staging, &prepared).unwrap_err().to_string();
            assert!(error.contains("changed while it was"), "{name}: {error}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_capture_is_refused() {
        let temp = tempfile::tempdir().unwrap();
        let (project, capture) = project_fixture(temp.path());
        let link = project.join("linked.pcap");
        std::os::unix::fs::symlink(&capture, &link).unwrap();

        let error = read_capture(&link, 1024).map(|_| ()).unwrap_err();

        assert!(error.to_string().contains("regular file"), "{error}");
    }

    #[tokio::test]
    async fn disabled_policy_rejects_before_workspace_or_runtime_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let (project, capture) = project_fixture(temp.path());
        let workspace = temp.path().join("missing-workspace");
        let runtime = Arc::new(RecordingRuntime::default());
        let (service, store) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project.clone(),
            command: AutomotiveCommand::AnalyzeCapture {
                protocol: AutomotiveProtocol::Uds,
                capture_path: capture,
            },
            approval: None,
            simulator_path: None,
        };

        // Exercise the disabled path explicitly: the master switch defaults to
        // enabled now, so opt this fixture out to prove rejection happens before
        // any workspace or runtime mutation.
        let disabled = AutomotiveSettings {
            enabled: false,
            ..AutomotiveSettings::default()
        };
        let error = service
            .execute_automotive_with_context(request, disabled, &workspace, temp.path())
            .await
            .unwrap_err();

        assert!(error.to_string().contains("disabled"));
        assert!(runtime.calls().is_empty());
        assert!(!workspace.exists());
        assert!(store
            .automotive_operations(&project.display().to_string(), 10)
            .await
            .unwrap()
            .is_empty());
    }

    #[test]
    fn missing_sidecar_image_error_is_actionable() {
        let msg = super::missing_sidecar_image_error("oxfuzz/scapy-automotive:2.7.0").to_string();
        assert!(
            msg.contains("oxfuzz/scapy-automotive:2.7.0"),
            "names the image: {msg}"
        );
        assert!(
            msg.contains("build-scapy-sidecar.sh"),
            "points at the build script: {msg}"
        );
    }

    #[tokio::test]
    async fn missing_sidecar_image_fails_fast_before_running_the_operation() {
        let temp = tempfile::tempdir().unwrap();
        let (project, capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        // The runtime reports the sidecar image as absent and carries no scripted
        // response, so had the guard not fired the sandbox run would surface a
        // different parse error -- the actionable build message below is therefore
        // proof the guard failed fast before any sandbox run.
        let (service, _store) = service(
            Arc::new(RecordingRuntime::with_missing_image()),
            temp.path(),
        )
        .await;
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::AnalyzeCapture {
                protocol: AutomotiveProtocol::Uds,
                capture_path: capture,
            },
            approval: None,
            simulator_path: None,
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        // The operation must error with the actionable build message, which only
        // the pre-sandbox guard produces.
        let msg = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .expect_err("a missing sidecar image must be an error")
            .to_string();
        assert!(
            msg.contains("build-scapy-sidecar.sh"),
            "actionable message: {msg}"
        );
    }

    #[tokio::test]
    async fn missing_sidecar_image_does_not_burn_a_physical_bench_approval() {
        // The headline guarantee: the image-present probe runs BEFORE the
        // single-use physical-bench approval is claimed, so a missing sidecar
        // image fails the operation without spending the operator's one-shot
        // approval. A later attempt with the image built must still be able to
        // spend that same approval. Both attempts share one evidence store; if the
        // guard fired after the claim (or not at all), the first attempt would burn
        // the approval and the second would be rejected as already used.
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        install_test_mac_key(temp.path());
        let transcript = Sha256Digest::parse("ef".repeat(32)).unwrap();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::Replay(ReplayResult {
                protocol: AutomotiveProtocol::Uds,
                mode: AutomotiveMode::PhysicalBench,
                planned_events: 1,
                executed_events: 1,
                transcript_hash: transcript.clone(),
                state_signatures: Vec::new(),
                completed: true,
            }),
            Some(transcript),
        );
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        let plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        let limits = operation_limits(&settings).unwrap();
        let approval_id = "approval-image-guard".to_owned();
        let make_request = || {
            let approval = minted_approval(
                &settings,
                &limits,
                &plan,
                &approval_id,
                IMMUTABLE_SIDECAR_SHA256,
            );
            AutomotiveOperationRequest {
                project_root: project.clone(),
                command: AutomotiveCommand::ExecuteReplay {
                    mode: ModeConfig::PhysicalBench {
                        interface: "can0".to_owned(),
                        approval_id: approval_id.clone(),
                    },
                    plan: plan.clone(),
                },
                approval: Some(approval),
                simulator_path: None,
            }
        };

        // First attempt: the sidecar image is not built. The operation fails with
        // the actionable message before the approval can be claimed.
        let missing = Arc::new(RecordingRuntime::with_missing_image());
        let (svc_missing, _) = service(Arc::clone(&missing), temp.path()).await;
        let err = svc_missing
            .execute_automotive_with_context(
                make_request(),
                settings.clone(),
                &workspace,
                temp.path(),
            )
            .await
            .expect_err("a missing sidecar image must fail the operation");
        assert!(
            err.to_string().contains("build-scapy-sidecar.sh"),
            "actionable message: {err}"
        );

        // Second attempt against the SAME evidence store, now with the image built:
        // the approval was never spent, so this transmission is authorized and
        // fires exactly once.
        let ready = Arc::new(RecordingRuntime::with_response(&response));
        let (svc_ready, _) = service(Arc::clone(&ready), temp.path()).await;
        svc_ready
            .execute_automotive_with_context(
                make_request(),
                settings.clone(),
                &workspace,
                temp.path(),
            )
            .await
            .expect("the unspent approval authorizes the replay once the image exists");
        assert_eq!(
            ready.calls().len(),
            1,
            "the transmission fired on the still-valid approval"
        );
    }

    #[tokio::test]
    async fn offline_capture_is_staged_and_sent_over_bounded_jsonl_in_a_hardened_profile() {
        let temp = tempfile::tempdir().unwrap();
        let (project, capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let (transcript, transcript_artifact, transcript_bytes) = transcript_fixture();
        let state = StateSignature::from_observations(
            AutomotiveProtocol::Uds,
            BTreeMap::from([("session".to_owned(), "default".to_owned())]),
        )
        .unwrap();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::CaptureAnalysis(CaptureAnalysisResult {
                protocol: AutomotiveProtocol::Uds,
                event_count: 1,
                transcript: transcript_artifact.clone(),
                transcript_hash: transcript.clone(),
                state_signatures: vec![state.clone()],
            }),
            Some(transcript),
        );
        let runtime = Arc::new(RecordingRuntime::with_response_and_output(
            &response,
            &transcript_artifact,
            &transcript_bytes,
        ));
        let (service, store) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project.clone(),
            command: AutomotiveCommand::AnalyzeCapture {
                protocol: AutomotiveProtocol::Uds,
                capture_path: capture.clone(),
            },
            approval: None,
            simulator_path: None,
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        let outcome = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap();

        assert!(matches!(
            outcome.result,
            AutomotiveResult::CaptureAnalysis(_)
        ));
        let calls = runtime.calls();
        assert_eq!(calls.len(), 1);
        let (command, limits, options) = &calls[0];
        assert_eq!(command, &["python3", "-m", "oxfuzz_scapy_automotive"]);
        assert_eq!(limits.max_mem_mb, 1024);
        assert_eq!(
            limits
                .env
                .get("OXFUZZ_SCAPY_INPUT_ROOT")
                .map(String::as_str),
            Some("/work/inputs")
        );
        assert_eq!(
            limits
                .env
                .get("OXFUZZ_SCAPY_OUTPUT_ROOT")
                .map(String::as_str),
            Some("/work/output")
        );
        assert!(!limits
            .env
            .contains_key("OXFUZZ_SCAPY_EXECUTION_CONFIG_JSON"));
        assert_eq!(options.network_mode, SandboxNetworkMode::None);
        assert!(options.capabilities.is_empty());
        assert_eq!(options.image.as_deref(), Some(IMMUTABLE_SIDECAR_IMAGE));
        assert!(options.workspace_read_only);
        let input = String::from_utf8(options.stdin.clone().expect("JSONL stdin")).unwrap();
        assert!(input.ends_with('\n'));
        assert!(input.contains(r#""operation":"analyze_capture""#));
        assert!(input.contains(r#""artifact_id":"capture.pcap""#));
        assert!(!input.contains("/work/inputs"));
        assert!(!input.contains(&capture.display().to_string()));
        let record = store
            .automotive_operation(outcome.operation_id)
            .await
            .unwrap()
            .expect("durable operation");
        assert_eq!(record.status, hf_storage::AutomotiveOperationStatus::Done);
        assert!(record.transcript_hash.is_some());
        assert!(record.ended_at.is_some());
        let summaries = service
            .list_automotive_operations(&project, 10)
            .await
            .unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].state_signatures, vec![state]);
        let public_json = serde_json::to_value(&summaries[0]).unwrap();
        assert!(public_json.get("request_hash").is_none());
        assert!(public_json.get("approval_json").is_none());
        assert!(public_json.get("result_json").is_none());
        assert!(workspace.exists());
    }

    #[tokio::test]
    async fn live_monitor_virtual_can_dispatches_with_a_policy_in_a_hardened_profile() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let (transcript, transcript_artifact, transcript_bytes) = transcript_fixture();
        let state = StateSignature::from_observations(
            AutomotiveProtocol::Can,
            BTreeMap::from([("arbitration_id".to_owned(), "291".to_owned())]),
        )
        .unwrap();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::CaptureAnalysis(CaptureAnalysisResult {
                protocol: AutomotiveProtocol::Can,
                event_count: 2,
                transcript: transcript_artifact.clone(),
                transcript_hash: transcript.clone(),
                state_signatures: vec![state],
            }),
            Some(transcript),
        );
        let runtime = Arc::new(RecordingRuntime::with_response_and_output(
            &response,
            &transcript_artifact,
            &transcript_bytes,
        ));
        let (service, _store) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::LiveMonitor {
                mode: ModeConfig::VirtualCan {
                    interface: "vcan0".to_owned(),
                },
                protocol: AutomotiveProtocol::Can,
                window_secs: None,
            },
            approval: None,
            simulator_path: Some(simulator_fixture()),
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        let outcome = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap();

        assert!(matches!(
            outcome.result,
            AutomotiveResult::CaptureAnalysis(_)
        ));
        let calls = runtime.calls();
        assert_eq!(calls.len(), 1);
        let (_, limits, options) = &calls[0];
        // Virtual CAN: no network, but NetAdmin+NetRaw to bring up and read vcan.
        assert_eq!(options.network_mode, SandboxNetworkMode::None);
        assert_eq!(
            options.capabilities,
            vec![SandboxCapability::NetAdmin, SandboxCapability::NetRaw]
        );
        // The image's default user is unprivileged, and Docker's added
        // capabilities are effective only for the container's root: as uid
        // 65532 the sidecar held neither and could never create vcan0.
        assert_eq!(
            options.user,
            Some(hf_core::runtime::SandboxUser { uid: 0, gid: 0 }),
            "virtual CAN needs its two capabilities to be effective"
        );
        // A live operation carries an execution policy for a virtual interface.
        let config = limits
            .env
            .get("OXFUZZ_SCAPY_EXECUTION_CONFIG_JSON")
            .expect("execution config");
        assert!(config.contains("\"mode\":\"virtual_can\""));
        assert!(config.contains("\"physical_enabled\":false"));
        // The JSONL request dispatches the live_monitor operation.
        let stdin = String::from_utf8(options.stdin.clone().expect("JSONL stdin")).unwrap();
        assert!(stdin.contains(r#""operation":"live_monitor""#));
    }

    #[tokio::test]
    async fn live_monitor_rejects_physical_bench_for_now() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let runtime = Arc::new(RecordingRuntime::default());
        let (service, _store) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::LiveMonitor {
                mode: ModeConfig::PhysicalBench {
                    interface: "can0".to_owned(),
                    approval_id: "approval-1".to_owned(),
                },
                protocol: AutomotiveProtocol::Can,
                window_secs: None,
            },
            approval: None,
            simulator_path: None,
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        // Physical-bench live monitor must be rejected before any runtime call --
        // whether by the mode allowlist or the live-monitor policy, it never
        // reaches the sandbox.
        service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap_err();
        assert!(runtime.calls().is_empty());
    }

    #[tokio::test]
    async fn uds_scan_denies_dangerous_services_before_any_runtime_call() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let runtime = Arc::new(RecordingRuntime::default());
        let (service, _store) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::ScanUds {
                mode: ModeConfig::VirtualCan {
                    interface: "vcan0".to_owned(),
                },
                protocol: AutomotiveProtocol::Uds,
                request_ids: vec![0x7E0],
                // 0x27 SecurityAccess is a dangerous, non-read-only service.
                services: vec![0x22, 0x27],
            },
            approval: None,
            simulator_path: None,
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        let error = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("0x27"));
        assert!(runtime.calls().is_empty());
    }

    #[tokio::test]
    async fn uds_scan_virtual_can_dispatches_read_only_service_allowlist() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let (transcript, transcript_artifact, transcript_bytes) = transcript_fixture();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::UdsScan(UdsScanResult {
                mode: AutomotiveMode::VirtualCan,
                ecus: vec![UdsEcu {
                    request_id: 0x7E0,
                    response_id: 0x7E8,
                    services: vec![UdsService {
                        sid: 0x22,
                        supported: true,
                        nrc: None,
                    }],
                }],
                transcript: transcript_artifact.clone(),
                transcript_hash: transcript.clone(),
            }),
            Some(transcript),
        );
        let runtime = Arc::new(RecordingRuntime::with_response_and_output(
            &response,
            &transcript_artifact,
            &transcript_bytes,
        ));
        let (service, _store) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::ScanUds {
                mode: ModeConfig::VirtualCan {
                    interface: "vcan0".to_owned(),
                },
                protocol: AutomotiveProtocol::Uds,
                request_ids: vec![0x7E0],
                services: vec![0x3E, 0x22],
            },
            approval: None,
            simulator_path: Some(simulator_fixture()),
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        let outcome = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap();

        assert!(matches!(outcome.result, AutomotiveResult::UdsScan(_)));
        let calls = runtime.calls();
        assert_eq!(calls.len(), 1);
        let (_, limits, options) = &calls[0];
        assert_eq!(options.network_mode, SandboxNetworkMode::None);
        assert_eq!(
            options.capabilities,
            vec![SandboxCapability::NetAdmin, SandboxCapability::NetRaw]
        );
        let config = limits
            .env
            .get("OXFUZZ_SCAPY_EXECUTION_CONFIG_JSON")
            .expect("execution config");
        // The read-only services are carried (sorted) as the sidecar-enforced
        // allowlist: 0x22=34, 0x3E=62.
        assert!(config.contains("\"service_allowlist\":[34,62]"));
        let stdin = String::from_utf8(options.stdin.clone().expect("JSONL stdin")).unwrap();
        assert!(stdin.contains(r#""operation":"scan_uds""#));
    }

    #[tokio::test]
    async fn physical_bench_requires_policy_and_scoped_approval_before_staging() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let runtime = Arc::new(RecordingRuntime::default());
        let (service, _) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::ExecuteReplay {
                mode: ModeConfig::PhysicalBench {
                    interface: "can0".to_owned(),
                    approval_id: "approval-missing-evidence".to_owned(),
                },
                plan: uds_replay_plan(AutomotiveMode::PhysicalBench),
            },
            approval: None,
            simulator_path: None,
        };
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);

        let error = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap_err();

        assert!(error.to_string().contains("approval"));
        assert!(runtime.calls().is_empty());
        assert!(!workspace.exists());
    }

    #[tokio::test]
    async fn virtual_replay_uses_only_the_isolated_vcan_runtime_profile() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let transcript = Sha256Digest::parse("cd".repeat(32)).unwrap();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::Replay(ReplayResult {
                protocol: AutomotiveProtocol::Uds,
                mode: AutomotiveMode::VirtualCan,
                planned_events: 1,
                executed_events: 1,
                transcript_hash: transcript.clone(),
                state_signatures: Vec::new(),
                completed: true,
            }),
            Some(transcript),
        );
        let runtime = Arc::new(RecordingRuntime::with_response(&response));
        let (service, _) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::ExecuteReplay {
                mode: ModeConfig::VirtualCan {
                    interface: "vcan0".to_owned(),
                },
                plan: uds_replay_plan(AutomotiveMode::VirtualCan),
            },
            approval: None,
            simulator_path: None,
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap();

        let calls = runtime.calls();
        assert_eq!(calls.len(), 1);
        let (_, limits, options) = &calls[0];
        assert_eq!(options.network_mode, SandboxNetworkMode::None);
        assert_eq!(
            options.capabilities,
            vec![SandboxCapability::NetAdmin, SandboxCapability::NetRaw]
        );
        let execution = limits
            .env
            .get("OXFUZZ_SCAPY_EXECUTION_CONFIG_JSON")
            .expect("service-owned execution policy");
        assert!(execution.contains(r#""mode":"virtual_can""#));
        assert!(execution.contains(r#""interface":"vcan0""#));
        assert!(!execution.contains(r#""physical_enabled":true"#));
    }

    #[tokio::test]
    async fn approved_physical_replay_uses_exact_host_profile_and_scope() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        install_test_mac_key(temp.path());
        let transcript = Sha256Digest::parse("ef".repeat(32)).unwrap();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::Replay(ReplayResult {
                protocol: AutomotiveProtocol::Uds,
                mode: AutomotiveMode::PhysicalBench,
                planned_events: 1,
                executed_events: 1,
                transcript_hash: transcript.clone(),
                state_signatures: Vec::new(),
                completed: true,
            }),
            Some(transcript),
        );
        let runtime = Arc::new(RecordingRuntime::with_response(&response));
        let (service, _) = service(Arc::clone(&runtime), temp.path()).await;
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        let plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        let limits = operation_limits(&settings).unwrap();
        let approval_id = "approval-exact-scope".to_owned();
        let substituted_image_sha256 = "b".repeat(64);
        let substituted_approval = minted_approval(
            &settings,
            &limits,
            &plan,
            &approval_id,
            &substituted_image_sha256,
        );
        let mismatch = service
            .execute_automotive_with_context(
                AutomotiveOperationRequest {
                    project_root: project.clone(),
                    command: AutomotiveCommand::ExecuteReplay {
                        mode: ModeConfig::PhysicalBench {
                            interface: "can0".to_owned(),
                            approval_id: approval_id.clone(),
                        },
                        plan: plan.clone(),
                    },
                    approval: Some(substituted_approval),
                    simulator_path: None,
                },
                settings.clone(),
                &workspace,
                temp.path(),
            )
            .await
            .expect_err("approval for a substituted sidecar image must be rejected");
        assert!(
            mismatch.to_string().contains("image identity"),
            "{mismatch}"
        );
        assert!(
            runtime.calls().is_empty(),
            "image mismatch must fail before sandbox execution"
        );

        let approval = minted_approval(
            &settings,
            &limits,
            &plan,
            &approval_id,
            IMMUTABLE_SIDECAR_SHA256,
        );
        let request = AutomotiveOperationRequest {
            project_root: project,
            command: AutomotiveCommand::ExecuteReplay {
                mode: ModeConfig::PhysicalBench {
                    interface: "can0".to_owned(),
                    approval_id,
                },
                plan,
            },
            approval: Some(approval),
            simulator_path: None,
        };

        service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap();

        let calls = runtime.calls();
        assert_eq!(calls.len(), 1);
        let (_, limits, options) = &calls[0];
        assert_eq!(options.network_mode, SandboxNetworkMode::Host);
        assert_eq!(options.capabilities, vec![SandboxCapability::NetRaw]);
        assert_eq!(options.image.as_deref(), Some(IMMUTABLE_SIDECAR_IMAGE));
        let execution = limits
            .env
            .get("OXFUZZ_SCAPY_EXECUTION_CONFIG_JSON")
            .expect("service-owned execution policy");
        assert!(execution.contains(r#""mode":"physical_bench""#));
        assert!(execution.contains(r#""physical_enabled":true"#));
        assert!(execution.contains("approval-exact-scope"));
    }

    #[tokio::test]
    async fn physical_approval_is_single_use_and_cannot_authorize_a_second_transmission() {
        let temp = tempfile::tempdir().unwrap();
        let (project, _) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        install_test_mac_key(temp.path());
        let transcript = Sha256Digest::parse("ef".repeat(32)).unwrap();
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::Replay(ReplayResult {
                protocol: AutomotiveProtocol::Uds,
                mode: AutomotiveMode::PhysicalBench,
                planned_events: 1,
                executed_events: 1,
                transcript_hash: transcript.clone(),
                state_signatures: Vec::new(),
                completed: true,
            }),
            Some(transcript),
        );
        let runtime = Arc::new(RecordingRuntime::with_response(&response));
        let (service, _) = service(Arc::clone(&runtime), temp.path()).await;
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        let plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        let limits = operation_limits(&settings).unwrap();
        let approval_id = "approval-single-use".to_owned();
        // A helper to build a fresh request carrying the SAME approval evidence:
        // the operator scripts a second execution with the one approval.
        let make_request = || {
            let approval = minted_approval(
                &settings,
                &limits,
                &plan,
                &approval_id,
                IMMUTABLE_SIDECAR_SHA256,
            );
            AutomotiveOperationRequest {
                project_root: project.clone(),
                command: AutomotiveCommand::ExecuteReplay {
                    mode: ModeConfig::PhysicalBench {
                        interface: "can0".to_owned(),
                        approval_id: approval_id.clone(),
                    },
                    plan: plan.clone(),
                },
                approval: Some(approval),
                simulator_path: None,
            }
        };

        // First execution consumes the approval and runs the sidecar.
        service
            .execute_automotive_with_context(
                make_request(),
                settings.clone(),
                &workspace,
                temp.path(),
            )
            .await
            .expect("first physical replay is authorized");
        assert_eq!(runtime.calls().len(), 1, "the first transmission fired");

        // A second execution reusing the same approval is rejected before any
        // further bus access -- the approval is single-use.
        let err = service
            .execute_automotive_with_context(
                make_request(),
                settings.clone(),
                &workspace,
                temp.path(),
            )
            .await
            .expect_err("the reused approval must be rejected");
        assert!(
            err.to_string().contains("already been used"),
            "unexpected error: {err}"
        );
        assert_eq!(
            runtime.calls().len(),
            1,
            "no second transmission fired on the reused approval"
        );
    }

    #[test]
    fn wire_service_is_framing_aware_and_protocol_independent() {
        // ISO-TP single frame: byte 0 is the PCI (0x02 = length 2), the service is
        // byte 1 (0x11 = ECU reset), NOT the PCI byte.
        assert_eq!(wire_uds_services("0211"), BTreeSet::from([0x11]));
        // A non-single-frame first byte is itself the service.
        assert_eq!(wire_uds_services("221234"), BTreeSet::from([0x22]));
        assert_eq!(wire_uds_services("11"), BTreeSet::from([0x11]));
        // Looks like a single-frame PCI but no service byte follows.
        assert_eq!(wire_uds_services("03"), BTreeSet::new());
        // A segmented or CAN FD request cannot hide its service behind the header.
        assert!(wire_uds_services("10142ef190574241").contains(&0x2e));
        assert!(wire_uds_services("1000000010003601").contains(&0x36));
        assert!(wire_uds_services("000927010000000000000000").contains(&0x27));
    }

    #[test]
    fn a_physical_replay_expecting_a_reply_id_outside_the_policy_is_refused_before_any_approval() {
        let mut settings = enabled_settings();
        enable_physical_bench(&mut settings);
        let mut plan = request_and_reply_plan();
        plan.mode = AutomotiveMode::PhysicalBench;
        // The policy admits only 0x7e0, the id the plan sends on; the reply
        // is expected on 0x7e8, which the sidecar would refuse.
        let error = super::validate_physical_scope_policy("can0", &plan, &settings.physical_bench)
            .unwrap_err()
            .to_string();
        assert!(error.contains("arbitration id"), "{error}");

        settings.physical_bench.arbitration_ids = vec![0x7e0, 0x7e8];
        super::validate_physical_scope_policy("can0", &plan, &settings.physical_bench).unwrap();

        // An expected reply without a readable id is refused by the sidecar too.
        plan.steps[1].message.fields.clear();
        assert!(
            super::validate_physical_scope_policy("can0", &plan, &settings.physical_bench).is_err()
        );
    }

    #[test]
    fn a_dangerous_service_in_a_first_frame_is_denied_on_the_bench() {
        let mut settings = enabled_settings();
        enable_physical_bench(&mut settings);
        // Both readings allowlisted: only the denylist is left to refuse it.
        settings.physical_bench.uds_services = vec![0x10, 0x2e];
        settings.physical_bench.allow_dangerous_services = false;
        let mut plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        plan.steps[0].message.payload_hex = "10142ef190574241".to_owned();
        let limits = operation_limits(&settings).unwrap();
        let error = validate_physical_policy(
            "can0",
            "id",
            &plan,
            None,
            &settings.physical_bench,
            &limits,
            Some(IMMUTABLE_SIDECAR_SHA256),
            Some(&TEST_MAC_KEY),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("dangerous"), "{error}");
    }

    #[test]
    fn frames_a_plan_leaves_out_are_counted() {
        let plan = AutomotiveResult::ReplayPlan(request_and_reply_plan());
        let events = serde_json::json!([1, "automotive-transcript", [{}, {}, {}, {}, {}]]);
        let source = |bytes: Vec<u8>| PreparedInput {
            artifact: ArtifactRef {
                artifact_id: "transcript.json".to_owned(),
                sha256: sha256_bytes(&bytes),
                media_type: "application/json".to_owned(),
                size_bytes: 0,
            },
            content: InputContent::Bytes(bytes),
        };
        let transcript = source(serde_json::to_vec(&events).unwrap());
        assert_eq!(omitted_events(&plan, Some(&transcript)), Some(3));
        let whole = serde_json::json!([1, "automotive-transcript", [{}, {}]]);
        let whole = source(serde_json::to_vec(&whole).unwrap());
        assert_eq!(omitted_events(&plan, Some(&whole)), None);
        assert_eq!(omitted_events(&plan, None), None);
    }

    #[test]
    fn dangerous_service_is_denied_even_when_the_plan_is_labelled_non_uds() {
        // A CAN-labelled plan that frames a dangerous UDS service (ECU reset) must be
        // rejected: the denylist is protocol-label independent and ISO-TP framing aware,
        // so it cannot be evaded by mislabelling the protocol or hiding the service
        // behind the PCI byte.
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        settings.physical_bench.uds_services = vec![0x11]; // allowlisted, but...
        settings.physical_bench.allow_dangerous_services = false; // ...denylist wins
        let plan = ReplayPlan {
            protocol: AutomotiveProtocol::Can,
            mode: AutomotiveMode::PhysicalBench,
            deterministic_seed: 1,
            steps: vec![ReplayStep {
                sequence: 0,
                delay_micros: 0,
                action: ReplayAction::Send,
                message: ProtocolMessage {
                    protocol: AutomotiveProtocol::Can,
                    payload_hex: "0211".to_owned(),
                    fields: BTreeMap::from([("arbitration_id".to_owned(), "0x7e0".to_owned())]),
                },
            }],
        };
        let limits = operation_limits(&settings).unwrap();
        let err = validate_physical_policy(
            "can0",
            "id",
            &plan,
            None,
            &settings.physical_bench,
            &limits,
            Some(IMMUTABLE_SIDECAR_SHA256),
            Some(&TEST_MAC_KEY),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("dangerous"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn physical_execution_config_carries_the_full_policy_allowlists() {
        // The config the sidecar validates against and scope-hashes must be the full
        // approved policy (matching approval_scope_hash), not just the plan's own ids,
        // so a plan narrower than the policy does not diverge the two scope hashes.
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        settings.physical_bench.arbitration_ids = vec![0x7e8, 0x7e0]; // broader than the plan
        settings.physical_bench.uds_services = vec![0x3e, 0x22];
        let command = AutomotiveCommand::ExecuteReplay {
            mode: ModeConfig::PhysicalBench {
                interface: "can0".to_owned(),
                approval_id: "id".to_owned(),
            },
            plan: uds_replay_plan(AutomotiveMode::PhysicalBench), // uses only 0x7e0 / 0x22
        };
        let limits = operation_limits(&settings).unwrap();
        let cfg_json =
            build_execution_config(&command, None, &settings, &limits, IMMUTABLE_SIDECAR_SHA256)
                .unwrap()
                .unwrap();
        let cfg: serde_json::Value = serde_json::from_str(&cfg_json).unwrap();
        assert_eq!(
            cfg["arbitration_id_allowlist"],
            serde_json::json!([0x7e0, 0x7e8])
        );
        assert_eq!(cfg["service_allowlist"], serde_json::json!([0x22, 0x3e]));
    }

    #[tokio::test]
    async fn structured_sidecar_error_on_exit_one_is_retained_and_returned() {
        let temp = tempfile::tempdir().unwrap();
        let (project, capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let response = ResponseEnvelope::failure(
            "request-placeholder",
            AutomotiveError {
                code: AutomotiveErrorCode::MalformedTranscript,
                message: "capture is malformed".to_owned(),
                field: Some("capture".to_owned()),
                retryable: false,
                details: BTreeMap::new(),
            },
            None,
        );
        let runtime = Arc::new(RecordingRuntime::with_response_and_exit(&response, 1));
        let (service, store) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project.clone(),
            command: AutomotiveCommand::AnalyzeCapture {
                protocol: AutomotiveProtocol::Uds,
                capture_path: capture,
            },
            approval: None,
            simulator_path: None,
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        let error = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap_err();

        assert!(error.to_string().contains("capture is malformed"));
        assert_eq!(runtime.calls().len(), 1);
        let canonical_project = std::fs::canonicalize(&project).unwrap();
        let records = store
            .automotive_operations(&canonical_project.display().to_string(), 10)
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].status,
            hf_storage::AutomotiveOperationStatus::Failed
        );
        assert!(records[0]
            .error
            .as_deref()
            .is_some_and(|message| message.contains("capture is malformed")));
    }

    #[tokio::test]
    async fn mismatched_success_result_marks_the_reserved_operation_failed() {
        let temp = tempfile::tempdir().unwrap();
        let (project, capture) = project_fixture(temp.path());
        let workspace = temp.path().join("workspace");
        let response = ResponseEnvelope::success(
            "request-placeholder",
            AutomotiveResult::ReplayPlan(ReplayPlan {
                protocol: AutomotiveProtocol::Uds,
                mode: AutomotiveMode::VirtualCan,
                deterministic_seed: 9,
                steps: vec![ReplayStep {
                    sequence: 0,
                    delay_micros: 0,
                    action: ReplayAction::Send,
                    message: ProtocolMessage {
                        protocol: AutomotiveProtocol::Uds,
                        payload_hex: "221234".to_owned(),
                        fields: BTreeMap::new(),
                    },
                }],
            }),
            None,
        );
        let runtime = Arc::new(RecordingRuntime::with_response(&response));
        let (service, store) = service(Arc::clone(&runtime), temp.path()).await;
        let request = AutomotiveOperationRequest {
            project_root: project.clone(),
            command: AutomotiveCommand::AnalyzeCapture {
                protocol: AutomotiveProtocol::Uds,
                capture_path: capture,
            },
            approval: None,
            simulator_path: None,
        };
        let settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };

        let error = service
            .execute_automotive_with_context(request, settings, &workspace, temp.path())
            .await
            .unwrap_err();

        assert!(error.to_string().contains("does not match"));
        let canonical_project = std::fs::canonicalize(&project).unwrap();
        let records = store
            .automotive_operations(&canonical_project.display().to_string(), 10)
            .await
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].status,
            hf_storage::AutomotiveOperationStatus::Failed
        );
    }

    #[test]
    fn mutation_outputs_enforce_an_aggregate_directory_ceiling() {
        let temp = tempfile::tempdir().unwrap();
        let first = b"123456";
        let second = b"abcdef";
        std::fs::write(temp.path().join("first.bin"), first).unwrap();
        std::fs::write(temp.path().join("second.bin"), second).unwrap();
        let result = AutomotiveResult::Mutations(MutationResult {
            protocol: AutomotiveProtocol::Uds,
            generated: 2,
            transcript_hash: None,
            artifacts: vec![
                ArtifactRef {
                    artifact_id: "first.bin".to_owned(),
                    sha256: sha256_bytes(first),
                    media_type: "application/octet-stream".to_owned(),
                    size_bytes: u64::try_from(first.len()).unwrap(),
                },
                ArtifactRef {
                    artifact_id: "second.bin".to_owned(),
                    sha256: sha256_bytes(second),
                    media_type: "application/octet-stream".to_owned(),
                    size_bytes: u64::try_from(second.len()).unwrap(),
                },
            ],
        });

        let error = verify_result_artifacts(temp.path(), &result, 10).unwrap_err();

        assert!(error.to_string().contains("aggregate"));
    }

    #[test]
    fn mutation_outputs_reject_unreferenced_sidecar_files() {
        let temp = tempfile::tempdir().unwrap();
        let retained = b"retained";
        std::fs::write(temp.path().join("retained.bin"), retained).unwrap();
        std::fs::write(temp.path().join("unexpected.bin"), b"unexpected").unwrap();
        let result = AutomotiveResult::Mutations(MutationResult {
            protocol: AutomotiveProtocol::Uds,
            generated: 1,
            transcript_hash: None,
            artifacts: vec![ArtifactRef {
                artifact_id: "retained.bin".to_owned(),
                sha256: sha256_bytes(retained),
                media_type: "application/octet-stream".to_owned(),
                size_bytes: u64::try_from(retained.len()).unwrap(),
            }],
        });

        let error = verify_result_artifacts(temp.path(), &result, 1024).unwrap_err();

        assert!(error.to_string().contains("unreferenced"));
    }

    #[test]
    fn mutation_outputs_verify_declared_artifact_sizes() {
        let temp = tempfile::tempdir().unwrap();
        let retained = b"retained";
        std::fs::write(temp.path().join("retained.bin"), retained).unwrap();
        let result = AutomotiveResult::Mutations(MutationResult {
            protocol: AutomotiveProtocol::Uds,
            generated: 1,
            transcript_hash: None,
            artifacts: vec![ArtifactRef {
                artifact_id: "retained.bin".to_owned(),
                sha256: sha256_bytes(retained),
                media_type: "application/octet-stream".to_owned(),
                size_bytes: u64::try_from(retained.len() + 1).unwrap(),
            }],
        });

        let error = verify_result_artifacts(temp.path(), &result, 1024).unwrap_err();

        assert!(error.to_string().contains("declared size"));
    }

    #[test]
    fn capture_transcript_output_is_part_of_result_artifact_verification() {
        let temp = tempfile::tempdir().unwrap();
        let transcript_bytes = b"canonical automotive transcript";
        let digest = Sha256Digest::parse(sha256_bytes(transcript_bytes)).unwrap();
        let transcript = ArtifactRef {
            artifact_id: "canonical-transcript.json".to_owned(),
            sha256: digest.as_str().to_owned(),
            media_type: "application/vnd.oxfuzz.automotive-transcript+json".to_owned(),
            size_bytes: u64::try_from(transcript_bytes.len()).unwrap(),
        };
        std::fs::write(temp.path().join(&transcript.artifact_id), transcript_bytes).unwrap();
        let result = AutomotiveResult::CaptureAnalysis(CaptureAnalysisResult {
            protocol: AutomotiveProtocol::Uds,
            event_count: 1,
            transcript,
            transcript_hash: digest,
            state_signatures: Vec::new(),
        });

        verify_result_artifacts(temp.path(), &result, 1024).unwrap();
    }

    #[test]
    fn physical_approval_scope_is_stable_across_allowlist_order() {
        let mut settings = AutomotiveSettings::default();
        settings.physical_bench.arbitration_ids = vec![0x7e8, 0x7e0];
        settings.physical_bench.uds_services = vec![0x3e, 0x22];
        let limits = operation_limits(&settings).unwrap();
        let plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        let first = approval_scope_hash(
            "can0",
            &plan,
            &settings.physical_bench,
            &limits,
            IMMUTABLE_SIDECAR_SHA256,
        )
        .unwrap();
        settings.physical_bench.arbitration_ids.reverse();
        settings.physical_bench.uds_services.reverse();

        let second = approval_scope_hash(
            "can0",
            &plan,
            &settings.physical_bench,
            &limits,
            IMMUTABLE_SIDECAR_SHA256,
        )
        .unwrap();

        assert_eq!(first, second);

        let substituted_image = approval_scope_hash(
            "can0",
            &plan,
            &settings.physical_bench,
            &limits,
            "b".repeat(64).as_str(),
        )
        .unwrap();
        assert_ne!(first, substituted_image);
    }

    #[test]
    fn physical_approval_scope_matches_the_python_sidecar_fixture() {
        let mut settings = AutomotiveSettings::default();
        settings.physical_bench.arbitration_ids = vec![2016, 2024];
        settings.physical_bench.uds_services = vec![0x10, 0x22];
        let plan = ReplayPlan {
            protocol: AutomotiveProtocol::Uds,
            mode: AutomotiveMode::PhysicalBench,
            deterministic_seed: 5,
            steps: vec![
                ReplayStep {
                    sequence: 0,
                    delay_micros: 0,
                    action: ReplayAction::Send,
                    message: ProtocolMessage {
                        protocol: AutomotiveProtocol::Uds,
                        payload_hex: "221234".to_owned(),
                        fields: BTreeMap::from([("arbitration_id".to_owned(), "2016".to_owned())]),
                    },
                },
                ReplayStep {
                    sequence: 1,
                    delay_micros: 200,
                    action: ReplayAction::ExpectResponse,
                    message: ProtocolMessage {
                        protocol: AutomotiveProtocol::Uds,
                        payload_hex: "621234".to_owned(),
                        fields: BTreeMap::from([("arbitration_id".to_owned(), "2024".to_owned())]),
                    },
                },
            ],
        };
        let limits = OperationLimits {
            max_events: 20,
            max_payload_bytes: 4096,
            max_duration_ms: 10_000,
            max_rate_per_second: 20,
        };

        let digest = approval_scope_hash(
            "can0",
            &plan,
            &settings.physical_bench,
            &limits,
            IMMUTABLE_SIDECAR_SHA256,
        )
        .unwrap();

        assert_eq!(
            digest,
            "3bdff1e65d5f82ca3d332dd56fbbd322d8a51e89ccb24cbdb10bf2001534c82d"
        );
    }

    #[tokio::test]
    async fn retained_operations_name_the_artifacts_promotion_accepts() {
        // A caller promoting from history holds only an operation summary. It
        // must be able to name a valid artifact from that summary alone --
        // otherwise the promotion API exists but nothing can call it.
        let temp = tempfile::tempdir().unwrap();
        let (service, _store, project, _workspace, operation_id, _state) =
            completed_analysis_with_state(temp.path()).await;

        let operations = service
            .list_automotive_operations(&project, 10)
            .await
            .unwrap();
        let summary = operations
            .iter()
            .find(|operation| operation.id == operation_id)
            .expect("the executed operation is retained");

        assert!(
            summary
                .promotable_artifacts
                .contains(&AutomotiveStateArtifactSource::Input {
                    artifact_id: "capture.pcap".to_owned(),
                }),
            "the staged capture must be offered: {:?}",
            summary.promotable_artifacts
        );
        assert!(
            summary
                .promotable_artifacts
                .contains(&AutomotiveStateArtifactSource::Output {
                    artifact_id: "canonical-transcript.json".to_owned(),
                }),
            "the retained transcript must be offered: {:?}",
            summary.promotable_artifacts
        );
    }

    #[tokio::test]
    async fn state_promotion_is_refused_when_the_policy_denies_a_corpus_operation() {
        // Promotion copies an artifact into the project's retained corpus and
        // persists a row, so it is a corpus filesystem operation and passes the
        // same guardrail every other one does. The denial is asserted through
        // the executor that actually performs the copy, not a wrapper a direct
        // caller could bypass (Engineering Protocol 2.19).
        use hf_guardrails::{DenyAll, GuardrailPolicy, Guardrails, RiskTier};

        let temp = tempfile::tempdir().unwrap();
        let (service, store, project, workspace, operation_id, state) =
            completed_analysis_with_state(temp.path()).await;
        let denied = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
            .with_store(Arc::clone(&store))
            .with_guardrails(Guardrails::new(
                GuardrailPolicy {
                    auto_allow_max: RiskTier::Low,
                    deny_at: Some(RiskTier::Low),
                },
                Arc::new(DenyAll),
            ));

        let error = denied
            .promote_automotive_state_artifact_with_context(
                AutomotiveStatePromotionRequest {
                    project_root: project.clone(),
                    source_operation_id: operation_id,
                    state_signature: state,
                    artifact: AutomotiveStateArtifactSource::Input {
                        artifact_id: "capture.pcap".to_owned(),
                    },
                },
                &workspace,
            )
            .await
            .expect_err("a denied corpus operation must not promote");
        assert!(
            matches!(
                error,
                ClassifiedError::Validation(_) | ClassifiedError::Internal(_)
            ),
            "unexpected error kind: {error:?}"
        );
        assert!(
            service
                .list_automotive_state_corpus(&project, 20)
                .await
                .unwrap()
                .is_empty(),
            "a denied promotion must persist nothing"
        );
    }

    #[tokio::test]
    async fn state_artifact_promotion_is_verified_idempotent_and_listed() {
        let temp = tempfile::tempdir().unwrap();
        let (service, store, project, workspace, operation_id, state) =
            completed_analysis_with_state(temp.path()).await;
        let request = AutomotiveStatePromotionRequest {
            project_root: project.clone(),
            source_operation_id: operation_id,
            state_signature: state.clone(),
            artifact: AutomotiveStateArtifactSource::Input {
                artifact_id: "capture.pcap".to_owned(),
            },
        };

        let first = service
            .promote_automotive_state_artifact_with_context(request.clone(), &workspace)
            .await
            .unwrap();
        let second = service
            .promote_automotive_state_artifact_with_context(request, &workspace)
            .await
            .unwrap();
        let output = service
            .promote_automotive_state_artifact_with_context(
                AutomotiveStatePromotionRequest {
                    project_root: project.clone(),
                    source_operation_id: operation_id,
                    state_signature: state.clone(),
                    artifact: AutomotiveStateArtifactSource::Output {
                        artifact_id: "canonical-transcript.json".to_owned(),
                    },
                },
                &workspace,
            )
            .await
            .unwrap();

        assert_eq!(first, second);
        assert_ne!(first.artifact_sha256, output.artifact_sha256);
        assert_eq!(first.protocol, AutomotiveProtocol::Uds);
        assert_eq!(first.state_digest, state.digest.as_str());
        assert_eq!(first.source_operation_id, operation_id);
        assert!(!Path::new(&first.artifact_path).is_absolute());
        let retained = workspace.join(&first.artifact_path);
        assert_eq!(
            std::fs::read(retained).unwrap(),
            b"bounded synthetic pcap fixture"
        );
        assert_eq!(
            std::fs::read(workspace.join(&output.artifact_path)).unwrap(),
            b"canonical automotive transcript"
        );
        let listed = service
            .list_automotive_state_corpus(&project, 20)
            .await
            .unwrap();
        assert_eq!(listed.len(), 2);
        assert!(listed.contains(&first));
        assert!(listed.contains(&output));
        assert_eq!(
            store
                .automotive_state_corpus(
                    &std::fs::canonicalize(project)
                        .unwrap()
                        .display()
                        .to_string(),
                    20
                )
                .await
                .unwrap()
                .len(),
            2
        );
        let public = serde_json::to_value(first).unwrap();
        assert!(public.get("state_signature").is_none());
        assert!(public.get("observations").is_none());
        assert!(public["artifact_path"]
            .as_str()
            .is_some_and(|path| !path.starts_with('/')));
    }

    #[tokio::test]
    async fn state_artifact_promotion_rejects_unobserved_state_and_unsafe_source() {
        let temp = tempfile::tempdir().unwrap();
        let (service, store, project, workspace, operation_id, state) =
            completed_analysis_with_state(temp.path()).await;
        let unknown_state = StateSignature::from_observations(
            AutomotiveProtocol::Uds,
            BTreeMap::from([("session".to_owned(), "programming".to_owned())]),
        )
        .unwrap();
        let error = service
            .promote_automotive_state_artifact_with_context(
                AutomotiveStatePromotionRequest {
                    project_root: project.clone(),
                    source_operation_id: operation_id,
                    state_signature: unknown_state,
                    artifact: AutomotiveStateArtifactSource::Input {
                        artifact_id: "capture.pcap".to_owned(),
                    },
                },
                &workspace,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("state signature"));

        let error = service
            .promote_automotive_state_artifact_with_context(
                AutomotiveStatePromotionRequest {
                    project_root: project.clone(),
                    source_operation_id: operation_id,
                    state_signature: state,
                    artifact: AutomotiveStateArtifactSource::Input {
                        artifact_id: "../capture.pcap".to_owned(),
                    },
                },
                &workspace,
            )
            .await
            .unwrap_err();
        assert!(error.to_string().contains("artifact identifier"));
        assert!(store
            .automotive_state_corpus(
                &std::fs::canonicalize(project)
                    .unwrap()
                    .display()
                    .to_string(),
                20
            )
            .await
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn state_artifact_promotion_rejects_non_regular_operation_artifacts() {
        let temp = tempfile::tempdir().unwrap();
        let (service, _store, project, workspace, operation_id, state) =
            completed_analysis_with_state(temp.path()).await;
        let operation = service
            .automotive_operation(operation_id)
            .await
            .unwrap()
            .unwrap();
        let source = workspace
            .join(operation.artifact_dir)
            .join("inputs")
            .join("capture.pcap");
        std::fs::remove_file(&source).unwrap();
        std::fs::create_dir(&source).unwrap();

        let error = service
            .promote_automotive_state_artifact_with_context(
                AutomotiveStatePromotionRequest {
                    project_root: project,
                    source_operation_id: operation_id,
                    state_signature: state,
                    artifact: AutomotiveStateArtifactSource::Input {
                        artifact_id: "capture.pcap".to_owned(),
                    },
                },
                &workspace,
            )
            .await
            .unwrap_err();

        assert!(error.to_string().contains("regular file"));
    }

    #[tokio::test]
    async fn state_artifact_promotion_rejects_input_changed_after_completion() {
        let temp = tempfile::tempdir().unwrap();
        let (service, _store, project, workspace, operation_id, state) =
            completed_analysis_with_state(temp.path()).await;
        let operation = service
            .automotive_operation(operation_id)
            .await
            .unwrap()
            .unwrap();
        let source = workspace
            .join(operation.artifact_dir)
            .join("inputs")
            .join("capture.pcap");
        std::fs::write(&source, b"tampered capture after completion").unwrap();

        let error = service
            .promote_automotive_state_artifact_with_context(
                AutomotiveStatePromotionRequest {
                    project_root: project,
                    source_operation_id: operation_id,
                    state_signature: state,
                    artifact: AutomotiveStateArtifactSource::Input {
                        artifact_id: "capture.pcap".to_owned(),
                    },
                },
                &workspace,
            )
            .await
            .unwrap_err();

        assert!(error.to_string().contains("digest and size"));
    }

    #[tokio::test]
    async fn state_artifact_promotion_rejects_request_evidence_changed_after_completion() {
        let temp = tempfile::tempdir().unwrap();
        let (service, _store, project, workspace, operation_id, state) =
            completed_analysis_with_state(temp.path()).await;
        let operation = service
            .automotive_operation(operation_id)
            .await
            .unwrap()
            .unwrap();
        let request_evidence = workspace
            .join(&operation.artifact_dir)
            .join(REQUEST_EVIDENCE_FILE);
        let mut bytes = std::fs::read(&request_evidence).unwrap();
        bytes.push(b' ');
        std::fs::write(&request_evidence, bytes).unwrap();

        let error = service
            .promote_automotive_state_artifact_with_context(
                AutomotiveStatePromotionRequest {
                    project_root: project,
                    source_operation_id: operation_id,
                    state_signature: state,
                    artifact: AutomotiveStateArtifactSource::Input {
                        artifact_id: "capture.pcap".to_owned(),
                    },
                },
                &workspace,
            )
            .await
            .unwrap_err();

        assert!(error.to_string().contains("retained hash"));
    }

    #[test]
    fn client_recomputed_plain_scope_hash_is_rejected_without_the_keyed_binding() {
        // VULN-010: before the keyed binding, a caller who knew the inputs
        // could recompute the unkeyed scope hash and pass verification. The
        // plain hash still matches here -- only `scope_hmac` is wrong.
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        let plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        let limits = operation_limits(&settings).unwrap();
        let mut approval = minted_approval(
            &settings,
            &limits,
            &plan,
            "approval-forged",
            IMMUTABLE_SIDECAR_SHA256,
        );
        approval.scope_hmac = "0".repeat(64);
        let error = validate_physical_policy(
            "can0",
            "approval-forged",
            &plan,
            Some(&approval),
            &settings.physical_bench,
            &limits,
            Some(IMMUTABLE_SIDECAR_SHA256),
            Some(&TEST_MAC_KEY),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("not server-issued"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn relabelled_approval_attribution_fails_the_keyed_binding() {
        // VULN-012: `approved_by` is authenticated data. Tampering with the
        // attribution after minting must fail even though every other field,
        // including the plain scope hash, still matches.
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        let plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        let limits = operation_limits(&settings).unwrap();
        let mut approval = minted_approval(
            &settings,
            &limits,
            &plan,
            "approval-relabel",
            IMMUTABLE_SIDECAR_SHA256,
        );
        approval.approved_by = "someone-else".to_owned();
        let error = validate_physical_policy(
            "can0",
            "approval-relabel",
            &plan,
            Some(&approval),
            &settings.physical_bench,
            &limits,
            Some(IMMUTABLE_SIDECAR_SHA256),
            Some(&TEST_MAC_KEY),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("not server-issued"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn minted_evidence_verifies_under_the_same_key() {
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        let plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        let limits = operation_limits(&settings).unwrap();
        let approval = minted_approval(
            &settings,
            &limits,
            &plan,
            "approval-good",
            IMMUTABLE_SIDECAR_SHA256,
        );
        validate_physical_policy(
            "can0",
            "approval-good",
            &plan,
            Some(&approval),
            &settings.physical_bench,
            &limits,
            Some(IMMUTABLE_SIDECAR_SHA256),
            Some(&TEST_MAC_KEY),
        )
        .expect("server-minted evidence must verify");
    }

    #[test]
    fn execution_config_withholds_the_keyed_binding_from_the_sidecar() {
        // The pinned sidecar validates approval objects against a strict
        // five-key contract; leaking `scope_hmac` into the config would make
        // every physical replay fail inside the sandbox.
        let mut settings = AutomotiveSettings {
            enabled: true,
            ..AutomotiveSettings::default()
        };
        enable_physical_bench(&mut settings);
        let plan = uds_replay_plan(AutomotiveMode::PhysicalBench);
        let limits = operation_limits(&settings).unwrap();
        let approval = minted_approval(
            &settings,
            &limits,
            &plan,
            "approval-config",
            IMMUTABLE_SIDECAR_SHA256,
        );
        let config = build_execution_config(
            &AutomotiveCommand::ExecuteReplay {
                mode: ModeConfig::PhysicalBench {
                    interface: "can0".to_owned(),
                    approval_id: "approval-config".to_owned(),
                },
                plan: plan.clone(),
            },
            Some(&approval),
            &settings,
            &limits,
            IMMUTABLE_SIDECAR_SHA256,
        )
        .unwrap()
        .unwrap();
        let value: serde_json::Value = serde_json::from_str(&config).unwrap();
        let sent = value["approval"].as_object().unwrap();
        assert_eq!(sent.len(), 5, "sidecar approval stays exactly five keys");
        assert!(sent.contains_key("scope_sha256"));
        assert!(!sent.contains_key("scope_hmac"));
    }
}
