//! Service-owned Patch-to-Proof sandbox verification workflow.
//!
//! Turns an approved remediation draft into durable, sandbox-verified terminal
//! evidence. [`ServiceContainer::start_remediation_verification`] claims the
//! approved operation and spawns the background workflow, which revalidates the
//! immutable binding on disk, runs the five required verification stages
//! through the [`RuntimeAdapter`] sandbox, assembles a
//! [`SandboxVerificationEvidence`], derives the terminal status, and persists
//! it. No patch, build, or replay ever runs on the host or before approval.
//!
//! See `docs/design/patch-to-proof-design.md`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hf_core::error::ClassifiedError;
use hf_core::harness::Harness;
use hf_core::runtime::{
    CommandResult, CommandTermination, ResourceLimits, RuntimeAdapter, SandboxOptions,
};
use hf_crash::remediation::{
    RemediationBinding, RemediationHandoff, RemediationStatus, RemediationVerificationSpec,
    SandboxVerificationEvidence, VerificationStageEvidence, VerificationStageStatus,
    REMEDIATION_SCHEMA_VERSION,
};
use hf_storage::{
    RemediationOperationCompletion, RemediationOperationRecord, RemediationOperationStage,
    RemediationOperationStatus, Store,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::container::ServiceContainer;
use crate::evidence::CampaignEvidencePricing;
use crate::remediation::RemediationDraftParts;

/// Request to create a durable, unverified remediation draft for an operator
/// to review before any sandbox execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationDraftRequest {
    pub run_id: Uuid,
    pub finding_id: Uuid,
    pub patch: String,
    pub follow_up_fuzz_seconds: u64,
    pub pricing: CampaignEvidencePricing,
}

/// Request to start the sandbox verification workflow for a previously approved
/// remediation operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemediationStartRequest {
    pub operation_id: Uuid,
}

/// Status snapshot for a draft or approval step.
#[derive(Debug, Clone, Serialize)]
pub struct RemediationDraftView {
    pub operation_id: Uuid,
    pub status: RemediationOperationStatus,
}

/// Status snapshot for an approval step.
#[derive(Debug, Clone, Serialize)]
pub struct RemediationApprovalView {
    pub operation_id: Uuid,
    pub status: RemediationOperationStatus,
}

/// Read-only view of one durable remediation operation, including the immutable
/// binding and any terminal sandbox evidence.
#[derive(Debug, Clone, Serialize)]
pub struct RemediationOperationView {
    pub operation_id: Uuid,
    pub run_id: Uuid,
    pub finding_id: Uuid,
    pub status: RemediationOperationStatus,
    pub current_stage: RemediationOperationStage,
    pub binding: RemediationBinding,
    pub verification: Option<SandboxVerificationEvidence>,
    pub failure_code: Option<String>,
    pub failure_message: Option<String>,
}

impl ServiceContainer {
    /// Create a durable, visibly unverified remediation draft for operator
    /// review. Performs no patch application, build, or replay: the binding is
    /// assembled from durable campaign evidence and persisted in the `draft`
    /// state.
    ///
    /// # Errors
    /// Returns a classified error when persistent storage is unavailable, the
    /// finding/run evidence is incomplete, the patch is invalid, or the
    /// durable record cannot be inserted.
    pub async fn create_remediation_operation(
        &self,
        req: RemediationDraftRequest,
    ) -> Result<RemediationDraftView, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("remediation operations require persistent storage".to_owned())
        })?;
        let parts: RemediationDraftParts = self
            .prepare_remediation_draft(
                req.run_id,
                req.finding_id,
                &req.patch,
                req.pricing,
                req.follow_up_fuzz_seconds,
            )
            .await?;
        let operation_id = Uuid::new_v4();
        let now = chrono::Utc::now();
        let binding_json = serde_json::to_string(&parts.handoff.binding).map_err(|error| {
            ClassifiedError::Internal(format!("serialize remediation binding: {error}"))
        })?;
        let record = RemediationOperationRecord {
            id: operation_id,
            run_id: req.run_id,
            finding_id: req.finding_id,
            project_root: parts.project_root.clone(),
            target: parts.target.clone(),
            status: RemediationOperationStatus::Draft,
            current_stage: RemediationOperationStage::Review,
            binding_json,
            approval_json: None,
            verification_json: None,
            artifact_dir: format!("remediation/{operation_id}"),
            created_at: now,
            updated_at: now,
            ended_at: None,
            failure_code: None,
            failure_message: None,
        };
        store
            .insert_remediation_operation(&record)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        Ok(RemediationDraftView {
            operation_id,
            status: RemediationOperationStatus::Draft,
        })
    }

    /// Record immutable, exact-scope human approval for a draft. The approval
    /// binds the operator to the persisted binding digest and performs no
    /// execution.
    ///
    /// # Errors
    /// Returns a classified error when the operation is missing, not a draft,
    /// or the durable approval cannot be persisted.
    pub async fn approve_remediation_operation(
        &self,
        operation_id: Uuid,
        approver: RemediationApprover,
    ) -> Result<RemediationApprovalView, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("remediation operations require persistent storage".to_owned())
        })?;
        let now = chrono::Utc::now();
        let record = store
            .remediation_operation(operation_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "remediation operation {operation_id} not found"
                ))
            })?;
        let binding_sha256 = sha256_bytes(record.binding_json.as_bytes());
        // Attribution is server-authored (VULN-009): the caller's transport
        // picks the label and no request body can name an operator, so the
        // retained approval record cannot be forged by whoever holds the
        // shared token.
        let approval = serde_json::json!({
            "approval_id": Uuid::new_v4(),
            "operator": approver.label(),
            "approved_at": now.to_rfc3339(),
            "binding_sha256": binding_sha256,
        });
        let approval_json = serde_json::to_string(&approval)
            .map_err(|error| ClassifiedError::Internal(format!("serialize approval: {error}")))?;
        store
            .approve_remediation_operation(operation_id, &approval_json, now)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        Ok(RemediationApprovalView {
            operation_id,
            status: RemediationOperationStatus::Approved,
        })
    }

    /// Start the sandbox verification workflow for a previously approved
    /// remediation operation. Claims the operation atomically (requiring the
    /// `approved` state) and spawns the background workflow; a draft yields an
    /// error containing `"approved"`.
    ///
    /// # Errors
    /// Returns a classified error when persistent storage is unavailable or the
    /// operation is not in the `approved` state.
    pub async fn start_remediation_verification(
        &self,
        req: RemediationStartRequest,
    ) -> Result<(), ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("remediation operations require persistent storage".to_owned())
        })?;
        // Guardrail authorization precedes the claim: a denied action must
        // leave the approved row exactly as it was rather than stranding it in
        // `running` with no executor.
        let record = store
            .remediation_operation(req.operation_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "remediation operation {} not found",
                    req.operation_id
                ))
            })?;
        let binding: RemediationBinding =
            serde_json::from_str(&record.binding_json).map_err(|error| {
                ClassifiedError::Internal(format!("decode remediation binding: {error}"))
            })?;
        let spec = &binding.verification_spec;
        self.authorize_recorded(
            hf_guardrails::Action::VerifyRemediation {
                engine: spec.engine.as_str().to_owned(),
                duration_secs: spec.follow_up_fuzz_seconds,
            },
            "verify_remediation",
            Some(std::path::Path::new(&record.project_root)),
        )
        .await
        .map_err(|error| ClassifiedError::Validation(error.to_string()))?;
        let owner =
            crate::process_ownership::hold(crate::process_ownership::REMEDIATION, req.operation_id);
        store
            .claim_remediation_operation(req.operation_id, chrono::Utc::now())
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        let container = self.clone();
        let operation_id = req.operation_id;
        tokio::spawn(async move {
            let _owner = owner;
            if let Err(error) = container.run_remediation_workflow(operation_id).await {
                tracing::error!(
                    %error,
                    operation_id = %operation_id,
                    "remediation verification workflow failed"
                );
            }
        });
        Ok(())
    }

    /// Load one remediation operation as a read-only view. A `verified` row is
    /// revalidated from its immutable binding and terminal evidence on every
    /// read; a mismatch fails closed to `inconclusive` rather than trusting a
    /// stale verified claim.
    ///
    /// # Errors
    /// Returns a classified error when persistent storage is unavailable, the
    /// operation is missing, or its persisted binding or evidence is malformed.
    pub async fn remediation_operation(
        &self,
        operation_id: Uuid,
    ) -> Result<RemediationOperationView, ClassifiedError> {
        self.remediation_operation_view(operation_id).await
    }

    /// The newest remediation operation of one finding, or `None` when it has
    /// none. The workflow outlives the view that started it, and a view that
    /// reopens a finding knows only the finding: this is how it finds the
    /// draft, approval or verification it left.
    ///
    /// # Errors
    /// As [`Self::remediation_operation`].
    pub async fn latest_remediation_operation_for_finding(
        &self,
        finding_id: Uuid,
    ) -> Result<Option<RemediationOperationView>, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("remediation operations require persistent storage".to_owned())
        })?;
        let Some(record) = store
            .latest_remediation_for_finding(finding_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
        else {
            return Ok(None);
        };
        self.remediation_operation_view(record.id).await.map(Some)
    }

    async fn remediation_operation_view(
        &self,
        operation_id: Uuid,
    ) -> Result<RemediationOperationView, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("remediation operations require persistent storage".to_owned())
        })?;
        let record = store
            .remediation_operation(operation_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "remediation operation {operation_id} not found"
                ))
            })?;
        let binding: RemediationBinding =
            serde_json::from_str(&record.binding_json).map_err(|error| {
                ClassifiedError::Internal(format!("decode remediation binding: {error}"))
            })?;
        let verification = record
            .verification_json
            .as_deref()
            .map(serde_json::from_str::<SandboxVerificationEvidence>)
            .transpose()
            .map_err(|error| {
                ClassifiedError::Internal(format!("decode remediation evidence: {error}"))
            })?;
        let mut status = record.status;
        if status == RemediationOperationStatus::Verified {
            status = revalidate_verified(&binding, verification.as_ref());
        }
        Ok(RemediationOperationView {
            operation_id,
            run_id: record.run_id,
            finding_id: record.finding_id,
            status,
            current_stage: record.current_stage,
            binding,
            verification,
            failure_code: record.failure_code,
            failure_message: record.failure_message,
        })
    }

    /// Build the Finding Proof Card for a single finding and, when a terminal
    /// Patch-to-Proof remediation is retained for it, override the
    /// `fix_verification` claim with the sandbox-verified determination. A
    /// `verified` row is revalidated from its immutable binding + terminal
    /// evidence before it is trusted (fail-closed to inconclusive).
    pub async fn finding_proof_card_for_crash(
        &self,
        project: &std::path::Path,
        crash_id: Uuid,
    ) -> Result<crate::finding_proof::FindingProofCard, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("finding proof card requires persistent storage".to_owned())
        })?;
        let owner = self.crash_owner_for_project(project, crash_id).await?;
        let crash = owner.crash;
        let mut card = crate::finding_proof::finding_proof_card(&crash);
        if let Ok(Some(record)) = store.latest_remediation_for_finding(crash_id).await {
            card = crate::finding_proof::enrich_fix_verification(card, Some(&record));
        }
        Ok(card)
    }

    /// Run the full five-stage sandbox verification workflow for one claimed
    /// operation and persist the terminal result. The workflow always leaves the
    /// operation in a terminal state: an unexpected error fails closed to
    /// `inconclusive` so a claimed `running` row is never orphaned.
    async fn run_remediation_workflow(&self, operation_id: Uuid) -> Result<(), ClassifiedError> {
        match self.run_remediation_workflow_inner(operation_id).await {
            Ok(()) => Ok(()),
            Err(error) => {
                tracing::error!(
                    %error,
                    operation_id = %operation_id,
                    "remediation verification workflow failed; failing closed to inconclusive"
                );
                if let Some(store) = self.store().cloned() {
                    let message: String = error.to_string().chars().take(4_096).collect();
                    let _ = finish_operation(
                        &store,
                        operation_id,
                        RemediationOperationStatus::Inconclusive,
                        None,
                        Some("workflow_failed"),
                        Some(&message),
                    )
                    .await;
                }
                Err(error)
            }
        }
    }
    async fn run_remediation_workflow_inner(
        &self,
        operation_id: Uuid,
    ) -> Result<(), ClassifiedError> {
        let store = self
            .store()
            .ok_or_else(|| {
                ClassifiedError::Storage(
                    "remediation verification requires persistent storage".to_owned(),
                )
            })?
            .clone();
        // Hold the workspace operation lease for the whole workflow: the sandbox
        // stages build and replay under the target workspace, and a concurrent
        // whole-root cleanup must not delete that tree mid-verification.
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let context = load_verification_context(&store, operation_id).await?;
        // And the target's revision, for as long: every stage checks the
        // directories it then writes into, and a harness build of the target
        // has the same workspace mounted writable. Holding what a build
        // holds keeps one from putting a link in between the look and the
        // write. A campaign of the target holds it too, so a verification
        // started meanwhile waits for the campaign, in this process or in
        // another: the operation is already claimed and cannot be started a
        // second time, so being refused here would spend the approval on
        // nothing.
        let _target_revision = self
            .wait_for_target_revision(&context.project_root, &context.target_selector)
            .await?;

        // Pre-flight: stage the patched build tree and revalidate every
        // immutable binding digest. Any mismatch fails closed before a single
        // sandbox command runs.
        if let Err(error) = stage_build_tree(self, &context).await {
            return self
                .finish_inconclusive(
                    &store,
                    operation_id,
                    None,
                    Some("preflight_validation_failed"),
                    Some(&error.to_string()),
                )
                .await;
        }

        let evidence = self
            .run_verification_stages(&store, operation_id, &context)
            .await;

        let mut handoff = RemediationHandoff::draft(context.binding.clone())
            .map_err(|error| ClassifiedError::Validation(error.to_string()))?;
        let derived = match handoff.record_verification(evidence.clone()) {
            Ok(()) => handoff.status,
            Err(error) => {
                tracing::error!(%error, "remediation evidence validation failed");
                return self
                    .finish_inconclusive(
                        &store,
                        operation_id,
                        None,
                        Some("evidence_validation_failed"),
                        Some(&error.to_string()),
                    )
                    .await;
            }
        };
        let verification_json = serde_json::to_string(&evidence).map_err(|error| {
            ClassifiedError::Internal(format!("serialize remediation evidence: {error}"))
        })?;
        finish_operation(
            &store,
            operation_id,
            map_status(derived),
            Some(&verification_json),
            None,
            None,
        )
        .await
    }

    /// Run the five required sandbox stages in order and assemble their
    /// evidence.
    ///
    /// A stage that does not pass halts the run: every later stage is recorded
    /// as `skipped` rather than executed, so an unproven step can never be
    /// mistaken for a clean one.
    async fn run_verification_stages(
        &self,
        store: &Store,
        operation_id: Uuid,
        context: &VerificationContext,
    ) -> SandboxVerificationEvidence {
        let runtime = self.runtime_adapter().clone();
        let opts = sandbox_options(&context.binding);
        let mut patched_binary_sha256: Option<String> = None;

        // Stage 1: the finding must reproduce against the unpatched binary
        // before a patch can be credited with fixing it.
        let original_replay = stage_original_replay(&runtime, context, &opts).await;
        self.advance_after(
            store,
            operation_id,
            &original_replay,
            RemediationOperationStage::OriginalReplay,
            RemediationOperationStage::PatchBuild,
        )
        .await;

        // Stage 2: apply the approved patch in the staged tree and compile the
        // approved harness against the patched sources.
        let patch_build = if passed_stage(&original_replay) {
            let (stage, digest) = stage_patch_build(&runtime, context, &opts).await;
            patched_binary_sha256 = digest;
            stage
        } else {
            skipped("skipped_upstream")
        };
        self.advance_after(
            store,
            operation_id,
            &patch_build,
            RemediationOperationStage::PatchBuild,
            RemediationOperationStage::PatchedReplay,
        )
        .await;

        // A passed build always carries the patched digest; every later stage
        // revalidates the binary against it before each execution.
        let patched_digest = patched_binary_sha256
            .as_deref()
            .filter(|_| passed_stage(&patch_build));

        // Stage 3: the same reproducer must no longer crash the patched binary.
        let patched_replay = if let Some(digest) = patched_digest {
            stage_patched_replay(&runtime, context, &opts, digest).await
        } else {
            skipped("skipped_upstream")
        };
        self.advance_after(
            store,
            operation_id,
            &patched_replay,
            RemediationOperationStage::PatchedReplay,
            RemediationOperationStage::Regression,
        )
        .await;

        // Stage 4: the retained corpus must not crash the patched binary.
        let regression =
            if let (true, Some(digest)) = (passed_stage(&patched_replay), patched_digest) {
                stage_regression(&runtime, context, &opts, digest).await
            } else {
                skipped("skipped_upstream")
            };
        self.advance_after(
            store,
            operation_id,
            &regression,
            RemediationOperationStage::Regression,
            RemediationOperationStage::FollowUp,
        )
        .await;

        // Stage 5: a bounded fuzzing pass against the patched binary must not
        // find a new crash.
        let follow_up_fuzz =
            if let (true, Some(digest)) = (passed_stage(&regression), patched_digest) {
                stage_follow_up_fuzz(&runtime, context, &opts, digest).await
            } else {
                skipped("skipped_upstream")
            };

        let binding = &context.binding;
        SandboxVerificationEvidence {
            verification_id: Uuid::new_v4(),
            source_revision_sha256: binding.source_revision_sha256.clone(),
            patch_sha256: binding.patch_sha256.clone(),
            reproducer_sha256: binding.reproducer_sha256.clone(),
            harness_sha256: binding.harness_sha256.clone(),
            original_binary_sha256: binding.original_binary_sha256.clone(),
            patched_binary_sha256,
            sandbox_image_sha256: binding.sandbox_image_sha256.clone(),
            regression_corpus_sha256: binding.regression_corpus_sha256.clone(),
            verification_spec_sha256: binding.verification_spec_sha256.clone(),
            original_replay,
            patch_build,
            patched_replay,
            regression,
            follow_up_fuzz,
        }
    }

    /// Record progress to the next stage, but only while the run is still
    /// advancing. A halted run keeps the stage where it stopped.
    async fn advance_after(
        &self,
        store: &Store,
        operation_id: Uuid,
        stage: &VerificationStageEvidence,
        from: RemediationOperationStage,
        to: RemediationOperationStage,
    ) {
        if passed_stage(stage) {
            self.advance_best_effort(store, operation_id, from, to)
                .await;
        }
    }

    async fn advance_best_effort(
        &self,
        store: &Store,
        operation_id: Uuid,
        expected: RemediationOperationStage,
        next: RemediationOperationStage,
    ) {
        if let Err(error) = store
            .advance_remediation_stage(operation_id, expected, next, chrono::Utc::now())
            .await
        {
            tracing::warn!(
                %error,
                operation_id = %operation_id,
                "remediation stage advance failed"
            );
        }
    }

    async fn finish_inconclusive(
        &self,
        store: &Store,
        operation_id: Uuid,
        verification_json: Option<&str>,
        failure_code: Option<&str>,
        failure_message: Option<&str>,
    ) -> Result<(), ClassifiedError> {
        finish_operation(
            store,
            operation_id,
            RemediationOperationStatus::Inconclusive,
            verification_json,
            failure_code,
            failure_message,
        )
        .await
    }
}
/// Server-authored attribution for a remediation approval.
/// The durable approval record must never carry a caller-supplied operator
/// string: the shared web token authenticates possession of the token and
/// nothing else, so a client-provided name is forgeable audit evidence. Each
/// transport that owns a real principal constructs its own variant; there is
/// deliberately no way to build one from a request body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemediationApprover {
    /// The shared-token REST API. No identity claims travel with the request,
    /// so the record attributes the transport; the approval id in the same
    /// JSON object is the correlation key.
    WebApi,
    /// The single-principal desktop shell, where the approving human is the
    /// local operator session itself.
    DesktopOperator,
}

impl RemediationApprover {
    /// Label persisted into the immutable approval record.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::WebApi => "web-api",
            Self::DesktopOperator => "desktop-operator",
        }
    }
}

async fn finish_operation(
    store: &Store,
    operation_id: Uuid,
    status: RemediationOperationStatus,
    verification_json: Option<&str>,
    failure_code: Option<&str>,
    failure_message: Option<&str>,
) -> Result<(), ClassifiedError> {
    store
        .finish_remediation_operation(
            operation_id,
            &RemediationOperationCompletion {
                status,
                verification_json,
                failure_code,
                failure_message,
                completed_at: chrono::Utc::now(),
            },
        )
        .await
        .map_err(|error| ClassifiedError::Storage(error.to_string()))
}

/// Revalidate a `verified` claim from its immutable binding and terminal
/// evidence. Returns `Verified` only when the claim still holds; otherwise
/// fails closed to `Inconclusive`.
fn revalidate_verified(
    binding: &RemediationBinding,
    verification: Option<&SandboxVerificationEvidence>,
) -> RemediationOperationStatus {
    let Some(evidence) = verification else {
        tracing::error!("verified remediation has no terminal evidence; downgrading");
        return RemediationOperationStatus::Inconclusive;
    };
    let handoff = RemediationHandoff {
        schema_version: REMEDIATION_SCHEMA_VERSION,
        binding: binding.clone(),
        status: RemediationStatus::Verified,
        verification: Some(evidence.clone()),
    };
    if handoff.verify_claim().is_ok() {
        RemediationOperationStatus::Verified
    } else {
        tracing::error!(
            "verified remediation evidence failed revalidation; downgrading to inconclusive"
        );
        RemediationOperationStatus::Inconclusive
    }
}

fn map_status(status: RemediationStatus) -> RemediationOperationStatus {
    match status {
        RemediationStatus::Verified => RemediationOperationStatus::Verified,
        RemediationStatus::Rejected => RemediationOperationStatus::Rejected,
        RemediationStatus::Inconclusive | RemediationStatus::Draft => {
            RemediationOperationStatus::Inconclusive
        }
    }
}

/// What one sandboxed execution of a harness showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayOutcome {
    /// The program reported a fault, or a fault signal ended it.
    Crashed,
    /// The program exited with status 0.
    Clean,
    /// Neither: the execution says nothing about the input.
    Unproven(Unproven),
}

/// Why an execution showed neither a crash nor a clean run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unproven {
    /// The sandbox deadline or a cancellation ended it.
    TimedOut,
    /// The sandbox could not run it, or reported no exit status.
    SandboxFailure,
    /// A failing status without a fault report, or a kill that is not the
    /// finding's own kind.
    Unattributed,
}

impl Unproven {
    /// The detail code of the inconclusive `stage`.
    fn detail(self, stage: &str) -> String {
        match self {
            Self::TimedOut => format!("{stage}_timeout"),
            Self::SandboxFailure => format!("{stage}_runtime_error"),
            Self::Unattributed => format!("{stage}_unattributed_exit"),
        }
    }
}

/// Where the sandbox mounts the working directory of a command.
const SANDBOX_WORK: &str = "/work";
/// Read-only mount of the run's retained evidence (reproducer and corpus).
const SANDBOX_EVIDENCE: &str = "/evidence";
/// Read-only mount of the patched build, for the follow-up fuzzing stage.
const SANDBOX_PATCHED: &str = "/patched";

/// The sandbox path of `host` under a directory mounted at `container_root`,
/// or `None` when `host` is not inside it. Only mounted directories exist in
/// the sandbox: a host path on a command line names nothing there.
fn sandbox_path(mounted: &Path, container_root: &str, host: &Path) -> Option<String> {
    let relative = crate::container::strip_workspace_prefix(mounted, host)?;
    Some(format!(
        "{container_root}/{}",
        hf_core::runtime::posix_relative(&relative)
    ))
}

/// `opts` plus read-only mounts of the given host directories.
fn with_read_only_mounts(opts: &SandboxOptions, mounts: &[(&Path, &str)]) -> SandboxOptions {
    let mut opts = opts.clone();
    for (host, container) in mounts {
        opts.extra_mounts
            .push(hf_core::runtime::SandboxMount::read_only(
                host.to_path_buf(),
                *container,
            ));
    }
    opts
}

/// Exit statuses that report the sandbox rather than the program: docker
/// could not run the container (125), the program could not be executed
/// (126) or found (127), or the runtime got no exit status at all (-1). They
/// say nothing about the input.
const SANDBOX_FAILURE_EXIT_CODES: [i32; 4] = [-1, 125, 126, 127];

/// Exit statuses of a program a fault signal ended (128 + SIGILL, SIGTRAP,
/// SIGABRT, SIGBUS, SIGFPE, SIGSEGV), as the container runtime reports them.
const FAULT_SIGNAL_EXIT_CODES: [i32; 6] = [132, 133, 134, 135, 136, 139];

/// Exit status of a program SIGKILL ended: the kernel at the sandbox memory
/// limit, or a supervisor. A fault only when the finding is such a kill.
const KILLED_EXIT_CODE: i32 = 137;

/// What a sandboxed execution showed. `input` is the file name of the input
/// it was given, if any; `finding_is_memory_kill` says whether the finding
/// under remediation is itself a kill at the sandbox memory limit.
fn replay_outcome(
    result: &CommandResult,
    input: Option<&str>,
    finding_is_memory_kill: bool,
) -> ReplayOutcome {
    match result.termination {
        CommandTermination::Completed => {}
        CommandTermination::TimedOut | CommandTermination::Cancelled => {
            return ReplayOutcome::Unproven(Unproven::TimedOut);
        }
    }
    match result.exit_code {
        0 => ReplayOutcome::Clean,
        code if SANDBOX_FAILURE_EXIT_CODES.contains(&code) => {
            ReplayOutcome::Unproven(Unproven::SandboxFailure)
        }
        // The replay through honggfuzz says so itself when honggfuzz stopped
        // the input at the per-input timeout: neither a crash nor a clean run.
        hf_engine::honggfuzz::LOOP_REPLAY_TIMED_OUT_EXIT
            if result
                .stderr
                .contains(hf_engine::honggfuzz::LOOP_REPLAY_TIMEOUT_NOTE) =>
        {
            ReplayOutcome::Unproven(Unproven::TimedOut)
        }
        _ if reports_fault(result, input) => ReplayOutcome::Crashed,
        code if FAULT_SIGNAL_EXIT_CODES.contains(&code) => ReplayOutcome::Crashed,
        KILLED_EXIT_CODE if finding_is_memory_kill => ReplayOutcome::Crashed,
        _ => ReplayOutcome::Unproven(Unproven::Unattributed),
    }
}

/// The command that replays `input` (the file `input_host` as the sandbox
/// sees it) on a binary that `replay` describes.
///
/// A binary built around `LLVMFuzzerTestOneInput` is started with the input
/// as its argument. A harness that owns its input loop is fed the way the
/// service's other replays feed it (`CrashReplay`): one that owns an AFL++
/// loop reads standard input outside AFL++, so it gets the file there as well
/// as by name; one that owns its honggfuzz loop (`HF_ITER`) takes no input by
/// itself and is replayed through honggfuzz, which exits 1 with the fault
/// printed for a crash, 0 for none, 125, which
/// [`SANDBOX_FAILURE_EXIT_CODES`] holds, when the replay did not run, and 124
/// with a note when honggfuzz stopped the input at the per-input timeout.
fn replay_command(
    replay: crate::container::CrashReplay,
    binary: String,
    input: String,
    input_host: &Path,
) -> Vec<String> {
    // Neither loop: a harness built around `LLVMFuzzerTestOneInput`, with
    // the flags the finding shows under (an out-of-memory input's limit).
    if replay.runs_by_itself() && !replay.reads_standard_input() {
        let mut command = vec![binary];
        command.extend(replay.replay_flags());
        command.push(input);
        command
    } else {
        replay.command(
            &binary,
            &input,
            crate::container::replay_input_len(input_host),
        )
    }
}

/// How the crash inputs of `harness` are replayed, for a binary the run
/// configured as `run` fuzzed: under that run's per-input timeout, and
/// without leak detection when the run fuzzed without it.
fn harness_replay(
    harness: &Harness,
    run: Option<&hf_core::engine::FuzzRunConfig>,
) -> crate::container::CrashReplay {
    crate::container::CrashReplay::of_source(Some(&harness.source))
        .built_under(harness.engine)
        .fuzzed_with(run)
}

/// The limits of one replay, with the environment of `replay`
/// (`CrashReplay::env`): the sanitizer options that report an `abort` for a
/// harness that reads standard input, and leak detection off for a binary
/// that was fuzzed without it. A patched target that leaks on every input
/// would otherwise end its replay with a `LeakSanitizer` report and read as
/// still crashing.
fn replay_limits(
    replay: crate::container::CrashReplay,
    spec: &RemediationVerificationSpec,
) -> ResourceLimits {
    ResourceLimits {
        env: replay.env(),
        ..resource_limits(spec, spec.replay_timeout_secs)
    }
}

/// Whether an execution's output reports a fault. The input's file name is
/// left out: honggfuzz names a saved input after the signal that ended its
/// run (`SIGSEGV.PC...`), and a replay driver echoes the path it was given.
fn reports_fault(result: &CommandResult, input: Option<&str>) -> bool {
    let log = format!("{}\n{}", result.stdout, result.stderr);
    hf_crash::replay_reports_fault(&log, input)
}

/// Whether a finding is a kill at the sandbox memory limit: triage records
/// one, which prints nothing of its own, under the signature of the marker
/// it appends to the replay log.
fn is_memory_kill_finding(stack_signature: &str) -> bool {
    stack_signature == hf_crash::classify(hf_crash::OOM_KILL_MARKER).1
}

/// The file name of `path`, for leaving it out of a fault check.
fn input_name(path: &Path) -> Option<&str> {
    path.file_name().and_then(|name| name.to_str())
}

fn passed(detail: &str, cases: usize) -> VerificationStageEvidence {
    VerificationStageEvidence {
        status: VerificationStageStatus::Passed,
        detail_code: detail.to_owned(),
        cases,
        failures: 0,
        findings: 0,
    }
}

fn failed(detail: &str, cases: usize, failures: usize) -> VerificationStageEvidence {
    VerificationStageEvidence {
        status: VerificationStageStatus::Failed,
        detail_code: detail.to_owned(),
        cases,
        failures,
        findings: failures,
    }
}

fn inconclusive(detail: &str, cases: usize) -> VerificationStageEvidence {
    VerificationStageEvidence {
        status: VerificationStageStatus::Inconclusive,
        detail_code: detail.to_owned(),
        cases,
        failures: 0,
        findings: 0,
    }
}

fn skipped(detail: &str) -> VerificationStageEvidence {
    VerificationStageEvidence {
        status: VerificationStageStatus::Skipped,
        detail_code: detail.to_owned(),
        cases: 0,
        failures: 0,
        findings: 0,
    }
}

fn sandbox_options(binding: &RemediationBinding) -> SandboxOptions {
    SandboxOptions {
        image: Some(format!("sha256:{}", binding.sandbox_image_sha256)),
        ..SandboxOptions::default()
    }
}

fn resource_limits(spec: &RemediationVerificationSpec, timeout_secs: u64) -> ResourceLimits {
    ResourceLimits {
        max_mem_mb: spec.max_mem_mb,
        max_cpus: spec.max_cpus,
        max_duration_secs: timeout_secs,
        env: HashMap::new(),
        ptrace: false,
    }
}

/// File name the patched harness is compiled to, inside the build directory.
///
/// The harness records the absolute host path of its approved binary. That
/// path does not exist in the sandbox, and it names the binary the patched
/// build must never overwrite, so only its file name is kept.
fn patched_output_name(harness: &Harness) -> String {
    harness.build_cmd.output.file_name().map_or_else(
        || "harness_patched".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn list_corpus(dir: &Path, max: usize) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(iterator) => iterator
            .flatten()
            .filter(|entry| entry.file_type().is_ok_and(|file_type| file_type.is_file()))
            .map(|entry| entry.path())
            .collect(),
        Err(_) => Vec::new(),
    };
    entries.sort();
    entries.truncate(max);
    entries
}

fn sha256_file(path: &Path) -> Result<String, ClassifiedError> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).map_err(|error| {
        ClassifiedError::Validation(format!("read {}: {error}", path.display()))
    })?;
    let mut digest = Sha256::new();
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut chunk).map_err(|error| {
            ClassifiedError::Validation(format!("hash {}: {error}", path.display()))
        })?;
        if read == 0 {
            break;
        }
        digest.update(&chunk[..read]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// Render a path losslessly for an opaque sandbox command argument. Paths are
/// passed through to the runtime verbatim; the runtime is responsible for any
/// container-relative translation when it mounts the workspace.
/// Everything resolved from durable state before the first sandbox command.
struct VerificationContext {
    binding: RemediationBinding,
    harness: Harness,
    /// How a replay feeds the harness's binary and what it runs under.
    replay: crate::container::CrashReplay,
    /// [`Self::replay`] for the reproducer: the finding's own replay, which
    /// for an out-of-memory input carries its allocation limit. The retained
    /// corpus is replayed as the run accepted it, without that limit.
    reproducer_replay: crate::container::CrashReplay,
    /// The configuration of the run that found the crash.
    run: Option<hf_core::engine::FuzzRunConfig>,
    project_root: PathBuf,
    run_root: PathBuf,
    original_binary: PathBuf,
    reproducer: PathBuf,
    corpus_dir: PathBuf,
    /// The name of the workspace the run lives in: the target's symbol, or
    /// its file and symbol for a target that was selected with its file.
    target_selector: String,
    /// The target's workspace, which holds the operation's artifacts.
    target_workspace: PathBuf,
    build_dir: PathBuf,
    follow_up_dir: PathBuf,
    /// The finding is a kill at the sandbox memory limit, so such a kill is
    /// its crash rather than a sandbox outcome.
    finding_is_memory_kill: bool,
}

impl VerificationContext {
    /// Path the patched harness is compiled to.
    fn patched_binary(&self) -> PathBuf {
        self.build_dir.join(patched_output_name(&self.harness))
    }

    /// The patched harness as the sandbox sees it when the build directory
    /// is mounted at `container_root`.
    fn patched_binary_in(&self, container_root: &str) -> String {
        format!("{container_root}/{}", patched_output_name(&self.harness))
    }
}

/// A stage that did not pass halts the run.
fn passed_stage(stage: &VerificationStageEvidence) -> bool {
    stage.status == VerificationStageStatus::Passed
}

/// Resolve the operation's immutable binding and every retained artifact path
/// it names. Missing durable state is an error, not an assumption.
async fn load_verification_context(
    store: &Store,
    operation_id: Uuid,
) -> Result<VerificationContext, ClassifiedError> {
    let record = store
        .remediation_operation(operation_id)
        .await
        .map_err(|error| ClassifiedError::Storage(error.to_string()))?
        .ok_or_else(|| {
            ClassifiedError::Validation(format!("remediation operation {operation_id} not found"))
        })?;
    let binding: RemediationBinding =
        serde_json::from_str(&record.binding_json).map_err(|error| {
            ClassifiedError::Internal(format!("decode remediation binding: {error}"))
        })?;
    let run = store
        .get_run(record.run_id)
        .await
        .map_err(|error| ClassifiedError::Storage(error.to_string()))?
        .ok_or_else(|| {
            ClassifiedError::Validation(format!("run {} was not found", record.run_id))
        })?;
    let config = run.config.as_ref().ok_or_else(|| {
        ClassifiedError::Validation("run has no retained configuration".to_owned())
    })?;
    let harness = store
        .get_harness(config.harness_id)
        .await
        .map_err(|error| ClassifiedError::Storage(error.to_string()))?
        .ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "harness {} referenced by run was not found",
                config.harness_id
            ))
        })?;
    let crash = store
        .list_crashes_by_run(record.run_id)
        .await
        .map_err(|error| ClassifiedError::Storage(error.to_string()))?
        .into_iter()
        .find(|crash| crash.id == record.finding_id)
        .ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "finding {} was not found for run {}",
                record.finding_id, record.run_id
            ))
        })?;

    // The record names its target by the symbol alone. The run of a target
    // selected with its file lives in the workspace named after both, so the
    // workspace is found the way the draft found the reproducer: from what
    // the run retained.
    let target = store
        .list_targets(&run.project_root)
        .await
        .map_err(|error| ClassifiedError::Storage(error.to_string()))?
        .into_iter()
        .find(|candidate| candidate.id == harness.target_id)
        .ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "target {} referenced by harness was not found",
                harness.target_id
            ))
        })?;
    let target_selector =
        crate::container::project_identity::retained_run_target_selector(&run, &target)?;
    let project_root = PathBuf::from(&record.project_root);
    let target_workspace = crate::container::workspace_dir(&project_root, &target_selector);
    let run_root = target_workspace
        .join("runs")
        .join(record.run_id.to_string());
    let artifact_root = target_workspace.join(&record.artifact_dir);
    Ok(VerificationContext {
        binding,
        replay: harness_replay(&harness, Some(config)),
        reproducer_replay: harness_replay(&harness, Some(config)).reproducing(&crash),
        run: Some(config.clone()),
        harness,
        finding_is_memory_kill: is_memory_kill_finding(&crash.stack_signature),
        original_binary: run_root.join("input").join("harness"),
        reproducer: crash.input_path,
        corpus_dir: run_root.join("corpus"),
        build_dir: artifact_root.join("build"),
        target_selector,
        target_workspace,
        follow_up_dir: artifact_root.join("follow_up"),
        run_root,
        project_root,
    })
}

/// Stage the patched build tree: copy the current sources into the
/// operation-owned directory, prove every immutable binding digest still
/// matches, and write the approved harness source and patch for the build
/// stage. Any mismatch fails closed before a single sandbox command runs.
async fn stage_build_tree(
    container: &crate::container::ServiceContainer,
    context: &VerificationContext,
) -> Result<(), ClassifiedError> {
    // The artifacts go in the target's workspace, which every sandbox build
    // of the target can write: with a link where a directory on the way to
    // the build tree belongs, the tree was made in whatever the link named.
    // Each of those components must be a directory before anything is staged.
    let build_relative = context
        .build_dir
        .strip_prefix(&context.target_workspace)
        .map_err(|_| {
            ClassifiedError::Internal(
                "remediation build directory lies outside the target workspace".to_owned(),
            )
        })?;
    crate::container::ensure_workspace_directory(&context.target_workspace, build_relative)?;
    // Stage generated build inputs first so the patched rebuild compiles the
    // same tree the original run did; the source-revision digest below then
    // covers authored sources and generated inputs identically.
    container
        .stage_generated_build_inputs_for_project(&context.project_root, &context.build_dir)
        .await?;
    let build_dir = context.build_dir.clone();
    let project_root = context.project_root.clone();
    let sandbox_digest = context.binding.sandbox_image_sha256.clone();
    let expected_source = context.binding.source_revision_sha256.clone();
    let harness_source = context.harness.source.clone();
    // Named as the harness's own build names it: the extension decides
    // whether the compiler reads it as C or C++.
    let harness_file = context.harness.language.harness_filename();
    let harness_sha = context.binding.harness_sha256.clone();
    let patch = context.binding.patch.clone();
    let original_binary = context.original_binary.clone();
    let reproducer = context.reproducer.clone();
    let expected_binary = context.binding.original_binary_sha256.clone();
    let expected_reproducer = context.binding.reproducer_sha256.clone();
    let target_workspace = context.target_workspace.clone();
    let build_relative = build_relative.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<(), ClassifiedError> {
        crate::container::copy_project_sources(&project_root, &build_dir);
        let source_digest =
            crate::container::run_context_source_digest(&build_dir, &sandbox_digest)?;
        if source_digest != expected_source {
            return Err(ClassifiedError::Validation(format!(
                "remediation pre-flight: staged source revision {source_digest} does not match the run's retained source revision {expected_source}"
            )));
        }
        if sha256_bytes(harness_source.as_bytes()) != harness_sha {
            return Err(ClassifiedError::Validation(
                "remediation pre-flight: harness source digest does not match the binding"
                    .to_owned(),
            ));
        }
        if sha256_file(&original_binary)? != expected_binary {
            return Err(ClassifiedError::Validation(
                "remediation pre-flight: original binary digest does not match the binding"
                    .to_owned(),
            ));
        }
        if sha256_file(&reproducer)? != expected_reproducer {
            return Err(ClassifiedError::Validation(
                "remediation pre-flight: reproducer digest does not match the binding".to_owned(),
            ));
        }
        // The two files replace what holds their names, opened from the
        // target's workspace down without following a link: a build of the
        // target that runs meanwhile can write there, and the staging above
        // takes long enough for it to leave one.
        let stage = |name: &str, bytes: &[u8]| {
            crate::container::replace_workspace_file(
                &target_workspace,
                &build_relative.join(name),
                std::io::Cursor::new(bytes),
                None,
            )
        };
        stage(harness_file, harness_source.as_bytes())
            .map_err(|error| ClassifiedError::Storage(format!("stage harness source: {error}")))?;
        stage("PATCH.diff", patch.as_bytes()).map_err(|error| {
            ClassifiedError::Storage(format!("stage remediation patch: {error}"))
        })?;
        Ok(())
    })
    .await
    .map_err(|error| ClassifiedError::Internal(format!("join pre-flight task: {error}")))?
}

/// Stage 1: replay the retained reproducer against the original binary. The
/// finding must still reproduce, otherwise there is nothing to prove fixed.
async fn stage_original_replay(
    runtime: &Arc<dyn RuntimeAdapter>,
    context: &VerificationContext,
    opts: &SandboxOptions,
) -> VerificationStageEvidence {
    let spec = &context.binding.verification_spec;
    // The run's evidence directory is the mounted workspace of this replay.
    let (Some(original_binary), Some(reproducer)) = (
        sandbox_path(&context.run_root, SANDBOX_WORK, &context.original_binary),
        sandbox_path(&context.run_root, SANDBOX_WORK, &context.reproducer),
    ) else {
        tracing::warn!("the reproducer is not retained in the run's evidence");
        return inconclusive("original_replay_runtime_error", 1);
    };
    match runtime
        .as_ref()
        .run_command_opts(
            &replay_command(
                context.reproducer_replay,
                original_binary,
                reproducer,
                &context.reproducer,
            ),
            &context.run_root,
            &replay_limits(context.reproducer_replay, spec),
            opts,
        )
        .await
    {
        Ok(result) => match replay_outcome(
            &result,
            input_name(&context.reproducer),
            context.finding_is_memory_kill,
        ) {
            ReplayOutcome::Crashed => passed("original_reproduced", 1),
            ReplayOutcome::Clean => inconclusive("original_not_reproduced", 1),
            ReplayOutcome::Unproven(why) => inconclusive(&why.detail("original_replay"), 1),
        },
        Err(error) => {
            tracing::warn!(%error, "original replay command failed");
            inconclusive("original_replay_runtime_error", 1)
        }
    }
}

/// Stage 2: apply the approved patch to the staged tree and compile the
/// approved harness against it. Returns the stage evidence and, on success,
/// the patched binary's digest -- which is only knowable after this build.
async fn stage_patch_build(
    runtime: &Arc<dyn RuntimeAdapter>,
    context: &VerificationContext,
    opts: &SandboxOptions,
) -> (VerificationStageEvidence, Option<String>) {
    let spec = &context.binding.verification_spec;
    let patch_cmd = [
        "patch".to_owned(),
        "-p1".to_owned(),
        "-i".to_owned(),
        "PATCH.diff".to_owned(),
    ];
    let patched = runtime
        .as_ref()
        .run_command_opts(
            &patch_cmd,
            &context.build_dir,
            &resource_limits(spec, spec.replay_timeout_secs),
            opts,
        )
        .await;
    match step_end(patched, "patch") {
        StepEnd::Succeeded => {}
        StepEnd::Failed => return (failed("patch_failed", 1, 1), None),
        StepEnd::Unproven(why) => return (inconclusive(&why.detail("patch"), 1), None),
    }
    // The harness's own build, rendered against the patched tree: the same
    // compiler, flags, project units and renamed `main`s as the build that
    // produced the approved binary.
    let Some(script) = hf_harness::rebuild_script(
        &context.harness,
        &context.build_dir,
        &patched_output_name(&context.harness),
    ) else {
        return (inconclusive("build_unsupported_language", 1), None);
    };
    let build_cmd = ["bash".to_owned(), "-c".to_owned(), script];
    let built = runtime
        .as_ref()
        .run_command_opts(
            &build_cmd,
            &context.build_dir,
            &resource_limits(spec, PATCHED_BUILD_TIMEOUT_SECS),
            opts,
        )
        .await;
    match step_end(built, "build") {
        StepEnd::Succeeded => {}
        StepEnd::Failed => return (failed("build_failed", 1, 1), None),
        StepEnd::Unproven(why) => return (inconclusive(&why.detail("build"), 1), None),
    }
    match patched_binary_digest(context).await {
        Some(digest) => (passed("patch_built", 1), Some(digest)),
        None => (inconclusive("patched_binary_unreadable", 1), None),
    }
}

/// Time the patched build gets: the time the approved C or C++ harness
/// compile gets (`hf_harness::generator`), since it is the same build.
const PATCHED_BUILD_TIMEOUT_SECS: u64 = 120;

/// How the patch or build step ended, as evidence about the patch.
enum StepEnd {
    Succeeded,
    /// The tool itself reported failure: the patch did not apply, or the
    /// build did not compile.
    Failed,
    /// The sandbox did not let the step finish; nothing is known about the
    /// patch.
    Unproven(Unproven),
}

/// `patch` and the build shell report their own failures with statuses
/// 1 to 124. Bash reserves 125 and up for a command that could not run and
/// for a kill by a signal, and docker uses 125 to 127 for itself.
fn step_end(result: Result<CommandResult, ClassifiedError>, step: &str) -> StepEnd {
    let result = match result {
        Ok(result) => result,
        Err(error) => {
            tracing::warn!(%error, step, "remediation step did not run");
            return StepEnd::Unproven(Unproven::SandboxFailure);
        }
    };
    match (result.termination, result.exit_code) {
        (CommandTermination::TimedOut | CommandTermination::Cancelled, _) => {
            StepEnd::Unproven(Unproven::TimedOut)
        }
        (CommandTermination::Completed, 0) => StepEnd::Succeeded,
        (CommandTermination::Completed, 1..=124) => StepEnd::Failed,
        (CommandTermination::Completed, code) if code >= 128 => {
            StepEnd::Unproven(Unproven::Unattributed)
        }
        (CommandTermination::Completed, _) => StepEnd::Unproven(Unproven::SandboxFailure),
    }
}

/// Detail code of a stage that found the patched binary no longer the one
/// the build produced.
const PATCHED_BINARY_CHANGED: &str = "patched_binary_changed";

/// Whether the patched binary still has the digest its build recorded. An
/// unreadable binary has not.
async fn patched_binary_unchanged(context: &VerificationContext, expected: &str) -> bool {
    let unchanged = patched_binary_digest(context)
        .await
        .is_some_and(|digest| digest == expected);
    if !unchanged {
        tracing::error!("the patched binary changed after its build; not executing it");
    }
    unchanged
}

/// The digest of the patched binary, or `None` when it cannot be read.
async fn patched_binary_digest(context: &VerificationContext) -> Option<String> {
    let patched_path = context.patched_binary();
    match tokio::task::spawn_blocking(move || sha256_file(&patched_path)).await {
        Ok(Ok(digest)) => Some(digest),
        Ok(Err(error)) => {
            tracing::warn!(%error, "patched binary digest failed");
            None
        }
        Err(error) => {
            tracing::warn!(%error, "patched binary digest task failed");
            None
        }
    }
}

/// Stage 3: the same reproducer must no longer crash the patched binary.
async fn stage_patched_replay(
    runtime: &Arc<dyn RuntimeAdapter>,
    context: &VerificationContext,
    opts: &SandboxOptions,
    patched_sha256: &str,
) -> VerificationStageEvidence {
    let spec = &context.binding.verification_spec;
    let Some(reproducer) = sandbox_path(&context.run_root, SANDBOX_EVIDENCE, &context.reproducer)
    else {
        tracing::warn!("the reproducer is not retained in the run's evidence");
        return inconclusive("patched_replay_runtime_error", 1);
    };
    if !patched_binary_unchanged(context, patched_sha256).await {
        return inconclusive(PATCHED_BINARY_CHANGED, 1);
    }
    match runtime
        .as_ref()
        .run_command_opts(
            &replay_command(
                context.reproducer_replay,
                context.patched_binary_in(SANDBOX_WORK),
                reproducer,
                &context.reproducer,
            ),
            &context.build_dir,
            &replay_limits(context.reproducer_replay, spec),
            &with_read_only_mounts(opts, &[(&context.run_root, SANDBOX_EVIDENCE)]),
        )
        .await
    {
        Ok(result) => match replay_outcome(
            &result,
            input_name(&context.reproducer),
            context.finding_is_memory_kill,
        ) {
            ReplayOutcome::Crashed => failed("patched_replay_crashed", 1, 1),
            ReplayOutcome::Clean => passed("patched_replay_clean", 1),
            ReplayOutcome::Unproven(why) => inconclusive(&why.detail("patched_replay"), 1),
        },
        Err(error) => {
            tracing::warn!(%error, "patched replay command failed");
            inconclusive("patched_replay_runtime_error", 1)
        }
    }
}

/// Stage 4: a bounded, deterministic ordering of the retained corpus must
/// replay cleanly against the patched binary. An empty corpus proves nothing.
async fn stage_regression(
    runtime: &Arc<dyn RuntimeAdapter>,
    context: &VerificationContext,
    opts: &SandboxOptions,
    patched_sha256: &str,
) -> VerificationStageEvidence {
    let spec = &context.binding.verification_spec;
    let entries = list_corpus(&context.corpus_dir, spec.max_regression_cases);
    if entries.is_empty() {
        return inconclusive("regression_empty", 0);
    }
    let patched_binary = context.patched_binary_in(SANDBOX_WORK);
    let opts = with_read_only_mounts(opts, &[(&context.run_root, SANDBOX_EVIDENCE)]);
    let mut crashes = 0usize;
    let mut inconclusive_run = false;
    for entry in &entries {
        let Some(input) = sandbox_path(&context.run_root, SANDBOX_EVIDENCE, entry) else {
            inconclusive_run = true;
            continue;
        };
        // Each replay runs in the build directory and may rewrite the binary
        // the next one executes.
        if !patched_binary_unchanged(context, patched_sha256).await {
            return inconclusive(PATCHED_BINARY_CHANGED, entries.len());
        }
        match runtime
            .as_ref()
            .run_command_opts(
                &replay_command(context.replay, patched_binary.clone(), input, entry),
                &context.build_dir,
                &replay_limits(context.replay, spec),
                &opts,
            )
            .await
        {
            Ok(result) => {
                match replay_outcome(&result, input_name(entry), context.finding_is_memory_kill) {
                    ReplayOutcome::Crashed => crashes += 1,
                    ReplayOutcome::Clean => {}
                    ReplayOutcome::Unproven(_) => inconclusive_run = true,
                }
            }
            Err(_) => inconclusive_run = true,
        }
    }
    let cases = entries.len();
    if inconclusive_run {
        inconclusive("regression_inconclusive", cases)
    } else if crashes > 0 {
        failed("regression_crashed", cases, crashes)
    } else {
        passed("regression_clean", cases)
    }
}

/// Stage 5: bounded follow-up fuzzing against the patched binary must not find
/// a new crash. Missing completion is inconclusive, never a pass.
async fn stage_follow_up_fuzz(
    runtime: &Arc<dyn RuntimeAdapter>,
    context: &VerificationContext,
    opts: &SandboxOptions,
    patched_sha256: &str,
) -> VerificationStageEvidence {
    let spec = &context.binding.verification_spec;
    let Some(retained_corpus) =
        sandbox_path(&context.run_root, SANDBOX_EVIDENCE, &context.corpus_dir)
    else {
        return inconclusive("follow_up_runtime_error", 1);
    };
    let plan = match follow_up_plan(
        spec,
        &context.harness,
        context.run.as_ref(),
        &context.patched_binary_in(SANDBOX_PATCHED),
        &retained_corpus,
    ) {
        Ok(Some(plan)) => plan,
        // No adapter fuzzes this engine's harness here yet. A clean exit of
        // some other command would prove nothing, so the stage does not pass.
        Ok(None) => return inconclusive("follow_up_engine_unsupported", 0),
        Err(error) => {
            tracing::warn!(%error, "follow-up fuzz command could not be built");
            return inconclusive("follow_up_runtime_error", 1);
        }
    };
    // The engine writes what it finds under this stage's own directory, which
    // starts empty. The retained corpus and the patched build are only read.
    // The directories above it are checked again here, stages after they
    // were first made: a link that has taken the place of one since would
    // have this stage delete and remake its directory wherever it names.
    let fresh = context
        .follow_up_dir
        .strip_prefix(&context.target_workspace)
        .ok()
        .and_then(Path::parent)
        .is_some_and(|parent| {
            crate::container::ensure_workspace_directory(&context.target_workspace, parent).is_ok()
        });
    // Swallowed: a directory that is not there yet is the usual case, and one
    // that cannot be removed fails the creation below.
    let _ = std::fs::remove_dir_all(&context.follow_up_dir);
    if !fresh
        || std::fs::create_dir_all(context.follow_up_dir.join(FOLLOW_UP_CORPUS)).is_err()
        || std::fs::create_dir_all(context.follow_up_dir.join(FOLLOW_UP_OUTPUT)).is_err()
    {
        return inconclusive("follow_up_runtime_error", 1);
    }
    let mut opts = with_read_only_mounts(
        opts,
        &[
            (&context.build_dir, SANDBOX_PATCHED),
            (&context.run_root, SANDBOX_EVIDENCE),
        ],
    );
    opts.shm_size_mb = plan.shm_size_mb;
    if plan.max_file_size_bytes.is_some() {
        opts.max_file_size_bytes = plan.max_file_size_bytes;
    }
    let opts = &opts;
    let mut limits = resource_limits(spec, spec.follow_up_fuzz_seconds + FOLLOW_UP_GRACE_SECS);
    limits.env = plan.env;
    if !patched_binary_unchanged(context, patched_sha256).await {
        return inconclusive(PATCHED_BINARY_CHANGED, 1);
    }
    match runtime
        .as_ref()
        .run_command_opts(&plan.command, &context.follow_up_dir, &limits, opts)
        .await
    {
        Ok(result) => {
            let outcome = replay_outcome(&result, None, context.finding_is_memory_kill);
            match plan.findings {
                // libFuzzer stops with a failing status on its first finding.
                FollowUpFindings::ExitStatus => match outcome {
                    ReplayOutcome::Crashed => failed("follow_up_crashed", 1, 1),
                    ReplayOutcome::Clean => passed("follow_up_clean", 1),
                    ReplayOutcome::Unproven(_) => inconclusive("follow_up_inconclusive", 1),
                },
                // afl-fuzz keeps fuzzing after a finding and saves it; its own
                // failing status means it did not fuzz.
                FollowUpFindings::AflCrashDirectory => {
                    let instance = context
                        .follow_up_dir
                        .join(FOLLOW_UP_OUTPUT)
                        .join(AFL_FOLLOW_UP_INSTANCE);
                    saved_findings_verdict(
                        saved_afl_inputs(&instance.join("crashes")),
                        saved_afl_inputs(&instance.join("hangs"))
                            .and_then(|hangs| u64::try_from(hangs).ok()),
                        outcome,
                    )
                }
                FollowUpFindings::SavedCrashes(engine) => {
                    let out = context.follow_up_dir.join(FOLLOW_UP_OUTPUT);
                    saved_findings_verdict(
                        saved_engine_crashes(engine, &out),
                        honggfuzz_hangs(&result, &out),
                        outcome,
                    )
                }
            }
        }
        Err(error) => {
            tracing::warn!(%error, "follow-up fuzz command failed");
            inconclusive("follow_up_runtime_error", 1)
        }
    }
}

/// The verdict of an engine that saves its findings and exits cleanly: any
/// saved finding of a run that ended on its own fails the stage; a pass also
/// needs the engine's own clean exit, because a failing status means it did
/// not fuzz. A run the deadline or the sandbox ended proves nothing.
///
/// `hung` is the engine's count of inputs that ran past the per-input
/// timeout. Such a run exits cleanly and saves no crash, and the patched
/// build is not proven by it; nothing says the change caused the hang
/// either, so the stage is inconclusive, as it is for a libFuzzer follow-up
/// a hanging input keeps from finishing. A run that gave no count did not
/// say it ran every input to its end.
fn saved_findings_verdict(
    saved: Option<usize>,
    hung: Option<u64>,
    outcome: ReplayOutcome,
) -> VerificationStageEvidence {
    match (saved, outcome) {
        (_, ReplayOutcome::Unproven(Unproven::TimedOut | Unproven::SandboxFailure)) => {
            inconclusive("follow_up_inconclusive", 1)
        }
        (Some(count), _) if count > 0 => failed("follow_up_crashed", 1, 1),
        (Some(_), ReplayOutcome::Clean) => match hung {
            Some(0) => passed("follow_up_clean", 1),
            Some(_) => inconclusive("follow_up_hung", 1),
            None => inconclusive("follow_up_inconclusive", 1),
        },
        _ => inconclusive("follow_up_inconclusive", 1),
    }
}

/// How many inputs a honggfuzz follow-up stopped at the per-input timeout:
/// the count in the summary at the end of its log, and the one in the last
/// row of its statistics, which stands when the log was cut before its end.
/// The larger of the two, and `None` when the run left neither.
fn honggfuzz_hangs(result: &CommandResult, out: &Path) -> Option<u64> {
    let summary = hf_engine::honggfuzz::summary_timeouts(&result.stderr)
        .or_else(|| hf_engine::honggfuzz::summary_timeouts(&result.stdout));
    let statistics = match hf_engine::honggfuzz::read_stats(out) {
        Ok(stats) => stats.and_then(|stats| stats.stats.hangs),
        Err(error) => {
            tracing::warn!(path = %out.display(), %error, "follow-up statistics unreadable");
            None
        }
    };
    summary.max(statistics)
}

/// The follow-up stage's fresh corpus directory, under its working directory.
const FOLLOW_UP_CORPUS: &str = "corpus";
/// The follow-up stage's engine output directory, under its working directory.
const FOLLOW_UP_OUTPUT: &str = "out";
/// The single afl-fuzz instance of a follow-up run.
const AFL_FOLLOW_UP_INSTANCE: &str = "default";
/// Time an engine gets to wind down after its own time budget.
const FOLLOW_UP_GRACE_SECS: u64 = 15;

/// How a follow-up run reports a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FollowUpFindings {
    /// The engine stops with a failing exit status (libFuzzer).
    ExitStatus,
    /// The engine saves findings in its output tree and exits cleanly (AFL++).
    AflCrashDirectory,
    /// The engine saves findings in its output directory and exits cleanly;
    /// they are the files a crash scan of that engine's output finds.
    SavedCrashes(hf_core::engine::EngineKind),
}

/// One follow-up fuzzing run against the patched binary.
#[derive(Debug)]
struct FollowUpPlan {
    command: Vec<String>,
    env: HashMap<String, String>,
    findings: FollowUpFindings,
    /// Container shared memory the engine needs, when it needs any.
    shm_size_mb: Option<u32>,
    /// Largest file the engine must be able to write, when above the default.
    max_file_size_bytes: Option<u64>,
}

/// The follow-up run for the harness's engine, or `None` when no adapter is
/// wired for it here. `patched` and `retained_corpus` are sandbox paths.
///
/// `run` is the configuration of the run that found the crash. A libFuzzer
/// follow-up looks for leaks only when that run did: the follow-up asks
/// whether the patch left a finding of the kind the run could make, and a
/// leak the run never looked for is not one. AFL++ and honggfuzz turn leak
/// detection off themselves.
fn follow_up_plan(
    spec: &RemediationVerificationSpec,
    harness: &Harness,
    run: Option<&hf_core::engine::FuzzRunConfig>,
    patched: &str,
    retained_corpus: &str,
) -> Result<Option<FollowUpPlan>, ClassifiedError> {
    use hf_core::engine::{EngineKind, FuzzRunConfig};

    // One instance, the approved duration and seed, the harness's sanitizer.
    let follow_up_config = |engine: EngineKind, stdin_input: bool| FuzzRunConfig {
        harness_id: harness.id,
        engine,
        duration: Some(std::time::Duration::from_secs(spec.follow_up_fuzz_seconds)),
        max_mem_mb: spec.max_mem_mb,
        max_cpus: 1,
        seed_corpus: None,
        sanitizer: harness.sanitizer,
        env: Vec::new(),
        extra_args: Vec::new(),
        seed: Some(spec.seed),
        replay_of: None,
        input_manifest_sha256: None,
        input_timeout: Some(std::time::Duration::from_secs(spec.replay_timeout_secs)),
        resume: false,
        cmplog: false,
        stdin_input,
        // The follow-up engines are the native ones; none selects a Go test.
        fuzz_test: None,
    };
    match spec.engine {
        EngineKind::LibFuzzer => {
            // libFuzzer's flag stops its check after each input, the
            // sanitizer's setting the one at exit; a leaking target ends the
            // run cleanly only under both.
            let leaks_off = run.is_some_and(|run| !hf_engine::libfuzzer::detects_leaks(run));
            let mut command = vec![
                patched.to_owned(),
                format!("-max_total_time={}", spec.follow_up_fuzz_seconds),
                format!("-seed={}", hf_engine::seed::engine_seed(spec.seed)),
            ];
            // libFuzzer's default memory limit is the default sandbox limit,
            // whatever the run was held to: a patched target that used more
            // memory than the run allowed would pass, and one above the
            // sandbox limit would be killed there with no report. The
            // follow-up is one process, so it is held to the limit one
            // process of the run's configuration gets (the caller's own
            // `-rss_limit_mb`, or the one derived from the run's whole
            // sandbox), and never to more than its own sandbox leaves room
            // for. The share a run in fork mode gave each child is not used:
            // one long-lived process holding the whole retained corpus would
            // end a correct change there. A run without a memory limit gets
            // no flag, and libFuzzer's default applies as it did.
            let own_limit =
                hf_engine::libfuzzer::memory_limit_mb(&follow_up_config(spec.engine, false));
            let as_one_process = run.map(|run| FuzzRunConfig {
                max_cpus: 1,
                ..run.clone()
            });
            let memory_limit = match as_one_process.as_ref() {
                Some(run) => hf_engine::libfuzzer::memory_limit_mb(run)
                    .map(|limit| own_limit.map_or(limit, |own| own.min(limit))),
                None => own_limit,
            };
            if let Some(limit) = memory_limit {
                command.push(format!("-rss_limit_mb={limit}"));
            }
            // libFuzzer holds one allocation to its memory limit unless the
            // run gave another. It applies either only with its leak
            // detection on, which is when it installs its allocation hook
            // (`allocation_limit_mb`); a follow-up started without it could
            // not apply the flag.
            let per_allocation = as_one_process
                .as_ref()
                .filter(|_| !leaks_off)
                .and_then(hf_engine::libfuzzer::allocation_limit_mb)
                .filter(|allocation| memory_limit.is_none_or(|limit| *allocation < limit));
            if let Some(allocation) = per_allocation {
                command.push(format!("-malloc_limit_mb={allocation}"));
            }
            let mut env = HashMap::new();
            if leaks_off {
                command.push("-detect_leaks=0".to_owned());
                env.insert(
                    "ASAN_OPTIONS".to_owned(),
                    crate::repro::LEAK_DETECTION_OFF.to_owned(),
                );
            }
            // libFuzzer writes into its first corpus directory.
            command.push(format!("{SANDBOX_WORK}/{FOLLOW_UP_CORPUS}"));
            command.push(retained_corpus.to_owned());
            Ok(Some(FollowUpPlan {
                command,
                env,
                findings: FollowUpFindings::ExitStatus,
                shm_size_mb: None,
                max_file_size_bytes: None,
            }))
        }
        EngineKind::AflPlusPlus => {
            // The same adapter, environment and input delivery as a campaign
            // of this harness (ENGINE_ADAPTER_STANDARD section 3.2).
            let config = follow_up_config(
                EngineKind::AflPlusPlus,
                hf_harness::persistent::is_persistent_source(&harness.source),
            );
            let command = hf_engine::afl::build_run_args(
                &config,
                patched,
                retained_corpus,
                &format!("{SANDBOX_WORK}/{FOLLOW_UP_OUTPUT}"),
            )?;
            Ok(Some(FollowUpPlan {
                command,
                env: hf_engine::runner::run_env(EngineKind::AflPlusPlus, &config)?,
                findings: FollowUpFindings::AflCrashDirectory,
                shm_size_mb: None,
                max_file_size_bytes: None,
            }))
        }
        EngineKind::Honggfuzz => {
            // The same adapter, environment and sandbox allowances as a
            // campaign of this harness. honggfuzz reads the retained corpus
            // and writes what it keeps, and what it finds, to its output.
            let config = follow_up_config(EngineKind::Honggfuzz, false);
            let command = hf_engine::honggfuzz::build_run_args(
                &config,
                patched,
                retained_corpus,
                &format!("{SANDBOX_WORK}/{FOLLOW_UP_OUTPUT}"),
            )?;
            Ok(Some(FollowUpPlan {
                command,
                env: hf_engine::runner::run_env(EngineKind::Honggfuzz, &config)?,
                findings: FollowUpFindings::SavedCrashes(EngineKind::Honggfuzz),
                shm_size_mb: Some(hf_engine::honggfuzz::SHARED_MEMORY_MB),
                max_file_size_bytes: Some(hf_engine::runner::run_file_size_limit_bytes(
                    EngineKind::Honggfuzz,
                )),
            }))
        }
        EngineKind::Syzkaller
        | EngineKind::GoNative
        | EngineKind::Atheris
        | EngineKind::Jazzer
        | EngineKind::JazzerJs => Ok(None),
    }
}

/// Findings `engine` saved in its output directory `out`, as a crash scan of
/// that engine's output counts them. `None` when the directory cannot be read.
fn saved_engine_crashes(engine: hf_core::engine::EngineKind, out: &Path) -> Option<usize> {
    match hf_crash::ingest_for_engine(out, engine, Uuid::nil(), Uuid::nil()) {
        Ok(result) => Some(result.crashes.len()),
        Err(error) => {
            tracing::warn!(path = %out.display(), %error, "follow-up crash scan failed");
            None
        }
    }
}

/// Inputs afl-fuzz saved in `directory`, its `crashes` or its `hangs`: the
/// `id:...` files, not its README. `None` when the directory cannot be read:
/// afl-fuzz creates both when it starts fuzzing, so a run without one did
/// not fuzz.
fn saved_afl_inputs(directory: &Path) -> Option<usize> {
    match std::fs::read_dir(directory) {
        Ok(entries) => Some(
            entries
                .flatten()
                .filter(|entry| entry.file_name().to_string_lossy().starts_with("id:"))
                .count(),
        ),
        Err(error) => {
            tracing::warn!(path = %directory.display(), %error, "follow-up output directory unreadable");
            None
        }
    }
}

#[cfg(test)]
mod replay_outcome_tests {
    use super::*;

    fn completed(exit_code: i32, stderr: &str) -> CommandResult {
        CommandResult {
            exit_code,
            stdout: String::new(),
            stderr: stderr.to_owned(),
            workspace: PathBuf::from("/work"),
            termination: CommandTermination::Completed,
        }
    }

    const ASAN_REPORT: &str = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n\
                               SUMMARY: AddressSanitizer: heap-buffer-overflow /work/parser.c:3:5\n";

    #[test]
    fn the_sandbox_reporting_its_own_failure_is_not_a_crash() {
        for code in [-1, 125, 126, 127] {
            assert_eq!(
                replay_outcome(
                    &completed(code, "docker: Error response from daemon"),
                    None,
                    false
                ),
                ReplayOutcome::Unproven(Unproven::SandboxFailure),
                "exit {code}"
            );
        }
    }

    #[test]
    fn a_kill_is_a_crash_only_when_the_finding_is_a_memory_limit_kill() {
        assert_eq!(
            replay_outcome(&completed(137, ""), None, false),
            ReplayOutcome::Unproven(Unproven::Unattributed)
        );
        assert_eq!(
            replay_outcome(&completed(137, ""), None, true),
            ReplayOutcome::Crashed
        );
        assert_eq!(
            replay_outcome(&completed(137, ASAN_REPORT), None, false),
            ReplayOutcome::Crashed,
            "a report printed before the kill is the crash"
        );
        assert!(is_memory_kill_finding(
            &hf_crash::classify(hf_crash::OOM_KILL_MARKER).1
        ));
        assert!(!is_memory_kill_finding(&"1".repeat(64)));
    }

    #[test]
    fn a_crash_is_a_fault_report_or_a_fault_signal() {
        assert_eq!(
            replay_outcome(&completed(1, ASAN_REPORT), None, false),
            ReplayOutcome::Crashed
        );
        assert_eq!(
            replay_outcome(&completed(139, ""), None, false),
            ReplayOutcome::Crashed
        );
        assert_eq!(
            replay_outcome(&completed(134, ""), None, false),
            ReplayOutcome::Crashed
        );
        assert_eq!(
            replay_outcome(&completed(1, "usage: parser FILE"), None, false),
            ReplayOutcome::Unproven(Unproven::Unattributed)
        );
        assert_eq!(
            replay_outcome(&completed(0, ""), None, false),
            ReplayOutcome::Clean
        );
        let mut timed_out = completed(-1, "");
        timed_out.termination = CommandTermination::TimedOut;
        assert_eq!(
            replay_outcome(&timed_out, None, false),
            ReplayOutcome::Unproven(Unproven::TimedOut)
        );
    }

    /// honggfuzz stops an input at the per-input timeout without a report.
    /// The replay through it then ends with its own status, which is a
    /// timeout of the stage and never a clean replay: a patch that turns the
    /// crash into a hang must not pass the patched replay.
    #[test]
    fn a_replay_through_honggfuzz_that_timed_out_is_a_timeout() {
        let timed_out = completed(
            hf_engine::honggfuzz::LOOP_REPLAY_TIMED_OUT_EXIT,
            hf_engine::honggfuzz::LOOP_REPLAY_TIMEOUT_NOTE,
        );
        assert_eq!(
            replay_outcome(&timed_out, None, false),
            ReplayOutcome::Unproven(Unproven::TimedOut)
        );
        // The status alone, from a program started by itself, is its own.
        assert_eq!(
            replay_outcome(
                &completed(hf_engine::honggfuzz::LOOP_REPLAY_TIMED_OUT_EXIT, ""),
                None,
                false
            ),
            ReplayOutcome::Unproven(Unproven::Unattributed)
        );
    }

    /// honggfuzz names a saved input after the signal of its run; a driver
    /// that echoes that name has not reported a fault.
    #[test]
    fn the_input_name_is_not_a_fault_report() {
        let name = "SIGSEGV.PC.aaaa.STACK.1f57aa010.CODE.1.ADDR.0.INSTR.mov.fuzz";
        let echoed = completed(1, &format!("Running: /evidence/out/{name}\n"));
        assert_eq!(
            replay_outcome(&echoed, Some(name), false),
            ReplayOutcome::Unproven(Unproven::Unattributed)
        );
    }

    #[test]
    fn only_the_tools_own_failure_statuses_fail_a_patch_or_build() {
        let end = |code: i32| step_end(Ok(completed(code, "")), "build");
        assert!(matches!(end(0), StepEnd::Succeeded));
        assert!(matches!(end(1), StepEnd::Failed));
        assert!(matches!(end(2), StepEnd::Failed));
        for code in [-1, 125, 126, 127] {
            assert!(
                matches!(end(code), StepEnd::Unproven(Unproven::SandboxFailure)),
                "exit {code}"
            );
        }
        assert!(matches!(
            end(137),
            StepEnd::Unproven(Unproven::Unattributed)
        ));
        assert!(matches!(
            step_end(Err(ClassifiedError::Sandbox("down".to_owned())), "build"),
            StepEnd::Unproven(Unproven::SandboxFailure)
        ));
    }

    #[test]
    fn a_follow_up_the_sandbox_ended_does_not_count_its_saved_findings() {
        let sandbox = ReplayOutcome::Unproven(Unproven::SandboxFailure);
        assert_eq!(
            saved_findings_verdict(Some(1), Some(0), sandbox).status,
            VerificationStageStatus::Inconclusive
        );
        let unattributed = ReplayOutcome::Unproven(Unproven::Unattributed);
        assert_eq!(
            saved_findings_verdict(Some(1), Some(0), unattributed).status,
            VerificationStageStatus::Failed
        );
        assert_eq!(
            saved_findings_verdict(Some(0), Some(0), unattributed).status,
            VerificationStageStatus::Inconclusive
        );
        assert_eq!(
            saved_findings_verdict(Some(0), Some(0), ReplayOutcome::Clean).status,
            VerificationStageStatus::Passed
        );
    }
}

#[cfg(test)]
mod follow_up_tests {
    use super::*;
    use hf_core::engine::EngineKind;

    fn spec(engine: EngineKind) -> RemediationVerificationSpec {
        RemediationVerificationSpec {
            schema_version: 1,
            engine,
            replay_timeout_secs: 30,
            max_regression_cases: 10,
            follow_up_fuzz_seconds: 60,
            max_mem_mb: 512,
            max_cpus: 1,
            seed: 7,
        }
    }

    /// A harness that owns its honggfuzz loop reads nothing when it is started
    /// by itself, so `[binary, input]` could only end inconclusive. Its
    /// replays go through honggfuzz; every other binary is started as before.
    #[test]
    fn a_honggfuzz_loop_harness_is_verified_through_honggfuzz() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("reproducer");
        std::fs::write(&input, [0_u8; 71]).unwrap();
        let owns_loop = harness(
            EngineKind::Honggfuzz,
            "int main(void) { for (;;) { const unsigned char *b; unsigned long n; HF_ITER(&b, &n); } }",
        );
        assert_eq!(
            replay_command(
                harness_replay(&owns_loop, None),
                "/work/fuzz".to_owned(),
                "/work/in".to_owned(),
                &input
            ),
            hf_engine::honggfuzz::build_loop_replay_command("/work/fuzz", "/work/in", None, 71)
        );
        assert!(harness_replay(&owns_loop, None).env().is_empty());
        // The replay runs under the per-input timeout the run was fuzzed
        // with, as a scan's does, where it used the replay default.
        let timeout = std::time::Duration::from_secs(9);
        let mut run = run_config(EngineKind::Honggfuzz);
        run.input_timeout = Some(timeout);
        assert_eq!(
            replay_command(
                harness_replay(&owns_loop, Some(&run)),
                "/work/fuzz".to_owned(),
                "/work/in".to_owned(),
                &input
            ),
            hf_engine::honggfuzz::build_loop_replay_command(
                "/work/fuzz",
                "/work/in",
                Some(timeout),
                71
            )
        );
        for engine in [
            EngineKind::Honggfuzz,
            EngineKind::AflPlusPlus,
            EngineKind::LibFuzzer,
        ] {
            let driven = harness(
                engine,
                "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }",
            );
            assert_eq!(
                replay_command(
                    harness_replay(&driven, None),
                    "/work/fuzz".to_owned(),
                    "/work/in".to_owned(),
                    &input
                ),
                ["/work/fuzz", "/work/in"],
                "{engine:?}"
            );
        }
        // The status of a replay that did not run is one the outcome already
        // reads as the sandbox failing, never as a clean replay.
        assert!(
            SANDBOX_FAILURE_EXIT_CODES.contains(&hf_engine::honggfuzz::LOOP_REPLAY_NOT_RUN_EXIT)
        );
    }

    /// A harness that owns its AFL++ loop reads standard input outside AFL++.
    /// Started as `[binary, input]`, a project's own such harness reads
    /// nothing and exits 0 (measured 2026-12-22, fuzz-sandbox 0.2.4), so the
    /// original replay could not reproduce. It is fed the way the service's
    /// other replays feed it: by name and on standard input, with a sanitizer
    /// report for an `abort`.
    #[test]
    fn an_afl_loop_harness_is_verified_on_standard_input() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("reproducer");
        std::fs::write(&input, b"crash").unwrap();
        let owns_loop = harness(
            EngineKind::AflPlusPlus,
            "int main(void) { while (__AFL_LOOP(1000)) {} return 0; }",
        );
        assert_eq!(
            replay_command(
                harness_replay(&owns_loop, None),
                "/work/fuzz".to_owned(),
                "/work/in".to_owned(),
                &input
            ),
            [
                "sh",
                "-c",
                "exec \"$0\" \"$1\" < \"$1\"",
                "/work/fuzz",
                "/work/in"
            ]
        );
        let env = harness_replay(&owns_loop, None).env();
        for sanitizer in ["ASAN_OPTIONS", "UBSAN_OPTIONS", "MSAN_OPTIONS"] {
            assert!(
                env.get(sanitizer)
                    .is_some_and(|options| options.split(':').any(|o| o == "handle_abort=1")),
                "{sanitizer}: {env:?}"
            );
        }
        let spec = spec(EngineKind::AflPlusPlus);
        let limits = replay_limits(harness_replay(&owns_loop, None), &spec);
        assert_eq!(limits.env, env);
        assert_eq!(limits.max_duration_secs, spec.replay_timeout_secs);
        assert_eq!(limits.max_mem_mb, spec.max_mem_mb);
    }

    /// AFL++ and honggfuzz fuzz with leak detection off, and so does a
    /// libFuzzer run in fork mode. A fixed target that leaks on every input
    /// must not read as still crashing: the patched replay of such a binary
    /// exits 1 with a `LeakSanitizer` report unless leak detection is off for
    /// it too (measured 2026-12-23, fuzz-sandbox 0.2.4).
    #[test]
    fn a_leak_the_run_did_not_look_for_is_not_read_as_the_crash() {
        const ENTRY: &str =
            "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }";
        let leaks_off = |harness: &Harness, run: &hf_core::engine::FuzzRunConfig| {
            let limits = replay_limits(harness_replay(harness, Some(run)), &spec(harness.engine));
            limits.env.get("ASAN_OPTIONS").cloned()
        };
        for engine in [EngineKind::AflPlusPlus, EngineKind::Honggfuzz] {
            assert_eq!(
                leaks_off(&harness(engine, ENTRY), &run_config(engine)).as_deref(),
                Some("detect_leaks=0"),
                "{engine:?}"
            );
        }
        let owns_loop = harness(
            EngineKind::AflPlusPlus,
            "int main(void) { while (__AFL_LOOP(1000)) {} return 0; }",
        );
        assert_eq!(
            leaks_off(&owns_loop, &run_config(EngineKind::AflPlusPlus)).as_deref(),
            Some("handle_abort=1:detect_leaks=0")
        );
        // libFuzzer looks for leaks while it fuzzes, and a leak is one of
        // its findings; in fork mode it does not.
        let libfuzzer = harness(EngineKind::LibFuzzer, ENTRY);
        let single = run_config(EngineKind::LibFuzzer);
        assert_eq!(leaks_off(&libfuzzer, &single), None);
        let mut forked = run_config(EngineKind::LibFuzzer);
        forked.max_cpus = 4;
        assert_eq!(
            leaks_off(&libfuzzer, &forked).as_deref(),
            Some("detect_leaks=0")
        );
    }

    fn run_config(engine: EngineKind) -> hf_core::engine::FuzzRunConfig {
        serde_json::from_value(serde_json::json!({
            "harness_id": Uuid::nil(), "engine": engine,
            "duration": {"secs": 1, "nanos": 0}, "max_mem_mb": 512, "max_cpus": 1,
            "seed_corpus": null, "sanitizer": "Address", "env": [], "extra_args": []
        }))
        .unwrap()
    }

    fn harness(engine: EngineKind, source: &str) -> Harness {
        Harness {
            id: Uuid::nil(),
            target_id: Uuid::nil(),
            engine,
            source: source.to_owned(),
            language: hf_core::target::TargetLanguage::C,
            build_cmd: hf_core::harness::BuildCommand {
                compiler: "afl-clang-fast".to_owned(),
                args: Vec::new(),
                output: PathBuf::from("/host/workspace/fuzz_parse"),
                extra_flags: Vec::new(),
            },
            sanitizer: hf_core::target::Sanitizer::Address,
            status: hf_core::harness::HarnessStatus::Promoted,
            smoke_run: None,
            cmplog: None,
            custom_mutator: None,
        }
    }

    /// The follow-up stage ran libFuzzer flags against every harness. An
    /// AFL++ binary started that way does not fuzz, so the stage could not
    /// say anything about an AFL++ finding's fix.
    #[test]
    fn an_afl_harness_is_followed_up_with_afl_fuzz_through_its_adapter() {
        let driver =
            "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }";
        let plan = follow_up_plan(
            &spec(EngineKind::AflPlusPlus),
            &harness(EngineKind::AflPlusPlus, driver),
            None,
            "/patched/fuzz_parse",
            "/evidence/corpus",
        )
        .unwrap()
        .expect("AFL++ has a follow-up run");
        assert_eq!(plan.command[0], "afl-fuzz");
        let joined = plan.command.join(" ");
        assert!(
            joined.contains("-i /evidence/corpus -o /work/out -V 60"),
            "{joined}"
        );
        assert!(joined.ends_with("-- /patched/fuzz_parse @@"), "{joined}");
        assert_eq!(plan.findings, FollowUpFindings::AflCrashDirectory);
        assert_eq!(
            plan.env
                .get("AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES")
                .map(String::as_str),
            Some("1")
        );
    }

    #[test]
    fn a_loop_owning_afl_harness_keeps_its_stdin_delivery_in_the_follow_up() {
        let owns_loop = "int main(void) { while (__AFL_LOOP(1000)) { } return 0; }";
        let plan = follow_up_plan(
            &spec(EngineKind::AflPlusPlus),
            &harness(EngineKind::AflPlusPlus, owns_loop),
            None,
            "/patched/fuzz_parse",
            "/evidence/corpus",
        )
        .unwrap()
        .unwrap();
        assert!(
            plan.command
                .join(" ")
                .ends_with("-- /patched/fuzz_parse /work/out/default/.cur_input"),
            "{:?}",
            plan.command
        );
    }

    #[test]
    fn libfuzzer_writes_to_a_fresh_corpus_and_only_reads_the_retained_one() {
        let plan = follow_up_plan(
            &spec(EngineKind::LibFuzzer),
            &harness(EngineKind::LibFuzzer, ""),
            None,
            "/patched/fuzz_parse",
            "/evidence/corpus",
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            plan.command[plan.command.len() - 2..],
            ["/work/corpus".to_owned(), "/evidence/corpus".to_owned()]
        );
        assert_eq!(plan.findings, FollowUpFindings::ExitStatus);
        assert!(plan.env.is_empty(), "{:?}", plan.env);
    }

    /// The reproducer of a libFuzzer finding is its minimized input, named
    /// after the crash id. An out-of-memory finding shows only under its
    /// allocation limit: without it the original replay exits 0 and the
    /// verification ends "not reproduced" (measured 2026-12-23, fuzz-sandbox
    /// 0.2.4). The retained corpus is replayed as the run accepted it.
    #[test]
    fn the_reproducer_of_an_out_of_memory_finding_is_replayed_under_its_limit() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("5b1e.min");
        std::fs::write(&input, b"O\x40\x06").unwrap();
        let driver =
            "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }";
        let of_harness = harness_replay(&harness(EngineKind::LibFuzzer, driver), None);
        let of_finding = of_harness.reproducing_input(Path::new("/host/ws/runs/r/out/oom-1a2b"));
        assert_eq!(
            replay_command(
                of_finding,
                "/work/input/harness".to_owned(),
                "/work/triage/minimized/5b1e.min".to_owned(),
                &input
            ),
            [
                "/work/input/harness",
                "-malloc_limit_mb=1024",
                "/work/triage/minimized/5b1e.min"
            ]
        );
        assert_eq!(
            replay_command(
                of_harness,
                "/patched/fuzz_parse".to_owned(),
                "/evidence/corpus/seed".to_owned(),
                &input
            ),
            ["/patched/fuzz_parse", "/evidence/corpus/seed"]
        );
    }

    /// libFuzzer's own memory limit is 2048 MiB by default, whatever the run
    /// was held to. A follow-up without the flag let a patched target use
    /// more memory than the run allowed and pass, and one above the sandbox
    /// limit was killed there, which is inconclusive. The follow-up is one
    /// process, held to the limit one process of the run's configuration
    /// gets, and never to more than its own sandbox leaves room for. The
    /// share a run in fork mode gave each of its children is not that limit:
    /// the follow-up loads the whole retained corpus into one process that
    /// lives as long as the step, and would end a correct change there.
    #[test]
    fn a_libfuzzer_follow_up_runs_under_the_memory_limit_of_the_run() {
        let harness = harness(EngineKind::LibFuzzer, "");
        let memory_flags = |run: Option<&hf_core::engine::FuzzRunConfig>| -> Vec<String> {
            follow_up_plan(
                &spec(EngineKind::LibFuzzer),
                &harness,
                run,
                "/patched/fuzz_parse",
                "/evidence/corpus",
            )
            .unwrap()
            .unwrap()
            .command
            .into_iter()
            .filter(|arg| arg.contains("_limit_mb="))
            .collect()
        };
        // Three quarters of the 512 MiB the follow-up sandbox gets.
        assert_eq!(memory_flags(None), ["-rss_limit_mb=384"]);
        let mut run = run_config(EngineKind::LibFuzzer);
        run.max_mem_mb = 4096;
        assert_eq!(memory_flags(Some(&run)), ["-rss_limit_mb=384"]);
        // Four processes of the run shared its memory; the follow-up is one.
        run.max_mem_mb = 512;
        run.max_cpus = 4;
        assert_eq!(memory_flags(Some(&run)), ["-rss_limit_mb=384"]);
        // A run in fork mode applies no limit on one allocation, and its
        // follow-up, started without leak detection as the run was, could
        // not either.
        run.extra_args = vec!["-malloc_limit_mb=100".to_owned()];
        assert_eq!(memory_flags(Some(&run)), ["-rss_limit_mb=384"]);
        // The run's own limit on one allocation, where the run applied one.
        run.max_cpus = 1;
        assert_eq!(
            memory_flags(Some(&run)),
            ["-rss_limit_mb=384", "-malloc_limit_mb=100"]
        );
        // The caller's own memory limit of the run.
        run.extra_args = vec!["-rss_limit_mb=200".to_owned()];
        assert_eq!(memory_flags(Some(&run)), ["-rss_limit_mb=200"]);
        // A run without a memory limit gets no flag, and libFuzzer's default
        // applies as it did. Its limit on one allocation still holds.
        run.extra_args = vec!["-rss_limit_mb=0".to_owned()];
        assert!(memory_flags(Some(&run)).is_empty());
        run.extra_args = ["-rss_limit_mb=0", "-malloc_limit_mb=100"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(memory_flags(Some(&run)), ["-malloc_limit_mb=100"]);
    }

    /// The follow-up of a libFuzzer finding is one libFuzzer process, which
    /// looks for leaks by default. For a run that did not (fork mode), a
    /// patched target that leaks ended the follow-up with exit 77 and a
    /// `LeakSanitizer` report, which read as a new crash (measured
    /// 2026-12-23, fuzz-sandbox 0.2.4). Only the flag together with the
    /// sanitizer's own setting ends such a run with exit 0.
    #[test]
    fn a_libfuzzer_follow_up_looks_for_leaks_only_where_the_run_did() {
        let harness = harness(EngineKind::LibFuzzer, "");
        let plan_of = |run: &hf_core::engine::FuzzRunConfig| {
            follow_up_plan(
                &spec(EngineKind::LibFuzzer),
                &harness,
                Some(run),
                "/patched/fuzz_parse",
                "/evidence/corpus",
            )
            .unwrap()
            .unwrap()
        };
        let mut run = run_config(EngineKind::LibFuzzer);
        let single = plan_of(&run);
        assert!(single.env.is_empty(), "{:?}", single.env);
        assert!(
            !single
                .command
                .iter()
                .any(|arg| arg.contains("detect_leaks")),
            "{:?}",
            single.command
        );
        run.max_cpus = 4;
        let forked = plan_of(&run);
        assert_eq!(
            forked.env.get("ASAN_OPTIONS").map(String::as_str),
            Some("detect_leaks=0")
        );
        assert_eq!(
            forked.command[1..],
            [
                "-max_total_time=60".to_owned(),
                format!("-seed={}", hf_engine::seed::engine_seed(7)),
                "-rss_limit_mb=384".to_owned(),
                "-detect_leaks=0".to_owned(),
                "/work/corpus".to_owned(),
                "/evidence/corpus".to_owned(),
            ]
        );
    }

    /// honggfuzz is one of the three engines the design covers; its follow-up
    /// stage used to end "inconclusive", so its findings never verified.
    #[test]
    fn a_honggfuzz_harness_is_followed_up_with_honggfuzz_through_its_adapter() {
        let plan = follow_up_plan(
            &spec(EngineKind::Honggfuzz),
            &harness(EngineKind::Honggfuzz, ""),
            None,
            "/patched/fuzz_parse",
            "/evidence/corpus",
        )
        .unwrap()
        .expect("honggfuzz has a follow-up run");
        assert_eq!(plan.command[0], "honggfuzz");
        let joined = plan.command.join(" ");
        assert!(joined.contains("--run_time=60"), "{joined}");
        assert!(
            joined.contains("--input /evidence/corpus --output /work/out"),
            "{joined}"
        );
        assert!(joined.contains("--crashdir /work/out"), "{joined}");
        assert!(joined.ends_with("-- /patched/fuzz_parse"), "{joined}");
        assert_eq!(
            plan.findings,
            FollowUpFindings::SavedCrashes(EngineKind::Honggfuzz)
        );
        // honggfuzz keeps its feedback map in container shared memory.
        assert_eq!(
            plan.shm_size_mb,
            Some(hf_engine::honggfuzz::SHARED_MEMORY_MB)
        );
        assert_eq!(
            plan.max_file_size_bytes,
            Some(hf_engine::honggfuzz::SHARED_MEMORY_BYTES)
        );
    }

    #[test]
    fn an_engine_outside_the_design_has_no_follow_up_plan() {
        for engine in [
            EngineKind::Syzkaller,
            EngineKind::GoNative,
            EngineKind::Atheris,
            EngineKind::Jazzer,
            EngineKind::JazzerJs,
        ] {
            assert!(follow_up_plan(
                &spec(engine),
                &harness(engine, ""),
                None,
                "/patched/fuzz_parse",
                "/evidence/corpus",
            )
            .unwrap()
            .is_none());
        }
    }

    #[test]
    fn honggfuzz_findings_are_its_saved_crash_files_not_its_corpus() {
        let directory = tempfile::tempdir().unwrap();
        let saved = |dir: &Path| saved_engine_crashes(EngineKind::Honggfuzz, dir);
        assert_eq!(saved(directory.path()), Some(0));
        std::fs::write(
            directory.path().join("0a1b2c3d.00000004.honggfuzz.cov"),
            "seed",
        )
        .unwrap();
        std::fs::write(directory.path().join("honggfuzz-stats.csv"), "").unwrap();
        assert_eq!(saved(directory.path()), Some(0));
        std::fs::write(
            directory
                .path()
                .join("SIGSEGV.PC.aaaa.STACK.1f57aa010.CODE.1.ADDR.0.INSTR.mov.fuzz"),
            "boom",
        )
        .unwrap();
        assert_eq!(saved(directory.path()), Some(1));
    }

    #[test]
    fn only_saved_afl_findings_count_as_crashes() {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("README.txt"), "").unwrap();
        assert_eq!(saved_afl_inputs(directory.path()), Some(0));
        std::fs::write(directory.path().join("id:000000,sig:06,src:000001"), "x").unwrap();
        assert_eq!(saved_afl_inputs(directory.path()), Some(1));
    }

    /// AFL++ and honggfuzz keep fuzzing after an input that ran past the
    /// per-input timeout and exit cleanly: afl-fuzz saves it under `hangs`,
    /// honggfuzz only counts it (measured 2026-12-24, fuzz-sandbox 0.2.4). A
    /// patched build that hangs is not proven, and nothing says the change
    /// caused the hang, so the stage neither passes nor rejects.
    #[test]
    fn a_follow_up_that_recorded_a_hang_does_not_pass() {
        let verdict = saved_findings_verdict(Some(0), Some(1), ReplayOutcome::Clean);
        assert_eq!(verdict.status, VerificationStageStatus::Inconclusive);
        assert_eq!(verdict.detail_code, "follow_up_hung");
        // A saved crash still rejects the change, whatever else was seen.
        let verdict = saved_findings_verdict(Some(1), Some(1), ReplayOutcome::Clean);
        assert_eq!(verdict.status, VerificationStageStatus::Failed);
        assert_eq!(verdict.detail_code, "follow_up_crashed");
        // Without the engine's own count the run did not say it finished
        // every input.
        let verdict = saved_findings_verdict(Some(0), None, ReplayOutcome::Clean);
        assert_eq!(verdict.status, VerificationStageStatus::Inconclusive);
        assert_eq!(verdict.detail_code, "follow_up_inconclusive");
        let verdict = saved_findings_verdict(Some(0), Some(0), ReplayOutcome::Clean);
        assert_eq!(verdict.status, VerificationStageStatus::Passed);
    }

    #[test]
    fn honggfuzz_hangs_are_read_from_its_summary_or_its_statistics() {
        let out = tempfile::tempdir().unwrap();
        let summary = |timeouts: u64| {
            format!("Summary iterations:20 time:13 speed:1 crashes_count:0 timeout_count:{timeouts} new_units_added:1\n")
        };
        let result = |stderr: &str| CommandResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: stderr.to_owned(),
            workspace: PathBuf::from("/work"),
            termination: CommandTermination::Completed,
        };
        // Neither the summary nor a statistics row: the run did not say.
        assert_eq!(honggfuzz_hangs(&result(""), out.path()), None);
        assert_eq!(honggfuzz_hangs(&result(&summary(0)), out.path()), Some(0));
        assert_eq!(honggfuzz_hangs(&result(&summary(6)), out.path()), Some(6));
        // The statistics count stands when the log was cut before its end.
        std::fs::write(
            out.path().join(hf_core::engine::HONGGFUZZ_STATS_FILE),
            "# unix_time, last_cov_update, total_exec, exec_per_sec, crashes, unique_crashes, hangs, edge_cov, block_cov\n\
             1798092465, 1798092465, 20, 1, 0, 0, 5, 3, 0\n",
        )
        .unwrap();
        assert_eq!(honggfuzz_hangs(&result(""), out.path()), Some(5));
        assert_eq!(honggfuzz_hangs(&result(&summary(0)), out.path()), Some(5));
        assert_eq!(honggfuzz_hangs(&result(&summary(6)), out.path()), Some(6));
    }

    /// afl-fuzz creates its crash directory when it starts fuzzing. Without
    /// it the run did not fuzz, so a clean exit proves nothing about the patch.
    #[test]
    fn a_follow_up_without_an_afl_crash_directory_is_not_clean() {
        let directory = tempfile::tempdir().unwrap();
        let missing = saved_afl_inputs(&directory.path().join("missing"));
        assert_eq!(missing, None);
        let verdict = saved_findings_verdict(missing, Some(0), ReplayOutcome::Clean);
        assert_eq!(verdict.status, VerificationStageStatus::Inconclusive);
    }
}
