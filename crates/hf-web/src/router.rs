//! Axum router with REST endpoints + SSE streaming.
//!
//! Mirrors the `y-web` pattern: routes are grouped, SSE events are broadcast
//! via a `tokio::sync::broadcast` channel, and the router matches the
//! `httpTransport.ts` `COMMAND_MAP` used by the web-mode frontend.

use axum::extract::{Json, Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use tokio::sync::broadcast;

use hf_service::scheduler::{CampaignSchedulerError, RecoveryPublicError, RecoveryPublicErrorCode};
use hf_service::{
    ClassifiedError, EngineKind, FuzzProgress, Message, Role, RunCancelOutcome, RunLifecycleStatus,
    ServiceContainer, SessionId, TargetLanguage,
};

use crate::security::{redact_config_text, redact_public_json};
use crate::WebSecurityConfig;
use hf_service::workflow_approval::{with_user_approval, ExplicitAction};

mod allocation;
#[cfg(feature = "binary-only-fuzzing")]
mod binary_routes;
mod parity_routes;

const SSE_CHANNEL_CAPACITY: usize = 256;
const MAX_SSE_EVENT_BYTES: usize = 64 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 1024 * 1024;

// ---------------------------------------------------------------------------
// AppState
// ---------------------------------------------------------------------------

/// Shared application state injected into every handler via axum `State`.
#[derive(Clone)]
pub struct AppState {
    pub container: ServiceContainer,
    event_tx: broadcast::Sender<SseEvent>,
    /// Approval prompts of web chat turns waiting for a browser answer.
    pending_approvals: std::sync::Arc<hf_service::approval::PendingApprovals>,
    security: WebSecurityConfig,
    integration_configs: hf_service::config::IntegrationConfigStore,
    #[cfg(feature = "automotive-scapy")]
    automotive_configs: hf_service::config::AutomotiveConfigStore,
    /// Campaign scheduler, when started (present in `build_bootstrapped`, absent
    /// in bare test states). Schedule endpoints degrade to empty results when
    /// `None`.
    pub scheduler: Option<std::sync::Arc<hf_service::scheduler::CampaignScheduler>>,
}

impl AppState {
    /// Create a new `AppState` with a service container (no scheduler).
    #[must_use]
    pub fn new(container: ServiceContainer) -> Self {
        let (event_tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
        Self {
            container,
            event_tx,
            pending_approvals: std::sync::Arc::default(),
            security: WebSecurityConfig::deny_all(),
            integration_configs: hf_service::config::IntegrationConfigStore::default(),
            #[cfg(feature = "automotive-scapy")]
            automotive_configs: hf_service::config::AutomotiveConfigStore::default(),
            scheduler: None,
        }
    }

    /// Use an isolated directory for typed integration configuration.
    ///
    /// Production uses the service-resolved config directory. Tests and
    /// embedders can override it without mutating process-global environment.
    #[must_use]
    pub fn with_integration_config_dir(mut self, directory: impl Into<PathBuf>) -> Self {
        let directory = directory.into();
        self.integration_configs =
            hf_service::config::IntegrationConfigStore::new(directory.clone());
        #[cfg(feature = "automotive-scapy")]
        {
            self.automotive_configs = hf_service::config::AutomotiveConfigStore::new(directory);
        }
        self
    }

    /// Attach a started campaign scheduler.
    #[must_use]
    pub fn with_scheduler(
        mut self,
        scheduler: std::sync::Arc<hf_service::scheduler::CampaignScheduler>,
    ) -> Self {
        self.scheduler = Some(scheduler);
        self
    }

    /// Project approval for the work-order routes, which are its only caller.
    #[cfg(feature = "harness-work-order")]
    pub(crate) fn approve_project(
        &self,
        requested: &std::path::Path,
    ) -> Result<PathBuf, crate::security::PathPolicyError> {
        self.security.approve_project(requested)
    }

    /// Publish one bounded SSE event.
    ///
    /// The event is serialized before entering the broadcast channel so a
    /// single malformed log line cannot consume unbounded memory per receiver.
    /// A missing receiver is not an error: producers may emit before a browser
    /// subscribes. A producer that needs a reader uses [`Self::deliver_event`].
    ///
    /// # Errors
    /// Returns [`PublishEventError`] when the serialized event exceeds the
    /// transport limit.
    pub fn publish_event(&self, event: SseEvent) -> Result<(), PublishEventError> {
        match self.deliver_event(event) {
            // Progress and lifecycle events are a live view; one emitted while
            // no browser is subscribed has nobody to inform and is dropped.
            Err(PublishEventError::NoSubscriber) => Ok(()),
            outcome => outcome,
        }
    }

    /// Publish one bounded SSE event that must reach at least one connected
    /// `/events` client, such as an approval prompt waiting for an answer.
    ///
    /// # Errors
    /// Returns [`PublishEventError::NoSubscriber`] when no client is
    /// connected, and the [`Self::publish_event`] errors otherwise.
    pub fn deliver_event(&self, event: SseEvent) -> Result<(), PublishEventError> {
        let mut size_writer = EventSizeWriter::new(MAX_SSE_EVENT_BYTES);
        if serde_json::to_writer(&mut size_writer, &event).is_err() {
            if size_writer.exceeded {
                return Err(PublishEventError::TooLarge {
                    size: size_writer.size,
                    limit: MAX_SSE_EVENT_BYTES,
                });
            }
            return Err(PublishEventError::Serialization);
        }
        // A broadcast send fails only when no receiver is subscribed; the
        // error carries the unsent event, which is discarded here.
        self.event_tx
            .send(event)
            .map(drop)
            .map_err(|_unsent| PublishEventError::NoSubscriber)
    }
}

struct EventSizeWriter {
    size: usize,
    limit: usize,
    exceeded: bool,
}

impl EventSizeWriter {
    fn new(limit: usize) -> Self {
        Self {
            size: 0,
            limit,
            exceeded: false,
        }
    }
}

impl std::io::Write for EventSizeWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.size = self.size.saturating_add(bytes.len());
        if self.size > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::other("SSE event exceeds size limit"));
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Failure to enqueue a bounded SSE event.
#[derive(Debug, thiserror::Error)]
pub enum PublishEventError {
    /// The event could not be serialized.
    #[error("SSE event could not be serialized")]
    Serialization,
    /// The event exceeded the per-message transport limit.
    #[error("SSE event is {size} bytes; limit is {limit} bytes")]
    TooLarge { size: usize, limit: usize },
    /// No `/events` client was connected to receive the event.
    #[error("no SSE client is connected to /events")]
    NoSubscriber,
}

// ---------------------------------------------------------------------------
// SSE events
// ---------------------------------------------------------------------------

/// Unified SSE event enum broadcast to all connected clients.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", content = "data")]
pub enum SseEvent {
    /// `run:progress` -- a fuzz run progress event.
    RunProgress {
        /// Durable service-owned run id, when the producer has one.
        #[serde(skip_serializing_if = "Option::is_none")]
        run_id: Option<String>,
        kind: String,
        data: serde_json::Value,
    },
    /// `triage:progress` -- one interactive crash scan.
    ScanProgress(hf_service::ScanProgress),
    /// `run:status` -- one run changed lifecycle state.
    RunStatus { run_id: String, status: String },
    /// `campaign:health` -- one newly retained health condition.
    #[cfg(feature = "campaign-health")]
    CampaignHealth {
        owner: hf_service::RunOwnerView,
        event: Box<hf_service::HealthEvent>,
    },
    /// `fuzz:stage` -- a "Fuzz this project" preparation stage or harness step.
    FuzzStage(hf_service::FuzzStageView),
    /// `fuzz:log` -- one build or repair output line of a preparation.
    FuzzLog { line: String },
    /// `stream:lagged` -- this subscriber fell behind the bounded channel.
    StreamLagged { dropped: u64 },
    /// `chat:permission_request` -- a chat turn waits for an approval answer.
    PermissionRequest(hf_service::approval::PermissionRequest),
    /// `chat:permission_closed` -- an approval prompt is no longer pending.
    PermissionClosed(hf_service::approval::PermissionClosed),
    /// `chat:event` -- one step of a running chat turn (reasoning, a tool
    /// call, its result), the event the desktop shell emits under this name.
    ChatEvent(hf_service::AgentEvent),
    /// `campaign:progress` -- one progress event of a campaign or CI gate,
    /// the `{type, data}` payload the desktop shell emits under this name.
    CampaignProgress(serde_json::Value),
    /// `campaign:crash` -- a scheduled campaign found crashes, the notice the
    /// desktop shell emits under this name.
    CampaignCrash(hf_service::scheduler::CampaignNotice),
}

impl SseEvent {
    fn event_name(&self) -> &'static str {
        match self {
            SseEvent::RunProgress { .. } => "run:progress",
            SseEvent::ScanProgress(_) => "triage:progress",
            SseEvent::RunStatus { .. } => "run:status",
            #[cfg(feature = "campaign-health")]
            SseEvent::CampaignHealth { .. } => "campaign:health",
            SseEvent::FuzzStage(_) => "fuzz:stage",
            SseEvent::FuzzLog { .. } => "fuzz:log",
            SseEvent::StreamLagged { .. } => "stream:lagged",
            SseEvent::PermissionRequest(_) => hf_service::approval::PERMISSION_REQUEST_EVENT,
            SseEvent::PermissionClosed(_) => hf_service::approval::PERMISSION_CLOSED_EVENT,
            SseEvent::ChatEvent(_) => "chat:event",
            SseEvent::CampaignProgress(_) => "campaign:progress",
            SseEvent::CampaignCrash(_) => "campaign:crash",
        }
    }
}

// ---------------------------------------------------------------------------
// Error helper
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: String,
}

#[derive(Debug, Serialize)]
struct RecoveryErrorResponse {
    code: RecoveryPublicErrorCode,
    error: &'static str,
}

type ApiResult<T> = Result<Json<T>, (StatusCode, Json<ErrorResponse>)>;
type ApiError = (StatusCode, Json<ErrorResponse>);
type RecoveryApiResult<T> = Result<Json<T>, (StatusCode, Json<RecoveryErrorResponse>)>;
type RecoveryApiError = (StatusCode, Json<RecoveryErrorResponse>);

fn map_err<E: std::fmt::Display>(
    status: StatusCode,
) -> impl Fn(E) -> (StatusCode, Json<ErrorResponse>) {
    move |e| {
        (
            status,
            Json(ErrorResponse {
                error: e.to_string(),
            }),
        )
    }
}

fn classified_api_error(error: impl Into<ClassifiedError>) -> ApiError {
    let error = error.into();
    let message = error.to_string();
    let status = match &error {
        ClassifiedError::Validation(_) => StatusCode::BAD_REQUEST,
        ClassifiedError::Harness(_) | ClassifiedError::Engine(_) => {
            StatusCode::UNPROCESSABLE_ENTITY
        }
        ClassifiedError::Provider(_) => StatusCode::BAD_GATEWAY,
        ClassifiedError::Sandbox(_) => StatusCode::SERVICE_UNAVAILABLE,
        ClassifiedError::Timeout => StatusCode::GATEWAY_TIMEOUT,
        // The operator stopped the operation; the request did not fail.
        ClassifiedError::Cancelled => StatusCode::CONFLICT,
        ClassifiedError::Storage(_) | ClassifiedError::Internal(_) => {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    };
    (status, Json(ErrorResponse { error: message }))
}

fn scheduler_api_error(error: CampaignSchedulerError) -> ApiError {
    match error {
        CampaignSchedulerError::ProjectAccessDenied => (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "schedule project is outside approved roots".to_owned(),
            }),
        ),
        CampaignSchedulerError::OccurrenceNotFound(message) => (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse { error: message }),
        ),
        CampaignSchedulerError::OccurrenceConflict(message) => {
            (StatusCode::CONFLICT, Json(ErrorResponse { error: message }))
        }
        CampaignSchedulerError::DurabilityUnavailable(message) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ErrorResponse { error: message }),
        ),
        other => classified_api_error(other),
    }
}

/// The failure for a scheduler mutation when no scheduler is attached: the
/// mutation did not take effect, so it must not report success (2.16). Same
/// `unavailable` condition (HTTP 503) `schedule_recovery_acknowledge`
/// reports; the message names the schedule surface instead of one-time
/// recovery.
fn scheduler_unavailable_error() -> ApiError {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(ErrorResponse {
            error: "scheduler is not attached; schedule mutations are unavailable".to_owned(),
        }),
    )
}

fn recovery_api_error(public: RecoveryPublicError) -> RecoveryApiError {
    let status = match public.code {
        RecoveryPublicErrorCode::NotFound => StatusCode::NOT_FOUND,
        RecoveryPublicErrorCode::Forbidden => StatusCode::FORBIDDEN,
        RecoveryPublicErrorCode::Conflict => StatusCode::CONFLICT,
        RecoveryPublicErrorCode::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        RecoveryPublicErrorCode::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (
        status,
        Json(RecoveryErrorResponse {
            code: public.code,
            error: public.message,
        }),
    )
}

fn scheduler_recovery_api_error(error: CampaignSchedulerError) -> RecoveryApiError {
    recovery_api_error(error.into_public_recovery_error())
}

/// A `404` whose body names what was requested, so a probe cannot distinguish
/// an absent id from one withheld for belonging to another project: the
/// operation route returns it in both cases.
#[cfg(feature = "automotive-scapy")]
fn not_found_error(message: &'static str) -> impl Fn() -> ApiError {
    move || {
        (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: message.to_owned(),
            }),
        )
    }
}

fn missing_schedule_error(id: &str) -> ApiError {
    (
        StatusCode::NOT_FOUND,
        Json(ErrorResponse {
            error: format!("no scheduled campaign with id '{id}'"),
        }),
    )
}

// ---------------------------------------------------------------------------
// Build the router
// ---------------------------------------------------------------------------

/// Build the application router with a minimal stub container (no Docker, no
/// LLM, no persistence). Intended for tests and health checks.
pub fn build() -> Router {
    build_with_state(AppState::new(ServiceContainer::stubbed()))
}

/// Build the application router from the canonical
/// [`ServiceContainer::bootstrap`]: Docker runtime, env-configured LLM provider
/// pool, and `HF_DB_PATH` persistence -- the same container the CLI and GUI use.
///
/// # Errors
/// Returns a scheduler-state error when persisted campaign definitions or
/// execution history cannot be loaded safely.
pub async fn build_bootstrapped() -> Result<Router, hf_service::scheduler::CampaignSchedulerError> {
    build_bootstrapped_with_security(WebSecurityConfig::from_env()).await
}

/// Build the production router with one already-resolved security policy.
///
/// The CLI uses this after validating its bind address, ensuring the socket
/// check and router authentication use the exact same immutable policy.
///
/// # Errors
/// Returns a scheduler-state error when persisted campaign definitions or
/// execution history cannot be loaded safely.
pub async fn build_bootstrapped_with_security(
    security: WebSecurityConfig,
) -> Result<Router, hf_service::scheduler::CampaignSchedulerError> {
    let container = ServiceContainer::bootstrap().await;
    // Start the campaign scheduler so headless schedules fire and the schedule
    // endpoints are live (mirrors the desktop shell). Schedules persist under
    // the user data dir so they survive restarts.
    let store_path = hf_service::init::user_app_dir().join("schedules.json");
    let scheduler = std::sync::Arc::new(
        hf_service::scheduler::CampaignScheduler::try_start(container.clone(), store_path, None)
            .await?,
    );
    Ok(build_with_state_and_security(
        AppState::new(container).with_scheduler(scheduler),
        security,
    ))
}

/// The notifier that forwards a scheduled campaign's crash notice to event
/// clients. A notice for a project outside the approved roots is dropped, as
/// campaign health events are, so a client never learns of a project it cannot
/// address.
fn campaign_crash_notifier(
    event_tx: broadcast::Sender<SseEvent>,
    security: WebSecurityConfig,
) -> hf_service::scheduler::CampaignNotifier {
    std::sync::Arc::new(move |notice| {
        if security
            .approve_project(std::path::Path::new(&notice.project))
            .is_err()
        {
            return;
        }
        // No subscribed browser means nobody to inform; the report and the
        // DefectDojo push the notice mentions are already persisted.
        let _no_subscribers = event_tx.send(SseEvent::CampaignCrash(notice));
    })
}

/// Build the router with a given `AppState` (for testing or custom containers).
pub fn build_with_state(state: AppState) -> Router {
    let security = WebSecurityConfig::from_env();
    build_with_state_and_security(state, security)
}

/// Build the router with an explicit immutable security policy.
///
/// This is useful for an embedding server and keeps tests independent of
/// process-global environment mutation.
pub fn build_with_state_and_security(mut state: AppState, security: WebSecurityConfig) -> Router {
    state.security = security;
    #[cfg(feature = "campaign-health")]
    {
        let event_tx = state.event_tx.clone();
        let security = state.security.clone();
        state
            .container
            .bind_campaign_health_delivery(std::sync::Arc::new(move |owner, event| {
                if security
                    .approve_project(std::path::Path::new(&owner.project_root))
                    .is_err()
                {
                    return;
                }
                let _no_subscribers = event_tx.send(SseEvent::CampaignHealth {
                    owner,
                    event: Box::new(event),
                });
            }));
    }
    if let Some(scheduler) = &state.scheduler {
        scheduler.set_notifier(campaign_crash_notifier(
            state.event_tx.clone(),
            state.security.clone(),
        ));
    }
    match (
        state.security.token_configured(),
        state.security.allows_open_access(),
    ) {
        (true, _) => tracing::info!("hf-web: bearer-token auth enabled"),
        (false, true) => tracing::warn!(
            "hf-web: HF_WEB_TOKEN is not set and HF_WEB_TOKEN_OPTIONAL=1 -- \
             the API is UNAUTHENTICATED (local-dev mode)."
        ),
        (false, false) => tracing::warn!(
            "hf-web: HF_WEB_TOKEN is not set -- the API is FAIL-CLOSED and will \
             reject every request except /health with 401. Set HF_WEB_TOKEN to \
             require an Authorization: Bearer <token> header, or set \
             HF_WEB_TOKEN_OPTIONAL=1 to allow unauthenticated local-dev access."
        ),
    }
    tracing::info!(
        approved_project_roots = state.security.project_root_count(),
        "hf-web project path policy loaded"
    );
    let security = state.security.clone();
    let cors = state.security.cors_layer();
    Router::new()
        .route("/health", get(health))
        .route("/discover", post(discover))
        .route("/discover/language", post(project_language))
        .merge(ranked_discovery_routes())
        .route("/semgrep/available", get(semgrep_available))
        .route("/harness/draft", post(harness_draft))
        .route("/harness/compile", post(harness_compile))
        .route("/harness/mutator/status", post(managed_mutator_status))
        .route("/harness/mutator/attach", post(attach_managed_mutator))
        .route("/harness/smoke", post(harness_smoke))
        .route("/fuzz/prepare", post(fuzz_prepare))
        .route("/harness/promote", post(harness_promote))
        .route("/harness/promote-with-findings", post(harness_promote_with_findings))
        .route("/coverage/functions", post(coverage_functions))
        .route("/coverage/summary", post(coverage_summary))
        .route("/artifacts/summary", post(artifact_summary))
        .route("/seeds/generate", post(generate_seeds))
        .route("/seeds/generate-llm", post(generate_seeds_llm))
        .route("/corpus/import", post(corpus_import))
        .route("/corpus/survival", post(corpus_survival))
        .route("/corpus/prune-coverage", post(corpus_prune_coverage))
        .route("/corpus/minimize", post(corpus_minimize))
        .route("/corpus/capabilities", post(corpus_capabilities))
        .route("/corpus/{op}", post(corpus))
        .route("/triage", post(triage))
        .route("/crashes/scan", post(scan_crashes))
        .route("/crashes/scans/{id}/cancel", post(cancel_crash_scan))
        .route("/crash/verify", post(verify_crash))
        .route("/report", post(report))
        .route("/reports", get(list_report_drafts))
        .route("/reports/save", post(save_report_draft))
        .route("/reports/delete", post(delete_report_draft))
        .route(
            "/reports/{report_id}/defectdojo",
            post(report_defectdojo_push),
        )
        .route("/report/formats", get(report_formats))
        .route("/crashes/all", get(all_crashes))
        .route("/corpus/all", get(all_corpus))
        .route("/runs/history", post(run_history))
        .route("/runs/compare", post(run_comparison))
        .route("/runs/coverage", post(run_coverage_series))
        .route("/runs/harness-source", post(run_harness_source))
        .route("/runs/revert-harness", post(revert_harness_from_run))
        .route("/runs/start", post(run_start))
        .route("/runs/{id}/function-coverage", get(run_function_coverage))
        .route("/runs/{id}/harness-behavior", get(run_harness_behavior))
        .route("/runs/{id}/replay", get(replay_review).post(replay_start))
        .route("/runs/{id}/owner", get(run_owner))
        .route("/runs/{id}/status", get(run_status))
        .route("/runs/{id}/cancel", post(cancel_run_by_id))
        .merge(proof_carrying_routes())
        .merge(patch_to_proof_routes())
        .merge(triage_disposition_routes())
        .merge(change_aware_routes())
        .merge(build_doctor_routes())
        .merge(harness_tournament_routes())
        .merge(coverage_blocker_routes())
        .merge(campaign_trust_routes())
        .merge(unreached_surface_routes())
        .merge(binary_only_routes())
        .merge(parity_routes::routes())
        .merge(concolic_routes())
        .merge(campaign_health_routes())
        .merge(run_closeout_routes())
        .merge(harness_work_order_routes())
        .merge(oracle_studio_routes())
        .merge(automotive_lab_routes())
        .merge(semgrep_routes())
        .route(
            "/projects/auto-revert",
            post(project_auto_revert_override),
        )
        .route(
            "/projects/auto-revert/all",
            get(project_auto_revert_overrides),
        )
        .route(
            "/projects/auto-revert/effective",
            post(effective_auto_revert_policy),
        )
        .route("/audit/auto-revert", post(auto_revert_events))
        .route("/policy/decisions", get(policy_decisions))
        .route(
            "/projects/auto-revert/set",
            post(set_project_auto_revert_override),
        )
        .route(
            "/projects/auto-revert/clear",
            post(clear_project_auto_revert_override),
        )
        .route("/sarif", post(sarif))
        .route("/knowledge/clear", post(clear_knowledge))
        .route("/projects/select", post(select_project))
        .route("/projects/delete", post(delete_project))
        .route("/crashes/delete", post(delete_crash))
        .route("/corpus/delete-entry", post(delete_corpus_entry))
        .route("/artifacts/clear", post(clear_all_artifacts))
        .route("/runs/delete", post(delete_run))
        .route("/runs/clear", post(clear_all_runs))
        .route("/projects/export", post(export_project_data))
        .route("/providers/status", get(provider_statuses))
        .route("/providers/{id}/thaw", post(provider_thaw))
        .route("/diagnostics/cost", get(diagnostics_cost_summary))
        .route("/system/snapshot", get(system_snapshot))
        .route("/system/status", get(system_status))
        .route("/workbench/dashboard", post(workbench_dashboard))
        .route("/workbench/harnesses", post(harness_review_queue))
        .route("/harness/active-review", post(harness_active_review))
        .route("/gitlab/issue", post(issue_export))
        .route("/issues/export", post(issue_export))
        .route("/issues/file", post(file_issue))
        .route("/issues/configured", get(issue_tracker_configured))
        .route("/issues/test", get(issue_tracker_test))
        .route("/defectdojo/push", post(defectdojo_push))
        .route("/defectdojo/test", get(defectdojo_test))
        .route("/defectdojo/configured", get(defectdojo_configured))
        .route("/defectdojo/status", get(defectdojo_status))
        .route("/defectdojo/start", post(defectdojo_start))
        .route("/defectdojo/stop", post(defectdojo_stop))
        .route("/chat/agent", post(chat_agent))
        .route("/chat/cancel", post(chat_cancel))
        .route("/chat/permission", post(chat_answer_permission))
        .route("/chat/permission/pending", get(chat_pending_permissions))
        .route("/agents", get(list_agents))
        .route("/agents/info", get(agent_info))
        .route("/agents/tools", get(agent_tools))
        .route("/agents/read", post(get_agent))
        .route("/agents/save", post(save_agent))
        .route("/agents/delete", post(delete_agent))
        .route("/skills", get(list_skills))
        .route("/skills/read", post(read_skill))
        .route("/skills/save", post(save_skill))
        .route("/skills/delete", post(delete_skill))
        // Session management (parity with the desktop shell).
        .route("/chat/session", post(create_session))
        .route("/chat/history", post(chat_history))
        .route("/chat/delete", post(delete_session))
        .route("/chat/rollback", post(chat_rollback))
        .route("/chat/rollback_to", post(chat_rollback_to))
        .route("/chat/checkpoints", post(chat_checkpoints))
        .route("/chat/branch", post(chat_branch))
        .route("/chat/branches", post(chat_branches))
        // Knowledge base.
        .route("/knowledge/index", post(knowledge_index))
        .route("/knowledge/ingest", post(knowledge_ingest))
        .route("/knowledge/search", post(knowledge_search))
        .route("/knowledge/stats", get(knowledge_stats))
        // Campaign scheduling.
        .merge(allocation::routes())
        .route("/schedule/runtime", get(schedule_runtime))
        .route("/schedule", get(schedule_list).post(schedule_create))
        .route("/schedule/recovery", get(schedule_recovery_list))
        .route(
            "/schedule/arm",
            get(schedule_arm_get).post(schedule_arm).delete(schedule_disarm),
        )
        .route(
            "/schedule/recovery/{occurrence_id}/acknowledge",
            post(schedule_recovery_acknowledge),
        )
        .route("/schedule/history", get(schedule_history))
        .route("/schedule/history/clear", post(schedule_history_clear))
        .route("/schedule/targets", post(schedule_targets))
        .route(
            "/schedule/concurrency",
            get(schedule_concurrency_get).post(schedule_concurrency_set),
        )
        .route(
            "/schedule/concurrency/limits",
            get(schedule_concurrency_limits),
        )
        .route("/schedule/{id}", axum::routing::delete(schedule_delete))
        .route("/schedule/{id}/enabled", post(schedule_set_enabled))
        .route("/config/models", get(list_models))
        .route("/config/sections", get(list_configs))
        .route("/config/read", post(read_config))
        .route("/config/write", post(write_config))
        .route("/model-budget", get(model_budget_view))
        .route("/config/toml_to_value", post(config_toml_to_value))
        .route("/config/value_to_toml", post(config_value_to_toml))
        .route("/config/providers", get(get_providers).post(set_providers))
        .route("/config/providers/test", post(provider_test))
        .route("/system/setup", get(setup_readiness))
        .route("/system/setup/providers", get(setup_providers).post(initialize_provider))
        .route("/config/fuzzing", get(get_fuzzing_settings))
        .route(
            "/config/defectdojo",
            get(get_defectdojo_config).patch(patch_defectdojo_config),
        )
        .route(
            "/config/issue-tracker",
            get(get_issue_tracker_config).patch(patch_issue_tracker_config),
        )
        .route("/system/paths", get(app_paths))
        .route("/system/arch", get(host_arch))
        .route("/events", get(event_stream))
        .merge(automotive_routes())
        // Auth + audit wraps every route above (layers apply to routes added
        // before them). The policy is resolved once at build time and captured
        // by the middleware so per-request handling needs no env lookups.
        .layer(axum::middleware::from_fn(move |req, next| {
            let security = security.clone();
            async move { auth_audit(security, req, next).await }
        }))
        .layer(cors)
        .layer(axum::extract::DefaultBodyLimit::max(
            MAX_REQUEST_BODY_BYTES,
        ))
        .with_state(state)
}

#[cfg(feature = "automotive-scapy")]
fn automotive_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/config/automotive",
            get(get_automotive_settings)
                .post(set_automotive_settings)
                .put(set_automotive_settings),
        )
        .route("/automotive/capabilities", post(automotive_capabilities))
        .route(
            "/automotive/analyze-capture",
            post(automotive_analyze_capture),
        )
        .route(
            "/automotive/import-capture",
            post(automotive_import_capture),
        )
        .route("/automotive/diff-captures", post(automotive_diff_captures))
        .route("/automotive/mutations", post(automotive_generate_mutations))
        .route(
            "/automotive/replay-plan",
            post(automotive_build_replay_plan),
        )
        .route("/automotive/replay", post(automotive_execute_replay))
        .route("/automotive/approval/mint", post(automotive_mint_approval))
        .route("/automotive/report", post(generate_automotive_report))
        .route(
            "/automotive/operations",
            get(list_automotive_operations_query).post(list_automotive_operations),
        )
        .route(
            "/automotive/state-corpus/promote",
            post(automotive_state_promote),
        )
        .route(
            "/automotive/state-corpus",
            get(automotive_state_corpus_query).post(automotive_state_corpus),
        )
        .route(
            "/automotive/operation/{operation_id}",
            get(automotive_operation_route),
        )
}

#[cfg(not(feature = "automotive-scapy"))]
fn automotive_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "proof-carrying")]
fn proof_carrying_routes() -> Router<AppState> {
    Router::new().route("/campaign/evidence", post(campaign_evidence))
}

#[cfg(not(feature = "proof-carrying"))]
fn proof_carrying_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "patch-to-proof")]
fn patch_to_proof_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/remediation/operations",
            post(remediation_operation_create),
        )
        .route(
            "/remediation/operations/{id}/approve",
            post(remediation_operation_approve),
        )
        .route(
            "/remediation/operations/{id}/verify",
            post(remediation_operation_verify),
        )
        .route(
            "/remediation/operations/{id}",
            get(remediation_operation_get),
        )
        .route(
            "/findings/{id}/remediation",
            get(remediation_operation_for_finding),
        )
        .route(
            "/findings/{id}/proof-card",
            get(finding_proof_card_for_crash),
        )
}

#[cfg(feature = "triage-disposition")]
fn triage_disposition_routes() -> Router<AppState> {
    let routes = Router::new()
        .route("/findings/review", post(finding_review_queue))
        .route("/findings/{id}/review", get(finding_review))
        .route("/findings/{id}/usage-review", post(finding_usage_review));
    #[cfg(feature = "finding-repair")]
    let routes = routes.route(
        "/findings/{id}/harness-repair",
        post(finding_harness_repair),
    );
    routes
}

#[cfg(not(feature = "triage-disposition"))]
fn triage_disposition_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(not(feature = "patch-to-proof"))]
fn patch_to_proof_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "change-aware")]
fn change_aware_routes() -> Router<AppState> {
    Router::new()
        .route("/change/impact", post(change_impact))
        .route("/change/compare", post(change_compare))
        .route("/change/publish", post(change_publish))
}

#[cfg(not(feature = "change-aware"))]
fn change_aware_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "build-doctor")]
fn build_doctor_routes() -> Router<AppState> {
    Router::new()
        .route("/build/diagnose", post(build_diagnose))
        .route("/build/run", post(build_run))
        .route(
            "/build/profile",
            get(build_profile)
                .put(build_profile_set)
                .delete(build_profile_clear),
        )
        .route("/build/history", get(build_history))
}

#[cfg(not(feature = "build-doctor"))]
fn build_doctor_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/build/profile",
            get(build_profile)
                .put(build_doctor_unavailable_json)
                .delete(build_doctor_unavailable_json),
        )
        .route("/build/diagnose", post(build_doctor_unavailable_json))
        .route("/build/run", post(build_doctor_unavailable_json))
        .route("/build/history", get(build_doctor_unavailable_query))
}

#[cfg(not(feature = "build-doctor"))]
#[derive(Deserialize)]
struct UnavailableBuildRequest {
    project: String,
}

#[cfg(not(feature = "build-doctor"))]
fn build_doctor_unavailable(
    state: &AppState,
    project: &str,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let _project = approved_project(state, std::path::Path::new(project))?;
    Ok((
        StatusCode::NOT_IMPLEMENTED,
        Json(serde_json::json!({
            "code": "build_doctor_unavailable",
            "error": "build diagnosis is not included in this application build",
        })),
    ))
}

#[cfg(not(feature = "build-doctor"))]
async fn build_doctor_unavailable_json(
    State(state): State<AppState>,
    Json(request): Json<UnavailableBuildRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    build_doctor_unavailable(&state, &request.project)
}

#[cfg(not(feature = "build-doctor"))]
async fn build_doctor_unavailable_query(
    State(state): State<AppState>,
    Query(request): Query<UnavailableBuildRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    build_doctor_unavailable(&state, &request.project)
}

#[cfg(feature = "harness-tournament")]
fn harness_tournament_routes() -> Router<AppState> {
    Router::new().route("/harness/tournament", post(harness_tournament))
}

#[cfg(not(feature = "harness-tournament"))]
fn harness_tournament_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "harness-work-order")]
fn harness_work_order_routes() -> Router<AppState> {
    crate::work_order_routes::routes()
}

#[cfg(not(feature = "harness-work-order"))]
fn harness_work_order_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "run-closeout")]
fn run_closeout_routes() -> Router<AppState> {
    Router::new().route(
        "/runs/{id}/closeout",
        get(run_closeout_read).post(run_closeout),
    )
}

#[cfg(not(feature = "run-closeout"))]
fn run_closeout_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "campaign-health")]
fn campaign_health_routes() -> Router<AppState> {
    Router::new()
        .route("/runs/{id}/health", get(campaign_health))
        .route("/runs/{id}/telemetry", get(campaign_telemetry))
        .route("/runs/{id}/health/events", get(campaign_health_events))
        .route("/campaign-health/morning", post(morning_health_summary))
}

#[cfg(not(feature = "campaign-health"))]
fn campaign_health_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "binary-only-fuzzing")]
fn binary_only_routes() -> Router<AppState> {
    binary_routes::routes()
}

#[cfg(not(feature = "binary-only-fuzzing"))]
fn binary_only_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "unreached-surface")]
fn unreached_surface_routes() -> Router<AppState> {
    Router::new()
        .route("/coverage/unreached", post(unreached_surface))
        .route("/coverage/attribution", post(coverage_attribution))
}

#[cfg(not(feature = "unreached-surface"))]
fn unreached_surface_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "concolic-enrichment")]
fn concolic_routes() -> Router<AppState> {
    Router::new()
        .route("/corpus/concolic", post(corpus_concolic))
        .route("/corpus/concolic/availability", get(concolic_availability))
}

#[cfg(not(feature = "concolic-enrichment"))]
fn concolic_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "campaign-trust")]
fn campaign_trust_routes() -> Router<AppState> {
    Router::new().route("/runs/{id}/trust", get(campaign_trust_report))
}

#[cfg(not(feature = "campaign-trust"))]
fn campaign_trust_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "coverage-blockers")]
fn coverage_blocker_routes() -> Router<AppState> {
    Router::new().route("/coverage/blockers", post(coverage_blockers))
}

#[cfg(not(feature = "coverage-blockers"))]
fn coverage_blocker_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "oracle-studio")]
fn oracle_studio_routes() -> Router<AppState> {
    Router::new()
        .route("/oracles/scaffold", post(oracle_scaffold))
        .route("/findings/{id}/oracle-violation", get(oracle_violation))
}

#[cfg(not(feature = "oracle-studio"))]
fn oracle_studio_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "automotive-lab")]
fn automotive_lab_routes() -> Router<AppState> {
    Router::new()
        .route("/automotive/lab/coverage", post(automotive_lab_coverage))
        .route("/automotive/lab/plan", post(automotive_lab_plan))
        .route("/automotive/lab/simulate", post(automotive_lab_simulate))
        .route("/automotive/lab/reset", post(automotive_lab_reset))
}

#[cfg(not(feature = "automotive-lab"))]
fn automotive_lab_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "semgrep-enrichment")]
fn semgrep_routes() -> Router<AppState> {
    Router::new()
        .route("/semgrep/enrich", post(semgrep_start))
        .route("/semgrep/enrich/{id}", get(semgrep_status))
        .route("/semgrep/enrich/{id}/cancel", post(semgrep_cancel))
}

#[cfg(not(feature = "semgrep-enrichment"))]
fn semgrep_routes() -> Router<AppState> {
    Router::new()
}

/// Bearer-token auth + request audit middleware.
///
/// Enforces [`crate::security::AuthPolicy`]: with a token configured, every request except
/// `/health` must carry a matching `Authorization: Bearer <token>` header.
/// With no token configured the API is fail-closed (rejects everything but
/// `/health`) unless `HF_WEB_TOKEN_OPTIONAL=1`. The credential is evaluated
/// first (constant-time), so a correct token is never rejected by the lockout;
/// the shared in-process failure gate in
/// [`crate::security::WebSecurityConfig`] throttles only failing attempts,
/// answering `429` once repeated failures exhaust its threshold. Every request
/// is logged (method + path) as a lightweight audit trail.
async fn auth_audit(
    security: WebSecurityConfig,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let path = req.uri().path().to_owned();
    let method = req.method().clone();

    let presented = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|value| {
            let (scheme, token) = value.split_once(' ')?;
            (scheme.eq_ignore_ascii_case("Bearer")
                && !token.is_empty()
                && !token.chars().any(char::is_whitespace))
            .then_some(token)
        });

    if !security.origin_allowed(
        req.headers().get(header::ORIGIN),
        req.headers().get(header::HOST),
    ) {
        tracing::warn!(%method, %path, "hf-web: rejected cross-origin request");
        return (
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "origin not allowed".to_owned(),
            }),
        )
            .into_response();
    }

    // `/health` is the documented unauthenticated carve-out: it neither
    // checks credentials nor records an auth attempt, so health probes can
    // neither reset the brute-force window nor be throttled by it. Every
    // other path evaluates its credential first: the comparison stays
    // constant-time, and a correct bearer token is never rejected by the
    // lockout, which exists only to rate-bound failing attempts.
    if path != "/health" {
        if !security.auth.authorize(presented) {
            if let Some(wait) = security.auth_attempt_lockout_remaining(std::time::Instant::now()) {
                let retry_after = wait.as_secs().max(1);
                tracing::warn!(%method, %path, retry_after, "hf-web: throttled locked-out authentication attempt");
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, HeaderValue::from(retry_after))],
                    Json(ErrorResponse {
                        error: "too many failed authentication attempts".to_owned(),
                    }),
                )
                    .into_response();
            }
            security.record_auth_failure(std::time::Instant::now());
            tracing::warn!(%method, %path, "hf-web: rejected unauthorized request");
            return (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
                Json(ErrorResponse {
                    error: "unauthorized".to_owned(),
                }),
            )
                .into_response();
        }
        security.record_auth_success();
    }

    tracing::info!(%method, %path, "hf-web request");
    crate::security::with_public_project_roots(security.shared_project_roots(), next.run(req)).await
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn health() -> StatusCode {
    StatusCode::OK
}

async fn semgrep_available() -> Json<bool> {
    // The Semgrep journal needs descriptor-relative advisory locks and fails
    // closed as Unsupported off unix, so the capability is only real where
    // both the feature and the platform support it. Reporting the feature flag
    // alone would advertise an operation Windows hosts can never complete.
    Json(cfg!(all(feature = "semgrep-enrichment", unix)))
}

#[cfg(feature = "semgrep-enrichment")]
#[derive(Debug, Deserialize)]
struct SemgrepStartRequest {
    project: PathBuf,
    #[serde(alias = "language")]
    lang: String,
}

#[cfg(feature = "semgrep-enrichment")]
#[derive(Debug, Serialize)]
struct SemgrepStartResponse {
    operation_id: uuid::Uuid,
    state: hf_service::SemgrepOperationState,
}

#[cfg(feature = "semgrep-enrichment")]
async fn semgrep_start(
    State(state): State<AppState>,
    Json(request): Json<SemgrepStartRequest>,
) -> Result<(StatusCode, Json<SemgrepStartResponse>), ApiError> {
    let language = request
        .lang
        .parse::<TargetLanguage>()
        .map_err(|error| classified_api_error(ClassifiedError::Validation(error)))?;
    let project = approved_project(&state, &request.project)?;
    let operation_id = state
        .container
        .start_semgrep_enrichment(project, language)
        .await
        .map_err(classified_api_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(SemgrepStartResponse {
            operation_id,
            state: hf_service::SemgrepOperationState::Staging,
        }),
    ))
}

#[cfg(feature = "semgrep-enrichment")]
async fn semgrep_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let operation_id = uuid::Uuid::parse_str(&id).map_err(|error| {
        classified_api_error(ClassifiedError::Validation(format!(
            "invalid Semgrep operation id: {error}"
        )))
    })?;
    let operation = state
        .container
        .semgrep_operation(operation_id)
        .await
        .map_err(classified_api_error)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "Semgrep operation not found".to_owned(),
                }),
            )
        })?;
    approved_project(&state, std::path::Path::new(&operation.project_root))?;
    Ok(Json(public_value(operation)?))
}

#[cfg(feature = "semgrep-enrichment")]
async fn semgrep_cancel(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<hf_service::SemgrepCancelOutcome>), ApiError> {
    let operation_id = uuid::Uuid::parse_str(&id).map_err(|error| {
        classified_api_error(ClassifiedError::Validation(format!(
            "invalid Semgrep operation id: {error}"
        )))
    })?;
    if let Some(operation) = state
        .container
        .semgrep_operation(operation_id)
        .await
        .map_err(classified_api_error)?
    {
        approved_project(&state, std::path::Path::new(&operation.project_root))?;
    }
    match state
        .container
        .request_semgrep_cancel(operation_id)
        .await
        .map_err(classified_api_error)?
    {
        hf_service::SemgrepCancelOutcome::Accepted => Ok((
            StatusCode::ACCEPTED,
            Json(hf_service::SemgrepCancelOutcome::Accepted),
        )),
        hf_service::SemgrepCancelOutcome::Inactive => Err((
            StatusCode::CONFLICT,
            Json(ErrorResponse {
                error: "Semgrep operation is not active".to_owned(),
            }),
        )),
        hf_service::SemgrepCancelOutcome::NotFound => Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "Semgrep operation not found".to_owned(),
            }),
        )),
    }
}

fn approved_project(state: &AppState, requested: &std::path::Path) -> Result<PathBuf, ApiError> {
    state
        .security
        .approve_project(requested)
        .map_err(map_err(StatusCode::FORBIDDEN))
}

/// Keep only the entries of a map keyed by project path whose project is under
/// an approved root, so a list route does not reveal other projects' records.
fn retain_approved_projects<T>(
    security: &WebSecurityConfig,
    mut by_project: std::collections::HashMap<String, T>,
) -> std::collections::HashMap<String, T> {
    by_project.retain(|project, _| {
        security
            .approve_project(std::path::Path::new(project))
            .is_ok()
    });
    by_project
}

#[derive(Deserialize, Serialize)]
struct ProjectSelection {
    project: PathBuf,
}

async fn select_project(
    State(state): State<AppState>,
    Json(request): Json<ProjectSelection>,
) -> ApiResult<ProjectSelection> {
    let project = approved_project(&state, &request.project)?;
    // The authenticated caller supplied this path. Return its approved canonical
    // spelling so subsequent requests select the same directory.
    Ok(Json(ProjectSelection { project }))
}

fn approved_optional_project(
    state: &AppState,
    requested: Option<&String>,
) -> Result<Option<PathBuf>, ApiError> {
    requested
        .filter(|path| !path.is_empty())
        .map(|path| approved_project(state, std::path::Path::new(path)))
        .transpose()
}

fn required_approved_project(
    state: &AppState,
    requested: Option<&str>,
) -> Result<PathBuf, ApiError> {
    let requested = requested.filter(|path| !path.is_empty()).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "project is required".to_owned(),
            }),
        )
    })?;
    approved_project(state, std::path::Path::new(requested))
}

async fn approve_run_owner(state: &AppState, run_id: &str) -> Result<(), ApiError> {
    let id = uuid::Uuid::parse_str(run_id).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    approved_project(state, &owner)?;
    Ok(())
}

/// Authorizes the project that owns a persisted crash. An unknown crash id is
/// left to the service, which reports it.
#[cfg(any(feature = "oracle-studio", feature = "patch-to-proof"))]
async fn approve_crash_owner(state: &AppState, crash_id: uuid::Uuid) -> Result<(), ApiError> {
    let Some(store) = state.container.store() else {
        return Ok(());
    };
    let crash = store
        .get_crash(crash_id)
        .await
        .map_err(|error| classified_api_error(ClassifiedError::Storage(error.to_string())))?;
    match crash {
        Some(crash) => approve_run_owner(state, &crash.run_id.to_string()).await,
        None => Ok(()),
    }
}

fn public_value<T: Serialize>(value: T) -> Result<serde_json::Value, ApiError> {
    // A Serialize failure is a server-side defect, not an empty success: map
    // it to 500 instead of silently emitting a `null` 200 body (2.16).
    let value = serde_json::to_value(value).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("response serialization failed: {error}"),
            }),
        )
    })?;
    Ok(redact_public_json(value))
}

/// Public form of file-listing rows (corpus inputs, crash reproducers).
///
/// Redaction replaces every absolute host path with one marker, so a row's
/// path no longer names its file. Each row gains `name`, the final path
/// component, before redaction; a file name inside the workspace is not a host
/// location, and the listing is unusable without it.
fn public_file_rows<T: Serialize>(rows: T) -> Result<serde_json::Value, ApiError> {
    let mut value = serde_json::to_value(rows).map_err(|error| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: format!("response serialization failed: {error}"),
            }),
        )
    })?;
    if let serde_json::Value::Array(rows) = &mut value {
        for row in rows {
            let serde_json::Value::Object(fields) = row else {
                continue;
            };
            let name = ["path", "input_path"]
                .iter()
                .find_map(|key| fields.get(*key)?.as_str())
                .and_then(|path| std::path::Path::new(path).file_name())
                .map(|name| name.to_string_lossy().into_owned());
            if let Some(name) = name {
                fields.insert("name".to_owned(), serde_json::Value::String(name));
            }
        }
    }
    Ok(redact_public_json(value))
}

#[cfg(test)]
mod public_file_rows_tests {
    use super::public_file_rows;

    #[test]
    fn rows_keep_their_file_name_when_the_path_is_redacted() {
        let rows = serde_json::json!([
            { "path": "/srv/oxfuzz/workspaces/p/corpus/seed_a", "sha256": "aa" },
            { "path": "/srv/oxfuzz/workspaces/p/corpus/seed_b", "sha256": "bb" },
            { "input_path": "/srv/oxfuzz/workspaces/p/crashes/crash-1", "kind": "asan" },
        ]);
        let Ok(public) = public_file_rows(rows) else {
            panic!("rows serialize");
        };
        assert_eq!(public[0]["name"], "seed_a");
        assert_eq!(public[1]["name"], "seed_b");
        assert_eq!(public[2]["name"], "crash-1");
        assert_eq!(public[0]["path"], "<redacted-path>");
        assert_eq!(public[2]["input_path"], "<redacted-path>");
    }
}

#[cfg(feature = "proof-carrying")]
#[derive(Debug, Deserialize)]
struct CampaignEvidenceRequest {
    run_id: uuid::Uuid,
    compute_usd_per_hour: f64,
    model_cost_usd: f64,
}

#[cfg(feature = "proof-carrying")]
async fn campaign_evidence(
    State(state): State<AppState>,
    Json(request): Json<CampaignEvidenceRequest>,
) -> ApiResult<serde_json::Value> {
    approve_run_owner(&state, &request.run_id.to_string()).await?;
    let evidence = state
        .container
        .campaign_evidence_manifest(
            request.run_id,
            hf_service::evidence::CampaignEvidencePricing {
                compute_usd_per_hour: request.compute_usd_per_hour,
                model_cost_usd: request.model_cost_usd,
            },
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(evidence)?))
}

#[cfg(feature = "automotive-lab")]
async fn automotive_lab_simulate(
    State(state): State<AppState>,
    Json(request): Json<hf_service::LabSimulateRequest>,
) -> ApiResult<serde_json::Value> {
    let _project = approved_project(&state, std::path::Path::new(&request.project))?;
    let simulation = state
        .container
        .automotive_simulate_plan(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(simulation)?))
}

#[cfg(feature = "automotive-lab")]
async fn automotive_lab_reset(
    State(state): State<AppState>,
    Json(request): Json<hf_service::LabResetRequest>,
) -> ApiResult<serde_json::Value> {
    Ok(Json(public_value(
        state.container.automotive_reset_evidence(&request),
    )?))
}

#[cfg(feature = "automotive-lab")]
async fn automotive_lab_coverage(
    State(state): State<AppState>,
    Json(request): Json<hf_service::LabCoverageRequest>,
) -> ApiResult<serde_json::Value> {
    let _project = approved_project(&state, std::path::Path::new(&request.project))?;
    let view = state
        .container
        .automotive_state_coverage(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "automotive-lab")]
async fn automotive_lab_plan(
    State(state): State<AppState>,
    Json(request): Json<hf_service::LabPlanRequest>,
) -> ApiResult<serde_json::Value> {
    let _project = approved_project(&state, std::path::Path::new(&request.project))?;
    let plan = state
        .container
        .automotive_sequence_plan(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(plan)?))
}

#[cfg(feature = "oracle-studio")]
async fn oracle_scaffold(
    State(state): State<AppState>,
    Json(request): Json<hf_service::OracleScaffoldRequest>,
) -> ApiResult<serde_json::Value> {
    let view = state
        .container
        .oracle_scaffold(request)
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "oracle-studio")]
async fn oracle_violation(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    approve_crash_owner(&state, id).await?;
    let violation = state
        .container
        .oracle_violation_for_crash(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(violation)?))
}

/// The blocker request as the GUI sends it: the language is the lowercase
/// name every other route takes, not the Rust variant name.
#[cfg(feature = "coverage-blockers")]
#[derive(Debug, Deserialize)]
struct CoverageBlockersBody {
    project: String,
    target: String,
    lang: String,
}

#[cfg(feature = "coverage-blockers")]
async fn coverage_blockers(
    State(state): State<AppState>,
    Json(request): Json<CoverageBlockersBody>,
) -> ApiResult<serde_json::Value> {
    let _project = approved_project(&state, std::path::Path::new(&request.project))?;
    let lang = parse_lang(&request.lang).map_err(map_err(StatusCode::BAD_REQUEST))?;
    // Measuring executes the harness; the desktop asks through its dialog.
    let view = operator_prompt_container(&state)
        .explore_coverage_blockers(hf_service::CoverageBlockerRequest {
            project: request.project,
            target: request.target,
            lang,
        })
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "harness-tournament")]
async fn harness_tournament(
    State(state): State<AppState>,
    Json(request): Json<hf_service::HarnessTournamentRequest>,
) -> ApiResult<serde_json::Value> {
    let _project = approved_project(&state, std::path::Path::new(&request.project))?;
    let result = workflow_container(&state, ExplicitAction::RunHarness)
        .run_harness_tournament(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(result)?))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildDiagnoseRequest {
    project: String,
}

#[cfg(feature = "build-doctor")]
async fn build_diagnose(
    State(state): State<AppState>,
    Json(request): Json<BuildDiagnoseRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&request.project))?;
    let diagnosis = state
        .container
        .diagnose_build(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(diagnosis)?))
}

#[cfg(feature = "build-doctor")]
async fn build_run(
    State(state): State<AppState>,
    Json(request): Json<hf_service::RunBuildPlanRequest>,
) -> ApiResult<serde_json::Value> {
    let _project = approved_project(&state, std::path::Path::new(&request.project))?;
    let outcome = workflow_container(&state, ExplicitAction::RunProjectBuild)
        .run_build_plan(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(outcome)?))
}

async fn build_profile(
    State(state): State<AppState>,
    Query(request): Query<BuildDiagnoseRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&request.project))?;
    let view = state
        .container
        .build_profile(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "build-doctor")]
async fn build_profile_set(
    State(state): State<AppState>,
    Json(request): Json<hf_service::SaveBuildProfileRequest>,
) -> ApiResult<serde_json::Value> {
    let _project = approved_project(&state, std::path::Path::new(&request.project))?;
    let view = state
        .container
        .save_build_profile(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "build-doctor")]
async fn build_profile_clear(
    State(state): State<AppState>,
    Json(request): Json<BuildDiagnoseRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&request.project))?;
    state
        .container
        .clear_build_profile(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::Value::Null))
}

#[cfg(feature = "build-doctor")]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildHistoryRequest {
    project: String,
    limit: usize,
}

#[cfg(feature = "build-doctor")]
async fn build_history(
    State(state): State<AppState>,
    Query(request): Query<BuildHistoryRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&request.project))?;
    let history = state
        .container
        .build_diagnosis_history(&project, request.limit)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(history)?))
}

#[cfg(feature = "change-aware")]
async fn change_impact(
    State(state): State<AppState>,
    Json(mut request): Json<hf_service::ChangeImpactRequest>,
) -> ApiResult<serde_json::Value> {
    request.project = approved_project(&state, std::path::Path::new(&request.project))?
        .to_string_lossy()
        .into_owned();
    let view = state
        .container
        .change_impact(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "change-aware")]
async fn change_compare(
    State(state): State<AppState>,
    Json(request): Json<hf_service::RevisionComparisonRequest>,
) -> ApiResult<serde_json::Value> {
    approve_run_owner(&state, &request.base_run_id.to_string()).await?;
    approve_run_owner(&state, &request.head_run_id.to_string()).await?;
    let view = state
        .container
        .compare_revisions(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "change-aware")]
async fn change_publish(
    State(state): State<AppState>,
    Json(request): Json<hf_service::PublishComparisonRequest>,
) -> ApiResult<serde_json::Value> {
    approve_run_owner(&state, &request.base_run_id.to_string()).await?;
    approve_run_owner(&state, &request.head_run_id.to_string()).await?;
    let published = workflow_container(&state, ExplicitAction::PublishChangeComparison)
        .publish_change_comparison(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(published)?))
}

/// Authorizes the project that owns the run a remediation operation belongs to.
#[cfg(feature = "patch-to-proof")]
async fn approve_remediation_owner(
    state: &AppState,
    operation_id: uuid::Uuid,
) -> Result<(), ApiError> {
    let operation = state
        .container
        .remediation_operation(operation_id)
        .await
        .map_err(classified_api_error)?;
    approve_run_owner(state, &operation.run_id.to_string()).await
}

#[cfg(feature = "patch-to-proof")]
async fn remediation_operation_create(
    State(state): State<AppState>,
    Json(request): Json<hf_service::RemediationDraftRequest>,
) -> ApiResult<serde_json::Value> {
    approve_run_owner(&state, &request.run_id.to_string()).await?;
    let view = state
        .container
        .create_remediation_operation(request)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "patch-to-proof")]
#[derive(Debug, Deserialize)]
struct RemediationApproveRequest {}

#[cfg(feature = "patch-to-proof")]
async fn remediation_operation_approve(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Json(_request): Json<RemediationApproveRequest>,
) -> ApiResult<serde_json::Value> {
    // The body carries no attribution: the shared web token has no identity
    // claims, so the durable approval records the server-side transport label
    // (VULN-009). Unknown body fields stay ignored for client compatibility.
    approve_remediation_owner(&state, id).await?;
    let view = state
        .container
        .approve_remediation_operation(id, hf_service::RemediationApprover::WebApi)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "patch-to-proof")]
async fn remediation_operation_verify(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    approve_remediation_owner(&state, id).await?;
    workflow_container(&state, ExplicitAction::VerifyRemediation)
        .start_remediation_verification(hf_service::RemediationStartRequest { operation_id: id })
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(
        serde_json::json!({ "operation_id": id, "accepted": true }),
    )?))
}

#[cfg(feature = "patch-to-proof")]
async fn remediation_operation_get(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    approve_remediation_owner(&state, id).await?;
    let view = state
        .container
        .remediation_operation(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

/// The newest remediation operation of a finding, or `null`.
#[cfg(feature = "patch-to-proof")]
async fn remediation_operation_for_finding(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    approve_crash_owner(&state, id).await?;
    let view = state
        .container
        .latest_remediation_operation_for_finding(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "run-closeout")]
async fn run_closeout(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    request: axum::extract::Request,
) -> ApiResult<serde_json::Value> {
    require_empty_request_body(request).await?;
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    // The edge-set step replays the run's corpus through its harness and
    // asks for that as the on-demand capture does: the request to close the
    // run out is the operator's consent to it, on a server that can tell
    // the operator from another local process.
    let report = workflow_container(&state, ExplicitAction::RunFuzzer)
        .close_out_run(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(report)?))
}

#[cfg(feature = "run-closeout")]
async fn run_closeout_read(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    let report = state
        .container
        .retained_run_closeout(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(report)?))
}

#[cfg(feature = "campaign-health")]
async fn campaign_health(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    let report = state
        .container
        .campaign_health(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(report)?))
}

async fn run_owner(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_owner(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, std::path::Path::new(&owner.project_root))?;
    Ok(Json(public_value(owner)?))
}

#[cfg(feature = "campaign-health")]
async fn campaign_telemetry(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    let telemetry = state
        .container
        .campaign_telemetry(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(telemetry)?))
}

#[cfg(feature = "campaign-health")]
#[derive(Debug, Deserialize)]
struct CampaignHealthEventQuery {
    cursor: Option<uuid::Uuid>,
    limit: Option<u32>,
}

#[cfg(feature = "campaign-health")]
async fn campaign_health_events(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Query(query): Query<CampaignHealthEventQuery>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    let page = state
        .container
        .campaign_health_event_page(
            id,
            query.cursor,
            query
                .limit
                .unwrap_or(hf_service::MAX_CAMPAIGN_HEALTH_EVENT_PAGE_SIZE),
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(page)?))
}

#[cfg(feature = "campaign-health")]
#[derive(Debug, Deserialize)]
struct MorningHealthSummaryRequest {
    project: PathBuf,
}

#[cfg(feature = "campaign-health")]
async fn morning_health_summary(
    State(state): State<AppState>,
    Json(request): Json<MorningHealthSummaryRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &request.project)?;
    let summary = state
        .container
        .morning_health_summary(&project, chrono::Utc::now())
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(summary)?))
}

#[cfg(feature = "unreached-surface")]
#[derive(Debug, Deserialize)]
struct UnreachedSurfaceRequestBody {
    project: PathBuf,
    lang: String,
}

#[cfg(feature = "unreached-surface")]
async fn unreached_surface(
    State(state): State<AppState>,
    Json(req): Json<UnreachedSurfaceRequestBody>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &req.project)?;
    let lang = parse_lang(&req.lang).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let view = state
        .container
        .unreached_surface(&project, lang)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

/// Attribute every discovered target against retained coverage (the
/// desktop's `coverage_attribution`). Reads cached measurements only.
#[cfg(feature = "unreached-surface")]
async fn coverage_attribution(
    State(state): State<AppState>,
    Json(req): Json<UnreachedSurfaceRequestBody>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &req.project)?;
    let lang = parse_lang(&req.lang).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let view = state
        .container
        .coverage_attribution(&project, lang)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

#[cfg(feature = "concolic-enrichment")]
#[derive(Debug, Deserialize)]
struct ConcolicRequestBody {
    project: PathBuf,
    target: String,
}

#[cfg(feature = "concolic-enrichment")]
async fn corpus_concolic(
    State(state): State<AppState>,
    Json(req): Json<ConcolicRequestBody>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &req.project)?;
    let outcome = workflow_container(&state, ExplicitAction::RunConcolic)
        .corpus_concolic(&project, &req.target)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(outcome)?))
}

/// Whether the sandbox image can run a concolic pass.
#[cfg(feature = "concolic-enrichment")]
async fn concolic_availability(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    Ok(Json(public_value(
        state.container.concolic_availability().await,
    )?))
}

#[cfg(feature = "campaign-trust")]
async fn campaign_trust_report(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    let report = state
        .container
        .campaign_trust_report(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(report)?))
}

/// The "a request must carry no body" decision, in one home shared by the
/// main router and the work-order routes (2.18): each surface maps the
/// outcome to its own error body.
pub(crate) enum EmptyRequestBody {
    Ok,
    /// The body could not be read; carries the transport error text.
    Read(String),
    NotEmpty,
}

pub(crate) async fn read_empty_request_body(request: axum::extract::Request) -> EmptyRequestBody {
    match axum::body::to_bytes(request.into_body(), 1).await {
        Ok(bytes) if bytes.is_empty() => EmptyRequestBody::Ok,
        Ok(_) => EmptyRequestBody::NotEmpty,
        // 2.17: the transport error text is preserved so the caller's mapping
        // can name why the body could not be read; nothing else reaches the
        // body after this.
        Err(error) => EmptyRequestBody::Read(error.to_string()),
    }
}

async fn require_empty_request_body(request: axum::extract::Request) -> Result<(), ApiError> {
    match read_empty_request_body(request).await {
        EmptyRequestBody::Ok => Ok(()),
        EmptyRequestBody::Read(error) => {
            Err((StatusCode::BAD_REQUEST, Json(ErrorResponse { error })))
        }
        EmptyRequestBody::NotEmpty => Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "request body must be empty".to_owned(),
            }),
        )),
    }
}

#[cfg(feature = "patch-to-proof")]
async fn finding_proof_card_for_crash(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Query(query): Query<FindingProjectQuery>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &query.project)?;
    let card = state
        .container
        .finding_proof_card_for_crash(&project, id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(card)?))
}

#[cfg(any(feature = "patch-to-proof", feature = "triage-disposition"))]
#[derive(Debug, Deserialize)]
struct FindingProjectQuery {
    project: PathBuf,
}

#[cfg(feature = "triage-disposition")]
#[derive(Debug, Deserialize)]
struct FindingReviewRequest {
    project: PathBuf,
    #[serde(default)]
    filter: hf_service::FindingReviewFilter,
}

#[cfg(feature = "triage-disposition")]
async fn finding_review_queue(
    State(state): State<AppState>,
    Json(request): Json<FindingReviewRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &request.project)?;
    let items = state
        .container
        .finding_review_queue(&project, request.filter)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(items)?))
}

#[cfg(feature = "triage-disposition")]
async fn finding_review(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Query(query): Query<FindingProjectQuery>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &query.project)?;
    let item = state
        .container
        .finding_review_for_project(&project, id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(item)?))
}

#[cfg(feature = "triage-disposition")]
#[derive(Debug, Deserialize)]
struct FindingUsageReviewRequest {
    project: PathBuf,
    accepted: bool,
}

#[cfg(feature = "triage-disposition")]
async fn finding_usage_review(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Json(request): Json<FindingUsageReviewRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &request.project)?;
    let item = workflow_container(&state, ExplicitAction::PublishFindings)
        .finding_usage_review(&project, id, request.accepted)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(item)?))
}

#[cfg(feature = "finding-repair")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindingHarnessRepairRequest {
    project: PathBuf,
    #[serde(default)]
    ai: hf_service::AiPolicy,
}

#[cfg(feature = "finding-repair")]
async fn finding_harness_repair(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Json(request): Json<FindingHarnessRepairRequest>,
) -> ApiResult<hf_service::FindingHarnessRepair> {
    let project = approved_project(&state, &request.project)?;
    let repair = state
        .container
        .finding_harness_repair(&project, id, FINDING_REPAIR_COMPILE_ATTEMPTS, request.ai)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(repair))
}

/// Compile repairs a finding-driven proposal may use, as for `--refine`.
#[cfg(feature = "finding-repair")]
const FINDING_REPAIR_COMPILE_ATTEMPTS: usize = 2;

#[derive(Debug, Deserialize)]
struct DiscoverRequest {
    project: PathBuf,
    lang: String,
}

async fn discover(
    State(state): State<AppState>,
    Json(req): Json<DiscoverRequest>,
) -> ApiResult<serde_json::Value> {
    let lang = parse_lang(&req.lang).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let project = approved_project(&state, &req.project)?;
    let inv = state
        .container
        .discover(&project, lang)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(inv)?))
}

#[cfg(feature = "ai-target-ranking")]
fn ranked_discovery_routes() -> Router<AppState> {
    Router::new()
        .route("/discover/operations", post(ranked_discovery_start))
        .route("/discover/operations/{id}", get(ranked_discovery_status))
        .route(
            "/discover/operations/{id}/result",
            get(ranked_discovery_result),
        )
        .route(
            "/discover/operations/{id}/cancel",
            post(ranked_discovery_cancel),
        )
        .route(
            "/discover/operations/{id}/retry",
            post(ranked_discovery_retry),
        )
}

#[cfg(not(feature = "ai-target-ranking"))]
fn ranked_discovery_routes() -> Router<AppState> {
    Router::new()
}

#[cfg(feature = "ai-target-ranking")]
#[derive(Serialize)]
struct RankedDiscoveryStartResponse {
    operation_id: uuid::Uuid,
}

#[cfg(feature = "ai-target-ranking")]
async fn ranked_discovery_start(
    State(state): State<AppState>,
    Json(req): Json<DiscoverRequest>,
) -> Result<(StatusCode, Json<RankedDiscoveryStartResponse>), ApiError> {
    let lang = parse_lang(&req.lang).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let project = approved_project(&state, &req.project)?;
    let id = state
        .container
        .start_ranked_discovery(&project, lang)
        .await
        .map_err(classified_api_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(RankedDiscoveryStartResponse { operation_id: id }),
    ))
}

#[cfg(feature = "ai-target-ranking")]
async fn approve_ranked_discovery_owner(state: &AppState, id: uuid::Uuid) -> Result<(), ApiError> {
    let project = state
        .container
        .ranked_discovery_project(id)
        .await
        .map_err(classified_api_error)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "discovery operation not found".to_owned(),
                }),
            )
        })?;
    approved_project(state, &project)?;
    Ok(())
}

#[cfg(feature = "ai-target-ranking")]
async fn ranked_discovery_status(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    approve_ranked_discovery_owner(&state, id).await?;
    let status = state
        .container
        .ranked_discovery_status(id)
        .await
        .map_err(classified_api_error)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "discovery operation not found".to_owned(),
                }),
            )
        })?;
    Ok(Json(public_value(status)?))
}

#[cfg(feature = "ai-target-ranking")]
async fn ranked_discovery_result(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    approve_ranked_discovery_owner(&state, id).await?;
    let result = state
        .container
        .ranked_discovery_result(id)
        .await
        .map_err(classified_api_error)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "discovery result not published".to_owned(),
                }),
            )
        })?;
    // Redacted like `/discover`: files relative to the requested project,
    // no other host path.
    Ok(Json(public_value(result)?))
}

#[cfg(feature = "ai-target-ranking")]
async fn ranked_discovery_cancel(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<bool> {
    approve_ranked_discovery_owner(&state, id).await?;
    Ok(Json(
        state
            .container
            .cancel_ranked_discovery(id)
            .await
            .map_err(classified_api_error)?,
    ))
}

#[cfg(feature = "ai-target-ranking")]
async fn ranked_discovery_retry(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> Result<(StatusCode, Json<RankedDiscoveryStartResponse>), ApiError> {
    approve_ranked_discovery_owner(&state, id).await?;
    let operation_id = state
        .container
        .retry_ranked_discovery(id)
        .await
        .map_err(classified_api_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(RankedDiscoveryStartResponse { operation_id }),
    ))
}

#[derive(Debug, Deserialize)]
struct HarnessDraftRequest {
    project: PathBuf,
    target: String,
    engine: String,
    lang: Option<String>,
    /// Which generator writes the harness. Omitted means `auto`, so a client
    /// written before this field keeps its behaviour.
    #[serde(default)]
    ai: hf_service::AiPolicy,
    #[serde(default)]
    build: HarnessBuildOptions,
}

/// Build choices baked into a harness binary; absent fields keep the
/// configured defaults.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct HarnessBuildOptions {
    /// `address`, `undefined`, `thread` or `memory`.
    sanitizer: Option<String>,
    /// AFL++: also build the `CmpLog` companion binary.
    cmplog: bool,
    /// AFL++: draft a persistent-mode harness that owns `main`.
    persistent: bool,
}

impl HarnessBuildOptions {
    fn sanitizer(&self) -> Result<Option<hf_service::Sanitizer>, ApiError> {
        self.sanitizer
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(map_err(StatusCode::BAD_REQUEST))
    }
}

async fn harness_draft(
    State(state): State<AppState>,
    Json(req): Json<HarnessDraftRequest>,
) -> ApiResult<serde_json::Value> {
    let engine = parse_engine(&req.engine).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let project = approved_project(&state, &req.project)?;
    let lang = match req.lang.as_deref() {
        Some(l) => parse_lang(l).map_err(map_err(StatusCode::BAD_REQUEST))?,
        None => TargetLanguage::C,
    };
    let draft = state
        .container
        .harness_draft_with_policy(
            &project,
            &req.target,
            engine,
            lang,
            req.ai,
            req.build.sanitizer()?,
            req.build.persistent,
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({
        "source": draft.source,
        "target": req.target,
        "engine": req.engine,
        "build_cmd": {
            "compiler": draft.build_cmd.compiler,
            "args": draft.build_cmd.args,
        },
        // Which generator answered. Under `auto` a provider outage silently
        // substitutes the template, and the two are materially different, so a
        // client must be able to tell them apart without guessing.
        "generator": draft.generator,
        "status": "Draft",
    })))
}

#[derive(Debug, Deserialize)]
struct HarnessCompileRequest {
    source: String,
    project: PathBuf,
    engine: String,
    target: String,
    lang: Option<String>,
    #[serde(default)]
    build: HarnessBuildOptions,
}

async fn harness_compile(
    State(state): State<AppState>,
    Json(req): Json<HarnessCompileRequest>,
) -> ApiResult<serde_json::Value> {
    let engine = parse_engine(&req.engine).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let project = approved_project(&state, &req.project)?;
    let lang = match req.lang.as_deref() {
        Some(l) => parse_lang(l).map_err(map_err(StatusCode::BAD_REQUEST))?,
        None => TargetLanguage::C,
    };
    let sanitizer = req.build.sanitizer()?;
    let out = state
        .container
        .harness_compile(
            req.source,
            &project,
            engine,
            &req.target,
            lang,
            sanitizer,
            req.build.cmplog,
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({
        "status": format!("{:?}", out.status),
        "message": "Harness compiled successfully in sandbox.",
    })))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManagedMutatorRequest {
    project: PathBuf,
    target: String,
    engine: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttachManagedMutatorRequest {
    project: PathBuf,
    target: String,
    engine: String,
    expected_harness_id: uuid::Uuid,
    source: String,
}

async fn managed_mutator_status(
    State(state): State<AppState>,
    Json(req): Json<ManagedMutatorRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &req.project)?;
    let engine = parse_engine(&req.engine).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let status = state
        .container
        .managed_mutator_status(&project, &req.target, engine)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!(status)))
}

async fn attach_managed_mutator(
    State(state): State<AppState>,
    Json(req): Json<AttachManagedMutatorRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &req.project)?;
    let engine = parse_engine(&req.engine).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let status = state
        .container
        .attach_managed_mutator(
            &project,
            &req.target,
            engine,
            req.expected_harness_id,
            req.source,
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!(status)))
}

#[derive(Debug, Deserialize)]
struct HarnessQualificationRequest {
    project: PathBuf,
    target: String,
    engine: String,
    lang: Option<String>,
}

/// One-click project fuzzing, first half (the GUI's "Fuzz this project"):
/// discover and pick a target, then reuse its approved harness or build and
/// smoke-test one. Never approves the harness or starts a campaign.
///
/// Unknown fields are refused: a choice the server does not read must not look
/// accepted. The model-review opt-out is one of them, because it is granted
/// only at the machine that runs oxfuzz.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FuzzPrepareBody {
    project: PathBuf,
    /// Absent: the enabled engine that drives the project's main language.
    engine: Option<String>,
    target: Option<String>,
    lang: Option<String>,
    #[serde(default)]
    fresh: bool,
    #[serde(default)]
    build: FuzzPrepareBuild,
}

/// Build choices of a freshly drafted harness; absent fields keep the
/// configured defaults.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct FuzzPrepareBuild {
    sanitizer: Option<String>,
    cmplog: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectLanguageBody {
    project: PathBuf,
}

/// The language a project is mainly written in, or `null`.
async fn project_language(
    State(state): State<AppState>,
    Json(req): Json<ProjectLanguageBody>,
) -> ApiResult<Option<&'static str>> {
    let project = approved_project(&state, &req.project)?;
    let language = state
        .container
        .project_language(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(language.map(TargetLanguage::as_str)))
}

async fn fuzz_prepare(
    State(state): State<AppState>,
    Json(req): Json<FuzzPrepareBody>,
) -> ApiResult<hf_service::FuzzPrepared> {
    let bad_request = map_err(StatusCode::BAD_REQUEST);
    let engine = req
        .engine
        .as_deref()
        .map(parse_engine)
        .transpose()
        .map_err(&bad_request)?;
    let lang = req
        .lang
        .as_deref()
        .map(parse_lang)
        .transpose()
        .map_err(&bad_request)?;
    let sanitizer = req
        .build
        .sanitizer
        .as_deref()
        .map(str::parse)
        .transpose()
        .map_err(&bad_request)?;
    let project = approved_project(&state, &req.project)?;
    let prepared = workflow_container(&state, ExplicitAction::RunHarness)
        .fuzz_prepare(
            hf_service::FuzzPrepareRequest {
                project: &project,
                target: req.target.as_deref(),
                engine,
                lang,
                review_bypass: hf_service::HarnessReviewBypass::NotRequested,
                fresh: req.fresh,
                sanitizer,
                cmplog: req.build.cmplog,
            },
            &|stage| {
                // Swallowed: a stage event over the size limit is dropped; the
                // response carries the authoritative result.
                let _ = state
                    .publish_event(SseEvent::FuzzStage(hf_service::FuzzStageView::from(&stage)));
            },
            &|progress| {
                if let hf_service::FuzzProgress::LogLine(line) = progress {
                    // Swallowed: an oversized build line is dropped from the
                    // live log only.
                    let _ = state.publish_event(SseEvent::FuzzLog { line });
                }
            },
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(prepared))
}

async fn harness_smoke(
    State(state): State<AppState>,
    Json(req): Json<HarnessQualificationRequest>,
) -> ApiResult<serde_json::Value> {
    let engine = parse_engine(&req.engine).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let project = approved_project(&state, &req.project)?;
    let lang = match req.lang.as_deref() {
        Some(value) => parse_lang(value).map_err(map_err(StatusCode::BAD_REQUEST))?,
        None => TargetLanguage::C,
    };
    let smoke = workflow_container(&state, ExplicitAction::RunHarness)
        .harness_smoke(&project, &req.target, engine, lang)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({
        // Mirror the Tauri command: crashes during smoke mean it did not pass.
        "status": if smoke.summary.passed { "SmokePassed" } else { "SmokeFailed" },
        "duration_secs": smoke.summary.duration_secs,
        "execs_per_sec": smoke.summary.execs_per_sec,
        "crashes": smoke.summary.crashes,
        "passed": smoke.summary.passed,
        // Deterministic self-verification verdict (grok-build L2): lets the UI
        // warn on a hollow pass instead of treating every "passed" as qualified.
        "verdict": smoke.verdict,
        "behavior": smoke.behavior,
    })))
}

async fn harness_promote(
    State(state): State<AppState>,
    Json(req): Json<HarnessQualificationRequest>,
) -> ApiResult<serde_json::Value> {
    let engine = parse_engine(&req.engine).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let project = approved_project(&state, &req.project)?;
    let harness = workflow_container(&state, ExplicitAction::PromoteHarness)
        .harness_promote(&project, &req.target, engine)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({
        "status": format!("{:?}", harness.status),
        "harness_id": harness.id,
        "message": "Harness approved for full campaigns.",
    })))
}

async fn harness_promote_with_findings(
    State(state): State<AppState>,
    Json(req): Json<HarnessQualificationRequest>,
) -> ApiResult<serde_json::Value> {
    let engine = parse_engine(&req.engine).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let project = approved_project(&state, &req.project)?;
    let harness = workflow_container(&state, ExplicitAction::PromoteHarness)
        .harness_promote_with_findings(&project, &req.target, engine)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({
        "status": format!("{:?}", harness.status),
        "known_findings": true,
    })))
}

#[derive(Debug, Deserialize)]
struct CoverageFunctionsRequest {
    project: PathBuf,
    target: String,
}

async fn coverage_functions(
    State(state): State<AppState>,
    Json(req): Json<CoverageFunctionsRequest>,
) -> ApiResult<Vec<String>> {
    let project = approved_project(&state, &req.project)?;
    // Measuring executes the harness; the desktop asks through its dialog.
    Ok(Json(
        operator_prompt_container(&state)
            .coverage_functions(&project, &req.target)
            .await,
    ))
}

/// Line, function and region coverage of a target's corpus; `null` until
/// a coverage build has measured it.
#[derive(Debug, Deserialize)]
struct CoverageSummaryRequest {
    project: PathBuf,
    target: String,
    /// Measure now when nothing is held; without it the route only reads.
    #[serde(default)]
    measure: bool,
}

async fn coverage_summary(
    State(state): State<AppState>,
    Json(req): Json<CoverageSummaryRequest>,
) -> ApiResult<Option<hf_service::CoverageSummaryView>> {
    let project = approved_project(&state, &req.project)?;
    let summary = if req.measure {
        // "Measure coverage" is the operator's explicit click, as on the
        // desktop: it names the harness execution it approves.
        workflow_container(&state, ExplicitAction::RunHarness)
            .coverage_summary(&project, &req.target)
            .await
    } else {
        // Opening the view only reads what was already measured.
        state
            .container
            .coverage_summary_cached(&project, &req.target)
            .await
    };
    Ok(Json(
        summary
            .map_err(classified_api_error)?
            .map(hf_service::CoverageSummaryView::from),
    ))
}

#[derive(Debug, Deserialize)]
struct GenerateSeedsRequest {
    project: String,
    target: String,
}

async fn report_formats(State(state): State<AppState>) -> ApiResult<Vec<String>> {
    Ok(Json(state.container.report_formats()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunComparisonRequest {
    baseline_id: uuid::Uuid,
    result_id: uuid::Uuid,
}

async fn run_comparison(
    State(state): State<AppState>,
    Json(request): Json<RunComparisonRequest>,
) -> ApiResult<serde_json::Value> {
    for id in [request.baseline_id, request.result_id] {
        let project = state
            .container
            .run_project(id)
            .await
            .map_err(classified_api_error)?;
        let _approved_owner = approved_project(&state, &project)?;
    }
    Ok(Json(public_value(
        state
            .container
            .run_comparison(request.baseline_id, request.result_id)
            .await
            .map_err(classified_api_error)?,
    )?))
}

async fn run_history(
    State(state): State<AppState>,
    Json(req): Json<WorkbenchRequest>,
) -> ApiResult<serde_json::Value> {
    let project = required_approved_project(&state, req.project.as_deref())?;
    let history = state
        .container
        .run_history(Some(&project))
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(history)?))
}

#[derive(Debug, Deserialize)]
struct RunIdRequest {
    run_id: String,
}

async fn run_coverage_series(
    State(state): State<AppState>,
    Json(req): Json<RunIdRequest>,
) -> ApiResult<serde_json::Value> {
    approve_run_owner(&state, &req.run_id).await?;
    let series = state
        .container
        .run_coverage_series(&req.run_id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(series)?))
}

async fn run_harness_source(
    State(state): State<AppState>,
    Json(req): Json<RunIdRequest>,
) -> ApiResult<String> {
    approve_run_owner(&state, &req.run_id).await?;
    let source = state
        .container
        .run_harness_source(&req.run_id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(source))
}

async fn revert_harness_from_run(
    State(state): State<AppState>,
    Json(req): Json<RunIdRequest>,
) -> ApiResult<serde_json::Value> {
    approve_run_owner(&state, &req.run_id).await?;
    let out = state
        .container
        .revert_harness_from_run(&req.run_id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({
        "status": format!("{:?}", out.status),
        "message": "Reverted and recompiled the harness in the sandbox.",
    })))
}

#[derive(Debug, Deserialize)]
struct RunStartRequest {
    project: PathBuf,
    target: String,
    engine: String,
    #[serde(alias = "duration")]
    duration_secs: u64,
    /// Decimal text, not a JSON number: browser clients lose bits above
    /// 2^53 through JavaScript's float numbers, so the seed travels as a
    /// string exactly like `ReplayReview.seed`.
    seed: Option<String>,
    /// CPUs to allocate; the configured maximum when omitted.
    cpus: Option<u32>,
    /// Per-input timeout in milliseconds; the configured default when omitted.
    timeout_ms: Option<u64>,
    /// AFL++: resume from the retained queue.
    resume: Option<bool>,
    /// Sanitizer the promoted harness must have been built with.
    sanitizer: Option<String>,
    /// AFL++: run the `CmpLog` companion.
    cmplog: Option<bool>,
    /// AI policy for the run's model-assisted steps (dictionary
    /// augmentation); `auto` when omitted.
    #[serde(default)]
    ai: hf_service::AiPolicy,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayStartRequest {
    review: hf_service::ReplayReview,
}

enum CampaignLaunch {
    Fresh {
        project: PathBuf,
        target: String,
        engine: EngineKind,
        duration_secs: u64,
        seed: Option<u64>,
        options: hf_service::FuzzRunOptions,
        ai: hf_service::AiPolicy,
    },
    Replay(hf_service::ReplayReview),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayReviewQuery {
    inputs: Option<hf_service::ReplayInputs>,
}

async fn run_harness_behavior(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    let evidence = state
        .container
        .harness_behavior(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(evidence)?))
}

async fn run_function_coverage(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    let evidence = state
        .container
        .run_function_coverage(id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(evidence)?))
}

async fn replay_review(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Query(query): Query<ReplayReviewQuery>,
) -> ApiResult<serde_json::Value> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    let review = state
        .container
        .replay_review_with_inputs(id, query.inputs)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(review)?))
}

async fn replay_start(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Json(req): Json<ReplayStartRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let owner = state
        .container
        .run_project(id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    if id != req.review.run_id {
        return Err(classified_api_error(ClassifiedError::Validation(
            "Replay review does not match the requested run".to_owned(),
        )));
    }
    launch_campaign(state, CampaignLaunch::Replay(req.review)).await
}

async fn run_start(
    State(state): State<AppState>,
    Json(req): Json<RunStartRequest>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let project = approved_project(&state, &req.project)?;
    let engine = parse_engine(&req.engine).map_err(map_err(StatusCode::BAD_REQUEST))?;
    if engine == EngineKind::Syzkaller {
        return Err(classified_api_error(ClassifiedError::Validation(
            "Syzkaller requires the trusted local desktop workflow for kernel and VM artifacts"
                .to_owned(),
        )));
    }
    launch_campaign(
        state,
        CampaignLaunch::Fresh {
            project,
            target: req.target,
            engine,
            duration_secs: req.duration_secs,
            seed: parse_seed(req.seed.as_deref()).map_err(map_err(StatusCode::BAD_REQUEST))?,
            options: hf_service::FuzzRunOptions {
                cpus: req.cpus,
                timeout_ms: req.timeout_ms,
                resume: req.resume,
                sanitizer: req
                    .sanitizer
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .map_err(map_err(StatusCode::BAD_REQUEST))?,
                cmplog: req.cmplog,
            },
            ai: req.ai,
        },
    )
    .await
}

/// Parse the decimal-text seed, rejecting non-numeric and out-of-range text
/// so every wire seed is an exact `u64`.
fn parse_seed(seed: Option<&str>) -> Result<Option<u64>, String> {
    seed.map(str::parse)
        .transpose()
        .map_err(|error| format!("invalid seed: {error}"))
}

async fn launch_campaign(
    state: AppState,
    launch: CampaignLaunch,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let progress_state = state.clone();
    let log_budget = crate::log_budget::LogBudget::starting_at(std::time::Instant::now());
    let on_progress = std::sync::Arc::new(move |run_id: uuid::Uuid, progress: FuzzProgress| {
        if matches!(progress, FuzzProgress::LogLine(_))
            && !log_budget.admit(std::time::Instant::now())
        {
            return;
        }
        let (kind, data) = match progress {
            FuzzProgress::EdgesCovered(value) => ("EdgesCovered", serde_json::json!(value)),
            FuzzProgress::ExecsPerSec(value) => ("ExecsPerSec", serde_json::json!(value)),
            FuzzProgress::CrashesFound(value) => ("CrashesFound", serde_json::json!(value)),
            FuzzProgress::LogLine(value) => ("LogLine", serde_json::json!(value)),
            FuzzProgress::Stats(value) => ("Stats", serde_json::json!(value)),
            FuzzProgress::Done => ("Done", serde_json::Value::Null),
        };
        if let Err(error) = progress_state.publish_event(SseEvent::RunProgress {
            run_id: Some(run_id.to_string()),
            kind: kind.to_owned(),
            data,
        }) {
            tracing::warn!(%run_id, %error, "dropping invalid run progress event");
        }
    });
    let status_state = state.clone();
    let on_status = std::sync::Arc::new(move |run_id: uuid::Uuid, status: RunLifecycleStatus| {
        if let Err(error) = status_state.publish_event(SseEvent::RunStatus {
            run_id: run_id.to_string(),
            status: status.as_str().to_owned(),
        }) {
            tracing::warn!(%run_id, %error, "dropping invalid run status event");
        }
    });
    let run_id = match launch {
        CampaignLaunch::Fresh {
            project,
            target,
            engine,
            duration_secs,
            seed,
            options,
            ai,
        } => {
            workflow_container(&state, ExplicitAction::RunFuzzer)
                .start_fuzzer(
                    project,
                    target,
                    engine,
                    duration_secs,
                    seed,
                    options,
                    ai,
                    on_progress,
                    on_status,
                )
                .await
        }
        CampaignLaunch::Replay(review) => {
            workflow_container(&state, ExplicitAction::RunFuzzer)
                .start_replay(review, on_progress, on_status)
                .await
        }
    }
    .map_err(classified_api_error)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "run_id": run_id,
            "status": RunLifecycleStatus::Running.as_str(),
        })),
    ))
}

async fn run_status(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let run_id = uuid::Uuid::parse_str(&id).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let status = state
        .container
        .run_control_status(run_id)
        .await
        .map_err(classified_api_error)?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "run not found".to_owned(),
                }),
            )
        })?;
    let owner = state
        .container
        .run_project(run_id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    Ok(Json(public_value(status)?))
}

async fn cancel_run_by_id(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let run_id = uuid::Uuid::parse_str(&id).map_err(map_err(StatusCode::BAD_REQUEST))?;
    if state
        .container
        .run_control_status(run_id)
        .await
        .map_err(classified_api_error)?
        .is_none()
    {
        return Err((
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: "run not found".to_owned(),
            }),
        ));
    }
    let owner = state
        .container
        .run_project(run_id)
        .await
        .map_err(classified_api_error)?;
    let _approved_owner = approved_project(&state, &owner)?;
    match state
        .container
        .request_run_cancel(run_id)
        .await
        .map_err(classified_api_error)?
    {
        RunCancelOutcome::Accepted => {}
        RunCancelOutcome::NotFound => {
            return Err((
                StatusCode::NOT_FOUND,
                Json(ErrorResponse {
                    error: "run not found".to_owned(),
                }),
            ));
        }
        RunCancelOutcome::Inactive => {
            return Err((
                StatusCode::CONFLICT,
                Json(ErrorResponse {
                    error: "run is not active".to_owned(),
                }),
            ));
        }
    }
    // 2.17: the publish outcome is dropped -- the cancellation was already
    // accepted durably above, and a missing SSE subscriber (the only failure
    // mode) must not turn an accepted cancellation into an error response.
    let _ = state.publish_event(SseEvent::RunStatus {
        run_id: run_id.to_string(),
        status: "cancellation_requested".to_owned(),
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "run_id": run_id,
            "accepted": true,
        })),
    ))
}

#[derive(Debug, Deserialize)]
struct SetProjectAutoRevertRequest {
    project: String,
    enabled: bool,
    threshold_pct: f64,
    notify_only: bool,
}

async fn project_auto_revert_override(
    State(state): State<AppState>,
    Json(req): Json<ProjectRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let over = state
        .container
        .project_auto_revert_override(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(over)?))
}

#[derive(Debug, Deserialize)]
struct AuditRequest {
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn auto_revert_events(
    State(state): State<AppState>,
    Json(req): Json<AuditRequest>,
) -> ApiResult<serde_json::Value> {
    let project = required_approved_project(&state, req.project.as_deref())?;
    let events = state
        .container
        .auto_revert_events(Some(&project), req.limit.unwrap_or(200))
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(events)?))
}

#[derive(Debug, Deserialize)]
struct PolicyDecisionsQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn policy_decisions(
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<PolicyDecisionsQuery>,
) -> ApiResult<serde_json::Value> {
    let decisions = state
        .container
        .policy_decisions(q.limit.unwrap_or(200))
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(decisions)?))
}

async fn effective_auto_revert_policy(
    State(state): State<AppState>,
    Json(req): Json<ProjectRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let view = state
        .container
        .effective_auto_revert_view(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(view)?))
}

async fn project_auto_revert_overrides(
    State(state): State<AppState>,
) -> ApiResult<serde_json::Value> {
    let overrides = state
        .container
        .project_auto_revert_overrides()
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(retain_approved_projects(
        &state.security,
        overrides,
    ))?))
}

async fn set_project_auto_revert_override(
    State(state): State<AppState>,
    Json(req): Json<SetProjectAutoRevertRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    state
        .container
        .set_project_auto_revert_override(&project, req.enabled, req.threshold_pct, req.notify_only)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn clear_project_auto_revert_override(
    State(state): State<AppState>,
    Json(req): Json<ProjectRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    state
        .container
        .clear_project_auto_revert_override(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({ "ok": true })))
}

async fn all_crashes(
    State(state): State<AppState>,
    Query(req): Query<ProjectRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let crashes = state
        .container
        .project_crashes(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_file_rows(crashes)?))
}

async fn all_corpus(
    State(state): State<AppState>,
    Query(req): Query<ProjectRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let entries = state
        .container
        .project_corpus_entries_with_targets(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_file_rows(entries)?))
}

async fn export_project_data(
    State(state): State<AppState>,
    Json(req): Json<ExportProjectRequest>,
) -> ApiResult<serde_json::Value> {
    let project = required_approved_project(&state, req.project.as_deref())?;
    let export = state
        .container
        .export_project_data(Some(&project))
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(export)?))
}

#[derive(Debug, Deserialize)]
struct ExportProjectRequest {
    project: Option<String>,
}

async fn generate_seeds(
    State(state): State<AppState>,
    Json(req): Json<GenerateSeedsRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let entries = state
        .container
        .generate_seeds(&project, &req.target)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({"seeds": entries})))
}

#[derive(Debug, Deserialize)]
struct GenerateSeedsLlmRequest {
    project: String,
    target: String,
    lang: Option<String>,
    count: Option<usize>,
}

async fn generate_seeds_llm(
    State(state): State<AppState>,
    Json(req): Json<GenerateSeedsLlmRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let lang = match req.lang.as_deref() {
        Some(l) => parse_lang(l).map_err(map_err(StatusCode::BAD_REQUEST))?,
        None => TargetLanguage::C,
    };
    // The service clamps the count to a sane range; default when unspecified.
    let count = req.count.unwrap_or(12);
    let entries = state
        .container
        .generate_seeds_llm(&project, &req.target, lang, count)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({"seeds": entries})))
}

#[derive(Debug, Deserialize)]
struct CorpusRequest {
    project: String,
    target: String,
}

#[derive(Debug, Deserialize)]
struct CorpusImportRequest {
    project: String,
    target: String,
    source: String,
}

async fn corpus_import(
    State(state): State<AppState>,
    Json(req): Json<CorpusImportRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let source = approved_project(&state, std::path::Path::new(&req.source))?;
    let outcome = state
        .container
        .corpus_import(&project, &req.target, &source)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(outcome)?))
}

async fn corpus_survival(
    State(state): State<AppState>,
    Json(req): Json<CorpusRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let outcome = workflow_container(&state, ExplicitAction::RunFuzzer)
        .seed_survival(&project, &req.target)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(outcome)?))
}

async fn corpus_prune_coverage(
    State(state): State<AppState>,
    Json(req): Json<CorpusRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let outcome = workflow_container(&state, ExplicitAction::RunFuzzer)
        .corpus_prune_coverage(&project, &req.target)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(outcome)?))
}

async fn corpus_minimize(
    State(state): State<AppState>,
    Json(req): Json<CorpusRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let outcome = workflow_container(&state, ExplicitAction::RunFuzzer)
        .corpus_minimize(&project, &req.target)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(outcome)?))
}

async fn corpus_capabilities(
    State(state): State<AppState>,
    Json(req): Json<CorpusRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let capabilities = state
        .container
        .corpus_capabilities(&project, &req.target)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(capabilities)?))
}

async fn corpus(
    State(state): State<AppState>,
    Path(op): Path<String>,
    Json(req): Json<CorpusRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    match op.as_str() {
        "list" => {
            let corpus = state
                .container
                .corpus_inventory(&project, &req.target)
                .await
                .map_err(classified_api_error)?;
            Ok(Json(public_file_rows(corpus.entries)?))
        }
        "seed" => {
            let change = state
                .container
                .corpus_seed(&project, &req.target)
                .await
                .map_err(classified_api_error)?;
            Ok(Json(
                serde_json::json!({"seeded": change.added, "entries": change.total}),
            ))
        }
        "grow" => {
            let change = state
                .container
                .corpus_grow(&project, &req.target)
                .await
                .map_err(classified_api_error)?;
            Ok(Json(
                serde_json::json!({"added": change.added, "entries": change.total}),
            ))
        }
        "prune" => {
            let outcome = state
                .container
                .corpus_prune(&project, &req.target)
                .await
                .map_err(classified_api_error)?;
            Ok(Json(public_value(outcome)?))
        }
        other => Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("unknown op: {other}"),
            }),
        )),
    }
}

#[derive(Debug, Deserialize)]
struct TriageRequest {
    project: String,
    target: String,
    #[serde(default)]
    ai: hf_service::AiPolicy,
}

async fn triage(
    State(state): State<AppState>,
    Json(req): Json<TriageRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let deduped = workflow_container(&state, ExplicitAction::Triage)
        .triage(&project, &req.target, req.ai)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_file_rows(deduped)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanCrashesRequest {
    project: String,
    target: String,
    scan_id: uuid::Uuid,
}

async fn scan_crashes(
    State(state): State<AppState>,
    Json(req): Json<ScanCrashesRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let progress_state = state.clone();
    let progress = std::sync::Arc::new(move |event| {
        if let Err(error) = progress_state.publish_event(SseEvent::ScanProgress(event)) {
            tracing::debug!(%error, "crash scan progress not delivered");
        }
    });
    let crashes = workflow_container(&state, ExplicitAction::Triage)
        .scan_crashes(&project, &req.target, req.scan_id, progress)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_file_rows(crashes)?))
}

/// Stop a crash scan. A running scan is stopped only for a caller approved
/// for its project; an id no running scan holds is passed through, so a stop
/// sent before the scan registers still refuses it.
async fn cancel_crash_scan(
    State(state): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<hf_service::OperationCancelOutcome> {
    if let Some(project) = state.container.crash_scan_project(id) {
        approved_project(&state, &project)?;
    }
    Ok(Json(state.container.cancel_crash_scan(id)))
}

#[derive(serde::Deserialize)]
struct VerifyCrashRequest {
    project: String,
    target: String,
    run_id: uuid::Uuid,
    crash_id: uuid::Uuid,
    #[serde(default)]
    ai: hf_service::AiPolicy,
}

/// On-demand LLM verdict for one crash (L2 4c): the caller names the
/// persisted crash by id, so verifying is opt-in per crash without blocking a
/// whole scan on model calls, and the prompt is rendered from retained
/// evidence -- never a client-supplied crash body (Engineering Protocol 2.13).
async fn verify_crash(
    State(state): State<AppState>,
    Json(req): Json<VerifyCrashRequest>,
) -> ApiResult<serde_json::Value> {
    // Require an approved project for auth parity with triage; the service
    // resolves the crash from the store and rejects foreign or stale ids.
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let verdict = state
        .container
        .verify_crash_by_id(&project, req.crash_id, req.run_id, &req.target, req.ai)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(verdict)?))
}

async fn system_snapshot(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    let snapshot = state
        .container
        .system_snapshot()
        .await
        .map_err(map_err(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(public_value(snapshot)?))
}

async fn diagnostics_cost_summary(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    let summary = state
        .container
        .cost_summary()
        .await
        .map_err(map_err(StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(public_value(summary)?))
}

async fn system_status(State(_): State<AppState>) -> Json<hf_service::SystemStatus> {
    Json(hf_service::system_status().await)
}

#[derive(Debug, Deserialize)]
struct WorkbenchRequest {
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    target: Option<String>,
}

fn opt_target(target: Option<&String>) -> Option<&str> {
    target.filter(|t| !t.is_empty()).map(String::as_str)
}

async fn workbench_dashboard(
    State(state): State<AppState>,
    Json(req): Json<WorkbenchRequest>,
) -> ApiResult<serde_json::Value> {
    let project = required_approved_project(&state, req.project.as_deref())?;
    let dashboard = state
        .container
        .workbench_dashboard(Some(&project), opt_target(req.target.as_ref()))
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(dashboard)?))
}

async fn harness_review_queue(
    State(state): State<AppState>,
    Json(req): Json<WorkbenchRequest>,
) -> ApiResult<serde_json::Value> {
    let project = required_approved_project(&state, req.project.as_deref())?;
    let queue = state
        .container
        .harness_review_queue(Some(&project), opt_target(req.target.as_ref()))
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(queue)?))
}

#[derive(Debug, Deserialize)]
struct HarnessActiveReviewRequest {
    project: PathBuf,
    target: String,
}

/// The target's active harness, whatever engine it was built for.
async fn harness_active_review(
    State(state): State<AppState>,
    Json(req): Json<HarnessActiveReviewRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, &req.project)?;
    let review = state
        .container
        .harness_active_review(&project, &req.target)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(public_value(review)?))
}

#[derive(Debug, Deserialize)]
struct ArtifactSummaryRequest {
    project: String,
    target: String,
}

async fn artifact_summary(
    State(state): State<AppState>,
    Json(req): Json<ArtifactSummaryRequest>,
) -> ApiResult<hf_service::ArtifactSummary> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    Ok(Json(
        state.container.artifact_summary(&project, &req.target),
    ))
}

#[derive(Debug, Deserialize)]
struct IssueExportRequest {
    project: String,
    crash_id: String,
}

async fn issue_export(
    State(state): State<AppState>,
    Json(req): Json<IssueExportRequest>,
) -> ApiResult<hf_service::IssueExport> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let export = state
        .container
        .issue_export(&project, &req.crash_id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(export))
}

#[derive(Debug, Deserialize)]
struct FileIssueRequest {
    project: String,
    crash_id: String,
}

async fn file_issue(
    State(state): State<AppState>,
    Json(req): Json<FileIssueRequest>,
) -> ApiResult<hf_service::CreatedIssue> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let created = workflow_container(&state, ExplicitAction::PublishFindings)
        .file_issue(&project, &req.crash_id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(created))
}

async fn issue_tracker_configured(State(state): State<AppState>) -> Json<bool> {
    Json(state.container.issue_tracker_configured())
}

async fn issue_tracker_test(State(state): State<AppState>) -> ApiResult<bool> {
    state
        .container
        .issue_tracker_test_connection()
        .await
        .map(|()| Json(true))
        .map_err(classified_api_error)
}

#[derive(Debug, Deserialize)]
struct DefectDojoPushRequest {
    project: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    expected_run_id: Option<uuid::Uuid>,
}

async fn defectdojo_push(
    State(state): State<AppState>,
    Json(req): Json<DefectDojoPushRequest>,
) -> ApiResult<hf_service::PushOutcome> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let outcome = workflow_container(&state, ExplicitAction::PublishFindings)
        .push_to_defectdojo_for_run(&project, req.target.as_deref(), req.expected_run_id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(outcome))
}

async fn defectdojo_test(State(state): State<AppState>) -> ApiResult<bool> {
    state
        .container
        .defectdojo_test_connection()
        .await
        .map_err(classified_api_error)?;
    Ok(Json(true))
}

async fn defectdojo_configured(State(state): State<AppState>) -> ApiResult<bool> {
    Ok(Json(state.container.defectdojo_configured()))
}

async fn defectdojo_status(State(_): State<AppState>) -> Json<hf_service::DefectDojoStatus> {
    Json(hf_service::defectdojo_lifecycle::status().await)
}

async fn defectdojo_start(State(_): State<AppState>) -> ApiResult<hf_service::DefectDojoStatus> {
    hf_service::defectdojo_lifecycle::start()
        .await
        .map(Json)
        .map_err(map_err(StatusCode::BAD_REQUEST))
}

async fn defectdojo_stop(State(_): State<AppState>) -> ApiResult<hf_service::DefectDojoStatus> {
    hf_service::defectdojo_lifecycle::stop()
        .await
        .map(Json)
        .map_err(map_err(StatusCode::BAD_REQUEST))
}

/// The saved report drafts a client of this server may see: those of a
/// project under an approved root, and those no project owns.
///
/// The DTO redacts the owner, but a draft is its title, its target and the
/// whole text of the report, so the drafts of every other project on the
/// machine are left out, as a list keyed by project leaves out other
/// projects' records.
///
/// With `project`, an approved project, the list is that project's drafts
/// and the unowned ones: what a view of one project shows.
async fn list_report_drafts(
    State(state): State<AppState>,
    Query(query): Query<ReportListQuery>,
) -> ApiResult<serde_json::Value> {
    let mut reports = match approved_optional_project(&state, query.project.as_ref())? {
        Some(project) => state.container.list_project_report_drafts(&project),
        None => state.container.list_report_drafts(),
    }
    .map_err(classified_api_error)?;
    reports.retain(|draft| {
        draft.project.is_empty()
            || state
                .security
                .approve_project(std::path::Path::new(&draft.project))
                .is_ok()
    });
    Ok(Json(public_value(reports)?))
}

#[derive(Debug, Deserialize)]
struct ReportListQuery {
    /// Limit the list to this project's drafts and the unowned ones.
    #[serde(default)]
    project: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SaveReportDraftRequest {
    #[serde(default)]
    id: Option<String>,
    title: String,
    /// The owning project. Omitted means "keep the owner saved under `id`";
    /// an explicit value replaces it (an empty string clears it, keeping
    /// manually authored unowned drafts possible).
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    target: Option<String>,
    status: String,
    content: String,
}

/// Save or update one editable report draft over HTTP.
///
/// The listing DTO redacts `project`, so a browser cannot resend the owner it
/// never saw. An update by stable id resolves the saved owner server-side
/// and authorizes it before anything is written: an omitted project
/// preserves that saved owner's exact stored spelling, an explicit nonempty
/// project must itself be a real approved path -- a redaction marker fails
/// that authorization like any other non-path -- and only an explicit
/// replacement stores the canonical approved spelling. A new report must
/// name its owner explicitly.
async fn save_report_draft(
    State(state): State<AppState>,
    Json(req): Json<SaveReportDraftRequest>,
) -> ApiResult<serde_json::Value> {
    let id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());
    // Resolve the stored draft first: an update by id may only touch a
    // report whose saved owner the web project policy approves, and that
    // saved owner -- not a client copy -- is what an omitted project
    // preserves.
    let stored = match id {
        Some(id) => Some(hf_service::report_store::report_draft(id).map_err(classified_api_error)?),
        None => None,
    };
    if let Some(draft) = &stored {
        if !draft.project.is_empty() {
            // Authorization canonicalizes the saved owner to approve it;
            // the stored spelling itself is preserved verbatim below, and
            // publication re-canonicalizes when it executes.
            approved_project(&state, std::path::Path::new(&draft.project))?;
        }
    }
    let project = match (&stored, req.project.as_deref().map(str::trim)) {
        // A new report must name its owner explicitly; there is no saved
        // owner an omitted project could preserve.
        (None, None) => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(ErrorResponse {
                    error: "project is required for a new report draft".to_owned(),
                }),
            ));
        }
        // An omitted project preserves the saved owner's exact stored
        // spelling, including the empty owner of an unowned draft.
        (Some(draft), None) => draft.project.clone(),
        // An explicit value replaces the owner: empty clears it, nonempty
        // must be a real approved path and is stored canonically.
        (_, Some("")) => String::new(),
        (_, Some(replacement)) => approved_project(&state, std::path::Path::new(replacement))?
            .to_string_lossy()
            .into_owned(),
    };
    let report = state
        .container
        .save_report_draft(
            req.id,
            &req.title,
            &project,
            req.target.as_deref(),
            &req.status,
            &req.content,
        )
        .map_err(classified_api_error)?;
    Ok(Json(public_value(report)?))
}

#[derive(Debug, Deserialize)]
struct DeleteReportDraftRequest {
    id: String,
}

/// Delete one saved report draft by its stable id.
///
/// The saved owner is resolved server-side and authorized first, as an
/// update by id does: a draft of a project outside the approved roots is not
/// this server's to delete. A draft no project owns may be deleted, and an
/// id with no draft stays a success. A stored draft that cannot be read has
/// an owner nobody can check, so it is not deleted here.
async fn delete_report_draft(
    State(state): State<AppState>,
    Json(req): Json<DeleteReportDraftRequest>,
) -> ApiResult<()> {
    let stored =
        hf_service::report_store::stored_report_draft(&req.id).map_err(classified_api_error)?;
    if let Some(draft) = stored.filter(|draft| !draft.project.is_empty()) {
        approved_project(&state, std::path::Path::new(&draft.project))?;
    }
    state
        .container
        .delete_report_draft(&req.id)
        .map_err(classified_api_error)?;
    Ok(Json(()))
}

/// Push a saved report's findings to `DefectDojo`, addressed by stable id.
///
/// The id is the only client input: the owner and target are resolved
/// server-side from the stored draft -- the listing DTO redacts `project`,
/// so no client copy is ever trusted. The resolved snapshot is authorized as
/// a whole, the policy's canonical owner is bound into that same snapshot,
/// and it is published without re-reading the editable draft, so a
/// concurrent draft edit cannot slip a different owner past the approval.
async fn report_defectdojo_push(
    State(state): State<AppState>,
    Path(report_id): Path<String>,
    request: axum::extract::Request,
) -> ApiResult<hf_service::PushOutcome> {
    require_empty_request_body(request).await?;
    let publication = state
        .container
        .resolve_report_publication(&report_id)
        .map_err(classified_api_error)?;
    // Approve the resolved owner before any service call can canonicalize
    // it into a classified (path-bearing) message; the bounded policy error
    // is the only failure surface a foreign owner sees.
    let approved_owner = approved_project(&state, publication.project())?;
    let outcome = workflow_container(&state, ExplicitAction::PublishFindings)
        .push_report_to_defectdojo(&publication.with_canonical_project(approved_owner))
        .await
        .map_err(classified_api_error)?;
    Ok(Json(outcome))
}

async fn provider_statuses(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    let statuses = state.container.provider_statuses().await;
    let arr: Vec<serde_json::Value> = statuses
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "id": s.id.0,
                "frozen": s.is_frozen,
                "freeze_reason": s.freeze_reason,
                "active_requests": s.active_requests,
                "total_requests": s.total_requests,
                "total_errors": s.total_errors,
            })
        })
        .collect();
    Ok(Json(serde_json::Value::Array(arr)))
}

async fn provider_thaw(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    state
        .container
        .thaw_provider(&id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({ "id": id, "thawed": true })))
}

async fn clear_knowledge(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    state
        .container
        .clear_knowledge()
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({ "cleared": true })))
}

async fn delete_project(
    State(state): State<AppState>,
    Json(req): Json<ProjectRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    state
        .container
        .delete_project(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(serde_json::json!({ "deleted": true })))
}

#[derive(Debug, Deserialize)]
struct CrashIdRequest {
    project: String,
    crash_id: String,
}

async fn delete_crash(
    State(state): State<AppState>,
    Json(req): Json<CrashIdRequest>,
) -> ApiResult<bool> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    state
        .container
        .delete_project_crash(&project, &req.crash_id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(true))
}

#[derive(Debug, Deserialize)]
struct CorpusEntryRequest {
    project: String,
    target_id: uuid::Uuid,
    sha256: String,
}

async fn delete_corpus_entry(
    State(state): State<AppState>,
    Json(req): Json<CorpusEntryRequest>,
) -> ApiResult<bool> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    state
        .container
        .delete_project_corpus_entry(&project, req.target_id, &req.sha256)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(true))
}

async fn clear_all_artifacts(
    State(state): State<AppState>,
    Json(req): Json<ProjectRequest>,
) -> ApiResult<bool> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    state
        .container
        .clear_project_artifacts(&project)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(true))
}

async fn delete_run(
    State(state): State<AppState>,
    Json(req): Json<RunIdRequest>,
) -> ApiResult<bool> {
    approve_run_owner(&state, &req.run_id).await?;
    state
        .container
        .delete_run(&req.run_id)
        .await
        .map_err(run_history_api_error)?;
    Ok(Json(true))
}

async fn clear_all_runs(
    State(state): State<AppState>,
    Json(req): Json<ProjectRequest>,
) -> ApiResult<hf_service::RunClearOutcome> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let outcome = state
        .container
        .clear_project_runs(&project)
        .await
        .map_err(run_history_api_error)?;
    Ok(Json(outcome))
}

async fn sarif(State(state): State<AppState>, Json(req): Json<TriageRequest>) -> ApiResult<String> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let doc = state
        .container
        .export_sarif(&project, &req.target)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(doc))
}

/// The report request body: a triage request plus an optional language. Omitting
/// the field yields English, so existing clients are unaffected.
#[derive(Debug, Deserialize)]
struct ReportRequest {
    project: String,
    target: String,
    #[serde(default)]
    language: hf_service::ReportLanguage,
    #[serde(default)]
    expected_run_id: Option<uuid::Uuid>,
    /// AI policy for the narrative composition; `auto` when omitted.
    #[serde(default)]
    ai: hf_service::AiPolicy,
}

async fn report(
    State(state): State<AppState>,
    Json(req): Json<ReportRequest>,
) -> ApiResult<String> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    // The report measures coverage by compiling and executing the harness.
    // Composing a report does not name that execution, so the operator is
    // asked rather than assumed to consent or to refuse.
    let markdown = operator_prompt_container(&state)
        .generate_report_for_run(
            &project,
            &req.target,
            req.language,
            req.expected_run_id,
            req.ai,
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(markdown))
}

#[derive(Debug, Deserialize)]
struct ChatAgentRequest {
    message: String,
    response_language: Option<hf_service::ChatResponseLanguage>,
    #[serde(default)]
    display_message: Option<String>,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    /// Prior conversation turns, used only when no persistent session applies.
    #[serde(default)]
    history: Vec<ChatHistoryTurn>,
    /// Provider id that must answer the turn; empty or absent keeps routing.
    #[serde(default)]
    provider: Option<String>,
    /// Client-chosen id that `/chat/cancel` uses to stop the turn.
    #[serde(default)]
    turn_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChatHistoryTurn {
    role: String,
    content: String,
}

/// Delivers approval prompts of web chat turns to browsers over SSE.
struct SseApprovalNotifier {
    state: AppState,
}

impl hf_service::approval::ApprovalNotifier for SseApprovalNotifier {
    fn requested(
        &self,
        request: &hf_service::approval::PermissionRequest,
    ) -> hf_service::approval::Delivery {
        use hf_service::approval::Delivery;
        match self
            .state
            .deliver_event(SseEvent::PermissionRequest(request.clone()))
        {
            Ok(()) => Delivery::Delivered,
            Err(PublishEventError::NoSubscriber) => Delivery::Undelivered(
                "no approval client is connected to GET /events: open the web UI to answer \
                 approval prompts, or set HF_AUTO_APPROVE=1 on the server to approve gated \
                 actions unattended"
                    .to_owned(),
            ),
            Err(error) => Delivery::Undelivered(format!(
                "the approval prompt could not be published over SSE: {error}"
            )),
        }
    }

    fn closed(&self, closed: &hf_service::approval::PermissionClosed) {
        if let Err(error) = self
            .state
            .publish_event(SseEvent::PermissionClosed(closed.clone()))
        {
            // A browser keeps a stale prompt until its deadline; an answer to
            // it is refused as no longer pending.
            tracing::warn!(%error, "approval close could not be published");
        }
    }
}

fn parse_turn_id(turn_id: &str) -> Result<uuid::Uuid, ApiError> {
    uuid::Uuid::parse_str(turn_id).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("invalid chat turn id: {error}"),
            }),
        )
    })
}

/// Whether this server asks a person for approvals over SSE and accepts the
/// answer at `/chat/permission`.
///
/// Only a server with a bearer token does: every prompt reader and every
/// answer then holds the token, the same single-principal model as the
/// desktop shell. An open-access loopback server (`HF_WEB_TOKEN_OPTIONAL`
/// without a token) cannot tell the operator from any other local process --
/// a process could read prompts on `/events` and approve its own turn -- so it
/// keeps the environment gate: denied with guidance unless `HF_AUTO_APPROVE`.
fn interactive_approval_enabled(state: &AppState) -> bool {
    state.security.token_configured()
}

/// The container an explicit workflow route runs on.
///
/// On a token-authenticated server the request is the operator's decision for
/// the one operation the route selects, exactly as a desktop click is: the
/// token holder is already the single principal who answers approval prompts
/// (see [`interactive_approval_enabled`]). Approval is limited to `action` on
/// this clone, so nothing else inherits it and a hard policy denial still
/// applies. An open-access server cannot tell the operator from any other
/// local process and keeps the environment gate.
pub(crate) fn workflow_container(state: &AppState, action: ExplicitAction) -> ServiceContainer {
    if interactive_approval_enabled(state) {
        with_user_approval(&state.container, action)
    } else {
        state.container.clone()
    }
}

/// The container for work whose approvals the operator is asked about: a web
/// chat turn, and a read or report that measures coverage (the request names
/// no execution, so the click is not consent to one). On a token-authenticated
/// server the approvals the policy requires are asked of the browser over SSE,
/// unless `HF_AUTO_APPROVE` already approves them for this headless server.
/// Any other server keeps the container's environment gate. The desktop twin
/// is `with_approval_dialog`.
pub(crate) fn operator_prompt_container(state: &AppState) -> ServiceContainer {
    if !interactive_approval_enabled(state) || hf_service::EnvApprovalGate::auto_approve_enabled() {
        return state.container.clone();
    }
    let gate = hf_service::approval::InteractiveApprovalGate::new(
        std::sync::Arc::clone(&state.pending_approvals),
        std::sync::Arc::new(SseApprovalNotifier {
            state: state.clone(),
        }),
    );
    let guardrails = state
        .container
        .guardrails()
        .clone()
        .with_approval_gate(std::sync::Arc::new(gate));
    state.container.clone().with_guardrails(guardrails)
}

/// Drive one autonomous agent turn over the project through the service facade.
/// Tool-call progress is not streamed here; this is a request/response endpoint.
/// On a token-authenticated server approval prompts are delivered over SSE and
/// answered at `/chat/permission`; a prompt no `/events` client receives is
/// denied at once.
async fn chat_agent(
    State(state): State<AppState>,
    Json(req): Json<ChatAgentRequest>,
) -> ApiResult<String> {
    let requested = req.project.filter(|path| !path.is_empty());
    let project = approved_optional_project(&state, requested.as_ref())?;
    let session = req.session_id.filter(|s| !s.is_empty()).map(SessionId);
    let provider = req
        .provider
        .filter(|id| !id.is_empty())
        .map(hf_service::ProviderId::from_string);
    let turn_id = req.turn_id.as_deref().map(parse_turn_id).transpose()?;
    let history_fallback: Vec<Message> = req
        .history
        .into_iter()
        .map(|t| Message::new(parse_role(&t.role), t.content))
        .collect();
    let answer = operator_prompt_container(&state)
        .run_chat_turn(
            hf_service::AgentTurnRequest {
                project,
                agent_id: req.agent_id,
                session,
                history_fallback,
                message: req.message,
                display_message: req.display_message,
                response_language: req.response_language,
                provider,
                turn_id,
            },
            &SseChatSink {
                state: state.clone(),
            },
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(answer))
}

/// Forwards the steps of a web chat turn to browsers over SSE, so the turn
/// shows its tool activity while it runs, as the desktop shell's does.
struct SseChatSink {
    state: AppState,
}

#[async_trait::async_trait]
impl hf_service::EventSink for SseChatSink {
    async fn emit(&self, event: hf_service::AgentEvent) {
        // Progress is advisory: with no subscriber, or an event past the SSE
        // size limit, the turn still returns its complete answer.
        let _ = self.state.deliver_event(SseEvent::ChatEvent(event));
    }
}

#[derive(Debug, Deserialize)]
struct ChatCancelRequest {
    turn_id: String,
}

/// Stop the running chat turn the client named when it started it.
async fn chat_cancel(
    State(state): State<AppState>,
    Json(req): Json<ChatCancelRequest>,
) -> ApiResult<hf_service::OperationCancelOutcome> {
    Ok(Json(
        state
            .container
            .cancel_chat_turn(parse_turn_id(&req.turn_id)?),
    ))
}

#[derive(Debug, Deserialize)]
struct ChatPermissionRequest {
    id: String,
    approved: bool,
}

/// The refusal of the approval-prompt routes on a server without a bearer
/// token, which never prompts (see [`interactive_approval_enabled`]).
fn approval_prompts_disabled() -> ApiError {
    (
        StatusCode::FORBIDDEN,
        Json(ErrorResponse {
            error: "approval prompts are answered only on a server with HF_WEB_TOKEN set; \
                    this open-access server uses the environment gate instead (set \
                    HF_AUTO_APPROVE=1 on the server to approve gated actions)"
                .to_owned(),
        }),
    )
}

/// Answer a pending approval prompt. Returns whether a prompt was waiting.
/// Refused on a server without a bearer token.
async fn chat_answer_permission(
    State(state): State<AppState>,
    Json(req): Json<ChatPermissionRequest>,
) -> ApiResult<bool> {
    if !interactive_approval_enabled(&state) {
        return Err(approval_prompts_disabled());
    }
    let id = uuid::Uuid::parse_str(&req.id).map_err(|error| {
        (
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: format!("invalid approval id: {error}"),
            }),
        )
    })?;
    Ok(Json(state.pending_approvals.resolve(id, req.approved)))
}

/// The approval prompts still waiting for an answer, as `chat:permission_request`
/// announced them, so a browser whose event stream lagged or reconnected can
/// show a prompt it missed. Answers nothing; refused where answering is.
async fn chat_pending_permissions(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    if !interactive_approval_enabled(&state) {
        return Err(approval_prompts_disabled());
    }
    Ok(Json(public_value(state.pending_approvals.pending())?))
}

#[cfg(test)]
mod chat_sink_tests {
    use hf_service::EventSink as _;

    use super::{AppState, SseChatSink};

    /// A browser chat turn showed only "Thinking..." until it ended, because
    /// the web route discarded the turn's events; the desktop shell streams
    /// them as `chat:event`.
    #[tokio::test]
    async fn a_chat_turn_step_reaches_event_clients_under_the_desktop_event_name() {
        let state = AppState::new(hf_service::ServiceContainer::stubbed());
        let mut events = state.event_tx.subscribe();
        let sink = SseChatSink {
            state: state.clone(),
        };

        sink.emit(hf_service::AgentEvent::Started).await;

        let event = events.recv().await.expect("the step reaches the client");
        assert_eq!(event.event_name(), "chat:event");
        assert_eq!(
            serde_json::to_value(&event).unwrap(),
            serde_json::json!({ "type": "ChatEvent", "data": { "type": "started" } })
        );
    }

    #[tokio::test]
    async fn a_step_with_no_event_client_does_not_fail_the_turn() {
        let state = AppState::new(hf_service::ServiceContainer::stubbed());
        SseChatSink { state }
            .emit(hf_service::AgentEvent::Started)
            .await;
    }
}

#[cfg(test)]
mod approved_project_filter_tests {
    use super::{retain_approved_projects, WebSecurityConfig};

    #[test]
    fn a_project_keyed_list_keeps_only_approved_projects() {
        let approved = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let approved_root = std::fs::canonicalize(approved.path()).unwrap();
        let other_root = std::fs::canonicalize(other.path()).unwrap();
        let security =
            WebSecurityConfig::new(None, true, Vec::new(), vec![approved_root.clone()]).unwrap();
        let all = std::collections::HashMap::from([
            (approved_root.display().to_string(), 1),
            (other_root.display().to_string(), 2),
            ("/no/such/project".to_owned(), 3),
        ]);

        let kept = retain_approved_projects(&security, all);

        assert_eq!(
            kept.keys().cloned().collect::<Vec<_>>(),
            vec![approved_root.display().to_string()]
        );
    }
}

#[cfg(test)]
mod campaign_crash_notice_tests {
    use super::{campaign_crash_notifier, SseEvent, WebSecurityConfig};
    use hf_service::scheduler::CampaignNotice;

    fn notice(project: &std::path::Path) -> CampaignNotice {
        CampaignNotice {
            schedule_id: "nightly".to_owned(),
            campaign: "nightly".to_owned(),
            project: project.display().to_string(),
            target: "parse_header".to_owned(),
            crashes: 3,
            report_saved: true,
            defectdojo_pushed: false,
        }
    }

    #[tokio::test]
    async fn a_scheduled_campaign_crash_notice_reaches_event_clients() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        let security = WebSecurityConfig::new(None, true, Vec::new(), vec![root.clone()]).unwrap();
        let (tx, mut rx) = tokio::sync::broadcast::channel(8);

        campaign_crash_notifier(tx, security)(notice(&root));

        let event = rx.recv().await.expect("the notice reaches the client");
        assert_eq!(event.event_name(), "campaign:crash");
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!(json["type"], "CampaignCrash");
        assert_eq!(json["data"]["target"], "parse_header");
        assert_eq!(json["data"]["crashes"], 3);
        assert!(matches!(event, SseEvent::CampaignCrash(_)));
    }

    #[tokio::test]
    async fn a_notice_for_a_project_outside_the_approved_roots_is_dropped() {
        let approved = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let security = WebSecurityConfig::new(
            None,
            true,
            Vec::new(),
            vec![std::fs::canonicalize(approved.path()).unwrap()],
        )
        .unwrap();
        let (tx, mut rx) = tokio::sync::broadcast::channel(8);

        campaign_crash_notifier(tx, security)(notice(
            &std::fs::canonicalize(other.path()).unwrap(),
        ));

        assert!(
            rx.try_recv().is_err(),
            "an unapproved project must stay silent"
        );
    }
}

#[cfg(test)]
mod approval_notifier_tests {
    use hf_service::approval::{ApprovalNotifier as _, Delivery, PermissionRequest};

    use super::{AppState, SseApprovalNotifier, MAX_SSE_EVENT_BYTES};

    fn request(reason: &str) -> PermissionRequest {
        PermissionRequest {
            id: uuid::Uuid::nil().to_string(),
            action: "shell: make fuzz".to_owned(),
            reason: reason.to_owned(),
            risk: "critical".to_owned(),
            timeout_secs: 300,
        }
    }

    fn notifier() -> SseApprovalNotifier {
        SseApprovalNotifier {
            state: AppState::new(hf_service::ServiceContainer::stubbed()),
        }
    }

    #[test]
    fn a_prompt_with_no_event_client_is_reported_undelivered_with_guidance() {
        let Delivery::Undelivered(why) = notifier().requested(&request("why")) else {
            panic!("a prompt no client receives must not count as delivered");
        };
        assert!(why.contains("/events"), "{why}");
        assert!(why.contains("HF_AUTO_APPROVE"), "{why}");
    }

    #[tokio::test]
    async fn a_prompt_reaching_an_event_client_is_delivered() {
        let notifier = notifier();
        let mut events = notifier.state.event_tx.subscribe();

        assert_eq!(notifier.requested(&request("why")), Delivery::Delivered);
        let event = events.recv().await.expect("the prompt reaches the client");
        assert_eq!(
            event.event_name(),
            hf_service::approval::PERMISSION_REQUEST_EVENT
        );
    }

    #[test]
    fn an_oversized_prompt_is_reported_undelivered() {
        let notifier = notifier();
        let _events = notifier.state.event_tx.subscribe();
        let oversized = "x".repeat(MAX_SSE_EVENT_BYTES + 1);

        let Delivery::Undelivered(why) = notifier.requested(&request(&oversized)) else {
            panic!("a prompt rejected by the transport limit must not count as delivered");
        };
        assert!(why.contains("bytes"), "{why}");
    }
}

/// Parse a transcript role string into a [`Role`],
/// defaulting unknown values to `User`.
fn parse_role(role: &str) -> Role {
    match role.to_ascii_lowercase().as_str() {
        "assistant" => Role::Assistant,
        "system" => Role::System,
        "tool" => Role::Tool,
        _ => Role::User,
    }
}

// -- Session management ----------------------------------------------------
//
// All delegate to `ServiceContainer` chat/session methods, the same ones the
// desktop shell uses, so sessions behave identically across GUI/web/CLI.

#[derive(Debug, Deserialize)]
struct CreateSessionRequest {
    #[serde(default)]
    title: Option<String>,
}

async fn create_session(
    State(state): State<AppState>,
    Json(req): Json<CreateSessionRequest>,
) -> ApiResult<Option<String>> {
    let id = state
        .container
        .create_chat_session(req.title)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(id))
}

#[derive(Debug, Deserialize)]
struct SessionRequest {
    session_id: String,
}

async fn chat_history(
    State(state): State<AppState>,
    Json(req): Json<SessionRequest>,
) -> ApiResult<Vec<Message>> {
    let id = SessionId(req.session_id);
    let history = state
        .container
        .chat_history(&id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(history))
}

async fn delete_session(
    State(state): State<AppState>,
    Json(req): Json<SessionRequest>,
) -> ApiResult<bool> {
    let id = SessionId(req.session_id);
    let deleted = state
        .container
        .delete_chat_session(&id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(deleted))
}

async fn chat_rollback(
    State(state): State<AppState>,
    Json(req): Json<SessionRequest>,
) -> ApiResult<usize> {
    let id = SessionId(req.session_id);
    let removed = state
        .container
        .chat_rollback_last(&id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(removed))
}

#[derive(Debug, Deserialize)]
struct RollbackToRequest {
    session_id: String,
    checkpoint_id: String,
}

async fn chat_rollback_to(
    State(state): State<AppState>,
    Json(req): Json<RollbackToRequest>,
) -> ApiResult<usize> {
    let id = SessionId(req.session_id);
    let removed = state
        .container
        .chat_rollback_to(&id, &req.checkpoint_id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(removed))
}

async fn chat_checkpoints(
    State(state): State<AppState>,
    Json(req): Json<SessionRequest>,
) -> ApiResult<Vec<hf_service::checkpoints::CheckpointView>> {
    let id = SessionId(req.session_id);
    let checkpoints = state
        .container
        .chat_checkpoints(&id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(checkpoints))
}

#[derive(Debug, Deserialize)]
struct BranchRequest {
    session_id: String,
    fork_message_count: u32,
    #[serde(default)]
    title: Option<String>,
}

async fn chat_branch(
    State(state): State<AppState>,
    Json(req): Json<BranchRequest>,
) -> ApiResult<String> {
    let id = SessionId(req.session_id);
    let branch = state
        .container
        .chat_branch(
            &id,
            req.fork_message_count,
            req.title.filter(|t| !t.is_empty()),
        )
        .await
        .map_err(classified_api_error)?;
    Ok(Json(branch))
}

async fn chat_branches(
    State(state): State<AppState>,
    Json(req): Json<SessionRequest>,
) -> ApiResult<Vec<hf_service::checkpoints::BranchView>> {
    let id = SessionId(req.session_id);
    let branches = state
        .container
        .chat_branches(&id)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(branches))
}

// -- Knowledge base --------------------------------------------------------

#[derive(Debug, Deserialize)]
struct ProjectRequest {
    project: String,
}

/// Read-only index status (no reindex): size, build time, ingested-document
/// count, and the active retrieval config. A GET, unlike the other knowledge
/// endpoints, because it has no side effects.
async fn knowledge_stats(
    State(state): State<AppState>,
    axum::extract::Query(req): axum::extract::Query<ProjectRequest>,
) -> ApiResult<hf_service::knowledge::KnowledgeIndexStatus> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let status =
        tokio::task::spawn_blocking(move || hf_service::knowledge::stats_project(&project))
            .await
            .map_err(|error| {
                classified_api_error(ClassifiedError::Internal(format!(
                    "knowledge status task failed: {error}"
                )))
            })?;
    Ok(Json(status))
}

async fn knowledge_index(
    State(state): State<AppState>,
    Json(req): Json<ProjectRequest>,
) -> ApiResult<hf_service::knowledge::KnowledgeStats> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    // The tree walk and chunking are blocking, so run them off the async
    // runtime (same pattern as `knowledge_search`).
    let knowledge_stats = tokio::task::spawn_blocking(move || {
        hf_service::knowledge::index_project(&project)
    })
    .await
    // A panic in the blocking index (JoinError) must surface as a 500, not a
    // silent empty 200 that a client cannot distinguish from "no documents".
    .map_err(|error| {
        classified_api_error(ClassifiedError::Internal(format!(
            "knowledge index task failed: {error}"
        )))
    })?
    .map_err(classified_api_error)?;
    Ok(Json(knowledge_stats))
}

#[derive(Debug, Deserialize)]
struct IngestRequest {
    project: String,
    file: String,
}

async fn knowledge_ingest(
    State(state): State<AppState>,
    Json(req): Json<IngestRequest>,
) -> ApiResult<hf_service::knowledge::KnowledgeStats> {
    let (project, document) = state
        .security
        .approve_document(
            std::path::Path::new(&req.project),
            std::path::Path::new(&req.file),
        )
        .map_err(map_err(StatusCode::FORBIDDEN))?;
    let ingested = state
        .container
        .ingest_document(&project, &document)
        .await
        .map_err(classified_api_error)?;
    Ok(Json(ingested))
}

#[derive(Debug, Deserialize)]
struct KnowledgeSearchRequest {
    project: String,
    query: String,
    #[serde(default)]
    limit: Option<usize>,
}

async fn knowledge_search(
    State(state): State<AppState>,
    Json(req): Json<KnowledgeSearchRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    // Index-on-demand so a server restarted since the last `index` call does not
    // silently return nothing. The tree walk is blocking, so run it off the
    // async runtime.
    let hits = tokio::task::spawn_blocking(move || {
        hf_service::knowledge::search_project_ensured(&project, &req.query, req.limit.unwrap_or(10))
    })
    .await
    // A panic in the blocking search (JoinError) must surface as a 500, not a
    // silent empty 200 that a client cannot distinguish from "no matches".
    .map_err(|error| {
        classified_api_error(ClassifiedError::Internal(format!(
            "knowledge search task failed: {error}"
        )))
    })?
    .map_err(classified_api_error)?;
    Ok(Json(public_value(hits)?))
}

// -- Campaign scheduling ---------------------------------------------------
//
// Endpoints degrade to empty results when no scheduler is attached (e.g. a
// bare test state).

async fn schedule_list(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    let views = match &state.scheduler {
        Some(scheduler) => scheduler
            .list_views_within_roots(state.security.project_roots())
            .await
            .map_err(scheduler_api_error)?,
        None => Vec::new(),
    };
    Ok(Json(public_value(views)?))
}

async fn schedule_recovery_list(
    State(state): State<AppState>,
) -> RecoveryApiResult<serde_json::Value> {
    let recoveries = match &state.scheduler {
        Some(scheduler) => scheduler
            .list_one_time_recoveries_within_roots(state.security.project_roots())
            .await
            .map_err(scheduler_recovery_api_error)?,
        None => Vec::new(),
    };
    public_value(recoveries).map(Json).map_err(|_| {
        recovery_api_error(RecoveryPublicError {
            code: RecoveryPublicErrorCode::Internal,
            message: "response serialization failed",
        })
    })
}

async fn schedule_recovery_acknowledge(
    State(state): State<AppState>,
    Path(occurrence_id): Path<String>,
) -> RecoveryApiResult<serde_json::Value> {
    let scheduler = state
        .scheduler
        .as_ref()
        .ok_or_else(|| recovery_api_error(RecoveryPublicError::unavailable()))?;
    let recovery = scheduler
        .acknowledge_one_time_recovery_within_roots(&occurrence_id, state.security.project_roots())
        .await
        .map_err(scheduler_recovery_api_error)?;
    public_value(recovery).map(Json).map_err(|_| {
        recovery_api_error(RecoveryPublicError {
            code: RecoveryPublicErrorCode::Internal,
            message: "response serialization failed",
        })
    })
}

#[derive(Debug, Deserialize)]
struct HistoryQuery {
    #[serde(default)]
    limit: Option<usize>,
}

async fn schedule_history(
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<HistoryQuery>,
) -> ApiResult<serde_json::Value> {
    let views = match &state.scheduler {
        Some(scheduler) => scheduler
            .recent_executions_within_roots(q.limit.unwrap_or(20), state.security.project_roots())
            .await
            .map_err(scheduler_api_error)?,
        None => Vec::new(),
    };
    Ok(Json(public_value(views)?))
}

async fn schedule_history_clear(State(state): State<AppState>) -> ApiResult<u64> {
    let cleared = match &state.scheduler {
        Some(s) => s
            .clear_history_within_roots(state.security.project_roots())
            .await
            .map_err(scheduler_api_error)?,
        None => 0,
    };
    Ok(Json(cleared))
}

#[derive(Debug, Deserialize)]
struct ScheduleTargetsRequest {
    project: String,
}

async fn schedule_targets(
    State(state): State<AppState>,
    Json(req): Json<ScheduleTargetsRequest>,
) -> ApiResult<Vec<hf_service::SchedulableTarget>> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    state
        .container
        .schedulable_targets(&project)
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[derive(Debug, Deserialize)]
struct ScheduleCreateRequest {
    name: String,
    trigger_kind: String,
    trigger_value: String,
    project: String,
    /// Promoted target to fuzz; `None`/empty = portfolio over all promoted targets.
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    engine: String,
    /// Canonical language id of the promoted harness; defaults to C for clients
    /// written before scheduled campaigns could be anything else.
    #[serde(default = "default_campaign_lang")]
    lang: String,
    duration_secs: u64,
    /// Budget: stop after this many completed runs.
    #[serde(default)]
    max_runs: Option<u32>,
    /// Budget: stop after this much cumulative fuzz time (seconds).
    #[serde(default)]
    max_total_secs: Option<u64>,
    /// Event triggers only; validated by the service.
    #[serde(default)]
    debounce_secs: Option<u64>,
    #[serde(default)]
    filter_field: Option<String>,
    #[serde(default)]
    filter_pattern: Option<String>,
    /// Any trigger; absent or 0 = unlimited.
    #[serde(default)]
    max_executions_per_hour: Option<u32>,
}

fn default_campaign_lang() -> String {
    hf_service::TargetLanguage::C.as_str().to_owned()
}

async fn schedule_create(
    State(state): State<AppState>,
    Json(req): Json<ScheduleCreateRequest>,
) -> ApiResult<serde_json::Value> {
    let project = approved_project(&state, std::path::Path::new(&req.project))?;
    let Some(scheduler) = &state.scheduler else {
        // A create that did not take effect must not report success (2.16);
        // same unavailable condition the recovery acknowledge path reports.
        return Err(scheduler_unavailable_error());
    };
    let trigger = hf_service::scheduler::parse_trigger(&req.trigger_kind, &req.trigger_value)
        .map_err(map_err(StatusCode::BAD_REQUEST))?;
    let params = hf_service::scheduler::CampaignParams {
        project: project.to_string_lossy().into_owned(),
        target: req.target.filter(|t| !t.is_empty()),
        engine: req.engine,
        lang: req.lang,
        duration_secs: req.duration_secs,
        max_runs: req.max_runs,
        max_total_secs: req.max_total_secs,
        schedule_id: String::new(),
    };
    let options = hf_service::scheduler::ScheduleOptions {
        debounce_secs: req.debounce_secs,
        filter_field: req.filter_field,
        filter_pattern: req.filter_pattern,
        max_executions_per_hour: req.max_executions_per_hour,
    };
    scheduler
        .try_create_with_options(&req.name, &params, trigger, &options)
        .await
        .map_err(scheduler_api_error)?;
    let views = scheduler
        .list_views_within_roots(state.security.project_roots())
        .await
        .map_err(scheduler_api_error)?;
    Ok(Json(public_value(views)?))
}

/// Whether restored work is authorized to run in this process.
async fn schedule_arm_get(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    schedule_arming_response(&state, None).await
}

/// Release recovery held since start.
///
/// A scheduler comes up disarmed on every process start: a restart restores
/// what it was doing without deciding to carry on. This is that decision.
async fn schedule_arm(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    schedule_arming_response(&state, Some(true)).await
}

/// Withdraw authorization; recovery not yet released stays held.
async fn schedule_disarm(State(state): State<AppState>) -> ApiResult<serde_json::Value> {
    schedule_arming_response(&state, Some(false)).await
}

async fn schedule_arming_response(
    state: &AppState,
    change: Option<bool>,
) -> ApiResult<serde_json::Value> {
    let armed = match &state.scheduler {
        Some(scheduler) => match change {
            Some(armed) => scheduler
                .set_armed_within_roots(armed, state.security.project_roots())
                .await
                .map_err(scheduler_api_error)?,
            None => {
                scheduler
                    .runtime_status_within_roots(state.security.project_roots())
                    .await
                    .map_err(scheduler_api_error)?
                    .armed
            }
        },
        None => false,
    };
    Ok(Json(serde_json::json!({ "armed": armed })))
}

async fn schedule_concurrency_get(State(state): State<AppState>) -> ApiResult<usize> {
    let value = match &state.scheduler {
        Some(scheduler) => {
            scheduler
                .concurrency_limits_within_roots(state.security.project_roots())
                .await
                .map_err(scheduler_api_error)?
                .active_fuzz_campaign_limit
        }
        None => 0,
    };
    Ok(Json(value))
}

async fn schedule_runtime(
    State(state): State<AppState>,
) -> ApiResult<Option<hf_service::scheduler::CampaignSchedulerStatus>> {
    let status = match &state.scheduler {
        Some(scheduler) => Some(
            scheduler
                .runtime_status_within_roots(state.security.project_roots())
                .await
                .map_err(scheduler_api_error)?,
        ),
        None => None,
    };
    Ok(Json(status))
}

async fn schedule_concurrency_limits(
    State(state): State<AppState>,
) -> ApiResult<hf_service::scheduler::CampaignConcurrencyLimits> {
    let limits = match &state.scheduler {
        Some(scheduler) => scheduler
            .concurrency_limits_within_roots(state.security.project_roots())
            .await
            .map_err(scheduler_api_error)?,
        None => hf_service::scheduler::CampaignConcurrencyLimits {
            active_fuzz_campaign_limit: 0,
            scheduler_workflow_dispatch_limit: 0,
            effective_max_concurrent_fuzz_runs: 0,
        },
    };
    Ok(Json(limits))
}

#[derive(Debug, Deserialize)]
struct ConcurrencyRequest {
    max_concurrent: usize,
}

async fn schedule_concurrency_set(
    State(state): State<AppState>,
    Json(req): Json<ConcurrencyRequest>,
) -> ApiResult<usize> {
    let max_concurrent = match &state.scheduler {
        Some(s) => s
            .try_set_max_concurrent_within_roots(req.max_concurrent, state.security.project_roots())
            .await
            .map_err(scheduler_api_error)?,
        // The limit was not changed, so success would be a lie (2.16).
        None => return Err(scheduler_unavailable_error()),
    };
    Ok(Json(max_concurrent))
}

async fn schedule_delete(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let views = match &state.scheduler {
        Some(s) => {
            if !s
                .try_remove_within_roots(&id, state.security.project_roots())
                .await
                .map_err(scheduler_api_error)?
            {
                return Err(missing_schedule_error(&id));
            }
            s.list_views_within_roots(state.security.project_roots())
                .await
                .map_err(scheduler_api_error)?
        }
        // Nothing was deleted; report the unavailable scheduler instead of an
        // empty success (2.16).
        None => return Err(scheduler_unavailable_error()),
    };
    Ok(Json(public_value(views)?))
}

#[derive(Debug, Deserialize)]
struct SetEnabledRequest {
    enabled: bool,
}

async fn schedule_set_enabled(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(req): Json<SetEnabledRequest>,
) -> ApiResult<serde_json::Value> {
    let views = match &state.scheduler {
        Some(s) => {
            if !s
                .try_set_enabled_within_roots(&id, req.enabled, state.security.project_roots())
                .await
                .map_err(scheduler_api_error)?
            {
                return Err(missing_schedule_error(&id));
            }
            s.list_views_within_roots(state.security.project_roots())
                .await
                .map_err(scheduler_api_error)?
        }
        // The schedule was not toggled; fail loud instead of an empty
        // success (2.16).
        None => return Err(scheduler_unavailable_error()),
    };
    Ok(Json(public_value(views)?))
}

// -- Config endpoints ------------------------------------------------------
//
// These delegate to `hf_service::config`, the single source of truth shared
// with the CLI and GUI, so the HTTP API edits the same `config/*.toml` files.

async fn list_models(State(_): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!(hf_service::config::list_models()))
}

// -- Agent and skill registries -------------------------------------------
//
// All registry resolution, validation, and persistence is service-owned. The
// REST layer only maps typed request bodies to the same methods used by Tauri.

async fn agent_info(State(state): State<AppState>) -> Json<hf_service::AgentRegistryInfo> {
    Json(state.container.agent_registry_info())
}

async fn agent_tools(State(state): State<AppState>) -> Json<Vec<hf_service::AgentToolDefinition>> {
    Json(state.container.agent_tool_definitions())
}

async fn list_agents(State(state): State<AppState>) -> Json<Vec<hf_service::AgentDefinitionView>> {
    Json(state.container.list_agent_definitions())
}

#[derive(Debug, Deserialize)]
struct AgentIdRequest {
    id: String,
}

async fn get_agent(
    State(state): State<AppState>,
    Json(request): Json<AgentIdRequest>,
) -> Json<Option<hf_service::AgentDefinitionView>> {
    Json(
        state
            .container
            .get_agent_definition(&request.id)
            .map(hf_service::AgentDefinitionView::from),
    )
}

#[derive(Debug, Deserialize)]
struct SaveAgentRequest {
    definition: hf_service::AgentDefinition,
}

async fn save_agent(
    State(state): State<AppState>,
    Json(request): Json<SaveAgentRequest>,
) -> ApiResult<()> {
    state
        .container
        .save_agent_definition(request.definition)
        .map_err(classified_api_error)?;
    Ok(Json(()))
}

async fn delete_agent(
    State(state): State<AppState>,
    Json(request): Json<AgentIdRequest>,
) -> ApiResult<()> {
    state
        .container
        .delete_agent_definition(&request.id)
        .map_err(classified_api_error)?;
    Ok(Json(()))
}

async fn list_skills(State(state): State<AppState>) -> Json<Vec<hf_service::SkillDefinitionView>> {
    Json(state.container.list_skill_definitions())
}

#[derive(Debug, Deserialize)]
struct SkillNameRequest {
    name: String,
}

async fn read_skill(
    State(state): State<AppState>,
    Json(request): Json<SkillNameRequest>,
) -> Json<Option<hf_service::SkillDefinitionView>> {
    Json(
        state
            .container
            .get_skill_definition(&request.name)
            .map(hf_service::SkillDefinitionView::from),
    )
}

#[derive(Debug, Deserialize)]
struct SaveSkillRequest {
    definition: hf_service::SkillDefinition,
}

async fn save_skill(
    State(state): State<AppState>,
    Json(request): Json<SaveSkillRequest>,
) -> ApiResult<()> {
    state
        .container
        .save_skill_definition(request.definition)
        .map_err(classified_api_error)?;
    Ok(Json(()))
}

async fn delete_skill(
    State(state): State<AppState>,
    Json(request): Json<SkillNameRequest>,
) -> ApiResult<()> {
    state
        .container
        .delete_skill_definition(&request.name)
        .map_err(classified_api_error)?;
    Ok(Json(()))
}

async fn list_configs(State(_): State<AppState>) -> Json<serde_json::Value> {
    Json(serde_json::json!(hf_service::config::list_configs()))
}

#[derive(Debug, Deserialize)]
struct ReadConfigRequest {
    name: String,
}

async fn read_config(
    State(_): State<AppState>,
    Json(req): Json<ReadConfigRequest>,
) -> ApiResult<String> {
    let content =
        hf_service::config::read_config(&req.name).map_err(map_err(StatusCode::BAD_REQUEST))?;
    let redacted = redact_config_text(&content).map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(redacted))
}

#[derive(Debug, Deserialize)]
struct WriteConfigRequest {
    name: String,
    content: String,
}

async fn write_config(
    State(state): State<AppState>,
    Json(req): Json<WriteConfigRequest>,
) -> ApiResult<()> {
    // Typed-section rejection lives in `ServiceContainer::save_config`, so
    // the Tauri IPC path shares it; the error string arrives here unchanged
    // and maps to the same BAD_REQUEST shape.
    if req.content.contains("<redacted>") || req.content.contains("<redacted-path>") {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(ErrorResponse {
                error: "redaction markers cannot be written; supply a new value or edit through the trusted desktop settings".to_owned(),
            }),
        ));
    }
    state
        .container
        .save_config(&req.name, &req.content)
        .map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(()))
}

#[derive(Debug, Deserialize)]
struct ConfigTomlToValueRequest {
    content: String,
}

async fn config_toml_to_value(
    State(_): State<AppState>,
    Json(req): Json<ConfigTomlToValueRequest>,
) -> ApiResult<serde_json::Value> {
    let value =
        hf_service::config::toml_to_json(&req.content).map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(value))
}

#[derive(Debug, Deserialize)]
struct ConfigValueToTomlRequest {
    value: serde_json::Value,
}

async fn config_value_to_toml(
    State(_): State<AppState>,
    Json(req): Json<ConfigValueToTomlRequest>,
) -> ApiResult<String> {
    let toml =
        hf_service::config::json_to_toml(&req.value).map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(toml))
}

async fn get_providers(State(_): State<AppState>) -> ApiResult<serde_json::Value> {
    let providers = hf_service::config::get_providers()
        .into_iter()
        .map(public_provider_value)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(serde_json::Value::Array(providers)))
}

async fn setup_readiness() -> Json<hf_service::system::SetupReadiness> {
    Json(hf_service::system::setup_readiness().await)
}

async fn setup_providers() -> ApiResult<serde_json::Value> {
    let providers = hf_service::config::setup_providers()
        .map_err(map_err(StatusCode::BAD_REQUEST))?
        .into_iter()
        .map(public_provider_value)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Json(serde_json::Value::Array(providers)))
}

async fn initialize_provider(
    State(state): State<AppState>,
    Json(request): Json<ProviderConnectionRequest>,
) -> ApiResult<()> {
    state
        .container
        .initialize_provider(&request.provider)
        .map(Json)
        .map_err(map_err(StatusCode::BAD_REQUEST))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderConnectionRequest {
    provider: hf_service::config::ProviderConfig,
}

async fn provider_test(Json(request): Json<ProviderConnectionRequest>) -> ApiResult<String> {
    hf_service::config::test_provider(request.provider)
        .await
        .map(Json)
        .map_err(map_err(StatusCode::BAD_REQUEST))
}

fn public_provider_value(
    provider: hf_service::config::ProviderConfig,
) -> Result<serde_json::Value, ApiError> {
    let api_key_configured = provider
        .api_key
        .as_ref()
        .is_some_and(|value| !value.is_empty());
    let api_key_env_configured = provider
        .api_key_env
        .as_ref()
        .is_some_and(|value| !value.is_empty());
    let headers_configured = !provider.headers.is_empty();
    let mut value = public_value(provider)?;
    if let Some(object) = value.as_object_mut() {
        object.insert(
            "api_key_configured".to_owned(),
            serde_json::Value::Bool(api_key_configured),
        );
        object.insert(
            "api_key_env_configured".to_owned(),
            serde_json::Value::Bool(api_key_env_configured),
        );
        object.insert(
            "headers_configured".to_owned(),
            serde_json::Value::Bool(headers_configured),
        );
    }
    Ok(value)
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SetProvidersRequest {
    Wrapped {
        providers: Vec<hf_service::config::ProviderConfig>,
    },
    Bare(Vec<hf_service::config::ProviderConfig>),
}

impl SetProvidersRequest {
    fn into_providers(self) -> Vec<hf_service::config::ProviderConfig> {
        match self {
            Self::Wrapped { providers } | Self::Bare(providers) => providers,
        }
    }
}

async fn set_providers(
    State(state): State<AppState>,
    Json(req): Json<SetProvidersRequest>,
) -> ApiResult<()> {
    let providers = req.into_providers();
    // An all-disabled request is an intentional pool shutdown; anything else
    // that leaves no pool loaded is an activation failure, and `save_config`
    // reports the same transition as an error -- the two config-write paths
    // must agree (2.18).
    let all_disabled = providers.iter().all(|provider| !provider.enabled);
    let had_pool = state.container.provider_pool().is_some();
    hf_service::config::set_providers_preserving_secrets(&providers)
        .map_err(map_err(StatusCode::BAD_REQUEST))?;
    // Apply the new providers to the live pool so the change takes effect without
    // restarting the server.
    let loaded = state.container.reload_providers();
    if had_pool && !loaded && !all_disabled {
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "Providers saved, but none could be reloaded; the live pool is empty. \
Review the provider settings before retrying."
                    .to_owned(),
            }),
        ));
    }
    Ok(Json(()))
}

async fn get_fuzzing_settings(
    State(_): State<AppState>,
) -> ApiResult<hf_service::config::FuzzingSettings> {
    let settings = hf_service::config::effective_fuzzing_settings()
        .map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(settings))
}

#[cfg(feature = "automotive-scapy")]
async fn get_automotive_settings(
    State(state): State<AppState>,
) -> ApiResult<hf_service::config::AutomotiveSettings> {
    state
        .automotive_configs
        .get()
        .map(Json)
        .map_err(map_err(StatusCode::BAD_REQUEST))
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct SetAutomotiveSettingsRequest {
    settings: hf_service::config::AutomotiveSettings,
}

#[cfg(feature = "automotive-scapy")]
async fn set_automotive_settings(
    State(state): State<AppState>,
    Json(request): Json<SetAutomotiveSettingsRequest>,
) -> ApiResult<hf_service::config::AutomotiveSettings> {
    state
        .automotive_configs
        .set(request.settings)
        .map(Json)
        .map_err(map_err(StatusCode::BAD_REQUEST))
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveProjectRequest {
    project_root: PathBuf,
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_capabilities(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveProjectRequest>,
) -> ApiResult<hf_service::automotive::AutomotiveOperationOutcome> {
    let project_root = approved_project(&state, &request.project_root)?;
    state
        .container
        .execute_automotive(hf_service::automotive::AutomotiveOperationRequest {
            project_root,
            command: hf_service::automotive::AutomotiveCommand::Capabilities,
            approval: None,
            simulator_path: None,
        })
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveAnalyzeCaptureRequest {
    project_root: PathBuf,
    protocol: hf_service::automotive::AutomotiveProtocol,
    capture_path: PathBuf,
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_analyze_capture(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveAnalyzeCaptureRequest>,
) -> ApiResult<hf_service::automotive::AutomotiveOperationOutcome> {
    let (project_root, capture_path) = state
        .security
        .approve_document(&request.project_root, &request.capture_path)
        .map_err(map_err(StatusCode::FORBIDDEN))?;
    state
        .container
        .execute_automotive(hf_service::automotive::AutomotiveOperationRequest {
            project_root,
            command: hf_service::automotive::AutomotiveCommand::AnalyzeCapture {
                protocol: request.protocol,
                capture_path,
            },
            approval: None,
            simulator_path: None,
        })
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveImportRequest {
    project_root: PathBuf,
    format: String,
    capture_path: PathBuf,
    dbc_path: Option<PathBuf>,
}

/// Import and analyze a capture offline. Both the capture and the optional DBC
/// must resolve inside the approved project, as with other document routes.
#[cfg(feature = "automotive-scapy")]
async fn automotive_import_capture(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveImportRequest>,
) -> ApiResult<hf_service::automotive_offline::CaptureImport> {
    let (_, capture_path) = state
        .security
        .approve_document(&request.project_root, &request.capture_path)
        .map_err(map_err(StatusCode::FORBIDDEN))?;
    let dbc_path = match &request.dbc_path {
        Some(path) => Some(
            state
                .security
                .approve_document(&request.project_root, path)
                .map_err(map_err(StatusCode::FORBIDDEN))?
                .1,
        ),
        None => None,
    };
    state
        .container
        .automotive_import_capture(&capture_path, &request.format, dbc_path.as_deref())
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveDiffRequest {
    project_root: PathBuf,
    format: String,
    first_path: PathBuf,
    second_path: PathBuf,
}

/// Compare two captures offline; both must resolve inside the approved project.
#[cfg(feature = "automotive-scapy")]
async fn automotive_diff_captures(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveDiffRequest>,
) -> ApiResult<hf_service::automotive_offline::CaptureDiffView> {
    let (_, first_path) = state
        .security
        .approve_document(&request.project_root, &request.first_path)
        .map_err(map_err(StatusCode::FORBIDDEN))?;
    let (_, second_path) = state
        .security
        .approve_document(&request.project_root, &request.second_path)
        .map_err(map_err(StatusCode::FORBIDDEN))?;
    state
        .container
        .automotive_diff_captures(&first_path, &second_path, &request.format)
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveMutationRequest {
    project_root: PathBuf,
    protocol: hf_service::automotive::AutomotiveProtocol,
    source_path: PathBuf,
    deterministic_seed: u64,
    mutation_count: u32,
    media_type: String,
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_generate_mutations(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveMutationRequest>,
) -> ApiResult<hf_service::automotive::AutomotiveOperationOutcome> {
    let (project_root, source_path) = state
        .security
        .approve_document(&request.project_root, &request.source_path)
        .map_err(map_err(StatusCode::FORBIDDEN))?;
    state
        .container
        .execute_automotive(hf_service::automotive::AutomotiveOperationRequest {
            project_root,
            command: hf_service::automotive::AutomotiveCommand::GenerateMutations {
                protocol: request.protocol,
                source_path,
                deterministic_seed: request.deterministic_seed,
                mutation_count: request.mutation_count,
                media_type: request.media_type,
            },
            approval: None,
            simulator_path: None,
        })
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveReplayPlanRequest {
    project_root: PathBuf,
    protocol: hf_service::automotive::AutomotiveProtocol,
    source_path: PathBuf,
    target_mode: hf_service::automotive::AutomotiveMode,
    deterministic_seed: u64,
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_build_replay_plan(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveReplayPlanRequest>,
) -> ApiResult<hf_service::automotive::AutomotiveOperationOutcome> {
    let (project_root, source_path) = state
        .security
        .approve_document(&request.project_root, &request.source_path)
        .map_err(map_err(StatusCode::FORBIDDEN))?;
    state
        .container
        .execute_automotive(hf_service::automotive::AutomotiveOperationRequest {
            project_root,
            command: hf_service::automotive::AutomotiveCommand::BuildReplayPlan {
                protocol: request.protocol,
                source_path,
                target_mode: request.target_mode,
                deterministic_seed: request.deterministic_seed,
            },
            approval: None,
            simulator_path: None,
        })
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveExecuteReplayRequest {
    project_root: PathBuf,
    mode: hf_service::automotive::ModeConfig,
    plan: hf_service::automotive::ReplayPlan,
    approval: Option<hf_service::automotive::AutomotiveApprovalEvidence>,
    /// Program in the project that answers on a private virtual bus.
    #[serde(default)]
    simulator_path: Option<PathBuf>,
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_execute_replay(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveExecuteReplayRequest>,
) -> ApiResult<hf_service::automotive::AutomotiveOperationOutcome> {
    let project_root = approved_project(&state, &request.project_root)?;
    // A replay on a private virtual bus is the operator's decision, as a scan
    // and a monitor of one are. Every other mode keeps the server's own
    // gate: a request never approves a transmission on a physical bench,
    // which also needs keyed single-use evidence.
    let container = if matches!(
        request.mode,
        hf_service::automotive::ModeConfig::VirtualCan { .. }
    ) {
        workflow_container(&state, ExplicitAction::AutomotiveVirtualCan)
    } else {
        state.container.clone()
    };
    container
        .execute_automotive(hf_service::automotive::AutomotiveOperationRequest {
            project_root,
            command: hf_service::automotive::AutomotiveCommand::ExecuteReplay {
                mode: request.mode,
                plan: request.plan,
            },
            approval: request.approval,
            simulator_path: request.simulator_path,
        })
        .await
        .map(Json)
        .map_err(classified_api_error)
}

/// Operator request body for the approval-mint route. It mirrors
/// [`hf_service::automotive::AutomotiveApprovalMintRequest`] field-for-field;
/// the mint carries no project field, so no project approval applies beyond
/// the route's token gate.
#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveApprovalMintRouteRequest {
    interface: String,
    plan: hf_service::automotive::ReplayPlan,
    approved_by: String,
}

/// Mint keyed physical-bench approval evidence for one exact replay scope
/// (the operator flow). The returned evidence feeds `/automotive/replay` as
/// its `approval` field; replay verification is unchanged.
///
/// Refused on a server without a bearer token, as answering an approval
/// prompt is: such a server cannot tell the operator from any other local
/// process, and this evidence is an operator's approval.
#[cfg(feature = "automotive-scapy")]
async fn automotive_mint_approval(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveApprovalMintRouteRequest>,
) -> ApiResult<hf_service::automotive::AutomotiveApprovalEvidence> {
    if !interactive_approval_enabled(&state) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(ErrorResponse {
                error: "physical-bench approval evidence is made only on a server with \
                        HF_WEB_TOKEN set; an open-access server cannot tell the operator from \
                        another local process"
                    .to_owned(),
            }),
        ));
    }
    state
        .container
        .mint_automotive_physical_bench_approval(
            hf_service::automotive::AutomotiveApprovalMintRequest {
                interface: request.interface,
                plan: request.plan,
                approved_by: request.approved_by,
            },
        )
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveOperationListRequest {
    project_root: PathBuf,
    limit: Option<u32>,
}

/// The automotive report request body. It has its own struct rather than
/// sharing [`AutomotiveOperationListRequest`]: that route returns evidence rows
/// and no prose, so advertising a language on it would promise something it
/// cannot deliver. Omitting the field yields English, so existing clients are
/// unaffected.
#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveReportRequest {
    project_root: PathBuf,
    #[serde(default)]
    include_ai: bool,
    #[serde(default)]
    language: hf_service::ReportLanguage,
}

#[cfg(feature = "automotive-scapy")]
async fn generate_automotive_report(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveReportRequest>,
) -> ApiResult<hf_service::automotive_report::AutomotiveCampaignReport> {
    let project_root = approved_project(&state, &request.project_root)?;
    state
        .container
        .generate_automotive_report(&project_root, request.include_ai, request.language)
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
async fn list_automotive_operations(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveOperationListRequest>,
) -> ApiResult<Vec<hf_service::automotive::AutomotiveOperationSummary>> {
    automotive_operation_list(&state, request).await
}

#[cfg(feature = "automotive-scapy")]
async fn list_automotive_operations_query(
    State(state): State<AppState>,
    Query(request): Query<AutomotiveOperationListRequest>,
) -> ApiResult<Vec<hf_service::automotive::AutomotiveOperationSummary>> {
    automotive_operation_list(&state, request).await
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_operation_list(
    state: &AppState,
    request: AutomotiveOperationListRequest,
) -> ApiResult<Vec<hf_service::automotive::AutomotiveOperationSummary>> {
    let project_root = approved_project(state, &request.project_root)?;
    state
        .container
        .list_automotive_operations(&project_root, request.limit.unwrap_or(50))
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveStatePromoteRequest {
    project_root: PathBuf,
    source_operation_id: uuid::Uuid,
    state_signature: hf_service::automotive::StateSignature,
    artifact: hf_service::automotive::AutomotiveStateArtifactSource,
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_state_promote(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveStatePromoteRequest>,
) -> ApiResult<hf_service::automotive::AutomotiveStateCorpusEntry> {
    let project_root = approved_project(&state, &request.project_root)?;
    state
        .container
        .promote_automotive_state_artifact(
            hf_service::automotive::AutomotiveStatePromotionRequest {
                project_root,
                source_operation_id: request.source_operation_id,
                state_signature: request.state_signature,
                artifact: request.artifact,
            },
        )
        .await
        .map(Json)
        .map_err(classified_api_error)
}

#[cfg(feature = "automotive-scapy")]
#[derive(Debug, Deserialize)]
struct AutomotiveStateCorpusListRequest {
    project_root: PathBuf,
    limit: Option<u32>,
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_state_corpus(
    State(state): State<AppState>,
    Json(request): Json<AutomotiveStateCorpusListRequest>,
) -> ApiResult<Vec<hf_service::automotive::AutomotiveStateCorpusEntry>> {
    automotive_state_corpus_list(&state, request).await
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_state_corpus_query(
    State(state): State<AppState>,
    Query(request): Query<AutomotiveStateCorpusListRequest>,
) -> ApiResult<Vec<hf_service::automotive::AutomotiveStateCorpusEntry>> {
    automotive_state_corpus_list(&state, request).await
}

#[cfg(feature = "automotive-scapy")]
async fn automotive_state_corpus_list(
    state: &AppState,
    request: AutomotiveStateCorpusListRequest,
) -> ApiResult<Vec<hf_service::automotive::AutomotiveStateCorpusEntry>> {
    let project_root = approved_project(state, &request.project_root)?;
    state
        .container
        .list_automotive_state_corpus(&project_root, request.limit.unwrap_or(50))
        .await
        .map(Json)
        .map_err(classified_api_error)
}

/// Read one retained automotive operation by its service-owned id.
///
/// The route takes the project root alongside the id so an operation id alone
/// never reads evidence outside the caller's approved projects: a summary is
/// served only when its retained `project_root` matches the approved one.
#[cfg(feature = "automotive-scapy")]
async fn automotive_operation_route(
    State(state): State<AppState>,
    Path(operation_id): Path<uuid::Uuid>,
    Query(request): Query<AutomotiveOperationListRequest>,
) -> ApiResult<hf_service::automotive::AutomotiveOperationSummary> {
    let project_root = approved_project(&state, &request.project_root)?;
    let summary = state
        .container
        .automotive_operation(operation_id)
        .await
        .map_err(classified_api_error)?
        .ok_or_else(not_found_error("retained operation not found"))?;
    if std::path::Path::new(&summary.project_root) != project_root {
        return Err(not_found_error("retained operation not found")());
    }
    Ok(Json(summary))
}

async fn get_defectdojo_config(
    State(state): State<AppState>,
) -> ApiResult<hf_service::config::DefectDojoPublicConfig> {
    let config = state
        .integration_configs
        .defectdojo()
        .map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(config))
}

async fn patch_defectdojo_config(
    State(state): State<AppState>,
    Json(patch): Json<hf_service::config::DefectDojoConfigPatch>,
) -> ApiResult<hf_service::config::DefectDojoPublicConfig> {
    let config = state
        .integration_configs
        .patch_defectdojo_remote(patch)
        .map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(config))
}

async fn get_issue_tracker_config(
    State(state): State<AppState>,
) -> ApiResult<hf_service::config::IssueTrackerPublicConfig> {
    let config = state
        .integration_configs
        .issue_tracker()
        .map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(config))
}

async fn patch_issue_tracker_config(
    State(state): State<AppState>,
    Json(patch): Json<hf_service::config::IssueTrackerConfigPatch>,
) -> ApiResult<hf_service::config::IssueTrackerPublicConfig> {
    let config = state
        .integration_configs
        .patch_issue_tracker(patch)
        .map_err(map_err(StatusCode::BAD_REQUEST))?;
    Ok(Json(config))
}

// -- System endpoints ------------------------------------------------------

async fn app_paths(State(_): State<AppState>) -> ApiResult<serde_json::Value> {
    Ok(Json(public_value(hf_service::config::app_paths())?))
}

async fn host_arch() -> Json<String> {
    Json(hf_service::host_platform())
}

// -- SSE -------------------------------------------------------------------

async fn event_stream(State(state): State<AppState>) -> Response {
    let mut rx = state.event_tx.subscribe();
    let stream = async_stream::stream! {
        loop {
            match rx.recv().await {
                Ok(event) => {
                    let name = event.event_name().to_string();
                    if let Ok(json) = serde_json::to_string(&event) {
                        yield Ok::<_, std::convert::Infallible>(
                            Event::default().event(name).data(json),
                        );
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    tracing::warn!(lagged = n, "SSE client fell behind, skipped events");
                    let event = SseEvent::StreamLagged { dropped: n };
                    if let Ok(json) = serde_json::to_string(&event) {
                        yield Ok::<_, std::convert::Infallible>(
                            Event::default().event(event.event_name()).data(json),
                        );
                    }
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                    break;
                }
            }
        }
    };
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

fn parse_lang(s: &str) -> Result<TargetLanguage, String> {
    s.parse()
}

fn parse_engine(s: &str) -> Result<EngineKind, String> {
    s.parse()
}

fn run_history_api_error(error: hf_service::RunHistoryError) -> (StatusCode, Json<ErrorResponse>) {
    match error {
        hf_service::RunHistoryError::Classified(error) => classified_api_error(error),
    }
}

async fn model_budget_view() -> ApiResult<hf_service::model_budget::ModelBudgetView> {
    hf_service::model_budget::model_budget_view()
        .await
        .map(Json)
        .map_err(map_err(StatusCode::INTERNAL_SERVER_ERROR))
}

#[cfg(test)]
mod request_tests {
    use axum::http::StatusCode;

    use super::{
        classified_api_error, parse_role, public_provider_value, public_value, ReportRequest,
        RunStartRequest, SetProvidersRequest, TriageRequest, VerifyCrashRequest,
    };
    use serde::Serialize;

    #[test]
    fn report_request_language_is_optional_and_defaults_to_english() {
        let omitted: ReportRequest = serde_json::from_str(r#"{"project":"/p","target":"t"}"#)
            .expect("language must stay optional for existing clients");
        assert_eq!(omitted.language, hf_service::ReportLanguage::En);

        let chinese: ReportRequest =
            serde_json::from_str(r#"{"project":"/p","target":"t","language":"zh"}"#)
                .expect("the wire value the desktop locale already uses");
        assert_eq!(chinese.language, hf_service::ReportLanguage::Zh);

        assert!(
            serde_json::from_str::<ReportRequest>(
                r#"{"project":"/p","target":"t","language":"fr"}"#
            )
            .is_err(),
            "an unsupported language is rejected, not silently rendered as English"
        );
    }

    #[test]
    fn verify_crash_request_takes_ids_and_rejects_a_missing_crash_id() {
        const NIL: &str = "00000000-0000-0000-0000-000000000000";
        let request: VerifyCrashRequest = serde_json::from_str(&format!(
            r#"{{"project":"/p","target":"parse_header","run_id":"{NIL}","crash_id":"{NIL}"}}"#
        ))
        .expect("the id-based verify request deserializes");
        assert_eq!(request.crash_id, uuid::Uuid::nil());
        assert_eq!(request.run_id, uuid::Uuid::nil());

        assert!(
            serde_json::from_str::<VerifyCrashRequest>(&format!(
                r#"{{"project":"/p","target":"parse_header","run_id":"{NIL}"}}"#
            ))
            .is_err(),
            "a request without a crash id is rejected, not defaulted"
        );
    }

    #[test]
    fn crash_scan_requires_identity_and_cannot_enable_ai_drafting() {
        let valid =
            r#"{"project":"/p","target":"parse","scan_id":"00000000-0000-0000-0000-000000000001"}"#;
        let request: super::ScanCrashesRequest = serde_json::from_str(valid).unwrap();
        assert_eq!(request.scan_id, uuid::Uuid::from_u128(1));
        assert!(serde_json::from_str::<super::ScanCrashesRequest>(
            r#"{"project":"/p","target":"parse"}"#
        )
        .is_err());
        let with_ai = valid.replace('}', ",\"ai\":\"auto\"}");
        assert!(serde_json::from_str::<super::ScanCrashesRequest>(&with_ai).is_err());
    }

    #[test]
    fn ai_field_defaults_to_auto_and_rejects_unknown_policies() {
        const NIL: &str = "00000000-0000-0000-0000-000000000000";
        // Omitting `ai` keeps every affected request on `auto`.
        let verify: VerifyCrashRequest = serde_json::from_str(&format!(
            r#"{{"project":"/p","target":"parse_header","run_id":"{NIL}","crash_id":"{NIL}"}}"#
        ))
        .expect("verify request without ai defaults");
        assert_eq!(verify.ai, hf_service::AiPolicy::Auto);
        let triage: TriageRequest =
            serde_json::from_str(r#"{"project":"/p","target":"parse_header"}"#)
                .expect("triage request without ai defaults");
        assert_eq!(triage.ai, hf_service::AiPolicy::Auto);
        let report: ReportRequest =
            serde_json::from_str(r#"{"project":"/p","target":"parse_header"}"#)
                .expect("report request without ai defaults");
        assert_eq!(report.ai, hf_service::AiPolicy::Auto);
        let run: RunStartRequest = serde_json::from_str(
            r#"{"project":"/p","target":"parse_header","engine":"libfuzzer","duration_secs":1}"#,
        )
        .expect("run-start request without ai defaults");
        assert_eq!(run.ai, hf_service::AiPolicy::Auto);

        // An explicit policy is honored and an unknown one is rejected.
        let explicit: VerifyCrashRequest = serde_json::from_str(&format!(
            r#"{{"project":"/p","target":"parse_header","run_id":"{NIL}","crash_id":"{NIL}","ai":"off"}}"#
        ))
        .expect("explicit off policy deserializes");
        assert_eq!(explicit.ai, hf_service::AiPolicy::Off);
        assert!(
            serde_json::from_str::<VerifyCrashRequest>(&format!(
                r#"{{"project":"/p","target":"parse_header","run_id":"{NIL}","crash_id":"{NIL}","ai":"bogus"}}"#
            ))
            .is_err(),
            "an unknown ai policy is rejected, not coerced"
        );
    }

    struct FailingSerialize;

    impl Serialize for FailingSerialize {
        fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("deliberate serialize failure"))
        }
    }

    #[test]
    fn public_value_fails_loud_instead_of_returning_null() {
        // A Serialize defect is a server-side error (500), never a 200 with a
        // null body; successful values still pass the redaction stage.
        let error = public_value(FailingSerialize).expect_err("serialize failure must be an error");
        assert_eq!(error.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(
            error.1 .0.error.contains("response serialization failed"),
            "the failure is named: {}",
            error.1 .0.error
        );
        let ok = public_value(serde_json::json!({"a": 1})).expect("serializable value maps");
        assert_eq!(ok["a"], 1);
    }

    #[test]
    fn transcript_roles_keep_tool_turns_instead_of_downgrading_to_user() {
        assert_eq!(parse_role("tool"), hf_service::Role::Tool);
        assert_eq!(parse_role("Tool"), hf_service::Role::Tool);
        assert_eq!(parse_role("assistant"), hf_service::Role::Assistant);
        assert_eq!(parse_role("system"), hf_service::Role::System);
        assert_eq!(parse_role("user"), hf_service::Role::User);
        assert_eq!(parse_role("anything-else"), hf_service::Role::User);
    }

    #[test]
    fn provider_write_accepts_the_browser_transport_wrapper() {
        let request: SetProvidersRequest =
            serde_json::from_str(r#"{"providers":[]}"#).expect("wrapped provider request");
        assert!(request.into_providers().is_empty());
    }

    #[test]
    fn public_provider_state_distinguishes_direct_key_env_name_and_headers() {
        let provider: hf_service::config::ProviderConfig = toml::from_str(
            r#"
id = "primary"
provider_type = "openai"
model = "gpt-test"
api_key = "synthetic-direct-key"
api_key_env = "SYNTHETIC_PROVIDER_KEY_ENV"

[headers]
Authorization = "Bearer synthetic-header"
"#,
        )
        .expect("synthetic provider config");

        let public =
            public_provider_value(provider).expect("provider serialization cannot fail here");

        assert_eq!(public["api_key_configured"], true);
        assert_eq!(public["api_key_env_configured"], true);
        assert_eq!(public["headers_configured"], true);
        assert!(public["api_key"].is_null());
        assert!(public["api_key_env"].is_null());
        assert_eq!(public["headers"], serde_json::json!({}));
        let serialized = public.to_string();
        assert!(!serialized.contains("synthetic-direct-key"));
        assert!(!serialized.contains("SYNTHETIC_PROVIDER_KEY_ENV"));
        assert!(!serialized.contains("synthetic-header"));
    }

    #[test]
    fn classified_errors_have_one_stable_http_mapping() {
        use hf_service::ClassifiedError;

        let cases = [
            (
                ClassifiedError::Validation("bad input".into()),
                StatusCode::BAD_REQUEST,
            ),
            (
                ClassifiedError::Harness("not qualified".into()),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                ClassifiedError::Engine("launch rejected".into()),
                StatusCode::UNPROCESSABLE_ENTITY,
            ),
            (
                ClassifiedError::Provider("offline".into()),
                StatusCode::BAD_GATEWAY,
            ),
            (
                ClassifiedError::Sandbox("docker offline".into()),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (ClassifiedError::Timeout, StatusCode::GATEWAY_TIMEOUT),
            (ClassifiedError::Cancelled, StatusCode::CONFLICT),
            (
                ClassifiedError::Storage("database".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
            (
                ClassifiedError::Internal("bug".into()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ];
        for (error, expected) in cases {
            assert_eq!(classified_api_error(error).0, expected);
        }
    }
}
