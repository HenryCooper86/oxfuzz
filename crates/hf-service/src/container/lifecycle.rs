//! Container construction, bootstrap, accessors, and teardown.

use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(any(feature = "harness-work-order", feature = "patch-to-proof"))]
use chrono::Utc;
use hf_core::error::ClassifiedError;
use hf_core::provider::ProviderPool;
use hf_core::runtime::RuntimeAdapter;
use hf_guardrails::Guardrails;
use hf_storage::Store;

#[cfg(feature = "semgrep-enrichment")]
use super::acquire_semgrep_project_lease;
use super::guards::{spawn_provider_health_checks, AgentTurnGuard};
use super::project_identity::project_lookup_identity;
#[cfg(feature = "semgrep-enrichment")]
use super::workspace::initialize_workspace_root;
use super::workspace::{configured_workspace_root, project_workspace_dir, workspace_root};
use super::{
    build_cost_map, build_session_managers, provider_pool_from_config, provider_pool_from_env,
    runtime_from_env, PersistenceAvailability, ServiceContainer,
};

#[cfg(feature = "harness-work-order")]
async fn recover_harness_work_order_attempts(store: Option<&Arc<Store>>) -> bool {
    let Some(store) = store else {
        return true;
    };
    let attempts = match store.list_running_harness_work_order_attempts().await {
        Ok(attempts) => attempts,
        Err(error) => {
            tracing::error!(
                %error,
                failure_code = "harness_work_order_recovery_degraded",
                "could not enumerate harness work order attempts for recovery"
            );
            return false;
        }
    };
    let mut affected = 0_u64;
    for attempt in attempts {
        let lease = match super::try_acquire_harness_work_order_attempt_lease(attempt.id) {
            Ok(Some(lease)) => lease,
            Ok(None) => continue,
            Err(error) => {
                tracing::error!(
                    attempt_id = %attempt.id,
                    %error,
                    failure_code = "harness_work_order_recovery_degraded",
                    "could not prove harness work order attempt owner liveness"
                );
                return false;
            }
        };
        let recovered = match store
            .recover_harness_work_order_attempt(attempt.id, Utc::now())
            .await
        {
            Ok(recovered) => recovered,
            Err(error) => {
                tracing::error!(
                    attempt_id = %attempt.id,
                    %error,
                    failure_code = "harness_work_order_recovery_degraded",
                    "could not recover unowned harness work order attempt"
                );
                return false;
            }
        };
        drop(lease);
        affected += u64::from(recovered);
    }
    if affected > 0 {
        tracing::info!(
            affected,
            "marked unowned harness work order qualifications interrupted"
        );
    }
    true
}

impl ServiceContainer {
    /// Create a new `ServiceContainer` without persistence.
    ///
    /// This is the test and embedded constructor, and it is permissive: every
    /// production caller builds its container through [`Self::bootstrap`],
    /// which resolves guardrails from the environment and fails closed. Do not
    /// reach for this constructor in a shipped path to obtain execution without
    /// an approval gate; that is exactly the silent default it must not become.
    #[must_use]
    pub fn new(
        runtime: Arc<dyn RuntimeAdapter>,
        provider_pool: Option<Arc<dyn ProviderPool>>,
    ) -> Self {
        Self {
            runtime,
            provider_pool: Arc::new(std::sync::RwLock::new(provider_pool)),
            store: None,
            persistence_availability: PersistenceAvailability::NotConfigured,
            #[cfg(feature = "harness-work-order")]
            work_order_recovery_ready: true,
            session_manager: None,
            checkpoint_manager: None,
            guardrails: Guardrails::permissive(),
            diagnostics: Arc::new(crate::diagnostics::DiagnosticsRecorder::new(
                build_cost_map(),
            )),
            run_journal: Arc::new(crate::recovery::RunJournal::in_memory()),
            #[cfg(feature = "semgrep-enrichment")]
            semgrep: Arc::new(crate::semgrep::SemgrepCoordinator::in_memory()),
            #[cfg(feature = "clang-analysis")]
            clang: Arc::new(super::clang_analysis::ClangCoordinator::default()),
            active_runs: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            #[cfg(feature = "campaign-health")]
            campaign_telemetry: Arc::new(super::health_monitor::RunTelemetryRegistry::new(
                hf_storage::MAX_CAMPAIGN_HEALTH_SAMPLES,
            )),
            #[cfg(feature = "campaign-health")]
            campaign_health_delivery: Arc::new(std::sync::Mutex::new(Vec::new())),
            active_agents: Arc::new(std::sync::Mutex::new(Vec::new())),
            #[cfg(feature = "binary-only-fuzzing")]
            binary_sessions: Arc::default(),
            session_turn_locks: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            chat_turns: super::operation_registry::OperationRegistry::default(),
            turn_cancel: None,
            crash_scans: super::operation_registry::OperationRegistry::default(),
            scan_control: None,
            triage_run_locks: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            scheduler_events: Arc::new(std::sync::Mutex::new(None)),
            _health_task: None,
        }
    }

    /// Create a non-persistent container backed by the stub runtime.
    ///
    /// Intended for presentation-layer tests and health checks that need the
    /// service API surface without Docker, an LLM provider, or a database.
    #[must_use]
    pub fn stubbed() -> Self {
        Self::new(Arc::new(hf_runtime::StubRuntime), None)
    }

    /// The LLM cost/trace diagnostics recorder for this session.
    #[must_use]
    pub fn diagnostics(&self) -> &Arc<crate::diagnostics::DiagnosticsRecorder> {
        &self.diagnostics
    }

    /// Attach a persistence store (and the session manager derived from it),
    /// returning the updated container.
    #[must_use]
    pub fn with_store(mut self, store: Arc<Store>) -> Self {
        let (sessions, checkpoints) = build_session_managers(&store);
        self.session_manager = Some(sessions);
        self.checkpoint_manager = Some(checkpoints);
        self.store = Some(store);
        self.persistence_availability = PersistenceAvailability::Available;
        #[cfg(feature = "harness-work-order")]
        {
            self.work_order_recovery_ready = true;
        }
        self
    }

    /// Connect persistence at an explicit path and attach it to this container.
    ///
    /// This keeps embedding and presentation tests on the service boundary
    /// without exposing the infrastructure store type in their manifests.
    ///
    /// # Errors
    /// Returns a [`ClassifiedError::Storage`] when the database cannot be
    /// opened or migrated.
    pub async fn with_store_path(self, path: PathBuf) -> Result<Self, ClassifiedError> {
        let store = Store::connect(path)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        #[cfg(feature = "ai-target-ranking")]
        store
            .interrupt_active_ai_discoveries_where(|id| {
                !crate::process_ownership::is_owned(crate::process_ownership::AI_DISCOVERY, id)
            })
            .await?;
        Ok(self.with_store(Arc::new(store)))
    }

    /// The chat checkpoint manager (turn-level rollback), if a database is
    /// configured.
    #[must_use]
    pub fn checkpoint_manager(&self) -> Option<&Arc<hf_session::ChatCheckpointManager>> {
        self.checkpoint_manager.as_ref()
    }

    /// The conversation session manager (if a database is configured): the
    /// `hf-session` tree model with display + context transcripts.
    #[must_use]
    pub fn session_manager(&self) -> Option<&Arc<hf_session::SessionManager>> {
        self.session_manager.as_ref()
    }

    /// The lock serializing persistent chat operations on `session`, creating
    /// it on first use. Distinct sessions take distinct locks and are
    /// unaffected.
    #[must_use]
    pub fn session_turn_lock(
        &self,
        session: &hf_core::types::SessionId,
    ) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .session_turn_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(locks.entry(session.clone()).or_default())
    }

    /// The lock that serializes triage of one run.
    pub(crate) fn triage_run_lock(&self, run_id: uuid::Uuid) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .triage_run_locks
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(locks.entry(run_id).or_default())
    }

    /// Replace the guardrail engine (e.g. install an interactive HITL gate),
    /// returning the updated container.
    #[must_use]
    pub fn with_guardrails(mut self, guardrails: Guardrails) -> Self {
        self.guardrails = guardrails;
        self
    }

    /// Attach (or replace) the LLM provider pool, returning the updated
    /// container. Lets a command pick up a freshly-configured provider without
    /// an app restart.
    #[must_use]
    pub fn with_provider_pool(self, pool: Arc<dyn ProviderPool>) -> Self {
        // Recover a poisoned lock so the pool is installed rather than silently
        // dropped (see `reload_providers`).
        {
            let mut guard = self
                .provider_pool
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(pool);
        }
        self
    }

    /// A container with no LLM provider, leaving this one untouched.
    ///
    /// The pool lives behind an `Arc<RwLock<..>>` shared by every clone, so that
    /// a Settings edit reaches every consumer without a restart. Clearing it
    /// through that cell would therefore disable the LLM for the whole process
    /// -- for every other request a running server is serving, not just this
    /// operation. The detached container gets its own cell instead, so the
    /// effect is operation-local, the same way `run_ci_gate` installs
    /// operation-local guardrails.
    ///
    /// Every LLM call site checks [`Self::provider_pool`] first and already has
    /// a no-provider path, so this is what makes "use no model" an exact
    /// guarantee across a composite flow rather than a flag threaded through
    /// each step and forgotten at one of them.
    #[must_use]
    pub fn without_provider_pool(&self) -> Self {
        let mut detached = self.clone();
        detached.provider_pool = Arc::new(std::sync::RwLock::new(None));
        detached
    }

    /// Apply an [`AiPolicy`](super::AiPolicy) to a whole composite flow
    /// (campaign, CI gate), which reaches a model at several steps.
    ///
    /// `Off` returns [`Self::without_provider_pool`], so no step can call a
    /// model. `Require` is a preflight only: it refuses when no provider is
    /// configured or every configured one is frozen; each step still warns
    /// and continues on a mid-flow provider failure. `Auto` returns a clone.
    ///
    /// `what` names the flow in the error ("this campaign").
    ///
    /// # Errors
    /// Returns [`ClassifiedError::Validation`] under `Require` when no
    /// provider is configured or all are frozen.
    pub async fn scoped_to_ai_policy(
        &self,
        policy: super::AiPolicy,
        what: &str,
    ) -> Result<Self, ClassifiedError> {
        match policy {
            super::AiPolicy::Off => Ok(self.without_provider_pool()),
            super::AiPolicy::Auto => Ok(self.clone()),
            super::AiPolicy::Require => {
                let Some(pool) = self.provider_pool() else {
                    return Err(ClassifiedError::Validation(format!(
                        "{what} was asked to use the model but no provider is \
                         configured; configure one in providers.toml or set HF_PROVIDER_API_KEY"
                    )));
                };
                let statuses = pool.provider_statuses().await;
                if !statuses.is_empty() && statuses.iter().all(|status| status.is_frozen) {
                    return Err(ClassifiedError::Validation(format!(
                        "{what} was asked to use the model but every configured \
                         provider is frozen after earlier failures"
                    )));
                }
                Ok(self.clone())
            }
        }
    }

    /// Reload the provider pool from the current on-disk config, swapping it in
    /// for every consumer of this container (and its clones) so Settings edits
    /// apply live without a restart. Returns `true` if a pool was loaded (i.e.
    /// the config has at least one enabled provider).
    pub fn reload_providers(&self) -> bool {
        // Mirror `bootstrap`'s config-or-env resolution: a provider configured
        // only via `HF_PROVIDER_API_KEY` must survive a Settings reload. Using
        // config alone here would swap in `None` and silently disable the LLM
        // (e.g. after saving an unrelated setting) until a restart.
        let mut guard = self
            .provider_pool
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let pool = provider_pool_from_config().or_else(provider_pool_from_env);
        let loaded = pool.is_some();
        *guard = pool;
        loaded
    }

    /// Save configuration and apply runtime provider policy to the next operation.
    /// Existing in-flight pool handles retain their previously acquired policy.
    ///
    /// # Errors
    /// Reports validation/persistence failures and provider activation failure.
    /// If activation fails after saving, providers are disabled rather than retaining
    /// a stale, potentially unlimited spending policy.
    pub fn save_config(&self, name: &str, content: &str) -> Result<(), String> {
        // Sections with a typed endpoint must go through it: the typed route
        // also refreshes live state (e.g. `reload_providers`), which a raw
        // write would silently skip, diverging the file from the running
        // process. Guarded here so every surface -- REST, Tauri IPC, CLI --
        // shares one enforcement point and one error shape.
        match name {
            "defectdojo" | "issue_tracker" => {
                return Err("integration settings require the typed config endpoint".to_owned());
            }
            "providers" => {
                return Err("provider settings require the typed config endpoint".to_owned());
            }
            _ => {}
        }
        #[cfg(feature = "crash-alerts")]
        if name == "notifications" {
            // A webhook that fails validation would otherwise be discovered
            // only when an unattended campaign tries to alert through it.
            crate::notifications::resolve_config(content).map_err(|error| error.to_string())?;
        }
        if name != "oxfuzz" {
            return crate::config::write_config(name, content);
        }
        // Serialize persistence and pool construction with reloads across clones.
        // A late reload must never replace a newly saved policy with an older one.
        let mut guard = self
            .provider_pool
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        crate::config::write_config(name, content)?;
        let had_pool = guard.is_some();
        let pool = provider_pool_from_config().or_else(provider_pool_from_env);
        let loaded = pool.is_some();
        *guard = pool;
        if had_pool && !loaded {
            return Err("Configuration saved, but providers could not be reloaded. Providers are disabled; review provider settings before retrying.".into());
        }
        Ok(())
    }

    /// Persist the first setup connection and make it available without a restart.
    ///
    /// # Errors
    /// Refuses an existing pool or invalid configuration, and reports persistence
    /// or activation failure without claiming that setup succeeded.
    pub fn initialize_provider(
        &self,
        provider: &crate::config::ProviderConfig,
    ) -> Result<(), String> {
        crate::config::initialize_provider(provider)?;
        if !self.reload_providers() {
            return Err("Provider saved but could not be activated. Review it in Settings.".into());
        }
        Ok(())
    }

    /// The active guardrail engine.
    #[must_use]
    pub fn guardrails(&self) -> &Guardrails {
        &self.guardrails
    }

    /// Construct the canonical container used by every presentation layer
    /// (CLI, web, GUI): a Docker (or stub) runtime, an LLM provider pool from
    /// the environment, and the persistence store from `HF_DB_PATH`. Guardrails
    /// start as [`Guardrails::from_env`]; a presentation layer with its own
    /// approval source (the CLI's terminal prompt, the GUI's dialog) installs
    /// it via [`Self::with_guardrails`].
    ///
    /// Storage and the provider pool are optional: when unavailable the
    /// container still serves every non-persistent, non-LLM operation, so a
    /// missing database or API key degrades gracefully instead of failing.
    pub async fn bootstrap() -> Self {
        let runtime = runtime_from_env();
        let config_dir = crate::init::config_dir();
        let private_config_ready = crate::config::secure_config_directory(&config_dir).map_or_else(
            |error| {
                tracing::warn!(
                    "ignoring file-based providers because private config validation failed in {}: {error}",
                    config_dir.display()
                );
                false
            },
            |()| true,
        );
        // Prefer the GUI-managed config/providers.toml; fall back to env vars.
        let provider_pool = private_config_ready
            .then(provider_pool_from_config)
            .flatten()
            .or_else(provider_pool_from_env);
        let (store, persistence_availability) =
            match Store::connect(crate::init::database_path()).await {
                Ok(s) => (Some(Arc::new(s)), PersistenceAvailability::Available),
                Err(e) => {
                    tracing::warn!("persistence disabled: {e}");
                    (None, PersistenceAvailability::Unavailable)
                }
            };
        #[cfg(feature = "clang-analysis")]
        if let Some(store) = &store {
            match super::workspace::prepare_configured_workspace_root() {
                Ok(root) => {
                    if let Err(error) =
                        super::clang_analysis::recover_clang_operations(store, &root).await
                    {
                        tracing::error!(%error,"Clang operation recovery failed");
                    }
                }
                Err(error) => tracing::error!(%error,"Clang recovery workspace unavailable"),
            }
        }
        #[cfg(feature = "ai-target-ranking")]
        if let Some(store) = &store {
            if let Err(error) = store
                .interrupt_active_ai_discoveries_where(|id| {
                    !crate::process_ownership::is_owned(crate::process_ownership::AI_DISCOVERY, id)
                })
                .await
            {
                tracing::error!(%error, "could not mark interrupted AI discovery operations");
            }
        }
        #[cfg(feature = "harness-work-order")]
        let work_order_recovery_ready = recover_harness_work_order_attempts(store.as_ref()).await;
        #[cfg(feature = "semgrep-enrichment")]
        let semgrep = Arc::new(crate::semgrep::SemgrepCoordinator::persistent(
            crate::init::user_app_dir().join("semgrep-journal"),
        ));
        #[cfg(feature = "semgrep-enrichment")]
        if let Some(store) = &store {
            match initialize_workspace_root() {
                Ok(workspace) => {
                    match crate::semgrep::recover_semgrep_at_bootstrap(store, &semgrep, &workspace)
                        .await
                    {
                        Ok(crate::semgrep::StartupRecoveryOutcome::Recovered) => {}
                        Ok(crate::semgrep::StartupRecoveryOutcome::Deferred) => {
                            tracing::warn!(
                                failure_code = "semgrep_recovery_deferred",
                                "Semgrep recovery is deferred while another workspace operation is active"
                            );
                        }
                        Err(_) => {
                            tracing::error!(
                                failure_code = "semgrep_recovery_degraded",
                                "Semgrep recovery is degraded"
                            );
                        }
                    }
                }
                Err(error) => {
                    semgrep.mark_recovery_degraded(&error);
                    tracing::error!(
                        failure_code = "semgrep_recovery_workspace_degraded",
                        "Semgrep recovery workspace is degraded"
                    );
                }
            }
        }
        let (session_manager, checkpoint_manager) = match store.as_ref().map(build_session_managers)
        {
            Some((sessions, checkpoints)) => (Some(sessions), Some(checkpoints)),
            None => (None, None),
        };
        // Open the persistent run journal and detect runs interrupted by a prior
        // crash/quit (scopes opened but never closed). Reconcile the DB so those
        // runs are not left stuck as `Running` forever.
        let run_journal = Arc::new(crate::recovery::RunJournal::open(
            crate::init::user_app_dir().join("run_journal.jsonl"),
        ));
        if let Some(store) = &store {
            if let Err(error) =
                crate::recovery::reconcile_interrupted_run_statuses(store, &run_journal).await
            {
                tracing::error!(%error, "failed to repair interrupted run status");
            }
        }
        // Patch-to-Proof: a `running` remediation operation has no live sandbox
        // workflow after a restart. Fail it closed to `inconclusive` so it is
        // never stuck `running` forever. Best-effort: a failure is logged and
        // never blocks startup.
        #[cfg(feature = "patch-to-proof")]
        if let Some(store) = &store {
            match store
                .recover_interrupted_remediations_where(Utc::now(), |id| {
                    !crate::process_ownership::is_owned(crate::process_ownership::REMEDIATION, id)
                })
                .await
            {
                Ok(affected) if affected > 0 => {
                    tracing::info!(
                        affected,
                        "marked interrupted remediation operations inconclusive after restart"
                    );
                }
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "could not recover interrupted remediation operations"
                    );
                }
            }
        }
        // Persist diagnostics to the database when one is configured, so LLM
        // cost/usage accumulates across restarts; otherwise keep it in-memory.
        let diagnostics = Arc::new(match &store {
            Some(store) => crate::diagnostics::DiagnosticsRecorder::with_store(
                build_cost_map(),
                Arc::new(hf_diagnostics::SqliteTraceStore::new(store.pool().clone())),
            ),
            None => crate::diagnostics::DiagnosticsRecorder::new(build_cost_map()),
        });
        if store.is_some() {
            match diagnostics
                .prune_older_than(crate::diagnostics::TRACE_RETENTION_DAYS)
                .await
            {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "pruned expired LLM usage traces"),
                // The traces are an observability record; failing to trim
                // them must not stop the service from starting.
                Err(error) => tracing::warn!(%error, "could not prune LLM usage traces"),
            }
        }
        let provider_pool = Arc::new(std::sync::RwLock::new(provider_pool));
        // Recover frozen providers (including permanent freezes, which have no
        // auto-thaw) on the pool's configured health-check cadence. The guard
        // is stored on the container so the task dies with it.
        let health_task = Arc::new(spawn_provider_health_checks(Arc::clone(&provider_pool)));
        Self {
            runtime,
            provider_pool,
            store,
            persistence_availability,
            #[cfg(feature = "harness-work-order")]
            work_order_recovery_ready,
            session_manager,
            guardrails: Guardrails::from_env(),
            checkpoint_manager,
            diagnostics,
            run_journal,
            #[cfg(feature = "semgrep-enrichment")]
            semgrep,
            #[cfg(feature = "clang-analysis")]
            clang: Arc::new(super::clang_analysis::ClangCoordinator::default()),
            active_runs: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            #[cfg(feature = "campaign-health")]
            campaign_telemetry: Arc::new(super::health_monitor::RunTelemetryRegistry::new(
                hf_storage::MAX_CAMPAIGN_HEALTH_SAMPLES,
            )),
            #[cfg(feature = "campaign-health")]
            campaign_health_delivery: Arc::new(std::sync::Mutex::new(Vec::new())),
            active_agents: Arc::new(std::sync::Mutex::new(Vec::new())),
            #[cfg(feature = "binary-only-fuzzing")]
            binary_sessions: Arc::default(),
            session_turn_locks: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            chat_turns: super::operation_registry::OperationRegistry::default(),
            turn_cancel: None,
            crash_scans: super::operation_registry::OperationRegistry::default(),
            scan_control: None,
            triage_run_locks: Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())),
            scheduler_events: Arc::new(std::sync::Mutex::new(None)),
            _health_task: Some(health_task),
        }
    }

    /// The current provider pool (if an LLM is configured). Returns an owned
    /// handle snapshotted from the swappable cell, so a concurrent
    /// [`Self::reload_providers`] never invalidates it mid-use.
    #[must_use]
    pub fn provider_pool(&self) -> Option<Arc<dyn ProviderPool>> {
        self.provider_pool.read().ok().and_then(|g| g.clone())
    }

    /// The persistence store (if a database is configured).
    #[must_use]
    pub fn store(&self) -> Option<&Arc<Store>> {
        self.store.as_ref()
    }

    pub(crate) const fn persistence_availability(&self) -> PersistenceAvailability {
        self.persistence_availability
    }

    #[cfg(test)]
    pub(crate) fn with_unavailable_store_for_test(mut self) -> Self {
        self.store = None;
        self.persistence_availability = PersistenceAvailability::Unavailable;
        self
    }

    /// Clear all learned knowledge across every project: discovered targets and
    /// their harnesses, corpus entries, and crashes, plus all runs.
    /// Configuration and on-disk workspaces are left untouched. A no-op when no
    /// store is configured.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the delete fails.
    pub async fn clear_knowledge(&self) -> Result<(), ClassifiedError> {
        if let Some(store) = &self.store {
            let workspace = workspace_root();
            let _workspace_cleanup = Self::try_acquire_workspace_cleanup(&workspace)?;
            store
                .clear_knowledge()
                .await
                .map_err(|e| ClassifiedError::Internal(format!("clear knowledge: {e}")))?;
        }
        Ok(())
    }

    /// Delete every trace of a single project: its persisted records (targets,
    /// runs, harnesses, corpus entries, crashes) and its on-disk workspace
    /// (compiled harnesses, corpora, crash reproducers, coverage builds). Other
    /// projects and the original source repository are untouched. Deletion is
    /// refused while a workspace-backed operation is active, before records or
    /// artifacts are removed.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if a workspace operation is active, or either
    /// the DB delete or the workspace removal fails.
    pub async fn delete_project(&self, project: &Path) -> Result<(), ClassifiedError> {
        let workspace = workspace_root();
        let _workspace_cleanup = Self::try_acquire_workspace_cleanup(&workspace)?;
        // The DB stores canonical project roots (discovery/run inserts go through
        // `canonical_project_root`), and the on-disk workspace slug canonicalizes
        // too. Delete both halves under one canonical identity so a raw, symlinked,
        // or trailing-slash caller path can never wipe the disk while orphaning the
        // DB rows (e.g. `/tmp/p` vs the stored `/private/tmp/p` on macOS).
        let identity = project_lookup_identity(project);
        let knowledge = crate::knowledge::KnowledgeOperation::acquire(&identity)?;
        #[cfg(feature = "semgrep-enrichment")]
        let _semgrep_project = acquire_semgrep_project_lease(&identity)?;
        if let Some(store) = &self.store {
            let key = identity.to_string_lossy();
            store
                .delete_project(&key)
                .await
                .map_err(|e| ClassifiedError::Internal(format!("delete project: {e}")))?;
        }
        knowledge.remove()?;
        let dir = project_workspace_dir(&identity);
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {}
            // Already absent is success -- nothing on disk to reclaim.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ClassifiedError::Internal(format!(
                    "delete project workspace {}: {e}",
                    dir.display()
                )));
            }
        }
        Ok(())
    }

    /// Register an executing agent turn labelled `label` (e.g. the agent id) so
    /// the Observability panel reflects live activity. The turn stays tracked
    /// until the returned [`AgentTurnGuard`] is dropped.
    pub fn track_agent(&self, label: &str) -> AgentTurnGuard {
        if let Ok(mut agents) = self.active_agents.lock() {
            agents.push(label.to_owned());
        }
        AgentTurnGuard {
            active_agents: Arc::clone(&self.active_agents),
            label: label.to_owned(),
        }
    }

    /// Delete every on-disk fuzz workspace (compiled harnesses, corpora, crash
    /// reproducers, coverage builds), reclaiming disk space. Since the
    /// workspace is now persistent, it grows over time; this is the affordance
    /// to reset it. Persistent DB records (targets, runs, crashes) are left
    /// intact -- re-running a campaign rebuilds the workspace on disk.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the workspace directory cannot be removed.
    pub fn clear_workspace(&self) -> Result<(), ClassifiedError> {
        let (root, uses_trusted_default) = configured_workspace_root();
        self.clear_workspace_at_with_adoption(&root, uses_trusted_default)
    }
}

#[cfg(test)]
mod save_config_tests {
    use super::ServiceContainer;

    #[test]
    fn raw_writes_to_typed_config_sections_are_rejected_at_the_service() {
        let container = ServiceContainer::stubbed();

        for (name, expected) in [
            (
                "defectdojo",
                "integration settings require the typed config endpoint",
            ),
            (
                "issue_tracker",
                "integration settings require the typed config endpoint",
            ),
            (
                "providers",
                "provider settings require the typed config endpoint",
            ),
        ] {
            let error = container
                .save_config(name, "url = \"http://localhost\"\n")
                .unwrap_err();
            assert_eq!(error, expected, "a raw write to {name} must be refused");
        }
    }

    #[cfg(feature = "crash-alerts")]
    #[test]
    fn an_invalid_notifications_config_is_refused_before_it_is_written() {
        let container = ServiceContainer::stubbed();
        let error = container
            .save_config(
                "notifications",
                "webhook_url = \"http://hooks.corp.internal/a\"\n",
            )
            .unwrap_err();
        assert!(error.contains("https"), "{error}");
    }
}

#[cfg(test)]
mod project_cleanup_tests {
    use super::ServiceContainer;
    use hf_core::engine::EngineKind;
    use hf_storage::{RunRecord, Store};
    use std::sync::Arc;

    #[tokio::test]
    async fn project_deletion_rejects_an_active_workspace_operation_before_mutation() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let root = tempfile::tempdir().unwrap();
        let project = root.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let project = std::fs::canonicalize(project).unwrap();
        let source = project.join("source.c");
        std::fs::write(&source, "original source").unwrap();
        let store = Arc::new(
            Store::connect(root.path().join("cleanup.db"))
                .await
                .unwrap(),
        );
        let run = RunRecord::new(
            project.to_string_lossy().as_ref(),
            EngineKind::LibFuzzer,
            None,
            chrono::Utc::now(),
        );
        store.insert_run(&run).await.unwrap();
        let operation_service = ServiceContainer::stubbed();
        let cleanup_service = ServiceContainer::stubbed().with_store(Arc::clone(&store));
        let operation = operation_service
            .acquire_workspace_operation()
            .await
            .unwrap();

        let error = cleanup_service.delete_project(&project).await.unwrap_err();

        assert!(matches!(
            error,
            hf_core::error::ClassifiedError::Validation(_)
        ));
        assert!(store.get_run(run.id).await.unwrap().is_some());
        assert_eq!(std::fs::read_to_string(&source).unwrap(), "original source");
        drop(operation);
        cleanup_service.delete_project(&project).await.unwrap();
        assert!(store.get_run(run.id).await.unwrap().is_none());
        assert_eq!(std::fs::read_to_string(source).unwrap(), "original source");
    }
}

#[cfg(all(test, feature = "harness-work-order"))]
mod work_order_recovery_tests {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, OnceLock};

    use chrono::Utc;
    use hf_core::{
        engine::EngineKind,
        error::ClassifiedError,
        runtime::{CommandResult, ImmutableImageReference, ResourceLimits, RuntimeAdapter},
        target::TargetLanguage,
    };
    use hf_storage::{
        HarnessWorkOrderAttemptRecord, HarnessWorkOrderAttemptStage, HarnessWorkOrderAttemptStatus,
        HarnessWorkOrderRecord, HarnessWorkOrderSubmissionRecord, Store,
    };
    use sha2::{Digest as _, Sha256};
    use uuid::Uuid;

    use super::{recover_harness_work_order_attempts, ServiceContainer};
    use crate::harness_work_order::{
        HarnessWorkOrderErrorCode, ImportHarnessWorkOrderSubmissionRequest,
        WorkOrderSubmissionOrigin,
    };
    use crate::HarnessWorkOrderExportRequest;

    const VALID_HARNESS: &str = "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size > 0 && data[0]; }";

    struct PausedCompileRuntime {
        started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
        release: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    }

    impl PausedCompileRuntime {
        fn new() -> (
            Self,
            tokio::sync::oneshot::Receiver<()>,
            tokio::sync::oneshot::Sender<()>,
        ) {
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = tokio::sync::oneshot::channel();
            (
                Self {
                    started: Mutex::new(Some(started_tx)),
                    release: Mutex::new(Some(release_rx)),
                },
                started_rx,
                release_tx,
            )
        }
    }

    #[async_trait::async_trait]
    impl RuntimeAdapter for PausedCompileRuntime {
        async fn resolve_image_reference(
            &self,
            _image: &str,
        ) -> Result<Option<ImmutableImageReference>, ClassifiedError> {
            Ok(Some(hf_test_utils::immutable_test_image()?))
        }

        async fn run_command(
            &self,
            _cmd: &[String],
            _cwd: &Path,
            _limits: &ResourceLimits,
        ) -> Result<CommandResult, ClassifiedError> {
            self.started
                .lock()
                .expect("lock compile-start sender")
                .take()
                .expect("compile-start sender exists")
                .send(())
                .expect("compile-start observer remains active");
            let release = self
                .release
                .lock()
                .expect("lock compile-release receiver")
                .take()
                .expect("compile-release receiver exists");
            release
                .await
                .expect("compile-release sender remains active");
            Err(ClassifiedError::Sandbox(
                "controlled compile failure after recovery check".to_owned(),
            ))
        }

        async fn write_file(&self, path: &Path, content: &str) -> Result<(), ClassifiedError> {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|error| ClassifiedError::Sandbox(error.to_string()))?;
            }
            std::fs::write(path, content)
                .map_err(|error| ClassifiedError::Sandbox(error.to_string()))
        }

        async fn read_file(&self, path: &Path) -> Result<String, ClassifiedError> {
            std::fs::read_to_string(path)
                .map_err(|error| ClassifiedError::Sandbox(error.to_string()))
        }
    }

    fn install_recovery_workspace() {
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        let root = ROOT.get_or_init(|| {
            let parent = std::env::temp_dir().join(format!(
                "oxfuzz-work-order-recovery-{}-{}",
                std::process::id(),
                Uuid::new_v4()
            ));
            let root = parent.join("workspace");
            std::fs::create_dir_all(&root).expect("create recovery workspace");
            let canonical = std::fs::canonicalize(&root).expect("canonical recovery workspace");
            std::fs::write(
                canonical.join(".oxfuzz-workspace.json"),
                serde_json::to_vec(&serde_json::json!({
                    "application": "oxfuzz",
                    "version": 1,
                    "canonical_root": canonical,
                }))
                .expect("serialize recovery workspace manifest"),
            )
            .expect("write recovery workspace manifest");
            canonical
        });
        std::env::set_var("HF_WORKSPACE_DIR", root);
    }

    async fn running_attempt_fixture(
        store: &Store,
    ) -> (HarnessWorkOrderAttemptRecord, chrono::DateTime<Utc>) {
        let now = Utc::now();
        let work_order = HarnessWorkOrderRecord {
            id: "a".repeat(64),
            target_id: Uuid::new_v4(),
            project_root: "/test/project".to_owned(),
            schema_version: 2,
            packet_json: "{}".to_owned(),
            created_at: now,
        };
        store
            .insert_harness_work_order(&work_order)
            .await
            .expect("insert recovery work order");
        let submission = HarnessWorkOrderSubmissionRecord {
            id: Uuid::new_v4(),
            work_order_id: work_order.id,
            source: "source".to_owned(),
            source_sha256: hex::encode(Sha256::digest(b"source")),
            origin_json: "\"human\"".to_owned(),
            parent_submission_id: None,
            lint_json: "[]".to_owned(),
            submitted_at: now,
        };
        store
            .insert_harness_work_order_submission(&submission)
            .await
            .expect("insert recovery submission");
        let attempt = HarnessWorkOrderAttemptRecord {
            id: Uuid::new_v4(),
            submission_id: submission.id,
            status: HarnessWorkOrderAttemptStatus::Running,
            current_stage: HarnessWorkOrderAttemptStage::Compile,
            harness_id: None,
            smoke_run_id: None,
            result_json: None,
            failure_code: None,
            failure_message: None,
            started_at: now,
            updated_at: now,
            ended_at: None,
        };
        store
            .insert_harness_work_order_attempt(&attempt)
            .await
            .expect("insert running recovery attempt");
        (attempt, now)
    }

    #[tokio::test]
    async fn startup_recovery_interrupts_running_attempts_without_changing_identity_or_start() {
        let root = tempfile::tempdir().expect("create recovery root");
        let store = Arc::new(
            Store::connect(root.path().join("recovery.db"))
                .await
                .expect("create recovery store"),
        );
        let (attempt, started_at) = running_attempt_fixture(&store).await;

        assert!(recover_harness_work_order_attempts(Some(&store)).await);

        let recovered = store
            .harness_work_order_attempt(attempt.id)
            .await
            .expect("load recovered attempt")
            .expect("recovered attempt exists");
        assert_eq!(recovered.id, attempt.id);
        assert_eq!(recovered.started_at, started_at);
        assert_eq!(recovered.status, HarnessWorkOrderAttemptStatus::Interrupted);
        assert_eq!(
            recovered.current_stage,
            HarnessWorkOrderAttemptStage::Complete
        );
    }

    #[tokio::test]
    async fn second_store_backed_container_does_not_interrupt_a_live_qualification() {
        let root = tempfile::tempdir().expect("create recovery root");
        let database = root.path().join("recovery.db");
        let owner_store = Arc::new(
            Store::connect(&database)
                .await
                .expect("create qualification owner store"),
        );
        let recovery_store = Arc::new(
            Store::connect(&database)
                .await
                .expect("create independent recovery store"),
        );
        let owner = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
            .with_store(Arc::clone(&owner_store));
        let recovery = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
            .with_store(Arc::clone(&recovery_store));
        let (attempt, _) = running_attempt_fixture(
            owner
                .store
                .as_ref()
                .expect("qualification owner retains its store"),
        )
        .await;
        let live_lease = super::super::acquire_harness_work_order_attempt_lease(attempt.id)
            .expect("live qualification owns its attempt lease");

        assert!(recover_harness_work_order_attempts(recovery.store.as_ref()).await);
        let still_running = recovery_store
            .harness_work_order_attempt(attempt.id)
            .await
            .expect("read live attempt through independent store")
            .expect("live attempt exists");
        assert_eq!(still_running.status, HarnessWorkOrderAttemptStatus::Running);

        drop(live_lease);
        assert!(recover_harness_work_order_attempts(recovery.store.as_ref()).await);
        let recovered = recovery_store
            .harness_work_order_attempt(attempt.id)
            .await
            .expect("read dead-owner attempt through independent store")
            .expect("dead-owner attempt exists");
        assert_eq!(recovered.status, HarnessWorkOrderAttemptStatus::Interrupted);
    }

    #[tokio::test]
    async fn recovery_skips_an_actual_live_qualification_and_interrupts_a_stale_peer() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        install_recovery_workspace();
        let root = tempfile::tempdir().expect("create qualification recovery root");
        let project = root.path().join("project");
        std::fs::create_dir(&project).expect("create qualification recovery project");
        std::fs::write(
            project.join("parser.c"),
            "#include <stddef.h>\nint parse_packet(const unsigned char *data, size_t size) { return size > 0 && data[0]; }\n",
        )
        .expect("write qualification recovery source");
        let database = root.path().join("recovery.db");
        let owner_store = Arc::new(
            Store::connect(&database)
                .await
                .expect("create qualification owner store"),
        );
        let recovery_store = Arc::new(
            Store::connect(&database)
                .await
                .expect("create independent recovery store"),
        );
        let (runtime, started, release) = PausedCompileRuntime::new();
        let owner =
            ServiceContainer::new(Arc::new(runtime), None).with_store(Arc::clone(&owner_store));
        let recovery = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
            .with_store(Arc::clone(&recovery_store));
        owner
            .discover(&project, TargetLanguage::C)
            .await
            .expect("retain recovery target");
        let work_order = owner
            .export_harness_work_order(HarnessWorkOrderExportRequest {
                project: project.clone(),
                target: "parse_packet".to_owned(),
                language: TargetLanguage::C,
                engine: EngineKind::LibFuzzer,
            })
            .await
            .expect("export recovery work order");
        let submission = owner
            .import_harness_work_order_submission(ImportHarnessWorkOrderSubmissionRequest {
                work_order_id: work_order.id,
                source: VALID_HARNESS.to_owned(),
                origin: WorkOrderSubmissionOrigin::Human,
                parent_submission_id: None,
            })
            .await
            .expect("import recovery submission");
        let qualification_owner = owner.clone();
        let qualification = tokio::spawn(async move {
            qualification_owner
                .qualify_harness_work_order_submission(submission.id)
                .await
        });
        tokio::time::timeout(std::time::Duration::from_secs(2), started)
            .await
            .expect("qualification reaches sandbox compile")
            .expect("qualification compile-start sender remains active");
        let live_attempt = owner_store
            .list_running_harness_work_order_attempts()
            .await
            .expect("list live qualification")
            .into_iter()
            .next()
            .expect("actual qualification owns a running attempt");
        let now = Utc::now();
        let stale_attempt = HarnessWorkOrderAttemptRecord {
            id: Uuid::new_v4(),
            submission_id: live_attempt.submission_id,
            status: HarnessWorkOrderAttemptStatus::Running,
            current_stage: HarnessWorkOrderAttemptStage::Compile,
            harness_id: None,
            smoke_run_id: None,
            result_json: None,
            failure_code: None,
            failure_message: None,
            started_at: now,
            updated_at: now,
            ended_at: None,
        };
        owner_store
            .insert_harness_work_order_attempt(&stale_attempt)
            .await
            .expect("insert stale peer attempt");

        assert!(recover_harness_work_order_attempts(recovery.store.as_ref()).await);
        assert_eq!(
            recovery_store
                .harness_work_order_attempt(live_attempt.id)
                .await
                .expect("load actual live attempt")
                .expect("actual live attempt exists")
                .status,
            HarnessWorkOrderAttemptStatus::Running
        );
        assert_eq!(
            recovery_store
                .harness_work_order_attempt(stale_attempt.id)
                .await
                .expect("load stale peer attempt")
                .expect("stale peer attempt exists")
                .status,
            HarnessWorkOrderAttemptStatus::Interrupted
        );

        release
            .send(())
            .expect("actual qualification remains active until release");
        let completed = qualification
            .await
            .expect("join actual qualification")
            .expect("qualification records controlled compile failure");
        assert_eq!(
            completed.status,
            HarnessWorkOrderAttemptStatus::CompileFailed
        );
    }

    #[tokio::test]
    async fn failed_startup_recovery_gates_only_work_order_methods() {
        let root = tempfile::tempdir().expect("create recovery root");
        let store = Arc::new(
            Store::connect(root.path().join("recovery.db"))
                .await
                .expect("create recovery store"),
        );
        let (attempt, _) = running_attempt_fixture(&store).await;
        sqlx::query(
            "CREATE TRIGGER reject_work_order_recovery
             BEFORE UPDATE OF status ON harness_work_order_attempts
             BEGIN
                 SELECT RAISE(ABORT, 'controlled recovery failure');
             END",
        )
        .execute(store.pool())
        .await
        .expect("install recovery failure trigger");

        let ready = recover_harness_work_order_attempts(Some(&store)).await;
        assert!(!ready);
        let mut service =
            ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None).with_store(store);
        service.work_order_recovery_ready = ready;

        macro_rules! assert_recovery_gate {
            ($operation:expr) => {
                assert_eq!(
                    $operation
                        .await
                        .expect_err("degraded recovery must gate the work-order operation")
                        .code,
                    HarnessWorkOrderErrorCode::StorageRequired
                );
            };
        }

        assert_recovery_gate!(
            service.export_harness_work_order(HarnessWorkOrderExportRequest {
                project: PathBuf::from("/test/project"),
                target: "target".to_owned(),
                language: TargetLanguage::C,
                engine: EngineKind::LibFuzzer,
            })
        );
        assert_recovery_gate!(service.harness_work_order_by_id(&"a".repeat(64)));
        assert_recovery_gate!(service.list_harness_work_orders(None));
        assert_recovery_gate!(service.import_harness_work_order_submission(
            ImportHarnessWorkOrderSubmissionRequest {
                work_order_id: "a".repeat(64),
                source: "source".to_owned(),
                origin: WorkOrderSubmissionOrigin::Human,
                parent_submission_id: None,
            }
        ));
        assert_recovery_gate!(service.harness_work_order_submission(attempt.submission_id));
        assert_recovery_gate!(service.list_harness_work_order_submissions(&"a".repeat(64)));
        assert_recovery_gate!(service.qualify_harness_work_order_submission(attempt.submission_id));
        assert_recovery_gate!(service.harness_work_order_attempt(attempt.id));
        assert_recovery_gate!(service.list_harness_work_order_attempts(attempt.submission_id));
        assert!(service.provider_statuses().await.is_empty());
    }
}

#[cfg(test)]
mod ai_policy_scope_tests {
    use super::ServiceContainer;
    use crate::container::AiPolicy;

    #[tokio::test]
    async fn require_refuses_a_flow_that_has_no_provider_and_off_detaches_it() {
        let container = ServiceContainer::stubbed();

        let error = container
            .scoped_to_ai_policy(AiPolicy::Require, "this campaign")
            .await
            .err()
            .expect("require without a provider must fail");
        assert!(error
            .to_string()
            .contains("this campaign was asked to use the model but no provider is configured"));

        for policy in [AiPolicy::Off, AiPolicy::Auto] {
            let scoped = container
                .scoped_to_ai_policy(policy, "this campaign")
                .await
                .expect("off and auto never refuse");
            assert!(scoped.provider_pool().is_none());
        }
    }
}
