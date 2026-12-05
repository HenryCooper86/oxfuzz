//! Service-owned facade for the model agent loop.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hf_agent::{Agent, AgentBackend, AgentDefinition, AgentRegistry, EventSink, RegistryError};
use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_core::target::TargetLanguage;
use hf_core::types::{Message, ProviderId, SessionId, TokenUsage};
use serde_json::Value;
use uuid::Uuid;

use crate::{AiPolicy, ServiceContainer};

/// One executable capability shown in agent editors.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentToolDefinition {
    pub name: String,
    pub description: String,
}

/// Agent editor data with registry-assigned provenance exposed in JSON.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentDefinitionView {
    #[serde(flatten)]
    pub definition: AgentDefinition,
    pub trust_tier: hf_agent::TrustTier,
    pub builtin_available: bool,
}

impl From<AgentDefinition> for AgentDefinitionView {
    fn from(definition: AgentDefinition) -> Self {
        Self {
            trust_tier: definition.trust_tier,
            builtin_available: AgentRegistry::has_builtin(&definition.id),
            definition,
        }
    }
}

/// Skill editor data with reset availability independent of provenance.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SkillDefinitionView {
    #[serde(flatten)]
    pub definition: hf_skills::SkillDefinition,
    pub builtin_available: bool,
}

impl From<hf_skills::SkillDefinition> for SkillDefinitionView {
    fn from(definition: hf_skills::SkillDefinition) -> Self {
        Self {
            builtin_available: hf_skills::SkillRegistry::has_builtin(&definition.name),
            definition,
        }
    }
}

/// Service-resolved summary for the Agents surface.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentRegistryInfo {
    pub model: String,
    pub provider_type: String,
    pub guardrails: String,
    pub tools: Vec<AgentToolDefinition>,
}

fn agent_registry_error(error: &RegistryError) -> ClassifiedError {
    match error {
        RegistryError::InvalidId(_) | RegistryError::NotFound(_) => {
            ClassifiedError::Validation(error.to_string())
        }
        RegistryError::NoUserDir | RegistryError::Io(_) | RegistryError::Serialize(_) => {
            ClassifiedError::Internal(error.to_string())
        }
    }
}

fn skill_registry_error(error: &hf_skills::SkillError) -> ClassifiedError {
    match error {
        hf_skills::SkillError::InvalidName(_) | hf_skills::SkillError::NotFound(_) => {
            ClassifiedError::Validation(error.to_string())
        }
        hf_skills::SkillError::NoUserDir | hf_skills::SkillError::Io(_) => {
            ClassifiedError::Internal(error.to_string())
        }
    }
}

/// Language used for the assistant's conversational prose.
#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
pub enum ChatResponseLanguage {
    #[serde(rename = "en")]
    English,
    #[serde(rename = "zh")]
    Chinese,
}

impl ChatResponseLanguage {
    fn resolve(requested: Option<Self>) -> Self {
        requested.unwrap_or(Self::English)
    }

    fn instruction(self) -> &'static str {
        match self {
            Self::English => "Reply in English for all conversational prose in this turn, regardless of the language of the user's message, earlier conversation, or agent role. Preserve code, paths, identifiers, quoted source text, and the required tool JSON protocol.",
            Self::Chinese => "Reply in Simplified Chinese for all conversational prose in this turn, regardless of the language of the user's message, earlier conversation, or agent role. Preserve code, paths, identifiers, quoted source text, and the required tool JSON protocol.",
        }
    }
}

/// Inputs for one service-orchestrated chat turn.
pub struct AgentTurnRequest {
    pub project: Option<PathBuf>,
    pub agent_id: Option<String>,
    pub session: Option<SessionId>,
    pub history_fallback: Vec<Message>,
    pub message: String,
    /// User-visible text persisted in the transcript when `message` contains
    /// an internal mode instruction. Defaults to `message` when absent.
    pub display_message: Option<String>,
    /// Current interface language. Omission resolves to English.
    pub response_language: Option<ChatResponseLanguage>,
    /// The provider the operator selected to answer this turn. Every model
    /// call of the turn is pinned to it, and the turn fails naming it when it
    /// cannot serve; no other provider is substituted. `None` keeps the
    /// agent's tag-preference routing.
    pub provider: Option<ProviderId>,
    /// Caller-chosen id that [`ServiceContainer::cancel_chat_turn`] uses to
    /// stop this turn. `None` runs a turn that only its caller can abandon.
    pub turn_id: Option<Uuid>,
}

impl ServiceContainer {
    /// Resolve the active provider identity, guardrail mode, and executable
    /// agent tool roster for presentation layers.
    #[must_use]
    pub fn agent_registry_info(&self) -> AgentRegistryInfo {
        let models = crate::config::list_models();
        let first = models.first();
        AgentRegistryInfo {
            model: first.map_or_else(|| "(none configured)".to_owned(), |item| item.model.clone()),
            provider_type: first
                .map(|item| item.provider_type.clone())
                .unwrap_or_default(),
            guardrails: match std::env::var("HF_GUARDRAILS").as_deref() {
                Ok("permissive") => "permissive (audited)".to_owned(),
                _ => "approval required".to_owned(),
            },
            tools: self.agent_tool_definitions(),
        }
    }

    /// Return the authoritative roster of tools assignable to a user agent.
    #[must_use]
    pub fn agent_tool_definitions(&self) -> Vec<AgentToolDefinition> {
        hf_agent::TOOL_SPECS
            .iter()
            .map(|(name, description)| AgentToolDefinition {
                name: (*name).to_owned(),
                description: (*description).to_owned(),
            })
            .collect()
    }

    /// List shipped and user-authored agent definitions from the canonical
    /// service-owned registry.
    #[must_use]
    pub fn list_agent_definitions(&self) -> Vec<AgentDefinitionView> {
        AgentRegistry::with_user_dir(agent_definitions_dir())
            .list()
            .into_iter()
            .map(AgentDefinitionView::from)
            .collect()
    }

    /// Read one agent definition from the canonical registry.
    #[must_use]
    pub fn get_agent_definition(&self, id: &str) -> Option<AgentDefinition> {
        AgentRegistry::with_user_dir(agent_definitions_dir())
            .get(id)
            .cloned()
    }

    /// Save one user-authored agent definition using atomic replacement.
    ///
    /// # Errors
    /// Returns a validation error for an invalid id, or an internal error when
    /// the canonical registry cannot be written.
    pub fn save_agent_definition(
        &self,
        definition: AgentDefinition,
    ) -> Result<(), ClassifiedError> {
        let skills = hf_skills::SkillRegistry::with_user_dir(skill_definitions_dir());
        validate_agent_definition(&definition, &skills.list())?;
        AgentRegistry::with_user_dir(agent_definitions_dir())
            .save(definition)
            .map_err(|error| agent_registry_error(&error))
    }

    /// Delete a user agent, or reset a built-in override.
    ///
    /// # Errors
    /// Returns a validation error for an invalid or unknown id, or an internal
    /// error when the canonical registry cannot be updated.
    pub fn delete_agent_definition(&self, id: &str) -> Result<(), ClassifiedError> {
        AgentRegistry::with_user_dir(agent_definitions_dir())
            .delete(id)
            .map_err(|error| agent_registry_error(&error))
    }

    /// List shipped and user-authored skills from the canonical registry.
    #[must_use]
    pub fn list_skill_definitions(&self) -> Vec<SkillDefinitionView> {
        hf_skills::SkillRegistry::with_user_dir(skill_definitions_dir())
            .list()
            .into_iter()
            .map(SkillDefinitionView::from)
            .collect()
    }

    /// Read one skill definition from the canonical registry.
    #[must_use]
    pub fn get_skill_definition(&self, name: &str) -> Option<hf_skills::SkillDefinition> {
        hf_skills::SkillRegistry::with_user_dir(skill_definitions_dir())
            .get(name)
            .cloned()
    }

    /// Save one user-authored skill using atomic file replacement.
    ///
    /// # Errors
    /// Returns a validation error for an invalid name, or an internal error
    /// when the canonical registry cannot be written.
    pub fn save_skill_definition(
        &self,
        definition: hf_skills::SkillDefinition,
    ) -> Result<(), ClassifiedError> {
        validate_skill_definition(&definition)?;
        hf_skills::SkillRegistry::with_user_dir(skill_definitions_dir())
            .save(definition)
            .map_err(|error| skill_registry_error(&error))
    }

    /// Delete a user skill, or reset a built-in override.
    ///
    /// # Errors
    /// Returns a validation error for an invalid or unknown name, or an
    /// internal error when the canonical registry cannot be updated.
    pub fn delete_skill_definition(&self, name: &str) -> Result<(), ClassifiedError> {
        if !hf_skills::SkillRegistry::has_builtin(name) {
            let references: Vec<_> = self
                .list_agent_definitions()
                .into_iter()
                .filter(|agent| agent.definition.skills.iter().any(|skill| skill == name))
                .map(|agent| agent.definition.id)
                .collect();
            if !references.is_empty() {
                return Err(ClassifiedError::Validation(format!(
                    "skill '{name}' is used by agents: {}; remove those references before deleting it",
                    references.join(", ")
                )));
            }
        }
        hf_skills::SkillRegistry::with_user_dir(skill_definitions_dir())
            .delete(name)
            .map_err(|error| skill_registry_error(&error))
    }

    /// Run one agent turn with service-owned tools, persistence, diagnostics,
    /// and guardrails.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if transcript loading or the model call fails,
    /// if the selected provider cannot serve, and
    /// [`ClassifiedError::Cancelled`] when the turn was cancelled before its
    /// answer was committed (no transcript messages or checkpoint are saved;
    /// language instruction evidence retained before dispatch remains).
    pub async fn run_chat_turn(
        &self,
        request: AgentTurnRequest,
        sink: &dyn EventSink,
    ) -> Result<String, ClassifiedError> {
        let turn_id = request.turn_id.unwrap_or_else(Uuid::new_v4);
        let mut registration = self.chat_turns.register(turn_id)?;
        let cancel = registration.token().clone();
        let _turn_guard = match &request.session {
            Some(id) => Some(tokio::select! {
                biased;
                () = cancel.cancelled() => return Err(ClassifiedError::Cancelled),
                guard = self.chat_session_guard(id) => guard?,
            }),
            _ => None,
        };

        let history =
            if let (Some(id), Some(manager)) = (&request.session, self.session_manager()) {
                manager.read_transcript(id).await.map_err(|error| {
                    ClassifiedError::Internal(format!("read transcript: {error}"))
                })?
            } else {
                request.history_fallback
            };
        let language = ChatResponseLanguage::resolve(request.response_language);
        let registry = AgentRegistry::with_user_dir(agent_definitions_dir());
        let mut definition = match request.agent_id.as_deref().filter(|id| !id.is_empty()) {
            Some(id) => registry
                .get(id)
                .cloned()
                .ok_or_else(|| ClassifiedError::Validation(format!("unknown agent '{id}'")))?,
            None => registry.default_agent(),
        };
        definition.system_prompt =
            format!("{}\n\n{}", language.instruction(), definition.system_prompt);
        let turn_pool = self.turn_pool(request.provider)?;
        let backend: Arc<dyn AgentBackend> = Arc::new(
            self.chat_turn_scope(
                turn_pool
                    .clone()
                    .map(|pool| pool as Arc<dyn hf_core::provider::ProviderPool>),
                &cancel,
            ),
        );
        let grep_limits =
            crate::config::resolve_grep_limits().map_err(ClassifiedError::Validation)?;
        let agent = Agent::with_definition(backend, request.project, definition)
            .with_grep_limits(grep_limits)
            .with_cancellation(cancel);
        if let Some(store) = self.store() {
            store
                .record_chat_language(turn_id, request.session.as_ref(), language.instruction())
                .await
                .map_err(|error| {
                    ClassifiedError::Internal(format!("retain chat language: {error}"))
                })?;
        }
        let outcome = agent.run_turn(history, &request.message, sink).await;
        if !registration.commit() {
            return Err(ClassifiedError::Cancelled);
        }
        let answer = outcome?;

        if let Some(id) = &request.session {
            let display_message = request
                .display_message
                .unwrap_or_else(|| request.message.clone());
            let mut reply = Message::assistant(answer.clone());
            if let Some(pool) = &turn_pool {
                reply.metadata = answered_by(pool);
            }
            let mut user = Message::user(display_message);
            user.metadata = serde_json::json!({
                "response_language": language,
                "response_language_instruction": language.instruction(),
            });
            self.persist_chat_turn_unlocked(id, &[user, reply]).await?;
        }
        Ok(answer)
    }

    /// The pool every model call of one turn goes through, pinned to the
    /// operator's selection when there is one.
    fn turn_pool(
        &self,
        selection: Option<ProviderId>,
    ) -> Result<Option<Arc<crate::container::chat_turn::TurnPool>>, ClassifiedError> {
        match (self.provider_pool(), selection) {
            (Some(pool), selection) => Ok(Some(Arc::new(
                crate::container::chat_turn::TurnPool::new(pool, selection),
            ))),
            (None, Some(selected)) => Err(ClassifiedError::Provider(format!(
                "selected provider '{selected}' is unavailable: no LLM provider is configured"
            ))),
            (None, None) => Ok(None),
        }
    }

    /// The retained state of `project` for the agent's `ProjectStatus` tool.
    ///
    /// Reduced from the same summary the Dashboard renders, so the assistant
    /// and the Dashboard give one account of a project. Source previews,
    /// digests, and proof cards are left out: the model needs to know what
    /// exists, and the operator reviews evidence in the application.
    async fn agent_project_status(&self, project: &Path) -> Result<Value, ClassifiedError> {
        /// Rows of each kind the model is shown; the totals carry the rest.
        const ROWS: usize = 10;
        let dashboard = self.workbench_dashboard(Some(project), None).await?;
        let targets: Vec<Value> = dashboard
            .top_targets
            .iter()
            .take(ROWS)
            .map(|target| {
                serde_json::json!({
                    "symbol": target.symbol,
                    "language": target.language,
                    "fit_score": target.fit_score,
                })
            })
            .collect();
        let harnesses: Vec<Value> = dashboard
            .harness_reviews
            .iter()
            .take(ROWS)
            .map(|harness| {
                harness_status_row(
                    &harness.target_symbol,
                    &harness.engine,
                    &harness.status,
                    harness.smoke_passed,
                    harness.smoke_crashes,
                    &harness.next_action,
                )
            })
            .collect();
        let runs: Vec<Value> = dashboard
            .recent_runs
            .iter()
            .take(ROWS)
            .map(|run| {
                serde_json::json!({
                    "run_id": run.id,
                    "engine": run.engine,
                    "status": run.status,
                    "started_at": run.started_at,
                    "ended_at": run.ended_at,
                    "crashes": run.crash_count,
                })
            })
            .collect();
        let findings: Vec<Value> = dashboard
            .crash_reviews
            .iter()
            .take(ROWS)
            .map(|crash| {
                serde_json::json!({
                    "target": crash.target_symbol,
                    "kind": crash.kind,
                    "summary": crash.summary,
                    "severity": crash.severity,
                    "minimized": crash.minimized,
                    "has_bug_report": crash.has_bug_report,
                    "run_id": crash.run_id,
                })
            })
            .collect();
        Ok(serde_json::json!({
            "totals": dashboard.totals,
            "readiness": {
                "state": dashboard.readiness.state,
                "headline": dashboard.readiness.headline,
                "detail": dashboard.readiness.detail,
            },
            "targets": targets,
            "harnesses": harnesses,
            "runs": runs,
            "findings": findings,
            "next_actions": dashboard.next_actions,
        }))
    }

    async fn dispatch_agent_tool(
        &self,
        project: &Path,
        name: &str,
        args: &Value,
    ) -> Result<String, ClassifiedError> {
        match name {
            "discover" => {
                let language = parse_language(arg_str(args, "lang").unwrap_or("c"))?;
                let inventory = self.discover(project, language).await?;
                #[cfg(feature = "semgrep-enrichment")]
                let effective = self.effective_inventory(inventory, language).await?;
                #[cfg(feature = "semgrep-enrichment")]
                let targets: Vec<Value> = effective
                    .candidates
                    .into_iter()
                    .take(10)
                    .map(|target| {
                        serde_json::json!({
                            "symbol": target.candidate.symbol,
                            "base_score": target.base_score,
                            "semgrep_boost": target.semgrep_boost,
                            "effective_score": target.effective_score,
                            "semgrep_matched_rule_count": target.semgrep_matched_rule_count,
                            "kind": format!("{:?}", target.candidate.kind),
                            "location": format!("{}:{}", target.candidate.location.file.display(), target.candidate.location.line),
                        })
                    })
                    .collect();
                #[cfg(not(feature = "semgrep-enrichment"))]
                let targets: Vec<Value> = inventory
                    .ranked()
                    .into_iter()
                    .take(10)
                    .map(|candidate| {
                        serde_json::json!({
                            "symbol": candidate.symbol,
                            "fit_score": candidate.fit_score,
                            "kind": format!("{:?}", candidate.kind),
                            "location": format!("{}:{}", candidate.location.file.display(), candidate.location.line),
                        })
                    })
                    .collect();
                Ok(serde_json::json!({ "targets": targets }).to_string())
            }
            "harness" => {
                let target = arg_str(args, "target")?;
                let language = parse_language(arg_str(args, "lang").unwrap_or("c"))?;
                let requested_engine = args
                    .get("engine")
                    .and_then(Value::as_str)
                    .map(parse_engine)
                    .transpose()?;
                let engine = crate::config::resolve_harness_engine(requested_engine, language)
                    .map_err(ClassifiedError::Validation)?;
                let draft = self
                    .harness_draft(project, target, engine, language)
                    .await?;
                let compile = self
                    .harness_compile(
                        draft.source,
                        project,
                        engine,
                        target,
                        language,
                        None,
                        // The agent tool surface builds no CmpLog companion.
                        false,
                    )
                    .await?;
                let smoke = self
                    .harness_smoke(project, target, engine, language)
                    .await?;
                // The mandatory exact-source model review already passed before
                // smoke execution. The deterministic smoke verdict now steers the
                // orchestrator; promotion remains an explicit human action.
                let verdict = smoke.verdict;
                let next = crate::verification::harness_next_step(&verdict, smoke.summary.crashes);
                Ok(serde_json::json!({
                    "compiled": format!("{:?}", compile.status),
                    "binary": compile.binary_name,
                    "smoke": smoke.summary,
                    "verdict": verdict,
                    "approval_required": true,
                    "promotion_ready": next.promotion_ready,
                    "next_action": next.guidance,
                })
                .to_string())
            }
            "refine" => {
                // Close the L2 loop (increment 3b): reshape the CURRENT harness
                // toward uncovered code and recompile a PROPOSAL. It returns a
                // compiled-but-unqualified revision -- never promoted -- so the
                // orchestrator must still re-smoke it and a human must promote
                // (Engineering Protocol 2.12). This acts on the not-promotion-ready guidance
                // that `harness` emits on a hollow pass.
                let target = arg_str(args, "target")?;
                let language = parse_language(arg_str(args, "lang").unwrap_or("c"))?;
                let requested_engine = args
                    .get("engine")
                    .and_then(Value::as_str)
                    .map(parse_engine)
                    .transpose()?;
                let engine = crate::config::resolve_harness_engine(requested_engine, language)
                    .map_err(ClassifiedError::Validation)?;
                // Bound the coverage-guided repair passes; default modestly and
                // floor at 1 so a refine always attempts at least one repair.
                let max_repairs = args
                    .get("max_repairs")
                    .and_then(Value::as_u64)
                    .and_then(|n| usize::try_from(n).ok())
                    .unwrap_or(2)
                    .max(1);
                let outcome = self
                    .harness_refine(
                        project,
                        target,
                        engine,
                        language,
                        max_repairs,
                        AiPolicy::Auto,
                    )
                    .await?;
                Ok(serde_json::json!({
                    "refined": format!("{:?}", outcome.status),
                    "binary": outcome.binary_name,
                    "repairs_used": outcome.repairs_used,
                    "promotion_ready": false,
                    "next_action": "This is a PROPOSED revision: recompiled but not yet \
                        qualified. Re-run smoke qualification (the `harness` flow's smoke step) \
                        on it, and a human must promote it before any campaign.",
                })
                .to_string())
            }
            "run" => {
                let target = arg_str(args, "target")?;
                let requested_engine = args
                    .get("engine")
                    .and_then(Value::as_str)
                    .map(parse_engine)
                    .transpose()?;
                let requested_duration = args.get("duration_secs").and_then(Value::as_u64);
                let resolved = crate::config::resolve_fuzzing_run(
                    requested_engine,
                    requested_duration,
                    None,
                    None,
                    None,
                    None,
                    // The agent tool surface carries no per-run CmpLog request.
                    None,
                    // ...and no explicit seed: the run derives its own.
                    None,
                )
                .map_err(ClassifiedError::Validation)?;
                let summary = self
                    .run_fuzzer(
                        project,
                        target,
                        resolved.engine,
                        resolved.duration_secs,
                        None,
                        None,
                        None,
                        None,
                        // The agent tool surface carries no per-run CmpLog
                        // request or explicit seed, and no ai policy request:
                        // its tools keep the auto behavior.
                        None,
                        None,
                        &|_| {},
                        AiPolicy::Auto,
                    )
                    .await?;
                Ok(serde_json::json!({
                    "edges": summary.edges,
                    "execs_per_sec": summary.execs,
                    "execs_total": summary.execs_total,
                    "crashes": summary.crashes,
                })
                .to_string())
            }
            "triage" => {
                let target = arg_str(args, "target")?;
                let crashes = self.triage(project, target, AiPolicy::Auto).await?;
                // LLM crash verifier (L2 increment 4): an advisory per-crash
                // verdict on whether each looks like a deterministically-reproducing
                // genuine target bug vs a harness/setup artifact. Best-effort -- it
                // is `None` when no provider is configured -- and never reclassifies
                // a crash; it only informs the orchestrator's review.
                let verdicts = self
                    .verify_crashes(target, project, &crashes, AiPolicy::Auto)
                    .await
                    // Auto is the advisory policy: it never errors, so the
                    // unwrap cannot fire and the advisory contract stays.
                    .expect("auto verification cannot fail");
                let items: Vec<Value> = crashes
                    .iter()
                    .zip(verdicts)
                    .map(|(crash, verdict)| {
                        serde_json::json!({
                            "kind": format!("{:?}", crash.kind),
                            "summary": crash.summary,
                            "stack_signature": crash.stack_signature,
                            "minimized": crash.minimized,
                            "verdict": verdict,
                        })
                    })
                    .collect();
                Ok(serde_json::json!({
                    "unique_crashes": items.len(),
                    "crashes": items,
                })
                .to_string())
            }
            "corpus" => {
                let target = arg_str(args, "target")?;
                let result = match arg_str(args, "op").unwrap_or("list") {
                    "seed" => {
                        let change = self.corpus_seed(project, target).await?;
                        format!(
                            "seeded {} new entries ({} in the corpus)",
                            change.added, change.total
                        )
                    }
                    "grow" => {
                        let change = self.corpus_grow(project, target).await?;
                        format!(
                            "added {} entries; corpus now {} entries",
                            change.added, change.total
                        )
                    }
                    "prune" => format!(
                        "removed byte duplicates: {} entries remain",
                        self.corpus_prune(project, target).await?.after
                    ),
                    "list" => format!(
                        "{} entries",
                        self.corpus_list(project, target)?.entries.len()
                    ),
                    other => {
                        return Err(ClassifiedError::Validation(format!(
                            "unknown corpus op: {other}"
                        )))
                    }
                };
                Ok(serde_json::json!({ "result": result }).to_string())
            }
            other => Err(ClassifiedError::Validation(format!(
                "unknown tool: {other}"
            ))),
        }
    }
}

#[async_trait::async_trait]
impl AgentBackend for ServiceContainer {
    fn provider_pool(&self) -> Option<Arc<dyn hf_core::provider::ProviderPool>> {
        ServiceContainer::provider_pool(self)
    }

    async fn record_usage(&self, operation: &str, model: &str, usage: &TokenUsage) {
        self.diagnostics().record(operation, model, usage).await;
    }

    async fn approve_tool(&self, tool: &str, agent: &str) -> bool {
        self.approve_agent_tool(tool, agent).await
    }

    async fn dispatch_tool(
        &self,
        project: &Path,
        name: &str,
        args: &Value,
    ) -> Result<String, ClassifiedError> {
        self.dispatch_agent_tool(project, name, args).await
    }

    async fn knowledge_search(
        &self,
        project: &Path,
        query: &str,
        limit: usize,
    ) -> Result<Value, ClassifiedError> {
        let project = project.to_path_buf();
        let query = query.to_owned();
        tokio::task::spawn_blocking(move || {
            serde_json::to_value(crate::knowledge::search_project_ensured(
                &project, &query, limit,
            )?)
            .map_err(|error| ClassifiedError::Internal(error.to_string()))
        })
        .await
        .map_err(|error| ClassifiedError::Internal(format!("knowledge task: {error}")))?
    }

    async fn project_status(&self, project: &Path) -> Result<Value, ClassifiedError> {
        self.agent_project_status(project).await
    }

    fn skills_dir(&self) -> PathBuf {
        skill_definitions_dir()
    }

    fn agents_dir(&self) -> PathBuf {
        agent_definitions_dir()
    }

    /// Oversized tool results spill beside the run journal, in the app's
    /// private state directory rather than under the user's project: the
    /// artifacts are oxfuzz's own bookkeeping, and a project tree is not ours
    /// to litter.
    ///
    /// The store bounds itself: see `hf_spill::Retention`, whose default keeps
    /// the directory near 256 MiB by evicting the oldest artifacts on write.
    fn spill_root(&self) -> Option<PathBuf> {
        Some(crate::init::user_app_dir().join("spill"))
    }
}

/// The transcript record of who answered a turn: the operator's selection (if
/// any) and the provider and model that served its last model call.
fn answered_by(pool: &crate::container::chat_turn::TurnPool) -> Value {
    let served = pool.served();
    serde_json::json!({
        "provider": {
            "selected": pool.pin().map(ProviderId::as_str),
            "served": served.provider.as_ref().map(ProviderId::as_str),
            "model": served.model,
        }
    })
}

fn arg_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, ClassifiedError> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| ClassifiedError::Validation(format!("missing string arg '{key}'")))
}

fn parse_language(value: &str) -> Result<TargetLanguage, ClassifiedError> {
    value.parse().map_err(ClassifiedError::Validation)
}

fn parse_engine(value: &str) -> Result<EngineKind, ClassifiedError> {
    value.parse().map_err(ClassifiedError::Validation)
}

fn agent_definitions_dir() -> PathBuf {
    crate::init::config_dir().join("agents")
}

fn skill_definitions_dir() -> PathBuf {
    crate::init::config_dir().join("skills")
}

fn validate_agent_definition(
    definition: &AgentDefinition,
    skills: &[hf_skills::SkillDefinition],
) -> Result<(), ClassifiedError> {
    if definition.name.trim().is_empty() {
        return Err(ClassifiedError::Validation(
            "agent name must not be empty".to_owned(),
        ));
    }
    if definition.system_prompt.trim().is_empty() {
        return Err(ClassifiedError::Validation(
            "agent system prompt must not be empty".to_owned(),
        ));
    }
    if !(1..=50).contains(&definition.max_iterations) {
        return Err(ClassifiedError::Validation(
            "agent max_iterations must be between 1 and 50".to_owned(),
        ));
    }
    if definition
        .temperature
        .is_some_and(|value| !value.is_finite() || !(0.0..=2.0).contains(&value))
    {
        return Err(ClassifiedError::Validation(
            "agent temperature must be finite and between 0 and 2".to_owned(),
        ));
    }
    let known_tool = |candidate: &str| {
        hf_agent::TOOL_SPECS
            .iter()
            .any(|(name, _)| *name == candidate)
    };
    if let Some(unknown) = definition
        .allowed_tools
        .iter()
        .find(|candidate| !known_tool(candidate))
    {
        return Err(ClassifiedError::Validation(format!(
            "unknown agent tool '{unknown}'"
        )));
    }
    if let Some(unknown) = definition
        .skills
        .iter()
        .find(|candidate| !skills.iter().any(|skill| skill.name == candidate.as_str()))
    {
        return Err(ClassifiedError::Validation(format!(
            "unknown agent skill '{unknown}'"
        )));
    }
    Ok(())
}

fn validate_skill_definition(
    definition: &hf_skills::SkillDefinition,
) -> Result<(), ClassifiedError> {
    if definition.name.trim() != definition.name {
        return Err(ClassifiedError::Validation(
            "skill name must not contain surrounding whitespace".to_owned(),
        ));
    }
    if definition.version.trim().is_empty() {
        return Err(ClassifiedError::Validation(
            "skill version must not be empty".to_owned(),
        ));
    }
    if definition.description.trim().is_empty() {
        return Err(ClassifiedError::Validation(
            "skill description must not be empty".to_owned(),
        ));
    }
    if definition.body.trim().is_empty() {
        return Err(ClassifiedError::Validation(
            "skill body must not be empty".to_owned(),
        ));
    }
    if definition.body.chars().count() > 8_000 {
        return Err(ClassifiedError::Validation(
            "skill body exceeds the 8,000 character prompt budget".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(all(test, unix, feature = "semgrep-enrichment"))]
mod semgrep_consumer_tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use hf_core::target::TargetLanguage;
    use hf_storage::Store;
    use serde_json::json;

    use super::ServiceContainer;

    #[tokio::test]
    async fn discover_tool_renders_service_scores_without_starting_semgrep() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(
            root.path().join("parser.c"),
            b"int parse(const char *input) { return input[0]; }\n",
        )
        .unwrap();
        let project = std::fs::canonicalize(root.path()).unwrap();
        let inventory = hf_discovery::discover(&project, TargetLanguage::C)
            .await
            .unwrap();
        let target_id = inventory.candidates[0].id;
        let base_score = inventory.candidates[0].fit_score;
        let store = Arc::new(Store::connect(root.path().join("agent.db")).await.unwrap());
        store
            .save_inventory(&inventory, chrono::Utc::now())
            .await
            .unwrap();
        let service = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
            .with_store(Arc::clone(&store));
        service
            .semgrep_test_publish_inventory(&inventory, HashMap::from([(target_id, 0.05)]))
            .await
            .unwrap();
        let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM semgrep_enrichment_runs")
            .fetch_one(store.pool())
            .await
            .unwrap();

        let response = service
            .dispatch_agent_tool(&project, "discover", &json!({"lang": "c"}))
            .await
            .unwrap();
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        let target = &response["targets"][0];
        assert!(target.get("base_score").is_some());
        assert!(target.get("semgrep_boost").is_some());
        assert!(target.get("effective_score").is_some());
        assert!(target.get("semgrep_matched_rule_count").is_some());
        assert!(target.get("fit_score").is_none());
        assert_eq!(target["base_score"].as_f64(), Some(base_score));
        assert_eq!(target["semgrep_boost"].as_f64(), Some(0.05));
        assert_eq!(
            target["effective_score"].as_f64(),
            Some((base_score + 0.05).min(1.0))
        );
        assert_eq!(target["semgrep_matched_rule_count"].as_u64(), Some(1));
        let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM semgrep_enrichment_runs")
            .fetch_one(store.pool())
            .await
            .unwrap();
        assert_eq!(after, before, "discover tool started a Semgrep operation");
    }
}

/// One harness as the assistant's project status reports it.
///
/// A promoted harness whose smoke test crashed was approved through the
/// explicit known-findings approval. Reported only as `smoke_passed: false`
/// beside `Promoted`, it read as a contradiction, and the assistant advised
/// refining or re-qualifying a harness the operator had already decided on.
/// The row states the decision and what follows from it.
fn harness_status_row(
    target: &str,
    engine: &str,
    status: &str,
    smoke_passed: bool,
    smoke_crashes: u32,
    next_action: &str,
) -> Value {
    let mut row = serde_json::json!({
        "target": target,
        "engine": engine,
        "status": status,
        "smoke_passed": smoke_passed,
        "smoke_crashes": smoke_crashes,
        "next_action": next_action,
    });
    if status == "Promoted" && smoke_crashes > 0 {
        row["approval"] = Value::from("known_findings");
        row["guidance"] = Value::from(
            "The operator approved this exact revision knowing its smoke test crashed. That \
             is a recorded decision and the crashes are findings in the target, not a defect \
             of the harness: do not suggest refining, regenerating, or re-qualifying it. \
             Triage the crashes.",
        );
    } else if status == "Promoted" {
        row["approval"] = Value::from("clean");
    }
    row
}

#[cfg(test)]
mod status_row_tests {
    use super::harness_status_row;

    #[test]
    fn a_known_findings_approval_is_stated_with_what_follows_from_it() {
        let row = harness_status_row(
            "decode_utf8",
            "LibFuzzer",
            "Promoted",
            false,
            1,
            "Approved with known findings; triage the 1 smoke crash",
        );
        assert_eq!(row["approval"], "known_findings");
        let guidance = row["guidance"].as_str().unwrap();
        assert!(guidance.contains("do not suggest refining"), "{guidance}");
        assert!(guidance.contains("Triage the crashes"), "{guidance}");
    }

    #[test]
    fn other_harness_states_carry_no_known_findings_guidance() {
        let clean = harness_status_row("t", "LibFuzzer", "Promoted", true, 0, "Ready");
        assert_eq!(clean["approval"], "clean");
        assert!(clean.get("guidance").is_none());
        let pending = harness_status_row("t", "LibFuzzer", "Compiled", false, 1, "Triage");
        assert!(pending.get("approval").is_none());
        assert!(pending.get("guidance").is_none());
    }
}
