//! hf-agent: the autonomous agent loop.
//!
//! A ReAct-style loop drives a service-owned [`AgentBackend`] on the model's
//! behalf: each step the model either calls a tool or returns a final answer.
//! This crate owns loop mechanics but has no dependency on `hf-service`, which
//! keeps orchestration dependencies pointing inward. Progress is streamed to
//! an [`EventSink`] so presentation layers can render it live.
//!
//! Context budget order per turn (pillar 2.4, token efficiency): prune dead
//! tool-call branches from the assembled conversation (zero model cost), then
//! compact via LLM summary only when pruning alone cannot fit the budget, then
//! trim to the budget before every model call. `hf-context`'s
//! `ContextWindowGuard` is deliberately not wired here: it evaluates the
//! provider-pipeline's categorized `AssembledContext`, while this loop carries
//! a flat `Vec<Message>` budget -- the seams do not meet without a parallel
//! accounting layer. `hf-context`'s `WorkingMemory` is deliberately not wired
//! either: per-turn scratch (tool outcomes) already lives in `messages` at
//! full fidelity and flows through prune/compact, so injecting a second copy
//! would spend tokens twice; run/target identifiers exist only in `hf-service`
//! (session/request layer), not at this port.

mod agent_tools;
mod definition;
mod dsml;
mod event;
mod registry;
mod tools;

use std::path::PathBuf;
use std::sync::Arc;

use hf_core::error::ClassifiedError;
use hf_core::provider::{ChatRequest, RouteRequest, ToolCallingMode};
use hf_core::types::{Message, Role, TokenUsage};
use hf_guardrails::{LoopGuard, StepRecord};
use hf_tools::registry::ToolRegistryImpl;
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::OnceCell;
use tokio_util::sync::CancellationToken;

pub use definition::{AgentDefinition, AgentRole, Autonomy, CompletionRequirement, TrustTier};
pub use event::{AgentEvent, CollectingSink, EventSink, NullSink};
pub use registry::{AgentRegistry, RegistryError, DEFAULT_AGENT_ID};
pub use tools::{catalog_for, TOOL_SPECS};

/// Service capabilities consumed by the agent loop. `hf-service` implements
/// this port and remains the sole owner of fuzzing orchestration, persistence,
/// diagnostics, and guardrail decisions.
#[async_trait::async_trait]
pub trait AgentBackend: Send + Sync {
    /// Active model-provider pool, when configured.
    fn provider_pool(&self) -> Option<Arc<dyn hf_core::provider::ProviderPool>>;

    /// Record one model call in the service diagnostics ledger.
    async fn record_usage(&self, operation: &str, model: &str, usage: &TokenUsage);

    /// Ask the service guardrails whether a manual-autonomy tool may run.
    async fn approve_tool(&self, tool: &str, agent: &str) -> bool;

    /// Dispatch a fuzzing-domain tool through the service facade.
    async fn dispatch_tool(
        &self,
        project: &std::path::Path,
        name: &str,
        args: &Value,
    ) -> Result<String, ClassifiedError>;

    /// Search the service-owned project knowledge index.
    async fn knowledge_search(
        &self,
        project: &std::path::Path,
        query: &str,
        limit: usize,
    ) -> Result<Value, ClassifiedError>;

    /// What the service has retained for a project: discovered targets,
    /// harnesses, runs, and findings. Read-only.
    async fn project_status(&self, project: &std::path::Path) -> Result<Value, ClassifiedError>;

    /// Root containing user-editable skill definitions.
    fn skills_dir(&self) -> PathBuf;

    /// Root containing user-editable agent definitions.
    fn agents_dir(&self) -> PathBuf;

    /// Root under which oversized tool results are spilled, when the backend
    /// has somewhere durable to put them.
    ///
    /// `None` keeps the lossy inline cap, which is what a backend without
    /// persistent storage (a test harness, an ephemeral session) wants.
    fn spill_root(&self) -> Option<PathBuf> {
        None
    }
}

/// Default preferred routing tags when an agent specifies none.
const ROUTE_TAGS: &[&str] = &["general", "reasoning", "code"];

/// The route for an agent call: providers carrying all of `tags` are preferred,
/// and any eligible provider serves when none does. Tags are free text in
/// provider settings, so requiring them would leave every agent unusable on a
/// deployment whose providers are tagged differently.
fn preferring(tags: &[&str]) -> RouteRequest {
    RouteRequest::preferring_tags(tags.iter().map(|&tag| tag.to_owned()).collect())
}

/// One decoded step of the model's plan.
#[derive(Debug, Deserialize)]
struct Step {
    #[serde(default)]
    thought: Option<String>,
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    args: Option<Value>,
    #[serde(default, rename = "final")]
    final_answer: Option<String>,
    /// Set when the step was decoded from DSML function-call markup instead of
    /// the JSON protocol; never read from the wire.
    #[serde(skip)]
    dsml: bool,
    /// Names of the tool calls after the first in the same reply, which the
    /// one-tool-per-step loop does not execute; never read from the wire.
    #[serde(skip)]
    unexecuted: Vec<String>,
}

impl Step {
    /// Whether the object carries any protocol field. A JSON object with none of
    /// them (a count, a report, `{}`) is part of a plain-text answer, not a step.
    fn is_protocol_step(&self) -> bool {
        self.tool.is_some() || self.final_answer.is_some() || self.thought.is_some()
    }
}

/// The JSON protocol encoding of a tool step, recorded in the conversation in
/// place of a reply that used another syntax for the same step.
fn protocol_tool_step(thought: Option<&str>, tool: &str, args: &Value) -> String {
    let mut step = serde_json::Map::new();
    if let Some(thought) = thought {
        step.insert("thought".to_owned(), Value::from(thought));
    }
    step.insert("tool".to_owned(), Value::from(tool));
    step.insert("args".to_owned(), args.clone());
    Value::Object(step).to_string()
}

/// The tool-result feedback for one executed step, naming any calls the reply
/// carried but did not execute so the model can issue them again.
fn tool_feedback(tool: &str, result: &str, unexecuted: &[String]) -> String {
    if unexecuted.is_empty() {
        format!("result of {tool}: {result}")
    } else {
        format!(
            "result of {tool}: {result}\n[note] Only one tool runs per step; these calls \
             were not executed: {}. Issue each as its own JSON step if still needed.",
            unexecuted.join(", ")
        )
    }
}

/// The autonomous fuzzing agent. Its behavior -- system prompt, callable tools,
/// model routing, and iteration budget -- is fully determined by its
/// [`AgentDefinition`].
pub struct Agent {
    backend: Arc<dyn AgentBackend>,
    project: Option<PathBuf>,
    definition: AgentDefinition,
    max_iterations: usize,
    registry: OnceCell<Arc<ToolRegistryImpl>>,
    /// Shared by every inspection call of this agent so each tool's parameter
    /// schema is compiled once.
    inspection_executor: tokio::sync::Mutex<hf_tools::executor::ToolExecutor>,
    grep_limits: hf_core::grep_limits::GrepLimits,
    /// How many delegation hops deep this agent is. The orchestrator runs at 0
    /// and may delegate to specialists (depth 1); specialists cannot delegate
    /// further, which bounds fan-out and prevents delegation cycles.
    delegation_depth: usize,
    /// Synthetic system-reminders queued (possibly from another task) while a
    /// turn is running; drained into the conversation at the top of each
    /// iteration (L5). The injection channel for background-task notices, todo
    /// nudges, and user interjections.
    reminders: Arc<std::sync::Mutex<Vec<String>>>,
    /// Overflow store for oversized tool results, built on first use from the
    /// backend's root. A store that cannot be created is reported once and then
    /// treated as absent, which degrades to the previous inline cap.
    spill: std::sync::OnceLock<Option<Arc<hf_spill::SpillStore>>>,
    /// Operator cancellation for the turn. Checked before every model call and
    /// after every tool, raced against in-flight model requests, and shared
    /// with delegated sub-agents. Never cancelled unless a caller installs one
    /// through [`Self::with_cancellation`].
    cancel: CancellationToken,
}

/// Maximum delegation depth: the orchestrator (0) may spawn specialists (1);
/// a specialist may not delegate again.
const MAX_DELEGATION_DEPTH: usize = 1;

/// The tool name the orchestrator uses to hand a scoped task to a specialist
/// sub-agent.
pub const DELEGATE_TOOL: &str = "delegate";

/// Number of most-recent messages kept verbatim when compacting a long
/// conversation; everything older is summarized into one message.
const COMPACTION_RETAIN: usize = 6;

/// How many times a turn may be nudged back after a premature final answer when a
/// completion requirement is unmet, before the answer is accepted anyway (L4).
const MAX_COMPLETION_RECOVERIES: usize = 2;

/// A [`CompactionLlm`](hf_context::CompactionLlm) backed by the provider pool,
/// so the agent can summarize old turns with a real model instead of dropping
/// them. This is what turns long conversations from "silently truncated" into
/// "summarized", preserving earlier context across the turn.
struct PoolCompactionLlm {
    pool: Arc<dyn hf_core::provider::ProviderPool>,
    backend: Arc<dyn AgentBackend>,
}

#[async_trait::async_trait]
impl hf_context::CompactionLlm for PoolCompactionLlm {
    async fn summarize(&self, prompt: &str) -> Result<String, String> {
        let req = ChatRequest::from_messages(vec![Message::user(prompt.to_owned())]);
        let resp = self
            .pool
            .chat_completion(&req, &preferring(ROUTE_TAGS))
            .await
            .map_err(|e| e.to_string())?;
        // Record the summarization spend so long-session compaction shows up in
        // the cost summary instead of silently understating agent usage.
        self.backend
            .record_usage("agent_compaction", &resp.model, &resp.usage)
            .await;
        Ok(resp.text().trim().to_owned())
    }
}

impl Agent {
    /// Create an agent bound to a service backend and an optional project
    /// root, driven by the default (orchestrator) agent definition.
    #[must_use]
    pub fn new(backend: Arc<dyn AgentBackend>, project: Option<PathBuf>) -> Self {
        Self::with_definition(backend, project, AgentRegistry::builtin().default_agent())
    }

    /// Create an agent driven by a specific [`AgentDefinition`].
    ///
    /// # Panics
    /// Panics if compiled default Grep allowances are invalid.
    #[must_use]
    pub fn with_definition(
        backend: Arc<dyn AgentBackend>,
        project: Option<PathBuf>,
        definition: AgentDefinition,
    ) -> Self {
        let max_iterations = definition.max_iterations.max(1);
        Self {
            backend,
            project,
            definition,
            max_iterations,
            registry: OnceCell::new(),
            inspection_executor: tokio::sync::Mutex::new(hf_tools::executor::ToolExecutor::new()),
            grep_limits: hf_core::grep_limits::GrepLimitsConfig::default()
                .resolve()
                .expect("valid Grep defaults"),
            spill: std::sync::OnceLock::new(),
            delegation_depth: 0,
            reminders: Arc::new(std::sync::Mutex::new(Vec::new())),
            cancel: CancellationToken::new(),
        }
    }

    /// Stop the turn when `cancel` fires.
    ///
    /// An in-flight model request (step or compaction) is dropped at once. A
    /// tool dispatched through the backend is not dropped: the backend owns its
    /// teardown, and the loop stops at the step after it returns. A cancelled
    /// turn returns [`ClassifiedError::Cancelled`] and emits no `Complete`.
    #[must_use]
    pub fn with_cancellation(mut self, cancel: CancellationToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// `Err(Cancelled)` once the operator has cancelled the turn.
    fn ensure_not_cancelled(&self) -> Result<(), ClassifiedError> {
        if self.cancel.is_cancelled() {
            Err(ClassifiedError::Cancelled)
        } else {
            Ok(())
        }
    }

    /// Set inspection allowances and invalidate the registry using the old snapshot.
    #[must_use]
    pub fn with_grep_limits(mut self, limits: hf_core::grep_limits::GrepLimits) -> Self {
        self.grep_limits = limits;
        self.registry = OnceCell::new();
        self
    }

    /// Set this agent's delegation depth (used when spawned as a sub-agent).
    #[must_use]
    fn at_delegation_depth(mut self, depth: usize) -> Self {
        self.delegation_depth = depth;
        self
    }

    /// The definition driving this agent.
    #[must_use]
    pub fn definition(&self) -> &AgentDefinition {
        &self.definition
    }

    /// A cloneable handle for injecting synthetic system-reminders into a running
    /// turn (L5). Whatever is pushed before the next iteration is read by the
    /// following model call, so another task can steer the loop mid-turn --
    /// e.g. surface a finished background run, nudge toward pending work, or relay
    /// a user interjection -- without interrupting generation.
    #[must_use]
    pub fn reminder_handle(&self) -> ReminderHandle {
        ReminderHandle(Arc::clone(&self.reminders))
    }

    /// Drain any queued reminders into the conversation as injected user turns the
    /// next model call will read.
    fn drain_reminders(&self, messages: &mut Vec<Message>) {
        let drained = self
            .reminders
            .lock()
            .map(|mut queue| std::mem::take(&mut *queue))
            .unwrap_or_default();
        messages.extend(reminder_messages(drained));
    }

    /// Override the maximum number of reason/act iterations per turn.
    #[must_use]
    pub fn with_max_iterations(mut self, n: usize) -> Self {
        self.max_iterations = n.max(1);
        self
    }

    /// Who owns what this agent spills: the agent definition on this project.
    /// One definition serves every project, and a spilled result holds the
    /// project's sources and logs, so the project is part of the owner: the
    /// file tools are granted the owner's folder and nothing beside it.
    fn spill_owner(&self) -> String {
        let project = self
            .project
            .as_deref()
            .map(|project| project.to_string_lossy())
            .unwrap_or_default();
        format!("{}\n{project}", self.definition.id)
    }

    /// The spill store, built once from the backend's root.
    ///
    /// A backend that offers no root, or a root that cannot be created, yields
    /// `None` and the loop falls back to capping results inline. That is the
    /// same best-effort stance the save path takes: spilling never turns a
    /// working turn into a failed one.
    fn spill_store(&self) -> Option<Arc<hf_spill::SpillStore>> {
        self.spill
            .get_or_init(|| {
                let root = self.backend.spill_root()?;
                match hf_spill::SpillStore::new(root) {
                    Ok(store) => Some(Arc::new(store)),
                    Err(error) => {
                        tracing::warn!(
                            %error,
                            "could not open the spill store; oversized tool results stay capped"
                        );
                        None
                    }
                }
            })
            .clone()
    }

    fn system_prompt(&self) -> Result<String, ClassifiedError> {
        let catalog = tools::catalog_for(&self.definition.allowed_tools);
        // Inject the playbooks the agent references. Built-in skills are always
        // available; user skills come from the repo's `skills/` directory.
        // An unknown skill name fails the turn: `None` means "no skills
        // requested" and cannot silently stand in for a missing playbook.
        let skills = if self.definition.skills.is_empty() {
            None
        } else {
            let registry = hf_skills::SkillRegistry::with_user_dir(self.backend.skills_dir());
            registry.render(&self.definition.skills).map_err(|error| {
                ClassifiedError::Validation(format!("agent references an unknown skill: {error}"))
            })?
        };
        Ok(hf_prompt::build_agent_system_prompt(
            hf_prompt::AgentPromptInput {
                role_prompt: &self.definition.system_prompt,
                project_workspace: self.project.as_deref(),
                skills: skills.as_deref(),
                tool_catalog: &catalog,
                inspection_catalog: agent_tools::INSPECTION_CATALOG,
            },
        ))
    }

    /// Run one agent turn: reason, optionally call tools, and produce a final
    /// answer. Emits [`AgentEvent`]s to `sink` throughout.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if no provider pool is configured or an LLM
    /// call fails, and [`ClassifiedError::Cancelled`] once the turn's
    /// cancellation fires. Tool failures are fed back to the model rather than
    /// aborting the turn.
    pub async fn run_turn(
        &self,
        history: Vec<Message>,
        user_message: &str,
        sink: &dyn EventSink,
    ) -> Result<String, ClassifiedError> {
        sink.emit(AgentEvent::Started).await;
        self.ensure_not_cancelled()?;

        let pool = self.backend.provider_pool().ok_or_else(|| {
            let msg = "no LLM provider configured (configure one in providers.toml or set HF_PROVIDER_API_KEY)".to_owned();
            ClassifiedError::Provider(msg)
        })?;

        let mut messages = Vec::with_capacity(history.len() + 2);
        messages.push(Message::system(self.system_prompt()?));
        messages.extend(history);
        messages.push(Message::user(user_message.to_owned()));

        // Prune dead tool-call branches (failed, empty, or repeated) before
        // falling back to LLM compaction: pruning costs no model call, so
        // compaction is the last resort when pruning alone cannot fit the
        // budget.
        Self::prune_over_budget(&mut messages);

        // Summarize older turns into memory when the conversation is over budget,
        // so long sessions retain earlier context instead of losing it to plain
        // window truncation.
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => return Err(ClassifiedError::Cancelled),
            () = self.maybe_compact(&mut messages) => {}
        }

        // Prefer the providers this agent's tags name, or the default tag set
        // when it names none.
        let route = if self.definition.model_tags.is_empty() {
            preferring(ROUTE_TAGS)
        } else {
            preferring(&self.definition.route_tags())
        };

        // Runaway-loop detection. `max_iterations` below is the hard backstop;
        // the guard catches stuck repetition/oscillation/redundant-call patterns
        // before the full step budget is spent.
        let mut loop_guard = LoopGuard::with_defaults();

        // Completion-requirement recovery (L4): if the definition requires a tool
        // be called before the turn ends, track whether it has been, and how many
        // times we have nudged the model back after a premature final answer.
        let mut required_tool_called = false;
        let mut completion_recoveries = 0usize;

        for _ in 0..self.max_iterations {
            self.ensure_not_cancelled()?;
            // Pick up any synthetic system-reminders queued mid-turn (L5) so the
            // model call below reads them: the channel for background-task notices,
            // todo nudges, and user interjections. Injected as user turns, so they
            // survive the age-based prune (which only shrinks tool results).
            self.drain_reminders(&mut messages);
            // Cheaply shrink stale tool output (fuzzer logs, coverage/crash dumps)
            // in place before the budget cut (L3): the newest results stay intact,
            // older ones are soft-trimmed, and the oldest are cleared -- so aged
            // high-volume output stops crowding out live context, with no model
            // call. Persists across iterations as results age.
            hf_context::prune_tool_results_by_age(&mut messages);
            // Trim history to the context budget before each call so long
            // multi-turn conversations don't overflow the model window.
            let mut trimmed = hf_context::assemble(&messages, hf_context::DEFAULT_BUDGET_TOKENS);
            // Context assembly relies on the internal `Tool` role to recognize
            // and remove results whose originating turn was trimmed. Convert
            // only the provider-facing copy after assembly because this agent's
            // JSON step protocol does not use native tool-call identifiers.
            for message in &mut trimmed {
                if message.role == Role::Tool {
                    message.role = Role::User;
                    message.tool_call_id = None;
                }
            }
            let mut req = ChatRequest::from_messages(trimmed);
            // This agent uses its JSON step protocol in the system prompt rather
            // than provider-native function calls. Keep the request and result
            // messages in that mode so strict providers do not receive a
            // `role: tool` message without a native `tool_call_id`.
            req.tool_calling_mode = ToolCallingMode::PromptBased;
            // Apply the agent's configured sampling temperature (previously set
            // in the definition but never plumbed into the request).
            req.temperature = self.definition.temperature;
            let resp = tokio::select! {
                biased;
                () = self.cancel.cancelled() => return Err(ClassifiedError::Cancelled),
                resp = pool.chat_completion(&req, &route) => resp?,
            };
            // Record the turn's token usage/cost as a diagnostic so interactive
            // agent spend shows up in the cost summary, like rank/harness/triage
            // (which route through LlmProviderBridge::with_diagnostics).
            self.backend
                .record_usage("agent_chat", &resp.model, &resp.usage)
                .await;
            let content = resp.text().trim().to_owned();

            let Some(step) = parse_step(&content) else {
                // Not a tool-protocol object: treat as the final answer, unless a
                // completion requirement is unmet -- then nudge and continue (L4).
                if let Some(reminder) = completion_reminder(
                    self.definition.completion_requirement.as_ref(),
                    required_tool_called,
                    completion_recoveries,
                ) {
                    completion_recoveries += 1;
                    messages.push(Message::new(Role::Assistant, content));
                    messages.extend(reminder_messages(vec![reminder.to_owned()]));
                    continue;
                }
                sink.emit(AgentEvent::Complete {
                    content: content.clone(),
                })
                .await;
                return Ok(content);
            };

            if let Some(thought) = &step.thought {
                if !thought.is_empty() {
                    sink.emit(AgentEvent::Thinking {
                        text: thought.clone(),
                    })
                    .await;
                }
            }

            if let Some(answer) = step.final_answer {
                // Same completion-requirement gate for an explicit final answer.
                if let Some(reminder) = completion_reminder(
                    self.definition.completion_requirement.as_ref(),
                    required_tool_called,
                    completion_recoveries,
                ) {
                    completion_recoveries += 1;
                    messages.push(Message::new(Role::Assistant, answer));
                    messages.extend(reminder_messages(vec![reminder.to_owned()]));
                    continue;
                }
                sink.emit(AgentEvent::Complete {
                    content: answer.clone(),
                })
                .await;
                return Ok(answer);
            }

            let Some(tool) = step.tool else {
                // A parsed step with neither a `tool` call nor a `final` answer
                // is an incomplete protocol emission -- e.g. the model narrated a
                // thought without acting. Returning `content` here would leak the
                // raw protocol JSON to the user AND end the turn prematurely
                // (the agent giving up mid-task). Instead, feed a corrective
                // observation and continue so the model emits a proper next step.
                // The thought, if any, was already surfaced as a `Thinking` event
                // above. A loop-guard record ensures a model stuck emitting
                // incomplete steps still aborts cleanly instead of spinning to
                // the iteration cap.
                if let Some(detection) = loop_guard.record(StepRecord::tool(
                    "<incomplete-step>".to_owned(),
                    String::new(),
                )) {
                    let message = format!(
                        "Stopping: detected a runaway {} loop -- {}.",
                        detection.pattern.as_str(),
                        detection.reason
                    );
                    sink.emit(AgentEvent::Error {
                        message: message.clone(),
                    })
                    .await;
                    return Ok(message);
                }
                messages.push(Message::new(Role::Assistant, content));
                messages.push(Message::new(
                    Role::User,
                    "Your previous step had neither a `tool` call nor a `final` \
                     answer. Respond with a valid step: call a `tool` to make \
                     progress, or provide a `final` answer to finish."
                        .to_owned(),
                ));
                continue;
            };

            let args = step
                .args
                .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
            sink.emit(AgentEvent::ToolCall {
                name: tool.clone(),
                args: args.clone(),
            })
            .await;

            // A manual-autonomy agent gates every tool (including reads) on
            // operator approval. Tighten-only: Assist/Auto are unchanged, and a
            // decline is fed back so the model can adapt rather than silently
            // bypassing the human gate.
            let result = if self.definition.autonomy == Autonomy::Manual
                && !self
                    .backend
                    .approve_tool(&tool, &self.definition.name)
                    .await
            {
                agent_tools::error_json(format!(
                    "approval declined: the {} agent runs with manual autonomy, so '{tool}' \
                     requires operator approval",
                    self.definition.name
                ))
            } else if tool == DELEGATE_TOOL {
                // Delegation is a permitted tool like any other, so respect the
                // agent's allow-list before spawning a sub-agent.
                if self.definition.allowed_tools.iter().all(|t| t != &tool) {
                    agent_tools::error_json(format!(
                        "tool '{tool}' is not permitted for the {} agent",
                        self.definition.name
                    ))
                } else {
                    self.handle_delegate(&args).await
                }
            } else if agent_tools::INSPECTION_TOOLS.contains(&tool.as_str()) {
                // Inspection tools read files relative to the project workspace,
                // which is also the root reads are confined to. With no project
                // set there is no root, so an absolute path would escape to the
                // host -- and the agent reads attacker-controlled target source
                // (a prompt-injection surface). Refuse rather than allow that.
                match self.project.as_deref().and_then(|p| p.to_str()) {
                    Some(wd) => {
                        let backend = Arc::clone(&self.backend);
                        let registry = self
                            .registry
                            .get_or_init(|| {
                                agent_tools::build_inspection_registry(backend, self.grep_limits)
                            })
                            .await;
                        // The notice that replaces an oversized result tells the
                        // model to read the spilled file; the file tools refuse a
                        // path outside the project unless its folder is granted.
                        // Grant only the folder of this agent on this project.
                        let spill_read_dirs: Vec<String> = self
                            .spill_store()
                            .map(|store| store.owner_dir(&self.spill_owner()))
                            .and_then(|dir| dir.to_str().map(str::to_owned))
                            .into_iter()
                            .collect();
                        let mut executor = self.inspection_executor.lock().await;
                        agent_tools::dispatch_inspection(
                            registry,
                            &mut executor,
                            &tool,
                            &args,
                            Some(wd),
                            &spill_read_dirs,
                        )
                        .await
                    }
                    None => agent_tools::error_json(
                        "no project workspace is set; file inspection is unavailable",
                    ),
                }
            } else if self.definition.allowed_tools.iter().all(|t| t != &tool) {
                agent_tools::error_json(format!(
                    "tool '{tool}' is not permitted for the {} agent",
                    self.definition.name
                ))
            } else if let Err(err) = tools::validate_tool_args(&tool, &args) {
                // Schema-validate the call before dispatch (L1): a hallucinated or
                // wrong-typed argument is rejected with a structured, correctable
                // message rather than being silently mis-parsed or defaulted by the
                // dispatcher's ad-hoc arg extraction.
                agent_tools::error_json(format!("invalid arguments for tool '{tool}': {err}"))
            } else {
                match self.project.as_deref() {
                    Some(project) => {
                        match self.backend.dispatch_tool(project, &tool, &args).await {
                            Ok(response) => response,
                            Err(error) => agent_tools::error_json(error),
                        }
                    }
                    None => agent_tools::error_json(
                        "no project selected; choose a project folder first",
                    ),
                }
            };
            // A completion-required tool counts only once it has actually run (L4),
            // not when merely named, declined or refused; every dispatch path
            // reports a refusal or failure as an `{"error": ...}` object.
            if self
                .definition
                .completion_requirement
                .as_ref()
                .is_some_and(|req| req.tool == tool)
                && !agent_tools::is_error_result(&result)
            {
                required_tool_called = true;
            }
            sink.emit(AgentEvent::ToolResult {
                name: tool.clone(),
                summary: truncate(&result, 400),
            })
            .await;
            // A tool may have run while the operator cancelled; nothing after
            // it may reach the model.
            self.ensure_not_cancelled()?;

            // Feed the loop guard the (tool, normalized-args) signature. A
            // detected runaway pattern aborts the turn early with a clear reason.
            if let Some(detection) =
                loop_guard.record(StepRecord::tool(tool.clone(), args.to_string()))
            {
                let message = format!(
                    "Stopping: detected a runaway {} loop -- {}.",
                    detection.pattern.as_str(),
                    detection.reason
                );
                sink.emit(AgentEvent::Error {
                    message: message.clone(),
                })
                .await;
                return Ok(message);
            }

            // Record the model's action and the tool result, then continue. Cap a
            // single oversized result (L3 Part 2) so no one tool result can blow
            // the budget on the iteration it arrives; the age-based prune handles
            // it further as it ages.
            let bounded = bound_fresh_result(
                &tool,
                result,
                self.spill_store().as_deref(),
                &self.spill_owner(),
            );
            // A DSML-decoded step is recorded in the JSON protocol: replaying the
            // markup would show the model its own off-protocol syntax to repeat.
            let recorded = if step.dsml {
                protocol_tool_step(step.thought.as_deref(), &tool, &args)
            } else {
                content
            };
            messages.push(Message::new(Role::Assistant, recorded));
            messages.push(Message::new(
                Role::Tool,
                tool_feedback(&tool, &bounded, &step.unexecuted),
            ));
        }

        let exhausted = "Reached the step limit for this turn without a final answer.".to_owned();
        sink.emit(AgentEvent::Complete {
            content: exhausted.clone(),
        })
        .await;
        Ok(exhausted)
    }

    /// Handle a `delegate` tool call: run a scoped task on a specialist
    /// sub-agent and return its final answer as the tool result. The sub-agent
    /// runs to completion with no streaming (per the autonomy standard) and
    /// cannot delegate further, which bounds fan-out and prevents cycles.
    ///
    /// Returns an `error_json` string (never `Err`) for any problem, so a bad
    /// delegation is fed back to the model rather than aborting the parent turn.
    async fn handle_delegate(&self, args: &Value) -> String {
        if self.delegation_depth >= MAX_DELEGATION_DEPTH {
            return agent_tools::error_json(
                "delegation depth exceeded: a delegated sub-agent may not delegate again",
            );
        }
        let Some(agent_id) = args.get("agent").and_then(Value::as_str) else {
            return agent_tools::error_json("delegate requires a string 'agent' id");
        };
        let Some(task) = args.get("task").and_then(Value::as_str) else {
            return agent_tools::error_json("delegate requires a string 'task'");
        };
        // Resolve the specialist from the same registry the driving agent came
        // from: built-ins plus user agents/overrides in the backend's agents
        // dir (mirroring how skills resolve through `SkillRegistry`).
        let registry = AgentRegistry::with_user_dir(self.backend.agents_dir());
        let Some(mut definition) = registry.get(agent_id).cloned() else {
            return agent_tools::error_json(format!("unknown agent '{agent_id}' to delegate to"));
        };
        // Per-tool operator approval extends to everything a Manual agent starts.
        if self.definition.autonomy == Autonomy::Manual {
            definition.autonomy = Autonomy::Manual;
        }
        // The orchestrator must not delegate to itself (that is just recursion
        // with no specialization).
        if definition.id == self.definition.id {
            return agent_tools::error_json("cannot delegate to self");
        }
        let sub =
            Agent::with_definition(Arc::clone(&self.backend), self.project.clone(), definition)
                .with_grep_limits(self.grep_limits)
                .with_cancellation(self.cancel.clone())
                .at_delegation_depth(self.delegation_depth + 1);
        // Box the recursive turn: an async fn that awaits itself needs indirection.
        let run = Box::pin(sub.run_turn(Vec::new(), task, &NullSink));
        match run.await {
            Ok(answer) => answer,
            Err(e) => agent_tools::error_json(format!("delegated agent '{agent_id}' failed: {e}")),
        }
    }

    /// Prune dead tool-call branches (failed, empty, or repeated) from the
    /// assembled conversation via `hf-context`'s intra-turn pruner -- the only
    /// pruner operating on an in-memory `Vec<Message>`, which is the shape this
    /// loop has.
    /// Runs before [`Self::maybe_compact`] because it costs no model call;
    /// compaction stays the last resort when pruning alone cannot fit the
    /// budget. Gated on the same budget check as compaction, so under-budget
    /// conversations pass through byte-identical. Best-effort: the pruner only
    /// rewrites `messages` in place and cannot fail the turn.
    fn prune_over_budget(messages: &mut Vec<Message>) {
        if hf_context::total_tokens(messages) <= hf_context::DEFAULT_BUDGET_TOKENS {
            return;
        }
        // The budget check above (not loop depth) is the trigger here, so the
        // pruner's iteration gate is disabled; its token threshold still keeps
        // tiny cleanups from rewriting history.
        let config = hf_context::pruning::config::IntraTurnPruningConfig {
            min_iteration: 0,
            ..hf_context::pruning::config::IntraTurnPruningConfig::default()
        };
        let pruner = hf_context::pruning::IntraTurnPruner::from_config(&config);
        let report = pruner.prune_working_history(messages, 0);
        if !report.skipped {
            tracing::debug!(
                messages_removed = report.messages_removed,
                tokens_saved = report.tokens_saved,
                "pruned dead tool-call branches before compaction"
            );
        }
    }

    /// When the conversation exceeds the context budget, summarize the older
    /// messages (keeping the system prompt and the most recent
    /// [`COMPACTION_RETAIN`] messages) into a single summary message via the
    /// LLM, so earlier context is preserved as memory rather than silently
    /// dropped by window truncation. Best-effort: any failure leaves `messages`
    /// unchanged (the loop still trims to budget before each call).
    async fn maybe_compact(&self, messages: &mut Vec<Message>) {
        if hf_context::total_tokens(messages) <= hf_context::DEFAULT_BUDGET_TOKENS {
            return;
        }
        // Need the system prompt + a summary + retained tail to be worthwhile.
        if messages.len() <= COMPACTION_RETAIN + 2 {
            return;
        }
        let Some(pool) = self.backend.provider_pool() else {
            return;
        };

        // Split: [system] [middle .. to summarize] [recent tail].
        // Snap the tail boundary forward to the next user turn (L6): our per-call
        // assembler drops leading non-user messages (to avoid orphaning a tool
        // result from a summarized tool call), so a tail that began mid-exchange
        // would be silently dropped -- losing context that was neither summarized
        // nor kept. A user boundary also never splits an assistant tool call from
        // its result. With no user turn to anchor the tail, skip compaction.
        let system = messages.first().cloned();
        let Some(tail_start) = safe_compaction_tail_start(messages, COMPACTION_RETAIN) else {
            return;
        };
        let middle: Vec<String> = messages[1..tail_start]
            .iter()
            .map(|m| format!("{:?}: {}", m.role, m.content))
            .collect();
        if middle.is_empty() {
            return;
        }

        let engine = hf_context::CompactionEngine::with_llm(
            hf_context::CompactionConfig::default(),
            Box::new(PoolCompactionLlm {
                pool,
                backend: Arc::clone(&self.backend),
            }),
        );
        // Summarize everything in `middle` (retain 0 -- the tail is kept below).
        let result = engine.compact_async_with_retain(&middle, 0).await;
        if result.summary.trim().is_empty() {
            return;
        }

        let mut rebuilt = Vec::with_capacity(COMPACTION_RETAIN + 2);
        if let Some(sys) = system {
            rebuilt.push(sys);
        }
        rebuilt.push(Message::new(
            Role::System,
            format!("[Summary of earlier conversation]\n{}", result.summary),
        ));
        rebuilt.extend_from_slice(&messages[tail_start..]);
        *messages = rebuilt;
    }
}

/// The read tool, excluded from spilling.
///
/// Spilling its output would hand the model a file it can read, whose result is
/// itself oversized and would spill again: a read -> spill -> read loop that
/// makes progress only in disk usage.
const FILE_READ_TOOL: &str = "FileRead";

/// Bound one fresh tool result to the context budget, preserving the full text
/// on disk when a spill store is available.
///
/// Without a store this is exactly the previous behaviour -- a lossy head/tail
/// cap. With one, the same head and tail are kept but the discarded middle
/// survives at a locator named in the replacement, so the model can be pointed
/// at it and the artifact stays as retained evidence.
///
/// A save failure keeps the capped inline copy. Spilling is an optimization,
/// and turning a tool call that succeeded into one that failed because its
/// transcript could not be written would be failing worse than not spilling.
fn bound_fresh_result(
    tool: &str,
    result: String,
    spill: Option<&hf_spill::SpillStore>,
    owner: &str,
) -> String {
    let Some(capped) = hf_context::cap_fresh_tool_result(&result) else {
        return result;
    };
    if tool == FILE_READ_TOOL {
        return capped;
    }
    let Some(store) = spill else {
        return capped;
    };

    match store.save_text(owner, tool, &result) {
        Ok(spilled) => hf_spill::preview_replacing(
            &result,
            hf_context::MAX_FRESH_TOOL_RESULT_CHARS,
            &spilled.retrieval_hint,
        )
        .unwrap_or(capped),
        Err(error) => {
            tracing::warn!(
                %error,
                tool,
                "could not spill an oversized tool result; keeping the capped inline copy"
            );
            capped
        }
    }
}

/// The compaction tail boundary, snapped forward to the next user turn at or
/// after the nominal `len - retain` split. Anchoring the retained tail on a user
/// message keeps the per-call assembler from dropping it (it drops leading
/// non-user messages), and the summary/tail boundary never splits an assistant
/// tool call from its result. Returns `None` when no user turn exists at or after
/// the nominal split, so the caller can skip compaction rather than emit a
/// user-less tail.
fn safe_compaction_tail_start(messages: &[Message], retain: usize) -> Option<usize> {
    let nominal = messages.len().saturating_sub(retain);
    (nominal..messages.len()).find(|&i| matches!(messages[i].role, Role::User))
}

/// The reminder to inject when a turn tries to finish but its completion
/// requirement is unmet and recovery budget remains (L4); `None` means the turn
/// may finish (no requirement, the tool was called, or the budget is spent).
fn completion_reminder(
    requirement: Option<&CompletionRequirement>,
    tool_called: bool,
    recoveries: usize,
) -> Option<&str> {
    let requirement = requirement?;
    (!tool_called && recoveries < MAX_COMPLETION_RECOVERIES)
        .then_some(requirement.reminder.as_str())
}

/// Convert queued reminder texts into conversation messages the next model call
/// reads. Each is a user-role `[system-reminder]` block so it is unmistakably
/// injected context, not the assistant's own prior output.
fn reminder_messages(reminders: Vec<String>) -> Vec<Message> {
    reminders
        .into_iter()
        .map(|reminder| Message::new(Role::User, format!("[system-reminder]\n{reminder}")))
        .collect()
}

/// A cloneable handle for injecting synthetic system-reminders into a running
/// [`Agent`] turn (see [`Agent::reminder_handle`]). Cheap to clone and `Send` +
/// `Sync`, so a background task can hold one and steer the loop mid-turn.
#[derive(Clone)]
pub struct ReminderHandle(Arc<std::sync::Mutex<Vec<String>>>);

impl ReminderHandle {
    /// Queue a reminder for the running turn to pick up at its next iteration. A
    /// poisoned lock silently drops the reminder rather than panicking the caller
    /// -- steering is best-effort and must never take down the turn.
    pub fn push(&self, reminder: impl Into<String>) {
        if let Ok(mut queue) = self.0.lock() {
            queue.push(reminder.into());
        }
    }
}

/// Parse a model reply into a [`Step`], tolerating code fences, surrounding
/// prose, and trailing junk (e.g. a stray extra `}` some models emit).
///
/// An exact JSON step wins. Otherwise a reply ending in `DeepSeek` DSML
/// function-call markup decodes to the tool step it encodes, ahead of the
/// lenient JSON scans, which would otherwise misread a JSON-valued DSML
/// parameter as an empty step.
fn parse_step(content: &str) -> Option<Step> {
    if let Ok(step) = serde_json::from_str::<Step>(content) {
        if step.is_protocol_step() {
            return Some(step);
        }
    }
    if let Some(step) = parse_dsml_step(content) {
        return Some(step);
    }
    // Try each `{` in turn: prose before the step may itself contain braces or
    // other JSON objects. The streaming deserializer stops at the end of the
    // first value, so it ignores any trailing characters (closing fences, extra
    // braces, prose).
    let starts: Vec<usize> = content.match_indices('{').map(|(index, _)| index).collect();
    for &start in &starts {
        let mut values = serde_json::Deserializer::from_str(&content[start..]).into_iter::<Step>();
        if let Some(Ok(mut step)) = values.next() {
            if !step.is_protocol_step() {
                continue;
            }
            if step.tool.is_some() {
                let end = start + values.byte_offset();
                step.unexecuted = later_tool_names(&content[end..]);
            }
            return Some(step);
        }
    }
    starts
        .into_iter()
        .find_map(|start| parse_relaxed_final_step(&content[start..]))
}

/// Tool names of the further step objects that follow the first in a reply.
fn later_tool_names(mut rest: &str) -> Vec<String> {
    let mut names = Vec::new();
    while let Some(open) = rest.find('{') {
        let mut values = serde_json::Deserializer::from_str(&rest[open..]).into_iter::<Step>();
        match values.next() {
            Some(Ok(step)) => {
                names.extend(step.tool);
                rest = &rest[open + values.byte_offset()..];
            }
            _ => rest = &rest[open + 1..],
        }
    }
    names
}

/// Decode a DSML `function_calls` reply into the tool step of its first
/// invoke. Text before the block becomes the step's thought; later invokes are
/// kept by name only, to be reported back as not executed.
fn parse_dsml_step(content: &str) -> Option<Step> {
    let block = dsml::parse(content)?;
    let mut calls = block.calls.into_iter();
    let first = calls.next()?;
    let unexecuted: Vec<String> = calls.map(|call| call.name).collect();
    tracing::info!(
        tool = %first.name,
        unexecuted = unexecuted.len(),
        "decoded a DSML function-call reply as a tool step"
    );
    Some(Step {
        thought: (!block.preamble.is_empty()).then_some(block.preamble),
        tool: Some(first.name),
        args: Some(Value::Object(first.arguments)),
        final_answer: None,
        dsml: true,
        unexecuted,
    })
}

/// Recover the final answer from JSON-looking protocol output that is not valid
/// JSON, most commonly because a provider emitted literal newlines inside the
/// `"final"` string. This fallback intentionally only recovers final answers:
/// malformed tool calls are not executed.
fn parse_relaxed_final_step(content: &str) -> Option<Step> {
    let final_answer = extract_relaxed_string_field(content, "final")?;
    Some(Step {
        thought: extract_relaxed_string_field(content, "thought"),
        tool: None,
        args: None,
        final_answer: Some(final_answer),
        dsml: false,
        unexecuted: Vec::new(),
    })
}

/// Extract a quoted string field from a JSON-like object, accepting literal
/// newlines in the string value.
fn extract_relaxed_string_field(content: &str, field: &str) -> Option<String> {
    let key = format!("\"{field}\"");
    let key_pos = content.find(&key)?;
    let after_key = &content[key_pos + key.len()..];
    let colon = after_key.find(':')?;
    let after_colon = after_key[colon + 1..].trim_start();
    read_relaxed_quoted_string(after_colon)
}

/// The field names of a [`Step`] as the protocol spells them.
const STEP_FIELDS: [&str; 4] = ["thought", "tool", "args", "final"];

/// Read a JSON-style quoted string, with common escapes decoded and literal
/// newlines and unescaped inner quotes accepted. Returns `None` when `value`
/// does not start with a quote or the string never closes.
fn read_relaxed_quoted_string(value: &str) -> Option<String> {
    let body = value.strip_prefix('"')?;
    let end = relaxed_string_end(body)?;
    Some(decode_relaxed_escapes(&body[..end]))
}

/// Byte offset of the quote that closes a relaxed string.
///
/// A model that quotes a phrase without escaping it leaves quotes inside the
/// string, so the first unescaped quote is not necessarily the end. The string
/// ends at the first quote followed by another step field or by the end of the
/// reply; failing that, at the last quote followed by a closing brace, because
/// an answer can itself contain `"..."}` (a JSON example).
fn relaxed_string_end(body: &str) -> Option<usize> {
    let mut escaped = false;
    let mut last_before_brace = None;
    for (index, ch) in body.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '"' => {
                let rest = body[index + 1..].trim_start();
                if rest.is_empty() || starts_next_step_field(rest) {
                    return Some(index);
                }
                if rest.starts_with('}') {
                    last_before_brace = Some(index);
                }
            }
            _ => {}
        }
    }
    last_before_brace
}

/// Whether `rest` (the text after a quote) is `,"<step field>":`.
fn starts_next_step_field(rest: &str) -> bool {
    let Some(key) = rest
        .strip_prefix(',')
        .and_then(|after_comma| after_comma.trim_start().strip_prefix('"'))
    else {
        return false;
    };
    STEP_FIELDS.iter().any(|field| {
        key.strip_prefix(field)
            .and_then(|after_field| after_field.strip_prefix('"'))
            .is_some_and(|after_key| after_key.trim_start().starts_with(':'))
    })
}

/// Decode the common JSON escapes of a relaxed string body; an unknown escape
/// keeps its character.
fn decode_relaxed_escapes(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut escaped = false;
    for ch in body.chars() {
        if escaped {
            out.push(match ch {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                other => other,
            });
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    out
}

/// Truncate a string to `max` chars with an ellipsis, for event summaries.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod compaction_boundary_tests {
    use super::safe_compaction_tail_start;
    use hf_core::types::{Message, Role};

    fn a(text: &str) -> Message {
        Message::new(Role::Assistant, text.to_owned())
    }
    fn t(text: &str) -> Message {
        Message::new(Role::Tool, text.to_owned())
    }

    #[test]
    fn snaps_forward_past_a_mid_exchange_split_to_the_next_user_turn() {
        // Nominal split (len 8 - retain 3 = index 5) lands on a tool result mid
        // exchange; the boundary snaps forward to the user turn at index 6 so the
        // retained tail begins with a user message the assembler will keep.
        let msgs = vec![
            Message::system("s"),
            Message::user("q1"),
            a("a1"),
            t("r1"),
            a("a2"),
            t("r2"),
            Message::user("q2"),
            a("a3"),
        ];
        assert_eq!(safe_compaction_tail_start(&msgs, 3), Some(6));
    }

    #[test]
    fn keeps_the_nominal_split_when_it_already_lands_on_a_user_turn() {
        let msgs = vec![
            Message::system("s"),
            Message::user("q1"),
            a("a1"),
            Message::user("q2"),
            a("a2"),
        ];
        // len 5 - retain 2 = index 3, which is user("q2"): no snap needed.
        assert_eq!(safe_compaction_tail_start(&msgs, 2), Some(3));
    }

    #[test]
    fn is_none_when_no_user_turn_anchors_the_tail() {
        // The only user turn is before the nominal split, so the tail would be
        // all assistant/tool -- which the assembler strips. Signal "skip".
        let msgs = vec![Message::user("q"), a("a1"), t("r1"), a("a2"), t("r2")];
        assert_eq!(safe_compaction_tail_start(&msgs, 2), None);
    }
}

#[cfg(test)]
mod reminder_tests {
    use super::reminder_messages;
    use hf_core::types::Role;

    #[test]
    fn reminders_become_marked_user_turns() {
        let msgs = reminder_messages(vec!["run 42 finished".to_owned(), "corpus grew".to_owned()]);
        assert_eq!(msgs.len(), 2);
        for message in &msgs {
            assert_eq!(message.role, Role::User, "injected as a user turn");
            assert!(
                message.content.contains("[system-reminder]"),
                "clearly marked injected context: {}",
                message.content
            );
        }
        assert!(msgs[0].content.contains("run 42 finished"));
        assert!(msgs[1].content.contains("corpus grew"));
    }

    #[test]
    fn no_reminders_yields_no_messages() {
        assert!(reminder_messages(Vec::new()).is_empty());
    }
}

#[cfg(test)]
mod completion_tests {
    use super::{completion_reminder, MAX_COMPLETION_RECOVERIES};
    use crate::CompletionRequirement;

    fn req() -> CompletionRequirement {
        CompletionRequirement {
            tool: "harness".to_owned(),
            reminder: "call harness first".to_owned(),
        }
    }

    #[test]
    fn no_requirement_lets_the_turn_finish() {
        assert!(completion_reminder(None, false, 0).is_none());
    }

    #[test]
    fn a_called_requirement_lets_the_turn_finish() {
        assert!(completion_reminder(Some(&req()), true, 0).is_none());
    }

    #[test]
    fn an_uncalled_requirement_nudges_until_the_budget_is_spent() {
        let r = req();
        assert_eq!(
            completion_reminder(Some(&r), false, 0),
            Some("call harness first")
        );
        assert_eq!(
            completion_reminder(Some(&r), false, MAX_COMPLETION_RECOVERIES - 1),
            Some("call harness first")
        );
        assert!(
            completion_reminder(Some(&r), false, MAX_COMPLETION_RECOVERIES).is_none(),
            "budget spent -> accept the answer"
        );
    }
}

#[cfg(test)]
mod spill_tests {
    use super::{bound_fresh_result, FILE_READ_TOOL};
    use hf_spill::SpillStore;

    fn oversized() -> String {
        // Comfortably past the fresh-result cap, with a marker at each end so a
        // preview can be told apart from a truncation.
        format!(
            "HEAD{}TAIL",
            "a".repeat(hf_context::MAX_FRESH_TOOL_RESULT_CHARS * 2)
        )
    }

    fn store(dir: &std::path::Path) -> SpillStore {
        SpillStore::new(dir.join("spill")).expect("store")
    }

    #[test]
    fn a_result_within_the_cap_is_passed_through_untouched() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let result = "small enough".to_owned();
        assert_eq!(
            bound_fresh_result("Grep", result.clone(), Some(&store), "agent"),
            result
        );
    }

    #[test]
    fn an_oversized_result_is_replaced_by_a_preview_naming_its_locator() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let bounded = bound_fresh_result("Grep", oversized(), Some(&store), "agent");

        assert!(bounded.len() <= hf_context::MAX_FRESH_TOOL_RESULT_CHARS);
        assert!(bounded.starts_with("HEAD"), "preview lost its head");
        assert!(
            bounded.trim_end().ends_with("TAIL"),
            "preview lost its tail"
        );
        assert!(
            bounded.contains("spill"),
            "the replacement must say where the full output went: {bounded}"
        );
    }

    #[test]
    fn the_full_result_survives_at_the_locator() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let original = oversized();
        let bounded = bound_fresh_result("Grep", original.clone(), Some(&store), "agent");

        // Recover the path from the notice and confirm nothing was lost.
        let start = bounded.find("at ").expect("notice names a path") + 3;
        let path = bounded[start..]
            .split(" ...")
            .next()
            .expect("path is delimited");
        assert_eq!(std::fs::read_to_string(path.trim()).unwrap(), original);
    }

    #[test]
    fn the_read_tool_is_never_spilled() {
        // Spilling FileRead's output would let the model read the spill file and
        // spill that in turn: a read -> spill -> read loop.
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        let bounded = bound_fresh_result(FILE_READ_TOOL, oversized(), Some(&store), "agent");

        assert!(
            !bounded.contains("spill"),
            "FileRead output must not be spilled"
        );
        assert!(bounded.len() <= oversized().len(), "still capped");
    }

    #[test]
    fn a_spill_failure_keeps_the_capped_result_rather_than_failing_worse() {
        let dir = tempfile::tempdir().unwrap();
        let store = store(dir.path());
        // Replace the store root with a file so no session directory can be
        // created under it; save_text now fails for every call.
        std::fs::remove_dir_all(dir.path().join("spill")).unwrap();
        std::fs::write(dir.path().join("spill"), b"not a directory").unwrap();

        let bounded = bound_fresh_result("Grep", oversized(), Some(&store), "agent");

        assert!(
            !bounded.is_empty(),
            "a save failure must not lose the result"
        );
        assert!(bounded.len() <= oversized().len());
        assert!(bounded.contains("omitted") || bounded.contains("trimmed"));
    }

    #[test]
    fn without_a_store_the_previous_capping_behaviour_is_unchanged() {
        let bounded = bound_fresh_result("Grep", oversized(), None, "agent");
        assert_eq!(
            bounded,
            hf_context::cap_fresh_tool_result(&oversized()).unwrap()
        );
    }
}

#[cfg(test)]
mod parse_step_tests {
    use super::parse_step;

    #[test]
    fn a_brace_in_the_prose_before_the_step_does_not_hide_the_step() {
        let reply = r#"I will call the map helper `fn main() { ... }` first.
{"thought": "look around", "tool": "FileRead", "args": {"path": "src/lib.rs"}}"#;

        let step = parse_step(reply).expect("the step after the prose brace is found");

        assert_eq!(step.tool.as_deref(), Some("FileRead"));
    }

    #[test]
    fn a_non_step_object_before_the_step_does_not_hide_the_step() {
        let reply = r#"Config is {"depth": 3}. {"final": "done"}"#;

        let step = parse_step(reply).expect("the final step after the other object is found");

        assert_eq!(step.final_answer.as_deref(), Some("done"));
    }

    #[test]
    fn a_reply_without_any_step_still_parses_to_none() {
        assert!(parse_step(r#"just {"depth": 3} and prose"#).is_none());
    }
}
