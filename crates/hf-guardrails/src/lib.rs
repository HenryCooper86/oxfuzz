//! hf-guardrails: the safety layer that gates privileged actions.
//!
//! Fuzzing executes untrusted, possibly malformed code, so no single
//! abstraction may make the system unsafe (Engineering Protocol 2.5). Every build and
//! fuzzer invocation is assessed here before it runs (Engineering Protocol 2.12): an
//! [`Action`] is scored to a [`RiskTier`], a [`GuardrailPolicy`] turns that into
//! a [`Decision`], and anything requiring human consent is routed to an
//! [`ApprovalGate`].

mod action;
mod hitl;
mod loop_guard;

use std::sync::Arc;

use thiserror::Error;

pub use action::{Action, RiskTier};
pub use hitl::{ApprovalGate, AutoApprove, DenyAll, EnvApprovalGate};
pub use loop_guard::{LoopDetection, LoopGuard, LoopGuardConfig, LoopPattern, StepRecord};

/// The outcome of evaluating an action against a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Allowed without human consent.
    Allow,
    /// Allowed only if a human approves; carries the tier and a reason.
    RequireApproval {
        /// The assessed risk tier.
        tier: RiskTier,
        /// Why approval is needed.
        reason: String,
    },
    /// Denied outright by policy, regardless of any approval.
    Deny {
        /// Why the action is denied.
        reason: String,
    },
}

/// A policy mapping risk tiers to allow / approve / deny.
#[derive(Debug, Clone, Copy)]
pub struct GuardrailPolicy {
    /// Actions at or below this tier are allowed without approval.
    pub auto_allow_max: RiskTier,
    /// Actions at or above this tier are denied outright (never prompted).
    /// `None` means nothing is hard-denied.
    pub deny_at: Option<RiskTier>,
}

impl Default for GuardrailPolicy {
    /// Allow low/medium automatically; require approval for high; hard-deny
    /// arbitrary shell execution.
    fn default() -> Self {
        Self {
            auto_allow_max: RiskTier::Medium,
            deny_at: Some(RiskTier::Critical),
        }
    }
}

impl GuardrailPolicy {
    /// A policy that auto-allows everything (no approval, no denial). Use only
    /// in trusted contexts.
    #[must_use]
    pub fn permissive() -> Self {
        Self {
            auto_allow_max: RiskTier::Critical,
            deny_at: None,
        }
    }

    /// Evaluate an action.
    #[must_use]
    pub fn evaluate(&self, action: &Action) -> Decision {
        let tier = action.risk();
        if let Some(deny_at) = self.deny_at {
            if tier >= deny_at {
                return Decision::Deny {
                    reason: format!(
                        "{:?}-risk action '{}' is denied by policy",
                        tier,
                        action.label()
                    ),
                };
            }
        }
        if tier <= self.auto_allow_max {
            Decision::Allow
        } else {
            Decision::RequireApproval {
                tier,
                reason: format!(
                    "{:?}-risk action '{}' requires approval",
                    tier,
                    action.label()
                ),
            }
        }
    }
}

/// Raised when an action is not permitted.
#[derive(Debug, Error)]
pub enum GuardrailError {
    /// The action was denied by policy or by the approval gate.
    #[error("guardrail denied: {0}")]
    Denied(String),
}

impl From<GuardrailError> for hf_core::error::ClassifiedError {
    fn from(e: GuardrailError) -> Self {
        hf_core::error::ClassifiedError::Validation(e.to_string())
    }
}

/// The guardrail engine: a policy plus the approval gate used when the policy
/// requires human consent.
#[derive(Clone)]
pub struct Guardrails {
    policy: GuardrailPolicy,
    gate: Arc<dyn ApprovalGate>,
}

impl Guardrails {
    /// Construct guardrails from a policy and an approval gate.
    #[must_use]
    pub fn new(policy: GuardrailPolicy, gate: Arc<dyn ApprovalGate>) -> Self {
        Self { policy, gate }
    }

    /// Replace the approval gate while retaining the policy.
    ///
    /// Call on a clone to use a different approval source for one operation
    /// without changing the original guardrails.
    #[must_use]
    pub fn with_approval_gate(mut self, gate: Arc<dyn ApprovalGate>) -> Self {
        self.gate = gate;
        self
    }

    /// The approval gate consulted when the policy requires consent, so a
    /// caller can wrap it (for example to deny once an operation is cancelled)
    /// and reinstall it with [`Self::with_approval_gate`].
    #[must_use]
    pub fn approval_gate(&self) -> Arc<dyn ApprovalGate> {
        Arc::clone(&self.gate)
    }

    /// A permissive engine that auto-approves with audit logging. The default
    /// for trusted local/CLI use; the agent loop replaces the gate with an
    /// interactive one.
    #[must_use]
    pub fn permissive() -> Self {
        Self::new(GuardrailPolicy::permissive(), Arc::new(AutoApprove))
    }

    /// The default policy with an [`EnvApprovalGate`]: high-risk actions are
    /// allowed only when `HF_AUTO_APPROVE` is set, and shell execution is
    /// always denied.
    #[must_use]
    pub fn env_gated() -> Self {
        Self::new(GuardrailPolicy::default(), Arc::new(EnvApprovalGate))
    }

    /// Construct from the environment, consulting `gate` (instead of an
    /// [`EnvApprovalGate`]) when the default policy requires approval.
    /// `HF_GUARDRAILS=permissive` keeps its meaning here: auto-approve with an
    /// audit trail for trusted local loops, and `gate` is never consulted.
    /// Every other value (or none) selects the default policy with `gate`.
    ///
    /// This is how a presentation layer installs its own human-in-the-loop
    /// source (the CLI's terminal prompt, for example) without forking the
    /// environment contract.
    #[must_use]
    pub fn from_env_with_gate(gate: Arc<dyn ApprovalGate>) -> Self {
        match std::env::var("HF_GUARDRAILS").as_deref() {
            Ok("permissive") => Self::permissive(),
            _ => Self::new(GuardrailPolicy::default(), gate),
        }
    }

    /// Construct from the environment. The default is the safe env-gated policy:
    /// high-risk actions (harness run, fuzzer execution) require explicit
    /// consent via `HF_AUTO_APPROVE=1`. `HF_GUARDRAILS=permissive` opts out into
    /// auto-approve-with-audit for trusted local loops; `strict` is an alias for
    /// the default and remains accepted for compatibility.
    ///
    /// This is the safety boundary for untrusted execution (Engineering Protocol 2.5/2.12):
    /// `bootstrap()` constructs guardrails here, so a generated harness never
    /// runs on the host without an explicit opt-in.
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_env_with_gate(Arc::new(EnvApprovalGate))
    }

    /// The active policy.
    #[must_use]
    pub fn policy(&self) -> &GuardrailPolicy {
        &self.policy
    }

    /// Ask the approval gate to consent to `action`, returning whether it was
    /// approved. This is a TIGHTEN-only entry point: it always prompts and never
    /// consults the policy's auto-allow, so a caller can require consent for an
    /// action the policy would otherwise permit (e.g. a manual-autonomy agent
    /// gating every tool). It can only add a prompt; it never loosens anything.
    pub async fn require_approval(&self, action: &Action, reason: &str) -> bool {
        self.gate.request_approval(action, reason).await
    }

    /// Authorize an action, consulting the approval gate when required.
    ///
    /// # Errors
    /// Returns [`GuardrailError::Denied`] if policy denies the action or the
    /// approval gate declines it.
    pub async fn authorize(&self, action: Action) -> Result<(), GuardrailError> {
        match self.policy.evaluate(&action) {
            Decision::Deny { reason } => return Err(GuardrailError::Denied(reason)),
            Decision::RequireApproval { reason, .. } => {
                if !self.gate.request_approval(&action, &reason).await {
                    return Err(GuardrailError::Denied(format!(
                        "approval declined: {reason}"
                    )));
                }
            }
            Decision::Allow => {}
        }
        tracing::debug!(action = %action.label(), "guardrail allowed");
        Ok(())
    }
}

impl Default for Guardrails {
    /// The safe default: env-gated, matching [`Guardrails::from_env`]'s baseline.
    /// Critical actions (e.g. arbitrary shell execution) are denied and
    /// high-risk actions require explicit consent. A permissive engine must be
    /// requested explicitly via [`Guardrails::permissive`] so trust is never the
    /// silent default.
    fn default() -> Self {
        Self::env_gated()
    }
}
