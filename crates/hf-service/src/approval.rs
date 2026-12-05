//! Interactive human-in-the-loop approval, shared by every presentation layer
//! that asks a person rather than a terminal or an environment flag.
//!
//! The gate registers each request in [`PendingApprovals`], announces it
//! through an [`ApprovalNotifier`] (a Tauri event in the desktop shell, an SSE
//! event in the web server), and waits for [`PendingApprovals::resolve`] or the
//! timeout. A prompt the notifier reports as reaching no client is denied at
//! once, so a headless caller is not held for the whole timeout by a question
//! nobody can see. Whatever ends the wait -- an answer, the timeout, an
//! undelivered prompt, or the waiting future being dropped because its chat
//! turn was cancelled -- removes the request and announces it closed, so no
//! prompt outlives the request it shows.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hf_guardrails::{Action, ApprovalGate};
use serde::Serialize;
use tokio::sync::oneshot;
use uuid::Uuid;

/// Event that announces a new approval request.
pub const PERMISSION_REQUEST_EVENT: &str = "chat:permission_request";

/// Event that announces an approval request is no longer pending.
pub const PERMISSION_CLOSED_EVENT: &str = "chat:permission_closed";

/// How long a request waits for an answer before it is denied, so an
/// unattended prompt cannot hold a chat turn open indefinitely.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_mins(5);

/// The body of [`PERMISSION_REQUEST_EVENT`]: the action (its label includes the
/// arguments), the reason, the risk tier, and the seconds until auto-denial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PermissionRequest {
    pub id: String,
    pub action: String,
    pub reason: String,
    pub risk: String,
    pub timeout_secs: u64,
}

impl PermissionRequest {
    /// Describe one request for a prompt.
    #[must_use]
    pub fn new(id: Uuid, action: &Action, reason: &str, timeout: Duration) -> Self {
        Self {
            id: id.to_string(),
            action: action.label(),
            reason: reason.to_owned(),
            risk: action.risk().as_str().to_owned(),
            timeout_secs: timeout.as_secs(),
        }
    }
}

/// The body of [`PERMISSION_CLOSED_EVENT`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PermissionClosed {
    pub id: String,
}

/// Whether an approval prompt reached a client that can answer it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delivery {
    /// The prompt reached at least one live client.
    Delivered,
    /// The prompt reached no client. The text says why and what the operator
    /// can do about it; the gate logs it and denies the request at once.
    Undelivered(String),
}

/// Delivers approval prompts to the person who answers them.
pub trait ApprovalNotifier: Send + Sync {
    /// A request is waiting for an answer. Report whether the prompt reached a
    /// client: an undelivered prompt is denied immediately rather than left
    /// to wait for a deadline nobody can beat.
    fn requested(&self, request: &PermissionRequest) -> Delivery;

    /// A request was answered, timed out, or was withdrawn.
    fn closed(&self, closed: &PermissionClosed);
}

/// One request waiting for an answer: where the answer goes, and the prompt
/// that announced it, kept so a client that missed the announcement can show it.
struct Waiting {
    answer: oneshot::Sender<bool>,
    request: PermissionRequest,
    registered: Instant,
}

impl Waiting {
    /// The announced prompt with the seconds left before auto-denial.
    fn listed(&self) -> PermissionRequest {
        let left = Duration::from_secs(self.request.timeout_secs)
            .saturating_sub(self.registered.elapsed());
        PermissionRequest {
            timeout_secs: left.as_secs(),
            ..self.request.clone()
        }
    }
}

/// Registry of approval requests waiting for an answer.
#[derive(Default)]
pub struct PendingApprovals {
    inner: std::sync::Mutex<HashMap<Uuid, Waiting>>,
}

impl PendingApprovals {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<Uuid, Waiting>> {
        // Entries are inserted and removed whole; a panic while the map was
        // held cannot leave a half-updated entry, so the poisoned guard is
        // still consistent.
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn register(&self, id: Uuid, request: PermissionRequest) -> oneshot::Receiver<bool> {
        self.register_at(id, request, Instant::now())
    }

    fn register_at(
        &self,
        id: Uuid,
        request: PermissionRequest,
        registered: Instant,
    ) -> oneshot::Receiver<bool> {
        let (answer, receiver) = oneshot::channel();
        self.entries().insert(
            id,
            Waiting {
                answer,
                request,
                registered,
            },
        );
        receiver
    }

    fn withdraw(&self, id: Uuid) {
        self.entries().remove(&id);
    }

    /// Answer a pending request. Returns `false` when no request with `id` is
    /// waiting (already answered, timed out, or withdrawn).
    pub fn resolve(&self, id: Uuid, approved: bool) -> bool {
        let Some(waiting) = self.entries().remove(&id) else {
            return false;
        };
        // A send fails only when the waiter was dropped between the removal
        // above and this send; the request is then already withdrawn.
        waiting.answer.send(approved).is_ok()
    }

    /// The requests still waiting, oldest first, each as its prompt announced
    /// it but with the seconds left before auto-denial. Reading the list
    /// answers nothing.
    #[must_use]
    pub fn pending(&self) -> Vec<PermissionRequest> {
        let entries = self.entries();
        let mut waiting: Vec<&Waiting> = entries.values().collect();
        waiting.sort_by_key(|waiting| waiting.registered);
        waiting.into_iter().map(Waiting::listed).collect()
    }

    /// Number of requests currently waiting.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.entries().len()
    }
}

/// An [`ApprovalGate`] that asks a person through an [`ApprovalNotifier`].
pub struct InteractiveApprovalGate {
    pending: Arc<PendingApprovals>,
    notifier: Arc<dyn ApprovalNotifier>,
    timeout: Duration,
}

impl InteractiveApprovalGate {
    /// A gate that waits [`APPROVAL_TIMEOUT`] for each answer.
    #[must_use]
    pub fn new(pending: Arc<PendingApprovals>, notifier: Arc<dyn ApprovalNotifier>) -> Self {
        Self {
            pending,
            notifier,
            timeout: APPROVAL_TIMEOUT,
        }
    }

    /// Wait `timeout` instead of [`APPROVAL_TIMEOUT`].
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Withdraws a request and announces it closed however its wait ends,
/// including the waiting future being dropped.
struct OpenRequest<'a> {
    gate: &'a InteractiveApprovalGate,
    id: Uuid,
}

impl Drop for OpenRequest<'_> {
    fn drop(&mut self) {
        self.gate.pending.withdraw(self.id);
        self.gate.notifier.closed(&PermissionClosed {
            id: self.id.to_string(),
        });
    }
}

#[async_trait::async_trait]
impl ApprovalGate for InteractiveApprovalGate {
    async fn request_approval(&self, action: &Action, reason: &str) -> bool {
        let id = Uuid::new_v4();
        let request = PermissionRequest::new(id, action, reason, self.timeout);
        let receiver = self.pending.register(id, request.clone());
        let _open = OpenRequest { gate: self, id };
        let delivery = self.notifier.requested(&request);
        if let Delivery::Undelivered(why) = delivery {
            tracing::warn!(
                action = %action.label(),
                reason,
                %why,
                "guardrail denied: the approval prompt reached no client"
            );
            return false;
        }
        // A timeout, or a sender dropped without an answer, denies.
        matches!(
            tokio::time::timeout(self.timeout, receiver).await,
            Ok(Ok(true))
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Recorder {
        requested: std::sync::Mutex<Vec<PermissionRequest>>,
        closed: std::sync::Mutex<Vec<String>>,
        /// When set, every prompt is reported as reaching no client.
        undelivered: Option<String>,
    }

    impl ApprovalNotifier for Recorder {
        fn requested(&self, request: &PermissionRequest) -> Delivery {
            self.requested.lock().unwrap().push(request.clone());
            self.undelivered
                .clone()
                .map_or(Delivery::Delivered, Delivery::Undelivered)
        }

        fn closed(&self, closed: &PermissionClosed) {
            self.closed.lock().unwrap().push(closed.id.clone());
        }
    }

    fn gate(
        timeout: Duration,
    ) -> (
        Arc<InteractiveApprovalGate>,
        Arc<PendingApprovals>,
        Arc<Recorder>,
    ) {
        let pending = Arc::new(PendingApprovals::default());
        let recorder = Arc::new(Recorder::default());
        let gate = InteractiveApprovalGate::new(Arc::clone(&pending), recorder.clone())
            .with_timeout(timeout);
        (Arc::new(gate), pending, recorder)
    }

    fn action() -> Action {
        Action::ShellExec {
            command: "make fuzz".to_owned(),
        }
    }

    async fn first_request(recorder: &Recorder) -> Uuid {
        for _ in 0..200 {
            if let Some(request) = recorder.requested.lock().unwrap().first() {
                return Uuid::parse_str(&request.id).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("no approval request was announced");
    }

    #[test]
    fn a_request_carries_the_risk_tier_and_the_auto_deny_deadline() {
        let request = PermissionRequest::new(
            Uuid::nil(),
            &action(),
            "agent wants to build",
            Duration::from_mins(5),
        );
        let payload = serde_json::to_value(&request).unwrap();

        assert_eq!(payload["id"], Uuid::nil().to_string());
        assert_eq!(payload["action"], "shell: make fuzz");
        assert_eq!(payload["reason"], "agent wants to build");
        assert_eq!(payload["risk"], "critical");
        assert_eq!(payload["timeout_secs"], 300);
    }

    #[tokio::test]
    async fn an_answer_reaches_the_waiting_gate_and_closes_the_prompt() {
        let (gate, pending, recorder) = gate(Duration::from_secs(10));
        let waiting = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.request_approval(&action(), "why").await })
        };
        let id = first_request(&recorder).await;

        assert!(pending.resolve(id, true));
        assert!(waiting.await.unwrap());
        assert_eq!(pending.pending_count(), 0);
        assert_eq!(*recorder.closed.lock().unwrap(), vec![id.to_string()]);
        assert!(!pending.resolve(id, true), "an answered request is gone");
    }

    #[tokio::test]
    async fn a_waiting_request_is_listed_as_announced_until_it_is_answered() {
        let (gate, pending, recorder) = gate(Duration::from_secs(10));
        assert!(pending.pending().is_empty());
        let waiting = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.request_approval(&action(), "why").await })
        };
        let id = first_request(&recorder).await;
        let announced = recorder.requested.lock().unwrap()[0].clone();

        let listed = pending.pending();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].timeout_secs <= announced.timeout_secs);
        assert_eq!(
            listed[0],
            PermissionRequest {
                timeout_secs: listed[0].timeout_secs,
                ..announced
            }
        );

        assert!(pending.resolve(id, false));
        assert!(!waiting.await.unwrap());
        assert!(pending.pending().is_empty(), "an answered request is gone");
    }

    #[tokio::test]
    async fn a_request_that_timed_out_is_no_longer_listed() {
        let (gate, pending, recorder) = gate(Duration::from_millis(200));
        let waiting = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.request_approval(&action(), "why").await })
        };
        first_request(&recorder).await;
        assert_eq!(pending.pending().len(), 1);

        assert!(!waiting.await.unwrap());
        assert!(pending.pending().is_empty());
    }

    #[test]
    fn a_listed_request_reports_the_seconds_left_before_auto_denial() {
        let pending = PendingApprovals::default();
        let id = Uuid::new_v4();
        let request = PermissionRequest::new(id, &action(), "why", Duration::from_secs(30));
        let _receiver = pending.register_at(
            id,
            request,
            Instant::now()
                .checked_sub(Duration::from_secs(12))
                .expect("the clock is past its first 12 seconds"),
        );

        // Rounded down: a prompt never shows more time than the gate allows.
        assert_eq!(pending.pending()[0].timeout_secs, 17);
    }

    #[tokio::test]
    async fn an_unanswered_request_is_denied_at_its_deadline_and_closed() {
        let (gate, pending, recorder) = gate(Duration::from_millis(20));

        assert!(!gate.request_approval(&action(), "why").await);
        assert_eq!(pending.pending_count(), 0);
        assert_eq!(recorder.closed.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_dropped_wait_withdraws_the_request_and_closes_the_prompt() {
        let (gate, pending, recorder) = gate(Duration::from_secs(10));
        let waiting = {
            let gate = Arc::clone(&gate);
            tokio::spawn(async move { gate.request_approval(&action(), "why").await })
        };
        let id = first_request(&recorder).await;

        waiting.abort();
        assert!(waiting.await.unwrap_err().is_cancelled());
        assert_eq!(pending.pending_count(), 0);
        assert_eq!(*recorder.closed.lock().unwrap(), vec![id.to_string()]);
        assert!(!pending.resolve(id, true));
    }

    #[tokio::test]
    async fn an_undelivered_prompt_is_denied_at_once_and_closed() {
        let pending = Arc::new(PendingApprovals::default());
        let recorder = Arc::new(Recorder {
            undelivered: Some("no approval client is connected".to_owned()),
            ..Recorder::default()
        });
        // A deadline far beyond the bound below proves the gate does not wait.
        let gate = InteractiveApprovalGate::new(Arc::clone(&pending), recorder.clone())
            .with_timeout(Duration::from_mins(1));

        let decision = tokio::time::timeout(
            Duration::from_secs(5),
            gate.request_approval(&action(), "why"),
        )
        .await
        .expect("an undelivered prompt must not wait for its deadline");

        assert!(!decision, "a prompt nobody can see is denied");
        assert_eq!(recorder.requested.lock().unwrap().len(), 1);
        assert_eq!(pending.pending_count(), 0);
        assert_eq!(recorder.closed.lock().unwrap().len(), 1);
    }

    #[test]
    fn resolving_an_unknown_request_reports_that_nothing_was_waiting() {
        assert!(!PendingApprovals::default().resolve(Uuid::new_v4(), true));
    }
}
