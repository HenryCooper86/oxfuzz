//! LLM cost/trace recording, backed by `hf-diagnostics`.
//!
//! Every LLM call in the service (harness drafting, crash bug-report drafting,
//! chat) flows through [`LlmProviderBridge`](crate::container), the single
//! chokepoint that sees the model + token usage of each response. The bridge
//! reports each call here, where it is recorded as a diagnostics trace +
//! generation observation (with cost computed from the configured per-model
//! price). The GUI surfaces the aggregated cost for the recorder's session,
//! regardless of whether the backing store is ephemeral or persistent.

use std::collections::HashMap;
use std::sync::Arc;

use hf_core::types::TokenUsage;
use hf_diagnostics::types::{Observation, ObservationType, Trace};
use hf_diagnostics::{InMemoryTraceStore, TraceStore, TraceStoreError};
use serde::Serialize;
use uuid::Uuid;

/// A trace store the recorder writes to (in-memory or `SQLite`-backed).
pub type SharedTraceStore = Arc<dyn TraceStore>;

/// Max trace ids bound per `IN (...)` observation query, kept under the
/// conservative 999-variable `SQLite` limit so a heavy session's cost summary
/// does not fail the read.
const TRACE_ID_CHUNK: usize = 900;

/// How long a recorded LLM call is kept. A call is read back only for the
/// cost summary of the session that made it, so older rows are history; the
/// window leaves a quarter of it for inspecting the database by hand.
pub const TRACE_RETENTION_DAYS: i64 = 90;

/// Per-model cost/usage rollup.
#[derive(Debug, Clone, Serialize, Default)]
pub struct ModelCost {
    pub model: String,
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
}

/// Aggregated LLM cost/usage for the session.
#[derive(Debug, Clone, Serialize, Default)]
pub struct CostSummary {
    pub calls: u64,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: f64,
    pub by_model: Vec<ModelCost>,
}

/// Failures while reading diagnostics aggregates.
#[derive(Debug, thiserror::Error)]
pub enum DiagnosticsError {
    /// The backing trace store could not serve the summary query.
    #[error("diagnostics store query failed: {0}")]
    Store(#[from] TraceStoreError),
    /// The application store could not serve the system counters query.
    #[error("application store query failed: {0}")]
    ApplicationStore(#[from] hf_storage::StorageError),
}

/// Records LLM generations as diagnostics traces and aggregates their cost.
pub struct DiagnosticsRecorder {
    store: SharedTraceStore,
    /// `model -> (cost_per_1k_input, cost_per_1k_output)` from provider config.
    costs: HashMap<String, (f64, f64)>,
    session_id: Uuid,
}

impl DiagnosticsRecorder {
    /// Build a recorder backed by an ephemeral in-memory store (resets per run).
    #[must_use]
    pub fn new(costs: HashMap<String, (f64, f64)>) -> Self {
        Self::with_store(costs, Arc::new(InMemoryTraceStore::new()))
    }

    /// Build a recorder backed by a specific (e.g. `SQLite`) trace store.
    ///
    /// Traces persist across restarts, while [`Self::summary`] remains scoped
    /// to the fresh session identifier assigned to this recorder.
    #[must_use]
    pub fn with_store(costs: HashMap<String, (f64, f64)>, store: SharedTraceStore) -> Self {
        Self {
            store,
            costs,
            session_id: Uuid::new_v4(),
        }
    }

    /// Cost (USD) for a generation, from the configured per-1k-token price.
    fn cost_of(&self, model: &str, usage: &TokenUsage) -> f64 {
        let (per_in, per_out) = self.costs.get(model).copied().unwrap_or((0.0, 0.0));
        (f64::from(usage.input_tokens) / 1000.0)
            .mul_add(per_in, f64::from(usage.output_tokens) / 1000.0 * per_out)
    }

    /// Record one LLM generation. Best-effort: failures are logged, not returned.
    pub async fn record(&self, op: &str, model: &str, usage: &TokenUsage) {
        let cost = self.cost_of(model, usage);
        let mut trace = Trace::new(self.session_id, op);
        let trace_id = trace.id;
        let mut obs = Observation::new(trace_id, ObservationType::Generation, op);
        obs.model = Some(model.to_owned());
        obs.input_tokens = u64::from(usage.input_tokens);
        obs.output_tokens = u64::from(usage.output_tokens);
        obs.cost_usd = cost;
        obs.complete();
        // Fold the generation's usage into the trace so the persisted trace
        // row carries real token/cost/duration totals, not zeros.
        trace.record_usage(&obs);
        trace.complete();
        if let Err(e) = self.store.insert_trace(trace).await {
            tracing::warn!("diagnostics insert_trace failed: {e}");
            return;
        }
        if let Err(e) = self.store.insert_observation(obs).await {
            tracing::warn!("diagnostics insert_observation failed: {e}");
        }
    }

    /// Delete recorded calls older than `days`, returning how many went.
    ///
    /// Every model call writes a trace and an observation and nothing else
    /// removes them, so a store that is never pruned grows for as long as the
    /// installation is used.
    ///
    /// # Errors
    /// Returns [`DiagnosticsError::Store`] when the store cannot delete.
    pub async fn prune_older_than(&self, days: i64) -> Result<u64, DiagnosticsError> {
        let cutoff = chrono::Utc::now() - chrono::Duration::days(days);
        Ok(self.store.delete_before(cutoff).await?)
    }

    /// Aggregate cost/usage across every recorded generation this session.
    ///
    /// Store failures are returned so callers do not mistake an observability
    /// outage for a valid zero-cost session.
    pub async fn summary(&self) -> Result<CostSummary, DiagnosticsError> {
        let traces = self
            .store
            .list_traces_by_session(&self.session_id.to_string(), 100_000)
            .await?;
        let trace_ids = traces.iter().map(|trace| trace.id).collect::<Vec<_>>();
        // `get_observations_by_trace_ids` binds one SQL variable per id; a heavy
        // session can exceed SQLite's variable limit (999 on older builds), so
        // fetch in bounded batches and merge rather than failing the read for the
        // most cost-relevant sessions.
        let mut observations = Vec::new();
        for batch in trace_ids.chunks(TRACE_ID_CHUNK) {
            observations.extend(self.store.get_observations_by_trace_ids(batch).await?);
        }
        let mut total = CostSummary::default();
        let mut by_model: HashMap<String, ModelCost> = HashMap::new();
        for obs in observations
            .into_iter()
            .filter(|obs| obs.obs_type == ObservationType::Generation)
        {
            total.calls += 1;
            total.input_tokens += obs.input_tokens;
            total.output_tokens += obs.output_tokens;
            total.cost_usd += obs.cost_usd;
            let model = obs.model.unwrap_or_else(|| "unknown".to_owned());
            let entry = by_model.entry(model.clone()).or_insert(ModelCost {
                model,
                ..ModelCost::default()
            });
            entry.calls += 1;
            entry.input_tokens += obs.input_tokens;
            entry.output_tokens += obs.output_tokens;
            entry.cost_usd += obs.cost_usd;
        }
        total.by_model = by_model.into_values().collect();
        total.by_model.sort_by(|a, b| {
            b.cost_usd
                .total_cmp(&a.cost_usd)
                .then(b.calls.cmp(&a.calls))
        });
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usage(i: u32, o: u32) -> TokenUsage {
        TokenUsage {
            input_tokens: i,
            output_tokens: o,
            ..TokenUsage::default()
        }
    }

    #[tokio::test]
    async fn records_and_aggregates_cost() {
        let mut costs = HashMap::new();
        costs.insert("gpt".to_owned(), (1.0, 2.0)); // $1/1k in, $2/1k out
        let rec = DiagnosticsRecorder::new(costs);

        rec.record("harness_draft", "gpt", &usage(1000, 500)).await;
        rec.record("triage", "gpt", &usage(2000, 1000)).await;
        rec.record("chat", "free-model", &usage(500, 500)).await;

        let s = rec.summary().await.expect("summary");
        assert_eq!(s.calls, 3);
        assert_eq!(s.input_tokens, 3500);
        assert_eq!(s.output_tokens, 2000);
        // gpt call1 = 1.0 in + 1.0 out = 2.0; call2 = 2.0 + 2.0 = 4.0; total 6.0.
        // free-model has no price -> 0.
        assert!((s.cost_usd - 6.0).abs() < 1e-9, "cost was {}", s.cost_usd);
        assert_eq!(s.by_model.len(), 2);
        assert_eq!(s.by_model[0].model, "gpt"); // sorted by cost desc
    }

    #[tokio::test]
    async fn recorded_trace_carries_usage_totals() {
        let store = Arc::new(InMemoryTraceStore::new());
        let mut costs = HashMap::new();
        costs.insert("gpt".to_owned(), (1.0, 2.0)); // $1/1k in, $2/1k out
        let rec = DiagnosticsRecorder::with_store(costs, store.clone());

        rec.record("harness_draft", "gpt", &usage(1000, 500)).await;

        let traces = store.list_traces(None, None, 10).await.expect("list");
        assert_eq!(traces.len(), 1);
        let trace = &traces[0];
        // The persisted trace row must carry the generation's totals, not 0.
        assert_eq!(trace.total_input_tokens, 1000);
        assert_eq!(trace.total_output_tokens, 500);
        assert!(
            (trace.total_cost_usd - 2.0).abs() < 1e-9,
            "cost was {}",
            trace.total_cost_usd
        );
        // LLM wait time is folded in from the generation observation and can
        // never exceed the trace's total wall-clock duration.
        assert!(trace.llm_duration_ms <= trace.total_duration_ms.unwrap());
    }

    #[tokio::test]
    async fn pruning_removes_only_calls_older_than_the_window() {
        let store = Arc::new(InMemoryTraceStore::new());
        let rec = DiagnosticsRecorder::with_store(HashMap::new(), store.clone());
        let mut old = Trace::new(Uuid::new_v4(), "chat");
        old.started_at = chrono::Utc::now() - chrono::Duration::days(TRACE_RETENTION_DAYS + 1);
        let mut recent = Trace::new(Uuid::new_v4(), "chat");
        recent.started_at = chrono::Utc::now() - chrono::Duration::days(TRACE_RETENTION_DAYS - 1);
        let recent_id = recent.id;
        store.insert_trace(old).await.expect("insert old");
        store.insert_trace(recent).await.expect("insert recent");
        rec.record("triage", "gpt", &usage(10, 10)).await;

        let removed = rec
            .prune_older_than(TRACE_RETENTION_DAYS)
            .await
            .expect("prune");

        assert_eq!(removed, 1);
        let kept = store.list_traces(None, None, 10).await.expect("list");
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().any(|trace| trace.id == recent_id));
        assert_eq!(rec.summary().await.expect("summary").calls, 1);
    }

    #[tokio::test]
    async fn empty_summary_is_zero() {
        let rec = DiagnosticsRecorder::new(HashMap::new());
        let s = rec.summary().await.expect("summary");
        assert_eq!(s.calls, 0);
        assert!(s.by_model.is_empty());
    }
}
