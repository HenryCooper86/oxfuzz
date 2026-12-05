//! `ScheduleStore`: in-memory schedule registry with CRUD operations.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::config::{ConcurrencyPolicy, MissedPolicy};

/// Trigger configuration variant.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TriggerConfig {
    /// Cron expression trigger.
    Cron {
        expression: String,
        #[serde(default = "default_tz")]
        timezone: String,
    },
    /// Fixed interval trigger.
    Interval {
        #[serde(deserialize_with = "crate::interval::deserialize_interval_secs")]
        interval_secs: u64,
    },
    /// Event-driven trigger.
    Event {
        event_type: String,
        #[serde(default)]
        debounce_secs: u64,
        /// Optional glob filter on a payload field; absent in schedules
        /// persisted before filters existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        filter: Option<crate::event::EventFilter>,
    },
    /// One-time execution at a specific time.
    OneTime { at: DateTime<Utc> },
}

fn default_tz() -> String {
    "UTC".into()
}

/// Per-schedule execution policies.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SchedulePolicies {
    /// How to handle missed fires (e.g., during downtime).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub missed_policy: Option<MissedPolicy>,
    /// Behaviour when a trigger fires while the previous execution is still running.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrency_policy: Option<ConcurrencyPolicy>,
    /// Maximum number of executions allowed per hour (0 = unlimited).
    #[serde(default)]
    pub max_executions_per_hour: u32,
}

impl SchedulePolicies {
    /// Fill absent per-schedule policies from scheduler-wide defaults.
    pub fn resolve_defaults(
        &mut self,
        missed_policy: MissedPolicy,
        concurrency_policy: ConcurrencyPolicy,
    ) {
        self.missed_policy.get_or_insert(missed_policy);
        self.concurrency_policy.get_or_insert(concurrency_policy);
    }

    /// Effective missed-fire policy after scheduler registration.
    #[must_use]
    pub fn effective_missed_policy(&self) -> MissedPolicy {
        self.missed_policy.unwrap_or_default()
    }

    /// Effective same-schedule concurrency policy after scheduler registration.
    #[must_use]
    pub fn effective_concurrency_policy(&self) -> ConcurrencyPolicy {
        self.concurrency_policy.unwrap_or_default()
    }
}

/// A schedule definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Schedule {
    /// Unique identifier.
    pub id: String,
    /// Human-readable name.
    pub name: String,
    /// Whether the schedule is active.
    pub enabled: bool,
    /// Trigger configuration.
    pub trigger: TriggerConfig,
    /// Workflow to execute.
    pub workflow_id: String,
    /// Parameter values for the workflow.
    pub parameter_values: serde_json::Value,
    /// Per-schedule execution policies.
    #[serde(default)]
    pub policies: SchedulePolicies,
    /// Human-readable description of the schedule's purpose.
    #[serde(default)]
    pub description: String,
    /// Arbitrary tags for filtering / grouping.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Creation timestamp.
    pub created_at: DateTime<Utc>,
    /// Last update timestamp.
    pub updated_at: DateTime<Utc>,
    /// Last fire timestamp.
    pub last_fire: Option<DateTime<Utc>>,
    /// A recovery batch has not yet been durably completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_pending: Option<crate::recovery::RecoveryCheckpoint>,
}

impl Schedule {
    /// Create a new schedule with sensible defaults.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        trigger: TriggerConfig,
        workflow_id: impl Into<String>,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: id.into(),
            name: name.into(),
            enabled: true,
            trigger,
            workflow_id: workflow_id.into(),
            parameter_values: serde_json::json!({}),
            policies: SchedulePolicies::default(),
            description: String::new(),
            tags: Vec::new(),
            created_at: now,
            updated_at: now,
            last_fire: None,
            recovery_pending: None,
        }
    }

    /// Builder: set parameter values.
    #[must_use]
    pub fn with_params(mut self, params: serde_json::Value) -> Self {
        self.parameter_values = params;
        self
    }

    /// Builder: set policies.
    #[must_use]
    pub fn with_policies(mut self, policies: SchedulePolicies) -> Self {
        self.policies = policies;
        self
    }

    /// Builder: set description.
    #[must_use]
    pub fn with_description(mut self, desc: impl Into<String>) -> Self {
        self.description = desc.into();
        self
    }

    /// Builder: set tags.
    #[must_use]
    pub fn with_tags(mut self, tags: Vec<String>) -> Self {
        self.tags = tags;
        self
    }
}

/// In-memory schedule store.
///
/// In production, `hf-service` persists the registered schedules as an
/// atomically rewritten JSON file (its internal `ScheduleFileStore`) and
/// reloads them into this store on startup; there is no SQLite-backed
/// schedule store.
pub struct ScheduleStore {
    schedules: Vec<Schedule>,
    /// Bumped when a schedule is registered, replaced, enabled, disabled or
    /// removed, so work held for a paused schedule can wait without polling.
    changes: tokio::sync::watch::Sender<u64>,
}

impl ScheduleStore {
    /// Create a new empty store.
    pub fn new() -> Self {
        Self {
            schedules: Vec::new(),
            changes: tokio::sync::watch::Sender::new(0),
        }
    }

    /// Subscribe to schedule registration, enablement and removal changes.
    ///
    /// Subscribe while holding the store, before reading the state to wait
    /// on: a change made after that read is then always observed.
    pub(crate) fn subscribe_changes(&self) -> tokio::sync::watch::Receiver<u64> {
        self.changes.subscribe()
    }

    fn notify_change(&self) {
        self.changes
            .send_modify(|version| *version = version.wrapping_add(1));
    }

    /// Register a schedule (inserts or replaces by ID).
    pub fn register(&mut self, schedule: Schedule) {
        self.schedules.retain(|s| s.id != schedule.id);
        self.schedules.push(schedule);
        self.notify_change();
    }

    /// Update an existing schedule. Returns `false` if not found.
    pub fn update(&mut self, schedule: Schedule) -> bool {
        if let Some(existing) = self.schedules.iter_mut().find(|s| s.id == schedule.id) {
            *existing = schedule;
            self.notify_change();
            true
        } else {
            false
        }
    }

    /// Get a schedule by ID.
    pub fn get(&self, id: &str) -> Option<&Schedule> {
        self.schedules.iter().find(|s| s.id == id)
    }

    /// List all schedules.
    pub fn list(&self) -> &[Schedule] {
        &self.schedules
    }

    /// List enabled schedules.
    pub fn list_enabled(&self) -> Vec<&Schedule> {
        self.schedules.iter().filter(|s| s.enabled).collect()
    }

    /// Filter schedules by tag.
    pub fn list_by_tag(&self, tag: &str) -> Vec<&Schedule> {
        self.schedules
            .iter()
            .filter(|s| s.tags.iter().any(|t| t == tag))
            .collect()
    }

    /// Enable or disable a schedule.
    ///
    /// Re-enabling never replays the disabled period: a cron cursor moves to
    /// activation time, and an interval cursor that missed occurrences moves
    /// to the latest of them, keeping its grid. An interval that never fired
    /// keeps its immediate first fire.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        if let Some(s) = self.schedules.iter_mut().find(|s| s.id == id) {
            let now = Utc::now();
            if enabled && !s.enabled {
                match s.trigger {
                    TriggerConfig::Cron { .. } => s.last_fire = Some(now),
                    TriggerConfig::Interval { interval_secs } => {
                        if let Some(missed) = s.last_fire.and_then(|last| {
                            crate::interval::IntervalSchedule::new(interval_secs)
                                .latest_due(last, now)
                        }) {
                            s.last_fire = Some(missed);
                        }
                    }
                    TriggerConfig::Event { .. } | TriggerConfig::OneTime { .. } => {}
                }
            }
            s.enabled = enabled;
            s.updated_at = now;
            self.notify_change();
            true
        } else {
            false
        }
    }

    /// Remove a schedule.
    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.schedules.len();
        self.schedules.retain(|s| s.id != id);
        let removed = self.schedules.len() < before;
        if removed {
            self.notify_change();
        }
        removed
    }

    /// Wait until schedule `id` is enabled. Returns `false` once it is removed.
    pub(crate) async fn wait_until_enabled(store: &tokio::sync::Mutex<Self>, id: &str) -> bool {
        loop {
            let mut changes = {
                let store = store.lock().await;
                match store.get(id).map(|schedule| schedule.enabled) {
                    Some(true) => return true,
                    None => return false,
                    Some(false) => store.subscribe_changes(),
                }
            };
            if changes.changed().await.is_err() {
                // The sender lives in the store borrowed above, so it cannot
                // close while this waits; treating closure as removal fails
                // closed rather than spinning.
                return false;
            }
        }
    }

    /// Update last fire time.
    pub fn update_last_fire(&mut self, id: &str, time: DateTime<Utc>) {
        if let Some(s) = self.schedules.iter_mut().find(|s| s.id == id) {
            if s.last_fire.is_none_or(|current| time > current) {
                s.last_fire = Some(time);
            }
        }
    }

    /// Count schedules.
    pub fn len(&self) -> usize {
        self.schedules.len()
    }

    /// Whether the store is empty.
    pub fn is_empty(&self) -> bool {
        self.schedules.is_empty()
    }
}

impl Default for ScheduleStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConcurrencyPolicy, MissedPolicy};

    fn make_schedule(id: &str) -> Schedule {
        Schedule::new(
            id,
            format!("Schedule {id}"),
            TriggerConfig::Interval {
                interval_secs: 3600,
            },
            "test-wf",
        )
        .with_tags(vec!["maintenance".into()])
    }

    #[test]
    fn reenabled_cron_starts_from_activation() {
        let mut store = ScheduleStore::new();
        let mut schedule = Schedule::new(
            "cron",
            "cron",
            TriggerConfig::Cron {
                expression: "* * * * *".into(),
                timezone: "UTC".into(),
            },
            "wf",
        );
        schedule.enabled = false;
        schedule.last_fire = Some(Utc::now() - chrono::Duration::days(1));
        store.register(schedule);
        let before = Utc::now();
        assert!(store.set_enabled("cron", true));
        let schedule = store.get("cron").unwrap();
        assert!(schedule.last_fire.unwrap() >= before);
        assert!(crate::trigger::evaluate_trigger(schedule, Utc::now()).is_none());
    }

    fn paused_interval(id: &str, last_fire: Option<DateTime<Utc>>) -> Schedule {
        let mut schedule =
            Schedule::new(id, id, TriggerConfig::Interval { interval_secs: 60 }, "wf");
        schedule.enabled = false;
        schedule.last_fire = last_fire;
        schedule
    }

    #[test]
    fn reenabled_interval_does_not_fire_a_missed_occurrence() {
        let mut store = ScheduleStore::new();
        let last_fire = Utc::now() - chrono::Duration::seconds(150);
        store.register(paused_interval("interval", Some(last_fire)));

        assert!(store.set_enabled("interval", true));

        let schedule = store.get("interval").unwrap();
        assert_eq!(
            schedule.last_fire,
            Some(last_fire + chrono::Duration::seconds(120)),
            "cursor moves to the latest missed occurrence on the interval grid"
        );
        assert!(crate::trigger::evaluate_trigger(schedule, Utc::now()).is_none());
    }

    #[test]
    fn reenabled_interval_keeps_a_cursor_that_missed_nothing() {
        let mut store = ScheduleStore::new();
        let last_fire = Utc::now() - chrono::Duration::seconds(10);
        store.register(paused_interval("interval", Some(last_fire)));

        assert!(store.set_enabled("interval", true));

        assert_eq!(store.get("interval").unwrap().last_fire, Some(last_fire));
    }

    #[test]
    fn reenabled_interval_that_never_fired_keeps_its_immediate_first_fire() {
        let mut store = ScheduleStore::new();
        store.register(paused_interval("interval", None));

        assert!(store.set_enabled("interval", true));

        let schedule = store.get("interval").unwrap();
        assert!(crate::trigger::evaluate_trigger(schedule, Utc::now()).is_some());
    }

    #[test]
    fn persisted_intervals_reject_unrepresentable_values() {
        for seconds in [0, u64::MAX, i64::MAX as u64] {
            let value = serde_json::json!({"type":"interval", "interval_secs":seconds});
            assert!(serde_json::from_value::<TriggerConfig>(value).is_err());
        }
    }

    #[test]
    fn test_store_register_and_get() {
        let mut store = ScheduleStore::new();
        store.register(make_schedule("s1"));
        assert!(store.get("s1").is_some());
        assert_eq!(store.len(), 1);
    }

    #[test]
    fn test_store_list_enabled() {
        let mut store = ScheduleStore::new();
        store.register(make_schedule("s1"));
        let mut s2 = make_schedule("s2");
        s2.enabled = false;
        store.register(s2);
        store.register(make_schedule("s3"));
        assert_eq!(store.list_enabled().len(), 2);
    }

    #[test]
    fn test_store_remove() {
        let mut store = ScheduleStore::new();
        store.register(make_schedule("s1"));
        assert!(store.remove("s1"));
        assert!(store.is_empty());
    }

    #[test]
    fn test_store_enable_disable() {
        let mut store = ScheduleStore::new();
        store.register(make_schedule("s1"));
        store.set_enabled("s1", false);
        assert!(!store.get("s1").unwrap().enabled);
    }

    #[test]
    fn test_trigger_config_serialization() {
        let cron = TriggerConfig::Cron {
            expression: "0 2 * * *".into(),
            timezone: "UTC".into(),
        };
        let json = serde_json::to_string(&cron).unwrap();
        let deserialized: TriggerConfig = serde_json::from_str(&json).unwrap();
        assert!(matches!(deserialized, TriggerConfig::Cron { .. }));
    }

    #[test]
    fn event_trigger_with_filter_round_trips() {
        let trigger = TriggerConfig::Event {
            event_type: "crash.found".into(),
            debounce_secs: 5,
            filter: Some(crate::event::EventFilter {
                field: "payload.target".into(),
                pattern: "parse_*".into(),
            }),
        };
        let json = serde_json::to_string(&trigger).unwrap();
        let deserialized: TriggerConfig = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            deserialized,
            TriggerConfig::Event {
                debounce_secs: 5,
                filter: Some(_),
                ..
            }
        ));
    }

    #[test]
    fn event_trigger_persisted_before_filters_still_loads() {
        // Schedules written before payload filters existed carry no `filter` key.
        let legacy = serde_json::json!({
            "type": "event",
            "event_type": "crash.found",
            "debounce_secs": 2,
        });
        let deserialized: TriggerConfig = serde_json::from_value(legacy).unwrap();
        assert!(matches!(
            deserialized,
            TriggerConfig::Event {
                event_type,
                debounce_secs: 2,
                filter: None,
            } if event_type == "crash.found"
        ));
    }

    #[test]
    fn test_schedule_with_policies() {
        let schedule = Schedule::new(
            "s1",
            "Test",
            TriggerConfig::Interval { interval_secs: 60 },
            "wf",
        )
        .with_policies(SchedulePolicies {
            missed_policy: Some(MissedPolicy::CatchUp),
            concurrency_policy: Some(ConcurrencyPolicy::Queue),
            max_executions_per_hour: 5,
        })
        .with_description("A test schedule")
        .with_tags(vec!["test".into(), "daily".into()]);

        assert_eq!(schedule.policies.missed_policy, Some(MissedPolicy::CatchUp));
        assert_eq!(
            schedule.policies.concurrency_policy,
            Some(ConcurrencyPolicy::Queue)
        );
        assert_eq!(schedule.policies.max_executions_per_hour, 5);
        assert_eq!(schedule.description, "A test schedule");
        assert_eq!(schedule.tags.len(), 2);
    }

    #[test]
    fn test_store_update() {
        let mut store = ScheduleStore::new();
        store.register(make_schedule("s1"));
        let mut updated = store.get("s1").unwrap().clone();
        updated.name = "Updated Name".into();
        assert!(store.update(updated));
        assert_eq!(store.get("s1").unwrap().name, "Updated Name");
    }

    #[test]
    fn test_store_list_by_tag() {
        let mut store = ScheduleStore::new();
        store.register(make_schedule("s1")); // has "maintenance" tag
        store.register(Schedule::new(
            "s2",
            "No tag",
            TriggerConfig::Interval { interval_secs: 60 },
            "wf",
        ));
        assert_eq!(store.list_by_tag("maintenance").len(), 1);
        assert_eq!(store.list_by_tag("nonexistent").len(), 0);
    }
}
