//! Trigger engine: evaluates all trigger types and produces fire events.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::cron::CronSchedule;
use crate::interval::IntervalSchedule;
use crate::onetime::OneTimeSchedule;
use crate::store::{Schedule, TriggerConfig};

/// A fired trigger event, produced when a trigger condition is met.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FiredTrigger {
    /// Number of scheduled event links preceding this dispatch.
    #[serde(default)]
    pub cascade_depth: u64,
    /// The schedule that produced this trigger.
    pub schedule_id: String,
    /// When the trigger evaluation happened.
    pub fired_at: DateTime<Utc>,
    /// The type of trigger that fired.
    pub trigger_type: TriggerType,
    /// Whether this trigger was reconstructed from persisted schedule state.
    ///
    /// Recovery backfills are always queued so a default `skip_if_running`
    /// policy cannot silently discard missed occurrences.
    #[serde(default)]
    pub is_recovery: bool,
    /// Payload of the event that fired this trigger (`None` for time triggers).
    ///
    /// Feeds `{{ event.payload.* }}` parameter expressions at dispatch.
    #[serde(default)]
    pub event_payload: Option<serde_json::Value>,
}

/// Discriminant for trigger types (used in context injection).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerType {
    Cron,
    Interval,
    Event,
    OneTime,
}

impl std::fmt::Display for TriggerType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cron => write!(f, "cron"),
            Self::Interval => write!(f, "interval"),
            Self::Event => write!(f, "event"),
            Self::OneTime => write!(f, "one_time"),
        }
    }
}

/// Evaluate a single schedule and determine whether it should fire.
///
/// Returns `Some(FiredTrigger)` if the trigger condition is met, `None` otherwise.
pub fn evaluate_trigger(schedule: &Schedule, now: DateTime<Utc>) -> Option<FiredTrigger> {
    if !schedule.enabled {
        return None;
    }

    let should_fire = match &schedule.trigger {
        TriggerConfig::Cron {
            expression,
            timezone,
        } => {
            let cron = CronSchedule::new(expression).with_timezone(timezone);
            cron.next_fire(schedule.last_fire.unwrap_or(schedule.created_at))
                .is_some_and(|next| next <= now)
        }
        TriggerConfig::Interval { interval_secs } => {
            let interval = IntervalSchedule::new(*interval_secs);
            match schedule.last_fire {
                Some(last) => interval.next_fire(last).is_some_and(|next| next <= now),
                None => interval.next_fire(now).is_some(), // Valid intervals fire immediately.
            }
        }
        TriggerConfig::OneTime { at } => {
            // Fire exactly once: only when the instant has passed AND we have
            // never fired. Without the `last_fire` gate (which Cron/Interval
            // both apply) a one-time schedule whose instant is in the past
            // re-fires on every evaluation tick forever.
            schedule.last_fire.is_none() && OneTimeSchedule::new(*at).should_fire(now)
        }
        TriggerConfig::Event { .. } => {
            // Event schedules are fired by the EventBridge when a matching
            // event arrives (`SchedulerManager::emit_event`), not by the
            // time-based tick: with no event pending there is nothing to do.
            false
        }
    };

    if should_fire {
        let trigger_type = match &schedule.trigger {
            TriggerConfig::Cron { .. } => TriggerType::Cron,
            TriggerConfig::Interval { .. } => TriggerType::Interval,
            TriggerConfig::OneTime { .. } => TriggerType::OneTime,
            TriggerConfig::Event { .. } => TriggerType::Event,
        };
        Some(FiredTrigger {
            cascade_depth: 0,
            schedule_id: schedule.id.clone(),
            fired_at: now,
            trigger_type,
            is_recovery: false,
            // Time-triggered fires carry no event payload; the EventBridge
            // attaches one when it enqueues an event-driven fire.
            event_payload: None,
        })
    } else {
        None
    }
}

/// Evaluate all schedules and collect the ones that should fire.
pub fn evaluate_all(schedules: &[Schedule], now: DateTime<Utc>) -> Vec<FiredTrigger> {
    schedules
        .iter()
        .filter_map(|s| evaluate_trigger(s, now))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn display_spells_each_trigger_type_like_its_serialized_form() {
        for trigger_type in [
            TriggerType::Cron,
            TriggerType::Interval,
            TriggerType::Event,
            TriggerType::OneTime,
        ] {
            assert_eq!(
                serde_json::to_value(trigger_type).unwrap(),
                trigger_type.to_string()
            );
        }
    }

    #[test]
    fn new_cron_waits_for_its_first_calendar_occurrence() {
        use chrono::TimeZone;
        let created = Utc.with_ymd_and_hms(2026, 9, 10, 12, 0, 0).unwrap();
        let mut schedule = Schedule::new(
            "nightly",
            "nightly",
            TriggerConfig::Cron {
                expression: "0 2 * * *".into(),
                timezone: "UTC".into(),
            },
            "wf",
        );
        schedule.created_at = created;
        assert!(evaluate_trigger(&schedule, created).is_none());
        assert!(evaluate_trigger(&schedule, created + Duration::hours(13)).is_none());
        assert!(evaluate_trigger(&schedule, created + Duration::hours(14)).is_some());
    }

    #[test]
    fn excessive_interval_does_not_panic_evaluation() {
        let mut schedule = Schedule::new(
            "large",
            "large",
            TriggerConfig::Interval {
                interval_secs: u64::MAX,
            },
            "wf",
        );
        schedule.last_fire = Some(Utc::now());
        assert!(evaluate_trigger(&schedule, Utc::now()).is_none());
    }

    #[test]
    fn test_trigger_engine_cron_fires() {
        let mut schedule = Schedule::new(
            "test-cron",
            "Test Cron",
            TriggerConfig::Cron {
                expression: "* * * * *".into(),
                timezone: "UTC".into(),
            },
            "wf",
        );
        // Set last_fire to 2 minutes ago — should fire because next_fire (1 min later) is in the past.
        schedule.last_fire = Some(Utc::now() - Duration::minutes(2));

        let result = evaluate_trigger(&schedule, Utc::now());
        assert!(result.is_some());
        assert_eq!(result.unwrap().trigger_type, TriggerType::Cron);
    }

    #[test]
    fn test_trigger_engine_cron_does_not_fire_early() {
        let mut schedule = Schedule::new(
            "test-cron",
            "Test Cron",
            TriggerConfig::Cron {
                expression: "* * * * *".into(),
                timezone: "UTC".into(),
            },
            "wf",
        );
        // Set last_fire to just now — next fire should be in the future.
        schedule.last_fire = Some(Utc::now());

        let result = evaluate_trigger(&schedule, Utc::now());
        assert!(result.is_none());
    }

    #[test]
    fn trigger_engine_cron_honors_configured_timezone() {
        use chrono::TimeZone;

        let last_fire = Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap();
        let now = Utc.with_ymd_and_hms(2026, 6, 1, 2, 0, 0).unwrap();
        let mut shanghai = Schedule::new(
            "shanghai",
            "shanghai",
            TriggerConfig::Cron {
                expression: "0 9 * * *".to_owned(),
                timezone: "Asia/Shanghai".to_owned(),
            },
            "wf",
        );
        shanghai.last_fire = Some(last_fire);
        let mut utc = shanghai.clone();
        utc.id = "utc".to_owned();
        if let TriggerConfig::Cron { timezone, .. } = &mut utc.trigger {
            *timezone = "UTC".to_owned();
        }

        assert!(evaluate_trigger(&shanghai, now).is_some());
        assert!(evaluate_trigger(&utc, now).is_none());
    }

    #[test]
    fn test_trigger_engine_interval_fires() {
        let mut schedule = Schedule::new(
            "test-interval",
            "Test Interval",
            TriggerConfig::Interval { interval_secs: 60 },
            "wf",
        );
        schedule.last_fire = Some(Utc::now() - Duration::seconds(120));

        let result = evaluate_trigger(&schedule, Utc::now());
        assert!(result.is_some());
        assert_eq!(result.unwrap().trigger_type, TriggerType::Interval);
    }

    #[test]
    fn test_trigger_engine_interval_does_not_fire_early() {
        let mut schedule = Schedule::new(
            "test-interval",
            "Test Interval",
            TriggerConfig::Interval {
                interval_secs: 3600,
            },
            "wf",
        );
        schedule.last_fire = Some(Utc::now() - Duration::seconds(10));

        let result = evaluate_trigger(&schedule, Utc::now());
        assert!(result.is_none());
    }

    #[test]
    fn test_trigger_engine_onetime_fires() {
        let schedule = Schedule::new(
            "test-onetime",
            "Test OneTime",
            TriggerConfig::OneTime {
                at: Utc::now() - Duration::seconds(1),
            },
            "wf",
        );

        let result = evaluate_trigger(&schedule, Utc::now());
        assert!(result.is_some());
        assert_eq!(result.unwrap().trigger_type, TriggerType::OneTime);
    }

    #[test]
    fn test_trigger_engine_onetime_fires_only_once() {
        let mut schedule = Schedule::new(
            "test-onetime",
            "Test OneTime",
            TriggerConfig::OneTime {
                at: Utc::now() - Duration::seconds(1),
            },
            "wf",
        );
        // First evaluation fires.
        assert!(evaluate_trigger(&schedule, Utc::now()).is_some());
        // After firing once (last_fire recorded), it must never fire again --
        // previously a past one-time schedule re-fired on every tick.
        schedule.last_fire = Some(Utc::now());
        assert!(evaluate_trigger(&schedule, Utc::now()).is_none());
    }

    #[test]
    fn test_trigger_engine_disabled_schedule() {
        let mut schedule = Schedule::new(
            "test-disabled",
            "Test Disabled",
            TriggerConfig::Interval { interval_secs: 1 },
            "wf",
        );
        schedule.enabled = false;

        let result = evaluate_trigger(&schedule, Utc::now());
        assert!(result.is_none());
    }

    #[test]
    fn test_trigger_engine_never_fired() {
        let schedule = Schedule::new(
            "test-new",
            "Test New",
            TriggerConfig::Interval { interval_secs: 60 },
            "wf",
        );
        // last_fire is None (never fired) → should fire immediately.
        let result = evaluate_trigger(&schedule, Utc::now());
        assert!(result.is_some());
    }

    #[test]
    fn test_evaluate_all() {
        let schedules = vec![
            {
                let mut s = Schedule::new(
                    "s1",
                    "S1",
                    TriggerConfig::Interval { interval_secs: 60 },
                    "wf",
                );
                s.last_fire = Some(Utc::now() - Duration::seconds(120));
                s
            },
            {
                let mut s = Schedule::new(
                    "s2",
                    "S2",
                    TriggerConfig::Interval {
                        interval_secs: 3600,
                    },
                    "wf",
                );
                s.last_fire = Some(Utc::now() - Duration::seconds(10));
                s
            },
        ];

        let fired = evaluate_all(&schedules, Utc::now());
        // Only s1 should fire (interval 60s, last fire 120s ago)
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].schedule_id, "s1");
    }
}
