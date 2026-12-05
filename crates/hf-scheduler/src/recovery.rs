//! Recovery manager: detects and handles missed schedule fires after restart.

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tracing::{debug, info};

use crate::config::MissedPolicy;
use crate::store::{Schedule, ScheduleStore, TriggerConfig};
use crate::trigger::{FiredTrigger, TriggerType};

/// Result summary of the recovery planning process.
#[derive(Debug, Default)]
pub struct RecoveryResult {
    /// Schedules that were caught up (fired once).
    pub caught_up: Vec<String>,
    /// Schedules whose missed occurrences were skipped.
    pub skipped: Vec<String>,
    /// Schedules that were backfilled and their complete occurrence counts.
    pub backfilled: Vec<(String, u64)>,
}

/// A compact batch of recovery triggers.
///
/// Backfills stay compact even after a long outage. The manager expands each
/// batch lazily into its bounded trigger channel, so recovery is lossless
/// without allocating one object or task per missed occurrence up front.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryBatch {
    pub(crate) schedule_id: String,
    pub(crate) first_fire: DateTime<Utc>,
    cadence: RecoveryCadence,
    pub(crate) count: u64,
    pub(crate) trigger_type: TriggerType,
}

/// How to advance a compact recovery batch without assuming cron occurrences
/// have fixed UTC spacing across month boundaries or daylight-saving changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum RecoveryCadence {
    Fixed(Duration),
    Cron {
        expression: String,
        timezone: String,
    },
}

/// A compact batch retained until its executions finish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCheckpoint {
    pub(crate) batch: RecoveryBatch,
    pub(crate) last_fire: DateTime<Utc>,
}

impl RecoveryCheckpoint {
    /// Latest occurrence covered by this checkpoint.
    #[must_use]
    pub fn latest_fire(&self) -> DateTime<Utc> {
        self.last_fire
    }

    pub(crate) fn matches_identity(&self, schedule: &Schedule) -> bool {
        if self.batch.schedule_id != schedule.id {
            return false;
        }
        match (
            &schedule.trigger,
            &self.batch.cadence,
            self.batch.trigger_type,
        ) {
            (
                TriggerConfig::Interval { interval_secs },
                RecoveryCadence::Fixed(interval),
                TriggerType::Interval,
            ) => {
                (*interval == Duration::zero() && self.batch.count == 1)
                    || crate::interval::IntervalSchedule::new(*interval_secs).duration()
                        == Some(*interval)
            }
            (
                TriggerConfig::Cron {
                    expression,
                    timezone,
                },
                RecoveryCadence::Cron {
                    expression: saved_expression,
                    timezone: saved_timezone,
                },
                TriggerType::Cron,
            ) => expression == saved_expression && timezone == saved_timezone,
            (TriggerConfig::Cron { .. }, RecoveryCadence::Fixed(interval), TriggerType::Cron) => {
                *interval == Duration::zero() && self.batch.count == 1
            }
            _ => false,
        }
    }

    /// Validate a checkpoint loaded from durable schedule data.
    #[must_use]
    pub fn matches_schedule(&self, schedule: &Schedule) -> bool {
        if !self.matches_identity(schedule)
            || self.batch.count == 0
            || self.batch.first_fire > self.last_fire
        {
            return false;
        }
        match (
            &schedule.trigger,
            &self.batch.cadence,
            self.batch.trigger_type,
        ) {
            (
                TriggerConfig::Interval { interval_secs },
                RecoveryCadence::Fixed(interval),
                TriggerType::Interval,
            ) => {
                if self.batch.count == 1 && *interval == Duration::zero() {
                    return self.batch.first_fire == self.last_fire;
                }
                crate::interval::IntervalSchedule::new(*interval_secs).duration() == Some(*interval)
                    && add_intervals(self.batch.first_fire, *interval, self.batch.count - 1)
                        == Some(self.last_fire)
            }
            (
                TriggerConfig::Cron {
                    expression,
                    timezone,
                },
                RecoveryCadence::Cron {
                    expression: saved_expression,
                    timezone: saved_timezone,
                },
                TriggerType::Cron,
            ) => {
                if expression != saved_expression || timezone != saved_timezone {
                    return false;
                }
                let Some(cron) = crate::cron::CronSchedule::new(expression)
                    .with_timezone(timezone)
                    .parse()
                else {
                    return false;
                };
                if !cron.matches(&self.batch.first_fire) {
                    return false;
                }
                let elapsed = self
                    .last_fire
                    .signed_duration_since(self.batch.first_fire)
                    .num_minutes();
                if u64::try_from(elapsed)
                    .map_or(true, |minutes| self.batch.count > minutes.saturating_add(1))
                {
                    return false;
                }
                let mut at = self.batch.first_fire;
                for _ in 1..self.batch.count {
                    let Some(next) = cron.next_fire(at) else {
                        return false;
                    };
                    if next <= at || next > self.last_fire {
                        return false;
                    }
                    at = next;
                }
                at == self.last_fire
            }
            (TriggerConfig::Cron { .. }, RecoveryCadence::Fixed(interval), TriggerType::Cron) => {
                self.batch.count == 1
                    && *interval == Duration::zero()
                    && self.batch.first_fire == self.last_fire
            }
            _ => false,
        }
    }
}

impl RecoveryBatch {
    pub(crate) fn single(schedule: &Schedule, at: DateTime<Utc>) -> Self {
        Self {
            schedule_id: schedule.id.clone(),
            first_fire: at,
            cadence: RecoveryCadence::Fixed(Duration::zero()),
            count: 1,
            trigger_type: trigger_type(schedule),
        }
    }

    pub(crate) fn next_fire(&self, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        match &self.cadence {
            RecoveryCadence::Fixed(interval) => after.checked_add_signed(*interval),
            RecoveryCadence::Cron {
                expression,
                timezone,
            } => crate::cron::CronSchedule::new(expression)
                .with_timezone(timezone)
                .next_fire(after),
        }
    }
}

/// A durable cursor advancement applied before the normal evaluator starts.
#[derive(Debug, Clone)]
pub(crate) struct RecoveryAdvance {
    pub(crate) schedule_id: String,
    pub(crate) last_fire: DateTime<Utc>,
}

/// Recovery work split into compact dispatch batches and cursor advances.
#[derive(Debug, Default)]
pub(crate) struct RecoveryPlan {
    pub(crate) batches: Vec<RecoveryBatch>,
    pub(crate) advances: Vec<RecoveryAdvance>,
    pub(crate) result: RecoveryResult,
}

impl RecoveryPlan {
    pub(crate) fn trigger_count(&self) -> u64 {
        self.batches
            .iter()
            .fold(0, |total, batch| total.saturating_add(batch.count))
    }
}

/// Plan missed schedule recovery.
///
/// `Skip` produces only a cursor advance. `CatchUp` produces one trigger.
/// `Backfill` produces a compact batch containing every missed occurrence.
/// Event schedules are never synthesized, and future one-time schedules remain
/// pending.
pub(crate) fn recover_missed(store: &ScheduleStore, now: DateTime<Utc>) -> RecoveryPlan {
    let mut plan = RecoveryPlan::default();

    for schedule in store.list() {
        if !schedule.enabled && schedule.recovery_pending.is_none() {
            continue;
        }
        if let Some(checkpoint) = &schedule.recovery_pending {
            plan.batches.push(checkpoint.batch.clone());
            plan.advances.push(RecoveryAdvance {
                schedule_id: schedule.id.clone(),
                last_fire: checkpoint.last_fire,
            });
            continue;
        }
        let last_fire = match schedule.last_fire {
            Some(last) => last,
            None if matches!(schedule.trigger, TriggerConfig::Cron { .. }) => schedule.created_at,
            None => {
                plan_never_fired(schedule, now, &mut plan);
                continue;
            }
        };

        let Some(missed) = missed_occurrences(
            schedule,
            last_fire,
            now,
            schedule.policies.effective_missed_policy(),
        ) else {
            continue;
        };
        match missed {
            Missed::Latest(latest_due) => {
                info!(schedule_id = %schedule.id, "Missed schedule, advancing (policy=skip)");
                plan.result.skipped.push(schedule.id.clone());
                plan.advances.push(RecoveryAdvance {
                    schedule_id: schedule.id.clone(),
                    last_fire: latest_due,
                });
            }
            Missed::Any => {
                info!(schedule_id = %schedule.id, "Missed schedule, catching up (policy=catch_up)");
                plan.batches.push(RecoveryBatch::single(schedule, now));
                plan.result.caught_up.push(schedule.id.clone());
                plan.advances.push(RecoveryAdvance {
                    schedule_id: schedule.id.clone(),
                    last_fire: now,
                });
            }
            Missed::All {
                first_fire,
                cadence,
                count: missed_count,
                latest_due,
            } => {
                info!(
                    schedule_id = %schedule.id,
                    missed_count,
                    "Missed schedule, queueing lossless backfill"
                );
                plan.batches.push(RecoveryBatch {
                    schedule_id: schedule.id.clone(),
                    first_fire,
                    cadence,
                    count: missed_count,
                    trigger_type: trigger_type(schedule),
                });
                plan.result
                    .backfilled
                    .push((schedule.id.clone(), missed_count));
                plan.advances.push(RecoveryAdvance {
                    schedule_id: schedule.id.clone(),
                    last_fire: latest_due,
                });
            }
        }
    }

    plan
}

fn plan_never_fired(schedule: &Schedule, now: DateTime<Utc>, plan: &mut RecoveryPlan) {
    match &schedule.trigger {
        TriggerConfig::Event { .. } => return,
        TriggerConfig::Interval { interval_secs }
            if crate::interval::IntervalSchedule::new(*interval_secs)
                .next_fire(now)
                .is_none() =>
        {
            return
        }
        TriggerConfig::OneTime { at } if *at > now => return,
        TriggerConfig::OneTime { .. }
            if schedule.policies.effective_missed_policy() == MissedPolicy::Skip =>
        {
            plan.result.skipped.push(schedule.id.clone());
        }
        _ => {
            debug!(schedule_id = %schedule.id, "Never fired, firing once now");
            plan.batches.push(RecoveryBatch::single(schedule, now));
            plan.result.caught_up.push(schedule.id.clone());
        }
    }
    plan.advances.push(RecoveryAdvance {
        schedule_id: schedule.id.clone(),
        last_fire: now,
    });
}

fn add_intervals(start: DateTime<Utc>, interval: Duration, count: u64) -> Option<DateTime<Utc>> {
    // Unrepresentable occurrence counts cannot advance the recovery cursor.
    let count = i64::try_from(count).ok()?;
    let seconds = interval.num_seconds().checked_mul(count)?;
    start.checked_add_signed(Duration::try_seconds(seconds)?)
}

/// What one missed-fire policy needs to know about the occurrences missed
/// since a schedule's cursor.
enum Missed {
    /// `Skip`: the latest missed occurrence.
    Latest(DateTime<Utc>),
    /// `CatchUp`: at least one occurrence was missed.
    Any,
    /// `Backfill`: every missed occurrence.
    All {
        first_fire: DateTime<Utc>,
        cadence: RecoveryCadence,
        count: u64,
        latest_due: DateTime<Utc>,
    },
}

/// Describe the occurrences missed after `last_fire` up to `now`, computing
/// only what `policy` uses: only `Backfill` walks each missed occurrence.
fn missed_occurrences(
    schedule: &Schedule,
    last_fire: DateTime<Utc>,
    now: DateTime<Utc>,
    policy: MissedPolicy,
) -> Option<Missed> {
    match &schedule.trigger {
        TriggerConfig::Interval { interval_secs } => {
            let interval = crate::interval::IntervalSchedule::new(*interval_secs).duration()?;
            if interval <= Duration::zero() {
                return None;
            }
            let elapsed = now - last_fire;
            if elapsed < interval {
                return None;
            }
            let missed_count =
                u64::try_from(elapsed.num_seconds() / interval.num_seconds()).ok()?;
            if missed_count == 0 {
                return None;
            }
            let first_fire = last_fire.checked_add_signed(interval)?;
            let latest_due = add_intervals(last_fire, interval, missed_count)?;
            Some(match policy {
                MissedPolicy::Skip => Missed::Latest(latest_due),
                MissedPolicy::CatchUp => Missed::Any,
                MissedPolicy::Backfill => Missed::All {
                    first_fire,
                    cadence: RecoveryCadence::Fixed(interval),
                    count: missed_count,
                    latest_due,
                },
            })
        }
        TriggerConfig::Cron {
            expression,
            timezone,
        } => {
            let cron = crate::cron::CronSchedule::new(expression)
                .with_timezone(timezone)
                .parse()?;
            let first_fire = cron.next_fire(last_fire)?;
            if first_fire > now {
                return None;
            }
            Some(match policy {
                MissedPolicy::Skip => {
                    Missed::Latest(latest_cron_occurrence(&cron, first_fire, now))
                }
                MissedPolicy::CatchUp => Missed::Any,
                MissedPolicy::Backfill => {
                    let (count, latest_due) = walk_cron_occurrences(&cron, first_fire, now);
                    Missed::All {
                        first_fire,
                        cadence: RecoveryCadence::Cron {
                            expression: expression.clone(),
                            timezone: timezone.clone(),
                        },
                        count,
                        latest_due,
                    }
                }
            })
        }
        TriggerConfig::OneTime { .. } | TriggerConfig::Event { .. } => None,
    }
}

/// The latest occurrence from `first_fire` up to `now`, found by one backward
/// search. The forward walk remains the fallback for a backward result the
/// forward search would not reach from it, such as an ambiguous local time.
fn latest_cron_occurrence(
    cron: &crate::cron::ParsedCron,
    first_fire: DateTime<Utc>,
    now: DateTime<Utc>,
) -> DateTime<Utc> {
    cron.latest_at_or_before(now)
        .filter(|latest| {
            *latest >= first_fire && cron.next_fire(*latest).is_none_or(|next| next > now)
        })
        .unwrap_or_else(|| walk_cron_occurrences(cron, first_fire, now).1)
}

/// Count the occurrences from `first_fire` up to `now`, returning the count
/// and the latest of them.
fn walk_cron_occurrences(
    cron: &crate::cron::ParsedCron,
    first_fire: DateTime<Utc>,
    now: DateTime<Utc>,
) -> (u64, DateTime<Utc>) {
    let mut latest_due = first_fire;
    let mut missed_count = 1_u64;
    while let Some(next) = cron.next_fire(latest_due) {
        if next <= latest_due || next > now {
            break;
        }
        latest_due = next;
        missed_count = missed_count.saturating_add(1);
    }
    (missed_count, latest_due)
}

fn trigger_type(schedule: &Schedule) -> TriggerType {
    match &schedule.trigger {
        TriggerConfig::Cron { .. } => TriggerType::Cron,
        TriggerConfig::Interval { .. } => TriggerType::Interval,
        TriggerConfig::OneTime { .. } => TriggerType::OneTime,
        TriggerConfig::Event { .. } => TriggerType::Event,
    }
}

/// Expand one compact batch item into a trigger.
pub(crate) fn trigger_at(batch: &RecoveryBatch, at: DateTime<Utc>) -> FiredTrigger {
    FiredTrigger {
        cascade_depth: 0,
        schedule_id: batch.schedule_id.clone(),
        fired_at: at,
        trigger_type: batch.trigger_type,
        is_recovery: true,
        event_payload: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ConcurrencyPolicy;
    use crate::store::SchedulePolicies;

    fn interval_schedule(id: &str, interval_secs: u64, policy: MissedPolicy) -> Schedule {
        Schedule::new(id, id, TriggerConfig::Interval { interval_secs }, "wf").with_policies(
            SchedulePolicies {
                missed_policy: Some(policy),
                concurrency_policy: Some(ConcurrencyPolicy::default()),
                max_executions_per_hour: 0,
            },
        )
    }

    #[test]
    fn new_cron_is_not_recovered_before_its_first_occurrence() {
        use chrono::TimeZone;
        let now = Utc.with_ymd_and_hms(2026, 9, 10, 12, 0, 0).unwrap();
        let mut schedule = Schedule::new(
            "nightly",
            "nightly",
            TriggerConfig::Cron {
                expression: "0 2 * * *".into(),
                timezone: "UTC".into(),
            },
            "wf",
        );
        schedule.created_at = now;
        let mut store = ScheduleStore::new();
        store.register(schedule);
        assert_eq!(recover_missed(&store, now).trigger_count(), 0);
    }

    #[test]
    fn excessive_interval_does_not_panic_recovery() {
        let now = Utc::now();
        let mut schedule = Schedule::new(
            "large",
            "large",
            TriggerConfig::Interval {
                interval_secs: u64::MAX,
            },
            "wf",
        );
        schedule.last_fire = Some(now);
        let mut store = ScheduleStore::new();
        store.register(schedule);
        assert_eq!(recover_missed(&store, now).trigger_count(), 0);
    }

    #[test]
    fn recovery_skip_advances_without_a_trigger() {
        let mut store = ScheduleStore::new();
        let mut schedule = interval_schedule("s1", 60, MissedPolicy::Skip);
        let now = Utc::now();
        schedule.last_fire = Some(now - Duration::minutes(5));
        store.register(schedule);

        let plan = recover_missed(&store, now);
        assert_eq!(plan.trigger_count(), 0);
        assert_eq!(plan.result.skipped, ["s1"]);
        assert_eq!(plan.advances.len(), 1);
        assert_eq!(plan.advances[0].last_fire, now);
    }

    #[test]
    fn recovery_catch_up_emits_one_trigger() {
        let mut store = ScheduleStore::new();
        let mut schedule = interval_schedule("s1", 60, MissedPolicy::CatchUp);
        schedule.last_fire = Some(Utc::now() - Duration::minutes(5));
        store.register(schedule);

        let plan = recover_missed(&store, Utc::now());
        assert_eq!(plan.trigger_count(), 1);
        assert_eq!(plan.result.caught_up.len(), 1);
    }

    #[test]
    fn recovery_backfill_is_not_truncated() {
        let mut store = ScheduleStore::new();
        let mut schedule = interval_schedule("s1", 60, MissedPolicy::Backfill);
        let now = Utc::now();
        schedule.last_fire = Some(now - Duration::minutes(150));
        store.register(schedule);

        let plan = recover_missed(&store, now);
        assert_eq!(plan.trigger_count(), 150);
        assert_eq!(plan.result.backfilled, [("s1".to_owned(), 150)]);
        assert_eq!(plan.advances[0].last_fire, now);
    }

    #[test]
    fn cron_backfill_iterates_calendar_occurrences_in_configured_timezone() {
        let mut store = ScheduleStore::new();
        let mut schedule = Schedule::new(
            "monthly",
            "monthly",
            TriggerConfig::Cron {
                expression: "0 9 1 * *".to_owned(),
                timezone: "Asia/Shanghai".to_owned(),
            },
            "wf",
        )
        .with_policies(SchedulePolicies {
            missed_policy: Some(MissedPolicy::Backfill),
            concurrency_policy: Some(ConcurrencyPolicy::Queue),
            max_executions_per_hour: 0,
        });
        schedule.last_fire = Some(
            DateTime::parse_from_rfc3339("2026-01-01T01:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
        );
        store.register(schedule);
        let now = DateTime::parse_from_rfc3339("2026-04-15T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        let plan = recover_missed(&store, now);

        assert_eq!(plan.trigger_count(), 3);
        assert_eq!(plan.result.backfilled, [("monthly".to_owned(), 3)]);
        let batch = &plan.batches[0];
        assert_eq!(batch.first_fire.to_rfc3339(), "2026-02-01T01:00:00+00:00");
        let march = batch.next_fire(batch.first_fire).unwrap();
        assert_eq!(march.to_rfc3339(), "2026-03-01T01:00:00+00:00");
        assert_eq!(
            plan.advances[0].last_fire.to_rfc3339(),
            "2026-04-01T01:00:00+00:00"
        );
    }

    fn every_minute_cron(
        policy: MissedPolicy,
        down_for: Duration,
    ) -> (ScheduleStore, DateTime<Utc>) {
        let now = DateTime::parse_from_rfc3339("2026-09-10T12:34:56Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut schedule = Schedule::new(
            "minutely",
            "minutely",
            TriggerConfig::Cron {
                expression: "* * * * *".to_owned(),
                timezone: "Europe/Berlin".to_owned(),
            },
            "wf",
        )
        .with_policies(SchedulePolicies {
            missed_policy: Some(policy),
            ..SchedulePolicies::default()
        });
        schedule.last_fire = Some(now - down_for);
        let mut store = ScheduleStore::new();
        store.register(schedule);
        (store, now)
    }

    #[test]
    fn skipping_a_long_cron_outage_does_not_walk_each_missed_occurrence() {
        let (store, now) = every_minute_cron(MissedPolicy::Skip, Duration::days(365));
        crate::cron::reset_evaluation_counts();

        let plan = recover_missed(&store, now);

        assert_eq!(plan.trigger_count(), 0);
        assert_eq!(plan.result.skipped, ["minutely"]);
        assert_eq!(
            plan.advances[0].last_fire.to_rfc3339(),
            "2026-09-10T12:34:00+00:00"
        );
        let (parses, searches) = crate::cron::evaluation_counts();
        assert_eq!(parses, 1);
        assert!(searches <= 4, "{searches} occurrence searches");
    }

    #[test]
    fn catching_up_a_long_cron_outage_does_not_walk_each_missed_occurrence() {
        let (store, now) = every_minute_cron(MissedPolicy::CatchUp, Duration::days(365));
        crate::cron::reset_evaluation_counts();

        let plan = recover_missed(&store, now);

        assert_eq!(plan.trigger_count(), 1);
        assert_eq!(plan.advances[0].last_fire, now);
        let (parses, searches) = crate::cron::evaluation_counts();
        assert_eq!(parses, 1);
        assert!(searches <= 4, "{searches} occurrence searches");
    }

    #[test]
    fn skip_finds_the_same_latest_occurrence_as_the_walk_across_daylight_saving() {
        let at = |text: &str| {
            DateTime::parse_from_rfc3339(text)
                .unwrap()
                .with_timezone(&Utc)
        };
        for (expression, timezone) in [
            ("*/30 * * * *", "Europe/Berlin"),
            ("30 2 * * *", "Europe/Berlin"),
            ("0 1 * * *", "America/New_York"),
            ("15 * * * *", "Australia/Lord_Howe"),
        ] {
            let cron = crate::cron::CronSchedule::new(expression)
                .with_timezone(timezone)
                .parse()
                .unwrap();
            for now in [
                "2026-03-29T00:59:00Z",
                "2026-03-29T01:30:00Z",
                "2026-03-08T06:59:00Z",
                "2026-04-05T15:20:00Z",
                "2026-10-25T00:45:00Z",
                "2026-10-25T01:15:00Z",
                "2026-11-01T05:30:00Z",
                "2026-11-01T06:30:00Z",
            ] {
                let now = at(now);
                let first_fire = cron.next_fire(now - Duration::days(2)).unwrap();
                assert_eq!(
                    latest_cron_occurrence(&cron, first_fire, now),
                    walk_cron_occurrences(&cron, first_fire, now).1,
                    "{expression} in {timezone} at {now}"
                );
            }
        }
    }

    #[test]
    fn cron_backfill_parses_its_expression_once() {
        let (store, now) = every_minute_cron(MissedPolicy::Backfill, Duration::minutes(150));
        crate::cron::reset_evaluation_counts();

        let plan = recover_missed(&store, now);

        assert_eq!(plan.result.backfilled, [("minutely".to_owned(), 150)]);
        assert_eq!(
            plan.advances[0].last_fire.to_rfc3339(),
            "2026-09-10T12:34:00+00:00"
        );
        assert_eq!(crate::cron::evaluation_counts().0, 1);
    }

    #[test]
    fn cron_checkpoint_rejects_a_count_that_does_not_reach_its_cursor() {
        let mut store = ScheduleStore::new();
        let mut schedule = Schedule::new(
            "monthly",
            "monthly",
            TriggerConfig::Cron {
                expression: "0 9 1 * *".to_owned(),
                timezone: "Asia/Shanghai".to_owned(),
            },
            "wf",
        )
        .with_policies(SchedulePolicies {
            missed_policy: Some(MissedPolicy::Backfill),
            ..SchedulePolicies::default()
        });
        schedule.last_fire = Some(
            DateTime::parse_from_rfc3339("2026-01-01T01:00:00Z")
                .unwrap()
                .with_timezone(&Utc),
        );
        store.register(schedule.clone());
        let now = DateTime::parse_from_rfc3339("2026-04-15T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let plan = recover_missed(&store, now);
        let mut checkpoint = RecoveryCheckpoint {
            batch: plan.batches[0].clone(),
            last_fire: plan.advances[0].last_fire,
        };
        assert!(checkpoint.matches_schedule(&schedule));
        checkpoint.batch.count = 2;
        assert!(!checkpoint.matches_schedule(&schedule));
    }

    #[test]
    fn recovery_not_missed() {
        let mut store = ScheduleStore::new();
        let mut schedule = interval_schedule("s1", 3600, MissedPolicy::CatchUp);
        schedule.last_fire = Some(Utc::now() - Duration::seconds(10));
        store.register(schedule);

        let plan = recover_missed(&store, Utc::now());
        assert_eq!(plan.trigger_count(), 0);
        assert!(plan.result.caught_up.is_empty());
    }

    #[test]
    fn never_fired_interval_runs_once_but_event_and_future_onetime_do_not() {
        let mut store = ScheduleStore::new();
        store.register(interval_schedule("interval", 60, MissedPolicy::CatchUp));
        store.register(Schedule::new(
            "event",
            "event",
            TriggerConfig::Event {
                event_type: "push".to_owned(),
                debounce_secs: 0,
                filter: None,
            },
            "wf",
        ));
        store.register(Schedule::new(
            "future",
            "future",
            TriggerConfig::OneTime {
                at: Utc::now() + Duration::hours(1),
            },
            "wf",
        ));

        let plan = recover_missed(&store, Utc::now());
        assert_eq!(plan.trigger_count(), 1);
        assert_eq!(plan.batches[0].schedule_id, "interval");
    }

    #[test]
    fn disabled_schedule_is_not_recovered() {
        let mut store = ScheduleStore::new();
        let mut schedule = interval_schedule("s1", 60, MissedPolicy::CatchUp);
        schedule.last_fire = Some(Utc::now() - Duration::minutes(5));
        schedule.enabled = false;
        store.register(schedule);

        assert_eq!(recover_missed(&store, Utc::now()).trigger_count(), 0);
    }
}
