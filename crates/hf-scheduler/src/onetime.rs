//! One-time schedule trigger.
//!
//! Fires exactly once at a specific point in time and then auto-disables.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A one-time schedule trigger that fires at a specific timestamp.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OneTimeSchedule {
    /// The target fire time.
    pub at: DateTime<Utc>,
}

impl OneTimeSchedule {
    /// Create a new one-time trigger at the given time.
    pub fn new(at: DateTime<Utc>) -> Self {
        Self { at }
    }

    /// Check whether the trigger should fire at the given time.
    ///
    /// Returns `true` if `now >= at`. Firing only once is the caller's job:
    /// the schedule's `last_fire` cursor records that it already ran.
    pub fn should_fire(&self, now: DateTime<Utc>) -> bool {
        now >= self.at
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn test_onetime_fires_at_target() {
        let target = Utc::now() - Duration::seconds(1);
        let sched = OneTimeSchedule::new(target);
        assert!(sched.should_fire(Utc::now()));
    }

    #[test]
    fn test_onetime_does_not_fire_early() {
        let target = Utc::now() + Duration::hours(1);
        let sched = OneTimeSchedule::new(target);
        assert!(!sched.should_fire(Utc::now()));
    }
}
