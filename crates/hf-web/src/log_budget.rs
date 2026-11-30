//! Bounds how many engine output lines one run puts on the event stream.
//!
//! A crash-heavy engine prints thousands of lines per second. The event
//! channel is bounded, so such a burst displaced the counters and status
//! changes of the same run. Lines are a live view (the run retains its own
//! output), so the surplus of each interval is left out.

use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Lines published per interval; a person cannot read more.
const LINES_PER_INTERVAL: u32 = 50;
const INTERVAL: Duration = Duration::from_millis(250);

/// The line budget of one run.
#[derive(Debug)]
pub(crate) struct LogBudget {
    state: Mutex<(Instant, u32)>,
}

impl LogBudget {
    /// A fresh budget starting at `now`.
    #[must_use]
    pub(crate) fn starting_at(now: Instant) -> Self {
        Self {
            state: Mutex::new((now, 0)),
        }
    }

    /// Whether one more line may be published at `now`.
    pub(crate) fn admit(&self, now: Instant) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if now.saturating_duration_since(state.0) >= INTERVAL {
            *state = (now, 0);
        }
        state.1 = state.1.saturating_add(1);
        state.1 <= LINES_PER_INTERVAL
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_burst_is_cut_and_the_next_interval_starts_over() {
        let start = Instant::now();
        let budget = LogBudget::starting_at(start);
        let admitted = (0..5000).filter(|_| budget.admit(start)).count();
        assert_eq!(admitted, LINES_PER_INTERVAL as usize);
        assert!(!budget.admit(start + INTERVAL / 2));
        assert!(budget.admit(start + INTERVAL));
    }
}
