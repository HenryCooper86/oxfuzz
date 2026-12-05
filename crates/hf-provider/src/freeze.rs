//! Freeze/thaw manager with adaptive durations.

use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

/// Tracks freeze state and adaptive backoff for a single provider.
///
/// Freeze durations increase exponentially on repeated transient failures,
/// capped at a configurable maximum. Permanent errors (auth, quota) cause
/// indefinite freeze (no automatic thaw).
#[derive(Debug)]
pub struct FreezeManager {
    state: RwLock<FreezeState>,
    base_duration_secs: u64,
    max_duration_secs: u64,
}

#[derive(Debug)]
struct FreezeState {
    frozen: bool,
    reason: Option<String>,
    frozen_at: Option<Instant>,
    thaw_at: Option<Instant>,
    /// Number of consecutive freezes for exponential backoff.
    consecutive_freezes: u32,
    /// Permanent freeze (e.g., auth failure) — no auto-thaw.
    permanent: bool,
}

impl FreezeManager {
    /// Create a new freeze manager.
    pub fn new(base_duration_secs: u64, max_duration_secs: u64) -> Self {
        Self {
            state: RwLock::new(FreezeState {
                frozen: false,
                reason: None,
                frozen_at: None,
                thaw_at: None,
                consecutive_freezes: 0,
                permanent: false,
            }),
            base_duration_secs,
            max_duration_secs,
        }
    }

    fn read_state(&self) -> RwLockReadGuard<'_, FreezeState> {
        match self.state.read() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("recovering from poisoned provider freeze read lock");
                poisoned.into_inner()
            }
        }
    }

    fn write_state(&self) -> RwLockWriteGuard<'_, FreezeState> {
        match self.state.write() {
            Ok(guard) => guard,
            Err(poisoned) => {
                tracing::warn!("recovering from poisoned provider freeze write lock");
                poisoned.into_inner()
            }
        }
    }

    /// Check if the provider is currently frozen.
    pub fn is_frozen(&self) -> bool {
        let state = self.read_state();

        if !state.frozen {
            return false;
        }

        // Check if thaw time has passed (for non-permanent freezes).
        if let Some(thaw_at) = state.thaw_at {
            if Instant::now() >= thaw_at {
                // Time to thaw — but we need a write lock for that.
                // For now, report as still frozen; thaw will happen on next action.
                drop(state);
                return self.try_auto_thaw();
            }
        }

        true
    }

    /// Freeze the provider with a reason and optional explicit duration.
    ///
    /// If duration is `None`, the adaptive duration is calculated based
    /// on consecutive freezes.
    pub fn freeze(&self, reason: String, duration: Option<Duration>) {
        let mut state = self.write_state();
        // A temporary freeze must never downgrade an existing permanent freeze
        // (invalid key / exhausted quota / insufficient balance): those require
        // manual intervention, and a later transient error must not resurrect
        // the provider by giving it an auto-thaw time.
        if state.permanent {
            state.consecutive_freezes += 1;
            return;
        }
        state.consecutive_freezes += 1;

        // An explicit zero duration (e.g. a `retry-after: 0` header) would set
        // thaw_at to now and thaw on the very next check -- effectively no freeze,
        // letting us hammer the provider. Treat it like "no duration" and use the
        // adaptive backoff. Every duration is capped at the configured maximum so
        // an explicit value cannot exceed it (the type's documented contract).
        let max = Duration::from_secs(self.max_duration_secs);
        let target = duration
            .filter(|d| !d.is_zero())
            .unwrap_or_else(|| self.adaptive_duration(state.consecutive_freezes))
            .min(max);
        let thaw_at = Instant::now() + target;
        // A shorter freeze (a failed health ping, a late error from a call that
        // began before the freeze) must not cut short a longer one the provider
        // itself asked for, such as a one-hour Retry-After.
        if state.frozen && state.thaw_at.is_some_and(|existing| existing > thaw_at) {
            return;
        }
        state.frozen = true;
        state.reason = Some(reason);
        state.frozen_at = Some(Instant::now());
        state.thaw_at = Some(thaw_at);
        state.permanent = false;
    }

    /// Freeze permanently (e.g., authentication failure).
    pub fn freeze_permanent(&self, reason: String) {
        let mut state = self.write_state();
        state.frozen = true;
        state.reason = Some(reason);
        state.frozen_at = Some(Instant::now());
        state.thaw_at = None;
        state.permanent = true;
    }

    /// Manually thaw the provider.
    pub fn thaw(&self) {
        let mut state = self.write_state();
        state.frozen = false;
        state.reason = None;
        state.frozen_at = None;
        state.thaw_at = None;
        state.consecutive_freezes = 0;
        state.permanent = false;
    }

    /// Get freeze status information.
    pub fn status(&self) -> FreezeStatus {
        let state = self.read_state();
        // Report the *effective* frozen state: a non-permanent freeze whose
        // thaw time has passed is no longer frozen, even if `try_auto_thaw` has
        // not run yet. Returning the raw `state.frozen` showed an expired freeze
        // as still active (with a thaw_at in the past) to the GUI/TUI.
        let is_frozen =
            state.frozen && (state.permanent || state.thaw_at.is_none_or(|t| Instant::now() < t));
        FreezeStatus {
            is_frozen,
            reason: state.reason.clone(),
            frozen_since: state.frozen_at,
            thaw_at: state.thaw_at,
            consecutive_freezes: state.consecutive_freezes,
            permanent: state.permanent,
        }
    }

    /// Calculate adaptive freeze duration with exponential backoff.
    fn adaptive_duration(&self, consecutive: u32) -> Duration {
        let multiplier = 2u64.saturating_pow(consecutive.saturating_sub(1));
        let secs = self
            .base_duration_secs
            .saturating_mul(multiplier)
            .min(self.max_duration_secs);
        Duration::from_secs(secs)
    }

    /// Try to auto-thaw if the freeze duration has expired.
    /// Returns `false` if thawed, `true` if still frozen.
    fn try_auto_thaw(&self) -> bool {
        let mut state = self.write_state();
        if state.permanent {
            return true;
        }
        if let Some(thaw_at) = state.thaw_at {
            if Instant::now() >= thaw_at {
                state.frozen = false;
                state.reason = None;
                state.frozen_at = None;
                state.thaw_at = None;
                // Don't reset consecutive_freezes — that happens on manual thaw.
                return false;
            }
        }
        // Report the current frozen state rather than an unconditional `true`:
        // a provider that was concurrently thawed (via `thaw()`) between the
        // `is_frozen` read-lock release and this write lock has `frozen == false`
        // and `thaw_at == None`, and must be reported as thawed, not frozen for
        // one more selection.
        state.frozen
    }
}

/// Snapshot of freeze status.
#[derive(Debug, Clone)]
pub struct FreezeStatus {
    pub is_frozen: bool,
    pub reason: Option<String>,
    pub frozen_since: Option<Instant>,
    pub thaw_at: Option<Instant>,
    pub consecutive_freezes: u32,
    pub permanent: bool,
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[test]
    fn test_freeze_on_rate_limit() {
        let fm = FreezeManager::new(30, 3600);
        fm.freeze("rate limited".into(), Some(Duration::from_mins(1)));

        assert!(fm.is_frozen());
        let status = fm.status();
        assert!(status.is_frozen);
        assert_eq!(status.reason, Some("rate limited".into()));
        assert!(status.thaw_at.is_some());
    }

    #[test]
    fn shorter_freeze_does_not_cut_a_longer_one_short() {
        let fm = FreezeManager::new(30, 3600);
        fm.freeze("retry-after".into(), Some(Duration::from_hours(1)));
        let before = fm.status().thaw_at.unwrap();
        fm.freeze("health check failed".into(), None);
        let status = fm.status();
        assert_eq!(status.thaw_at, Some(before));
        assert_eq!(status.reason, Some("retry-after".into()));
        assert!(status.is_frozen);
        // A longer freeze still extends.
        let fm = FreezeManager::new(30, 7200);
        fm.freeze("short".into(), Some(Duration::from_mins(1)));
        fm.freeze("long".into(), Some(Duration::from_hours(2)));
        assert_eq!(fm.status().reason, Some("long".into()));
    }

    #[test]
    fn zero_retry_after_still_freezes() {
        // A `retry-after: 0` must not produce a no-op freeze (thaw_at == now);
        // it falls back to the adaptive backoff so we do not hammer the provider.
        let fm = FreezeManager::new(30, 3600);
        fm.freeze("rate limited".into(), Some(Duration::ZERO));
        assert!(fm.is_frozen(), "zero retry-after should still freeze");
        let status = fm.status();
        let held = status
            .thaw_at
            .unwrap()
            .duration_since(status.frozen_since.unwrap());
        assert!(
            held >= Duration::from_secs(1),
            "freeze window collapsed to zero"
        );
    }

    #[test]
    fn explicit_duration_is_capped_at_max() {
        // An explicit duration longer than the configured max is clamped.
        let fm = FreezeManager::new(30, 2);
        fm.freeze("rate limited".into(), Some(Duration::from_hours(1)));
        let status = fm.status();
        let held = status
            .thaw_at
            .unwrap()
            .duration_since(status.frozen_since.unwrap());
        assert!(
            held <= Duration::from_secs(3),
            "explicit duration not capped to max: {held:?}"
        );
    }

    #[test]
    fn test_freeze_on_auth_failure() {
        let fm = FreezeManager::new(30, 3600);
        fm.freeze_permanent("auth failed".into());

        assert!(fm.is_frozen());
        let status = fm.status();
        assert!(status.permanent);
        assert!(status.thaw_at.is_none());
    }

    #[test]
    fn temporary_freeze_does_not_downgrade_a_permanent_freeze() {
        let fm = FreezeManager::new(30, 3600);
        // Provider permanently frozen (e.g. invalid key).
        fm.freeze_permanent("invalid key".into());
        // A later transient error tries to freeze it for 5 minutes.
        fm.freeze("transient 500".into(), Some(Duration::from_mins(5)));

        let status = fm.status();
        assert!(status.permanent, "must stay permanently frozen");
        assert!(
            status.thaw_at.is_none(),
            "permanent freeze must not gain an auto-thaw time"
        );
        assert!(fm.is_frozen());
    }

    #[test]
    fn test_freeze_duration_adaptive() {
        let fm = FreezeManager::new(30, 3600);

        // First freeze: 30s
        let d1 = fm.adaptive_duration(1);
        assert_eq!(d1, Duration::from_secs(30));

        // Second: 60s
        let d2 = fm.adaptive_duration(2);
        assert_eq!(d2, Duration::from_mins(1));

        // Third: 120s
        let d3 = fm.adaptive_duration(3);
        assert_eq!(d3, Duration::from_mins(2));

        // Eventually capped at max
        let d10 = fm.adaptive_duration(10);
        assert_eq!(d10, Duration::from_hours(1));
    }

    #[test]
    fn test_freeze_duration_adaptive_saturates_before_max_cap() {
        let fm = FreezeManager::new(u64::MAX, u64::MAX);

        let duration = fm.adaptive_duration(2);

        assert_eq!(duration, Duration::from_secs(u64::MAX));
    }

    #[test]
    fn test_thaw_after_duration() {
        let fm = FreezeManager::new(30, 3600);
        // Freeze for a real but tiny duration; it should auto-thaw once it
        // elapses. (A *zero* duration is treated as no-duration -> adaptive
        // backoff; see `zero_retry_after_still_freezes`.)
        fm.freeze("test".into(), Some(Duration::from_millis(5)));

        std::thread::sleep(Duration::from_millis(20));
        assert!(
            !fm.is_frozen(),
            "should auto-thaw after the duration elapses"
        );
    }

    #[test]
    fn test_manual_freeze() {
        let fm = FreezeManager::new(30, 3600);
        fm.freeze("manual freeze".into(), None);

        assert!(fm.is_frozen());
        let status = fm.status();
        assert_eq!(status.reason, Some("manual freeze".into()));
    }

    #[test]
    fn test_manual_thaw() {
        let fm = FreezeManager::new(30, 3600);
        fm.freeze("test".into(), None);
        assert!(fm.is_frozen());

        fm.thaw();
        assert!(!fm.is_frozen());
        let status = fm.status();
        assert_eq!(status.consecutive_freezes, 0);
    }

    #[test]
    fn test_freeze_status_reporting() {
        let fm = FreezeManager::new(30, 3600);
        let status = fm.status();
        assert!(!status.is_frozen);
        assert!(status.reason.is_none());

        fm.freeze("test".into(), None);
        let status = fm.status();
        assert!(status.is_frozen);
        assert!(status.frozen_since.is_some());
        assert!(status.thaw_at.is_some());
    }

    #[test]
    fn test_consecutive_freezes_tracked() {
        let fm = FreezeManager::new(30, 3600);
        fm.freeze("first".into(), Some(Duration::from_secs(0)));
        std::thread::sleep(Duration::from_millis(1));
        fm.freeze("second".into(), Some(Duration::from_secs(0)));

        let status = fm.status();
        assert_eq!(status.consecutive_freezes, 2);
    }

    #[test]
    fn try_auto_thaw_reports_concurrently_thawed_provider_as_unfrozen() {
        let fm = FreezeManager::new(30, 3600);
        // Freeze with a future thaw time (non-permanent).
        fm.freeze("transient".into(), Some(Duration::from_secs(3600)));
        assert!(fm.is_frozen());

        // Simulate a concurrent manual thaw landing before try_auto_thaw runs:
        // state.frozen == false and thaw_at == None.
        fm.thaw();

        // The fallback must follow the actual frozen flag, not return an
        // unconditional `true`, so the thawed provider is immediately selectable.
        assert!(
            !fm.try_auto_thaw(),
            "concurrently-thawed provider must not report frozen"
        );
        assert!(!fm.is_frozen());
    }

    #[test]
    fn test_freeze_manager_recovers_from_poisoned_lock() {
        let fm = Arc::new(FreezeManager::new(30, 3600));
        let poisoned = Arc::clone(&fm);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.state.write().unwrap();
            panic!("poison freeze lock");
        })
        .join();

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            fm.freeze("after poison".into(), None);
            fm.is_frozen()
        }));
        assert!(matches!(result, Ok(true)));
    }
}
