//! Read-only view of persisted schedules for a process that does not own them.
//!
//! `oxfuzz schedule list`, `history`, and `recovery list` read what the owner
//! (a running server or desktop app, or nobody) last persisted. Opening a
//! [`super::CampaignScheduler`] for that would take ownership, plan missed
//! work, and tick; a snapshot reads the files and the database and writes
//! nothing.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use hf_scheduler::{OneTimeOccurrence, PersistenceError, Schedule, TriggerConfig};
use hf_storage::Store;

use crate::campaign_state::CampaignStateStore;
use crate::schedule_retirement::is_retired_campaign;
use crate::ServiceContainer;

use super::{
    campaign_state_path, latest_recorded_fires, load_schedules, occurrence_journal_error,
    recovery_view, row_to_occurrence, sort_recoveries, stored_execution_views, view_of,
    CampaignDurabilityStatus, CampaignSchedulerError, CampaignView, ExecutionView,
    OneTimeRecoveryView,
};

/// Persisted schedules, campaign progress, and history, read once.
pub struct CampaignScheduleSnapshot {
    schedules: Vec<Schedule>,
    state: CampaignStateStore,
    store: Option<Arc<Store>>,
}

impl CampaignScheduleSnapshot {
    /// Read the schedules at `store_path` and their campaign progress, with
    /// history from the container's database. Takes no lock and writes
    /// nothing, whether or not another process owns the file.
    ///
    /// # Errors
    /// Returns a state-file error when the schedules or campaign-state file
    /// exists but cannot be read or parsed.
    pub fn load(
        container: &ServiceContainer,
        store_path: &Path,
    ) -> Result<Self, CampaignSchedulerError> {
        let schedules = load_schedules(store_path)?
            .into_iter()
            // An owner archives retired-engine campaigns at startup; until
            // one has, they are not active schedules.
            .filter(|schedule| !is_retired_campaign(schedule))
            .collect();
        let state = CampaignStateStore::try_load(campaign_state_path(store_path))?;
        Ok(Self {
            schedules,
            state,
            store: container.store().cloned(),
        })
    }

    /// All persisted campaigns, as [`super::CampaignScheduler::list_views`]
    /// presents them.
    ///
    /// # Errors
    /// Returns a history or occurrence-journal error when the configured
    /// database cannot be read.
    pub async fn list_views(&self) -> Result<Vec<CampaignView>, CampaignSchedulerError> {
        let fires = latest_recorded_fires(self.store.as_deref()).await?;
        let occurrences = match &self.store {
            Some(store) => occurrences(store).await?,
            None => Vec::new(),
        };
        let now = chrono::Utc::now();
        Ok(self
            .schedules
            .iter()
            .map(|schedule| {
                view_of(
                    schedule,
                    self.state.snapshot(&schedule.id),
                    durability(schedule, &occurrences, now),
                    fires.get(&schedule.id).map(String::as_str),
                    now,
                )
            })
            .collect())
    }

    /// Recent persisted executions, newest first. Without a database there is
    /// no history outside the process that ran the campaigns.
    ///
    /// # Errors
    /// Returns a history error when the database cannot be read or a row
    /// cannot be decoded.
    pub async fn recent_executions(
        &self,
        limit: usize,
    ) -> Result<Vec<ExecutionView>, CampaignSchedulerError> {
        match &self.store {
            Some(store) => stored_execution_views(store, limit).await,
            None => Ok(Vec::new()),
        }
    }

    /// Expired, non-terminal one-time receipts that require acknowledgement.
    ///
    /// # Errors
    /// Returns an occurrence-journal error when no database is configured or
    /// the journal cannot be read or validated.
    pub async fn list_one_time_recoveries(
        &self,
    ) -> Result<Vec<OneTimeRecoveryView>, CampaignSchedulerError> {
        let Some(store) = &self.store else {
            return Err(CampaignSchedulerError::OccurrenceJournal(
                "SQLite storage is required for durable one-time scheduling".to_owned(),
            ));
        };
        let names: HashMap<String, String> = self
            .schedules
            .iter()
            .map(|schedule| (schedule.id.clone(), schedule.name.clone()))
            .collect();
        let now = chrono::Utc::now();
        let mut recoveries: Vec<_> = occurrences(store)
            .await?
            .into_iter()
            .filter(|occurrence| occurrence.recovery_eligible(now))
            .map(|occurrence| recovery_view(occurrence, &names))
            .collect();
        sort_recoveries(&mut recoveries);
        Ok(recoveries)
    }
}

async fn occurrences(store: &Store) -> Result<Vec<OneTimeOccurrence>, CampaignSchedulerError> {
    let rows = store
        .list_schedule_occurrences()
        .await
        .map_err(|error| occurrence_journal_error(PersistenceError::new(error.to_string())))?;
    rows.iter()
        .map(|row| row_to_occurrence(row).map_err(occurrence_journal_error))
        .collect()
}

/// The one-time state an owner derives at startup from the same receipts.
fn durability(
    schedule: &Schedule,
    occurrences: &[OneTimeOccurrence],
    now: chrono::DateTime<chrono::Utc>,
) -> CampaignDurabilityStatus {
    if !matches!(schedule.trigger, TriggerConfig::OneTime { .. }) {
        return CampaignDurabilityStatus::Ready;
    }
    match occurrences
        .iter()
        .find(|occurrence| occurrence.schedule_id == schedule.id)
    {
        Some(occurrence) if occurrence.recovery_eligible(now) => {
            CampaignDurabilityStatus::RecoveryRequired
        }
        Some(_) => CampaignDurabilityStatus::Consumed,
        None if schedule.last_fire.is_some() => CampaignDurabilityStatus::Consumed,
        None => CampaignDurabilityStatus::Ready,
    }
}
