//! Single-owner behavior of a schedules file: one long-lived scheduler owns
//! it, other processes read it without ticking and edit it only while no
//! owner runs.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hf_scheduler::TriggerConfig;

use super::{
    load_schedules, CampaignParams, CampaignScheduleSnapshot, CampaignScheduler,
    CampaignSchedulerError,
};
use crate::ServiceContainer;

/// Long enough for a probe to see a held lock, short enough to keep the
/// refusal tests fast.
const SHORT_WAIT: Duration = Duration::from_millis(100);

struct Fixture {
    directory: tempfile::TempDir,
    schedules_path: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let schedules_path = directory.path().join("schedules.json");
        Self {
            directory,
            schedules_path,
        }
    }

    fn params(&self) -> CampaignParams {
        CampaignParams {
            project: self.directory.path().display().to_string(),
            target: Some("parser".to_owned()),
            engine: "libfuzzer".to_owned(),
            lang: "c".to_owned(),
            duration_secs: 1,
            max_runs: None,
            max_total_secs: None,
            schedule_id: String::new(),
        }
    }

    async fn owner(&self) -> CampaignScheduler {
        CampaignScheduler::try_start(
            ServiceContainer::stubbed(),
            self.schedules_path.clone(),
            None,
        )
        .await
        .unwrap()
    }

    /// Persist one interval schedule that is overdue, so a scheduler that
    /// started ticking or ran missed-work recovery would rewrite its cursor.
    async fn seed_overdue_interval(&self) -> String {
        let editor = CampaignScheduler::try_open_for_edit(
            ServiceContainer::stubbed(),
            self.schedules_path.clone(),
        )
        .await
        .unwrap();
        let schedule = editor
            .try_create(
                "nightly",
                &self.params(),
                TriggerConfig::Interval { interval_secs: 60 },
            )
            .await
            .unwrap();
        drop(editor);
        let mut schedules = load_schedules(&self.schedules_path).unwrap();
        schedules[0].last_fire = Some(chrono::Utc::now() - chrono::Duration::hours(3));
        super::atomic_write_schedules(&self.schedules_path, &schedules).unwrap();
        schedule.id
    }
}

fn file_bytes(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

fn assert_owned_elsewhere(error: &CampaignSchedulerError) {
    assert!(
        matches!(error, CampaignSchedulerError::OwnedByAnotherProcess { .. }),
        "expected an ownership refusal, got {error}"
    );
    let message = error.to_string();
    assert!(
        message.contains("owned by a running oxfuzz server or desktop app"),
        "{message}"
    );
    assert!(message.contains("POST /schedule"), "{message}");
    assert!(message.contains("stop that process"), "{message}");
}

#[tokio::test]
async fn second_long_lived_scheduler_on_the_same_file_is_refused() {
    let fixture = Fixture::new();
    let owner = fixture.owner().await;

    let error = CampaignScheduler::try_start_with_owner_wait(
        ServiceContainer::stubbed(),
        fixture.schedules_path.clone(),
        None,
        SHORT_WAIT,
    )
    .await
    .err()
    .expect("a second owner must not share the schedules file");
    assert_owned_elsewhere(&error);

    owner.stop().await;
    drop(owner);
    let successor = fixture.owner().await;
    successor.stop().await;
}

#[tokio::test]
async fn stopping_a_scheduler_releases_ownership_of_its_file() {
    let fixture = Fixture::new();
    let owner = fixture.owner().await;
    owner.stop().await;

    let successor = CampaignScheduler::try_start_with_owner_wait(
        ServiceContainer::stubbed(),
        fixture.schedules_path.clone(),
        None,
        SHORT_WAIT,
    )
    .await
    .expect("a stopped scheduler no longer owns the file");
    successor.stop().await;
    drop(owner);
}

#[tokio::test]
async fn edit_open_is_refused_while_an_owner_holds_the_file() {
    let fixture = Fixture::new();
    let owner = fixture.owner().await;

    let error = CampaignScheduler::try_open_for_edit_with_owner_wait(
        ServiceContainer::stubbed(),
        fixture.schedules_path.clone(),
        SHORT_WAIT,
    )
    .await
    .err()
    .expect("an editor must not write behind a running owner");
    assert_owned_elsewhere(&error);
    assert!(
        owner.list_views().await.unwrap().is_empty(),
        "the refused editor changed nothing"
    );
    owner.stop().await;
}

#[tokio::test]
async fn edit_open_without_an_owner_persists_and_does_not_tick() {
    let fixture = Fixture::new();
    let editor = CampaignScheduler::try_open_for_edit(
        ServiceContainer::stubbed(),
        fixture.schedules_path.clone(),
    )
    .await
    .unwrap();
    let created = editor
        .try_create(
            "hourly",
            &fixture.params(),
            TriggerConfig::Interval {
                interval_secs: 3600,
            },
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let persisted = load_schedules(&fixture.schedules_path).unwrap();
    assert_eq!(persisted.len(), 1);
    assert_eq!(persisted[0].id, created.id);
    assert!(
        persisted[0].last_fire.is_none() && persisted[0].recovery_pending.is_none(),
        "an editor never fires or plans missed work"
    );
    assert_eq!(
        editor.runtime_status().state,
        super::SchedulerRuntimeStatus::Stopped,
        "an editor does not start the tick loop"
    );
    drop(editor);

    let owner = fixture.owner().await;
    let views = owner.list_views().await.unwrap();
    assert_eq!(views.len(), 1, "a later owner loads the edit");
    owner.stop().await;
}

#[tokio::test]
async fn snapshot_reads_persisted_state_without_changing_it() {
    let fixture = Fixture::new();
    let schedule_id = fixture.seed_overdue_interval().await;
    let state_path = fixture.directory.path().join("campaign_state.json");
    let schedules_before = file_bytes(&fixture.schedules_path);
    let state_before = file_bytes(&state_path);

    let snapshot =
        CampaignScheduleSnapshot::load(&ServiceContainer::stubbed(), &fixture.schedules_path)
            .unwrap();
    for _ in 0..2 {
        let views = snapshot.list_views().await.unwrap();
        assert_eq!(views.len(), 1);
        assert_eq!(views[0].id, schedule_id);
        assert!(snapshot.recent_executions(20).await.unwrap().is_empty());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(file_bytes(&fixture.schedules_path), schedules_before);
    assert_eq!(file_bytes(&state_path), state_before);
    // A snapshot takes no ownership: a long-lived owner starts beside it.
    let owner = CampaignScheduler::try_start_with_owner_wait(
        ServiceContainer::stubbed(),
        fixture.schedules_path.clone(),
        None,
        SHORT_WAIT,
    )
    .await
    .expect("a reader does not hold the owner lock");
    owner.stop().await;
}

#[tokio::test]
async fn snapshot_reads_while_an_owner_runs() {
    let fixture = Fixture::new();
    let owner = fixture.owner().await;
    owner
        .try_create(
            "owned",
            &fixture.params(),
            TriggerConfig::Interval {
                interval_secs: 3600,
            },
        )
        .await
        .unwrap();

    let snapshot =
        CampaignScheduleSnapshot::load(&ServiceContainer::stubbed(), &fixture.schedules_path)
            .unwrap();
    let views = snapshot.list_views().await.unwrap();
    assert_eq!(views.len(), 1);
    assert_eq!(views[0].name, "owned");
    owner.stop().await;
}

#[tokio::test]
async fn a_schedule_that_never_ran_is_reported_as_never_run() {
    let fixture = Fixture::new();
    let schedule_id = fixture.seed_overdue_interval().await;

    let snapshot =
        CampaignScheduleSnapshot::load(&ServiceContainer::stubbed(), &fixture.schedules_path)
            .unwrap();
    let view = snapshot.list_views().await.unwrap().remove(0);
    assert_eq!(view.id, schedule_id);
    assert!(
        view.last_fire.is_some(),
        "the persisted cursor is still exposed"
    );
    assert!(view.never_run, "no run and no recorded execution");

    let owner = fixture.owner().await;
    owner.stop().await;
    let view = owner.list_views().await.unwrap().remove(0);
    assert!(view.never_run, "the owner reports the same");
}
