//! Schedule settings the engine enforces (event debounce, payload filter,
//! hourly execution cap) are set at creation, validated there, and shown back.

use std::sync::Arc;

use hf_scheduler::{EventFilter, TriggerConfig};
use hf_service::scheduler::{
    parse_trigger, CampaignParams, CampaignScheduler, CampaignSchedulerError, ScheduleOptions,
    EVENT_CRASH_FOUND, MAX_EVENT_DEBOUNCE_SECS,
};
use hf_service::ServiceContainer;

async fn scheduler() -> (CampaignScheduler, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let scheduler =
        CampaignScheduler::try_start(container, dir.path().join("schedules.json"), None)
            .await
            .expect("scheduler starts");
    (scheduler, dir)
}

fn params(dir: &tempfile::TempDir) -> CampaignParams {
    CampaignParams {
        project: dir.path().display().to_string(),
        duration_secs: 60,
        ..CampaignParams::default()
    }
}

fn event() -> TriggerConfig {
    parse_trigger("event", EVENT_CRASH_FOUND).unwrap()
}

fn filter_options(field: &str, pattern: &str) -> ScheduleOptions {
    ScheduleOptions {
        filter_field: Some(field.to_owned()),
        filter_pattern: Some(pattern.to_owned()),
        ..ScheduleOptions::default()
    }
}

#[tokio::test]
async fn event_options_are_stored_and_shown() {
    let (scheduler, dir) = scheduler().await;
    let options = ScheduleOptions {
        debounce_secs: Some(MAX_EVENT_DEBOUNCE_SECS),
        max_executions_per_hour: Some(4),
        ..filter_options("payload.target", "parse_*")
    };

    let schedule = scheduler
        .try_create_with_options("on crash", &params(&dir), event(), &options)
        .await
        .unwrap();

    let TriggerConfig::Event {
        debounce_secs,
        filter: Some(filter),
        ..
    } = &schedule.trigger
    else {
        panic!("expected a filtered event trigger: {:?}", schedule.trigger);
    };
    assert_eq!(*debounce_secs, MAX_EVENT_DEBOUNCE_SECS);
    assert_eq!(filter.field, "payload.target");
    assert_eq!(filter.pattern, "parse_*");
    assert_eq!(schedule.policies.max_executions_per_hour, 4);

    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("schedules.json")).unwrap()).unwrap();
    assert_eq!(persisted[0]["trigger"]["filter"]["pattern"], "parse_*");
    assert_eq!(persisted[0]["policies"]["max_executions_per_hour"], 4);

    let views = scheduler.list_views().await.unwrap();
    assert_eq!(views[0].debounce_secs, Some(MAX_EVENT_DEBOUNCE_SECS));
    assert!(matches!(
        &views[0].filter,
        Some(EventFilter { field, pattern }) if field == "payload.target" && pattern == "parse_*"
    ));
    assert_eq!(views[0].max_executions_per_hour, Some(4));
    scheduler.stop().await;
}

#[tokio::test]
async fn hourly_cap_applies_to_a_timed_trigger() {
    let (scheduler, dir) = scheduler().await;
    let options = ScheduleOptions {
        max_executions_per_hour: Some(2),
        ..ScheduleOptions::default()
    };

    let schedule = scheduler
        .try_create_with_options(
            "capped",
            &params(&dir),
            parse_trigger("interval", "3600").unwrap(),
            &options,
        )
        .await
        .unwrap();

    assert_eq!(schedule.policies.max_executions_per_hour, 2);
    let views = scheduler.list_views().await.unwrap();
    assert_eq!(views[0].max_executions_per_hour, Some(2));
    assert_eq!(views[0].debounce_secs, None);
    assert!(views[0].filter.is_none());
    scheduler.stop().await;
}

#[tokio::test]
async fn absent_and_zero_options_keep_the_previous_behavior() {
    let (scheduler, dir) = scheduler().await;
    let zero = ScheduleOptions {
        debounce_secs: Some(0),
        max_executions_per_hour: Some(0),
        ..ScheduleOptions::default()
    };
    let plain = scheduler
        .try_create("plain", &params(&dir), event())
        .await
        .unwrap();
    let zeroed = scheduler
        .try_create_with_options("zeroed", &params(&dir), event(), &zero)
        .await
        .unwrap();

    for schedule in [plain, zeroed] {
        assert!(matches!(
            schedule.trigger,
            TriggerConfig::Event {
                debounce_secs: 0,
                filter: None,
                ..
            }
        ));
        assert_eq!(schedule.policies.max_executions_per_hour, 0);
    }
    for view in scheduler.list_views().await.unwrap() {
        assert_eq!(view.debounce_secs, None);
        assert!(view.filter.is_none());
        assert_eq!(view.max_executions_per_hour, None);
    }
    scheduler.stop().await;
}

#[tokio::test]
async fn invalid_options_are_rejected_without_creating_a_schedule() {
    let (scheduler, dir) = scheduler().await;
    let debounce = |secs| ScheduleOptions {
        debounce_secs: Some(secs),
        ..ScheduleOptions::default()
    };
    let cases = [
        (
            parse_trigger("interval", "60").unwrap(),
            debounce(5),
            "event trigger",
        ),
        (
            parse_trigger("cron", "0 2 * * *").unwrap(),
            filter_options("payload.target", "*"),
            "event trigger",
        ),
        (
            parse_trigger("interval", "60").unwrap(),
            debounce(0),
            "event trigger",
        ),
        (
            event(),
            ScheduleOptions {
                filter_field: Some("payload.target".to_owned()),
                ..ScheduleOptions::default()
            },
            "together",
        ),
        (
            event(),
            ScheduleOptions {
                filter_pattern: Some("*".to_owned()),
                ..ScheduleOptions::default()
            },
            "together",
        ),
        (event(), filter_options("", "*"), "filter field"),
        (event(), filter_options("target", "*"), "filter field"),
        (
            event(),
            filter_options("payload.target", "[unclosed"),
            "filter pattern",
        ),
        (event(), debounce(MAX_EVENT_DEBOUNCE_SECS + 1), "debounce"),
        // A trigger built directly is held to the same rules.
        (
            TriggerConfig::Event {
                event_type: EVENT_CRASH_FOUND.to_owned(),
                debounce_secs: 0,
                filter: Some(EventFilter {
                    field: "payload.target".to_owned(),
                    pattern: "[unclosed".to_owned(),
                }),
            },
            ScheduleOptions::default(),
            "filter pattern",
        ),
    ];

    for (trigger, options, expected) in cases {
        let error = scheduler
            .try_create_with_options("bad", &params(&dir), trigger, &options)
            .await
            .unwrap_err();
        assert!(
            matches!(&error, CampaignSchedulerError::Validation(message) if message.contains(expected)),
            "{options:?}: {error}"
        );
    }
    assert!(scheduler.list_views().await.unwrap().is_empty());
    scheduler.stop().await;
}
