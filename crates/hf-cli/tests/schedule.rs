//! Binary-level tests for `oxfuzz schedule`: a running server or desktop app
//! owns `schedules.json`, so the CLI reads it without starting a scheduler and
//! edits it only while no owner runs. Uses the standard isolation pattern: a
//! private `HF_APP_DIR`, `HF_DB_PATH`, `HF_WORKSPACE_DIR`, `HF_USE_DOCKER=0`.

use std::fs::{File, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::Output;

struct Fixture {
    directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        let fixture = Self {
            directory: tempfile::tempdir().expect("temporary fixture root"),
        };
        for name in ["app", "config", "workspace", "project"] {
            std::fs::create_dir_all(fixture.path(name)).unwrap();
        }
        fixture
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn schedules_path(&self) -> PathBuf {
        self.path("app").join("schedules.json")
    }

    fn oxfuzz(&self, args: &[&str]) -> Output {
        std::process::Command::new(env!("CARGO_BIN_EXE_oxfuzz"))
            .args(args)
            .env("HF_APP_DIR", self.path("app"))
            .env("HF_CONFIG_DIR", self.path("config"))
            .env("HF_DB_PATH", self.path("oxfuzz.db"))
            .env("HF_WORKSPACE_DIR", self.path("workspace"))
            .env("HF_USE_DOCKER", "0")
            .env_remove("HF_PROVIDER_API_KEY")
            .env_remove("HF_AUTO_APPROVE")
            .output()
            .expect("oxfuzz runs")
    }

    fn create(&self, name: &str, interval_secs: &str) -> Output {
        let project = self.path("project");
        self.oxfuzz(&[
            "schedule",
            "create",
            name,
            "--project",
            project.to_str().unwrap(),
            "--target",
            "parser",
            "--trigger-kind",
            "interval",
            "--trigger-value",
            interval_secs,
        ])
    }

    /// Hold the owner lock the way a running `oxfuzz serve` or desktop app
    /// does, from another process than the CLI under test.
    fn hold_owner_lock(&self) -> File {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.path("app").join(".schedules.json.owner.lock"))
            .unwrap();
        lock.try_lock().expect("no owner runs yet");
        lock
    }
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        stdout(output),
        stderr(output)
    );
}

fn read(path: &Path) -> Option<Vec<u8>> {
    std::fs::read(path).ok()
}

#[test]
fn schedule_read_commands_do_not_start_a_scheduler() {
    let fixture = Fixture::new();
    assert_success(&fixture.create("nightly", "60"));
    // Make the schedule overdue: a ticking scheduler, or its missed-work
    // recovery, would rewrite this cursor.
    let mut schedules: serde_json::Value =
        serde_json::from_slice(&read(&fixture.schedules_path()).unwrap()).unwrap();
    schedules[0]["last_fire"] = serde_json::json!("2026-01-01T00:00:00Z");
    std::fs::write(
        fixture.schedules_path(),
        serde_json::to_vec_pretty(&schedules).unwrap(),
    )
    .unwrap();
    let schedules_before = read(&fixture.schedules_path());
    let state_before = read(&fixture.path("app").join("campaign_state.json"));

    for args in [
        &["schedule", "list"][..],
        &["schedule", "list"][..],
        &["schedule", "history"][..],
        &["schedule", "recovery", "list"][..],
    ] {
        assert_success(&fixture.oxfuzz(args));
    }

    assert_eq!(read(&fixture.schedules_path()), schedules_before);
    assert_eq!(
        read(&fixture.path("app").join("campaign_state.json")),
        state_before
    );
}

#[test]
fn schedule_list_reports_a_schedule_that_never_ran_as_never() {
    let fixture = Fixture::new();
    assert_success(&fixture.create("hourly", "3600"));
    let mut schedules: serde_json::Value =
        serde_json::from_slice(&read(&fixture.schedules_path()).unwrap()).unwrap();
    // The cursor an interval anchors on is not a run.
    schedules[0]["last_fire"] = serde_json::json!("2026-01-01T00:00:00Z");
    std::fs::write(
        fixture.schedules_path(),
        serde_json::to_vec_pretty(&schedules).unwrap(),
    )
    .unwrap();

    let listed = fixture.oxfuzz(&["schedule", "list"]);
    assert_success(&listed);
    let line = stdout(&listed);
    assert!(line.contains("hourly"), "{line}");
    assert!(line.contains("last=never"), "{line}");
    assert!(!line.contains("last=2026-01-01"), "{line}");
    assert!(line.contains("next="), "{line}");
}

#[test]
fn schedule_mutation_is_refused_while_an_owner_runs() {
    let fixture = Fixture::new();
    assert_success(&fixture.create("existing", "3600"));
    let before = read(&fixture.schedules_path());
    let _owner = fixture.hold_owner_lock();

    let refused = fixture.create("behind-the-owner", "3600");
    assert!(!refused.status.success(), "{}", stdout(&refused));
    let message = stderr(&refused);
    assert!(
        message.contains("owned by a running oxfuzz server or desktop app"),
        "{message}"
    );
    assert!(message.contains("POST /schedule"), "{message}");
    assert!(message.contains("stop that process"), "{message}");
    assert_eq!(read(&fixture.schedules_path()), before);

    let listed = fixture.oxfuzz(&["schedule", "list"]);
    assert_success(&listed);
    assert!(stdout(&listed).contains("existing"), "reads still work");
}

#[test]
fn schedule_mutation_without_an_owner_writes_the_schedules_file() {
    let fixture = Fixture::new();
    let created = fixture.create("offline-edit", "3600");
    assert_success(&created);
    assert!(stdout(&created).contains("Created schedule 'offline-edit'."));

    let schedules: serde_json::Value =
        serde_json::from_slice(&read(&fixture.schedules_path()).unwrap()).unwrap();
    assert_eq!(schedules[0]["name"], "offline-edit");
    assert!(
        schedules[0]["last_fire"].is_null(),
        "an edit does not tick: {schedules}"
    );
    let id = schedules[0]["id"].as_str().unwrap().to_owned();

    let disabled = fixture.oxfuzz(&["schedule", "disable", &id]);
    assert_success(&disabled);
    let schedules: serde_json::Value =
        serde_json::from_slice(&read(&fixture.schedules_path()).unwrap()).unwrap();
    assert_eq!(schedules[0]["enabled"], false);
}

#[test]
fn schedule_create_passes_event_and_rate_settings_to_the_service() {
    let fixture = Fixture::new();
    let project = fixture.path("project");
    let create = |pattern: &str| {
        fixture.oxfuzz(&[
            "schedule",
            "create",
            "on-crash",
            "--project",
            project.to_str().unwrap(),
            "--trigger-kind",
            "event",
            "--trigger-value",
            "crash.found",
            "--debounce-secs",
            "30",
            "--filter-field",
            "payload.target",
            "--filter-pattern",
            pattern,
            "--max-executions-per-hour",
            "4",
        ])
    };

    let refused = create("[unclosed");
    assert!(!refused.status.success(), "{}", stdout(&refused));
    assert!(
        stderr(&refused).contains("filter pattern"),
        "{}",
        stderr(&refused)
    );

    assert_success(&create("parse_*"));
    let listed = fixture.oxfuzz(&["schedule", "list"]);
    assert_success(&listed);
    let line = stdout(&listed);
    for expected in ["debounce=30s", "filter=payload.target:parse_*", "max/h=4"] {
        assert!(line.contains(expected), "{expected}: {line}");
    }
}
