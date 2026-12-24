//! Tests for `ServiceContainer` construction and persistence wiring.

use std::sync::Arc;

use hf_service::ServiceContainer;

#[tokio::test]
async fn delete_corpus_entry_removes_the_managed_file_and_exact_row() {
    isolate_workspace();
    let project = tempfile::tempdir().unwrap();
    let workspace = hf_service::workspace_dir(project.path(), "delete_target");
    let corpus_dir = workspace.join("corpus");
    std::fs::create_dir_all(&corpus_dir).unwrap();
    let corpus_path = corpus_dir.join("seed");
    std::fs::write(&corpus_path, b"managed corpus input").unwrap();
    let corpus = hf_corpus::list(&corpus_dir).unwrap();
    let entry = corpus.entries.first().unwrap().clone();
    let target = stored_target(project.path(), "delete_target");
    let target_id = target.id;
    let other_project = tempfile::tempdir().unwrap();
    let other_workspace = hf_service::workspace_dir(other_project.path(), "other_delete_target");
    let other_corpus_dir = other_workspace.join("corpus");
    std::fs::create_dir_all(&other_corpus_dir).unwrap();
    let other_path = other_corpus_dir.join("same-seed");
    std::fs::write(&other_path, b"managed corpus input").unwrap();
    let other_entry = hf_corpus::list(&other_corpus_dir)
        .unwrap()
        .entries
        .remove(0);
    let other_target = stored_target(other_project.path(), "other_delete_target");
    let other_target_id = other_target.id;

    let db_dir = tempfile::tempdir().unwrap();
    let store = hf_storage::Store::connect(&db_dir.path().join("service.db"))
        .await
        .unwrap();
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    store
        .upsert_target(&other_target, chrono::Utc::now())
        .await
        .unwrap();
    store.upsert_corpus_entry(target_id, &entry).await.unwrap();
    store
        .upsert_corpus_entry(other_target_id, &other_entry)
        .await
        .unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::new(store.clone()));

    let project_entries = container
        .project_corpus_entries_with_targets(project.path())
        .await
        .unwrap();
    assert_eq!(project_entries.len(), 1);
    assert_eq!(project_entries[0].target_id, target_id);
    assert_eq!(project_entries[0].entry.sha256, entry.sha256);
    let browser_record = serde_json::to_value(&project_entries[0]).unwrap();
    assert_eq!(browser_record["target_id"], target_id.to_string());
    assert_eq!(browser_record["sha256"], entry.sha256);

    container
        .delete_corpus_entry(&entry.sha256, &entry.path)
        .await
        .unwrap();

    assert!(!corpus_path.exists());
    assert!(store
        .list_corpus_entries(target_id)
        .await
        .unwrap()
        .is_empty());
    assert!(other_path.is_file());
    assert_eq!(
        store
            .list_corpus_entries(other_target_id)
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(container
        .delete_project_corpus_entry(project.path(), other_target_id, &other_entry.sha256)
        .await
        .is_err());
    assert!(other_path.is_file());
    container
        .delete_project_corpus_entry(other_project.path(), other_target_id, &other_entry.sha256)
        .await
        .unwrap();
    assert!(!other_path.exists());
    assert!(store
        .list_corpus_entries(other_target_id)
        .await
        .unwrap()
        .is_empty());
}

/// Redirect the fuzz workspace to a temp dir for the duration of the test
/// process, so tests that compile harnesses / seed corpora don't pollute (or
/// collide with) the real per-user data dir now that the workspace is
/// persistent. `HF_WORKSPACE_DIR` takes precedence in `workspace_root`; the
/// `Once` sets it before any workspace-touching test proceeds.
fn isolate_workspace() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let root = std::env::temp_dir().join(format!(
            "oxfuzz_it_workspace_{}_{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::env::set_var("HF_WORKSPACE_DIR", &root);
        let initialized = hf_service::initialize_workspace_root()
            .expect("initialize managed integration-test workspace");
        assert_eq!(initialized, std::fs::canonicalize(&root).unwrap());
        assert!(root.join(".oxfuzz-workspace.json").is_file());
    });
}

fn stored_target(project: &std::path::Path, symbol: &str) -> hf_core::target::TargetCandidate {
    hf_core::target::TargetCandidate {
        id: uuid::Uuid::new_v4(),
        project_root: project.to_path_buf(),
        language: hf_core::target::TargetLanguage::C,
        symbol: symbol.to_owned(),
        kind: hf_core::target::TargetKind::Parser,
        location: hf_core::target::SourceLocation {
            file: std::path::PathBuf::from(format!("{symbol}.c")),
            line: 1,
            col: 1,
            end_line: None,
            end_col: None,
        },
        signature: Some(format!("int {symbol}(const char *, size_t)")),
        input_surface: hf_core::target::InputSurface::Bytes,
        complexity: 1,
        fit_score: 0.9,
        sanitizers: vec![hf_core::target::Sanitizer::Address],
        rationale: "test target".to_owned(),
        reachable_functions: Vec::new(),
        accumulated_complexity: 1,
    }
}

fn stored_harness(target_id: uuid::Uuid, symbol: &str) -> hf_core::harness::Harness {
    hf_core::harness::Harness {
        id: uuid::Uuid::new_v4(),
        target_id,
        engine: hf_core::engine::EngineKind::LibFuzzer,
        source: format!("int LLVMFuzzerTestOneInput(void) {{ return {symbol}[0]; }}"),
        language: hf_core::target::TargetLanguage::C,
        build_cmd: hf_core::harness::BuildCommand {
            compiler: "clang".to_owned(),
            args: Vec::new(),
            output: std::path::PathBuf::from(format!("fuzz_{symbol}")),
            extra_flags: Vec::new(),
        },
        sanitizer: hf_core::target::Sanitizer::Address,
        status: hf_core::harness::HarnessStatus::Promoted,
        smoke_run: Some(hf_core::harness::SmokeRunSummary {
            duration_secs: 60,
            execs_per_sec: 10.0,
            crashes: 0,
            passed: true,
            source_sha256: None,
            binary_sha256: None,
            run_id: None,
        }),
        custom_mutator: None,
        cmplog: None,
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    format!("{:x}", sha2::Sha256::digest(bytes))
}

fn stored_run(
    project: &std::path::Path,
    harness_id: uuid::Uuid,
    started_at: chrono::DateTime<chrono::Utc>,
) -> hf_storage::RunRecord {
    let mut run = hf_storage::RunRecord::new(
        project.to_string_lossy(),
        hf_core::engine::EngineKind::LibFuzzer,
        Some(hf_core::engine::FuzzRunConfig {
            harness_id,
            engine: hf_core::engine::EngineKind::LibFuzzer,
            duration: Some(std::time::Duration::from_mins(1)),
            max_mem_mb: 512,
            max_cpus: 1,
            seed_corpus: None,
            sanitizer: hf_core::target::Sanitizer::Address,
            env: Vec::new(),
            extra_args: Vec::new(),
            seed: None,
            replay_of: None,
            input_manifest_sha256: None,
            input_timeout: None,
            resume: false,
            cmplog: false,
            stdin_input: false,
            fuzz_test: None,
        }),
        started_at,
    );
    run.status = hf_storage::RunStatus::Done;
    run.ended_at = Some(started_at);
    run
}

fn stored_crash(run_id: uuid::Uuid, target_id: uuid::Uuid, marker: &str) -> hf_core::crash::Crash {
    hf_core::crash::Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: uuid::Uuid::new_v4(),
        run_id,
        target_id,
        input_path: std::path::PathBuf::from(format!("out/crash-{marker}")),
        stack_signature: format!("stack-{marker}"),
        kind: hf_core::crash::CrashKind::Asan,
        summary: format!("{marker} crash summary"),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: hf_core::crash::CrashOrigin::Unknown,
    }
}

/// A runtime whose streamed command blocks until the run is cancelled, so a
/// test can observe and drive the cancellation path deterministically.
#[derive(Default)]
struct BlockingRuntime {
    sandbox_options: std::sync::Mutex<Vec<hf_core::runtime::SandboxOptions>>,
}

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for BlockingRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: "DONE exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn run_command_streaming(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
        cancel: &tokio_util::sync::CancellationToken,
        _on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        // Run until the caller cancels, mimicking a live fuzzer.
        cancel.cancelled().await;
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Cancelled,
        })
    }

    async fn run_command_streaming_opts(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        limits: &hf_core::runtime::ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
        cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        self.sandbox_options.lock().unwrap().push(opts.clone());
        self.run_command_streaming(cmd, cwd, limits, cancel, on_line)
            .await
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

/// A runtime that lets the test observe the monitor's first retained tick,
/// then fails the admitted sandbox invocation.
#[cfg(feature = "campaign-health")]
#[derive(Default)]
struct FailingStreamingRuntime {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[async_trait::async_trait]
#[cfg(feature = "campaign-health")]
impl hf_core::runtime::RuntimeAdapter for FailingStreamingRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: "DONE exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn run_command_streaming(
        &self,
        _cmd: &[String],
        _cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
        _cancel: &tokio_util::sync::CancellationToken,
        _on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        self.entered.notify_one();
        self.release.notified().await;
        Err(hf_core::error::ClassifiedError::Sandbox(
            "synthetic admitted runtime failure".to_owned(),
        ))
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

#[tokio::test]
#[cfg(feature = "campaign-health")]
async fn admitted_runtime_failure_awaits_final_health_without_replacing_the_error() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("failed_health_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_entry";
    fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_entry(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();
    let workspace = hf_service::workspace_dir(&project, target);
    fs::create_dir_all(workspace.join("corpus")).unwrap();
    fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("failed-health.db"))
            .await
            .unwrap(),
    );
    let runtime = Arc::new(FailingStreamingRuntime::default());
    let container = Arc::new(
        ServiceContainer::new(
            runtime.clone(),
            Some(hf_test_utils::approving_harness_review_pool()),
        )
        .with_store(Arc::clone(&store)),
    );
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .unwrap();
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .unwrap();
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .unwrap();

    let run = {
        let container = Arc::clone(&container);
        let project = project.clone();
        tokio::spawn(async move {
            container
                .run_fuzzer(
                    &project,
                    target,
                    hf_core::engine::EngineKind::LibFuzzer,
                    60,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    &|_| {},
                    hf_service::AiPolicy::Auto,
                )
                .await
        })
    };
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        runtime.entered.notified(),
    )
    .await
    .expect("runtime entered");
    let run_id = container.active_run_ids()[0];
    for _ in 0..100 {
        if store.run_telemetry(run_id).await.unwrap().is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    runtime.release.notify_one();

    let error = tokio::time::timeout(std::time::Duration::from_secs(5), run)
        .await
        .expect("run returned")
        .expect("task joined")
        .expect_err("runtime failure remains visible");
    assert!(error
        .to_string()
        .contains("synthetic admitted runtime failure"));
    let retained = container.campaign_health_events(run_id).await.unwrap();
    assert!(retained.iter().any(|event| {
        event.condition == hf_service::HealthCondition::RunFailed && event.id.is_some()
    }));
    assert!(container.live_campaign_telemetry(run_id).is_none());
}

struct DiscoveryRuntime;

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for DiscoveryRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: "DONE cov: 8 exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn run_command_streaming_opts(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
        _cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        let corpus = opts
            .extra_mounts
            .iter()
            .find(|mount| mount.container_path.ends_with("/corpus"))
            .expect("run-local corpus mount");
        std::fs::write(corpus.host_path.join("discovered"), b"new coverage input").unwrap();
        on_line("#1 cov: 8 exec/s: 64");
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: "#1 cov: 8 exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

#[tokio::test]
async fn request_run_cancel_stops_an_in_flight_fuzz_run() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("cancel_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_entry";
    fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_entry(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();

    // run_fuzzer requires a compiled harness binary and a corpus dir.
    let workspace = hf_service::workspace_dir(&project, target);
    let corpus = workspace.join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("c.db"))
            .await
            .expect("connect store"),
    );
    let runtime = Arc::new(BlockingRuntime::default());
    let container = Arc::new(
        ServiceContainer::new(
            runtime.clone(),
            Some(hf_test_utils::approving_harness_review_pool()),
        )
        .with_store(Arc::clone(&store)),
    );
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .expect("compile harness");
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .expect("smoke harness");
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .expect("promote harness");

    // Start the run; it will block in the runtime until cancelled.
    let runner = {
        let container = Arc::clone(&container);
        let project = project.clone();
        tokio::spawn(async move {
            container
                .run_fuzzer(
                    &project,
                    target,
                    hf_core::engine::EngineKind::LibFuzzer,
                    60,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    &|_| {},
                    hf_service::AiPolicy::Auto,
                )
                .await
        })
    };

    // Wait for the run to register, then cancel it.
    let mut run_id = None;
    for _ in 0..200 {
        if let Some(id) = container.active_run_ids().into_iter().next() {
            run_id = Some(id);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let run_id = run_id.expect("run should register as active");
    #[cfg(feature = "campaign-health")]
    {
        let health = container
            .live_campaign_telemetry(run_id)
            .expect("campaign telemetry follows the durable run id");
        assert_eq!(
            (
                health.managed_invocations_expected,
                health.managed_invocations_alive,
            ),
            (1, 1)
        );
        let mut retained_health = None;
        for _ in 0..100 {
            retained_health = store.run_telemetry(run_id).await.unwrap();
            if retained_health.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            retained_health.is_some(),
            "the immediately ticking monitor must retain a snapshot"
        );
    }
    assert_eq!(
        container.request_run_cancel(run_id).await.unwrap(),
        hf_service::RunCancelOutcome::Accepted,
        "cancel should find the run"
    );

    // The run returns promptly and is recorded as cancelled.
    let summary = tokio::time::timeout(std::time::Duration::from_secs(5), runner)
        .await
        .expect("run should finish after cancel")
        .expect("task join")
        .expect("run_fuzzer ok");
    assert_eq!(summary.crashes, 0);
    assert_eq!(
        summary.termination,
        hf_core::runtime::CommandTermination::Cancelled
    );
    assert!(container.active_run_ids().is_empty(), "registry cleaned up");
    #[cfg(feature = "campaign-health")]
    {
        assert!(
            container.live_campaign_telemetry(run_id).is_none(),
            "completed run must leave no live telemetry entry"
        );
        assert!(
            store.run_telemetry(run_id).await.unwrap().is_some(),
            "the final retained snapshot survives live-state removal"
        );
    }

    let run = store.get_run(run_id).await.unwrap().expect("run persisted");
    assert_eq!(run.status, hf_storage::RunStatus::Cancelled);
    assert_eq!(run.harness_rev.as_deref().map(str::len), Some(64));
    assert_eq!(run.binary_rev.as_deref().map(str::len), Some(64));
    assert_eq!(
        run.sandbox_rev.as_deref(),
        Some(format!("docker-image-id-sha256:{}", "a".repeat(64)).as_str())
    );
    assert_eq!(
        run.evidence_dir.as_deref(),
        Some(format!("runs/{run_id}/out").as_str())
    );
    assert!(workspace.join(run.evidence_dir.unwrap()).is_dir());
    assert!(workspace
        .join(format!("runs/{run_id}/input/harness"))
        .is_file());

    let profiles = runtime.sandbox_options.lock().unwrap();
    let profile = profiles.last().expect("full run sandbox profile captured");
    assert_eq!(
        profile.image.as_deref(),
        Some(format!("sha256:{}", "a".repeat(64)).as_str())
    );
    assert!(profile.workspace_read_only);
    assert!(profile
        .extra_mounts
        .iter()
        .any(|mount| mount.container_path == format!("/work/runs/{run_id}/corpus")));
    assert!(
        profile
            .extra_mounts
            .iter()
            .all(|mount| { mount.host_path != corpus || mount.read_only }),
        "retained corpus must not be exposed writable"
    );
    assert!(profile
        .extra_mounts
        .iter()
        .any(|mount| mount.container_path == format!("/work/runs/{run_id}/out")));

    let _ = fs::remove_dir_all(&workspace);
}

#[tokio::test]
#[cfg(feature = "campaign-health")]
async fn terminal_status_write_failure_still_awaits_monitor_cleanup() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("status_failure_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_entry";
    fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_entry(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();
    let workspace = hf_service::workspace_dir(&project, target);
    fs::create_dir_all(workspace.join("corpus")).unwrap();
    fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("status-failure.db"))
            .await
            .unwrap(),
    );
    let container = Arc::new(
        ServiceContainer::new(
            Arc::new(BlockingRuntime::default()),
            Some(hf_test_utils::approving_harness_review_pool()),
        )
        .with_store(Arc::clone(&store)),
    );
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .unwrap();
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .unwrap();
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .unwrap();
    let runner = {
        let container = Arc::clone(&container);
        let project = project.clone();
        tokio::spawn(async move {
            container
                .run_fuzzer(
                    &project,
                    target,
                    hf_core::engine::EngineKind::LibFuzzer,
                    60,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    &|_| {},
                    hf_service::AiPolicy::Auto,
                )
                .await
        })
    };
    let run_id = loop {
        if let Some(run_id) = container.active_run_ids().into_iter().next() {
            if store.run_telemetry(run_id).await.unwrap().is_some() {
                break run_id;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    sqlx::query(
        "CREATE TRIGGER reject_terminal_status
         BEFORE UPDATE OF status ON runs
         WHEN OLD.status = 'running' AND NEW.status != 'running'
         BEGIN SELECT RAISE(ABORT, 'controlled terminal status failure'); END",
    )
    .execute(store.pool())
    .await
    .unwrap();
    assert_eq!(
        container.request_run_cancel(run_id).await.unwrap(),
        hf_service::RunCancelOutcome::Accepted
    );

    let error = tokio::time::timeout(std::time::Duration::from_secs(5), runner)
        .await
        .expect("run returned")
        .expect("task joined")
        .expect_err("terminal status write must remain visible");
    assert!(error
        .to_string()
        .contains("controlled terminal status failure"));
    let retained = store.run_telemetry(run_id).await.unwrap().unwrap();
    assert_eq!(retained.managed_invocations_expected, 0);
    assert_eq!(retained.managed_invocations_alive, 0);
    assert!(container.live_campaign_telemetry(run_id).is_none());
}

/// A runtime whose streamed fuzz command reports progress and is then killed at
/// the sandbox wall-clock cap. Non-streaming commands still complete, so the
/// harness compile/smoke/promote setup a run needs is unaffected.
#[derive(Default)]
struct TimedOutRuntime;

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for TimedOutRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: "DONE exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn run_command_streaming(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
        _cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        // Real stats lines the fuzzer printed before the cap fired.
        on_line("#1024 pulse cov: 137 exec/s: 512");
        Ok(hf_core::runtime::CommandResult {
            exit_code: -1,
            stdout: String::new(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::TimedOut,
        })
    }

    async fn run_command_streaming_opts(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        limits: &hf_core::runtime::ResourceLimits,
        _opts: &hf_core::runtime::SandboxOptions,
        cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        self.run_command_streaming(cmd, cwd, limits, cancel, on_line)
            .await
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

/// A run killed at the sandbox wall-clock cap keeps the evidence it produced.
///
/// The cap is a backstop over the fuzzer's own self-limit, so reaching it means
/// the fuzzer overran its budget -- during a slow corpus load or a sanitizer
/// leak check at exit -- not that the coverage it already reported is fiction.
/// Discarding it lost a whole campaign's measurement. The run is still not a
/// clean completion, so it stays recorded as failed.
#[tokio::test]
async fn a_wall_clock_killed_run_persists_the_coverage_it_measured() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("timeout_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_entry";
    fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_entry(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();

    let workspace = hf_service::workspace_dir(&project, target);
    let corpus = workspace.join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("t.db"))
            .await
            .expect("connect store"),
    );
    let container = Arc::new(
        ServiceContainer::new(
            Arc::new(TimedOutRuntime),
            Some(hf_test_utils::approving_harness_review_pool()),
        )
        .with_store(Arc::clone(&store)),
    );
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .expect("compile harness");
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .expect("smoke harness");
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .expect("promote harness");

    let summary = container
        .run_fuzzer(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            60,
            None,
            None,
            None,
            None,
            None,
            None,
            &|_| {},
            hf_service::AiPolicy::Auto,
        )
        .await
        .expect("a wall-clock kill is not a lost run");

    assert_eq!(
        summary.termination,
        hf_core::runtime::CommandTermination::TimedOut
    );
    assert_eq!(summary.edges, 137, "the measured edge count must survive");

    let run = store
        .get_run(summary.run_id)
        .await
        .unwrap()
        .expect("run persisted");
    assert_eq!(
        run.status,
        hf_storage::RunStatus::Failed,
        "a wall-clock kill is not a clean completion"
    );
    assert_eq!(run.edges, Some(137), "edges must be durable, not NULL");
    assert!(run.execs.is_some(), "execs must be durable, not NULL");
    assert!(
        run.evidence_dir.is_some(),
        "the run's evidence directory must still be recorded"
    );

    let _ = fs::remove_dir_all(&workspace);
}

/// The lifecycle status a background launch reports for a run killed at the
/// sandbox wall-clock cap is the status the run is stored with.
#[tokio::test]
async fn a_wall_clock_killed_background_run_reports_the_status_it_is_stored_with() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("timeout_background_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_capped";
    fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_capped(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();
    let workspace = hf_service::workspace_dir(&project, target);
    fs::create_dir_all(workspace.join("corpus")).unwrap();
    fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("t.db"))
            .await
            .expect("connect store"),
    );
    let container = ServiceContainer::new(
        Arc::new(TimedOutRuntime),
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(Arc::clone(&store));
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .expect("compile harness");
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .expect("smoke harness");
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .expect("promote harness");

    let (terminal_tx, terminal_rx) = tokio::sync::oneshot::channel();
    let terminal_tx = Arc::new(std::sync::Mutex::new(Some(terminal_tx)));
    let status_sink = Arc::new(
        move |run_id: uuid::Uuid, status: hf_service::RunLifecycleStatus| {
            if status != hf_service::RunLifecycleStatus::Running {
                if let Some(sender) = terminal_tx.lock().unwrap().take() {
                    let _ = sender.send((run_id, status));
                }
            }
        },
    );
    let run_id = container
        .start_fuzzer(
            project.clone(),
            target.to_owned(),
            hf_core::engine::EngineKind::LibFuzzer,
            60,
            None,
            hf_service::FuzzRunOptions::default(),
            hf_service::AiPolicy::Auto,
            Arc::new(|_, _| {}),
            status_sink,
        )
        .await
        .expect("background run should start");

    let terminal = tokio::time::timeout(std::time::Duration::from_secs(10), terminal_rx)
        .await
        .expect("terminal callback should arrive")
        .expect("terminal sender should remain alive");
    let stored = store
        .get_run(run_id)
        .await
        .unwrap()
        .expect("run persisted")
        .status;
    assert_eq!(stored, hf_storage::RunStatus::Failed);
    assert_eq!(
        terminal,
        (run_id, hf_service::RunLifecycleStatus::Failed),
        "the reported status must match the stored one"
    );

    let _ = fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn background_start_returns_a_durable_cancellable_run_id() {
    use std::fs;

    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("background_start_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_background";
    fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_background(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();

    let workspace = hf_service::workspace_dir(&project, target);
    fs::create_dir_all(workspace.join("corpus")).unwrap();
    fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("background.db"))
            .await
            .expect("connect store"),
    );
    let container = ServiceContainer::new(
        Arc::new(BlockingRuntime::default()),
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(Arc::clone(&store));
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .expect("compile harness");
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .expect("smoke harness");
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .expect("promote harness");

    let (terminal_tx, terminal_rx) = tokio::sync::oneshot::channel();
    let terminal_tx = Arc::new(std::sync::Mutex::new(Some(terminal_tx)));
    let statuses = Arc::new(std::sync::Mutex::new(Vec::new()));
    let status_sink = {
        let statuses = Arc::clone(&statuses);
        let terminal_tx = Arc::clone(&terminal_tx);
        Arc::new(
            move |run_id: uuid::Uuid, status: hf_service::RunLifecycleStatus| {
                statuses.lock().unwrap().push((run_id, status));
                if status != hf_service::RunLifecycleStatus::Running {
                    if let Some(sender) = terminal_tx.lock().unwrap().take() {
                        let _ = sender.send((run_id, status));
                    }
                }
            },
        )
    };
    let run_id = container
        .start_fuzzer(
            project.clone(),
            target.to_owned(),
            hf_core::engine::EngineKind::LibFuzzer,
            60,
            None,
            hf_service::FuzzRunOptions::default(),
            hf_service::AiPolicy::Auto,
            Arc::new(|_, _| {}),
            status_sink,
        )
        .await
        .expect("background run should reserve and start");

    let durable = store
        .get_run(run_id)
        .await
        .unwrap()
        .expect("returned id must already be durable");
    assert_eq!(durable.status, hf_storage::RunStatus::Running);
    let status = container
        .run_control_status(run_id)
        .await
        .unwrap()
        .expect("run status");
    assert_eq!(status.status, hf_service::RunLifecycleStatus::Running);
    assert!(status.active);
    assert_eq!(
        container.request_run_cancel(run_id).await.unwrap(),
        hf_service::RunCancelOutcome::Accepted
    );

    let terminal = tokio::time::timeout(std::time::Duration::from_secs(5), terminal_rx)
        .await
        .expect("terminal callback should arrive")
        .expect("terminal sender should remain alive");
    assert_eq!(
        terminal,
        (run_id, hf_service::RunLifecycleStatus::Cancelled)
    );
    let finished = container
        .run_control_status(run_id)
        .await
        .unwrap()
        .expect("finished run status");
    assert_eq!(finished.status, hf_service::RunLifecycleStatus::Cancelled);
    assert!(!finished.active);
    assert_eq!(
        container.request_run_cancel(run_id).await.unwrap(),
        hf_service::RunCancelOutcome::Inactive
    );
    assert_eq!(
        container
            .request_run_cancel(uuid::Uuid::new_v4())
            .await
            .unwrap(),
        hf_service::RunCancelOutcome::NotFound
    );

    let observed = statuses.lock().unwrap();
    assert_eq!(
        observed.first(),
        Some(&(run_id, hf_service::RunLifecycleStatus::Running))
    );
    assert_eq!(
        observed.last(),
        Some(&(run_id, hf_service::RunLifecycleStatus::Cancelled))
    );
    let _ = fs::remove_dir_all(workspace);
}

#[tokio::test]
async fn completed_run_merges_discoveries_without_writable_live_corpus() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("merge-corpus-project");
    std::fs::create_dir_all(&project).unwrap();
    let target = "parse_merge";
    std::fs::write(
        project.join("parse.c"),
        "int parse_merge(const unsigned char *data, unsigned long size) { return size && data[0]; }",
    )
    .unwrap();
    let workspace = hf_service::workspace_dir(&project, target);
    let corpus = workspace.join("corpus");
    std::fs::create_dir_all(&corpus).unwrap();
    std::fs::write(corpus.join("seed"), b"retained seed").unwrap();
    std::fs::write(workspace.join(format!("fuzz_{target}")), b"approved binary").unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("merge.db"))
            .await
            .unwrap(),
    );
    let container = ServiceContainer::new(
        Arc::new(DiscoveryRuntime),
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(Arc::clone(&store));
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .unwrap();
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .unwrap();
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .unwrap();

    let summary = container
        .run_fuzzer(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            1,
            None,
            None,
            None,
            None,
            None,
            None,
            &|_| {},
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();

    assert_eq!(
        std::fs::read(corpus.join("discovered")).unwrap(),
        b"new coverage input"
    );
    let persisted = store.list_all_corpus_entries_with_targets().await.unwrap();
    let discovered = std::fs::canonicalize(corpus.join("discovered")).unwrap();
    assert!(
        persisted.iter().any(|(_, entry)| entry.path == discovered),
        "persisted corpus rows: {persisted:?}"
    );
    assert_eq!(
        store.get_run(summary.run_id).await.unwrap().unwrap().status,
        hf_storage::RunStatus::Done
    );
}

#[tokio::test]
async fn store_wiring_is_optional() {
    let rt = Arc::new(hf_runtime::StubRuntime);

    // A plain container has no store and no provider pool.
    let bare = ServiceContainer::new(rt.clone(), None);
    assert!(bare.store().is_none());
    assert!(bare.provider_pool().is_none());

    // Attaching a store makes it observable through the accessor.
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("t.db"))
            .await
            .expect("connect store"),
    );
    let with_store = ServiceContainer::new(rt, None).with_store(store);
    assert!(with_store.store().is_some());
}

#[tokio::test]
async fn project_auto_revert_override_rejects_invalid_percentages() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("policy.db"))
            .await
            .expect("connect store"),
    );
    let container =
        ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None).with_store(store.clone());
    let project = dir.path().join("project");

    for invalid in [0.0, 100.1, f64::INFINITY, f64::NAN] {
        let result = container
            .set_project_auto_revert_override(&project, true, invalid, false)
            .await;
        assert!(result.is_err(), "invalid threshold {invalid} was accepted");
    }
    assert_eq!(
        store
            .project_auto_revert(&project.to_string_lossy())
            .await
            .unwrap(),
        None
    );
}

/// A no-op provider pool, just enough to occupy the container's pool cell.
struct MockPool;

#[async_trait::async_trait]
impl hf_core::provider::ProviderPool for MockPool {
    async fn chat_completion(
        &self,
        _request: &hf_core::provider::ChatRequest,
        _route: &hf_core::provider::RouteRequest,
    ) -> Result<hf_core::provider::ChatResponse, hf_core::provider::ProviderError> {
        Err(hf_core::provider::ProviderError::Other {
            message: "mock".to_owned(),
        })
    }
    async fn chat_completion_stream(
        &self,
        _request: &hf_core::provider::ChatRequest,
        _route: &hf_core::provider::RouteRequest,
    ) -> Result<hf_core::provider::ChatStreamResponse, hf_core::provider::ProviderError> {
        Err(hf_core::provider::ProviderError::Other {
            message: "mock".to_owned(),
        })
    }
    fn report_error(
        &self,
        _provider_id: &hf_core::types::ProviderId,
        _error: &hf_core::provider::ProviderError,
    ) {
    }
    async fn provider_statuses(&self) -> Vec<hf_core::provider::ProviderStatus> {
        Vec::new()
    }
    async fn freeze(&self, _provider_id: &hf_core::types::ProviderId, _reason: String) {}
    async fn thaw(
        &self,
        _provider_id: &hf_core::types::ProviderId,
    ) -> Result<(), hf_core::provider::ProviderError> {
        Ok(())
    }
}

/// Build a one-provider pool backed by the shared mock provider (the
/// `hf-test-utils` mock always carries the id "mock-provider").
fn mock_pool() -> Arc<dyn hf_core::provider::ProviderPool> {
    let provider: Arc<dyn hf_core::provider::LlmProvider> =
        Arc::new(hf_test_utils::mock_provider::MockProvider::fixed("ok"));
    Arc::new(hf_provider::ProviderPoolImpl::from_providers(
        vec![provider],
        &hf_provider::ProviderPoolConfig::default(),
    ))
}

#[tokio::test]
async fn thaw_provider_requires_a_configured_pool() {
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);

    let err = container.thaw_provider("mock-provider").await.unwrap_err();

    assert!(
        matches!(err, hf_service::ClassifiedError::Provider(_)),
        "expected a provider error when no pool is configured, got {err}"
    );
}

#[tokio::test]
async fn thaw_provider_rejects_an_unknown_provider_id() {
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), Some(mock_pool()));

    let err = container
        .thaw_provider("no-such-provider")
        .await
        .unwrap_err();

    assert!(
        matches!(err, hf_service::ClassifiedError::Validation(_)),
        "an unknown id is a client error, not a provider failure: got {err}"
    );
    assert!(err.to_string().contains("no-such-provider"));
}

#[tokio::test]
async fn thaw_provider_recovers_a_frozen_provider() {
    let pool = mock_pool();
    let pid = hf_core::types::ProviderId::from_string("mock-provider");
    pool.freeze(&pid, "test freeze".to_owned()).await;
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), Some(pool));

    assert!(container.provider_statuses().await[0].is_frozen);
    container.thaw_provider("mock-provider").await.unwrap();
    assert!(
        !container.provider_statuses().await[0].is_frozen,
        "a provider passing the health check must be thawed"
    );
}

#[tokio::test]
async fn session_turn_lock_is_shared_per_session_across_clones() {
    use hf_core::types::SessionId;

    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let clone = container.clone();
    let a = SessionId("session-a".to_owned());
    let b = SessionId("session-b".to_owned());

    // The same session resolves to the same underlying lock, even from a
    // different clone of the container -- so two turns on one session serialize.
    assert!(std::sync::Arc::ptr_eq(
        &container.session_turn_lock(&a),
        &clone.session_turn_lock(&a)
    ));
    // Distinct sessions get distinct locks -- so they still run concurrently.
    assert!(!std::sync::Arc::ptr_eq(
        &container.session_turn_lock(&a),
        &container.session_turn_lock(&b)
    ));
}

#[tokio::test]
async fn session_turn_lock_serializes_concurrent_holders() {
    use hf_core::types::SessionId;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let id = SessionId("busy".to_owned());
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_seen = Arc::new(AtomicUsize::new(0));

    let mut handles = Vec::new();
    for _ in 0..8 {
        let lock = container.session_turn_lock(&id);
        let in_flight = Arc::clone(&in_flight);
        let max_seen = Arc::clone(&max_seen);
        handles.push(tokio::spawn(async move {
            let _guard = lock.lock_owned().await;
            let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            max_seen.fetch_max(now, Ordering::SeqCst);
            tokio::task::yield_now().await;
            in_flight.fetch_sub(1, Ordering::SeqCst);
        }));
    }
    for h in handles {
        h.await.unwrap();
    }
    assert_eq!(
        max_seen.load(Ordering::SeqCst),
        1,
        "at most one turn per session may hold the lock at a time"
    );
}

#[tokio::test]
async fn provider_pool_swap_is_visible_across_container_clones() {
    // Live reload swaps the pool in a shared cell, so a change applied to one
    // handle must be observed by every clone (every consumer) -- the property
    // that lets a Settings save take effect app-wide without a restart.
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let clone = container.clone();
    assert!(clone.provider_pool().is_none(), "no provider initially");

    let updated = container.with_provider_pool(Arc::new(MockPool));
    assert!(updated.provider_pool().is_some());
    assert!(
        clone.provider_pool().is_some(),
        "the earlier clone observes the swapped-in pool"
    );
}

#[derive(Default)]
struct CorpusMinimizeRuntime {
    saw_minimize: std::sync::atomic::AtomicBool,
    saw_hardened_mounts: std::sync::atomic::AtomicBool,
    minimize_limits: std::sync::Mutex<Option<hf_core::runtime::ResourceLimits>>,
    minimize_run_root: std::sync::Mutex<Option<std::path::PathBuf>>,
}

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for CorpusMinimizeRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: "DONE exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn run_command_streaming_opts(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        limits: &hf_core::runtime::ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
        _cancel: &tokio_util::sync::CancellationToken,
        _on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        if cmd.iter().any(|arg| arg == "-merge=1") {
            self.saw_minimize
                .store(true, std::sync::atomic::Ordering::Relaxed);
            *self.minimize_limits.lock().unwrap() = Some(limits.clone());
            assert_ne!(cmd.first().map(String::as_str), Some("sh"));
            let output_container = cmd.get(2).expect("merge output argument");
            let corpus_container = cmd.get(3).expect("merge corpus argument");
            let output = opts
                .extra_mounts
                .iter()
                .find(|mount| &mount.container_path == output_container)
                .expect("run-owned merge output mount");
            let corpus = opts
                .extra_mounts
                .iter()
                .find(|mount| &mount.container_path == corpus_container)
                .expect("run-owned corpus snapshot mount");
            self.saw_hardened_mounts.store(
                opts.workspace_read_only
                    && corpus.read_only
                    && !output.read_only
                    && opts.max_file_size_bytes == Some(16 * 1024 * 1024),
                std::sync::atomic::Ordering::Relaxed,
            );
            *self.minimize_run_root.lock().unwrap() = output.host_path.parent().map(Into::into);
            std::fs::write(
                output.host_path.join("survivor"),
                std::fs::read(corpus.host_path.join("a")).unwrap(),
            )
            .unwrap();
        }
        self.run_command(cmd, cwd, limits).await
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

#[tokio::test]
async fn corpus_minimize_rejects_an_unqualified_harness() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("minimize_unqualified_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_unqualified";

    let workspace = hf_service::workspace_dir(&project, target);
    let corpus = workspace.join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(workspace.join("harness.c"), b"int main(){return 0;}").unwrap();
    fs::write(corpus.join("a"), b"aaa").unwrap();

    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let error = container
        .corpus_minimize(&project, target)
        .await
        .expect_err("minimization must require persisted qualification");

    assert!(error.to_string().contains("persistent service store"));
    assert!(corpus.join("a").exists());

    let _ = fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn corpus_minimize_uses_the_promoted_revision_and_an_isolated_snapshot() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("minimize_isolated_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_minimize";
    fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_minimize(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("minimize.db"))
            .await
            .unwrap(),
    );
    let runtime = Arc::new(CorpusMinimizeRuntime::default());
    let container = ServiceContainer::new(
        runtime.clone(),
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(Arc::clone(&store));
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .unwrap();
    let workspace = hf_service::workspace_dir(&project, target);
    let corpus = workspace.join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(corpus.join("a"), b"aaa").unwrap();
    fs::write(corpus.join("b"), b"bbb").unwrap();
    fs::write(
        workspace.join(format!("fuzz_{target}")),
        b"qualified binary",
    )
    .unwrap();
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .unwrap();
    let promoted = container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .unwrap();

    let outcome = container.corpus_minimize(&project, target).await.unwrap();

    assert_eq!(outcome.before, 2);
    assert_eq!(outcome.before_bytes, 6);
    assert_eq!(outcome.after, 1);
    assert_eq!(outcome.after_bytes, 3);
    assert!(runtime
        .saw_minimize
        .load(std::sync::atomic::Ordering::Relaxed));
    assert!(runtime
        .saw_hardened_mounts
        .load(std::sync::atomic::Ordering::Relaxed));
    let resolved = hf_service::config::resolve_fuzzing_run(
        Some(hf_core::engine::EngineKind::LibFuzzer),
        Some(300),
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .unwrap();
    let limits = runtime.minimize_limits.lock().unwrap().clone().unwrap();
    assert_eq!(limits.max_mem_mb, resolved.max_mem_mb);
    assert_eq!(limits.max_cpus, resolved.max_cpus);
    assert_eq!(limits.max_duration_secs, resolved.duration_secs);
    assert_eq!(fs::read(corpus.join("a")).unwrap(), b"aaa");
    assert!(!corpus.join("survivor").exists());
    assert!(!corpus.join("b").exists());
    assert_eq!(hf_corpus::list(&corpus).unwrap().entries.len(), 1);
    assert_eq!(
        store
            .list_corpus_entries(promoted.target_id)
            .await
            .unwrap()
            .len(),
        1
    );
    let minimize_run_root = runtime.minimize_run_root.lock().unwrap().clone().unwrap();
    assert!(
        !minimize_run_root.exists(),
        "disposable minimization staging should be removed"
    );

    let _ = fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn system_snapshot_reports_memory_and_empty_providers_without_a_pool() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("s.db"))
            .await
            .expect("connect store"),
    );
    let container =
        ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None).with_store(store);

    let snap = container
        .system_snapshot()
        .await
        .expect("diagnostics snapshot");

    // No provider pool -> no provider cards; active agent pool empty by default.
    assert!(snap.providers.is_empty());
    assert_eq!(snap.agents.active_instances, 0);
    assert!(snap.agents.instances.is_empty());
    assert_eq!(
        snap.agents.registered_definitions,
        container.list_agent_definitions().len(),
        "the service snapshot owns the configured agent roster"
    );
    // Memory counters are real and start at zero on a fresh store.
    assert_eq!(snap.memory.pending_runs, 0);
    assert_eq!(snap.memory.targets, 0);
    assert_eq!(snap.memory.crashes, 0);
}

#[tokio::test]
async fn deleting_a_terminal_run_removes_its_exact_evidence_directory() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("delete-run-project");
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("runs.db"))
            .await
            .unwrap(),
    );
    let target = stored_target(&project, "parse_delete");
    let harness = stored_harness(target.id, &target.symbol);
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    store.upsert_harness(&harness).await.unwrap();
    let mut run = stored_run(&project, harness.id, chrono::Utc::now());
    run.evidence_dir = Some(
        std::path::PathBuf::from("runs")
            .join(run.id.to_string())
            .join("out")
            .to_string_lossy()
            .into_owned(),
    );
    store.insert_run(&run).await.unwrap();
    let root = hf_service::workspace_dir(&project, &target.symbol)
        .join("runs")
        .join(run.id.to_string());
    std::fs::create_dir_all(root.join("out")).unwrap();
    std::fs::write(root.join("out/crash-1"), b"evidence").unwrap();

    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));
    container.delete_run(&run.id.to_string()).await.unwrap();

    assert!(store.get_run(run.id).await.unwrap().is_none());
    assert!(!root.exists());
}

async fn qualified_run_deletion_fixture(
    name: &str,
    valid_corpus_provenance: bool,
) -> (
    ServiceContainer,
    tempfile::TempDir,
    Arc<hf_storage::Store>,
    hf_storage::RunRecord,
    std::path::PathBuf,
) {
    isolate_workspace();
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join(name);
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(directory.path().join("runs.db"))
            .await
            .unwrap(),
    );
    let target = stored_target(&project, "parse_work_order");
    let harness = stored_harness(target.id, &target.symbol);
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    store.upsert_harness(&harness).await.unwrap();
    let selector = format!(
        "{}::{}",
        target.location.file.to_string_lossy(),
        target.symbol
    );
    let workspace = hf_service::workspace_dir(&project, &selector);
    let mut run = stored_run(&project, harness.id, chrono::Utc::now());
    run.config.as_mut().unwrap().seed_corpus = Some(if valid_corpus_provenance {
        workspace.join("corpus")
    } else {
        directory.path().join("unmanaged-corpus")
    });
    run.evidence_dir = Some(
        std::path::PathBuf::from("runs")
            .join(run.id.to_string())
            .join("out")
            .to_string_lossy()
            .into_owned(),
    );
    store.insert_run(&run).await.unwrap();
    let evidence_root = workspace.join("runs").join(run.id.to_string());
    std::fs::create_dir_all(evidence_root.join("out")).unwrap();
    std::fs::write(evidence_root.join("out/crash-1"), b"qualified evidence").unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));
    (container, directory, store, run, evidence_root)
}

#[tokio::test]
async fn qualified_run_delete_removes_the_retained_work_order_evidence() {
    let (container, _directory, store, run, evidence_root) =
        qualified_run_deletion_fixture("delete-qualified-run", true).await;

    container.delete_run(&run.id.to_string()).await.unwrap();

    assert!(store.get_run(run.id).await.unwrap().is_none());
    assert!(!evidence_root.exists());
}

#[tokio::test]
async fn qualified_run_clear_removes_the_retained_work_order_evidence() {
    let (container, _directory, store, run, evidence_root) =
        qualified_run_deletion_fixture("clear-qualified-run", true).await;

    container.clear_all_runs().await.unwrap();

    assert!(store.get_run(run.id).await.unwrap().is_none());
    assert!(!evidence_root.exists());
}

#[tokio::test]
async fn qualified_run_delete_refuses_invalid_corpus_before_mutation() {
    let (container, _directory, store, run, evidence_root) =
        qualified_run_deletion_fixture("delete-invalid-qualified-run", false).await;

    let error = container
        .delete_run(&run.id.to_string())
        .await
        .unwrap_err()
        .to_string();

    assert!(error.contains("retained corpus path does not identify a workspace"));
    assert!(store.get_run(run.id).await.unwrap().is_some());
    assert!(evidence_root.join("out/crash-1").is_file());
}

#[tokio::test]
async fn qualified_run_clear_refuses_invalid_corpus_before_mutation() {
    let (container, _directory, store, run, evidence_root) =
        qualified_run_deletion_fixture("clear-invalid-qualified-run", false).await;

    let error = container.clear_all_runs().await.unwrap_err().to_string();

    assert!(error.contains("retained corpus path does not identify a workspace"));
    assert!(store.get_run(run.id).await.unwrap().is_some());
    assert!(evidence_root.join("out/crash-1").is_file());
}

#[tokio::test]
async fn run_deletion_rejects_live_and_qualification_records() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("protected-run-project");
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("protected.db"))
            .await
            .unwrap(),
    );
    let target = stored_target(&project, "parse_protected");
    let mut harness = stored_harness(target.id, &target.symbol);
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();

    let mut live = stored_run(&project, harness.id, chrono::Utc::now());
    live.status = hf_storage::RunStatus::Running;
    store.insert_run(&live).await.unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));
    assert!(container.delete_run(&live.id.to_string()).await.is_err());
    assert!(store.get_run(live.id).await.unwrap().is_some());

    let qualification = stored_run(&project, harness.id, chrono::Utc::now());
    harness.smoke_run.as_mut().unwrap().run_id = Some(qualification.id);
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&qualification).await.unwrap();
    assert!(container
        .delete_run(&qualification.id.to_string())
        .await
        .is_err());
    assert!(store.get_run(qualification.id).await.unwrap().is_some());
}

#[tokio::test]
async fn clearing_runs_keeps_qualification_evidence_and_deletes_the_rest() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("partial-clear-project");
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("partial.db"))
            .await
            .unwrap(),
    );
    let target = stored_target(&project, "parse_partial");
    let mut harness = stored_harness(target.id, &target.symbol);
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    let qualification = stored_run(&project, harness.id, chrono::Utc::now());
    let ordinary = stored_run(&project, harness.id, chrono::Utc::now());
    harness.smoke_run.as_mut().unwrap().run_id = Some(qualification.id);
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&qualification).await.unwrap();
    store.insert_run(&ordinary).await.unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));

    let outcome = container.clear_all_runs().await.unwrap();

    assert_eq!(outcome.cleared, 1);
    assert_eq!(outcome.kept.len(), 1);
    assert_eq!(outcome.kept[0].run_id, qualification.id);
    assert!(store.get_run(ordinary.id).await.unwrap().is_none());
    assert!(store.get_run(qualification.id).await.unwrap().is_some());
}

#[tokio::test]
async fn verify_regressions_replays_stored_crash_inputs() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("regress_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "demo";

    // A workspace with a harness binary and a staged crash input.
    let ws = hf_service::workspace_dir(&project, target);
    let out = ws.join("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(ws.join(format!("fuzz_{target}")), b"bin").unwrap();
    fs::write(out.join("crash-1"), b"boom").unwrap();

    // Stub runtime cannot reproduce, so the replay is retained as inconclusive
    // rather than being misreported as fixed.
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let results = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        container.verify_regressions(&project, target),
    )
    .await
    .expect("regression replay must not recursively acquire its workspace lease")
    .unwrap();
    assert_eq!(results.len(), 1, "the staged crash input is replayed");
    assert!(!results[0].verified);
    assert!(!results[0].still_crashes);
    assert!(results[0].summary.contains("inconclusive"));
    assert!(results[0].input.ends_with("crash-1"));

    // Without a compiled harness it errors clearly.
    let bare = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let err = bare.verify_regressions(&project, "missing").await;
    assert!(err.is_err());

    let _ = fs::remove_dir_all(&ws);
}

/// A runtime whose crash replay is scripted by the input filename: an input
/// whose name contains `regress` still faults (an `ASan` trace), any other input
/// replays cleanly. Lets `verify_regressions` exercise both terminal outcomes.
struct RegressionReplayRuntime;

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for RegressionReplayRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
        _opts: &hf_core::runtime::SandboxOptions,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        // Crash replay is `[binary, input]`; script it by the input name.
        let input = cmd.get(1).map(String::as_str).unwrap_or_default();
        let (exit_code, stderr) = if input.contains("regress") {
            (
                1,
                "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n\
                 SUMMARY: AddressSanitizer: heap-buffer-overflow in parse\n"
                    .to_owned(),
            )
        } else {
            (0, "Executed replay in 2 ms\nDone 1 runs\n".to_owned())
        };
        Ok(hf_core::runtime::CommandResult {
            exit_code,
            stdout: String::new(),
            stderr,
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

/// A runtime whose crash replay exits cleanly after echoing the path of the
/// input it was given, as the honggfuzz standalone driver does.
struct EchoingCleanReplayRuntime;

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for EchoingCleanReplayRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        self.run_command_opts(
            cmd,
            cwd,
            limits,
            &hf_core::runtime::SandboxOptions::default(),
        )
        .await
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
        _opts: &hf_core::runtime::SandboxOptions,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        let input = cmd.get(1).map(String::as_str).unwrap_or_default();
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: format!("Accepting input from '{input}'\n"),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

#[tokio::test]
async fn a_clean_replay_of_an_input_named_after_a_signal_is_not_a_regression() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("regress_signal_name");
    fs::create_dir_all(&project).unwrap();
    let target = "demo";
    let ws = hf_service::workspace_dir(&project, target);
    let out = ws.join("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(ws.join(format!("fuzz_{target}")), b"bin").unwrap();
    // honggfuzz names a crash file after the signal that ended the run.
    fs::write(
        out.join("SIGABRT.PC.0.STACK.17966f6a6.CODE.-6.ADDR.0.INSTR.nop.fuzz"),
        b"boom",
    )
    .unwrap();

    let container = ServiceContainer::new(Arc::new(EchoingCleanReplayRuntime), None);
    let results = container
        .verify_regressions(&project, target)
        .await
        .unwrap();

    assert_eq!(results.len(), 1, "the staged crash input is replayed");
    assert!(results[0].verified);
    assert!(
        !results[0].still_crashes,
        "the signal name in the echoed path is not a fault report"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn verify_regressions_reports_observations_without_claiming_a_fix() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("regress_outcomes_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "demo";

    // A workspace with a harness binary and two staged crash inputs: one whose
    // replay still faults, one whose replay is clean.
    let ws = hf_service::workspace_dir(&project, target);
    let out = ws.join("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(ws.join(format!("fuzz_{target}")), b"bin").unwrap();
    fs::write(out.join("crash-regress"), b"still boom").unwrap();
    fs::write(out.join("crash-fixed"), b"now safe").unwrap();

    let container = ServiceContainer::new(Arc::new(RegressionReplayRuntime), None);
    let results = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        container.verify_regressions(&project, target),
    )
    .await
    .expect("regression replay must finish through its locked helper")
    .unwrap();
    assert_eq!(results.len(), 2, "both staged crash inputs are replayed");

    // The regressed input: the replay produced a crash trace.
    let regressed = results
        .iter()
        .find(|r| r.input.ends_with("crash-regress"))
        .expect("regressed result present");
    assert!(regressed.verified, "the replay completed");
    assert!(
        regressed.still_crashes,
        "an ASan trace means it still crashes"
    );
    assert!(
        regressed.summary.to_ascii_lowercase().contains("error")
            || regressed.summary.to_ascii_lowercase().contains("summary"),
        "the summary quotes the crash line: {}",
        regressed.summary
    );

    // A clean replay records completion without establishing patch verification.
    let fixed = results
        .iter()
        .find(|r| r.input.ends_with("crash-fixed"))
        .expect("fixed result present");
    assert!(fixed.verified, "the clean replay completed");
    assert!(!fixed.still_crashes, "a clean replay does not crash");
    assert_eq!(
        fixed.summary,
        "no crash observed on replay; fix not verified"
    );

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn artifact_summary_reports_on_disk_state() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("artifact_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "demo";

    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);

    // Nothing on disk yet.
    let empty = container.artifact_summary(&project, target);
    assert_eq!(empty.harness_built, Some(false));
    assert_eq!(empty.corpus_count, Some(0));
    assert_eq!(empty.crash_count, Some(0));

    // Lay down a harness binary, two corpus inputs, and both legacy and
    // run-scoped crash evidence.
    let ws = hf_service::workspace_dir(&project, target);
    fs::create_dir_all(ws.join("corpus")).unwrap();
    fs::create_dir_all(ws.join("out")).unwrap();
    fs::write(ws.join(format!("fuzz_{target}")), b"bin").unwrap();
    fs::write(ws.join("corpus").join("a"), b"a").unwrap();
    fs::write(ws.join("corpus").join("b"), b"b").unwrap();
    fs::write(ws.join("out").join("crash-1"), b"boom").unwrap();
    fs::create_dir_all(ws.join("runs/run-a/out")).unwrap();
    fs::write(ws.join("runs/run-a/out/crash-2"), b"boom again").unwrap();

    let s = container.artifact_summary(&project, target);
    assert_eq!(s.harness_built, Some(true));
    assert_eq!(s.corpus_count, Some(2));
    assert_eq!(s.crash_count, Some(2));

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn artifact_summary_reports_unknown_when_the_corpus_cannot_be_read() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("artifact_unreadable_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "demo";

    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);

    // A corpus root that exists but is not a readable directory makes the
    // corpus count unknown, not zero; the harness observation still measures.
    let ws = hf_service::workspace_dir(&project, target);
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("corpus"), b"not a directory").unwrap();
    fs::write(ws.join(format!("fuzz_{target}")), b"bin").unwrap();

    let s = container.artifact_summary(&project, target);
    assert_eq!(
        s.corpus_count, None,
        "an unreadable corpus root must not be reported as an empty corpus"
    );
    assert_eq!(s.harness_built, Some(true));
    assert_eq!(s.crash_count, Some(0));

    let _ = fs::remove_dir_all(&ws);
}

#[tokio::test]
async fn corpus_absorb_crashes_feeds_reproducers_back_in() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("absorb_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_entry";

    // Seed a workspace: an existing corpus plus crash inputs under out/.
    let workspace = hf_service::workspace_dir(&project, target);
    let corpus = workspace.join("corpus");
    let out = workspace.join("out");
    fs::create_dir_all(&corpus).unwrap();
    fs::create_dir_all(&out).unwrap();
    fs::write(corpus.join("seed"), b"seed-input").unwrap();
    fs::write(out.join("crash-abc"), b"crashing-bytes").unwrap();
    // Engine bookkeeping that must be ignored.
    fs::write(out.join("fuzzer_stats"), b"stats").unwrap();

    // No store: absorb falls back to scanning the run output directory.
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let added = container
        .corpus_absorb_crashes(&project, target)
        .await
        .unwrap();

    assert_eq!(added, 1, "the one crash input is absorbed, stats ignored");
    let entries = container.corpus_list(&project, target).unwrap().entries;
    assert_eq!(entries.len(), 2, "seed + absorbed crash");
    assert!(
        entries
            .iter()
            .any(|e| fs::read(&e.path).unwrap() == b"crashing-bytes"),
        "crash reproducer now in corpus"
    );

    let _ = fs::remove_dir_all(&workspace);
}

#[tokio::test]
async fn generate_report_produces_a_titled_markdown_doc() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("report_proj");
    std::fs::create_dir_all(&project).unwrap();

    // A store-less, stub-runtime container still produces an honest report:
    // headings present, missing data rendered as "not available" sections.
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let md = container
        .generate_report(&project, "some_target", hf_service::ReportLanguage::En)
        .await
        .unwrap();

    assert!(md.starts_with("# Fuzzing Report"), "has an H1 title");
    assert!(md.contains("some_target"));
    assert!(md.contains("## Findings"));
    assert!(
        md.contains("No crashes were found"),
        "honest empty findings"
    );
}

#[tokio::test]
async fn generate_report_renders_the_fact_sheet_in_the_requested_language() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("fact_sheet_language_proj");
    std::fs::create_dir_all(&project).unwrap();

    // No provider pool, so this is the deterministic fact-sheet path -- the one
    // a user without an LLM configured always gets.
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);

    let zh = container
        .generate_report(&project, "some_target", hf_service::ReportLanguage::Zh)
        .await
        .unwrap();

    assert!(
        zh.starts_with("# 模糊测试报告"),
        "the no-provider fallback must honor the requested language: {zh}"
    );
    assert!(zh.contains("## 发现项"));
    // The target symbol is a technical token and is never translated.
    assert!(zh.contains("some_target"));
}

/// A pool that always composes the same narrative, carrying no Mermaid block --
/// exactly the "the model dropped required evidence" case the report
/// post-processor repairs.
struct NarrativePool;

#[async_trait::async_trait]
impl hf_core::provider::ProviderPool for NarrativePool {
    async fn chat_completion(
        &self,
        _request: &hf_core::provider::ChatRequest,
        _route: &hf_core::provider::RouteRequest,
    ) -> Result<hf_core::provider::ChatResponse, hf_core::provider::ProviderError> {
        Ok(hf_test_utils::fixtures::make_chat_response(
            "# 模糊测试报告\n\n本次测试活动未发现崩溃。\n",
        ))
    }
    async fn chat_completion_stream(
        &self,
        _request: &hf_core::provider::ChatRequest,
        _route: &hf_core::provider::RouteRequest,
    ) -> Result<hf_core::provider::ChatStreamResponse, hf_core::provider::ProviderError> {
        Err(hf_core::provider::ProviderError::Other {
            message: "unused".to_owned(),
        })
    }
    fn report_error(
        &self,
        _provider_id: &hf_core::types::ProviderId,
        _error: &hf_core::provider::ProviderError,
    ) {
    }
    async fn provider_statuses(&self) -> Vec<hf_core::provider::ProviderStatus> {
        Vec::new()
    }
    async fn freeze(&self, _provider_id: &hf_core::types::ProviderId, _reason: String) {}
    async fn thaw(
        &self,
        _provider_id: &hf_core::types::ProviderId,
    ) -> Result<(), hf_core::provider::ProviderError> {
        Ok(())
    }
}

#[tokio::test]
async fn ai_composed_report_stamps_the_footer_in_the_requested_language() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("composed_language_proj");
    std::fs::create_dir_all(&project).unwrap();

    // With a pool configured the narrative comes from the model and the
    // fact-sheet is not returned, so the only labels in the output are the ones
    // The required-evidence post-processor stamps inside `compose_ai_report`.
    let container = ServiceContainer::new(
        Arc::new(hf_runtime::StubRuntime),
        Some(Arc::new(NarrativePool)),
    );

    let zh = container
        .generate_report(&project, "some_target", hf_service::ReportLanguage::Zh)
        .await
        .unwrap();

    assert!(
        !zh.contains("由 oxfuzz 生成"),
        "this must exercise the composed path, not the fact-sheet fallback: {zh}"
    );
    assert!(
        zh.contains("由 oxfuzz 撰写"),
        "the composed report's footer must match its language: {zh}"
    );
    assert!(
        zh.contains("## CASR 漏洞判定 (CASR Vulnerability Verdicts)"),
        "the composed report must restore the deterministic CASR verdict section: {zh}"
    );
    assert!(
        zh.contains("没有可供 CASR 进行漏洞判定的目标崩溃。"),
        "the composed no-crash report must carry an explicit CASR verdict state: {zh}"
    );
    assert!(
        !zh.contains("Composed by oxfuzz"),
        "an English footer means compose_ai_report still hardcodes the label set"
    );
}

/// A pool shaped like [`NarrativePool`] that also records the [`ChatRequest`]
/// it was handed, so a test can assert what the model was actually asked for.
///
/// `NarrativePool` cannot cover this: it ignores its request entirely, so a
/// test built on it pins the post-processor's labels rather than the prompts, and
/// stays green with the prompt builders' `language` argument severed.
struct CapturingPool {
    captured: std::sync::Mutex<Vec<hf_core::types::Message>>,
}

impl CapturingPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            captured: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// The recorded content for one role, or `None` when the pool was never
    /// called (so a silent no-provider fallback cannot masquerade as a pass).
    fn message(&self, role: hf_core::types::Role) -> Option<String> {
        self.captured
            .lock()
            .unwrap()
            .iter()
            .find(|m| m.role == role)
            .map(|m| m.content.clone())
    }
}

#[async_trait::async_trait]
impl hf_core::provider::ProviderPool for CapturingPool {
    async fn chat_completion(
        &self,
        request: &hf_core::provider::ChatRequest,
        _route: &hf_core::provider::RouteRequest,
    ) -> Result<hf_core::provider::ChatResponse, hf_core::provider::ProviderError> {
        self.captured.lock().unwrap().clone_from(&request.messages);
        Ok(hf_test_utils::fixtures::make_chat_response("# Report\n"))
    }
    async fn chat_completion_stream(
        &self,
        _request: &hf_core::provider::ChatRequest,
        _route: &hf_core::provider::RouteRequest,
    ) -> Result<hf_core::provider::ChatStreamResponse, hf_core::provider::ProviderError> {
        Err(hf_core::provider::ProviderError::Other {
            message: "unused".to_owned(),
        })
    }
    fn report_error(
        &self,
        _provider_id: &hf_core::types::ProviderId,
        _error: &hf_core::provider::ProviderError,
    ) {
    }
    async fn provider_statuses(&self) -> Vec<hf_core::provider::ProviderStatus> {
        Vec::new()
    }
    async fn freeze(&self, _provider_id: &hf_core::types::ProviderId, _reason: String) {}
    async fn thaw(
        &self,
        _provider_id: &hf_core::types::ProviderId,
    ) -> Result<(), hf_core::provider::ProviderError> {
        Ok(())
    }
}

/// Drive `generate_report` in `language` and return the (system, user) prompts
/// the model was actually handed.
async fn captured_report_prompts(
    dir: &std::path::Path,
    language: hf_service::ReportLanguage,
) -> (String, String) {
    let project = dir.join(format!("prompt_language_{language:?}"));
    std::fs::create_dir_all(&project).unwrap();
    let pool = CapturingPool::new();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), Some(pool.clone()));
    container
        .generate_report(&project, "parse_header", language)
        .await
        .unwrap();
    (
        pool.message(hf_core::types::Role::System)
            .expect("the provider pool must have been asked to compose the report"),
        pool.message(hf_core::types::Role::User)
            .expect("the provider pool must have been asked to compose the report"),
    )
}

#[tokio::test]
async fn generate_report_asks_the_model_for_the_requested_language() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();

    let (zh_system, zh_user) =
        captured_report_prompts(dir.path(), hf_service::ReportLanguage::Zh).await;

    // The system prompt must set the output language for the persona.
    assert!(
        zh_system.contains("You write the report in Simplified Chinese"),
        "system prompt does not ask for Chinese: {zh_system}"
    );
    // The user prompt must both name the language and carry the
    // token-preservation rule, asserted as one contiguous phrase that exists
    // only in the Zh block.
    assert!(
        zh_user.contains("Write the entire report in Simplified Chinese"),
        "user prompt does not ask for Chinese: {zh_user}"
    );
    assert!(
        zh_user.contains(
            "never translated or transliterated: file paths, stack frames, symbol and \
             function names, crash signatures, engine names, sanitizer names, CWE \
             identifiers, and all figures."
        ),
        "user prompt does not pin the untranslatable tokens: {zh_user}"
    );

    let (en_system, en_user) =
        captured_report_prompts(dir.path(), hf_service::ReportLanguage::En).await;

    // And English carries neither -- without this, a container that hardcoded
    // `Zh` at both call sites would pass the assertions above.
    assert!(
        !en_system.contains("Simplified Chinese"),
        "English system prompt leaked a language instruction: {en_system}"
    );
    assert!(
        !en_user.contains("Simplified Chinese"),
        "English user prompt leaked a language instruction: {en_user}"
    );
    assert!(
        !en_user.contains("transliterated"),
        "English user prompt leaked the Zh token-preservation rule: {en_user}"
    );
}

#[tokio::test]
async fn export_report_titles_and_tags_the_document_in_the_requested_language() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("export_language_proj");
    std::fs::create_dir_all(&project).unwrap();
    let out = dir.path().join("report.html");

    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    container
        .export_report(
            &project,
            "parse_header",
            "html",
            &out,
            hf_service::ReportLanguage::Zh,
        )
        .await
        .unwrap();

    let html = std::fs::read_to_string(&out).unwrap();
    // The document title is built outside `Labels`-driven body rendering, so
    // the body being Chinese does not prove the title is.
    assert!(
        html.contains("<title>oxfuzz 报告 — parse_header</title>"),
        "the exported document title must use the report's language: {html}"
    );
    // And the language attribute assistive technology reads.
    assert!(html.contains("<html lang=\"zh-CN\">"));
}

#[tokio::test]
async fn export_markdown_declares_the_language_it_is_given() {
    // `export_markdown` writes content composed elsewhere. For a saved draft
    // that is genuinely English -- a draft records no language, and the
    // exporter's UI locale is not the stored document's. But the automotive
    // report exports through here with a document it just composed and a
    // language it holds, and a global English default made that document
    // `<html lang="en">` with Chinese prose inside it.
    let dir = tempfile::tempdir().unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);

    let chinese = dir.path().join("zh.html");
    container
        .export_markdown(
            "# 报告\n",
            "报告",
            "html",
            &chinese,
            hf_service::ReportLanguage::Zh,
        )
        .unwrap();
    let html = std::fs::read_to_string(&chinese).unwrap();
    assert!(
        html.contains("<html lang=\"zh-CN\">"),
        "a Chinese document must not be served as English: {html}"
    );

    // The documented default, which is what a draft export still gets.
    let english = dir.path().join("en.html");
    container
        .export_markdown(
            "# Report\n",
            "Report",
            "html",
            &english,
            hf_service::ReportLanguage::default(),
        )
        .unwrap();
    assert!(std::fs::read_to_string(&english)
        .unwrap()
        .contains("<html lang=\"en\">"));
}

#[tokio::test]
async fn export_markdown_leaves_markdown_byte_identical_in_either_language() {
    // Markdown carries no language marker, so the parameter must be inert on
    // that path. This is what proves the fix cannot move an exported document
    // that was already correct.
    let dir = tempfile::tempdir().unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let markdown = "# Report\n\n| a | b |\n|---|---|\n| 1 | 2 |\n";

    let mut written = Vec::new();
    for (name, language) in [
        ("en.md", hf_service::ReportLanguage::En),
        ("zh.md", hf_service::ReportLanguage::Zh),
    ] {
        let path = dir.path().join(name);
        container
            .export_markdown(markdown, "title", "md", &path, language)
            .unwrap();
        written.push(std::fs::read_to_string(&path).unwrap());
    }
    assert_eq!(written[0], markdown);
    assert_eq!(written[0], written[1]);
}

#[tokio::test]
async fn target_scoped_exports_include_cancelled_run_and_ignore_newer_other_target() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("multi_target_project");
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("runs.db"))
            .await
            .unwrap(),
    );
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));

    let target_a = stored_target(&project, "parse_a");
    let target_b = stored_target(&project, "parse_b");
    let mut harness_a = stored_harness(target_a.id, &target_a.symbol);
    let harness_b = stored_harness(target_b.id, &target_b.symbol);
    // The regression replay below runs only a smoke-qualified build: target
    // A's workspace holds the build its smoke run recorded.
    let mut smoke_a = stored_run(
        &project,
        harness_a.id,
        chrono::Utc::now() - chrono::Duration::minutes(5),
    );
    smoke_a.harness_rev = Some(sha256_hex(harness_a.source.as_bytes()));
    smoke_a.binary_rev = Some(sha256_hex(b"binary"));
    harness_a.smoke_run = Some(hf_core::harness::SmokeRunSummary {
        duration_secs: 60,
        execs_per_sec: 10.0,
        crashes: 0,
        passed: true,
        source_sha256: smoke_a.harness_rev.clone(),
        binary_sha256: smoke_a.binary_rev.clone(),
        run_id: Some(smoke_a.id),
    });
    let mut run_a = stored_run(
        &project,
        harness_a.id,
        chrono::Utc::now() - chrono::Duration::minutes(1),
    );
    run_a.status = hf_storage::RunStatus::Cancelled;
    let run_b = stored_run(&project, harness_b.id, chrono::Utc::now());
    let mut run_a_inflight = stored_run(
        &project,
        harness_a.id,
        chrono::Utc::now() + chrono::Duration::minutes(1),
    );
    run_a_inflight.status = hf_storage::RunStatus::Running;
    run_a_inflight.ended_at = None;
    let workspace_a = hf_service::workspace_dir(&project, "parse_a");
    let workspace_b = hf_service::workspace_dir(&project, "parse_b");
    std::fs::create_dir_all(workspace_a.join("out")).unwrap();
    std::fs::create_dir_all(workspace_b.join("out")).unwrap();
    std::fs::write(workspace_a.join("fuzz_parse_a"), b"binary").unwrap();
    std::fs::write(workspace_a.join("harness.source"), &harness_a.source).unwrap();
    std::fs::write(workspace_a.join("harness.active"), harness_a.id.to_string()).unwrap();
    let input_a = workspace_a.join("out").join("crash-TARGET_A");
    let input_b = workspace_b.join("out").join("crash-TARGET_B");
    std::fs::write(&input_a, b"target-a-input").unwrap();
    std::fs::write(&input_b, b"target-b-input").unwrap();
    let mut crash_a = stored_crash(run_a.id, target_a.id, "TARGET_A");
    crash_a.input_path = input_a.clone();
    let mut crash_b = stored_crash(run_b.id, target_b.id, "TARGET_B");
    crash_b.input_path = input_b;

    store
        .upsert_target(&target_a, chrono::Utc::now())
        .await
        .unwrap();
    store
        .upsert_target(&target_b, chrono::Utc::now())
        .await
        .unwrap();
    store.upsert_harness(&harness_a).await.unwrap();
    store.upsert_harness(&harness_b).await.unwrap();
    store.insert_run(&smoke_a).await.unwrap();
    store
        .set_run_harness_source(smoke_a.id, &harness_a.source)
        .await
        .unwrap();
    store.insert_run(&run_a).await.unwrap();
    store.insert_run(&run_b).await.unwrap();
    store.insert_run(&run_a_inflight).await.unwrap();
    store.upsert_crash(&crash_a).await.unwrap();
    store.upsert_crash(&crash_b).await.unwrap();

    let report = container
        .generate_report(&project, "parse_a", hf_service::ReportLanguage::En)
        .await
        .unwrap();
    assert!(report.contains("TARGET_A crash summary"));
    assert!(!report.contains("TARGET_B crash summary"));

    let sarif = container.export_sarif(&project, "parse_a").await.unwrap();
    assert!(sarif.contains("TARGET_A crash summary"));
    assert!(!sarif.contains("TARGET_B crash summary"));

    let replays = container
        .verify_regressions(&project, "parse_a")
        .await
        .unwrap();
    assert_eq!(replays.len(), 1);
    assert_eq!(std::path::Path::new(&replays[0].input), input_a);

    let added = container
        .corpus_absorb_crashes(&project, "parse_a")
        .await
        .unwrap();
    assert_eq!(added, 1);
    let corpus = container.corpus_list(&project, "parse_a").unwrap();
    assert!(corpus
        .entries
        .iter()
        .any(|entry| std::fs::read(&entry.path).unwrap() == b"target-a-input"));
    assert!(!corpus
        .entries
        .iter()
        .any(|entry| std::fs::read(&entry.path).unwrap() == b"target-b-input"));

    std::fs::remove_dir_all(workspace_a).ok();
    std::fs::remove_dir_all(workspace_b).ok();
}

#[tokio::test]
async fn triage_rejects_crashes_without_a_completed_attributable_run() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("unattributed_triage_project");
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("triage.db"))
            .await
            .unwrap(),
    );
    let target = stored_target(&project, "parse_unattributed");
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    let workspace = hf_service::workspace_dir(&project, &target.symbol);
    std::fs::create_dir_all(workspace.join("out")).unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));

    let error = container
        .triage(&project, &target.symbol, hf_service::AiPolicy::Auto)
        .await
        .expect_err("persistent triage must not fabricate a run identity");
    assert!(error.to_string().contains("terminal run"));

    std::fs::remove_dir_all(workspace).ok();
}

#[tokio::test]
async fn session_manager_persists_chat_transcript() {
    use hf_core::session::{CreateSessionOptions, SessionType};
    use hf_core::types::Message;

    let rt = Arc::new(hf_runtime::StubRuntime);
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("s.db"))
            .await
            .expect("connect store"),
    );
    let container = ServiceContainer::new(rt, None).with_store(store);
    let manager = container.session_manager().expect("session manager wired");

    // Create a chat session (created Active) and append a turn.
    let node = manager
        .create_session(CreateSessionOptions {
            parent_id: None,
            session_type: SessionType::Main,
            agent_id: None,
            title: Some("Chat".to_owned()),
        })
        .await
        .expect("create session");
    manager
        .append_message(&node.id, &Message::user("hello"))
        .await
        .expect("append user");
    manager
        .append_message(&node.id, &Message::assistant("hi there"))
        .await
        .expect("append assistant");

    // The context transcript round-trips the conversation.
    let transcript = manager.read_transcript(&node.id).await.expect("read");
    assert_eq!(transcript.len(), 2);
    assert_eq!(transcript[0].content, "hello");
    assert_eq!(transcript[1].content, "hi there");
}

/// Run one persisted chat turn through the production path, which checkpoints
/// the transcript length before the exchange is appended.
async fn persisted_chat_turn(
    container: &ServiceContainer,
    session: &hf_core::types::SessionId,
    message: &str,
) {
    let answer = container
        .run_chat_turn(
            hf_service::AgentTurnRequest {
                project: None,
                agent_id: None,
                session: Some(session.clone()),
                history_fallback: Vec::new(),
                message: message.to_owned(),
                display_message: None,
                response_language: None,
                provider: None,
                turn_id: None,
            },
            &hf_service::NullSink,
        )
        .await
        .unwrap();
    assert_eq!(answer, "ok");
}

/// A container whose one provider answers every turn with `ok`, over a store
/// in `dir`.
async fn chat_container(dir: &std::path::Path) -> ServiceContainer {
    let store = Arc::new(
        hf_storage::Store::connect(dir.join("chat.db"))
            .await
            .expect("connect store"),
    );
    let provider: Arc<dyn hf_core::provider::LlmProvider> = Arc::new(
        hf_test_utils::mock_provider::MockProvider::fixed(r#"{"final":"ok"}"#),
    );
    let pool: Arc<dyn hf_core::provider::ProviderPool> =
        Arc::new(hf_provider::ProviderPoolImpl::from_providers(
            vec![provider],
            &hf_provider::ProviderPoolConfig::default(),
        ));
    ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), Some(pool)).with_store(store)
}

#[tokio::test]
async fn chat_rollback_undoes_last_turn() {
    use hf_core::session::{CreateSessionOptions, SessionType};

    let dir = tempfile::tempdir().unwrap();
    let container = chat_container(dir.path()).await;
    let manager = container.session_manager().expect("session manager");
    let node = manager
        .create_session(CreateSessionOptions {
            parent_id: None,
            session_type: SessionType::Main,
            agent_id: None,
            title: Some("Chat".to_owned()),
        })
        .await
        .expect("create session");

    persisted_chat_turn(&container, &node.id, "q1").await;
    persisted_chat_turn(&container, &node.id, "q2").await;
    assert_eq!(manager.read_transcript(&node.id).await.unwrap().len(), 4);

    // Roll back the last turn -> back to the turn-1 state.
    let removed = container.chat_rollback_last(&node.id).await.unwrap();
    assert_eq!(removed, 2, "should remove the two turn-2 messages");
    let transcript = manager.read_transcript(&node.id).await.unwrap();
    assert_eq!(transcript.len(), 2);
    assert_eq!(transcript[0].content, "q1");
    assert_eq!(transcript[1].content, "ok");
}

#[tokio::test]
async fn chat_checkpoint_picker_rolls_back_to_turn() {
    use hf_core::session::{CreateSessionOptions, SessionType};

    let dir = tempfile::tempdir().unwrap();
    let container = chat_container(dir.path()).await;
    let manager = container.session_manager().expect("session manager");
    let node = manager
        .create_session(CreateSessionOptions {
            parent_id: None,
            session_type: SessionType::Main,
            agent_id: None,
            title: None,
        })
        .await
        .unwrap();

    for question in ["q1", "q2", "q3"] {
        persisted_chat_turn(&container, &node.id, question).await;
    }

    // The picker lists three turns, each previewing its user message.
    let checkpoints = container.chat_checkpoints(&node.id).await.unwrap();
    assert_eq!(checkpoints.len(), 3);
    assert_eq!(checkpoints[0].turn_number, 1);
    assert_eq!(checkpoints[0].preview, "q1");
    assert_eq!(checkpoints[1].preview, "q2");

    // Roll back to turn 2 -> keep turn 1, drop turns 2 and 3.
    let turn2 = &checkpoints[1];
    let removed = container
        .chat_rollback_to(&node.id, &turn2.checkpoint_id)
        .await
        .unwrap();
    assert_eq!(removed, 4, "turns 2 and 3 (4 messages) removed");
    let transcript = manager.read_transcript(&node.id).await.unwrap();
    assert_eq!(transcript.len(), 2);
    assert_eq!(transcript[0].content, "q1");

    // Only turn 1's checkpoint remains valid.
    assert_eq!(container.chat_checkpoints(&node.id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn chat_branch_forks_an_independent_conversation() {
    use hf_core::session::{CreateSessionOptions, SessionType};
    use hf_core::types::{Message, SessionId};

    let rt = Arc::new(hf_runtime::StubRuntime);
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("br.db"))
            .await
            .expect("connect store"),
    );
    let container = ServiceContainer::new(rt, None).with_store(store);
    let manager = container.session_manager().unwrap();

    let main = manager
        .create_session(CreateSessionOptions {
            parent_id: None,
            session_type: SessionType::Main,
            agent_id: None,
            title: Some("Main".to_owned()),
        })
        .await
        .unwrap();

    // Two turns on the main thread.
    for (q, a) in [("q1", "a1"), ("q2", "a2")] {
        manager
            .append_message(&main.id, &Message::user(q))
            .await
            .unwrap();
        manager
            .append_message(&main.id, &Message::assistant(a))
            .await
            .unwrap();
    }

    // Branch after turn 1 (copy the first 2 messages) and diverge.
    let branch_id = container
        .chat_branch(&main.id, 2, Some("Experiment".to_owned()))
        .await
        .expect("branch created");
    let branch = SessionId(branch_id);
    manager
        .append_message(&branch, &Message::user("q-alt"))
        .await
        .unwrap();
    manager
        .append_message(&branch, &Message::assistant("a-alt"))
        .await
        .unwrap();

    // The branch has the fork point + its own divergence; main is untouched.
    let branch_hist = container.chat_history(&branch).await.unwrap();
    assert_eq!(branch_hist.len(), 4);
    assert_eq!(branch_hist[0].content, "q1");
    assert_eq!(branch_hist[3].content, "a-alt");

    let main_hist = container.chat_history(&main.id).await.unwrap();
    assert_eq!(main_hist.len(), 4);
    assert_eq!(main_hist[3].content, "a2");

    // The tree lists both sessions, main flagged.
    let tree = container.chat_branches(&main.id).await.unwrap();
    assert_eq!(tree.len(), 2);
    assert!(tree.iter().any(|b| b.is_main && b.title == "Main"));
    assert!(tree.iter().any(|b| !b.is_main && b.title == "Experiment"));
}

#[tokio::test]
async fn persistent_chat_operations_reject_unknown_sessions() {
    use hf_core::types::SessionId;

    let rt = Arc::new(hf_runtime::StubRuntime);
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("chat-errors.db"))
            .await
            .expect("connect store"),
    );
    let container = ServiceContainer::new(rt, None).with_store(store);
    let unknown = SessionId::from_string("missing-session");

    assert!(container.chat_history(&unknown).await.is_err());
    assert!(container.chat_checkpoints(&unknown).await.is_err());
    assert!(container.chat_branches(&unknown).await.is_err());
    assert!(container.chat_rollback_last(&unknown).await.is_err());
    assert!(container
        .chat_rollback_to(&unknown, "missing-checkpoint")
        .await
        .is_err());
    assert!(container
        .chat_branch(&unknown, 2, Some("Branch".to_owned()))
        .await
        .is_err());
    assert!(container.delete_chat_session(&unknown).await.is_err());
}

#[tokio::test]
async fn chat_rollback_waits_for_the_shared_session_mutation_lock() {
    use hf_core::session::{CreateSessionOptions, SessionType};

    let dir = tempfile::tempdir().unwrap();
    let container = chat_container(dir.path()).await;
    let manager = container.session_manager().unwrap();
    let session = manager
        .create_session(CreateSessionOptions {
            parent_id: None,
            session_type: SessionType::Main,
            agent_id: None,
            title: None,
        })
        .await
        .unwrap();
    persisted_chat_turn(&container, &session.id, "question").await;

    let guard = container.session_turn_lock(&session.id).lock_owned().await;
    let worker = container.clone();
    let session_id = session.id.clone();
    let mut rollback = tokio::spawn(async move { worker.chat_rollback_last(&session_id).await });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(25), &mut rollback)
            .await
            .is_err(),
        "rollback must wait while another mutation owns the session lock"
    );

    drop(guard);
    assert_eq!(rollback.await.unwrap().unwrap(), 2);
}

/// The fake engine writes one libFuzzer `timeout-*` artifact into the run's
/// output mount, the way a real engine does when an input overruns the
/// per-input timeout.
struct TimeoutArtifactRuntime;

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for TimeoutArtifactRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout: "DONE cov: 8 exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn run_command_streaming_opts(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        limits: &hf_core::runtime::ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
        _cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        // Only the fuzz run carries an output mount; compile/smoke commands
        // must not drop artifacts anywhere.
        if let Some(out) = opts
            .extra_mounts
            .iter()
            .find(|mount| mount.container_path.ends_with("/out"))
        {
            std::fs::write(
                out.host_path
                    .join("timeout-da39a3ee5f6b4b0d3255bfef95601890afd80709"),
                b"slow input",
            )
            .unwrap();
        }
        on_line("#1 cov: 8 exec/s: 64");
        self.run_command(cmd, cwd, limits).await
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

/// A run against the resolved default per-input timeout persists the setting
/// in its run config (replay evidence) and surfaces the engine's timeout
/// artifacts as a hang count in the run summary.
#[tokio::test]
async fn run_persists_the_input_timeout_and_surfaces_hangs() {
    use std::fs;
    isolate_workspace();

    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("hang_proj");
    fs::create_dir_all(&project).unwrap();
    let target = "parse_entry";
    fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_entry(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();

    let workspace = hf_service::workspace_dir(&project, target);
    fs::create_dir_all(workspace.join("corpus")).unwrap();
    fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("h.db"))
            .await
            .expect("connect store"),
    );
    let container = ServiceContainer::new(
        Arc::new(TimeoutArtifactRuntime),
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(Arc::clone(&store));
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::LibFuzzer,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .expect("compile harness");
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .expect("smoke harness");
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::LibFuzzer)
        .await
        .expect("promote harness");

    let summary = container
        .run_fuzzer(
            &project,
            target,
            hf_core::engine::EngineKind::LibFuzzer,
            60,
            None,
            None,
            None,
            None,
            None,
            None,
            &|_| {},
            hf_service::AiPolicy::Auto,
        )
        .await
        .expect("run completes");

    assert_eq!(summary.hangs, Some(1), "the timeout artifact is a hang");
    assert_eq!(summary.crashes, 1, "a timeout artifact is also a finding");

    let run = store
        .get_run(summary.run_id)
        .await
        .unwrap()
        .expect("run persisted");
    let config = run.config.expect("run config persisted");
    assert_eq!(
        config.input_timeout,
        Some(std::time::Duration::from_millis(1000)),
        "the resolved default per-input timeout is persisted with the run"
    );
}

/// A run that kept crashing inputs but was never triaged has no findings
/// rows. Exporting it produced an empty SARIF document, which code scanning
/// reads as "no findings", and the webhook alert reported nothing to send.
#[tokio::test]
async fn exports_of_an_untriaged_crashing_run_refuse_and_name_triage() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("untriaged_project");
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("runs.db"))
            .await
            .unwrap(),
    );
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));
    let target = stored_target(&project, "parse");
    let harness = stored_harness(target.id, &target.symbol);
    let mut run = stored_run(&project, harness.id, chrono::Utc::now());
    run.crash_count = Some(325);
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();

    let error = container
        .export_sarif(&project, "parse")
        .await
        .expect_err("an untriaged crashing run has no SARIF to export yet")
        .to_string();
    assert!(error.contains("325") && error.contains("triage"), "{error}");

    #[cfg(feature = "crash-alerts")]
    {
        let error = container
            .notify_latest_run(&project, "parse")
            .await
            .expect_err("an untriaged crashing run is not 'nothing to report'")
            .to_string();
        assert!(error.contains("triage"), "{error}");
    }

    // A clean run still exports an empty document.
    let mut clean = stored_run(
        &project,
        harness.id,
        chrono::Utc::now() + chrono::Duration::minutes(1),
    );
    clean.crash_count = Some(0);
    store.insert_run(&clean).await.unwrap();
    let sarif = container.export_sarif(&project, "parse").await.unwrap();
    assert!(sarif.contains("\"results\": []"), "{sarif}");
}

/// A rebuild ends with the smoke run that qualifies the new build, which is
/// then the newest run of the target and saved no crash. The exports read
/// "the latest run": after a rebuild that was the smoke run, so the SARIF
/// document was empty, which code scanning reads as every finding fixed, and
/// a campaign nobody had triaged was no longer refused.
#[tokio::test]
async fn exports_after_a_rebuild_still_read_the_campaign_that_found_the_crashes() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("rebuilt_project");
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("runs.db"))
            .await
            .unwrap(),
    );
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));
    let started = chrono::Utc::now();
    let smoke_run = |harness_id, minutes, crashes| {
        let mut run = stored_run(
            &project,
            harness_id,
            started + chrono::Duration::minutes(minutes),
        );
        run.kind = hf_storage::RunKind::Smoke;
        run.crash_count = Some(crashes);
        run
    };

    // A triaged campaign, then the smoke qualification of a rebuild.
    let target = stored_target(&project, "parse");
    let harness = stored_harness(target.id, &target.symbol);
    let mut campaign = stored_run(&project, harness.id, started);
    campaign.crash_count = Some(1);
    let mut crash = stored_crash(campaign.id, target.id, "campaign");
    crash.origin = hf_core::crash::CrashOrigin::Target;
    store.upsert_target(&target, started).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&campaign).await.unwrap();
    store.upsert_crash(&crash).await.unwrap();
    store
        .insert_run(&smoke_run(harness.id, 1, 0))
        .await
        .unwrap();
    let sarif = container.export_sarif(&project, "parse").await.unwrap();
    assert!(sarif.contains("campaign crash summary"), "{sarif}");

    // A smoke run that kept a crash is the latest run with findings.
    let crashed = smoke_run(harness.id, 2, 1);
    let mut of_smoke = stored_crash(crashed.id, target.id, "smoke");
    of_smoke.origin = hf_core::crash::CrashOrigin::Target;
    store.insert_run(&crashed).await.unwrap();
    store.upsert_crash(&of_smoke).await.unwrap();
    let sarif = container.export_sarif(&project, "parse").await.unwrap();
    assert!(sarif.contains("smoke crash summary"), "{sarif}");
    assert!(!sarif.contains("campaign crash summary"), "{sarif}");

    // A campaign nobody triaged is still refused after a rebuild.
    let untriaged = stored_target(&project, "decode");
    let untriaged_harness = stored_harness(untriaged.id, &untriaged.symbol);
    let mut kept = stored_run(&project, untriaged_harness.id, started);
    kept.crash_count = Some(325);
    store.upsert_target(&untriaged, started).await.unwrap();
    store.upsert_harness(&untriaged_harness).await.unwrap();
    store.insert_run(&kept).await.unwrap();
    store
        .insert_run(&smoke_run(untriaged_harness.id, 1, 0))
        .await
        .unwrap();
    let error = container
        .export_sarif(&project, "decode")
        .await
        .expect_err("the campaign's crashes were never triaged")
        .to_string();
    assert!(error.contains("325") && error.contains("triage"), "{error}");

    // A target that was only ever smoked has its smoke run to read.
    let smoked = stored_target(&project, "scan");
    let smoked_harness = stored_harness(smoked.id, &smoked.symbol);
    store.upsert_target(&smoked, started).await.unwrap();
    store.upsert_harness(&smoked_harness).await.unwrap();
    store
        .insert_run(&smoke_run(smoked_harness.id, 1, 0))
        .await
        .unwrap();
    let sarif = container.export_sarif(&project, "scan").await.unwrap();
    assert!(sarif.contains("\"results\": []"), "{sarif}");
}

/// A latest run whose only crash is a defect of the generated harness has no
/// finding to alert on: the webhook is neither configured nor called.
#[cfg(feature = "crash-alerts")]
#[tokio::test]
async fn a_crash_alert_does_not_count_a_harness_defect() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("alert_project");
    std::fs::create_dir_all(&project).unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("runs.db"))
            .await
            .unwrap(),
    );
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));
    let target = stored_target(&project, "parse");
    let harness = stored_harness(target.id, &target.symbol);
    let mut run = stored_run(&project, harness.id, chrono::Utc::now());
    run.crash_count = Some(1);
    let mut crash = stored_crash(run.id, target.id, "harness");
    crash.origin = hf_core::crash::CrashOrigin::Harness;
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&crash).await.unwrap();

    // No webhook is configured here: an attempt to send would fail instead.
    let reported = container
        .notify_latest_run(&project, "parse")
        .await
        .expect("nothing reportable, so nothing is sent");
    assert_eq!(reported, 0);
}

/// Reading cached coverage never creates a target workspace. The Discover
/// view's "Unreached entry points" panel reads cached coverage for every
/// discovered target and left one empty workspace folder per target (96 for
/// c-ares) although it measures nothing.
#[tokio::test]
async fn a_coverage_read_for_a_target_without_a_harness_creates_no_workspace() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("no_harness_project");
    std::fs::create_dir_all(&project).unwrap();
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);

    assert!(container
        .coverage_functions(&project, "parse")
        .await
        .is_empty());
    assert!(container
        .coverage_summary(&project, "parse")
        .await
        .unwrap()
        .is_none());

    assert!(
        !hf_service::workspace_dir(&project, "parse").exists(),
        "a read created {}",
        hf_service::workspace_dir(&project, "parse").display()
    );
}

/// Opening the Corpus view for a discovered target that was never prepared
/// answers "no harness yet" without creating its workspace.
#[tokio::test]
async fn corpus_capabilities_of_an_unprepared_target_create_no_workspace() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("unprepared_project");
    std::fs::create_dir_all(&project).unwrap();
    let project = project.canonicalize().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("runs.db"))
            .await
            .unwrap(),
    );
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));
    let target = stored_target(&project, "parse");
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();

    let capabilities = container
        .corpus_capabilities(&project, "parse")
        .await
        .unwrap();

    assert!(!capabilities.minimize.available);
    assert_eq!(
        capabilities.minimize.reason_code.as_deref(),
        Some("active_harness_missing")
    );
    assert!(!hf_service::workspace_dir(&project, "parse").exists());
}

/// `oxfuzz kernel` ends by suggesting `oxfuzz triage <project> --target
/// <kernel label>`; that failed with "target 'kernel-Image' not found",
/// because a kernel campaign has no discovered symbol to resolve. Its runs
/// are found through the label's workspace, as run-level triage finds them.
#[tokio::test]
async fn triage_by_kernel_label_finds_the_latest_kernel_campaign() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("kernel_project");
    std::fs::create_dir_all(&project).unwrap();
    let project = project.canonicalize().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("runs.db"))
            .await
            .unwrap(),
    );
    let container = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(Arc::clone(&store));
    let mut run = hf_storage::RunRecord::new(
        project.to_string_lossy(),
        hf_core::engine::EngineKind::Syzkaller,
        None,
        chrono::Utc::now(),
    );
    run.status = hf_storage::RunStatus::Done;
    run.ended_at = Some(chrono::Utc::now());
    let relative = format!("runs/{}/out", run.id);
    run.evidence_dir = Some(relative.clone());
    std::fs::create_dir_all(hf_service::workspace_dir(&project, "kernel-Image").join(&relative))
        .unwrap();
    store.insert_run(&run).await.unwrap();

    let crashes = container
        .triage(&project, "kernel-Image", hf_service::AiPolicy::Off)
        .await
        .expect("the kernel label resolves to its campaign");
    assert!(crashes.is_empty());

    // A label with no campaign is still refused.
    assert!(container
        .triage(&project, "other-Image", hf_service::AiPolicy::Off)
        .await
        .is_err());
}
