//! Integration test for coverage-based corpus minimization
//! (`corpus_prune_coverage`): inputs with identical edge coverage collapse even
//! when their bytes differ.

mod common;

use std::sync::Arc;

use hf_service::ServiceContainer;

fn isolate_workspace() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let workspace = common::install_managed_workspace("oxfuzz_covprune_it");
        let config = workspace.parent().unwrap().join("config");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::write(
            config.join("oxfuzz.toml"),
            r#"
[fuzzing]
enabled_engines = ["libfuzzer", "afl++", "honggfuzz", "syzkaller"]
default_engine = "libfuzzer"
default_duration_secs = 60

[fuzzing.sandbox]
max_mem_mb = 3072
max_cpus = 3
max_duration_secs = 7200
"#,
        )
        .unwrap();
        std::env::set_var("HF_CONFIG_DIR", config);
    });
}

/// A runtime that returns canned `afl-showmap` output keyed on the input path:
/// inputs `a` and `b` cover the same edges; `c` covers an extra edge.
struct ShowmapRuntime {
    calls: std::sync::atomic::AtomicUsize,
    saw_read_only: std::sync::atomic::AtomicBool,
    showmap_limits: std::sync::Mutex<Option<hf_core::runtime::ResourceLimits>>,
    fail_showmap: bool,
}

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for ShowmapRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Some(hf_test_utils::immutable_test_image()?))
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
        // Profiling tooling names container paths, so its host targets come from
        // the mounts; collection dispatches it with a token nothing cancels, so
        // it must be answered here rather than routed into a blocking path.
        if hf_test_utils::function_coverage::satisfy_function_coverage_with_mounts(cmd, opts, 64) {
            return Ok(hf_core::runtime::CommandResult {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: hf_core::runtime::CommandTermination::Completed,
            });
        }
        self.run_command_streaming(cmd, cwd, limits, cancel, on_line)
            .await
    }

    async fn run_command(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let is_showmap = hf_test_utils::showmap::is_showmap_batch(cmd);
        if is_showmap && self.fail_showmap {
            return Err(hf_core::error::ClassifiedError::Sandbox(
                "showmap unavailable".to_owned(),
            ));
        }
        hf_test_utils::function_coverage::satisfy_function_coverage(cmd, cwd, 64);
        let stdout = "DONE exec/s: 64".to_owned();
        Ok(hf_core::runtime::CommandResult {
            exit_code: 0,
            stdout,
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &std::path::Path,
        limits: &hf_core::runtime::ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        hf_test_utils::function_coverage::satisfy_function_coverage(cmd, cwd, 64);
        if hf_test_utils::showmap::is_showmap_batch(cmd) {
            self.saw_read_only.store(
                opts.workspace_read_only,
                std::sync::atomic::Ordering::Relaxed,
            );
            *self.showmap_limits.lock().unwrap() = Some(limits.clone());
            if !self.fail_showmap {
                hf_test_utils::showmap::answer_showmap_batch(cmd, opts, |input| {
                    // a and b share coverage.
                    let map = if input.ends_with("/c") {
                        "1:1\n2:1\n3:1\n"
                    } else {
                        "1:1\n2:1\n"
                    };
                    (
                        map.to_owned(),
                        if input.ends_with("/crash") { 2 } else { 0 },
                    )
                });
            }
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
async fn coverage_prune_collapses_same_coverage_inputs() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("covproj");
    std::fs::create_dir_all(&project).unwrap();
    let target = "parse_entry";
    std::fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_entry(const unsigned char *data, size_t size) { return size && data[0]; }\nint parse_foreign(const unsigned char *data, size_t size) { return size > 1 && data[1]; }\n",
    )
    .unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("coverage.db"))
            .await
            .unwrap(),
    );
    let runtime = Arc::new(ShowmapRuntime {
        calls: std::sync::atomic::AtomicUsize::new(0),
        saw_read_only: std::sync::atomic::AtomicBool::new(false),
        showmap_limits: std::sync::Mutex::new(None),
        fail_showmap: false,
    });
    let container = ServiceContainer::new(
        runtime.clone(),
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(store);
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::AflPlusPlus,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .unwrap();
    let workspace = hf_service::workspace_dir(&project, target);
    let corpus = workspace.join("corpus");
    std::fs::create_dir_all(&corpus).unwrap();
    // Three distinct-content inputs, so content-dedup alone would keep all 3.
    std::fs::write(corpus.join("a"), b"input-aaaa").unwrap();
    std::fs::write(corpus.join("b"), b"input-bbbb").unwrap();
    std::fs::write(corpus.join("c"), b"input-cccc").unwrap();
    // Crashes the target after covering what `a` covers.
    std::fs::write(corpus.join("crash"), b"input-dddd").unwrap();
    // The compiled harness must exist for coverage measurement to run.
    std::fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .unwrap();
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::AflPlusPlus)
        .await
        .unwrap();
    let foreign_workspace = hf_service::workspace_dir(&project, "parse_foreign");
    let foreign_corpus = foreign_workspace.join("corpus");
    std::fs::create_dir_all(&foreign_corpus).unwrap();
    std::fs::copy(
        workspace.join("harness.source"),
        foreign_workspace.join("harness.source"),
    )
    .unwrap();
    std::fs::copy(
        workspace.join("harness.active"),
        foreign_workspace.join("harness.active"),
    )
    .unwrap();
    std::fs::write(foreign_workspace.join("fuzz_parse_foreign"), b"#!/bin/true").unwrap();
    std::fs::write(foreign_corpus.join("a"), b"foreign-a").unwrap();
    std::fs::write(foreign_corpus.join("b"), b"foreign-b").unwrap();
    let calls_before_foreign = runtime.calls.load(std::sync::atomic::Ordering::SeqCst);
    let foreign_capabilities = container
        .corpus_capabilities(&project, "parse_foreign")
        .await
        .expect("foreign marker ownership is an unavailable readiness result");
    assert_eq!(
        foreign_capabilities.coverage_prune.reason_code.as_deref(),
        Some("active_harness_target_mismatch")
    );
    assert!(!foreign_capabilities.coverage_prune.available);
    let foreign_error = container
        .corpus_prune_coverage(&project, "parse_foreign")
        .await
        .expect_err("another target's active harness marker must not authorize execution");
    assert!(
        foreign_error.to_string().contains("another target"),
        "{foreign_error}"
    );
    assert_eq!(hf_corpus::list(&foreign_corpus).unwrap().entries.len(), 2);
    assert_eq!(
        runtime.calls.load(std::sync::atomic::Ordering::SeqCst),
        calls_before_foreign,
        "target ownership denial must happen before runtime execution"
    );
    let calls_before_readiness = runtime.calls.load(std::sync::atomic::Ordering::SeqCst);
    let capabilities = container
        .corpus_capabilities(&project, target)
        .await
        .expect("readiness should inspect retained evidence");
    assert!(capabilities.seed_survival.available);
    assert!(capabilities.coverage_prune.available);
    assert!(!capabilities.minimize.available);
    assert_eq!(
        capabilities.minimize.reason_code.as_deref(),
        Some("active_harness_engine_mismatch")
    );
    assert_eq!(
        runtime.calls.load(std::sync::atomic::Ordering::SeqCst),
        calls_before_readiness,
        "capability inspection must not invoke the runtime"
    );
    let outcome = container
        .corpus_prune_coverage(&project, target)
        .await
        .expect("coverage prune should run");

    assert_eq!(outcome.before, 4);
    assert_eq!(outcome.before_bytes, 40);
    // a and b collapse (same coverage); c survives, and so does the crashing
    // input, whose partial coverage says nothing about what it does. => 3.
    assert_eq!(outcome.after, 3, "coverage-equal inputs should collapse");
    assert_eq!(outcome.after_bytes, 30);
    assert!(corpus.join("crash").exists());
    assert!(runtime
        .saw_read_only
        .load(std::sync::atomic::Ordering::Relaxed));
    let limits = runtime.showmap_limits.lock().unwrap().clone().unwrap();
    assert_eq!(limits.max_mem_mb, 3072);
    assert_eq!(limits.max_cpus, 3);
    // The whole group runs in one container, within the operation budget.
    assert!((590..=600).contains(&limits.max_duration_secs));
}

#[tokio::test]
async fn coverage_prune_propagates_sandbox_failure_without_pruning() {
    isolate_workspace();
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("covprune-failure-project");
    std::fs::create_dir_all(&project).unwrap();
    let target = "parse_failure";
    std::fs::write(
        project.join("parse.c"),
        "#include <stddef.h>\nint parse_failure(const unsigned char *data, size_t size) { return size && data[0]; }\n",
    )
    .unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("failure.db"))
            .await
            .unwrap(),
    );
    let runtime = Arc::new(ShowmapRuntime {
        calls: std::sync::atomic::AtomicUsize::new(0),
        saw_read_only: std::sync::atomic::AtomicBool::new(false),
        showmap_limits: std::sync::Mutex::new(None),
        fail_showmap: true,
    });
    let container = ServiceContainer::new(
        runtime,
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(store);
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            hf_core::engine::EngineKind::AflPlusPlus,
            target,
            hf_core::target::TargetLanguage::C, None,
            false,
        )
        .await
        .unwrap();
    let workspace = hf_service::workspace_dir(&project, target);
    let corpus = workspace.join("corpus");
    std::fs::create_dir_all(&corpus).unwrap();
    std::fs::write(corpus.join("a"), b"first distinct input").unwrap();
    std::fs::write(corpus.join("b"), b"second distinct input").unwrap();
    std::fs::write(workspace.join(format!("fuzz_{target}")), b"#!/bin/true").unwrap();
    container
        .harness_smoke(
            &project,
            target,
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_core::target::TargetLanguage::C,
        )
        .await
        .unwrap();
    container
        .harness_promote(&project, target, hf_core::engine::EngineKind::AflPlusPlus)
        .await
        .unwrap();

    let error = container
        .corpus_prune_coverage(&project, target)
        .await
        .expect_err("sandbox failures must not be reported as successful pruning");

    assert!(error.to_string().contains("showmap unavailable"));
    assert_eq!(hf_corpus::list(&corpus).unwrap().entries.len(), 2);
}
