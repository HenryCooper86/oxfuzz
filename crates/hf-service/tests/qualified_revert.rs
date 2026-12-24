//! Restoring a harness from a run whose target is addressed by a
//! file-qualified selector.

mod common;

use std::sync::Arc;

use hf_core::engine::EngineKind;
use hf_core::runtime::{
    CommandResult, CommandTermination, ImmutableImageReference, LineSink, ResourceLimits,
    RuntimeAdapter, SandboxOptions,
};
use hf_core::target::TargetLanguage;
use hf_service::ServiceContainer;
use sha2::Digest;

/// Reports every command as a clean success; the fuzz run writes one input
/// into its run-local corpus.
struct CleanRuntime;

#[async_trait::async_trait]
impl RuntimeAdapter for CleanRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<ImmutableImageReference>, hf_core::error::ClassifiedError> {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, hf_core::error::ClassifiedError> {
        Ok(CommandResult {
            exit_code: 0,
            stdout: "DONE cov: 8 exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: CommandTermination::Completed,
        })
    }

    async fn run_command_streaming_opts(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
        _cancel: &tokio_util::sync::CancellationToken,
        on_line: &LineSink<'_>,
    ) -> Result<CommandResult, hf_core::error::ClassifiedError> {
        let corpus = opts
            .extra_mounts
            .iter()
            .find(|mount| mount.container_path.ends_with("/corpus"))
            .expect("run-local corpus mount");
        std::fs::write(corpus.host_path.join("discovered"), b"new coverage input").unwrap();
        on_line("#1 cov: 8 exec/s: 64");
        Ok(CommandResult {
            exit_code: 0,
            stdout: "#1 cov: 8 exec/s: 64".to_owned(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: CommandTermination::Completed,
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

/// Two files define the same symbol, so the run lives in the workspace of the
/// file-qualified selector. Restoring the harness from that run must resolve
/// the same workspace, not the bare symbol's.
#[tokio::test]
async fn revert_from_a_run_restores_the_qualified_targets_workspace() {
    common::install_managed_workspace("oxfuzz_qualified_revert_it");
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("qualified-revert-project");
    std::fs::create_dir_all(&project).unwrap();
    for file in ["a.c", "b.c"] {
        std::fs::write(
            project.join(file),
            "int parse_dup(const unsigned char *data, unsigned long size) { return size && data[0]; }",
        )
        .unwrap();
    }
    let selector = "b.c::parse_dup";
    let workspace = hf_service::workspace_dir(&project, selector);
    std::fs::create_dir_all(workspace.join("corpus")).unwrap();
    // The binary name of a selector that is not a plain identifier carries a
    // digest of the selector.
    let digest = format!("{:x}", sha2::Sha256::digest(selector.as_bytes()));
    let binary = workspace.join(format!("fuzz_b_c__parse_dup-{}", &digest[..8]));
    std::fs::write(&binary, b"approved binary").unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(dir.path().join("revert.db"))
            .await
            .unwrap(),
    );
    let container = ServiceContainer::new(
        Arc::new(CleanRuntime),
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(Arc::clone(&store));
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            EngineKind::LibFuzzer,
            selector,
            TargetLanguage::C,
            None,
            false,
        )
        .await
        .unwrap();
    container
        .harness_smoke(&project, selector, EngineKind::LibFuzzer, TargetLanguage::C)
        .await
        .unwrap();
    container
        .harness_promote(&project, selector, EngineKind::LibFuzzer)
        .await
        .unwrap();
    let summary = container
        .run_fuzzer(
            &project,
            selector,
            EngineKind::LibFuzzer,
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
    std::fs::write(&binary, b"a later binary").unwrap();

    container
        .revert_harness_from_run(&summary.run_id.to_string())
        .await
        .expect("the run's own workspace is restored");

    assert_eq!(std::fs::read(&binary).unwrap(), b"approved binary");
}

/// A workspace whose revert passes every check before the restore and fails
/// the verification after it.
struct FailingRevert {
    _dir: tempfile::TempDir,
    container: ServiceContainer,
    project: std::path::PathBuf,
    workspace: std::path::PathBuf,
    binary: std::path::PathBuf,
    run_id: String,
}

async fn failing_revert() -> FailingRevert {
    common::install_managed_workspace("oxfuzz_qualified_revert_rollback_it");
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("rollback-project");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("a.c"),
        "int parse_one(const unsigned char *data, unsigned long size) { return size && data[0]; }",
    )
    .unwrap();
    let selector = "parse_one";
    let workspace = hf_service::workspace_dir(&project, selector);
    std::fs::create_dir_all(workspace.join("corpus")).unwrap();
    let binary = workspace.join("fuzz_parse_one");
    std::fs::write(&binary, b"approved binary").unwrap();

    let db_path = dir.path().join("rollback.db");
    let store = Arc::new(hf_storage::Store::connect(db_path.clone()).await.unwrap());
    let container = ServiceContainer::new(
        Arc::new(CleanRuntime),
        Some(hf_test_utils::approving_harness_review_pool()),
    )
    .with_store(Arc::clone(&store));
    container
        .harness_compile(
            "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }".to_owned(),
            &project,
            EngineKind::LibFuzzer,
            selector,
            TargetLanguage::C,
            None,
            false,
        )
        .await
        .unwrap();
    container
        .harness_smoke(&project, selector, EngineKind::LibFuzzer, TargetLanguage::C)
        .await
        .unwrap();
    container
        .harness_promote(&project, selector, EngineKind::LibFuzzer)
        .await
        .unwrap();
    let summary = container
        .run_fuzzer(
            &project,
            selector,
            EngineKind::LibFuzzer,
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
    std::fs::write(&binary, b"a later binary").unwrap();
    // Damage the smoke run's recorded source: the checks before the restore do
    // not read it, the verification after the restore does.
    let url = format!("sqlite://{}", db_path.display());
    let pool = sqlx::SqlitePool::connect(&url).await.unwrap();
    sqlx::query("UPDATE runs SET harness_source = 'tampered' WHERE id <> ?1")
        .bind(summary.run_id.to_string())
        .execute(&pool)
        .await
        .unwrap();

    FailingRevert {
        _dir: dir,
        container,
        project,
        workspace,
        binary,
        run_id: summary.run_id.to_string(),
    }
}

/// A restore whose qualification evidence fails the final check must leave the
/// workspace as it was, not with the restored binary active.
#[tokio::test]
async fn a_revert_that_fails_its_final_verification_restores_the_active_binary() {
    let setup = failing_revert().await;

    let result = setup.container.revert_harness_from_run(&setup.run_id).await;

    assert!(result.is_err(), "the final verification must fail");
    assert_eq!(
        std::fs::read(&setup.binary).unwrap(),
        b"a later binary",
        "a failed restore must put the active binary back"
    );
}

/// The roll back puts the workspace's markers back as they were read. The
/// workspace is writable by every sandbox build, so a marker may be a link:
/// read through, a file of the user's became the workspace's
/// `harness.source`, where the sandbox and every reader of the harness
/// source see it.
#[cfg(unix)]
#[tokio::test]
async fn a_rolled_back_revert_does_not_carry_a_linked_file_into_the_workspace() {
    let setup = failing_revert().await;
    let names = setup.project.join("a-file-of-the-user");
    std::fs::write(&names, "private words").unwrap();
    for marker in ["harness.source", "harness.active"] {
        let marker = setup.workspace.join(marker);
        std::fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink(&names, &marker).unwrap();
    }

    let result = setup.container.revert_harness_from_run(&setup.run_id).await;

    assert!(result.is_err(), "the final verification must fail");
    assert_eq!(std::fs::read_to_string(&names).unwrap(), "private words");
    // A linked marker was no value of the workspace's, so there is none to
    // put back: the markers the failed restore wrote do not stay beside the
    // binary that was put back.
    for marker in ["harness.source", "harness.active"] {
        assert!(
            std::fs::symlink_metadata(setup.workspace.join(marker)).is_err(),
            "{marker} must not outlive the restore that wrote it"
        );
    }
}
