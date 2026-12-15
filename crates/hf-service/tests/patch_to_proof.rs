#![cfg(feature = "patch-to-proof")]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::Utc;
use hf_core::crash::{Crash, CrashKind, CrashOrigin};
use hf_core::engine::{EngineKind, FuzzRunConfig};
use hf_core::error::ClassifiedError;
use hf_core::harness::{BuildCommand, Harness, HarnessStatus, SmokeRunSummary};
use hf_core::runtime::{
    CommandResult, CommandTermination, ImmutableImageReference, ResourceLimits, RuntimeAdapter,
};
use hf_core::target::{
    InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
};
use hf_service::evidence::CampaignEvidencePricing;
#[cfg(unix)]
use hf_service::{RemediationApprover, RemediationOperationStatus, RemediationStartRequest};
use hf_service::{RemediationDraftRequest, ServiceContainer};
use hf_storage::{HarnessApprovalKind, RunRecord, RunStatus, Store};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

#[derive(Default)]
struct VerificationRuntime {
    calls: Mutex<Vec<Vec<String>>>,
    /// The exit status and output of the original replay, when it is not the
    /// finding's own sanitizer report.
    original_replay: Option<(i32, &'static str)>,
    /// A program whose run the sandbox does not complete.
    unfinished: Option<(&'static str, Unfinished)>,
    /// The patched replay overwrites the patched binary in its writable
    /// working directory, as an input-driven program can.
    patched_replay_rewrites_binary: bool,
}

#[derive(Clone, Copy, Debug)]
enum Unfinished {
    TimedOut,
    RuntimeError,
    /// Docker could not start the container.
    DockerFailure,
}

impl VerificationRuntime {
    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl RuntimeAdapter for VerificationRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<ImmutableImageReference>, ClassifiedError> {
        ImmutableImageReference::from_sha256_id(format!("sha256:{}", "f".repeat(64))).map(Some)
    }

    async fn run_command(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        self.calls.lock().unwrap().push(cmd.to_vec());
        if let Some((program, unfinished)) = self.unfinished {
            if cmd.first().is_some_and(|first| first == program) {
                let (exit_code, termination) = match unfinished {
                    Unfinished::RuntimeError => {
                        return Err(ClassifiedError::Sandbox(
                            "docker daemon unreachable".to_owned(),
                        ))
                    }
                    Unfinished::TimedOut => (-1, CommandTermination::TimedOut),
                    Unfinished::DockerFailure => (125, CommandTermination::Completed),
                };
                return Ok(CommandResult {
                    exit_code,
                    stdout: String::new(),
                    stderr: String::new(),
                    workspace: cwd.to_path_buf(),
                    termination,
                });
            }
        }
        if self.patched_replay_rewrites_binary
            && cmd == ["/work/fuzz_parse_packet", "/evidence/out/crash-proof"]
        {
            std::fs::write(cwd.join("fuzz_parse_packet"), b"rewritten-binary").unwrap();
        }
        if cmd.first().is_some_and(|program| program == "bash") {
            std::fs::write(cwd.join("fuzz_parse_packet"), b"patched-binary").unwrap();
        }
        // The run's evidence is the mounted workspace of the original replay.
        let original_replay = cmd
            .first()
            .is_some_and(|program| program == "/work/input/harness");
        let (exit_code, stderr) = match (original_replay, self.original_replay) {
            (true, Some(replay)) => replay,
            (true, None) => (77, "ERROR: AddressSanitizer: heap-buffer-overflow"),
            (false, _) => (0, ""),
        };
        Ok(CommandResult {
            exit_code,
            stdout: if cmd.iter().any(|arg| arg.starts_with("-max_total_time=")) {
                "DONE".to_owned()
            } else {
                String::new()
            },
            stderr: stderr.to_owned(),
            workspace: cwd.to_path_buf(),
            termination: CommandTermination::Completed,
        })
    }

    async fn write_file(&self, path: &Path, content: &str) -> Result<(), ClassifiedError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, content).unwrap();
        Ok(())
    }

    async fn read_file(&self, path: &Path) -> Result<String, ClassifiedError> {
        std::fs::read_to_string(path).map_err(|error| ClassifiedError::Sandbox(error.to_string()))
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn component_digest(prefix: &[u8], entries: &[(&str, &[u8])]) -> String {
    let mut digest = Sha256::new();
    digest.update(prefix);
    for (path, bytes) in entries {
        digest.update(path.as_bytes());
        digest.update(b"\0");
        digest.update(bytes);
        digest.update(b"\0");
    }
    hex::encode(digest.finalize())
}

fn workspace_root() -> &'static Path {
    static ROOT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    ROOT.get_or_init(|| {
        let root = std::env::temp_dir().join(format!(
            "oxfuzz_patch_to_proof_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::env::set_var("HF_WORKSPACE_DIR", &root);
        hf_service::initialize_workspace_root().unwrap();
        root
    })
}

async fn fixture() -> (
    ServiceContainer,
    Arc<VerificationRuntime>,
    tempfile::TempDir,
    Uuid,
    Uuid,
) {
    fixture_with(VerificationRuntime::default()).await
}

async fn fixture_with(
    runtime: VerificationRuntime,
) -> (
    ServiceContainer,
    Arc<VerificationRuntime>,
    tempfile::TempDir,
    Uuid,
    Uuid,
) {
    let _ = workspace_root();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("parser.c"), b"unsafe();\n").unwrap();
    let store = Arc::new(
        Store::connect(project.path().join("oxfuzz.db"))
            .await
            .unwrap(),
    );
    let target = TargetCandidate {
        id: Uuid::new_v4(),
        project_root: project.path().to_path_buf(),
        symbol: "parse_packet".to_owned(),
        language: TargetLanguage::C,
        kind: TargetKind::Function,
        location: SourceLocation {
            file: project.path().join("parser.c"),
            line: 1,
            col: 1,
            end_line: None,
            end_col: None,
        },
        signature: None,
        input_surface: InputSurface::Bytes,
        complexity: 1,
        accumulated_complexity: 1,
        reachable_functions: Vec::new(),
        fit_score: 1.0,
        sanitizers: vec![Sanitizer::Address],
        rationale: "fixture".to_owned(),
    };
    store.upsert_target(&target, Utc::now()).await.unwrap();

    let harness_source =
        "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long n){return n>0?d[0]:0;}";
    let original_binary = b"original-binary";
    let harness_sha256 = sha256(harness_source.as_bytes());
    let original_binary_sha256 = sha256(original_binary);
    let mut harness = Harness {
        id: Uuid::new_v4(),
        target_id: target.id,
        engine: EngineKind::LibFuzzer,
        source: harness_source.to_owned(),
        language: TargetLanguage::C,
        build_cmd: BuildCommand {
            compiler: "clang".to_owned(),
            args: Vec::new(),
            // As the harness pipeline records it: the absolute host path of
            // the approved binary in the target's workspace.
            output: hf_service::workspace_dir(project.path(), "parse_packet")
                .join("fuzz_parse_packet"),
            extra_flags: Vec::new(),
        },
        sanitizer: Sanitizer::Address,
        status: HarnessStatus::SmokePassed,
        smoke_run: Some(SmokeRunSummary {
            duration_secs: 60,
            execs_per_sec: 1.0,
            crashes: 0,
            passed: true,
            source_sha256: Some(harness_sha256.clone()),
            binary_sha256: Some(original_binary_sha256.clone()),
            run_id: Some(Uuid::new_v4()),
        }),
        custom_mutator: None,
        cmplog: None,
    };
    store.upsert_harness(&harness).await.unwrap();
    harness.status = HarnessStatus::Promoted;
    store
        .promote_harness_with_approval(
            &harness,
            HarnessApprovalKind::CleanSmoke,
            &harness_sha256,
            &original_binary_sha256,
            Utc::now(),
        )
        .await
        .unwrap();

    let mut run = RunRecord::new(
        project.path().to_string_lossy(),
        EngineKind::LibFuzzer,
        Some(FuzzRunConfig {
            harness_id: harness.id,
            engine: EngineKind::LibFuzzer,
            duration: Some(std::time::Duration::from_secs(60)),
            max_mem_mb: 2048,
            max_cpus: 1,
            seed_corpus: None,
            sanitizer: Sanitizer::Address,
            env: Vec::new(),
            extra_args: Vec::new(),
            seed: Some(7),
            replay_of: None,
            input_manifest_sha256: None,
            input_timeout: None,
            resume: false,
            cmplog: false,
            stdin_input: false,
            fuzz_test: None,
        }),
        Utc::now(),
    );
    run.status = RunStatus::Done;
    run.ended_at = Some(Utc::now());
    run.harness_rev = Some(harness_sha256);
    run.binary_rev = Some(original_binary_sha256);
    run.context_rev = Some("4".repeat(64));
    run.source_rev = Some(component_digest(
        b"oxfuzz-run-source-v1\0",
        &[("parser.c", b"unsafe();\n")],
    ));
    run.corpus_rev = Some(component_digest(
        b"oxfuzz-run-corpus-v1\0",
        &[("corpus/seed", b"seed")],
    ));
    run.sandbox_rev = Some(format!("docker-image-id-sha256:{}", "f".repeat(64)));
    run.evidence_dir = Some(format!("runs/{}/out", run.id));
    store.insert_run(&run).await.unwrap();
    store
        .set_run_harness_source(run.id, harness_source)
        .await
        .unwrap();

    let target_workspace = hf_service::workspace_dir(project.path(), "parse_packet");
    let run_root = target_workspace.join("runs").join(run.id.to_string());
    std::fs::create_dir_all(run_root.join("input")).unwrap();
    std::fs::create_dir_all(run_root.join("corpus")).unwrap();
    std::fs::create_dir_all(run_root.join("out")).unwrap();
    std::fs::write(run_root.join("input/harness"), original_binary).unwrap();
    std::fs::write(run_root.join("input/harness.source"), harness_source).unwrap();
    std::fs::write(run_root.join("corpus/seed"), b"seed").unwrap();
    let crash_path = run_root.join("out/crash-proof");
    std::fs::write(&crash_path, b"crash").unwrap();
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: target.id,
        input_path: crash_path,
        stack_signature: "1".repeat(64),
        kind: CrashKind::Asan,
        summary: "overflow".to_owned(),
        minimized: true,
        bug_report: None,
        casr: None,
        origin: CrashOrigin::Target,
    };
    store.upsert_crash(&crash).await.unwrap();

    let runtime = Arc::new(runtime);
    let container = ServiceContainer::new(runtime.clone(), None).with_store(store);
    (container, runtime, project, run.id, crash.id)
}

/// Draft, approve and verify the fixture's patch, and wait for the terminal
/// result.
#[cfg(unix)]
async fn verify_to_completion(
    container: &ServiceContainer,
    run_id: Uuid,
    finding_id: Uuid,
) -> hf_service::RemediationOperationView {
    let draft = container
        .create_remediation_operation(RemediationDraftRequest {
            run_id,
            finding_id,
            patch: "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n".to_owned(),
            follow_up_fuzz_seconds: 1,
            pricing: CampaignEvidencePricing {
                compute_usd_per_hour: 0.0,
                model_cost_usd: 0.0,
            },
        })
        .await
        .unwrap();
    container
        .approve_remediation_operation(draft.operation_id, RemediationApprover::DesktopOperator)
        .await
        .unwrap();
    container
        .start_remediation_verification(RemediationStartRequest {
            operation_id: draft.operation_id,
        })
        .await
        .unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let view = container
                .remediation_operation(draft.operation_id)
                .await
                .unwrap();
            if matches!(
                view.status,
                RemediationOperationStatus::Verified
                    | RemediationOperationStatus::Rejected
                    | RemediationOperationStatus::Inconclusive
            ) {
                break view;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("verification should finish")
}

/// The original replay must show the finding's crash before a patch can be
/// credited with fixing it. Docker's own failure (125) and a SIGKILL of an
/// input whose finding is a sanitizer report (137) showed no crash: the
/// stage passed on them, and a patch that fixed nothing was verified.
#[cfg(unix)]
#[tokio::test]
async fn an_original_replay_the_sandbox_failed_or_killed_does_not_count_as_reproduced() {
    for (exit_code, stderr) in [
        (
            125,
            "docker: Error response from daemon: failed to create task for container",
        ),
        (137, ""),
    ] {
        let (container, runtime, _project, run_id, finding_id) =
            fixture_with(VerificationRuntime {
                original_replay: Some((exit_code, stderr)),
                ..VerificationRuntime::default()
            })
            .await;
        let terminal = verify_to_completion(&container, run_id, finding_id).await;
        assert_eq!(
            terminal.status,
            RemediationOperationStatus::Inconclusive,
            "exit {exit_code}"
        );
        let evidence = terminal.verification.expect("terminal sandbox evidence");
        assert_eq!(
            evidence.original_replay.status,
            hf_crash::remediation::VerificationStageStatus::Inconclusive,
            "exit {exit_code}: {}",
            evidence.original_replay.detail_code
        );
        assert!(
            !runtime
                .calls()
                .iter()
                .any(|command| command.first().is_some_and(|value| value == "patch")),
            "exit {exit_code}: no later stage runs"
        );
    }
}

/// The patched binary is revalidated before every execution of it. Here the
/// patched replay rewrites it; the corpus replays and follow-up fuzzing that
/// came next ran the rewritten file and verified the fix.
#[cfg(unix)]
#[tokio::test]
async fn a_patched_binary_that_changed_after_its_build_is_not_executed_again() {
    let (container, runtime, _project, run_id, finding_id) = fixture_with(VerificationRuntime {
        patched_replay_rewrites_binary: true,
        ..VerificationRuntime::default()
    })
    .await;
    let terminal = verify_to_completion(&container, run_id, finding_id).await;
    assert_eq!(terminal.status, RemediationOperationStatus::Inconclusive);
    let evidence = terminal.verification.expect("terminal sandbox evidence");
    assert_eq!(evidence.patched_replay.detail_code, "patched_replay_clean");
    assert_eq!(evidence.regression.detail_code, "patched_binary_changed");
    let calls = runtime.calls();
    assert!(
        !calls.contains(&vec![
            "/work/fuzz_parse_packet".to_owned(),
            "/evidence/corpus/seed".to_owned()
        ]),
        "{calls:?}"
    );
    assert!(
        !calls.iter().any(|command| command
            .iter()
            .any(|value| value.starts_with("-max_total_time="))),
        "{calls:?}"
    );
}

/// A patch or build the sandbox did not finish says nothing about the patch.
/// Each of these was recorded as a failed patch or build, which rejected the
/// candidate.
#[cfg(unix)]
#[tokio::test]
async fn a_patch_or_build_the_sandbox_did_not_finish_is_inconclusive_not_rejected() {
    for (program, unfinished, detail) in [
        ("bash", Unfinished::TimedOut, "build_timeout"),
        ("bash", Unfinished::RuntimeError, "build_runtime_error"),
        ("bash", Unfinished::DockerFailure, "build_runtime_error"),
        ("patch", Unfinished::TimedOut, "patch_timeout"),
        ("patch", Unfinished::RuntimeError, "patch_runtime_error"),
    ] {
        let (container, _runtime, _project, run_id, finding_id) =
            fixture_with(VerificationRuntime {
                unfinished: Some((program, unfinished)),
                ..VerificationRuntime::default()
            })
            .await;
        let terminal = verify_to_completion(&container, run_id, finding_id).await;
        assert_eq!(
            terminal.status,
            RemediationOperationStatus::Inconclusive,
            "{program} {unfinished:?}"
        );
        let evidence = terminal.verification.expect("terminal sandbox evidence");
        assert_eq!(
            evidence.patch_build.status,
            hf_crash::remediation::VerificationStageStatus::Inconclusive,
            "{program} {unfinished:?}"
        );
        assert_eq!(evidence.patch_build.detail_code, detail);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn approved_patch_runs_all_required_stages_and_persists_verified_evidence() {
    let (container, runtime, _project, run_id, finding_id) = fixture().await;
    let draft = container
        .create_remediation_operation(RemediationDraftRequest {
            run_id,
            finding_id,
            patch: "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n".to_owned(),
            follow_up_fuzz_seconds: 1,
            pricing: CampaignEvidencePricing {
                compute_usd_per_hour: 0.0,
                model_cost_usd: 0.0,
            },
        })
        .await
        .unwrap();
    assert_eq!(draft.status, RemediationOperationStatus::Draft);
    assert!(
        runtime.calls().is_empty(),
        "draft creation must not execute code"
    );

    let approved = container
        .approve_remediation_operation(draft.operation_id, RemediationApprover::DesktopOperator)
        .await
        .unwrap();
    assert_eq!(approved.status, RemediationOperationStatus::Approved);
    assert!(
        runtime.calls().is_empty(),
        "approval alone must not execute code"
    );

    container
        .start_remediation_verification(RemediationStartRequest {
            operation_id: draft.operation_id,
        })
        .await
        .unwrap();
    let terminal = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let view = container
                .remediation_operation(draft.operation_id)
                .await
                .unwrap();
            if view.status == RemediationOperationStatus::Verified {
                break view;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("verification should finish");

    let evidence = terminal.verification.expect("terminal sandbox evidence");
    assert_eq!(evidence.original_replay.detail_code, "original_reproduced");
    assert_eq!(evidence.patch_build.detail_code, "patch_built");
    assert_eq!(evidence.patched_replay.detail_code, "patched_replay_clean");
    assert_eq!(evidence.regression.cases, 1);
    assert_eq!(evidence.follow_up_fuzz.detail_code, "follow_up_clean");
    assert_ne!(
        evidence.patched_binary_sha256.as_deref(),
        Some(terminal.binding.original_binary_sha256.as_str())
    );

    let calls = runtime.calls();
    assert!(calls
        .iter()
        .any(|command| command.first().is_some_and(|value| value == "patch")));
    // The patched build writes beside the patched sources. The recorded
    // output is a host path that does not exist in the sandbox (every real
    // verification was rejected at this stage) and names the approved binary,
    // which the patched build must never overwrite.
    // Only the working directory is mounted (at `/work`), so a host path in
    // a command names nothing in the sandbox: the replay "crashed" with
    // exit 127 whatever the patch did, and the original "reproduced" the
    // same way. Every path a stage passes must be one the sandbox has.
    let host_root = workspace_root().to_string_lossy().into_owned();
    for command in &calls {
        for argument in command {
            assert!(
                !argument.contains(&host_root),
                "a host path reached the sandbox command line: {command:?}"
            );
        }
    }
    assert!(
        calls.contains(&vec![
            "/work/input/harness".to_owned(),
            "/work/out/crash-proof".to_owned()
        ]),
        "{calls:?}"
    );
    assert!(
        calls.contains(&vec![
            "/work/fuzz_parse_packet".to_owned(),
            "/evidence/out/crash-proof".to_owned()
        ]),
        "{calls:?}"
    );
    assert!(
        calls.contains(&vec![
            "/work/fuzz_parse_packet".to_owned(),
            "/evidence/corpus/seed".to_owned()
        ]),
        "{calls:?}"
    );
    let follow_up = calls
        .iter()
        .find(|command| {
            command
                .iter()
                .any(|value| value.starts_with("-max_total_time="))
        })
        .expect("follow-up fuzzing command");
    assert_eq!(follow_up[0], "/patched/fuzz_parse_packet");
    // libFuzzer writes what it finds into its first corpus directory: that is
    // a fresh one, and the retained corpus is only read.
    assert_eq!(
        follow_up[follow_up.len() - 2..],
        ["/work/corpus".to_owned(), "/evidence/corpus".to_owned()]
    );
    let build = calls
        .iter()
        .find(|command| command.first().is_some_and(|value| value == "bash"))
        .expect("patched build command");
    // The harness's own build script against the staged tree: the patched
    // binary lands in the build directory, never at the approved binary's
    // host path.
    assert!(
        build[2].ends_with(
            "-o /tmp/'fuzz_parse_packet' && cp /tmp/'fuzz_parse_packet' \
             /work/'fuzz_parse_packet' && chmod +x /work/'fuzz_parse_packet'"
        ),
        "patched build output is not build-relative: {}",
        build[2]
    );
    assert!(build[2].contains("/work/'parser.c'"), "{}", build[2]);
    assert!(calls
        .iter()
        .any(|command| command.first().is_some_and(|value| value == "bash")));
    assert!(calls.iter().any(|command| command
        .iter()
        .any(|value| value.starts_with("-max_total_time="))));
}

#[cfg(unix)]
#[tokio::test]
async fn remediation_approval_persists_only_server_authored_attribution() {
    let (container, _runtime, _project, run_id, finding_id) = fixture().await;
    let draft = container
        .create_remediation_operation(RemediationDraftRequest {
            run_id,
            finding_id,
            patch: "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n".to_owned(),
            follow_up_fuzz_seconds: 1,
            pricing: CampaignEvidencePricing {
                compute_usd_per_hour: 0.0,
                model_cost_usd: 0.0,
            },
        })
        .await
        .unwrap();

    // VULN-009: the web transport carries no identity, so the durable record
    // attributes the transport itself. The API takes no operator parameter,
    // so no caller string can reach the approval JSON.
    container
        .approve_remediation_operation(draft.operation_id, RemediationApprover::WebApi)
        .await
        .unwrap();
    let record = container
        .store()
        .expect("fixture store")
        .remediation_operation(draft.operation_id)
        .await
        .unwrap()
        .expect("approved operation");
    let approval: serde_json::Value =
        serde_json::from_str(record.approval_json.as_deref().expect("approval json"))
            .expect("valid approval json");
    assert_eq!(approval["operator"], "web-api");
    assert!(approval
        .get("approval_id")
        .is_some_and(serde_json::Value::is_string));
}
#[cfg(unix)]
#[tokio::test]
async fn unapproved_operation_cannot_start_or_claim_verified_status() {
    let (container, runtime, _project, run_id, finding_id) = fixture().await;
    let draft = container
        .create_remediation_operation(RemediationDraftRequest {
            run_id,
            finding_id,
            patch: "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n".to_owned(),
            follow_up_fuzz_seconds: 1,
            pricing: CampaignEvidencePricing {
                compute_usd_per_hour: 0.0,
                model_cost_usd: 0.0,
            },
        })
        .await
        .unwrap();

    let error = container
        .start_remediation_verification(RemediationStartRequest {
            operation_id: draft.operation_id,
        })
        .await
        .expect_err("draft execution must fail");
    assert!(error.to_string().contains("approved"));
    assert!(runtime.calls().is_empty());
}

/// The design requires guardrail authorization before the first sandbox
/// command. A denial must refuse the start and leave the approved operation
/// exactly as it was, rather than claiming it and stranding it in `running`.
#[cfg(unix)]
#[tokio::test]
async fn verification_does_not_start_without_guardrail_authorization() {
    use hf_guardrails::{DenyAll, GuardrailPolicy, Guardrails, RiskTier};

    let (container, runtime, _project, run_id, finding_id) = fixture().await;
    let draft = container
        .create_remediation_operation(RemediationDraftRequest {
            run_id,
            finding_id,
            patch: "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n".to_owned(),
            follow_up_fuzz_seconds: 1,
            pricing: CampaignEvidencePricing {
                compute_usd_per_hour: 0.0,
                model_cost_usd: 0.0,
            },
        })
        .await
        .unwrap();
    container
        .approve_remediation_operation(draft.operation_id, RemediationApprover::DesktopOperator)
        .await
        .unwrap();

    // The same durable store, under a policy that denies every high-risk action.
    let denied = ServiceContainer::new(runtime.clone(), None)
        .with_store(Arc::clone(container.store().expect("fixture store")))
        .with_guardrails(Guardrails::new(
            GuardrailPolicy {
                auto_allow_max: RiskTier::Low,
                deny_at: Some(RiskTier::Low),
            },
            Arc::new(DenyAll),
        ));
    let error = denied
        .start_remediation_verification(RemediationStartRequest {
            operation_id: draft.operation_id,
        })
        .await
        .expect_err("a denied action never starts sandbox verification");
    assert!(
        error.to_string().contains("guardrail"),
        "the refusal names the guardrail: {error}"
    );

    let view = container
        .remediation_operation(draft.operation_id)
        .await
        .unwrap();
    assert_eq!(
        view.status,
        RemediationOperationStatus::Approved,
        "a denied start leaves the operation approved, never claimed"
    );
    assert!(
        runtime.calls().is_empty(),
        "a denied start executes nothing"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn windows_refuses_patch_to_proof_without_secure_evidence_reads() {
    let (container, runtime, _project, run_id, finding_id) = fixture().await;

    let error = container
        .create_remediation_operation(RemediationDraftRequest {
            run_id,
            finding_id,
            patch: "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n".to_owned(),
            follow_up_fuzz_seconds: 1,
            pricing: CampaignEvidencePricing {
                compute_usd_per_hour: 0.0,
                model_cost_usd: 0.0,
            },
        })
        .await
        .expect_err("Windows must refuse an evidence read without handle-relative traversal");

    assert!(
        error.to_string().contains(
            "proof-carrying evidence reads require descriptor-relative filesystem access"
        ),
        "the refusal names the unavailable secure read: {error}"
    );
    assert!(
        runtime.calls().is_empty(),
        "an unavailable evidence read executes nothing"
    );
}

/// The verification workflow outlives the view that started it. A view that
/// reopens a finding has only the finding's id, so the newest operation must
/// be reachable from it; before this, an approved operation could not be
/// started or followed after a reload.
#[cfg(unix)]
#[tokio::test]
async fn the_newest_operation_of_a_finding_is_found_again_from_the_finding() {
    let (container, _runtime, _project, run_id, finding_id) = fixture().await;
    assert!(container
        .latest_remediation_operation_for_finding(finding_id)
        .await
        .unwrap()
        .is_none());
    let draft = container
        .create_remediation_operation(RemediationDraftRequest {
            run_id,
            finding_id,
            patch: "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n".to_owned(),
            follow_up_fuzz_seconds: 1,
            pricing: CampaignEvidencePricing {
                compute_usd_per_hour: 0.0,
                model_cost_usd: 0.0,
            },
        })
        .await
        .unwrap();
    let found = container
        .latest_remediation_operation_for_finding(finding_id)
        .await
        .unwrap()
        .expect("the draft is found from its finding");
    assert_eq!(found.operation_id, draft.operation_id);
    assert_eq!(found.status, RemediationOperationStatus::Draft);
}
