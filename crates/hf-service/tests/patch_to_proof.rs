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
    /// The first command reports that it has started and then waits to be
    /// let go.
    pause: Mutex<Option<Pause>>,
}

type Pause = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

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
        let pause = self.pause.lock().unwrap().take();
        if let Some((started, release)) = pause {
            started.send(()).unwrap();
            release.await.unwrap();
        }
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
    let runtime = Arc::new(runtime);
    let (container, project, run_id, finding_id) =
        fixture_of(&Evidence::stand_in(), runtime.clone()).await;
    (container, runtime, project, run_id, finding_id)
}

/// What a finished run retained about one finding: the project source, the
/// approved harness and its binary, and the input that crashes it.
struct Evidence {
    engine: EngineKind,
    harness_source: String,
    compiler: &'static str,
    build_args: Vec<String>,
    /// The content of the project's `parser.c`.
    project_source: Vec<u8>,
    original_binary: Vec<u8>,
    reproducer: Vec<u8>,
    sandbox_image_sha256: String,
    /// The run fed the harness on standard input (it owns its AFL++ loop).
    stdin_input: bool,
    /// The name of the input the engine saved, when `reproducer` is the
    /// minimized input triage made from it (`<crash id>.min`). `None` leaves
    /// the reproducer under a plain crash name.
    minimized_from: Option<&'static str>,
    /// The engine arguments the run was started with besides the service's.
    run_extra_args: Vec<String>,
    /// The workspace the run lives in is named after the file and the
    /// symbol (`parser.c::parse_packet`), as it is for a target selected
    /// with its file, and not after the symbol alone.
    file_qualified: bool,
}

impl Evidence {
    /// Evidence no program reads: the stand-in runtime compiles and runs
    /// nothing.
    fn stand_in() -> Self {
        Self {
            engine: EngineKind::LibFuzzer,
            harness_source:
                "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long n){return n>0?d[0]:0;}"
                    .to_owned(),
            compiler: "clang",
            build_args: Vec::new(),
            project_source: b"unsafe();\n".to_vec(),
            original_binary: b"original-binary".to_vec(),
            reproducer: b"crash".to_vec(),
            sandbox_image_sha256: "f".repeat(64),
            stdin_input: false,
            minimized_from: None,
            run_extra_args: Vec::new(),
            file_qualified: false,
        }
    }

    /// The name of the workspace the run lives in.
    fn selector(&self) -> &'static str {
        if self.file_qualified {
            "parser.c::parse_packet"
        } else {
            "parse_packet"
        }
    }

    /// The harness of the evidence, built to `output`.
    fn harness(&self, target_id: Uuid, output: PathBuf) -> Harness {
        let original_binary_sha256 = sha256(&self.original_binary);
        Harness {
            id: Uuid::new_v4(),
            target_id,
            engine: self.engine,
            source: self.harness_source.clone(),
            language: TargetLanguage::C,
            build_cmd: BuildCommand {
                compiler: self.compiler.to_owned(),
                args: self.build_args.clone(),
                output,
                extra_flags: Vec::new(),
            },
            sanitizer: Sanitizer::Address,
            status: HarnessStatus::SmokePassed,
            smoke_run: Some(SmokeRunSummary {
                duration_secs: 60,
                execs_per_sec: 1.0,
                crashes: 0,
                passed: true,
                source_sha256: Some(sha256(self.harness_source.as_bytes())),
                binary_sha256: Some(original_binary_sha256),
                run_id: Some(Uuid::new_v4()),
            }),
            custom_mutator: None,
            cmplog: None,
        }
    }
}

/// A store and workspace holding a finished run of `evidence` with one
/// finding, and a container that executes through `runtime`.
async fn fixture_of(
    evidence: &Evidence,
    runtime: Arc<dyn RuntimeAdapter>,
) -> (ServiceContainer, tempfile::TempDir, Uuid, Uuid) {
    let _ = workspace_root();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("parser.c"), &evidence.project_source).unwrap();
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

    let harness_source = evidence.harness_source.as_str();
    let original_binary = evidence.original_binary.as_slice();
    let harness_sha256 = sha256(harness_source.as_bytes());
    let original_binary_sha256 = sha256(original_binary);
    // As the harness pipeline records it: the absolute host path of the
    // approved binary in the target's workspace.
    let mut harness = evidence.harness(
        target.id,
        hf_service::workspace_dir(project.path(), evidence.selector()).join("fuzz_parse_packet"),
    );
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
        evidence.engine,
        Some(FuzzRunConfig {
            harness_id: harness.id,
            engine: evidence.engine,
            duration: Some(std::time::Duration::from_secs(60)),
            max_mem_mb: 2048,
            max_cpus: 1,
            // A run records the corpus of its workspace, which is how the
            // workspace of a file-qualified target is found again.
            seed_corpus: evidence.file_qualified.then(|| {
                hf_service::workspace_dir(project.path(), evidence.selector()).join("corpus")
            }),
            sanitizer: Sanitizer::Address,
            env: Vec::new(),
            extra_args: evidence.run_extra_args.clone(),
            seed: Some(7),
            replay_of: None,
            input_manifest_sha256: None,
            input_timeout: None,
            resume: false,
            cmplog: false,
            stdin_input: evidence.stdin_input,
            fuzz_test: None,
        }),
        Utc::now(),
    );
    run.status = RunStatus::Done;
    run.ended_at = Some(Utc::now());
    run.harness_rev = Some(harness_sha256);
    run.binary_rev = Some(original_binary_sha256.clone());
    run.context_rev = Some("4".repeat(64));
    run.source_rev = Some(component_digest(
        b"oxfuzz-run-source-v1\0",
        &[("parser.c", evidence.project_source.as_slice())],
    ));
    run.corpus_rev = Some(component_digest(
        b"oxfuzz-run-corpus-v1\0",
        &[("corpus/seed", b"seed")],
    ));
    run.sandbox_rev = Some(format!(
        "docker-image-id-sha256:{}",
        evidence.sandbox_image_sha256
    ));
    run.evidence_dir = Some(format!("runs/{}/out", run.id));
    store.insert_run(&run).await.unwrap();
    store
        .set_run_harness_source(run.id, harness_source)
        .await
        .unwrap();

    let target_workspace = hf_service::workspace_dir(project.path(), evidence.selector());
    let run_root = target_workspace.join("runs").join(run.id.to_string());
    std::fs::create_dir_all(target_workspace.join("corpus")).unwrap();
    std::fs::create_dir_all(run_root.join("input")).unwrap();
    std::fs::create_dir_all(run_root.join("corpus")).unwrap();
    std::fs::create_dir_all(run_root.join("out")).unwrap();
    std::fs::write(run_root.join("input/harness"), original_binary).unwrap();
    // A run retains its binary as the build left it: executable.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(
            run_root.join("input/harness"),
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
    }
    std::fs::write(run_root.join("input/harness.source"), harness_source).unwrap();
    std::fs::write(run_root.join("corpus/seed"), b"seed").unwrap();
    let crash_id = Uuid::new_v4();
    let (crash_path, reproduction) = match evidence.minimized_from {
        None => (run_root.join("out/crash-proof"), None),
        // As triage leaves a minimized finding: the engine's input stays in
        // the run's output, and the finding names the minimized one.
        Some(artifact) => {
            let original = run_root.join("out").join(artifact);
            std::fs::write(&original, &evidence.reproducer).unwrap();
            let minimized = run_root
                .join("triage/minimized")
                .join(format!("{crash_id}.min"));
            std::fs::create_dir_all(minimized.parent().unwrap()).unwrap();
            let reproduction = serde_json::from_value(serde_json::json!({
                "version": 1,
                "run_id": run.id,
                "crash_id": crash_id,
                "requested_runs": 3,
                "original_input": original,
                "original_sha256": sha256(&evidence.reproducer),
                "candidate_input": minimized,
                "candidate_sha256": sha256(&evidence.reproducer),
                "binary_sha256": original_binary_sha256,
                "image": format!("sha256:{}", evidence.sandbox_image_sha256),
                "original": [],
                "candidate": [],
                "confirmed": true,
            }))
            .unwrap();
            (minimized, Some(reproduction))
        }
    };
    std::fs::write(&crash_path, &evidence.reproducer).unwrap();
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction,
        id: crash_id,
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

    let container = ServiceContainer::new(runtime, None).with_store(store);
    (container, project, run.id, crash.id)
}

/// Draft, approve and verify the fixture's patch, and wait for the terminal
/// result.
#[cfg(unix)]
async fn verify_to_completion(
    container: &ServiceContainer,
    run_id: Uuid,
    finding_id: Uuid,
) -> hf_service::RemediationOperationView {
    verify_patch(
        container,
        (run_id, finding_id),
        "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n",
        (1, std::time::Duration::from_secs(5)),
    )
    .await
}

/// Draft, approve and verify `patch` for the finding of the run, with
/// `follow_up_fuzz_seconds` of follow-up fuzzing, and wait up to `patience`
/// for the terminal result.
#[cfg(unix)]
async fn verify_patch(
    container: &ServiceContainer,
    (run_id, finding_id): (Uuid, Uuid),
    patch: &str,
    (follow_up_fuzz_seconds, patience): (u64, std::time::Duration),
) -> hf_service::RemediationOperationView {
    let draft = container
        .create_remediation_operation(RemediationDraftRequest {
            run_id,
            finding_id,
            patch: patch.to_owned(),
            follow_up_fuzz_seconds,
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
    tokio::time::timeout(patience, async {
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

/// An operation's artifacts go under `remediation/` in the target's
/// workspace, which every sandbox build of the target can write. With a link
/// there, the build tree (a copy of the project's sources and the patch) was
/// made in the directory the link named.
#[cfg(unix)]
#[tokio::test]
async fn a_build_tree_is_not_made_in_a_directory_a_linked_artifact_directory_names() {
    let (container, _runtime, project, run_id, finding_id) = fixture().await;
    let elsewhere = project.path().join("a-directory-of-the-user");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let artifacts = hf_service::workspace_dir(project.path(), "parse_packet").join("remediation");
    assert!(
        std::fs::symlink_metadata(&artifacts).is_err(),
        "the fixture has made no operation yet"
    );
    std::os::unix::fs::symlink(&elsewhere, &artifacts).unwrap();

    let terminal = verify_patch(
        &container,
        (run_id, finding_id),
        "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-unsafe();\n+safe();\n",
        (1, std::time::Duration::from_secs(30)),
    )
    .await;

    assert_ne!(
        terminal.status,
        RemediationOperationStatus::Verified,
        "{terminal:?}"
    );
    assert_eq!(
        std::fs::read_dir(&elsewhere).unwrap().count(),
        0,
        "nothing is made in the directory the link names"
    );
}

#[cfg(unix)]
/// The finding record names its target by the symbol alone, while the run of
/// a target selected with its file lives in the workspace named after both.
/// Verification looked for the run under the symbol, found no binary there
/// and ended before it had replayed anything.
#[cfg(unix)]
#[tokio::test]
async fn a_fix_for_a_file_qualified_target_is_verified_in_that_targets_workspace() {
    let evidence = Evidence {
        file_qualified: true,
        ..Evidence::stand_in()
    };
    let runtime = Arc::new(VerificationRuntime::default());
    let (container, project, run_id, finding_id) = fixture_of(&evidence, runtime).await;

    let terminal = verify_to_completion(&container, run_id, finding_id).await;

    assert_eq!(
        terminal.status,
        RemediationOperationStatus::Verified,
        "{terminal:?}"
    );
    assert!(
        hf_service::workspace_dir(project.path(), "parser.c::parse_packet")
            .join("remediation")
            .is_dir(),
        "the artifacts are kept in the workspace of the run"
    );
    assert!(
        !hf_service::workspace_dir(project.path(), "parse_packet").exists(),
        "nothing is made in a workspace named after the symbol alone"
    );
}

/// Verification builds and replays in the target's workspace, where it has
/// checked each directory it then writes into. A harness build of the target
/// has that workspace mounted writable, so nothing else may work on the
/// target while a verification does: it holds the target's revision from its
/// first stage to its last.
#[cfg(unix)]
#[tokio::test]
async fn verification_holds_the_targets_revision_while_its_stages_run() {
    let (started, has_started) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let (container, _runtime, project, run_id, finding_id) = fixture_with(VerificationRuntime {
        pause: Mutex::new(Some((started, released))),
        ..VerificationRuntime::default()
    })
    .await;
    let verifying = container.clone();
    let verification =
        tokio::spawn(async move { verify_to_completion(&verifying, run_id, finding_id).await });
    has_started.await.unwrap();

    // Anything that needs the target's revision will do: this check takes it
    // before it looks at the harness.
    let other = container.clone();
    let project_path = project.path().to_path_buf();
    let mut other_operation = tokio::spawn(async move {
        let _ = other
            .check_run_harness(&project_path, "parse_packet", EngineKind::LibFuzzer)
            .await;
    });
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(100), &mut other_operation)
            .await
            .is_err(),
        "another operation on the target ran during a verification stage"
    );

    release.send(()).unwrap();
    let terminal = verification.await.unwrap();
    assert_eq!(
        terminal.status,
        RemediationOperationStatus::Verified,
        "{terminal:?}"
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), other_operation)
        .await
        .expect("the other operation goes on once the verification has finished")
        .unwrap();
}

/// Lock the revision file of `target` and nothing else, which is all this
/// process sees of another one that holds the target. The file is named as
/// the service names it: after the digest of the resolved workspace path.
#[cfg(unix)]
fn hold_target_as_another_process(project: &Path, target: &str) -> std::fs::File {
    let workspace = std::fs::canonicalize(hf_service::workspace_dir(project, target)).unwrap();
    let digest = Sha256::digest(workspace.as_os_str().as_encoded_bytes());
    let locks = hf_service::init::user_app_dir().join("locks");
    std::fs::create_dir_all(&locks).unwrap();
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(locks.join(format!("harness-revision-{digest:x}.lock")))
        .unwrap();
    file.try_lock().expect("nothing else holds the target");
    file
}

/// A verification is claimed before it runs, and a claimed one cannot be
/// started again. When another oxfuzz process held the target at that
/// moment, the claimed verification ended inconclusive without a single
/// stage, and the approved patch needed a new draft and a new approval. It
/// waits for the other process as it waits for a campaign in its own.
#[cfg(unix)]
#[tokio::test]
async fn a_verification_waits_for_a_target_another_process_holds() {
    let (container, runtime, project, run_id, finding_id) = fixture().await;
    let other_process = hold_target_as_another_process(project.path(), "parse_packet");
    let verifying = container.clone();
    let verification =
        tokio::spawn(async move { verify_to_completion(&verifying, run_id, finding_id).await });
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    assert!(
        !verification.is_finished(),
        "the verification ended while the target was held"
    );
    assert!(runtime.calls().is_empty(), "a stage ran on a held target");

    drop(other_process);
    let terminal = verification.await.unwrap();
    assert_eq!(
        terminal.status,
        RemediationOperationStatus::Verified,
        "{terminal:?}"
    );
}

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

/// The reproducer of a minimized out-of-memory finding is named after the
/// crash id. Both replays of it run under the limit of the finding, which its
/// engine's own `oom-` file names; a corpus input is not the finding's and
/// runs as it did in the run.
#[cfg(unix)]
#[tokio::test]
async fn both_replays_of_an_out_of_memory_reproducer_run_under_its_limit() {
    let runtime = Arc::new(VerificationRuntime::default());
    let evidence = Evidence {
        minimized_from: Some("oom-5e8625d4e1924be1b084e02b15da173bf675ad5c"),
        ..Evidence::stand_in()
    };
    let (container, _project, run_id, finding_id) = fixture_of(&evidence, runtime.clone()).await;
    let terminal = verify_to_completion(&container, run_id, finding_id).await;
    assert_eq!(
        terminal.status,
        RemediationOperationStatus::Verified,
        "{terminal:?}"
    );

    let calls = runtime.calls();
    let limit = "-malloc_limit_mb=1024".to_owned();
    let minimized = |command: &&Vec<String>| {
        command.last().is_some_and(|input| {
            Path::new(input)
                .extension()
                .is_some_and(|extension| extension == "min")
        })
    };
    let of_reproducer: Vec<_> = calls.iter().filter(minimized).collect();
    let programs: Vec<&str> = of_reproducer
        .iter()
        .map(|command| command[0].as_str())
        .collect();
    assert_eq!(
        programs,
        ["/work/input/harness", "/work/fuzz_parse_packet"],
        "the original and the patched replay: {calls:?}"
    );
    for command in of_reproducer {
        assert_eq!(command.len(), 3, "{command:?}");
        assert_eq!(command[1], limit, "{command:?}");
    }
    assert!(
        calls.contains(&vec![
            "/work/fuzz_parse_packet".to_owned(),
            "/evidence/corpus/seed".to_owned()
        ]),
        "a corpus replay gets no limit: {calls:?}"
    );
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

/// The project of the live test. Every input leaks 64 bytes; an input that
/// starts with `X` and is longer than eight bytes overflows `small`.
#[cfg(unix)]
const LEAKING_PARSER: &str = "#include <stdlib.h>\n\
#include <string.h>\n\
int parse_packet(const unsigned char *data, long len) {\n\
\x20 char *volatile kept = malloc(64);\n\
\x20 char small[8];\n\
\x20 char *volatile out = small;\n\
\x20 memset(kept, 1, 64);\n\
\x20 kept = 0;\n\
\x20 if (len > 0 && data[0] == 'X') memcpy(out, data, (unsigned long)len);\n\
\x20 return out == small;\n\
}\n";

/// The fix of the overflow. The leak stays.
#[cfg(unix)]
const BOUNDED_COPY_PATCH: &str = "--- a/parser.c\n\
+++ b/parser.c\n\
@@ -7,5 +7,5 @@\n\
\x20  memset(kept, 1, 64);\n\
\x20  kept = 0;\n\
-  if (len > 0 && data[0] == 'X') memcpy(out, data, (unsigned long)len);\n\
+  if (len > 0 && len <= 8 && data[0] == 'X') memcpy(out, data, (unsigned long)len);\n\
\x20  return out == small;\n\
\x20}\n";

/// A project's own harness that owns its AFL++ loop: started with a file
/// name alone it reads nothing.
#[cfg(unix)]
const AFL_LOOP_HARNESS: &str = "#include <unistd.h>\n\
__AFL_FUZZ_INIT();\n\
int parse_packet(const unsigned char *data, long len);\n\
int main(void) {\n\
\x20 __AFL_INIT();\n\
\x20 unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;\n\
\x20 while (__AFL_LOOP(1000)) {\n\
\x20   long len = __AFL_FUZZ_TESTCASE_LEN;\n\
\x20   parse_packet(buf, len);\n\
\x20 }\n\
\x20 return 0;\n\
}\n";

/// Fix verification against the real sandbox, for the two things a stand-in
/// runtime cannot show. The harness owns its AFL++ loop, so every replay has
/// to feed it on standard input: started with the reproducer as its argument
/// it reads nothing and the original replay cannot reproduce. The target
/// leaks on every input, patched or not: AFL++ fuzzes without leak detection,
/// and a replay that looked for leaks ended the patched replay with a
/// `LeakSanitizer` report, which read as the crash still being there.
#[cfg(unix)]
#[tokio::test]
#[ignore = "requires a local Docker daemon and the pinned sandbox image"]
async fn live_a_fix_behind_an_afl_loop_harness_of_a_leaking_target_is_verified() {
    let (runtime, image_sha256) = live_runtime().await;
    let mut evidence = Evidence {
        engine: EngineKind::AflPlusPlus,
        harness_source: AFL_LOOP_HARNESS.to_owned(),
        compiler: "afl-clang-fast",
        build_args: ["-g", "-O0", "-fsanitize=address"]
            .map(str::to_owned)
            .to_vec(),
        project_source: LEAKING_PARSER.as_bytes().to_vec(),
        original_binary: Vec::new(),
        reproducer: vec![b'X'; 64],
        sandbox_image_sha256: image_sha256,
        stdin_input: true,
        minimized_from: None,
        run_extra_args: Vec::new(),
        file_qualified: false,
    };
    let build = live_build(&runtime, &mut evidence).await;

    // The target does leak, and a replay that looks for leaks says so even
    // on an input that crashes nothing. Without this the verification below
    // could pass with no leak to ignore.
    std::fs::write(build.join("harmless"), b"ok").unwrap();
    let leaking = runtime
        .run_command_opts(
            &[
                "bash".to_owned(),
                "-c".to_owned(),
                "./harness harmless < harmless".to_owned(),
            ],
            &build,
            &ResourceLimits {
                max_mem_mb: 2048,
                max_cpus: 1,
                max_duration_secs: 30,
                env: std::iter::once(("ASAN_OPTIONS".to_owned(), "handle_abort=1".to_owned()))
                    .collect(),
                ptrace: false,
            },
            &hf_core::runtime::SandboxOptions::default(),
        )
        .await
        .unwrap();
    assert!(
        leaking.exit_code != 0 && leaking.stderr.contains("LeakSanitizer"),
        "{}\n{}",
        leaking.exit_code,
        leaking.stderr
    );

    let (container, _project, run_id, finding_id) = fixture_of(&evidence, runtime.clone()).await;
    let terminal = verify_patch(
        &container,
        (run_id, finding_id),
        BOUNDED_COPY_PATCH,
        (10, std::time::Duration::from_secs(600)),
    )
    .await;
    assert_verified(&terminal);
}

/// The fix of the overflow, with a loop of its own: an input that starts
/// with `H` never returns.
#[cfg(unix)]
const BOUNDED_COPY_WITH_A_LOOP_PATCH: &str = "--- a/parser.c\n\
+++ b/parser.c\n\
@@ -7,5 +7,6 @@\n\
\x20  memset(kept, 1, 64);\n\
\x20  kept = 0;\n\
-  if (len > 0 && data[0] == 'X') memcpy(out, data, (unsigned long)len);\n\
+  if (len > 0 && len <= 8 && data[0] == 'X') memcpy(out, data, (unsigned long)len);\n\
+  while (len > 0 && data[0] == 'H') kept = 0;\n\
\x20  return out == small;\n\
\x20}\n";

/// A change that fixes the crash and makes another input hang, verified
/// against the real sandbox with honggfuzz. Both replays of the reproducer
/// and the corpus replays are clean. honggfuzz finds the hanging input in
/// the follow-up, stops it at the per-input timeout, counts it, saves no
/// file and exits 0: the stage read as clean and the change ended verified.
/// The count in honggfuzz's own summary now keeps the stage from passing.
#[cfg(unix)]
#[tokio::test]
#[ignore = "requires a local Docker daemon and the pinned sandbox image"]
async fn live_a_fix_that_makes_another_input_hang_is_not_verified() {
    let (runtime, image_sha256) = live_runtime().await;
    let mut evidence = Evidence {
        engine: EngineKind::Honggfuzz,
        harness_source: ENTRY_POINT_HARNESS.to_owned(),
        compiler: "hfuzz-clang",
        build_args: ["-g", "-O0", "-fsanitize=address"]
            .map(str::to_owned)
            .to_vec(),
        project_source: LEAKING_PARSER.as_bytes().to_vec(),
        original_binary: Vec::new(),
        reproducer: vec![b'X'; 64],
        sandbox_image_sha256: image_sha256,
        stdin_input: false,
        minimized_from: None,
        run_extra_args: Vec::new(),
        file_qualified: false,
    };
    live_build(&runtime, &mut evidence).await;

    let (container, _project, run_id, finding_id) = fixture_of(&evidence, runtime).await;
    // Long enough for honggfuzz to stop one input at the 30 s timeout of a
    // verification replay.
    let terminal = verify_patch(
        &container,
        (run_id, finding_id),
        BOUNDED_COPY_WITH_A_LOOP_PATCH,
        (45, std::time::Duration::from_secs(600)),
    )
    .await;
    let stages = terminal
        .verification
        .clone()
        .expect("terminal sandbox evidence");
    assert_eq!(
        stages.original_replay.detail_code, "original_reproduced",
        "{terminal:?}"
    );
    assert_eq!(
        stages.patched_replay.detail_code, "patched_replay_clean",
        "{terminal:?}"
    );
    assert_eq!(stages.regression.failures, 0, "{terminal:?}");
    assert_eq!(
        stages.follow_up_fuzz.detail_code, "follow_up_hung",
        "{terminal:?}"
    );
    assert_eq!(
        terminal.status,
        RemediationOperationStatus::Inconclusive,
        "{terminal:?}"
    );
}

/// The real sandbox, and the id of the image it runs.
#[cfg(unix)]
async fn live_runtime() -> (Arc<hf_runtime::docker::DockerRuntime>, String) {
    let runtime = Arc::new(hf_runtime::docker::DockerRuntime::new(
        hf_runtime::RuntimeConfig::default(),
        workspace_root(),
    ));
    let image = runtime
        .resolve_image_reference(&hf_runtime::RuntimeConfig::default().image)
        .await
        .unwrap()
        .expect("the pinned sandbox image is present");
    let sha256 = image.sha256().to_owned();
    (runtime, sha256)
}

/// Build the original binary of `evidence` in the sandbox, the way the
/// verification builds the patched one: the harness's own compiler line over
/// the project's units. Returns the directory it was built in.
#[cfg(unix)]
async fn live_build(
    runtime: &Arc<hf_runtime::docker::DockerRuntime>,
    evidence: &mut Evidence,
) -> PathBuf {
    let build = workspace_root().join(format!("live-build-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&build).unwrap();
    std::fs::write(build.join("parser.c"), &evidence.project_source).unwrap();
    std::fs::write(build.join("harness.c"), &evidence.harness_source).unwrap();
    let script = hf_harness::rebuild_script(
        &evidence.harness(Uuid::new_v4(), build.join("harness")),
        &build,
        "harness",
    )
    .unwrap();
    let compiled = runtime
        .run_command_opts(
            &["bash".to_owned(), "-c".to_owned(), script],
            &build,
            &ResourceLimits {
                max_mem_mb: 2048,
                max_cpus: 1,
                max_duration_secs: 120,
                env: std::collections::HashMap::new(),
                ptrace: false,
            },
            &hf_core::runtime::SandboxOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        compiled.exit_code, 0,
        "{}\n{}",
        compiled.stdout, compiled.stderr
    );
    evidence.original_binary = std::fs::read(build.join("harness")).unwrap();
    build
}

/// Every stage passed and the operation ended Verified.
#[cfg(unix)]
fn assert_verified(terminal: &hf_service::RemediationOperationView) {
    let evidence = terminal
        .verification
        .clone()
        .expect("terminal sandbox evidence");
    assert_eq!(
        evidence.original_replay.detail_code, "original_reproduced",
        "{terminal:?}"
    );
    assert_eq!(
        evidence.patch_build.detail_code, "patch_built",
        "{terminal:?}"
    );
    assert_eq!(
        evidence.patched_replay.detail_code, "patched_replay_clean",
        "{terminal:?}"
    );
    assert_eq!(evidence.regression.failures, 0, "{terminal:?}");
    assert_eq!(
        evidence.follow_up_fuzz.detail_code, "follow_up_clean",
        "{terminal:?}"
    );
    assert_eq!(
        terminal.status,
        RemediationOperationStatus::Verified,
        "{terminal:?}"
    );
}

/// A parser that trusts a length field: byte 0 is the record type, bytes 1
/// and 2 a size in MiB, which it allocates whole.
#[cfg(unix)]
const TRUSTING_PARSER: &str = "#include <stdlib.h>\n\
#include <string.h>\n\
int parse_packet(const unsigned char *data, long len) {\n\
\x20 if (len >= 3 && data[0] == 'O') {\n\
\x20   size_t n = ((size_t)data[1] | ((size_t)data[2] << 8)) << 20;\n\
\x20   char *p = malloc(n);\n\
\x20   if (p) { memset(p, 1, n > 4096 ? 4096 : n); free(p); }\n\
\x20 }\n\
\x20 return 0;\n\
}\n";

/// The fix: a record may ask for at most 64 MiB.
#[cfg(unix)]
const BOUNDED_LENGTH_PATCH: &str = "--- a/parser.c\n\
+++ b/parser.c\n\
@@ -4,5 +4,6 @@\n\
\x20  if (len >= 3 && data[0] == 'O') {\n\
\x20    size_t n = ((size_t)data[1] | ((size_t)data[2] << 8)) << 20;\n\
+    if (n > ((size_t)64 << 20)) return 0;\n\
\x20    char *p = malloc(n);\n\
\x20    if (p) { memset(p, 1, n > 4096 ? 4096 : n); free(p); }\n\
\x20  }\n";

#[cfg(unix)]
const ENTRY_POINT_HARNESS: &str = "#include <stddef.h>\n\
#include <stdint.h>\n\
int parse_packet(const unsigned char *data, long len);\n\
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {\n\
\x20 parse_packet(data, (long)size);\n\
\x20 return 0;\n\
}\n";

/// Fix verification of an out-of-memory finding of libFuzzer, against the
/// real sandbox. The reproducer is the minimized input, named after the crash
/// id, and asks for 1100 MiB: above the allocation limit an out-of-memory
/// finding is replayed under, below the 2 GiB a plain run allows. Replayed by
/// its file name alone it exited 0, and the verification ended with the
/// original crash not reproduced.
#[cfg(unix)]
#[tokio::test]
#[ignore = "requires a local Docker daemon and the pinned sandbox image"]
async fn live_a_fix_of_an_out_of_memory_finding_is_verified() {
    let (runtime, image_sha256) = live_runtime().await;
    let mut evidence = Evidence {
        engine: EngineKind::LibFuzzer,
        harness_source: ENTRY_POINT_HARNESS.to_owned(),
        compiler: "clang",
        build_args: ["-g", "-O0", "-fsanitize=fuzzer,address"]
            .map(str::to_owned)
            .to_vec(),
        project_source: TRUSTING_PARSER.as_bytes().to_vec(),
        original_binary: Vec::new(),
        // Record type `O`, 1100 MiB.
        reproducer: vec![b'O', 0x4c, 0x04],
        sandbox_image_sha256: image_sha256,
        stdin_input: false,
        minimized_from: Some("oom-5e8625d4e1924be1b084e02b15da173bf675ad5c"),
        run_extra_args: Vec::new(),
        file_qualified: false,
    };
    live_build(&runtime, &mut evidence).await;

    let (container, _project, run_id, finding_id) = fixture_of(&evidence, runtime).await;
    let terminal = verify_patch(
        &container,
        (run_id, finding_id),
        BOUNDED_LENGTH_PATCH,
        (10, std::time::Duration::from_secs(600)),
    )
    .await;
    assert_verified(&terminal);
}

/// A change that bounds the record but keeps 512 MiB of its own, in pieces of
/// 16 MiB: no single allocation is above a limit, the memory in use is.
#[cfg(unix)]
const BOUNDED_LENGTH_WITH_A_TABLE_PATCH: &str = "--- a/parser.c\n\
+++ b/parser.c\n\
@@ -1,8 +1,16 @@\n\
\x20#include <stdlib.h>\n\
\x20#include <string.h>\n\
+static char *table[32];\n\
\x20int parse_packet(const unsigned char *data, long len) {\n\
+  if (!table[0]) {\n\
+    for (int i = 0; i < 32; i++) {\n\
+      table[i] = malloc((size_t)16 << 20);\n\
+      if (table[i]) memset(table[i], 1, (size_t)16 << 20);\n\
+    }\n\
+  }\n\
\x20  if (len >= 3 && data[0] == 'O') {\n\
\x20    size_t n = ((size_t)data[1] | ((size_t)data[2] << 8)) << 20;\n\
+    if (n > ((size_t)64 << 20)) return 0;\n\
\x20    char *p = malloc(n);\n\
\x20    if (p) { memset(p, 1, n > 4096 ? 4096 : n); free(p); }\n\
\x20  }\n";

/// The follow-up fuzzing of fix verification, against the real sandbox, for
/// a run that held its target to 384 MiB. The patched target keeps 512 MiB
/// in use in pieces no allocation limit sees, so both replays of the
/// reproducer and the corpus replays are clean. The follow-up was started
/// without a memory limit, under libFuzzer's default of 2048 MiB, and the
/// change ended verified. Under the limit of the run libFuzzer reports the
/// memory in use, and the change is rejected.
#[cfg(unix)]
#[tokio::test]
#[ignore = "requires a local Docker daemon and the pinned sandbox image"]
async fn live_a_fix_that_uses_more_memory_than_the_run_allowed_is_rejected() {
    let (runtime, image_sha256) = live_runtime().await;
    let mut evidence = Evidence {
        engine: EngineKind::LibFuzzer,
        harness_source: ENTRY_POINT_HARNESS.to_owned(),
        compiler: "clang",
        build_args: ["-g", "-O0", "-fsanitize=fuzzer,address"]
            .map(str::to_owned)
            .to_vec(),
        project_source: TRUSTING_PARSER.as_bytes().to_vec(),
        original_binary: Vec::new(),
        // Record type `O`, 1100 MiB.
        reproducer: vec![b'O', 0x4c, 0x04],
        sandbox_image_sha256: image_sha256,
        stdin_input: false,
        minimized_from: Some("oom-5e8625d4e1924be1b084e02b15da173bf675ad5c"),
        run_extra_args: vec!["-rss_limit_mb=384".to_owned()],
        file_qualified: false,
    };
    live_build(&runtime, &mut evidence).await;

    let (container, _project, run_id, finding_id) = fixture_of(&evidence, runtime).await;
    let terminal = verify_patch(
        &container,
        (run_id, finding_id),
        BOUNDED_LENGTH_WITH_A_TABLE_PATCH,
        (10, std::time::Duration::from_secs(600)),
    )
    .await;
    let stages = terminal
        .verification
        .clone()
        .expect("terminal sandbox evidence");
    assert_eq!(
        stages.original_replay.detail_code, "original_reproduced",
        "{terminal:?}"
    );
    assert_eq!(
        stages.patched_replay.detail_code, "patched_replay_clean",
        "{terminal:?}"
    );
    assert_eq!(stages.regression.failures, 0, "{terminal:?}");
    assert_eq!(
        stages.follow_up_fuzz.detail_code, "follow_up_crashed",
        "{terminal:?}"
    );
    assert_eq!(
        terminal.status,
        RemediationOperationStatus::Rejected,
        "{terminal:?}"
    );
}
