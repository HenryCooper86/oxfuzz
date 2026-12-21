//! Crash minimization stays inside the run-owned sandbox evidence boundary.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use hf_core::engine::{EngineKind, FuzzRunConfig};
use hf_core::error::ClassifiedError;
use hf_core::runtime::{
    CommandResult, CommandTermination, ResourceLimits, RuntimeAdapter, SandboxOptions,
};
use hf_core::target::{
    InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
};
use hf_service::ServiceContainer;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy)]
enum MinimizeOutcome {
    Success,
    TimedOut,
    CleanReplay,
    DifferentReplay,
    DifferentClass,
    IntermittentReplay,
    IncompleteReplay,
    ChangedOriginal,
    LeakPids,
    UbsanAddresses,
    DifferentUbsanClass,
    /// The image the run was pinned to no longer exists.
    ImageMissing,
    /// CASR classifies the failure, and every replay repeats it.
    Classified(CasrFault),
    /// The minimized input fails in another way of the same class.
    ClassifiedThenOther(CasrFault),
}

/// A failure CASR and the sanitizer call by different names.
#[derive(Debug, Clone, Copy)]
enum CasrFault {
    WildRead,
    Leak,
    Abort,
}

impl CasrFault {
    /// CASR's class and crash line.
    fn classification(self) -> (&'static str, &'static str) {
        match self {
            Self::WildRead => ("SourceAv", "/work/parse.c:1:2"),
            Self::Leak => ("memory-leaks", "/work/mem.c:15:9"),
            Self::Abort => ("AbortSignal", "/work/parse.c:1:2"),
        }
    }

    /// What the program prints in process `pid`. Another failure of the same
    /// class has the same innermost frames.
    fn log(self, pid: usize, other: bool) -> String {
        match self {
            Self::WildRead => {
                let direction = if other { "WRITE" } else { "READ" };
                format!("=={pid}==ERROR: AddressSanitizer: SEGV on unknown address 0x5031{pid:08x} (pc 0x4f2a80 T0)\n=={pid}==The signal is caused by a {direction} memory access.\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2")
            }
            Self::Leak => {
                let caller = if other { "tag_new" } else { "content_new" };
                format!("=={pid}==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 40 byte(s) in 1 object(s) allocated from:\n    #0 0xc1 in calloc (/work/h+0x1)\n    #1 0xc2 in mem_alloc_func /work/mem.c:15:9\n    #2 0xc3 in mem_alloc /work/mem.c:79:28\n    #3 0xc4 in {caller} /work/parse.c:1:2\n\nSUMMARY: AddressSanitizer: 40 byte(s) leaked in 1 allocation(s).")
            }
            Self::Abort => {
                let line = if other { 9 } else { 1 };
                format!("=={pid}== ERROR: libFuzzer: deadly signal\n    #0 0xa1 in __sanitizer_print_stack_trace (/work/h+0x1)\n    #1 0xa2 in fuzzer::PrintStackTrace() (/work/h+0x2)\n    #2 0xa3 in fuzzer::Fuzzer::CrashCallback() (/work/h+0x3)\n    #3 0xa4 in abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc)\n    #4 0xa5 in parse_input /work/parse.c:{line}:2\n\nNOTE: libFuzzer has rudimentary signal handlers.\n      Combine libFuzzer with AddressSanitizer or similar for better crash reports.\nSUMMARY: libFuzzer: deadly signal")
            }
        }
    }

    /// A `.casrep` CASR writes for it.
    fn report(self) -> String {
        let (class, line) = self.classification();
        serde_json::json!({
            "CrashSeverity": {"Type": "NOT_EXPLOITABLE", "ShortDescription": class},
            "CrashLine": line,
            "Stacktrace": [format!("#0 0x4f2a80 in parse_input {line}")],
            "AsanReport": self.log(9, false).lines().collect::<Vec<_>>(),
        })
        .to_string()
    }
}

struct MinimizeRuntime {
    outcome: MinimizeOutcome,
    commands: Mutex<Vec<Vec<String>>>,
    minimize_options: Mutex<Vec<SandboxOptions>>,
}

impl MinimizeRuntime {
    fn new(outcome: MinimizeOutcome) -> Self {
        Self {
            outcome,
            commands: Mutex::new(Vec::new()),
            minimize_options: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl RuntimeAdapter for MinimizeRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, ClassifiedError> {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
    ) -> Result<CommandResult, hf_core::error::ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        options: &SandboxOptions,
    ) -> Result<CommandResult, hf_core::error::ClassifiedError> {
        self.commands.lock().unwrap().push(cmd.to_vec());
        let classified = match self.outcome {
            MinimizeOutcome::Classified(fault) | MinimizeOutcome::ClassifiedThenOther(fault) => {
                Some(fault)
            }
            _ => None,
        };
        if let Some(fault) =
            classified.filter(|_| cmd.first().is_some_and(|part| part.starts_with("casr-")))
        {
            let output = options
                .extra_mounts
                .iter()
                .find(|mount| !mount.read_only)
                .expect("CASR triage exposes a writable output mount");
            std::fs::write(
                output.host_path.join("crash-original.casrep"),
                fault.report(),
            )
            .unwrap();
            return Ok(CommandResult {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: CommandTermination::Completed,
            });
        }
        if cmd.first().is_some_and(|part| part.starts_with("casr-")) {
            return Err(hf_core::error::ClassifiedError::Sandbox(
                "CASR unavailable in test".to_owned(),
            ));
        }
        if matches!(self.outcome, MinimizeOutcome::ImageMissing) && options.image.is_some() {
            return Err(ClassifiedError::Sandbox("No such image".to_owned()));
        }
        if let Some(output) = cmd
            .iter()
            .find_map(|part| part.strip_prefix("-exact_artifact_path="))
        {
            self.minimize_options.lock().unwrap().push(options.clone());
            if !matches!(self.outcome, MinimizeOutcome::TimedOut) {
                let mount = options
                    .extra_mounts
                    .iter()
                    .find(|mount| output.starts_with(&mount.container_path))
                    .expect("minimized output uses the writable derived-artifact mount");
                let relative = output
                    .strip_prefix(&mount.container_path)
                    .unwrap()
                    .trim_start_matches('/');
                let host_output = mount.host_path.join(relative);
                std::fs::write(host_output, b"x").unwrap();
            }
            return Ok(CommandResult {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                workspace: cwd.to_path_buf(),
                termination: match self.outcome {
                    MinimizeOutcome::TimedOut => CommandTermination::TimedOut,
                    _ => CommandTermination::Completed,
                },
            });
        }

        let is_minimized = |part: &String| {
            Path::new(part)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("min"))
        };
        let minimized_replay = cmd.iter().any(is_minimized);
        let replay_number = self
            .commands
            .lock()
            .unwrap()
            .iter()
            .filter(|command| command.iter().any(is_minimized))
            .count();
        let clean = minimized_replay
            && (matches!(self.outcome, MinimizeOutcome::CleanReplay)
                || (matches!(self.outcome, MinimizeOutcome::IntermittentReplay)
                    && replay_number == 2));
        let after_minimizer = !self.minimize_options.lock().unwrap().is_empty();
        let different = (minimized_replay
            && matches!(self.outcome, MinimizeOutcome::DifferentReplay))
            || (after_minimizer && matches!(self.outcome, MinimizeOutcome::ChangedOriginal));
        let count = self.commands.lock().unwrap().len();
        let different_class =
            minimized_replay && matches!(self.outcome, MinimizeOutcome::DifferentClass);
        Ok(CommandResult {
            exit_code: i32::from(!clean),
            stdout: String::new(),
            stderr: if let Some(fault) = classified {
                let other = minimized_replay
                    && matches!(self.outcome, MinimizeOutcome::ClassifiedThenOther(_));
                fault.log(count, other)
            } else if matches!(self.outcome, MinimizeOutcome::LeakPids) {
                format!("=={count}==ERROR: LeakSanitizer: detected memory leaks\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2")
            } else if matches!(
                self.outcome,
                MinimizeOutcome::UbsanAddresses | MinimizeOutcome::DifferentUbsanClass
            ) {
                if minimized_replay && matches!(self.outcome, MinimizeOutcome::DifferentUbsanClass)
                {
                    "parse.c:1:2: runtime error: signed integer overflow: 1 + 2 cannot be represented\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2".to_owned()
                } else {
                    format!("parse.c:1:2: runtime error: load of misaligned address 0x{count:08x} for type 'int'\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2")
                }
            } else if clean {
                String::new()
            } else if different_class {
                "ERROR: AddressSanitizer: heap-use-after-free\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2".to_owned()
            } else if different {
                "ERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x4f2b10 in different_failure /work/parse.c:9:2".to_owned()
            } else {
                format!(
                    "ERROR: AddressSanitizer: heap-buffer-overflow\nREAD of size 1 at 0x10\n    #0 0x4f2a80 in parse_input /work/parse.c:1:2\n\n{}\n",
                    if minimized_replay {
                        "0x10 is located 0 bytes after 1-byte region [0x0f,0x10)\ncandidate replay"
                    } else {
                        "0x10 is located 0 bytes after 16-byte region [0x00,0x10)\noriginal replay"
                    }
                )
            },
            workspace: cwd.to_path_buf(),
            termination: if minimized_replay
                && matches!(self.outcome, MinimizeOutcome::IncompleteReplay)
            {
                CommandTermination::TimedOut
            } else {
                CommandTermination::Completed
            },
        })
    }

    async fn write_file(
        &self,
        _path: &Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

struct Fixture {
    _workspace_lifetime: tempfile::TempDir,
    project: PathBuf,
    target: TargetCandidate,
    run: hf_storage::RunRecord,
    original: PathBuf,
    store: Arc<hf_storage::Store>,
}

async fn fixture(name: &str) -> Fixture {
    fixture_for(name, EngineKind::LibFuzzer).await
}

async fn fixture_for(name: &str, engine: EngineKind) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    common::install_managed_workspace("oxfuzz_crash_minimization_tests");
    let project = root.path().join(format!("{name}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&project).unwrap();
    let target = TargetCandidate {
        id: uuid::Uuid::new_v4(),
        project_root: project.clone(),
        language: TargetLanguage::C,
        symbol: "parse_input".to_owned(),
        kind: TargetKind::Parser,
        location: SourceLocation {
            file: PathBuf::from("parse.c"),
            line: 1,
            col: 1,
            end_line: None,
            end_col: None,
        },
        signature: None,
        input_surface: InputSurface::Bytes,
        complexity: 1,
        fit_score: 1.0,
        sanitizers: vec![Sanitizer::Address],
        rationale: "test".to_owned(),
        reachable_functions: Vec::new(),
        accumulated_complexity: 1,
    };
    let harness = hf_core::harness::Harness {
        id: uuid::Uuid::new_v4(),
        target_id: target.id,
        engine,
        source: "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return n && d[0]; }".to_owned(),
        language: TargetLanguage::C,
        build_cmd: hf_core::harness::BuildCommand {
            compiler: "clang".to_owned(),
            args: Vec::new(),
            output: PathBuf::from("fuzz_parse_input"),
            extra_flags: Vec::new(),
        },
        sanitizer: Sanitizer::Address,
        status: hf_core::harness::HarnessStatus::Promoted,
        smoke_run: None,
        custom_mutator: None,
        cmplog: None,
    };
    let mut run = hf_storage::RunRecord::new(
        project.to_string_lossy(),
        engine,
        Some(FuzzRunConfig {
            harness_id: harness.id,
            engine,
            duration: Some(std::time::Duration::from_secs(1)),
            max_mem_mb: 512,
            max_cpus: 1,
            seed_corpus: None,
            sanitizer: Sanitizer::Address,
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
        chrono::Utc::now(),
    );
    run.status = hf_storage::RunStatus::Done;
    run.ended_at = Some(chrono::Utc::now());
    run.evidence_dir = Some(format!("runs/{}/out", run.id));

    let workspace = hf_service::workspace_dir(&project, &target.symbol);
    let input_dir = workspace
        .join("runs")
        .join(run.id.to_string())
        .join("input");
    let output_dir = workspace.join("runs").join(run.id.to_string()).join("out");
    std::fs::create_dir_all(&input_dir).unwrap();
    std::fs::create_dir_all(&output_dir).unwrap();
    let binary = input_dir.join("harness");
    std::fs::write(&binary, b"immutable run binary").unwrap();
    run.binary_rev = Some(format!("{:x}", Sha256::digest(b"immutable run binary")));
    run.sandbox_rev = Some(format!(
        "docker-image-id-sha256:{}",
        hf_test_utils::immutable_test_image().unwrap().sha256()
    ));
    let original = output_dir.join(if engine == EngineKind::Honggfuzz {
        "SIGSEGV.PC.4f2a80.STACK.1a2b3c.CODE.1.ADDR.0.INSTR.mov"
    } else {
        "crash-original"
    });
    std::fs::write(&original, b"crashing input that should become smaller").unwrap();
    let original = std::fs::canonicalize(original).unwrap();

    let store = Arc::new(
        hf_storage::Store::connect(root.path().join("service.db"))
            .await
            .unwrap(),
    );
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();

    Fixture {
        _workspace_lifetime: root,
        project,
        target,
        run,
        original,
        store,
    }
}

/// An engine with no minimizer still has its crash replayed, so the finding
/// records how often it reproduces.
#[tokio::test]
async fn an_engine_without_a_minimizer_still_records_its_replays() {
    let fixture = fixture_for("minimize-honggfuzz", EngineKind::Honggfuzz).await;
    let runtime = Arc::new(MinimizeRuntime::new(MinimizeOutcome::Success));
    let service =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));

    service
        .triage_run(
            &fixture.project,
            &fixture.target.symbol,
            fixture.run.id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();

    let persisted = fixture
        .store
        .list_crashes_by_run(fixture.run.id)
        .await
        .unwrap();
    assert_eq!(persisted.len(), 1);
    assert!(!persisted[0].minimized);
    assert_eq!(persisted[0].input_path, fixture.original);
    let evidence = persisted[0]
        .reproduction
        .as_ref()
        .expect("replays recorded");
    assert_eq!(evidence.original.len(), 3);
    assert_eq!(evidence.candidate_input, evidence.original_input);
    assert!(runtime.minimize_options.lock().unwrap().is_empty());
}

#[tokio::test]
async fn triage_persists_verified_run_owned_minimized_artifact() {
    let fixture = fixture("minimize-success").await;
    let runtime = Arc::new(MinimizeRuntime::new(MinimizeOutcome::Success));
    let service =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));

    let crashes = service
        .triage_run(
            &fixture.project,
            &fixture.target.symbol,
            fixture.run.id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();

    assert_eq!(crashes.len(), 1);
    assert!(crashes[0].minimized);
    assert_eq!(std::fs::read(&crashes[0].input_path).unwrap(), b"x");
    assert!(crashes[0].input_path.starts_with(
        std::fs::canonicalize(hf_service::workspace_dir(
            &fixture.project,
            &fixture.target.symbol,
        ))
        .unwrap()
        .join("runs")
        .join(fixture.run.id.to_string())
        .join("triage/minimized")
    ));
    assert_eq!(
        std::fs::read(&fixture.original).unwrap(),
        b"crashing input that should become smaller"
    );
    let persisted = fixture
        .store
        .list_crashes_by_run(fixture.run.id)
        .await
        .unwrap();
    assert_eq!(persisted.len(), 1);
    assert!(persisted[0].minimized);
    let evidence = persisted[0].reproduction.as_ref().unwrap();
    assert!(evidence.confirmed);
    assert_eq!(evidence.original.len(), 3);
    assert_eq!(evidence.candidate.len(), 3);
    assert!(evidence
        .original
        .iter()
        .all(|o| o.matches_reference && o.log.contains("original replay")));
    assert!(evidence
        .candidate
        .iter()
        .all(|o| o.matches_reference && o.log.contains("candidate replay")));
    assert_eq!(evidence.original_input, fixture.original);
    assert_ne!(evidence.original_sha256, evidence.candidate_sha256);

    let options = runtime.minimize_options.lock().unwrap();
    assert_eq!(options.len(), 1);
    assert!(options[0].workspace_read_only);
    assert_eq!(
        options[0].network_mode,
        hf_core::runtime::SandboxNetworkMode::None
    );
    assert_eq!(options[0].extra_mounts.len(), 1);
    assert!(!options[0].extra_mounts[0].read_only);
}

/// CASR's names for these failures are in no sanitizer log, so no replay of such
/// a finding ever counted. Matching the names alone would accept a minimized
/// input that fails elsewhere.
#[tokio::test]
async fn a_failure_casr_names_differently_is_confirmed_by_its_own_replays() {
    use hf_core::crash::CrashKind;

    for (fault, kind) in [
        (CasrFault::WildRead, CrashKind::Segv),
        (CasrFault::Leak, CrashKind::Leak),
        (CasrFault::Abort, CrashKind::Abort),
    ] {
        for (outcome, confirmed) in [
            (MinimizeOutcome::Classified(fault), true),
            (MinimizeOutcome::ClassifiedThenOther(fault), false),
        ] {
            let fixture = fixture("minimize-classified").await;
            let service = ServiceContainer::new(Arc::new(MinimizeRuntime::new(outcome)), None)
                .with_store(Arc::clone(&fixture.store));
            service
                .triage_run(
                    &fixture.project,
                    &fixture.target.symbol,
                    fixture.run.id,
                    hf_service::AiPolicy::Off,
                )
                .await
                .unwrap();

            let persisted = fixture
                .store
                .list_crashes_by_run(fixture.run.id)
                .await
                .unwrap();
            assert_eq!(persisted.len(), 1);
            let crash = &persisted[0];
            let (class, _) = fault.classification();
            assert_eq!(crash.casr.as_ref().unwrap().severity_short, class);
            assert_eq!(crash.kind, kind);
            let evidence = crash.reproduction.as_ref().unwrap();
            assert!(
                evidence.original.iter().all(|seen| seen.matches_reference),
                "{fault:?}"
            );
            assert_eq!(evidence.confirmed, confirmed, "{fault:?}");
            assert_eq!(crash.minimized, confirmed, "{fault:?}");
            assert!(evidence
                .candidate
                .iter()
                .all(|seen| seen.matches_reference == confirmed));
        }
    }
}

#[tokio::test]
async fn triage_timeout_keeps_original_crash_unminimized() {
    let fixture = fixture("minimize-timeout").await;
    let runtime = Arc::new(MinimizeRuntime::new(MinimizeOutcome::TimedOut));
    let service = ServiceContainer::new(runtime, None).with_store(Arc::clone(&fixture.store));

    let crashes = service
        .triage_run(
            &fixture.project,
            &fixture.target.symbol,
            fixture.run.id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();

    assert_eq!(crashes.len(), 1);
    assert!(!crashes[0].minimized);
    assert_eq!(crashes[0].input_path, fixture.original);
    assert_eq!(
        std::fs::read(&fixture.original).unwrap(),
        b"crashing input that should become smaller"
    );
    let minimized_dir = hf_service::workspace_dir(&fixture.project, &fixture.target.symbol)
        .join("runs")
        .join(fixture.run.id.to_string())
        .join("triage/minimized");
    assert!(!minimized_dir.exists() || std::fs::read_dir(minimized_dir).unwrap().next().is_none());
}

#[tokio::test]
async fn minimization_requires_repeated_reproduction_of_the_original_failure() {
    for outcome in [
        MinimizeOutcome::CleanReplay,
        MinimizeOutcome::DifferentReplay,
        MinimizeOutcome::DifferentClass,
        MinimizeOutcome::IncompleteReplay,
        MinimizeOutcome::IntermittentReplay,
    ] {
        let fixture = fixture("minimize-replay-mismatch").await;
        let service = ServiceContainer::new(Arc::new(MinimizeRuntime::new(outcome)), None)
            .with_store(Arc::clone(&fixture.store));
        let crashes = service
            .triage_run(
                &fixture.project,
                &fixture.target.symbol,
                fixture.run.id,
                hf_service::AiPolicy::Auto,
            )
            .await
            .unwrap();
        assert!(
            !crashes[0].minimized,
            "unconfirmed minimized input must not replace original"
        );
        assert_eq!(crashes[0].input_path, fixture.original);
        let persisted = fixture
            .store
            .list_crashes_by_run(fixture.run.id)
            .await
            .unwrap();
        assert!(!persisted[0].minimized);
        let evidence = persisted[0].reproduction.as_ref().unwrap();
        assert!(!evidence.confirmed);
        assert_eq!(evidence.original.len(), 3);
        assert_eq!(evidence.candidate.len(), 3);
        if matches!(outcome, MinimizeOutcome::IntermittentReplay) {
            assert_eq!(
                evidence
                    .candidate
                    .iter()
                    .filter(|o| o.matches_reference)
                    .count(),
                2
            );
        }
    }
}

#[tokio::test]
async fn minimization_without_retained_image_keeps_original() {
    let mut fixture = fixture("minimize-no-image").await;
    fixture.run.sandbox_rev = None;
    fixture
        .store
        .delete_run(&fixture.run.id.to_string())
        .await
        .unwrap();
    fixture.store.insert_run(&fixture.run).await.unwrap();
    let runtime = Arc::new(MinimizeRuntime::new(MinimizeOutcome::Success));
    let service =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));
    let crashes = service
        .triage_run(
            &fixture.project,
            &fixture.target.symbol,
            fixture.run.id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();
    assert!(!crashes[0].minimized);
    assert_eq!(crashes[0].input_path, fixture.original);
    assert!(runtime.minimize_options.lock().unwrap().is_empty());
}

#[cfg(unix)]
#[tokio::test]
async fn triage_rejects_symlinked_minimization_output_directory() {
    use std::os::unix::fs::symlink;

    let fixture = fixture("minimize-symlink").await;
    let runtime = Arc::new(MinimizeRuntime::new(MinimizeOutcome::Success));
    let service =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));
    let triage_dir = hf_service::workspace_dir(&fixture.project, &fixture.target.symbol)
        .join("runs")
        .join(fixture.run.id.to_string())
        .join("triage");
    std::fs::create_dir_all(&triage_dir).unwrap();
    let outside = fixture.project.parent().unwrap().join("outside-minimized");
    std::fs::create_dir(&outside).unwrap();
    symlink(&outside, triage_dir.join("minimized")).unwrap();

    let crashes = service
        .triage_run(
            &fixture.project,
            &fixture.target.symbol,
            fixture.run.id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();

    assert_eq!(crashes.len(), 1);
    assert!(!crashes[0].minimized);
    assert_eq!(crashes[0].input_path, fixture.original);
    assert!(std::fs::read_dir(outside).unwrap().next().is_none());
    assert!(runtime.minimize_options.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_changed_original_cannot_confirm_the_old_finding() {
    let fixture = fixture("changed-original").await;
    let service = ServiceContainer::new(
        Arc::new(MinimizeRuntime::new(MinimizeOutcome::ChangedOriginal)),
        None,
    )
    .with_store(Arc::clone(&fixture.store));
    let crashes = service
        .triage_run(
            &fixture.project,
            &fixture.target.symbol,
            fixture.run.id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();
    assert!(
        !crashes[0].minimized,
        "fresh original and candidate agree on a different failure"
    );
    assert_eq!(crashes[0].input_path, fixture.original);
    assert!(!crashes[0].reproduction.as_ref().unwrap().confirmed);
}

#[tokio::test]
async fn volatile_leak_pids_and_ubsan_addresses_do_not_change_failure_identity() {
    for outcome in [MinimizeOutcome::LeakPids, MinimizeOutcome::UbsanAddresses] {
        let fixture = fixture("volatile-failure-data").await;
        let service = ServiceContainer::new(Arc::new(MinimizeRuntime::new(outcome)), None)
            .with_store(Arc::clone(&fixture.store));
        let crashes = service
            .triage_run(
                &fixture.project,
                &fixture.target.symbol,
                fixture.run.id,
                hf_service::AiPolicy::Auto,
            )
            .await
            .unwrap();
        assert!(
            crashes[0].minimized,
            "semantic failure class and stack remain the same"
        );
        assert!(crashes[0].reproduction.as_ref().unwrap().confirmed);
    }
}

#[tokio::test]
async fn distinct_ubsan_categories_do_not_confirm_each_other() {
    let fixture = fixture("changed-ubsan-class").await;
    let service = ServiceContainer::new(
        Arc::new(MinimizeRuntime::new(MinimizeOutcome::DifferentUbsanClass)),
        None,
    )
    .with_store(Arc::clone(&fixture.store));
    let crashes = service
        .triage_run(
            &fixture.project,
            &fixture.target.symbol,
            fixture.run.id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();
    assert!(!crashes[0].minimized);
    assert!(!crashes[0].reproduction.as_ref().unwrap().confirmed);
}

/// Re-triaging c-ares on 2026-12-14, after its sandbox image had been rebuilt,
/// replaced a confirmed two-byte reproducer with "original 0/3".
#[tokio::test]
async fn replays_that_cannot_run_keep_an_earlier_confirmation() {
    let fixture = fixture("minimize-image-missing").await;
    for outcome in [MinimizeOutcome::Success, MinimizeOutcome::ImageMissing] {
        let service = ServiceContainer::new(Arc::new(MinimizeRuntime::new(outcome)), None)
            .with_store(Arc::clone(&fixture.store));
        service
            .triage_run(
                &fixture.project,
                &fixture.target.symbol,
                fixture.run.id,
                hf_service::AiPolicy::Off,
            )
            .await
            .unwrap();
        let persisted = fixture
            .store
            .list_crashes_by_run(fixture.run.id)
            .await
            .unwrap();
        assert_eq!(persisted.len(), 1);
        assert!(persisted[0].reproduction.as_ref().unwrap().confirmed);
        assert!(persisted[0].minimized);
        assert_eq!(std::fs::read(&persisted[0].input_path).unwrap(), b"x");
        // The facts describe the one-byte input, not the one it came from.
        let region = persisted[0].fault.as_ref().unwrap().region.as_ref();
        assert_eq!(region.unwrap().size, 1);
    }
}

/// Replays that did run still overrule an earlier confirmation.
#[tokio::test]
async fn a_later_clean_replay_replaces_an_earlier_confirmation() {
    let fixture = fixture("minimize-later-clean").await;
    for (outcome, confirmed) in [
        (MinimizeOutcome::Success, true),
        (MinimizeOutcome::CleanReplay, false),
    ] {
        let service = ServiceContainer::new(Arc::new(MinimizeRuntime::new(outcome)), None)
            .with_store(Arc::clone(&fixture.store));
        let crashes = service
            .triage_run(
                &fixture.project,
                &fixture.target.symbol,
                fixture.run.id,
                hf_service::AiPolicy::Off,
            )
            .await
            .unwrap();
        assert_eq!(
            crashes[0].reproduction.as_ref().unwrap().confirmed,
            confirmed
        );
        assert_eq!(crashes[0].minimized, confirmed);
    }
}
