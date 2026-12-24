//! Coverage for the crash-triage strategies in `hf-service` that the existing
//! suite leaves untested: the default CASR-clustered path (`run_casr_triage` ->
//! `bucket_by_cluster`), the built-in fallback's signature-stagnation early
//! break (`legacy_triage`), and LLM bug-report drafting with its per-pass cap.
//!
//! No Docker, no network, no real LLM: the sandbox is a stub runtime scripted
//! per command (casr-*, reproduce replay, minimize) and the LLM a fixed-reply
//! pool. Regression cases also cover required drafting failures and retained IDs.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use hf_core::crash::{CrashKind, CrashSeverity};
use hf_core::engine::{EngineKind, FuzzRunConfig};
use hf_core::error::ClassifiedError;
use hf_core::harness::{BuildCommand, Harness, HarnessStatus};
use hf_core::runtime::{
    CommandResult, CommandTermination, ResourceLimits, RuntimeAdapter, SandboxOptions,
};
use hf_core::target::{
    InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
};
use hf_service::ServiceContainer;
use sha2::{Digest, Sha256};
use uuid::Uuid;

const RUN_BINARY: &[u8] = b"immutable run binary";

/// A CASR `.casrep` for cluster 1: an exploitable heap overflow (kind `Asan`).
const CASREP_CLUSTER1: &str = r##"{
    "CrashSeverity": {"Type": "EXPLOITABLE", "ShortDescription": "heap-buffer-overflow(write)"},
    "CrashLine": "parse.c:10:5",
    "Stacktrace": ["#0 0x1 in parse_a parse.c:10:5", "#1 0x2 in LLVMFuzzerTestOneInput harness.c:6:5"]
}"##;

/// A CASR `.casrep` for cluster 2: a probably-exploitable SEGV (kind `Segv`).
const CASREP_CLUSTER2: &str = r##"{
    "CrashSeverity": {"Type": "PROBABLY_EXPLOITABLE", "ShortDescription": "SEGV on unknown address"},
    "CrashLine": "parse.c:20:1",
    "Stacktrace": ["#0 0x3 in deref parse.c:20:1"]
}"##;

/// A CASR `.casrep` CASR did not cluster: a not-exploitable abort (kind `Abort`).
const CASREP_UNCLUSTERED: &str = r##"{
    "CrashSeverity": {"Type": "NOT_EXPLOITABLE", "ShortDescription": "assertion failed"},
    "CrashLine": "parse.c:30:3",
    "Stacktrace": ["#0 0x4 in check parse.c:30:3"]
}"##;

/// A fixed, well-formed bug-report JSON carrying a root cause and a suggested
/// fix, so the parsed [`hf_core::crash::BugReport`] populates both fields.
const BUG_REPORT_JSON: &str = r#"{
    "title": "Heap overflow in parse_input",
    "summary": "heap-buffer-overflow reachable from the fuzz entrypoint",
    "repro_steps": "replay the crash input through the harness",
    "stack": "parse_input -> LLVMFuzzerTestOneInput",
    "severity_guess": "high",
    "root_cause": "the parser reads one byte past the end of the heap buffer",
    "suggested_fix": "--- a/parse.c\n+++ b/parse.c\n@@ clamp the index to the buffer length"
}"#;

const ROOT_CAUSE: &str = "the parser reads one byte past the end of the heap buffer";

fn completed(exit_code: i32, stdout: &str, stderr: &str, cwd: &Path) -> CommandResult {
    CommandResult {
        exit_code,
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
        workspace: cwd.to_path_buf(),
        termination: CommandTermination::Completed,
    }
}

fn timed_out(cwd: &Path) -> CommandResult {
    CommandResult {
        termination: CommandTermination::TimedOut,
        ..completed(1, "", "", cwd)
    }
}

/// A persisted, terminal run whose evidence (immutable harness binary + crash
/// inputs) is staged on disk, ready for `triage_run`.
struct TriageFixture {
    _root: tempfile::TempDir,
    project: PathBuf,
    symbol: String,
    run_id: Uuid,
    store: Arc<hf_storage::Store>,
}

/// Build a triage fixture with one persisted libFuzzer run and the named crash
/// inputs staged into its run-owned output directory. Modeled on the
/// `crash_minimization.rs` fixture: `binary_rev` is set (so the minimization
/// phase engages) but `harness_rev` is not (no source context).
async fn triage_fixture(name: &str, crash_files: &[String]) -> TriageFixture {
    triage_fixture_for(name, EngineKind::LibFuzzer, crash_files).await
}

/// [`triage_fixture`] for a run of the named engine.
async fn triage_fixture_for(
    name: &str,
    engine: EngineKind,
    crash_files: &[String],
) -> TriageFixture {
    triage_fixture_with(name, engine, crash_files, None).await
}

/// [`triage_fixture`] whose run was fuzzed in the sandbox image `digest`.
async fn triage_fixture_in_image(
    name: &str,
    crash_files: &[String],
    digest: &str,
) -> TriageFixture {
    triage_fixture_on(name, EngineKind::LibFuzzer, crash_files, None, Some(digest)).await
}

/// [`triage_fixture_for`] whose run retained `run_source` as its harness while
/// the workspace's current harness has since become `workspace_source`.
async fn triage_fixture_with(
    name: &str,
    engine: EngineKind,
    crash_files: &[String],
    sources: Option<(&str, &str)>,
) -> TriageFixture {
    triage_fixture_on(name, engine, crash_files, sources, None).await
}

/// [`triage_fixture_with`] whose run recorded the sandbox image `image`, a
/// SHA-256 digest, as the one it was fuzzed in.
async fn triage_fixture_on(
    name: &str,
    engine: EngineKind,
    crash_files: &[String],
    sources: Option<(&str, &str)>,
    image: Option<&str>,
) -> TriageFixture {
    common::install_managed_workspace("oxfuzz_crash_triage_paths");
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join(format!("{name}-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&project).unwrap();
    let symbol = "parse_input".to_owned();

    let target = TargetCandidate {
        id: Uuid::new_v4(),
        project_root: project.clone(),
        language: TargetLanguage::C,
        symbol: symbol.clone(),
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
    let harness = Harness {
        id: Uuid::new_v4(),
        target_id: target.id,
        engine,
        source: "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return n && d[0]; }".to_owned(),
        language: TargetLanguage::C,
        build_cmd: BuildCommand {
            compiler: "clang".to_owned(),
            args: Vec::new(),
            output: PathBuf::from("fuzz_parse_input"),
            extra_flags: Vec::new(),
        },
        sanitizer: Sanitizer::Address,
        status: HarnessStatus::Promoted,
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
        Utc::now(),
    );
    run.status = hf_storage::RunStatus::Done;
    run.ended_at = Some(Utc::now());
    run.evidence_dir = Some(format!("runs/{}/out", run.id));
    run.binary_rev = Some(format!("{:x}", Sha256::digest(RUN_BINARY)));
    run.sandbox_rev = image.map(|digest| {
        format!(
            "{}{digest}",
            hf_core::runtime::EXACT_DOCKER_IMAGE_REV_PREFIX
        )
    });

    let workspace = hf_service::workspace_dir(&project, &symbol);
    let input_dir = workspace
        .join("runs")
        .join(run.id.to_string())
        .join("input");
    let out_dir = workspace.join("runs").join(run.id.to_string()).join("out");
    std::fs::create_dir_all(&input_dir).unwrap();
    std::fs::create_dir_all(&out_dir).unwrap();
    std::fs::write(input_dir.join("harness"), RUN_BINARY).unwrap();
    if let Some((run_source, workspace_source)) = sources {
        std::fs::write(input_dir.join("harness.source"), run_source).unwrap();
        run.harness_rev = Some(format!("{:x}", Sha256::digest(run_source.as_bytes())));
        std::fs::write(workspace.join("harness.source"), workspace_source).unwrap();
    }
    for file in crash_files {
        std::fs::write(out_dir.join(file), format!("input for {file}").as_bytes()).unwrap();
    }

    let store = Arc::new(
        hf_storage::Store::connect(root.path().join("service.db"))
            .await
            .unwrap(),
    );
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();

    TriageFixture {
        _root: root,
        project,
        symbol,
        run_id: run.id,
        store,
    }
}

fn is_casr(cmd: &[String]) -> bool {
    cmd.first().is_some_and(|part| part.starts_with("casr-"))
}

fn is_minimize(cmd: &[String]) -> bool {
    cmd.iter()
        .any(|part| part.starts_with("-exact_artifact_path="))
}

/// The writable CASR-output mount the sandbox exposes for `.casrep` reports.
fn casr_out_mount(opts: &SandboxOptions) -> &hf_core::runtime::SandboxMount {
    opts.extra_mounts
        .iter()
        .find(|mount| !mount.read_only)
        .expect("CASR triage exposes a writable output mount")
}

/// Records the image of every sandbox command and answers whether an image
/// is still on the machine.
struct ImageRecorder {
    present: std::sync::atomic::AtomicBool,
    /// Each sandbox command with the image it ran in.
    commands: std::sync::Mutex<Vec<(Vec<String>, Option<String>)>>,
    asked: std::sync::Mutex<Vec<String>>,
}

impl ImageRecorder {
    /// The images CASR and the scan's own first replay ran in, and forgets
    /// the commands seen so far.
    fn scan_images(&self) -> [Option<String>; 2] {
        let commands = std::mem::take(&mut *self.commands.lock().unwrap());
        let image_of = |wanted: &dyn Fn(&[String]) -> bool| {
            commands
                .iter()
                .find(|(cmd, _)| wanted(cmd))
                .unwrap_or_else(|| panic!("the scan ran it: {commands:?}"))
                .1
                .clone()
        };
        [
            image_of(&is_casr),
            image_of(&|cmd| !is_casr(cmd) && !is_minimize(cmd)),
        ]
    }
}

#[async_trait]
impl RuntimeAdapter for ImageRecorder {
    async fn image_present(&self, image: &str) -> bool {
        self.asked.lock().unwrap().push(image.to_owned());
        self.present.load(std::sync::atomic::Ordering::SeqCst)
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        Ok(completed(0, "", "", cwd))
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        self.commands
            .lock()
            .unwrap()
            .push((cmd.to_vec(), opts.image.clone()));
        Ok(completed(0, "", "", cwd))
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }
}

/// A run records the image it was fuzzed in. CASR and the scan's own replays
/// ran its binary in whatever the configured tag named at the time of the
/// scan: after an image update, a build made against one set of libraries
/// was judged in another.
#[tokio::test]
async fn a_scan_replays_in_the_image_the_run_was_fuzzed_in_while_it_is_there() {
    let digest = "b".repeat(64);
    let fixture = triage_fixture_in_image("scan-image", &["crash-aaa".to_owned()], &digest).await;
    let runtime = Arc::new(ImageRecorder {
        present: std::sync::atomic::AtomicBool::new(true),
        commands: std::sync::Mutex::default(),
        asked: std::sync::Mutex::default(),
    });
    let container = ServiceContainer::new(Arc::clone(&runtime) as Arc<dyn RuntimeAdapter>, None)
        .with_store(Arc::clone(&fixture.store));
    let scan = || {
        container.triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
    };

    scan().await.unwrap();

    let pinned = format!("sha256:{digest}");
    assert_eq!(
        runtime.scan_images(),
        [Some(pinned.clone()), Some(pinned.clone())]
    );
    assert!(runtime.asked.lock().unwrap().contains(&pinned));

    // The image has since been removed: the scan runs on the configured one,
    // not on an image that is not there.
    runtime
        .present
        .store(false, std::sync::atomic::Ordering::SeqCst);
    scan().await.unwrap();
    assert_eq!(runtime.scan_images(), [None, None]);
}

/// A run's `triage` directory sits in the target's workspace, which a later
/// sandbox build can write. A link in its place sent the scan's own
/// directories to wherever it named: what was there under their names was
/// deleted, and the run's crash inputs were copied in.
#[cfg(unix)]
#[tokio::test]
async fn a_scan_does_not_work_in_a_directory_a_linked_triage_directory_names() {
    let fixture = triage_fixture("linked-triage", &["crash-aaa".to_owned()]).await;
    let run_root = hf_service::workspace_dir(&fixture.project, &fixture.symbol)
        .join("runs")
        .join(fixture.run_id.to_string());
    let elsewhere = fixture.project.join("a-directory-of-the-user");
    for kept in ["casr_in", "casr_out", "regress_replay"] {
        std::fs::create_dir_all(elsewhere.join(kept)).unwrap();
        std::fs::write(elsewhere.join(kept).join("kept.txt"), "kept").unwrap();
    }
    let triage = run_root.join("triage");
    if triage.exists() {
        std::fs::remove_dir_all(&triage).unwrap();
    }
    std::os::unix::fs::symlink(&elsewhere, &triage).unwrap();
    let container = ServiceContainer::new(Arc::new(CasrClusterRuntime), None)
        .with_store(Arc::clone(&fixture.store));

    // Whether the scan fails or falls back is not the point here.
    let _outcome = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await;

    for kept in ["casr_in", "casr_out", "regress_replay"] {
        let names: Vec<_> = std::fs::read_dir(elsewhere.join(kept))
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(names, ["kept.txt"], "{kept}");
    }
}

// --- Test 1: CASR-clustered triage (the default strategy) ------------------

/// CASR is AVAILABLE and writes `.casrep` reports across cluster dirs: two in
/// `cl1/`, one in `cl2/`, and one un-clustered report at the top level.
struct CasrClusterRuntime;

#[async_trait]
impl RuntimeAdapter for CasrClusterRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            let host = &casr_out_mount(opts).host_path;
            std::fs::create_dir_all(host.join("cl1")).unwrap();
            std::fs::write(host.join("cl1").join("crash-a.casrep"), CASREP_CLUSTER1).unwrap();
            std::fs::write(host.join("cl1").join("crash-b.casrep"), CASREP_CLUSTER1).unwrap();
            std::fs::create_dir_all(host.join("cl2")).unwrap();
            std::fs::write(host.join("cl2").join("crash-c.casrep"), CASREP_CLUSTER2).unwrap();
            std::fs::write(host.join("crash-d.casrep"), CASREP_UNCLUSTERED).unwrap();
            return Ok(completed(0, "", "", cwd));
        }
        if is_minimize(cmd) {
            // Minimization does not converge, so classification is untouched.
            return Ok(timed_out(cwd));
        }
        Ok(completed(0, "", "", cwd))
    }
}

/// CASR writes three unclustered reports for one crash line, then runs out of
/// its time budget before the clustering stage.
struct CasrTimesOutAfterReportsRuntime;

#[async_trait]
impl RuntimeAdapter for CasrTimesOutAfterReportsRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            let host = &casr_out_mount(opts).host_path;
            for name in ["crash-a", "crash-b", "crash-c"] {
                std::fs::write(host.join(format!("{name}.casrep")), CASREP_UNCLUSTERED).unwrap();
            }
            return Ok(timed_out(cwd));
        }
        if is_minimize(cmd) {
            return Ok(timed_out(cwd));
        }
        Ok(completed(0, "", "", cwd))
    }
}

#[tokio::test]
async fn a_campaign_triage_keeps_what_casr_finished_before_its_budget_ran_out() {
    // The interactive scan retains completed reports when CASR times out. The
    // campaign path treated the same timeout as a hard error, so a scheduled
    // honggfuzz campaign with a crash flood fuzzed for its minute and then
    // failed with every finding discarded.
    let crash_files: Vec<String> = ["crash-a", "crash-b", "crash-c"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let fixture = triage_fixture("casr-timeout", &crash_files).await;
    let container = ServiceContainer::new(Arc::new(CasrTimesOutAfterReportsRuntime), None)
        .with_store(Arc::clone(&fixture.store));

    let crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .expect("a CASR timeout keeps the reports it completed");

    assert_eq!(
        crashes.len(),
        1,
        "three reports for one crash line are one finding: {crashes:?}"
    );
    assert_eq!(crashes[0].stack_signature, "parse.c:30:3");
}

/// CASR reports one crash line, represented by a different input each pass.
struct CasrChangesRepresentativeRuntime {
    passes: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl RuntimeAdapter for CasrChangesRepresentativeRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            let pass = self
                .passes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let name = if pass == 0 { "crash-a" } else { "crash-b" };
            let host = &casr_out_mount(opts).host_path;
            std::fs::write(host.join(format!("{name}.casrep")), CASREP_UNCLUSTERED).unwrap();
            return Ok(completed(0, "", "", cwd));
        }
        if is_minimize(cmd) {
            return Ok(timed_out(cwd));
        }
        Ok(completed(0, "", "", cwd))
    }
}

/// The stack of a leak in `caller`, below the project's own allocator. Shape and
/// addresses are what casr-libfuzzer reported for two leaks of one program.
fn leak_stack(caller: &str) -> Vec<String> {
    let (address, line) = match caller {
        "name_new" => ("0xaaaaaabe8058", 6),
        _ => ("0xaaaaaabe80a4", 10),
    };
    vec![
        "    #0 0xaaaaaabaa768 in calloc (/work/harness+0x10a768) (BuildId: 0c7bd1d0)".to_owned(),
        "    #1 0xaaaaaabe7e34 in mem_alloc_func /work/mem.c:3:24".to_owned(),
        "    #2 0xaaaaaabe7ddc in mem_alloc /work/mem.c:7:24".to_owned(),
        format!("    #3 {address} in {caller} /work/parse.c:{line}:12"),
        "    #4 0xaaaaaabe811c in LLVMFuzzerTestOneInput /work/harness.c:5:5".to_owned(),
    ]
}

fn leak_log(caller: &str) -> String {
    format!(
        "==9==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 24 byte(s) in 1 object(s) allocated from:\n{}\n\nSUMMARY: AddressSanitizer: 24 byte(s) leaked in 1 allocation(s).\n",
        leak_stack(caller).join("\n")
    )
}

/// Two leaks behind one allocator wrapper: `crash-a` leaks a name, every other
/// input a tag. CASR gives both the wrapper's line, and puts them in one cluster.
struct LeakRuntime {
    casr_available: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl RuntimeAdapter for LeakRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        let caller = |input: &str| {
            if input.ends_with("crash-a") {
                "name_new"
            } else {
                "tag_new"
            }
        };
        if is_casr(cmd) {
            if !self.casr_available.load(Ordering::SeqCst) {
                return Err(ClassifiedError::Sandbox("no CASR in test".to_owned()));
            }
            let cluster = casr_out_mount(opts).host_path.join("cl1");
            std::fs::create_dir_all(&cluster).unwrap();
            for input in ["crash-a", "crash-b"] {
                let report = serde_json::json!({
                    "CrashSeverity": {"Type": "NOT_EXPLOITABLE", "ShortDescription": "memory-leaks"},
                    "CrashLine": "/work/mem.c:3:24",
                    "Stacktrace": leak_stack(caller(input)),
                    "AsanReport": leak_log(caller(input)).lines().collect::<Vec<_>>(),
                });
                std::fs::write(cluster.join(format!("{input}.casrep")), report.to_string())
                    .unwrap();
            }
            return Ok(completed(0, "", "", cwd));
        }
        if is_minimize(cmd) {
            return Ok(timed_out(cwd));
        }
        if cmd.len() == 2 {
            return Ok(completed(77, "", &leak_log(caller(&cmd[1])), cwd));
        }
        Ok(completed(0, "", "", cwd))
    }
}

/// An earlier release kept one finding for both leaks, named after the allocator.
/// It stays the finding of the leak its report shows, with everything attached to
/// it, even when that leak is now represented by another input; and a later pass
/// without CASR keeps what CASR said.
#[tokio::test]
async fn retriage_separates_merged_leaks_and_keeps_the_saved_finding() {
    let inputs = ["crash-a", "crash-b", "crash-c"].map(str::to_owned);
    let fixture = triage_fixture("merged-leaks", &inputs).await;
    let runtime = Arc::new(LeakRuntime {
        casr_available: std::sync::atomic::AtomicBool::new(true),
    });
    let container =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));
    let triage = || {
        container.triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
    };
    let found = triage().await.unwrap();
    assert_eq!(found.len(), 2, "{found:#?}");
    assert_ne!(found[0].stack_signature, found[1].stack_signature);

    for crash in &found {
        let id = crash.id.to_string();
        fixture.store.delete_crash(&id).await.unwrap();
    }
    let tag = found
        .iter()
        .find(|crash| crash.input_path.ends_with("crash-b"))
        .unwrap();
    let mut saved = tag.clone();
    saved.id = Uuid::new_v4();
    saved.input_path = tag.input_path.with_file_name("crash-c");
    "/work/mem.c:3:24".clone_into(&mut saved.stack_signature);
    saved.bug_report = Some(serde_json::from_str(BUG_REPORT_JSON).unwrap());
    fixture.store.upsert_crash(&saved).await.unwrap();

    for casr_available in [true, false] {
        runtime
            .casr_available
            .store(casr_available, Ordering::SeqCst);
        triage().await.unwrap();
        let listed = fixture
            .store
            .list_crashes_by_run(fixture.run_id)
            .await
            .unwrap();
        assert_eq!(listed.len(), 2, "CASR {casr_available}: {listed:#?}");
        let kept = listed.iter().find(|crash| crash.id == saved.id).unwrap();
        assert!(kept.bug_report.is_some());
        assert_eq!(kept.stack_signature, tag.stack_signature);
        assert!(listed.iter().all(|crash| crash.casr.is_some()));
    }
}

#[tokio::test]
async fn retriage_keeps_one_finding_when_its_representative_input_changes() {
    // A finding was identified by its signature and its input file. A second
    // scan that picked another input for the same crash line stored a second
    // finding for one bug, or retired the one the operator had open.
    let crash_files: Vec<String> = ["crash-a", "crash-b"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let fixture = triage_fixture("casr-representative", &crash_files).await;
    let container = ServiceContainer::new(
        Arc::new(CasrChangesRepresentativeRuntime {
            passes: std::sync::atomic::AtomicUsize::new(0),
        }),
        None,
    )
    .with_store(Arc::clone(&fixture.store));

    let mut ids = Vec::new();
    for _ in 0..2 {
        let crashes = container
            .triage_run(
                &fixture.project,
                &fixture.symbol,
                fixture.run_id,
                hf_service::AiPolicy::Off,
            )
            .await
            .unwrap();
        assert_eq!(crashes.len(), 1);
        ids.push(crashes[0].id);
    }

    assert_eq!(ids[0], ids[1], "one bug keeps one identity across scans");
    let retained = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    assert_eq!(retained.len(), 1, "{retained:?}");
}

#[tokio::test]
async fn casr_clustered_triage_end_to_end() {
    let crash_files: Vec<String> = ["crash-a", "crash-b", "crash-c", "crash-d"]
        .iter()
        .map(|name| (*name).to_owned())
        .collect();
    let fixture = triage_fixture("casr-clustered", &crash_files).await;
    let container = ServiceContainer::new(Arc::new(CasrClusterRuntime), None)
        .with_store(Arc::clone(&fixture.store));

    let crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();

    // Four `.casrep` reports -> one representative per cluster (cl1 collapses
    // its two) plus the un-clustered report passes through: three crashes.
    assert_eq!(
        crashes.len(),
        3,
        "one per cluster + un-clustered passthrough"
    );
    assert!(
        crashes.iter().all(|c| c.casr.is_some()),
        "every crash carries its CASR report, proving the CASR path (not fallback) ran"
    );

    let by_cluster = |cluster: Option<u32>| {
        crashes
            .iter()
            .find(|c| c.casr.as_ref().unwrap().cluster == cluster)
            .unwrap_or_else(|| panic!("expected a crash for cluster {cluster:?}"))
    };

    // cl1: exactly one representative kept, classified from the CASR report.
    assert_eq!(
        crashes
            .iter()
            .filter(|c| c.casr.as_ref().unwrap().cluster == Some(1))
            .count(),
        1,
        "bucket_by_cluster keeps exactly one crash per cluster"
    );
    let c1 = by_cluster(Some(1));
    assert_eq!(c1.kind, CrashKind::Asan);
    assert_eq!(
        c1.casr.as_ref().unwrap().severity,
        CrashSeverity::Exploitable
    );

    // cl2: severity and kind come from the CASR report, not the fallback.
    let c2 = by_cluster(Some(2));
    assert_eq!(c2.kind, CrashKind::Segv);
    assert_eq!(
        c2.casr.as_ref().unwrap().severity,
        CrashSeverity::ProbablyExploitable
    );

    // The un-clustered crash (cluster = None) is retained.
    let cu = by_cluster(None);
    assert_eq!(cu.kind, CrashKind::Abort);
    assert_eq!(
        cu.casr.as_ref().unwrap().severity,
        CrashSeverity::NotExploitable
    );

    // The same three, with their CASR reports, are persisted.
    let persisted = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    assert_eq!(persisted.len(), 3);
    assert!(persisted.iter().all(|c| c.casr.is_some()));
    assert!(persisted
        .iter()
        .all(|c| c.origin == hf_core::crash::CrashOrigin::Target));
}

// --- Tests 3 & 4: built-in (legacy) triage fallback ------------------------

/// CASR is UNAVAILABLE (its command errors), forcing the built-in reproduce/
/// classify/dedup path. Each replay yields a sanitizer trace; when `distinct`
/// is set the trace embeds the input name so every crash gets its own stack
/// signature, otherwise all replays share one signature.
struct LegacyReplayRuntime {
    distinct: bool,
    aborts: bool,
    reproduce_calls: AtomicUsize,
}

impl LegacyReplayRuntime {
    fn new(distinct: bool) -> Self {
        Self {
            distinct,
            aborts: false,
            reproduce_calls: AtomicUsize::new(0),
        }
    }

    /// Every input aborts at a line of its own.
    fn aborting() -> Self {
        Self {
            aborts: true,
            ..Self::new(true)
        }
    }

    fn trace(&self, input: &str) -> String {
        if self.aborts {
            return abort_trace(input);
        }
        let frame = if self.distinct {
            format!("frame_{input}")
        } else {
            "shared_frame".to_owned()
        };
        format!(
            "==1==ERROR: AddressSanitizer: heap-buffer-overflow\n\
             #0 0x1 in {frame} /work/parse.c:7:9\n\
             #1 0x2 in LLVMFuzzerTestOneInput /work/harness.c:6:5\n\
             SUMMARY: AddressSanitizer: heap-buffer-overflow /work/parse.c:7:9\n"
        )
    }
}

/// An abort below libc's frames, as `ASan` reports it.
fn abort_trace(input: &str) -> String {
    format!(
        "==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1 (pc 0x2 T0)\n\
         #0 0xb1  (/lib/aarch64-linux-gnu/libc.so.6+0x874b8)\n\
         #1 0xb2 in raise (/lib/aarch64-linux-gnu/libc.so.6+0x3cb38)\n\
         #2 0xb3 in abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc)\n\
         #3 0xb4 in check_{input} /work/parse.c:7:9\n\
         #4 0xb5 in LLVMFuzzerTestOneInput /work/harness.c:6:5\n"
    )
}

#[async_trait]
impl RuntimeAdapter for LegacyReplayRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        _opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            // Force the built-in fallback: CASR errors, triage degrades.
            return Err(ClassifiedError::Sandbox(
                "CASR unavailable in test".to_owned(),
            ));
        }
        if is_minimize(cmd) {
            return Ok(timed_out(cwd));
        }
        if cmd.len() == 2 {
            // Crash reproduction: `[binary, input]`. The trace is the stderr.
            self.reproduce_calls.fetch_add(1, Ordering::SeqCst);
            let input = cmd[1].rsplit('/').next().unwrap_or_default();
            return Ok(completed(1, "", &self.trace(input), cwd));
        }
        Ok(completed(0, "", "", cwd))
    }
}

/// CASR is unavailable and no replay completes, so each reproduction is
/// attempted and fails.
struct UnrunnableReplayRuntime {
    reproduce_calls: AtomicUsize,
    replay_commands: std::sync::Mutex<Vec<Vec<String>>>,
}

#[async_trait]
impl RuntimeAdapter for UnrunnableReplayRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        _opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            return Err(ClassifiedError::Sandbox(
                "CASR unavailable in test".to_owned(),
            ));
        }
        if is_minimize(cmd) {
            return Ok(timed_out(cwd));
        }
        self.reproduce_calls.fetch_add(1, Ordering::SeqCst);
        self.replay_commands.lock().unwrap().push(cmd.to_vec());
        Ok(timed_out(cwd))
    }
}

impl UnrunnableReplayRuntime {
    fn new() -> Self {
        Self {
            reproduce_calls: AtomicUsize::new(0),
            replay_commands: std::sync::Mutex::new(Vec::new()),
        }
    }
}

#[tokio::test]
async fn replays_that_could_not_run_do_not_count_as_a_saturated_signature_set() {
    // A replay that never completed says nothing about the signature set, so
    // forty of them in a row must not end the pass early.
    let crash_files: Vec<String> = (0..50).map(|i| format!("crash-{i:04}")).collect();
    let fixture = triage_fixture("legacy-unrunnable", &crash_files).await;
    let runtime = Arc::new(UnrunnableReplayRuntime::new());
    let container =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));

    container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();

    assert_eq!(
        runtime.reproduce_calls.load(Ordering::SeqCst),
        50,
        "every input is attempted although none replayed"
    );
}

#[tokio::test]
async fn a_run_owned_binary_is_replayed_the_way_its_own_harness_reads_input() {
    // The workspace's harness was edited to read standard input after the run
    // was built from a libFuzzer entry point; the run's binary still takes
    // its input as an argument.
    const RUN_SOURCE: &str =
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return n && d[0]; }";
    const EDITED_SOURCE: &str = "int main(void) { while (__AFL_LOOP(1000)) { } return 0; }";
    let fixture = triage_fixture_with(
        "legacy-replay-delivery",
        EngineKind::LibFuzzer,
        &["crash-0001".to_owned()],
        Some((RUN_SOURCE, EDITED_SOURCE)),
    )
    .await;
    let runtime = Arc::new(UnrunnableReplayRuntime::new());
    let container =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));

    container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();

    let commands = runtime.replay_commands.lock().unwrap();
    assert_eq!(commands.len(), 1, "{commands:?}");
    assert_eq!(
        commands[0].len(),
        2,
        "the libFuzzer binary is run on the input, not fed through a shell: {:?}",
        commands[0]
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_run_whose_evidence_cannot_be_removed_stays_deletable() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = triage_fixture("delete-retry", &["crash-0001".to_owned()]).await;
    let container = ServiceContainer::new(Arc::new(UnrunnableReplayRuntime::new()), None)
        .with_store(Arc::clone(&fixture.store));
    let workspace = hf_service::workspace_dir(&fixture.project, &fixture.symbol);
    let locked = workspace
        .join("runs")
        .join(fixture.run_id.to_string())
        .join("out")
        .join("locked");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::write(locked.join("file"), b"x").unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
    // Root (as in the GitLab CI container) ignores directory permissions, so
    // the lock cannot make the removal fail there. Skip instead of asserting a
    // failure that this environment cannot produce.
    if std::fs::write(locked.join("probe"), b"x").is_ok() {
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        eprintln!("skipped: directory permissions are not enforced for this user");
        return;
    }

    let first = container.delete_run(&fixture.run_id.to_string()).await;

    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(first.is_err(), "the evidence could not be removed");
    assert!(
        fixture
            .store
            .get_run(fixture.run_id)
            .await
            .unwrap()
            .is_some(),
        "the row that locates the evidence survives a failed removal"
    );
    container
        .delete_run(&fixture.run_id.to_string())
        .await
        .expect("the retry removes the evidence and the row");
    assert!(fixture
        .store
        .get_run(fixture.run_id)
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn legacy_triage_saturates_on_repeated_signatures() {
    // Mirror of triage::legacy_triage's SIGNATURE_STAGNATION (40): after this
    // many consecutive replays with no new stack signature the loop breaks.
    const SIGNATURE_STAGNATION: usize = 40;

    // Stage well beyond the stagnation window; every replay yields ONE repeated
    // signature, so the early break must fire before all inputs are replayed.
    let crash_files: Vec<String> = (0..50).map(|i| format!("crash-{i:04}")).collect();
    let fixture = triage_fixture("legacy-saturation", &crash_files).await;
    let runtime = Arc::new(LegacyReplayRuntime::new(false));
    let container =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));

    let crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();

    // The first replay records the signature; each of the next 40 is a repeat,
    // and the 42nd iteration hits the stagnation break -> 41 replays total.
    assert_eq!(
        runtime.reproduce_calls.load(Ordering::SeqCst),
        SIGNATURE_STAGNATION + 1,
        "reproduction stops at the stagnation window, not after all 50 inputs"
    );
    // All replays share one signature, so dedup collapses them to one crash.
    assert_eq!(crashes.len(), 1, "repeated signatures dedup to one crash");
    assert!(
        crashes[0].casr.is_none(),
        "the fallback path carries no CASR report"
    );

    let persisted = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    assert_eq!(
        persisted.len(),
        1,
        "only the single deduped crash is persisted"
    );
}

/// The crash input honggfuzz 2.6 retained for a one-byte over-read, and the
/// report it wrote beside it (captured from sandbox image 0.2.3, trimmed to
/// the fields and frames the classifier reads).
const HONGGFUZZ_CRASH: &str =
    "SIGABRT.PC.0.STACK.17966f6a6.CODE.-6.ADDR.0.INSTR.ldr_w9,_[sp,_#4].fuzz";
const HONGGFUZZ_REPORT: &str = "\
CRASH:
DESCRIPTION: AddressSanitizer: use-after-poison on address 0xffff91b00001 at pc 0xaaaac3242320 bp 0xffffeae65160 sp 0xffffeae65158
SIGNAL: SIGABRT (6)
PC: 0x0
FAULT ADDRESS: 0x0
STACK HASH: 000000017966f6a6
STACK:
 <0x0000aaaac324231c> [func:decode_utf8 file:/work/utf8.c line:31 module:]
 <0x0000aaaac3242088> [func:LLVMFuzzerTestOneInput file:/work/harness.c line:7 module:]
";

/// What the same harness prints when the input is replayed outside
/// honggfuzz: the standalone driver does not poison the bytes after the
/// input, so the over-read goes unreported and the process exits cleanly.
/// The driver echoes the input's path, and honggfuzz names a crash file after
/// the signal that ended the run.
const HONGGFUZZ_CLEAN_REPLAY: &str = "\
Accepting input from '/work/runs/out/SIGABRT.PC.0.STACK.17966f6a6.CODE.-6.ADDR.0.INSTR.ldr_w9,_[sp,_#4].fuzz'
Usage for fuzzing: honggfuzz -P [flags] -- /work/runs/input/harness
LLVM Profile Error: Failed to write file \"default.profraw\": Read-only file system
";

/// Replays every crash input cleanly, printing the given text, with CASR
/// unavailable.
struct CleanReplayRuntime(&'static str);

#[async_trait]
impl RuntimeAdapter for CleanReplayRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        _opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            return Err(ClassifiedError::Sandbox(
                "CASR unavailable in test".to_owned(),
            ));
        }
        if is_minimize(cmd) {
            return Ok(timed_out(cwd));
        }
        if cmd.len() == 2 {
            return Ok(completed(0, "", self.0, cwd));
        }
        Ok(completed(0, "", "", cwd))
    }
}

#[tokio::test]
async fn a_clean_replay_keeps_the_classification_of_the_engine_report() {
    let fixture = triage_fixture_for(
        "honggfuzz-clean-replay",
        EngineKind::Honggfuzz,
        &[HONGGFUZZ_CRASH.to_owned()],
    )
    .await;
    let out_dir = hf_service::workspace_dir(&fixture.project, &fixture.symbol)
        .join("runs")
        .join(fixture.run_id.to_string())
        .join("out");
    std::fs::write(out_dir.join("HONGGFUZZ.REPORT.TXT"), HONGGFUZZ_REPORT).unwrap();
    let container =
        ServiceContainer::new(Arc::new(CleanReplayRuntime(HONGGFUZZ_CLEAN_REPLAY)), None)
            .with_store(Arc::clone(&fixture.store));

    let crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();

    assert_eq!(crashes.len(), 1);
    assert_eq!(crashes[0].kind, CrashKind::Asan);
    assert!(
        !crashes[0].stack_signature.is_empty(),
        "symbolized honggfuzz report must retain a non-empty stack_signature"
    );
    assert!(
        crashes[0].summary.contains("use-after-poison"),
        "the summary is the engine's own description, not replay noise: {}",
        crashes[0].summary
    );
}

/// A provider pool that answers every completion with the fixed bug-report JSON
/// and counts how many drafts it was asked for.
struct BugReportPool {
    drafts: AtomicUsize,
    fail: bool,
}

#[async_trait]
impl hf_core::provider::ProviderPool for BugReportPool {
    async fn chat_completion(
        &self,
        _request: &hf_core::provider::ChatRequest,
        _route: &hf_core::provider::RouteRequest,
    ) -> Result<hf_core::provider::ChatResponse, hf_core::provider::ProviderError> {
        self.drafts.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(hf_core::provider::ProviderError::Other {
                message: "draft provider unavailable".to_owned(),
            });
        }
        Ok(hf_test_utils::fixtures::make_chat_response(BUG_REPORT_JSON))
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
async fn triage_drafts_and_persists_bug_report_with_root_cause() {
    // Mirror of triage's MAX_BUG_REPORT_DRAFTS: only the first 20 unique crashes
    // per pass get a drafted report.
    const MAX_BUG_REPORT_DRAFTS: usize = 20;

    // 25 distinct-signature crashes: more than the draft cap, none deduped.
    let crash_files: Vec<String> = (0..25).map(|i| format!("crash-{i:04}")).collect();
    let fixture = triage_fixture("bug-report-drafts", &crash_files).await;
    let pool = Arc::new(BugReportPool {
        drafts: AtomicUsize::new(0),
        fail: false,
    });
    let container =
        ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(true)), Some(pool.clone()))
            .with_store(Arc::clone(&fixture.store));

    let crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();

    // Distinct signatures -> no dedup: all 25 crashes survive.
    assert_eq!(crashes.len(), 25, "distinct signatures are not deduped");
    // The draft cap holds: exactly 20 model calls and 20 populated reports.
    assert_eq!(
        pool.drafts.load(Ordering::SeqCst),
        MAX_BUG_REPORT_DRAFTS,
        "bug-report drafting is capped per pass"
    );
    let drafted = crashes.iter().filter(|c| c.bug_report.is_some()).count();
    assert_eq!(
        drafted, MAX_BUG_REPORT_DRAFTS,
        "only the capped prefix is drafted"
    );

    // A drafted crash carries the parsed root cause and suggested fix.
    let sample = crashes
        .iter()
        .find(|c| c.bug_report.is_some())
        .expect("at least one drafted report");
    let report = sample.bug_report.as_ref().unwrap();
    assert_eq!(report.root_cause.as_deref(), Some(ROOT_CAUSE));
    assert!(
        report
            .suggested_fix
            .as_deref()
            .is_some_and(|fix| fix.contains("clamp the index")),
        "the suggested fix is parsed from the report"
    );

    // Persistence round-trips the bug report: 25 rows, 20 with a report.
    let persisted = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    assert_eq!(persisted.len(), 25);
    assert_eq!(
        persisted.iter().filter(|c| c.bug_report.is_some()).count(),
        MAX_BUG_REPORT_DRAFTS
    );
    let persisted_report = persisted
        .iter()
        .find_map(|c| c.bug_report.as_ref())
        .expect("a persisted bug report");
    assert_eq!(persisted_report.root_cause.as_deref(), Some(ROOT_CAUSE));
}

#[tokio::test]
async fn required_bug_report_failure_is_an_error_without_losing_classification() {
    let fixture = triage_fixture("required-report-failure", &["crash-one".to_owned()]).await;
    let pool = Arc::new(BugReportPool {
        drafts: AtomicUsize::new(0),
        fail: true,
    });
    let container =
        ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(true)), Some(pool.clone()))
            .with_store(Arc::clone(&fixture.store));

    let result = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Require,
        )
        .await;
    assert!(
        matches!(result, Err(ClassifiedError::Provider(_))),
        "{result:?}"
    );
    assert_eq!(pool.drafts.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture
            .store
            .list_crashes_by_run(fixture.run_id)
            .await
            .unwrap()
            .len(),
        1
    );

    let crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();
    assert_eq!(crashes.len(), 1);
    assert!(crashes[0].bug_report.is_none());
}

#[tokio::test]
async fn retriage_preserves_retained_crash_identity() {
    let fixture = triage_fixture("retained-identity", &["crash-one".to_owned()]).await;
    let container = ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(true)), None)
        .with_store(Arc::clone(&fixture.store));
    let mut crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();
    let mut retained = crashes.remove(0);
    fixture
        .store
        .delete_crash(&retained.id.to_string())
        .await
        .unwrap();
    let legacy_name = format!("{}|{}|crash-one", fixture.run_id, retained.stack_signature);
    retained.id = Uuid::new_v5(&Uuid::NAMESPACE_OID, legacy_name.as_bytes());
    fixture
        .store
        .upsert_crashes(&[retained.clone()])
        .await
        .unwrap();

    let retriaged = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();
    assert_eq!(retriaged[0].id, retained.id);
    let original_input = retained.input_path.clone();
    retained.input_path = original_input.with_extension("minimized");
    retained.minimized = true;
    retained.reproduction = Some(hf_core::crash::CrashReproduction {
        version: 1,
        run_id: fixture.run_id,
        crash_id: retained.id,
        requested_runs: 1,
        reference_log: None,
        original_input,
        original_sha256: "original digest".into(),
        candidate_input: retained.input_path.clone(),
        candidate_sha256: "candidate digest".into(),
        binary_sha256: "binary digest".into(),
        image: "retained image".into(),
        original: vec![],
        candidate: vec![],
        confirmed: true,
    });
    fixture
        .store
        .upsert_crashes(&[retained.clone()])
        .await
        .unwrap();
    let retriaged = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();
    assert_eq!(retriaged[0].id, retained.id);
    assert_eq!(
        fixture
            .store
            .list_crashes_by_run(fixture.run_id)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn interactive_scan_never_drafts_reports_and_reports_its_owner() {
    let fixture = triage_fixture("scan-no-ai", &["crash-one".to_owned()]).await;
    let pool = Arc::new(BugReportPool {
        drafts: AtomicUsize::new(0),
        fail: true,
    });
    let service =
        ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(true)), Some(pool.clone()))
            .with_store(fixture.store.clone());
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = events.clone();
    let scan_id = Uuid::new_v4();
    let crashes = service
        .scan_crashes(
            &fixture.project,
            &fixture.symbol,
            scan_id,
            Arc::new(move |event| captured.lock().unwrap().push(event)),
        )
        .await
        .unwrap();
    assert_eq!(crashes.len(), 1);
    assert_eq!(pool.drafts.load(Ordering::SeqCst), 0);
    assert!(crashes[0].bug_report.is_none());
    let events = events.lock().unwrap();
    assert!(events.iter().all(|e| e.scan_id == scan_id));
    assert!(events.iter().any(|e| e.run_id == Some(fixture.run_id)));
    assert_eq!(
        events.last().unwrap().phase,
        hf_service::ScanPhase::Completed
    );
}

#[tokio::test]
async fn interactive_scan_honors_cancellation_before_registration() {
    let service = ServiceContainer::stubbed();
    let id = Uuid::new_v4();
    service.cancel_crash_scan(id);
    let result = service
        .scan_crashes(Path::new("/missing"), "parse", id, Arc::new(|_| {}))
        .await;
    assert!(matches!(result, Err(ClassifiedError::Cancelled)));
}

struct CancellableCasrRuntime {
    started: tokio::sync::Notify,
    reaped: std::sync::atomic::AtomicBool,
}

#[async_trait]
impl RuntimeAdapter for CancellableCasrRuntime {
    async fn run_command(
        &self,
        _cmd: &[String],
        _cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        panic!("interactive scan must use cancellable sandbox execution")
    }
    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }
    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }
    async fn run_command_streaming_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
        cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<CommandResult, ClassifiedError> {
        assert!(is_casr(cmd));
        assert!(opts.workspace_read_only);
        let host = &casr_out_mount(opts).host_path;
        std::fs::write(host.join("crash-one.casrep"), CASREP_CLUSTER1).unwrap();
        on_line("10:00:00 [INFO] Progress: 1/2");
        self.started.notify_one();
        cancel.cancelled().await;
        // Teardown is not instantaneous: the caller must await this completion.
        tokio::task::yield_now().await;
        self.reaped.store(true, Ordering::SeqCst);
        Ok(CommandResult {
            termination: CommandTermination::Cancelled,
            ..completed(-1, "", "", cwd)
        })
    }
}

#[tokio::test]
async fn scan_cancel_reaps_sandbox_retains_completed_reports_and_cancels_queued_scan() {
    let fixture = triage_fixture(
        "scan-cancel",
        &["crash-one".to_owned(), "crash-two".to_owned()],
    )
    .await;
    let runtime = Arc::new(CancellableCasrRuntime {
        started: tokio::sync::Notify::new(),
        reaped: std::sync::atomic::AtomicBool::new(false),
    });
    let service = ServiceContainer::new(runtime.clone(), None).with_store(fixture.store.clone());
    let id = Uuid::new_v4();
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let scan = {
        let service = service.clone();
        let project = fixture.project.clone();
        let symbol = fixture.symbol.clone();
        let events = events.clone();
        tokio::spawn(async move {
            service
                .scan_crashes(
                    &project,
                    &symbol,
                    id,
                    Arc::new(move |event| events.lock().unwrap().push(event)),
                )
                .await
        })
    };
    runtime.started.notified().await;
    let duplicate = service
        .scan_crashes(&fixture.project, &fixture.symbol, id, Arc::new(|_| {}))
        .await;
    assert!(matches!(duplicate, Err(ClassifiedError::Validation(_))));
    let queued_id = Uuid::new_v4();
    let queued = {
        let service = service.clone();
        let project = fixture.project.clone();
        let symbol = fixture.symbol.clone();
        tokio::spawn(async move {
            service
                .scan_crashes(&project, &symbol, queued_id, Arc::new(|_| {}))
                .await
        })
    };
    // Give the queued scan time to get as far as it can. It must still be
    // waiting for the running scan of the same run, not in the sandbox.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    service.cancel_crash_scan(queued_id);
    let queued_result = tokio::time::timeout(std::time::Duration::from_secs(2), queued)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(queued_result, Err(ClassifiedError::Cancelled)));
    assert!(
        !runtime.reaped.load(Ordering::SeqCst),
        "queued stop must not cancel the running scan"
    );
    service.cancel_crash_scan(id);
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), scan)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(result, Err(ClassifiedError::Cancelled)));
    assert!(runtime.reaped.load(Ordering::SeqCst));
    let retained = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    assert_eq!(retained.len(), 1);
    assert!(retained[0].casr.is_some());
    let events = events.lock().unwrap();
    assert!(events.iter().any(|e| e.phase == hf_service::ScanPhase::Casr
        && e.processed_inputs == Some(1)
        && e.total_inputs == Some(2)));
    assert_eq!(
        events.last().unwrap().phase,
        hf_service::ScanPhase::Cancelled
    );
    assert_eq!(events.last().unwrap().findings, 1);
}

#[tokio::test]
async fn a_fallback_rescan_of_the_same_input_does_not_add_a_second_finding() {
    // Seen in the desktop app: a scan classified the run's one crash through
    // CASR, and a second scan that fell back to plain replay gave the same
    // input a different signature. The queue then showed two findings for
    // one crash file, the second with a raw sanitizer line as its summary.
    let fixture = triage_fixture("scan-fallback-same-input", &["crash-one".to_owned()]).await;
    let fallback = ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(false)), None)
        .with_store(fixture.store.clone());
    let scan = || {
        fallback.scan_crashes(
            &fixture.project,
            &fixture.symbol,
            Uuid::new_v4(),
            Arc::new(|_| {}),
        )
    };
    // Learn the input path a scan records, then replace that row with the
    // CASR-classified finding an earlier scan of the same input retained.
    let plain = scan().await.unwrap();
    assert_eq!(plain.len(), 1);
    fixture
        .store
        .delete_crash(&plain[0].id.to_string())
        .await
        .unwrap();
    let mut classified = plain[0].clone();
    classified.id = Uuid::new_v4();
    classified.stack_signature = "/work/utf8.c:31:27".to_owned();
    classified.summary = "heap-buffer-overflow(read) at /work/utf8.c:31:27".to_owned();
    classified.casr = Some(hf_core::crash::CasrReport {
        severity: hf_core::crash::CrashSeverity::NotExploitable,
        severity_short: "heap-buffer-overflow(read)".to_owned(),
        crashline: "/work/utf8.c:31:27".to_owned(),
        stack: vec!["decode_utf8".to_owned()],
        cluster: None,
    });
    fixture.store.upsert_crash(&classified).await.unwrap();

    scan().await.unwrap();

    let retained = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    assert_eq!(retained.len(), 1, "{retained:#?}");
    assert_eq!(retained[0].id, classified.id);
    // The better classification is kept, not replaced by the fallback's.
    assert!(retained[0].casr.is_some());
    assert_eq!(retained[0].stack_signature, classified.stack_signature);
    assert_eq!(retained[0].summary, classified.summary);
}

/// An earlier release merged a run's aborts into one finding. Triaging again
/// lists them all, and the saved one keeps its id and its report, whether it
/// still names the engine's input or the minimized one.
#[tokio::test]
async fn retriage_separates_merged_aborts_and_keeps_the_saved_finding() {
    for minimized in [false, true] {
        let inputs = ["crash-one".to_owned(), "crash-two".to_owned()];
        let fixture = triage_fixture("merged-aborts", &inputs).await;
        let container = ServiceContainer::new(Arc::new(LegacyReplayRuntime::aborting()), None)
            .with_store(Arc::clone(&fixture.store));
        let triage = || {
            container.triage_run(
                &fixture.project,
                &fixture.symbol,
                fixture.run_id,
                hf_service::AiPolicy::Off,
            )
        };
        let found = triage().await.unwrap();
        assert_eq!(found.len(), 2, "{found:#?}");

        // Put back what the earlier release had saved.
        for crash in &found {
            let id = crash.id.to_string();
            fixture.store.delete_crash(&id).await.unwrap();
        }
        let mut saved = found[0].clone();
        saved.id = Uuid::new_v4();
        saved.stack_signature =
            hf_crash::earlier_signature(&abort_trace("crash-one")).expect("an abort");
        saved.bug_report = Some(serde_json::from_str(BUG_REPORT_JSON).unwrap());
        if minimized {
            let original_input = saved.input_path.clone();
            saved.input_path = original_input.with_extension("minimized");
            saved.minimized = true;
            saved.reproduction = Some(hf_core::crash::CrashReproduction {
                version: 1,
                run_id: fixture.run_id,
                crash_id: saved.id,
                requested_runs: 1,
                reference_log: None,
                original_input,
                original_sha256: "original digest".into(),
                candidate_input: saved.input_path.clone(),
                candidate_sha256: "candidate digest".into(),
                binary_sha256: "binary digest".into(),
                image: "retained image".into(),
                original: vec![],
                candidate: vec![],
                confirmed: true,
            });
        }
        fixture.store.upsert_crash(&saved).await.unwrap();

        triage().await.unwrap();
        let listed = fixture
            .store
            .list_crashes_by_run(fixture.run_id)
            .await
            .unwrap();
        assert_eq!(listed.len(), 2, "minimized {minimized}: {listed:#?}");
        let kept = listed.iter().find(|crash| crash.id == saved.id).unwrap();
        assert!(kept.bug_report.is_some());
        assert_eq!(kept.stack_signature, found[0].stack_signature);
    }
}

/// Docker went away between two passes: nothing can be replayed any more.
struct LostSandboxRuntime;

#[async_trait]
impl RuntimeAdapter for LostSandboxRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, ClassifiedError> {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        _cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        Err(ClassifiedError::Sandbox(
            "failed to connect to the docker API".to_owned(),
        ))
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }
}

#[tokio::test]
async fn a_pass_that_could_not_replay_anything_keeps_the_earlier_classification() {
    // The disk filled while the desktop walk triaged an AFL++ run, Docker went
    // down, and the finding's sanitizer classification was replaced by "no
    // report describes it".
    let fixture = triage_fixture("sandbox-lost", &["crash-one".to_owned()]).await;
    let triage = |runtime: Arc<dyn RuntimeAdapter>| {
        let container = ServiceContainer::new(runtime, None).with_store(fixture.store.clone());
        let (project, symbol, run_id) = (&fixture.project, &fixture.symbol, fixture.run_id);
        async move {
            container
                .triage_run(project, symbol, run_id, hf_service::AiPolicy::Off)
                .await
                .unwrap()
        }
    };
    let classified = triage(Arc::new(LegacyReplayRuntime::new(false))).await;
    assert_eq!(classified.len(), 1);
    assert!(!classified[0].stack_signature.is_empty());

    triage(Arc::new(LostSandboxRuntime)).await;

    let retained = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    assert_eq!(retained.len(), 1, "{retained:#?}");
    assert_eq!(retained[0].id, classified[0].id);
    assert_eq!(retained[0].summary, classified[0].summary);
    assert_eq!(retained[0].stack_signature, classified[0].stack_signature);
    assert_eq!(retained[0].origin, classified[0].origin);
}

#[tokio::test]
async fn rescanning_does_not_erase_a_retained_ai_report() {
    let fixture = triage_fixture("scan-preserve-report", &["crash-one".to_owned()]).await;
    let pool = Arc::new(BugReportPool {
        drafts: AtomicUsize::new(0),
        fail: false,
    });
    let service =
        ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(true)), Some(pool.clone()))
            .with_store(fixture.store.clone());
    let enriched = service
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Require,
        )
        .await
        .unwrap();
    let report = enriched[0].bug_report.as_ref().unwrap().title.clone();
    let rescanned = service
        .scan_crashes(
            &fixture.project,
            &fixture.symbol,
            Uuid::new_v4(),
            Arc::new(|_| {}),
        )
        .await
        .unwrap();
    assert_eq!(pool.drafts.load(Ordering::SeqCst), 1);
    assert_eq!(rescanned[0].bug_report.as_ref().unwrap().title, report);
}

/// A second full triage of the same run keeps the report the first drafted:
/// it is neither erased when drafting is off nor paid for again when it is on.
#[tokio::test]
async fn a_second_triage_keeps_the_report_the_first_drafted() {
    let fixture = triage_fixture("retriage-preserve-report", &["crash-one".to_owned()]).await;
    let pool = Arc::new(BugReportPool {
        drafts: AtomicUsize::new(0),
        fail: false,
    });
    let service =
        ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(true)), Some(pool.clone()))
            .with_store(fixture.store.clone());
    let triage =
        |policy| service.triage_run(&fixture.project, &fixture.symbol, fixture.run_id, policy);
    let enriched = triage(hf_service::AiPolicy::Require).await.unwrap();
    let report = enriched[0].bug_report.as_ref().unwrap().title.clone();

    let without_model = triage(hf_service::AiPolicy::Off).await.unwrap();
    assert_eq!(without_model[0].bug_report.as_ref().unwrap().title, report);
    let persisted = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    assert_eq!(persisted[0].bug_report.as_ref().unwrap().title, report);

    let with_model = triage(hf_service::AiPolicy::Auto).await.unwrap();
    assert_eq!(with_model[0].bug_report.as_ref().unwrap().title, report);
    assert_eq!(
        pool.drafts.load(Ordering::SeqCst),
        1,
        "a retained report is not drafted again"
    );
}

#[tokio::test]
async fn scan_reports_when_artifact_collection_is_limited() {
    let files: Vec<_> = (0..=hf_crash::MAX_CRASH_ARTIFACTS)
        .map(|i| format!("crash-{i:04}"))
        .collect();
    let fixture = triage_fixture("scan-input-limit", &files).await;
    let service = ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(false)), None)
        .with_store(fixture.store.clone());
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = events.clone();
    service
        .scan_crashes(
            &fixture.project,
            &fixture.symbol,
            Uuid::new_v4(),
            Arc::new(move |event| captured.lock().unwrap().push(event)),
        )
        .await
        .unwrap();
    let events = events.lock().unwrap();
    let last = events.last().unwrap();
    assert!(last.input_limit_reached);
    assert_eq!(last.total_inputs, Some(hf_crash::MAX_CRASH_ARTIFACTS));
}

/// An interactive scan's CASR run: it writes one report and exits with `0`.
struct ScanCasrRuntime(i32);

#[async_trait]
impl RuntimeAdapter for ScanCasrRuntime {
    async fn run_command(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        assert!(!is_casr(cmd), "a scan streams its CASR run");
        Ok(completed(0, "", "", cwd))
    }
    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }
    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }
    async fn run_command_streaming_opts(
        &self,
        _cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
        _cancel: &tokio_util::sync::CancellationToken,
        _on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<CommandResult, ClassifiedError> {
        let host = &casr_out_mount(opts).host_path;
        std::fs::write(host.join("crash-one.casrep"), CASREP_CLUSTER1).unwrap();
        Ok(completed(self.0, "", "", cwd))
    }
}

#[tokio::test]
async fn scan_progress_states_what_was_collected_and_what_was_replayed() {
    let files: Vec<_> = (0..130).map(|i| format!("crash-{i:04}")).collect();
    let fixture = triage_fixture("scan-replay-limit", &files).await;
    let service =
        ServiceContainer::new(Arc::new(ScanCasrRuntime(0)), None).with_store(fixture.store.clone());
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = events.clone();
    service
        .scan_crashes(
            &fixture.project,
            &fixture.symbol,
            Uuid::new_v4(),
            Arc::new(move |event| captured.lock().unwrap().push(event)),
        )
        .await
        .unwrap();
    let events = events.lock().unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.total_inputs, Some(130));
    assert_eq!(last.processed_inputs, Some(last.replay_limit));
    assert_eq!(last.replay_limit, 128);
    assert_eq!(last.collection_limit, hf_crash::MAX_CRASH_ARTIFACTS);
    assert!(last.input_limit_reached);
}

#[tokio::test]
async fn a_scan_that_stopped_at_the_replay_cap_finishes_as_limited() {
    // Every input has a signature of its own, so the replay never saturates and
    // only the cap of 300 replays stops it short of the 305 collected inputs.
    let files: Vec<_> = (0..305).map(|i| format!("crash-{i:04}")).collect();
    let fixture = triage_fixture("scan-legacy-cap", &files).await;
    let service = ServiceContainer::new(Arc::new(LegacyReplayRuntime::new(true)), None)
        .with_store(fixture.store.clone());
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = events.clone();
    service
        .scan_crashes(
            &fixture.project,
            &fixture.symbol,
            Uuid::new_v4(),
            Arc::new(move |event| captured.lock().unwrap().push(event)),
        )
        .await
        .unwrap();
    let events = events.lock().unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.total_inputs, Some(305));
    assert_eq!(last.processed_inputs, Some(300));
    assert!(last.input_limit_reached);
    // The limit shown beside the notice is the one of the pass that ran.
    assert_eq!(last.replay_limit, 300);
}

#[tokio::test]
async fn a_scan_whose_casr_run_failed_partway_finishes_as_limited() {
    let files: Vec<_> = (0..3).map(|i| format!("crash-{i:04}")).collect();
    let fixture = triage_fixture("scan-casr-partial", &files).await;
    let service =
        ServiceContainer::new(Arc::new(ScanCasrRuntime(1)), None).with_store(fixture.store.clone());
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    let captured = events.clone();
    service
        .scan_crashes(
            &fixture.project,
            &fixture.symbol,
            Uuid::new_v4(),
            Arc::new(move |event| captured.lock().unwrap().push(event)),
        )
        .await
        .unwrap();
    let events = events.lock().unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.total_inputs, Some(3));
    assert!(last.input_limit_reached);
}

/// Records the environment each CASR run was given.
struct CasrEnvRuntime {
    envs: std::sync::Mutex<Vec<std::collections::HashMap<String, String>>>,
}

#[async_trait]
impl RuntimeAdapter for CasrEnvRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            self.envs.lock().unwrap().push(limits.env.clone());
            let host = &casr_out_mount(opts).host_path;
            std::fs::write(host.join("crash-a.casrep"), CASREP_CLUSTER1).unwrap();
        }
        Ok(completed(0, "", "", cwd))
    }
}

#[tokio::test]
async fn casr_replays_a_persistent_harness_with_the_environment_of_a_plain_replay() {
    // Without libFuzzer's driver nothing handles SIGABRT, so a CASR run that
    // lacks the plain replay's environment sees no stack for an abort.
    const PERSISTENT: &str = "int main(void) { while (__AFL_LOOP(1000)) { } return 0; }";
    let fixture = triage_fixture_with(
        "casr-persistent-env",
        EngineKind::LibFuzzer,
        &["crash-a".to_owned()],
        Some((PERSISTENT, PERSISTENT)),
    )
    .await;
    let runtime = Arc::new(CasrEnvRuntime {
        envs: std::sync::Mutex::new(Vec::new()),
    });
    let container =
        ServiceContainer::new(runtime.clone(), None).with_store(Arc::clone(&fixture.store));

    container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();

    let envs = runtime.envs.lock().unwrap();
    assert_eq!(envs.len(), 1);
    assert_eq!(
        envs[0].get("ASAN_OPTIONS").map(String::as_str),
        Some("handle_abort=1:detect_leaks=0")
    );
}

/// The last line of honggfuzz 2.6's log for a replay that ran its input to
/// the end (measured 2026-12-24, fuzz-sandbox 0.2.4).
const HONGGFUZZ_CLEAN_SUMMARY: &str = "Summary iterations:2 time:1 speed:2 crashes_count:0 \
     timeout_count:0 new_units_added:0 slowest_unit_ms:3 guard_nb:6 branch_coverage_percent:33 \
     peak_rss_mb:6\n";

/// How a fake honggfuzz replay ends.
#[derive(Clone, Copy)]
enum HonggfuzzReplay {
    Faults,
    Clean,
    Fails,
    /// honggfuzz stopped the input at the per-input timeout: it exits 0,
    /// writes no report and counts the input in the summary of its log.
    TimesOut,
    /// The replay leaves its report path as a link to a host file that holds
    /// a fault report.
    LinksReport,
}

/// A standalone replay is always clean, as it is for an over-read that only
/// honggfuzz's input buffer exposes; only a replay through honggfuzz differs.
struct HonggfuzzReplayRuntime(HonggfuzzReplay);

#[async_trait]
impl RuntimeAdapter for HonggfuzzReplayRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        _opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if cmd.first().map(String::as_str) != Some("honggfuzz") {
            return Ok(completed(0, "", HONGGFUZZ_CLEAN_REPLAY, cwd));
        }
        match self.0 {
            HonggfuzzReplay::Fails => Ok(completed(1, "", "honggfuzz could not start", cwd)),
            HonggfuzzReplay::Clean => Ok(completed(0, "", HONGGFUZZ_CLEAN_SUMMARY, cwd)),
            HonggfuzzReplay::TimesOut => Ok(completed(
                0,
                "",
                &HONGGFUZZ_CLEAN_SUMMARY.replace("timeout_count:0", "timeout_count:1"),
                cwd,
            )),
            HonggfuzzReplay::Faults => {
                let at = cmd.iter().position(|arg| arg == "--report").unwrap();
                let report = cmd[at + 1].strip_prefix("/work/").unwrap();
                std::fs::write(cwd.join(report), HONGGFUZZ_REPORT).unwrap();
                Ok(completed(0, "", "", cwd))
            }
            HonggfuzzReplay::LinksReport => {
                let at = cmd.iter().position(|arg| arg == "--report").unwrap();
                let report = cmd[at + 1].strip_prefix("/work/").unwrap();
                let host_file =
                    std::env::temp_dir().join(format!("hf-host-report-{}.txt", Uuid::new_v4()));
                std::fs::write(&host_file, HONGGFUZZ_REPORT).unwrap();
                #[cfg(unix)]
                std::os::unix::fs::symlink(&host_file, cwd.join(report)).unwrap();
                Ok(completed(0, "", "", cwd))
            }
        }
    }
}

async fn regress_honggfuzz(replay: HonggfuzzReplay) -> hf_service::RegressionResult {
    let fixture = regression_fixture_for(
        "honggfuzz-regress",
        EngineKind::Honggfuzz,
        HONGGFUZZ_CRASH,
        true,
        RUN_BINARY,
    )
    .await;
    let container = ServiceContainer::new(Arc::new(HonggfuzzReplayRuntime(replay)), None)
        .with_store(Arc::clone(&fixture.store));
    let mut results = container
        .verify_regressions(&fixture.project, &fixture.symbol)
        .await
        .unwrap();
    assert_eq!(results.len(), 1);
    results.remove(0)
}

#[tokio::test]
async fn a_honggfuzz_reproducer_is_replayed_through_honggfuzz() {
    let result = regress_honggfuzz(HonggfuzzReplay::Faults).await;
    assert!(result.verified);
    assert!(result.still_crashes, "{}", result.summary);
    assert!(
        result.summary.contains("AddressSanitizer"),
        "{}",
        result.summary
    );
}

#[tokio::test]
async fn a_honggfuzz_replay_without_a_report_is_clean() {
    let result = regress_honggfuzz(HonggfuzzReplay::Clean).await;
    assert!(result.verified);
    assert!(!result.still_crashes);
}

/// honggfuzz kills an input that runs past the per-input timeout, counts it
/// and writes no report, and exits 0 as for a clean replay. A build that
/// turned the crash into a hang must not read as one that no longer crashes.
#[tokio::test]
async fn a_honggfuzz_replay_stopped_at_the_timeout_is_not_a_clean_replay() {
    let result = regress_honggfuzz(HonggfuzzReplay::TimesOut).await;
    assert!(!result.still_crashes, "{}", result.summary);
    assert!(!result.verified, "{}", result.summary);
    assert!(
        result.summary.contains("did not complete"),
        "{}",
        result.summary
    );
}

#[tokio::test]
async fn a_honggfuzz_report_left_as_a_link_is_not_followed() {
    let result = regress_honggfuzz(HonggfuzzReplay::LinksReport).await;
    assert!(!result.still_crashes, "{}", result.summary);
    assert!(!result.verified, "{}", result.summary);
}

#[tokio::test]
async fn a_honggfuzz_replay_that_cannot_run_is_inconclusive() {
    let result = regress_honggfuzz(HonggfuzzReplay::Fails).await;
    assert!(!result.verified);
    assert!(!result.still_crashes);
}

/// Counts the CASR commands it is asked to run; every command succeeds.
struct CountsCasrRuntime {
    casr_runs: AtomicUsize,
}

#[async_trait]
impl RuntimeAdapter for CountsCasrRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        _opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            self.casr_runs.fetch_add(1, Ordering::SeqCst);
            return Ok(completed(1, "", "Error: No crashes found", cwd));
        }
        Ok(completed(0, "", "", cwd))
    }
}

#[tokio::test]
async fn an_afl_run_without_crashes_does_not_start_casr() {
    // inih and lz4 under AFL++: every clean run's triage started casr-afl,
    // which exited 1 with "No crashes found" and logged a warning.
    let fixture = triage_fixture_for("afl-clean", EngineKind::AflPlusPlus, &[]).await;
    let runtime = Arc::new(CountsCasrRuntime {
        casr_runs: AtomicUsize::new(0),
    });
    let container = ServiceContainer::new(Arc::clone(&runtime) as Arc<dyn RuntimeAdapter>, None)
        .with_store(Arc::clone(&fixture.store));

    let crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .expect("a run without crashes triages to nothing");

    assert!(crashes.is_empty(), "{crashes:?}");
    assert_eq!(runtime.casr_runs.load(Ordering::SeqCst), 0);
}

/// CASR reports one crash whose casrep carries the sanitizer output it saw.
struct CasrWithSanitizerReportRuntime;

#[async_trait]
impl RuntimeAdapter for CasrWithSanitizerReportRuntime {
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
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(cmd, cwd, limits, &SandboxOptions::default())
            .await
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        if is_casr(cmd) {
            let report: Vec<&str> =
                include_str!("../../hf-crash/tests/fixtures/sanitizer/c_ares_heap_write.txt")
                    .lines()
                    .collect();
            let casrep = serde_json::json!({
                "CrashSeverity": {
                    "Type": "EXPLOITABLE",
                    "ShortDescription": "heap-buffer-overflow(write)",
                },
                "CrashLine": "/work/ares_create_query.c:201:7",
                "Stacktrace": report.iter().filter(|line| line.trim_start().starts_with('#'))
                    .take(9).collect::<Vec<_>>(),
                "AsanReport": report,
            });
            let host = &casr_out_mount(opts).host_path;
            std::fs::write(host.join("crash-a.casrep"), casrep.to_string()).unwrap();
            return Ok(completed(0, "", "", cwd));
        }
        if is_minimize(cmd) {
            return Ok(timed_out(cwd));
        }
        Ok(completed(0, "", "", cwd))
    }
}

/// The c-ares report of 2026-11-27 listed three guesses for a root cause whose
/// sizes and allocation site CASR had already handed over.
#[tokio::test]
async fn triage_keeps_what_the_sanitizer_measured() {
    let fixture = triage_fixture("casr-fault-facts", &["crash-a".to_owned()]).await;
    let container = ServiceContainer::new(Arc::new(CasrWithSanitizerReportRuntime), None)
        .with_store(Arc::clone(&fixture.store));
    container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();

    let persisted = fixture
        .store
        .list_crashes_by_run(fixture.run_id)
        .await
        .unwrap();
    let fault = persisted[0].fault.as_ref().expect("facts are persisted");
    assert_eq!(fault.access_size, Some(11));
    assert_eq!(fault.region.as_ref().map(|region| region.size), Some(29));
    assert_eq!(fault.allocation_frames[0].line, 133);
}

/// libtiff, 2026-12-01: an input that replayed cleanly became the finding
/// `TIFFReadDirectory: IO error during reading of "Compression"`, a message the
/// parser prints about every malformed file.
#[tokio::test]
async fn program_output_of_a_clean_replay_does_not_title_a_finding() {
    let fixture = triage_fixture("clean-replay-title", &["crash-a".to_owned()]).await;
    let container = ServiceContainer::new(
        Arc::new(CleanReplayRuntime(
            "TIFFReadDirectory: IO error during reading of \"Compression\".\n",
        )),
        None,
    )
    .with_store(Arc::clone(&fixture.store));
    let crashes = container
        .triage_run(
            &fixture.project,
            &fixture.symbol,
            fixture.run_id,
            hf_service::AiPolicy::Off,
        )
        .await
        .unwrap();
    assert_eq!(
        crashes.len(),
        1,
        "the input is kept for a person to look at"
    );
    assert!(
        crashes[0].summary.contains("did not fault"),
        "{}",
        crashes[0].summary
    );
    assert!(!crashes[0].summary.contains("TIFFReadDirectory"));
}

// --- Regression replay runs the reviewed build ------------------------------

/// The harness source every triage fixture records.
const FIXTURE_HARNESS_SOURCE: &str =
    "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return n && d[0]; }";

/// Every replay is clean; keeps the image and the command of each one.
#[derive(Default)]
struct RegressionReplays {
    images: std::sync::Mutex<Vec<Option<String>>>,
    commands: std::sync::Mutex<Vec<Vec<String>>>,
    /// The environment of each replay.
    environments: std::sync::Mutex<Vec<std::collections::HashMap<String, String>>>,
}

#[async_trait]
impl RuntimeAdapter for RegressionReplays {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, ClassifiedError> {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        Ok(completed(0, "", "", cwd))
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
        opts: &SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        self.images.lock().unwrap().push(opts.image.clone());
        self.commands.lock().unwrap().push(cmd.to_vec());
        self.environments.lock().unwrap().push(limits.env.clone());
        Ok(completed(0, "", "", cwd))
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Ok(())
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Ok(String::new())
    }
}

/// A finished run with one crash input whose harness is the workspace's
/// active revision, smoke-qualified by that run when `qualified`, with
/// `workspace_binary` as the current build.
async fn regression_fixture(name: &str, qualified: bool, workspace_binary: &[u8]) -> TriageFixture {
    regression_fixture_for(
        name,
        EngineKind::LibFuzzer,
        "crash-1",
        qualified,
        workspace_binary,
    )
    .await
}

async fn regression_fixture_for(
    name: &str,
    engine: EngineKind,
    crash_file: &str,
    qualified: bool,
    workspace_binary: &[u8],
) -> TriageFixture {
    let fixture = triage_fixture_with(
        &format!("{name}-{}", Uuid::new_v4()),
        engine,
        &[crash_file.to_owned()],
        Some((FIXTURE_HARNESS_SOURCE, FIXTURE_HARNESS_SOURCE)),
    )
    .await;
    let run = fixture
        .store
        .get_run(fixture.run_id)
        .await
        .unwrap()
        .unwrap();
    let harness_id = run.config.as_ref().unwrap().harness_id;
    if qualified {
        let mut harness = fixture
            .store
            .get_harness(harness_id)
            .await
            .unwrap()
            .unwrap();
        harness.smoke_run = Some(hf_core::harness::SmokeRunSummary {
            duration_secs: 1,
            execs_per_sec: 1.0,
            crashes: 0,
            passed: true,
            source_sha256: run.harness_rev.clone(),
            binary_sha256: run.binary_rev.clone(),
            run_id: Some(run.id),
        });
        fixture.store.upsert_harness(&harness).await.unwrap();
        fixture
            .store
            .set_run_harness_source(run.id, FIXTURE_HARNESS_SOURCE)
            .await
            .unwrap();
    }
    let workspace = hf_service::workspace_dir(&fixture.project, &fixture.symbol);
    std::fs::write(workspace.join("harness.active"), harness_id.to_string()).unwrap();
    std::fs::write(workspace.join("fuzz_parse_input"), workspace_binary).unwrap();
    fixture
}

async fn regress(
    fixture: &TriageFixture,
    runtime: &Arc<RegressionReplays>,
) -> Result<Vec<hf_service::RegressionResult>, ClassifiedError> {
    ServiceContainer::new(Arc::clone(runtime) as Arc<dyn RuntimeAdapter>, None)
        .with_store(Arc::clone(&fixture.store))
        .verify_regressions(&fixture.project, &fixture.symbol)
        .await
}

#[tokio::test]
async fn a_regression_replay_runs_the_smoke_qualified_build_on_the_resolved_image() {
    let fixture = regression_fixture("regress-qualified", true, RUN_BINARY).await;
    let runtime = Arc::new(RegressionReplays::default());

    let results = regress(&fixture, &runtime).await.unwrap();

    assert_eq!(results.len(), 1);
    assert!(results[0].verified, "{}", results[0].summary);
    let pinned = hf_test_utils::immutable_test_image().unwrap();
    assert_eq!(
        *runtime.images.lock().unwrap(),
        [Some(pinned.reference().to_owned())]
    );
}

#[tokio::test]
async fn a_regression_replay_refuses_a_build_other_than_the_qualified_one() {
    // The workspace binary was rebuilt after the human approved the smoke run
    // of this revision: it is not the build anyone reviewed.
    let fixture = regression_fixture("regress-rebuilt", true, b"a later, unreviewed build").await;
    let runtime = Arc::new(RegressionReplays::default());

    let error = regress(&fixture, &runtime).await.unwrap_err();

    assert!(error.to_string().contains("smoke qualification"), "{error}");
    assert!(
        runtime.images.lock().unwrap().is_empty(),
        "nothing replayed"
    );
}

#[tokio::test]
async fn a_regression_replay_refuses_an_active_revision_never_smoke_qualified() {
    let fixture = regression_fixture("regress-unqualified", false, RUN_BINARY).await;
    let runtime = Arc::new(RegressionReplays::default());

    let error = regress(&fixture, &runtime).await.unwrap_err();

    assert!(error.to_string().contains("smoke qualification"), "{error}");
    assert!(
        runtime.images.lock().unwrap().is_empty(),
        "nothing replayed"
    );
}

#[tokio::test]
async fn a_regression_replay_refuses_a_recorded_target_whose_active_marker_is_gone() {
    // Every build in the sandbox can write the workspace, the marker included:
    // a build that removed it must not get its binary replayed unchecked.
    let fixture = regression_fixture("regress-no-marker", true, RUN_BINARY).await;
    let workspace = hf_service::workspace_dir(&fixture.project, &fixture.symbol);
    std::fs::remove_file(workspace.join("harness.active")).unwrap();
    let runtime = Arc::new(RegressionReplays::default());

    let error = regress(&fixture, &runtime).await.unwrap_err();

    assert!(error.to_string().contains("active harness"), "{error}");
    assert!(
        runtime.images.lock().unwrap().is_empty(),
        "nothing replayed"
    );
}

/// A target named by its file-qualified selector has its workspace under
/// that name. The check for a recorded revision compared the selector with
/// the bare symbol, found none, and took the target for one from before
/// revisions were recorded: without the marker its binary was replayed
/// unchecked.
#[tokio::test]
async fn a_regression_replay_refuses_a_file_qualified_target_whose_active_marker_is_gone() {
    let fixture = regression_fixture("regress-qualified-no-marker", true, RUN_BINARY).await;
    let selector = format!("parse.c::{}", fixture.symbol);
    let plain = hf_service::workspace_dir(&fixture.project, &fixture.symbol);
    let qualified = hf_service::workspace_dir(&fixture.project, &selector);
    assert_ne!(plain, qualified);
    std::fs::rename(&plain, &qualified).unwrap();
    std::fs::remove_file(qualified.join("harness.active")).unwrap();
    let runtime = Arc::new(RegressionReplays::default());
    let container = ServiceContainer::new(Arc::clone(&runtime) as Arc<dyn RuntimeAdapter>, None)
        .with_store(Arc::clone(&fixture.store));
    // The build of a qualified target has a name of its own, which the
    // service says when it is missing.
    let missing = container
        .verify_regressions(&fixture.project, &selector)
        .await
        .expect_err("the build is under the bare symbol's name")
        .to_string();
    let binary = missing.split('\'').nth(1).expect("the build's name");
    std::fs::write(qualified.join(binary), RUN_BINARY).unwrap();

    let error = container
        .verify_regressions(&fixture.project, &selector)
        .await
        .expect_err("a recorded target without its marker is refused");

    assert!(error.to_string().contains("active harness"), "{error}");
    assert!(
        runtime.images.lock().unwrap().is_empty(),
        "nothing replayed"
    );
}

#[tokio::test]
async fn a_stored_crash_whose_input_is_gone_is_reported_as_not_checked() {
    // "0 still crashing" must not be what a check that replayed nothing says.
    let fixture = regression_fixture("regress-missing-input", true, RUN_BINARY).await;
    let target_id = fixture
        .store
        .list_all_targets()
        .await
        .unwrap()
        .into_iter()
        .find(|target| target.symbol == fixture.symbol)
        .unwrap()
        .id;
    let crash = hf_core::crash::Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: fixture.run_id,
        target_id,
        input_path: fixture.project.join("deleted-crash-input"),
        stack_signature: "sig".to_owned(),
        kind: CrashKind::Asan,
        summary: "overflow".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: hf_core::crash::CrashOrigin::Target,
    };
    fixture.store.upsert_crash(&crash).await.unwrap();
    let runtime = Arc::new(RegressionReplays::default());

    let results = regress(&fixture, &runtime).await.unwrap();

    assert_eq!(results.len(), 1, "the unchecked crash is in the result");
    assert_eq!(results[0].crash_id, crash.id.to_string());
    assert!(!results[0].verified);
    assert!(!results[0].still_crashes);
    assert!(
        results[0].summary.contains("not checked"),
        "{}",
        results[0].summary
    );
    assert!(runtime.images.lock().unwrap().is_empty());
}

/// Make the active harness revision of `fixture` a later one built under
/// `engine` and smoke-qualified by a run of its own, as after a harness was
/// drafted, compiled and qualified for another engine than the one the
/// campaign with the findings fuzzed with. The qualification run is the
/// newest run of the target and saved no crash.
async fn rebuild_active_harness_under(fixture: &TriageFixture, engine: EngineKind) {
    let campaign = fixture
        .store
        .get_run(fixture.run_id)
        .await
        .unwrap()
        .unwrap();
    let mut harness = fixture
        .store
        .get_harness(campaign.config.as_ref().unwrap().harness_id)
        .await
        .unwrap()
        .unwrap();
    // The engine of a revision does not change: this is a later revision.
    harness.id = Uuid::new_v4();
    harness.engine = engine;
    let mut config = campaign.config.clone().unwrap();
    config.harness_id = harness.id;
    config.engine = engine;
    let mut smoke = hf_storage::RunRecord::new(
        fixture.project.to_string_lossy(),
        engine,
        Some(config),
        Utc::now() + chrono::Duration::seconds(5),
    );
    smoke.kind = hf_storage::RunKind::Smoke;
    smoke.status = hf_storage::RunStatus::Done;
    smoke.ended_at = Some(smoke.started_at);
    smoke.evidence_dir = Some(format!("runs/{}/out", smoke.id));
    smoke.harness_rev.clone_from(&campaign.harness_rev);
    smoke.binary_rev.clone_from(&campaign.binary_rev);
    harness.smoke_run = Some(hf_core::harness::SmokeRunSummary {
        duration_secs: 1,
        execs_per_sec: 1.0,
        crashes: 0,
        passed: true,
        source_sha256: smoke.harness_rev.clone(),
        binary_sha256: smoke.binary_rev.clone(),
        run_id: Some(smoke.id),
    });
    fixture.store.upsert_harness(&harness).await.unwrap();
    fixture.store.insert_run(&smoke).await.unwrap();
    fixture
        .store
        .set_run_harness_source(smoke.id, FIXTURE_HARNESS_SOURCE)
        .await
        .unwrap();
    let workspace = hf_service::workspace_dir(&fixture.project, &fixture.symbol);
    let smoke_root = workspace.join("runs").join(smoke.id.to_string());
    std::fs::create_dir_all(smoke_root.join("out")).unwrap();
    std::fs::create_dir_all(smoke_root.join("input")).unwrap();
    std::fs::write(smoke_root.join("input/harness"), RUN_BINARY).unwrap();
    std::fs::write(
        smoke_root.join("input/harness.source"),
        FIXTURE_HARNESS_SOURCE,
    )
    .unwrap();
    std::fs::write(workspace.join("harness.active"), harness.id.to_string()).unwrap();
}

/// A regression check replays the current build, so the engine that build
/// was made under says how it is started. The check took the engine of the
/// latest run: a build under AFL++ was given the libFuzzer flag of the run's
/// out-of-memory finding, which the AFL++ driver reads as an input file.
#[tokio::test]
async fn a_regression_check_starts_the_current_build_as_its_own_engine_does() {
    let fixture = regression_fixture_for(
        "regress-rebuilt-afl",
        EngineKind::LibFuzzer,
        "oom-1a2b",
        true,
        RUN_BINARY,
    )
    .await;
    rebuild_active_harness_under(&fixture, EngineKind::AflPlusPlus).await;
    let runtime = Arc::new(RegressionReplays::default());

    let results = regress(&fixture, &runtime).await.unwrap();

    assert_eq!(results.len(), 1);
    let commands = runtime.commands.lock().unwrap();
    assert_eq!(commands.len(), 1, "{commands:?}");
    assert_eq!(commands[0].len(), 2, "binary and input: {commands:?}");
    assert!(commands[0][1].ends_with("/oom-1a2b"), "{commands:?}");
    // The libFuzzer run looked for leaks, so a leak is one of its findings
    // and the replay looks for it, whatever the build was made under.
    let environments = runtime.environments.lock().unwrap();
    assert!(
        !environments[0].contains_key("ASAN_OPTIONS"),
        "{environments:?}"
    );
}

/// The findings of a honggfuzz run are replayed through honggfuzz, which
/// only a binary built for it can be. A current build under libFuzzer is
/// started with the input as its argument.
#[tokio::test]
async fn a_regression_check_of_a_libfuzzer_build_does_not_go_through_honggfuzz() {
    let fixture = regression_fixture_for(
        "regress-rebuilt-libfuzzer",
        EngineKind::Honggfuzz,
        HONGGFUZZ_CRASH,
        true,
        RUN_BINARY,
    )
    .await;
    rebuild_active_harness_under(&fixture, EngineKind::LibFuzzer).await;
    let runtime = Arc::new(RegressionReplays::default());

    let results = regress(&fixture, &runtime).await.unwrap();

    assert_eq!(results.len(), 1);
    let commands = runtime.commands.lock().unwrap();
    assert!(
        commands
            .iter()
            .all(|command| !command[0].contains("honggfuzz")),
        "{commands:?}"
    );
    assert!(
        commands
            .iter()
            .any(|command| command.len() == 2 && command[1].ends_with(HONGGFUZZ_CRASH)),
        "{commands:?}"
    );
    // honggfuzz fuzzed without leak detection. A leak the run never looked
    // for would be reported for an input that no longer crashes, and read as
    // its crash.
    let environments = runtime.environments.lock().unwrap();
    assert!(
        environments.iter().all(|environment| {
            environment.get("ASAN_OPTIONS").map(String::as_str) == Some("detect_leaks=0")
        }),
        "{environments:?}"
    );
}

/// Record a smoke run of the fixture's harness that crashed and saved
/// `crash-of-the-draft`, newer than the campaign.
async fn insert_crashing_smoke(fixture: &TriageFixture) {
    let campaign = fixture
        .store
        .get_run(fixture.run_id)
        .await
        .unwrap()
        .unwrap();
    let mut smoke = hf_storage::RunRecord::new(
        fixture.project.to_string_lossy(),
        EngineKind::LibFuzzer,
        campaign.config.clone(),
        Utc::now() + chrono::Duration::seconds(2),
    );
    smoke.kind = hf_storage::RunKind::Smoke;
    smoke.status = hf_storage::RunStatus::Done;
    smoke.ended_at = Some(smoke.started_at);
    smoke.evidence_dir = Some(format!("runs/{}/out", smoke.id));
    fixture.store.insert_run(&smoke).await.unwrap();
    let out = hf_service::workspace_dir(&fixture.project, &fixture.symbol)
        .join("runs")
        .join(smoke.id.to_string())
        .join("out");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("crash-of-the-draft"), b"x").unwrap();
}

/// A draft whose smoke run crashed was never qualified, and what it saved is
/// a fault of that draft. With a later draft qualified, the check read that
/// smoke run as the newest run with a crash and left the campaign's crashes
/// unreplayed. A campaign's crashes come first; a smoke run's are replayed
/// only for a target no campaign found a crash in.
#[tokio::test]
async fn a_regression_check_prefers_the_crashes_of_a_campaign_to_those_of_a_smoke_run() {
    let fixture = regression_fixture("regress-crashing-smoke", true, RUN_BINARY).await;
    insert_crashing_smoke(&fixture).await;
    rebuild_active_harness_under(&fixture, EngineKind::LibFuzzer).await;
    let runtime = Arc::new(RegressionReplays::default());

    let results = regress(&fixture, &runtime).await.unwrap();

    assert_eq!(results.len(), 1, "{results:?}");
    assert!(results[0].input.ends_with("crash-1"), "{results:?}");
}

/// A target no campaign found a crash in still has the crash its smoke run
/// saved, and a check after the fix replays it.
#[tokio::test]
async fn a_regression_check_without_a_campaign_crash_replays_those_of_a_smoke_run() {
    let fixture = regression_fixture("regress-smoke-only", true, RUN_BINARY).await;
    let campaign_out = hf_service::workspace_dir(&fixture.project, &fixture.symbol)
        .join("runs")
        .join(fixture.run_id.to_string())
        .join("out");
    std::fs::remove_file(campaign_out.join("crash-1")).unwrap();
    insert_crashing_smoke(&fixture).await;
    rebuild_active_harness_under(&fixture, EngineKind::LibFuzzer).await;
    let runtime = Arc::new(RegressionReplays::default());

    let results = regress(&fixture, &runtime).await.unwrap();

    assert_eq!(results.len(), 1, "{results:?}");
    assert!(
        results[0].input.ends_with("crash-of-the-draft"),
        "{results:?}"
    );
}

/// A regression check replays the input a finding names, which for a
/// minimized finding is `<crash id>.min`. An out-of-memory finding shows only
/// under its allocation limit, so a check that went by the file name replayed
/// the minimized input without it and reported the unfixed finding as one
/// that no longer crashes.
#[tokio::test]
async fn a_regression_check_replays_a_minimized_out_of_memory_finding_under_its_limit() {
    let fixture = regression_fixture_for(
        "regress-oom",
        EngineKind::LibFuzzer,
        "oom-1a2b",
        true,
        RUN_BINARY,
    )
    .await;
    let target_id = fixture
        .store
        .list_all_targets()
        .await
        .unwrap()
        .into_iter()
        .find(|target| target.symbol == fixture.symbol)
        .unwrap()
        .id;
    let run_root = hf_service::workspace_dir(&fixture.project, &fixture.symbol)
        .join("runs")
        .join(fixture.run_id.to_string());
    let crash_id = Uuid::new_v4();
    let minimized = run_root
        .join("triage/minimized")
        .join(format!("{crash_id}.min"));
    std::fs::create_dir_all(minimized.parent().unwrap()).unwrap();
    std::fs::write(&minimized, b"O\x40\x06").unwrap();
    let reproduction = serde_json::from_value(serde_json::json!({
        "original_input": run_root.join("out/oom-1a2b"),
        "original_sha256": "",
        "candidate_input": minimized,
        "candidate_sha256": "",
        "binary_sha256": "",
        "image": "",
        "original": [],
        "candidate": [],
        "confirmed": true,
    }))
    .unwrap();
    let crash = hf_core::crash::Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: Some(reproduction),
        id: crash_id,
        run_id: fixture.run_id,
        target_id,
        input_path: minimized.clone(),
        stack_signature: "sig".to_owned(),
        kind: CrashKind::Other,
        summary: "libFuzzer: out-of-memory".to_owned(),
        minimized: true,
        bug_report: None,
        casr: None,
        origin: hf_core::crash::CrashOrigin::Target,
    };
    fixture.store.upsert_crash(&crash).await.unwrap();
    let runtime = Arc::new(RegressionReplays::default());

    let results = regress(&fixture, &runtime).await.unwrap();

    assert_eq!(results.len(), 1);
    assert!(results[0].verified, "{}", results[0].summary);
    {
        let commands = runtime.commands.lock().unwrap();
        let replay = commands
            .iter()
            .find(|command| {
                command.last().is_some_and(|input| {
                    Path::new(input).extension().is_some_and(|ext| ext == "min")
                })
            })
            .unwrap_or_else(|| panic!("the minimized input was replayed: {commands:?}"));
        // The limit of the run that saved it: three quarters of its 512 MiB.
        assert!(
            replay.contains(&"-malloc_limit_mb=384".to_owned()),
            "{replay:?}"
        );
    }

    // After a rebuild the newest run is the smoke qualification of the new
    // build, which stored no crash. The stored finding of the campaign is
    // still the one replayed, under the same id and the same limit.
    rebuild_active_harness_under(&fixture, EngineKind::LibFuzzer).await;
    let runtime = Arc::new(RegressionReplays::default());
    let results = regress(&fixture, &runtime).await.unwrap();
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(results[0].crash_id, crash_id.to_string());
    let commands = runtime.commands.lock().unwrap();
    assert_eq!(commands.len(), 1, "{commands:?}");
    assert!(
        commands[0].contains(&"-malloc_limit_mb=384".to_owned()),
        "{commands:?}"
    );
}
