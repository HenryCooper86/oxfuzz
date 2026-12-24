//! Tests for internal-team workbench service summaries.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use hf_core::crash::{CasrReport, Crash, CrashKind, CrashOrigin, CrashSeverity};
use hf_core::engine::{EngineKind, FuzzRunConfig};
use hf_core::harness::{BuildCommand, Harness, HarnessStatus, SmokeRunSummary};
use hf_core::target::{
    InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
};
use hf_service::{
    finding_proof_card, CasrExploitabilityDetermination, FindingEvidenceKind, FindingProofStatus,
    FixVerificationDetermination, ReachabilityDetermination, ReproductionDetermination,
    ServiceContainer,
};
use hf_storage::{RunRecord, RunStatus, Store};
use uuid::Uuid;

async fn test_container() -> (ServiceContainer, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        Store::connect(dir.path().join("workbench.db"))
            .await
            .unwrap(),
    );
    let container =
        ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None).with_store(store);
    (container, dir)
}

fn sample_target(project: &str) -> TargetCandidate {
    TargetCandidate {
        id: Uuid::new_v4(),
        project_root: PathBuf::from(project),
        language: TargetLanguage::C,
        symbol: "parse_packet".to_owned(),
        kind: TargetKind::Parser,
        location: SourceLocation {
            file: PathBuf::from("src/parser.c"),
            line: 42,
            col: 1,
            end_line: None,
            end_col: None,
        },
        signature: Some("int parse_packet(const uint8_t*, size_t)".to_owned()),
        input_surface: InputSurface::Bytes,
        complexity: 9,
        fit_score: 0.91,
        sanitizers: vec![Sanitizer::Address],
        rationale: "untrusted packet parser".to_owned(),
        reachable_functions: Vec::new(),
        accumulated_complexity: 0,
    }
}

fn sample_harness(target_id: Uuid) -> Harness {
    Harness {
        id: Uuid::new_v4(),
        target_id,
        engine: EngineKind::LibFuzzer,
        source: "int LLVMFuzzerTestOneInput(const unsigned char *data, size_t size) { return 0; }"
            .to_owned(),
        language: TargetLanguage::C,
        build_cmd: BuildCommand {
            compiler: "clang".to_owned(),
            args: vec!["-fsanitize=fuzzer,address".to_owned()],
            output: PathBuf::from("fuzz_parse_packet"),
            extra_flags: Vec::new(),
        },
        sanitizer: Sanitizer::Address,
        status: HarnessStatus::Compiled,
        smoke_run: None,
        custom_mutator: None,
        cmplog: None,
    }
}

fn sample_run(project: &str, harness_id: Uuid) -> RunRecord {
    let mut run = RunRecord::new(
        project,
        EngineKind::LibFuzzer,
        Some(FuzzRunConfig {
            harness_id,
            engine: EngineKind::LibFuzzer,
            duration: None,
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
    run.context_rev = Some("test-comparison-context".to_owned());
    run
}

#[tokio::test]
async fn run_owner_preserves_the_retained_workspace_selector() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let project = Path::new("/owner-project");
    let target = sample_target("/owner-project");
    let mut other = target.clone();
    other.id = Uuid::new_v4();
    other.location.file = PathBuf::from("src/other.c");
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_target(&other, Utc::now()).await.unwrap();
    let harness = sample_harness(target.id);
    store.upsert_harness(&harness).await.unwrap();

    for (retained_selector, expected_selector) in [
        (
            Some("src/parser.c::parse_packet"),
            "src/parser.c::parse_packet",
        ),
        (Some("parse_packet"), "parse_packet"),
        (None, "parse_packet"),
    ] {
        let mut run = sample_run("/owner-project", harness.id);
        run.config.as_mut().unwrap().seed_corpus = retained_selector
            .map(|selector| hf_service::workspace_dir(project, selector).join("corpus"));
        store.insert_run(&run).await.unwrap();

        let owner = container.run_owner(run.id).await.unwrap();
        assert_eq!(owner.target.as_deref(), Some(expected_selector));
        if retained_selector == Some("src/parser.c::parse_packet") {
            let dashboard = container
                .workbench_dashboard(Some(project), owner.target.as_deref())
                .await
                .unwrap();
            assert_eq!(dashboard.totals.targets, 1);
            assert_eq!(dashboard.top_targets[0].id, target.id.to_string());
        }
    }
}

#[tokio::test]
async fn dashboard_summarizes_targets_harnesses_runs_and_crashes() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    let run = sample_run("/proj", harness.id);
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: target.id,
        input_path: PathBuf::from("out/crash-1"),
        stack_signature: "sig".to_owned(),
        kind: CrashKind::Asan,
        summary: "heap-buffer-overflow".to_owned(),
        minimized: true,
        bug_report: None,
        casr: None,
        origin: hf_core::crash::CrashOrigin::Unknown,
    };

    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&crash).await.unwrap();

    let project = PathBuf::from("/proj");
    let dashboard = container
        .workbench_dashboard(Some(project.as_path()), Some("parse_packet"))
        .await
        .unwrap();

    assert_eq!(dashboard.totals.targets, 1);
    assert_eq!(dashboard.totals.harnesses, 1);
    assert_eq!(dashboard.totals.harnesses_needing_review, 1);
    assert_eq!(dashboard.totals.runs, 1);
    assert_eq!(dashboard.totals.crashes, 1);
    assert_eq!(dashboard.top_targets[0].symbol, "parse_packet");
    assert_eq!(dashboard.harness_reviews[0].next_action, "Run smoke fuzz");
    assert_eq!(dashboard.crash_reviews[0].kind, "Asan");
    let proof = &dashboard.crash_reviews[0].proof;
    assert_eq!(proof.schema_version, 1);
    assert_eq!(proof.fault_origin.determination, CrashOrigin::Unknown);
    assert_eq!(proof.fault_origin.status, FindingProofStatus::Unavailable);
    assert_eq!(
        proof.deterministic_reproduction.determination,
        ReproductionDetermination::NotVerified
    );
    assert_eq!(
        proof.deterministic_reproduction.status,
        FindingProofStatus::NotVerified
    );
    assert_eq!(
        proof.casr_exploitability.determination,
        CasrExploitabilityDetermination::Unavailable
    );
    assert_eq!(
        proof.casr_exploitability.status,
        FindingProofStatus::Unavailable
    );
    assert_eq!(
        proof.external_reachability.determination,
        ReachabilityDetermination::NotVerified
    );
    assert_eq!(
        proof.fix_verification.determination,
        FixVerificationDetermination::NotVerified
    );
}

#[tokio::test]
async fn the_agent_is_told_what_the_store_retains_for_a_project() {
    // The project folder holds source only. Asked what had been found, an
    // assistant limited to file tools answered that nothing had been run while
    // the Dashboard showed a triaged crash.
    use hf_agent::AgentBackend;

    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    let run = sample_run("/proj", harness.id);
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: target.id,
        input_path: PathBuf::from("out/crash-1"),
        stack_signature: "sig".to_owned(),
        kind: CrashKind::Asan,
        summary: "heap-buffer-overflow".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: hf_core::crash::CrashOrigin::Unknown,
    };
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&crash).await.unwrap();

    let status = container.project_status(Path::new("/proj")).await.unwrap();

    assert_eq!(status["totals"]["runs"], 1);
    assert_eq!(status["totals"]["crashes"], 1);
    assert_eq!(status["targets"][0]["symbol"], "parse_packet");
    assert_eq!(status["runs"][0]["run_id"], run.id.to_string());
    assert_eq!(status["findings"][0]["summary"], "heap-buffer-overflow");
    assert_eq!(status["findings"][0]["minimized"], false);
    assert!(
        status["harnesses"][0].get("source_preview").is_none(),
        "the status names harnesses without carrying their source"
    );

    // Another project's state is not this project's.
    let other = container
        .project_status(Path::new("/elsewhere"))
        .await
        .unwrap();
    assert_eq!(other["totals"]["crashes"], 0);
    assert!(other["findings"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn finding_proof_preserves_harness_origin_and_undefined_casr() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    let run = sample_run("/proj", harness.id);
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: target.id,
        input_path: PathBuf::from("out/crash-harness"),
        stack_signature: "harness-sig".to_owned(),
        kind: CrashKind::Asan,
        summary: "generated harness overflow".to_owned(),
        minimized: true,
        bug_report: None,
        casr: Some(CasrReport {
            severity: CrashSeverity::Undefined,
            severity_short: "unknown".to_owned(),
            crashline: "harness.c:12:4".to_owned(),
            stack: vec!["harness.c:12".to_owned()],
            cluster: Some(3),
        }),
        origin: CrashOrigin::Harness,
    };

    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&crash).await.unwrap();

    let project = PathBuf::from("/proj");
    let dashboard = container
        .workbench_dashboard(Some(project.as_path()), Some("parse_packet"))
        .await
        .unwrap();
    let proof = &dashboard.crash_reviews[0].proof;

    assert_eq!(proof.fault_origin.determination, CrashOrigin::Harness);
    assert_eq!(proof.fault_origin.status, FindingProofStatus::Supported);
    assert_eq!(
        proof.casr_exploitability.determination,
        CasrExploitabilityDetermination::Undefined
    );
    assert_eq!(
        proof.casr_exploitability.status,
        FindingProofStatus::Supported
    );
    assert!(proof
        .casr_exploitability
        .evidence
        .iter()
        .any(|reference| reference.kind == FindingEvidenceKind::CasrReport));
    assert_eq!(
        proof.deterministic_reproduction.determination,
        ReproductionDetermination::NotVerified,
        "a CASR result and minimized input do not prove repeated reproduction"
    );

    let json = serde_json::to_value(proof).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["fault_origin"]["determination"], "harness");
    assert_eq!(json["fault_origin"]["status"], "supported");
    assert_eq!(json["casr_exploitability"]["determination"], "undefined");
    assert_eq!(
        json["deterministic_reproduction"]["determination"],
        "not_verified"
    );
}

#[test]
fn finding_proof_maps_every_persisted_origin_and_casr_classification() {
    let mut crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: Uuid::new_v4(),
        target_id: Uuid::new_v4(),
        input_path: PathBuf::from("out/crash"),
        stack_signature: "signature".to_owned(),
        kind: CrashKind::Asan,
        summary: "summary".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: CrashOrigin::Unknown,
    };

    for origin in [
        CrashOrigin::Target,
        CrashOrigin::Harness,
        CrashOrigin::Runtime,
    ] {
        crash.origin = origin;
        let proof = finding_proof_card(&crash);
        assert_eq!(proof.fault_origin.determination, origin);
        assert_eq!(proof.fault_origin.status, FindingProofStatus::Supported);
    }

    let severities = [
        (
            CrashSeverity::Exploitable,
            CasrExploitabilityDetermination::Exploitable,
        ),
        (
            CrashSeverity::ProbablyExploitable,
            CasrExploitabilityDetermination::ProbablyExploitable,
        ),
        (
            CrashSeverity::NotExploitable,
            CasrExploitabilityDetermination::NotExploitable,
        ),
        (
            CrashSeverity::Undefined,
            CasrExploitabilityDetermination::Undefined,
        ),
    ];
    for (severity, expected) in severities {
        crash.casr = Some(CasrReport {
            severity,
            severity_short: String::new(),
            crashline: String::new(),
            stack: Vec::new(),
            cluster: None,
        });
        let proof = finding_proof_card(&crash);
        assert_eq!(proof.casr_exploitability.determination, expected);
        assert_eq!(
            proof.casr_exploitability.status,
            FindingProofStatus::Supported
        );
    }
}

#[tokio::test]
async fn dashboard_target_filter_scopes_runs_through_harness_config() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let first_target = sample_target("/proj");
    let mut second_target = sample_target("/proj");
    second_target.id = Uuid::new_v4();
    second_target.symbol = "parse_header".to_owned();

    let first_harness = sample_harness(first_target.id);
    let second_harness = sample_harness(second_target.id);
    let first_run = sample_run("/proj", first_harness.id);
    let second_run = sample_run("/proj", second_harness.id);

    store
        .upsert_target(&first_target, Utc::now())
        .await
        .unwrap();
    store
        .upsert_target(&second_target, Utc::now())
        .await
        .unwrap();
    store.upsert_harness(&first_harness).await.unwrap();
    store.upsert_harness(&second_harness).await.unwrap();
    store.insert_run(&first_run).await.unwrap();
    store.insert_run(&second_run).await.unwrap();

    let project = PathBuf::from("/proj");
    let dashboard = container
        .workbench_dashboard(Some(project.as_path()), Some("parse_packet"))
        .await
        .unwrap();

    assert_eq!(dashboard.totals.targets, 1);
    assert_eq!(dashboard.totals.runs, 1);
    assert_eq!(dashboard.recent_runs[0].id, first_run.id.to_string());
}

#[tokio::test]
async fn run_history_exposes_service_owned_comparison_groups() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let first_harness = sample_harness(target.id);
    let mut second_harness = sample_harness(target.id);
    second_harness.source = "second revision".to_owned();
    let mut first_run = sample_run("/proj", first_harness.id);
    first_run.status = RunStatus::Done;
    let mut second_run = sample_run("/proj", second_harness.id);
    second_run.status = RunStatus::Done;

    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&first_harness).await.unwrap();
    store.upsert_harness(&second_harness).await.unwrap();
    store.insert_run(&first_run).await.unwrap();
    store.insert_run(&second_run).await.unwrap();

    let history = container
        .run_history(Some(Path::new("/proj")))
        .await
        .unwrap();
    assert_eq!(history.len(), 2);
    assert!(history
        .iter()
        .all(|run| run.target.as_deref() == Some("parse_packet")));
    assert!(history.iter().all(|run| run.comparison_key.is_some()));
    assert!(history.iter().all(|run| run.kind == "Campaign"));
    assert_eq!(history[0].comparison_key, history[1].comparison_key);
}

/// The history fallback (runs recorded before deterministic crash counts)
/// must count the deduped view, matching the report/SARIF surfaces for the
/// same rows.
#[tokio::test]
async fn dashboard_does_not_call_a_superseded_approval_ready_to_run() {
    // A target approved under libFuzzer and then honggfuzz keeps two Promoted
    // records, but its workspace holds only the later harness. The Dashboard
    // listed both as "Ready for scheduled runs".
    common::install_managed_workspace("oxfuzz_workbench_it");
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj-superseded");
    let mut superseded = sample_harness(target.id);
    superseded.status = HarnessStatus::Promoted;
    let mut active = sample_harness(target.id);
    active.engine = EngineKind::Honggfuzz;
    active.status = HarnessStatus::Promoted;
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&superseded).await.unwrap();
    store.upsert_harness(&active).await.unwrap();
    let workspace = hf_service::workspace_dir(Path::new("/proj-superseded"), &target.symbol);
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("harness.active"), active.id.to_string()).unwrap();

    let dashboard = container
        .workbench_dashboard(Some(Path::new("/proj-superseded")), None)
        .await
        .unwrap();

    let action = |id: Uuid| {
        dashboard
            .harness_reviews
            .iter()
            .find(|item| item.harness_id == id.to_string())
            .unwrap()
            .next_action
            .clone()
    };
    assert_eq!(action(active.id), "Ready for scheduled runs");
    assert_eq!(action(superseded.id), "Superseded by a later approval");
}

#[tokio::test]
async fn dashboard_names_an_approval_with_known_findings() {
    // A harness whose smoke test crashed can be approved only through the
    // explicit known-findings approval. It then read "Ready for scheduled
    // runs" beside "smoke not passed, 1 crash", which the assistant reported
    // to the operator as a contradiction to repair.
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj-known-findings");
    let mut harness = sample_harness(target.id);
    harness.status = HarnessStatus::Promoted;
    harness.smoke_run = Some(hf_core::harness::SmokeRunSummary {
        duration_secs: 1,
        execs_per_sec: 0.0,
        crashes: 2,
        passed: false,
        source_sha256: None,
        binary_sha256: None,
        run_id: None,
    });
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();

    let dashboard = container
        .workbench_dashboard(Some(Path::new("/proj-known-findings")), None)
        .await
        .unwrap();

    let item = &dashboard.harness_reviews[0];
    assert!(!item.needs_review);
    assert_eq!(
        item.next_action,
        "Approved with known findings; triage the 2 smoke crashes"
    );
}

#[tokio::test]
async fn dashboard_asks_to_scan_only_what_a_scan_covers() {
    // A scan classifies each target's newest run. An older run's artifacts
    // (a smoke test's four crashes, superseded by a campaign) were counted
    // too, so "Scan 4 retained crash artifacts" stayed after every scan.
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj-superseded");
    let harness = sample_harness(target.id);
    let mut smoke = RunRecord::new(
        "/proj-superseded",
        EngineKind::LibFuzzer,
        sample_run("/proj-superseded", harness.id).config,
        Utc::now() - chrono::Duration::minutes(10),
    );
    smoke.status = RunStatus::Done;
    smoke.crash_count = Some(4);
    let mut campaign = sample_run("/proj-superseded", harness.id);
    campaign.status = RunStatus::Done;
    campaign.crash_count = Some(8);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&smoke).await.unwrap();
    store.insert_run(&campaign).await.unwrap();

    let before = container
        .workbench_dashboard(Some(Path::new("/proj-superseded")), None)
        .await
        .unwrap();
    assert_eq!(before.totals.crashes_unscanned, 8, "the newest run only");

    // The scan of the newest run stored its finding.
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: campaign.id,
        target_id: target.id,
        input_path: PathBuf::from("out/crash-1"),
        stack_signature: "sig".to_owned(),
        kind: CrashKind::Asan,
        summary: "heap-buffer-overflow".to_owned(),
        minimized: true,
        bug_report: None,
        casr: None,
        origin: hf_core::crash::CrashOrigin::Unknown,
    };
    store.upsert_crash(&crash).await.unwrap();
    let after = container
        .workbench_dashboard(Some(Path::new("/proj-superseded")), None)
        .await
        .unwrap();
    assert_eq!(after.totals.crashes_unscanned, 0);
    assert!(!after
        .next_action_items
        .iter()
        .any(|item| item.code == "scan_crashes"));
}

#[tokio::test]
async fn dashboard_still_asks_to_scan_a_campaign_after_a_clean_rebuild() {
    // A rebuild ends with a smoke qualification, which is then the newest
    // run of the target and kept no crash. A scan, a report and an export
    // all read the campaign before it; the Dashboard read the smoke run and
    // stopped asking for the scan of crashes nobody had classified.
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj-rebuilt");
    let harness = sample_harness(target.id);
    let mut campaign = RunRecord::new(
        "/proj-rebuilt",
        EngineKind::LibFuzzer,
        sample_run("/proj-rebuilt", harness.id).config,
        Utc::now() - chrono::Duration::minutes(10),
    );
    campaign.status = RunStatus::Done;
    campaign.crash_count = Some(5);
    let mut smoke = sample_run("/proj-rebuilt", harness.id);
    smoke.kind = hf_storage::RunKind::Smoke;
    smoke.status = RunStatus::Done;
    smoke.crash_count = Some(0);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&campaign).await.unwrap();
    store.insert_run(&smoke).await.unwrap();

    let dashboard = container
        .workbench_dashboard(Some(Path::new("/proj-rebuilt")), None)
        .await
        .unwrap();

    assert_eq!(dashboard.totals.crashes_unscanned, 5);
    assert!(dashboard
        .next_action_items
        .iter()
        .any(|item| item.code == "scan_crashes"));
}

#[tokio::test]
async fn dashboard_counts_a_runs_crashes_before_they_are_triaged() {
    // Run History reported one crash for a finished run while the Dashboard's
    // Recent Runs said zero for the same run, because the Dashboard counted
    // only triaged crash rows. Both read the run's recorded count first.
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj-untriaged");
    let harness = sample_harness(target.id);
    let mut run = sample_run("/proj-untriaged", harness.id);
    run.status = RunStatus::Done;
    run.crash_count = Some(3);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();

    let dashboard = container
        .workbench_dashboard(Some(Path::new("/proj-untriaged")), None)
        .await
        .unwrap();
    let history = container
        .run_history(Some(Path::new("/proj-untriaged")))
        .await
        .unwrap();

    assert_eq!(history[0].crashes, 3);
    assert_eq!(dashboard.recent_runs[0].crash_count, 3);
    // Nothing is triaged yet, so the Dashboard said "No urgent work queued"
    // straight after a run that found crashes.
    assert_eq!(dashboard.totals.crashes_unscanned, 3);
    assert!(dashboard
        .next_actions
        .contains(&"Scan 3 retained crash artifacts in Triage.".to_owned()));
    assert!(dashboard
        .next_action_items
        .iter()
        .any(|item| item.code == "scan_crashes" && item.count == 3));
}

#[tokio::test]
async fn dashboard_does_not_ask_for_review_of_a_replaced_build() {
    // A first attempt is compiled, then a second is compiled and approved.
    // The workspace holds one binary, the later one, so the first can no
    // longer be smoke-tested or approved. The Dashboard still counted it as
    // awaiting human approval and reported the project as "review required".
    common::install_managed_workspace("oxfuzz_workbench_replaced_it");
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj-replaced");
    let mut replaced = sample_harness(target.id);
    replaced.status = HarnessStatus::Compiled;
    let mut active = sample_harness(target.id);
    active.source = "second revision".to_owned();
    active.status = HarnessStatus::Promoted;
    let mut draft = sample_harness(target.id);
    draft.source = "third revision, not built yet".to_owned();
    draft.status = HarnessStatus::Draft;
    store.upsert_target(&target, Utc::now()).await.unwrap();
    for harness in [&replaced, &active, &draft] {
        store.upsert_harness(harness).await.unwrap();
    }
    let workspace = hf_service::workspace_dir(Path::new("/proj-replaced"), &target.symbol);
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("harness.active"), active.id.to_string()).unwrap();

    let dashboard = container
        .workbench_dashboard(Some(Path::new("/proj-replaced")), None)
        .await
        .unwrap();

    let item = |id: Uuid| {
        dashboard
            .harness_reviews
            .iter()
            .find(|item| item.harness_id == id.to_string())
            .unwrap()
    };
    assert!(!item(replaced.id).needs_review);
    assert_eq!(item(replaced.id).next_action, "Replaced by a later build");
    // A draft has no binary yet, so the active binary says nothing about it.
    assert!(item(draft.id).needs_review);
    assert_eq!(dashboard.totals.harnesses_needing_review, 1);
}

#[tokio::test]
async fn run_history_leaves_an_unmeasured_rate_unknown() {
    // A libFuzzer run that crashes inside its first second never reports a
    // rate; the stored 0 was shown as zero executions per second.
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj-rate");
    let harness = sample_harness(target.id);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    let mut unmeasured = sample_run("/proj-rate", harness.id);
    unmeasured.status = RunStatus::Done;
    unmeasured.execs = Some(0.0);
    let mut measured = sample_run("/proj-rate", harness.id);
    measured.status = RunStatus::Done;
    measured.execs = Some(1200.0);
    store.insert_run(&unmeasured).await.unwrap();
    store.insert_run(&measured).await.unwrap();

    let history = container
        .run_history(Some(Path::new("/proj-rate")))
        .await
        .unwrap();
    let rate = |id: Uuid| {
        history
            .iter()
            .find(|item| item.id == id.to_string())
            .unwrap()
            .execs
    };
    assert_eq!(rate(unmeasured.id), None);
    assert_eq!(rate(measured.id), Some(1200.0));
}

#[tokio::test]
async fn run_history_marks_a_libfuzzer_run_that_stopped_at_its_first_crash() {
    // The Run view replaces its live summary with the history row, so a flag
    // carried only by the live summary disappeared a moment after the run.
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();

    let started = Utc::now() - chrono::Duration::minutes(10);
    let mut stopped = sample_run("/proj", harness.id);
    stopped.config.as_mut().unwrap().duration = Some(std::time::Duration::from_secs(60));
    stopped.started_at = started;
    stopped.ended_at = Some(started + chrono::Duration::milliseconds(700));
    stopped.status = RunStatus::Done;
    stopped.crash_count = Some(1);

    let mut full = sample_run("/proj", harness.id);
    full.config.as_mut().unwrap().duration = Some(std::time::Duration::from_secs(60));
    full.started_at = started + chrono::Duration::minutes(2);
    full.ended_at = Some(full.started_at + chrono::Duration::seconds(60));
    full.status = RunStatus::Done;
    full.crash_count = Some(1);

    store.insert_run(&stopped).await.unwrap();
    store.insert_run(&full).await.unwrap();

    let history = container
        .run_history(Some(Path::new("/proj")))
        .await
        .unwrap();
    let flag = |id: Uuid| {
        history
            .iter()
            .find(|item| item.id == id.to_string())
            .unwrap()
            .stopped_at_first_crash
    };
    assert!(
        flag(stopped.id),
        "a sub-second crash exit left budget unused"
    );
    assert!(
        !flag(full.id),
        "a run that used its budget is an ordinary run"
    );
}

#[tokio::test]
async fn run_history_counts_deduped_crashes_for_legacy_runs() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    let run = sample_run("/proj", harness.id);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();
    for input in ["crash-1", "crash-2"] {
        let crash = Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: Uuid::new_v4(),
            run_id: run.id,
            target_id: target.id,
            input_path: PathBuf::from(format!("out/{input}")),
            stack_signature: "shared-signature".to_owned(),
            kind: CrashKind::Asan,
            summary: "heap-buffer-overflow".to_owned(),
            minimized: false,
            bug_report: None,
            casr: None,
            origin: hf_core::crash::CrashOrigin::Unknown,
        };
        store.upsert_crash(&crash).await.unwrap();
    }

    let history = container
        .run_history(Some(Path::new("/proj")))
        .await
        .unwrap();
    let item = history
        .iter()
        .find(|item| item.id == run.id.to_string())
        .expect("the seeded run is in the history");

    assert_eq!(
        item.crashes, 1,
        "two raw rows sharing a stack signature are one finding"
    );
}

/// The fallback dedups a legacy run's own rows, never one run against
/// another: two runs that hit the same signature each keep their one
/// finding, exactly like the per-run triage surfaces report.
#[tokio::test]
async fn run_history_dedups_legacy_crashes_within_each_run_not_across_runs() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    let first_run = sample_run("/proj", harness.id);
    let second_run = sample_run("/proj", harness.id);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&first_run).await.unwrap();
    store.insert_run(&second_run).await.unwrap();
    for (run, input) in [(&first_run, "crash-a"), (&second_run, "crash-b")] {
        let crash = Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: Uuid::new_v4(),
            run_id: run.id,
            target_id: target.id,
            input_path: PathBuf::from(format!("out/{input}")),
            stack_signature: "shared-signature".to_owned(),
            kind: CrashKind::Asan,
            summary: "heap-buffer-overflow".to_owned(),
            minimized: false,
            bug_report: None,
            casr: None,
            origin: hf_core::crash::CrashOrigin::Unknown,
        };
        store.upsert_crash(&crash).await.unwrap();
    }

    let history = container
        .run_history(Some(Path::new("/proj")))
        .await
        .unwrap();
    for run in [&first_run, &second_run] {
        let item = history
            .iter()
            .find(|item| item.id == run.id.to_string())
            .unwrap_or_else(|| panic!("run {} is in the history", run.id));
        assert_eq!(
            item.crashes, 1,
            "each legacy run keeps its own representative of the shared signature"
        );
    }
}

#[tokio::test]
async fn dashboard_project_filter_does_not_leak_other_project_reviews() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/other");
    let run = RunRecord::new("/other", EngineKind::LibFuzzer, None, Utc::now());
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: target.id,
        input_path: PathBuf::from("out/crash-other"),
        stack_signature: "other".to_owned(),
        kind: CrashKind::Asan,
        summary: "other project crash".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: hf_core::crash::CrashOrigin::Unknown,
    };

    store.upsert_target(&target, Utc::now()).await.unwrap();
    store
        .upsert_harness(&sample_harness(target.id))
        .await
        .unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&crash).await.unwrap();

    let project = PathBuf::from("/proj");
    let dashboard = container
        .workbench_dashboard(Some(project.as_path()), None)
        .await
        .unwrap();

    assert_eq!(dashboard.totals.targets, 0);
    assert_eq!(dashboard.totals.harnesses, 0);
    assert_eq!(dashboard.totals.crashes, 0);
    assert!(dashboard.harness_reviews.is_empty());
    assert!(dashboard.crash_reviews.is_empty());
}

#[tokio::test]
async fn dashboard_readiness_tracks_operational_state() {
    let (container, _dir) = test_container().await;
    let project = PathBuf::from("/proj");

    let empty = container
        .workbench_dashboard(Some(project.as_path()), None)
        .await
        .unwrap();

    assert_eq!(empty.readiness.state, "setup_required");
    assert!(empty.readiness.score < 50);
    assert!(empty
        .readiness
        .blockers
        .iter()
        .any(|blocker| blocker.contains("targets")));

    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let mut harness = sample_harness(target.id);
    harness.status = HarnessStatus::Promoted;
    harness.smoke_run = Some(SmokeRunSummary {
        duration_secs: 60,
        execs_per_sec: 1_250.0,
        crashes: 0,
        passed: true,
        source_sha256: None,
        binary_sha256: None,
        run_id: None,
    });
    let mut run = sample_run("/proj", harness.id);
    run.status = RunStatus::Done;
    run.ended_at = Some(Utc::now());

    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();

    let ready = container
        .workbench_dashboard(Some(project.as_path()), None)
        .await
        .unwrap();

    assert_eq!(ready.readiness.state, "ready");
    assert!(ready.readiness.score >= 80);
    assert!(ready.readiness.blockers.is_empty());
}

#[tokio::test]
async fn issue_export_returns_reviewable_payload() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let run = RunRecord::new("/proj", EngineKind::LibFuzzer, None, Utc::now());
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: target.id,
        input_path: PathBuf::from("out/crash-2"),
        stack_signature: "stack".to_owned(),
        kind: CrashKind::Segv,
        summary: "segmentation fault".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: hf_core::crash::CrashOrigin::Unknown,
    };

    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&crash).await.unwrap();

    let project = PathBuf::from("/proj");
    let export = container
        .issue_export(project.as_path(), &crash.id.to_string())
        .await
        .unwrap();

    assert!(export.title.contains("parse_packet"));
    assert!(export.description.contains("segmentation fault"));
    assert!(export.labels.contains(&"oxfuzz".to_owned()));
    // The payload is provider-tagged (the provider-specific URL building is
    // unit-tested hermetically in issue_tracker.rs).
    assert!(
        export.provider == "gitlab" || export.provider == "github",
        "unexpected provider: {}",
        export.provider
    );
}

async fn stored_crash_with_origin(
    container: &ServiceContainer,
    origin: hf_core::crash::CrashOrigin,
) -> Crash {
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let run = RunRecord::new("/proj", EngineKind::LibFuzzer, None, Utc::now());
    let crash = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: target.id,
        input_path: PathBuf::from("out/crash-3"),
        stack_signature: "stack".to_owned(),
        kind: CrashKind::Segv,
        summary: "segmentation fault".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin,
    };
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&crash).await.unwrap();
    crash
}

#[tokio::test]
async fn issue_filing_and_drafting_refuse_a_defect_of_the_generated_harness() {
    let (container, _dir) = test_container().await;
    let crash = stored_crash_with_origin(&container, hf_core::crash::CrashOrigin::Harness).await;
    let id = crash.id.to_string();

    // No tracker is configured here, so a Validation error naming the crash
    // can only come from the refusal, before any configuration or HTTP use.
    for error in [
        container
            .file_issue(Path::new("/proj"), &id)
            .await
            .unwrap_err(),
        container
            .issue_export(Path::new("/proj"), &id)
            .await
            .unwrap_err(),
    ] {
        assert!(
            matches!(&error, hf_core::error::ClassifiedError::Validation(m) if m.contains("generated harness")),
            "{error}"
        );
    }
}

#[tokio::test]
async fn issue_reproduce_line_names_the_engine_and_only_selects_the_latest_run() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();

    let mut ids = Vec::new();
    for age_minutes in [10, 0] {
        let mut run = sample_run("/proj", harness.id);
        run.started_at = Utc::now() - chrono::Duration::minutes(age_minutes);
        run.status = RunStatus::Done;
        store.insert_run(&run).await.unwrap();
        let mut crash = stored_crash_shell(&target, run.id);
        crash.origin = CrashOrigin::Target;
        store.upsert_crash(&crash).await.unwrap();
        ids.push(crash.id);
    }
    let [older, latest] = [ids[0], ids[1]];

    let draft = |id: Uuid| {
        let container = &container;
        async move {
            container
                .issue_export(Path::new("/proj"), &id.to_string())
                .await
                .unwrap()
                .description
        }
    };
    let body = draft(latest).await;
    assert!(
        body.contains(&format!(
            "`oxfuzz repro <project> --target parse_packet --engine libfuzzer --lang c --crash {latest}`"
        )),
        "{body}"
    );
    // The command reads only the latest run, so it would fail for this one.
    assert!(!draft(older).await.contains("oxfuzz repro"));
}

fn stored_crash_shell(target: &TargetCandidate, run_id: Uuid) -> Crash {
    Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id,
        target_id: target.id,
        input_path: PathBuf::from("out/crash-4"),
        stack_signature: Uuid::new_v4().to_string(),
        kind: CrashKind::Segv,
        summary: "segmentation fault".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: CrashOrigin::Unknown,
    }
}

fn isolate_workspace() {
    common::install_managed_workspace("oxfuzz_workbench_it");
}

#[tokio::test]
async fn delete_project_removes_db_records_and_workspace_and_isolates_others() {
    isolate_workspace();
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();

    // Seed two projects in the store, each with a target + harness + run.
    for root in ["/gone", "/kept"] {
        let mut target = sample_target(root);
        target.id = Uuid::new_v4();
        target.project_root = PathBuf::from(root);
        let harness = sample_harness(target.id);
        let run = sample_run(root, harness.id);
        store.upsert_target(&target, Utc::now()).await.unwrap();
        store.upsert_harness(&harness).await.unwrap();
        store.insert_run(&run).await.unwrap();
    }

    // Give each project an on-disk workspace directory.
    let gone_dir = hf_service::project_workspace_dir(Path::new("/gone"));
    let kept_dir = hf_service::project_workspace_dir(Path::new("/kept"));
    std::fs::create_dir_all(&gone_dir).unwrap();
    std::fs::create_dir_all(&kept_dir).unwrap();
    std::fs::write(gone_dir.join("marker"), b"x").unwrap();

    container.delete_project(Path::new("/gone")).await.unwrap();

    // DB rows for the deleted project are gone; the kept project is intact.
    assert!(store.list_targets("/gone").await.unwrap().is_empty());
    assert!(store.list_runs(Some("/gone")).await.unwrap().is_empty());
    assert_eq!(store.list_targets("/kept").await.unwrap().len(), 1);
    // No orphaned harnesses linger (only the kept project's harness remains).
    assert_eq!(store.list_all_harnesses().await.unwrap().len(), 1);

    // On-disk workspace for the deleted project is removed; the other survives.
    assert!(!gone_dir.exists());
    assert!(kept_dir.exists());
}

#[tokio::test]
async fn dashboard_without_active_project_is_empty_not_global_aggregate() {
    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();

    // Persist work under a real project.
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();

    // With no project selected the workbench shows nothing (not a whole-DB roll-up).
    let dashboard = container.workbench_dashboard(None, None).await.unwrap();
    assert_eq!(dashboard.totals.targets, 0);
    assert_eq!(dashboard.totals.harnesses, 0);
    assert!(dashboard.top_targets.is_empty());
    assert!(dashboard.harness_reviews.is_empty());
    assert!(dashboard.active_project.is_none());

    // Selecting the project surfaces its data.
    let scoped = container
        .workbench_dashboard(Some(Path::new("/proj")), None)
        .await
        .unwrap();
    assert_eq!(scoped.totals.targets, 1);
    assert_eq!(scoped.totals.harnesses, 1);
}

/// The dashboard's crash queue is the triage queue: the crash a person should
/// open first is first, and each entry carries what to do and what may be
/// claimed. Ordering here rather than in a parallel view keeps one meaning in
/// one home (Engineering Protocol 2.18).
#[cfg(feature = "triage-disposition")]
#[tokio::test]
async fn the_crash_queue_is_ordered_by_disposition_and_carries_one_next_action() {
    use hf_service::{ClaimCeiling, Disposition, DispositionAction};

    let (container, _dir) = test_container().await;
    let store = container.store().unwrap().clone();
    let target = sample_target("/proj");
    store.upsert_target(&target, Utc::now()).await.unwrap();

    let harness = sample_harness(target.id);
    store.upsert_harness(&harness).await.unwrap();
    let run = sample_run("/proj", harness.id);
    store.insert_run(&run).await.unwrap();

    // A harness defect, an unminimized target fault, and a minimized one.
    let mut expected = Vec::new();
    for (origin, minimized, disposition) in [
        (CrashOrigin::Harness, true, Disposition::HarnessDefect),
        (CrashOrigin::Target, false, Disposition::MinimizationPending),
        (CrashOrigin::Target, true, Disposition::ReachabilityUnproven),
    ] {
        let crash = Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: Uuid::new_v4(),
            run_id: run.id,
            target_id: target.id,
            input_path: PathBuf::from("input.bin"),
            stack_signature: format!("{origin:?}-{minimized}"),
            kind: CrashKind::Asan,
            summary: "heap-buffer-overflow".to_owned(),
            minimized,
            bug_report: None,
            casr: None,
            origin,
        };
        store.upsert_crash(&crash).await.unwrap();
        expected.push(disposition);
    }
    expected.sort_unstable();

    let dashboard = container
        .workbench_dashboard(Some(Path::new("/proj")), Some("parse_packet"))
        .await
        .unwrap();

    let seen: Vec<Disposition> = dashboard
        .crash_reviews
        .iter()
        .map(|item| item.disposition.disposition)
        .collect();
    assert_eq!(seen, expected, "queue must be in attention order");

    let first = &dashboard.crash_reviews[0].disposition;
    assert_eq!(first.disposition, Disposition::ReachabilityUnproven);
    assert_eq!(first.action, DispositionAction::DemonstrateReachability);
    assert_eq!(first.claim_ceiling, ClaimCeiling::TargetFaultMinimized);
    assert!(!first.claim_limit.trim().is_empty());

    let last = dashboard.crash_reviews.last().unwrap();
    assert_eq!(last.disposition.disposition, Disposition::HarnessDefect);
    assert_eq!(last.disposition.claim_ceiling, ClaimCeiling::NoTargetClaim);
}

#[cfg(all(feature = "triage-disposition", feature = "patch-to-proof"))]
#[tokio::test]
async fn actual_workbench_enrichment_places_three_actionable_findings_before_one_hundred_resolved()
{
    use hf_crash::remediation::{
        RemediationBinding, RemediationVerificationSpec, SandboxVerificationEvidence,
        VerificationStageEvidence, VerificationStageStatus, REMEDIATION_VERIFICATION_SPEC_VERSION,
    };
    use hf_service::Disposition;
    use hf_storage::{
        RemediationOperationCompletion, RemediationOperationRecord, RemediationOperationStage,
        RemediationOperationStatus,
    };
    use sha2::{Digest as _, Sha256};

    let (container, _dir) = test_container().await;
    let store = container.store().unwrap();
    let target = sample_target("/proj");
    let harness = sample_harness(target.id);
    let mut run = sample_run("/proj", harness.id);
    run.status = RunStatus::Done;
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.insert_run(&run).await.unwrap();

    for index in 0..103_u128 {
        let crash = Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: Uuid::from_u128(index + 1),
            run_id: run.id,
            target_id: target.id,
            input_path: PathBuf::from(format!("out/crash-{index}")),
            stack_signature: format!("signature-{index}"),
            kind: CrashKind::Asan,
            summary: "heap-buffer-overflow".to_owned(),
            minimized: index != 100,
            bug_report: None,
            casr: None,
            origin: if index == 101 {
                CrashOrigin::Unknown
            } else {
                CrashOrigin::Target
            },
        };
        store.upsert_crash(&crash).await.unwrap();
        if index >= 100 {
            continue;
        }

        let patch = "--- a/parser.c\n+++ b/parser.c\n@@ -1 +1 @@\n-old\n+new\n";
        let digest = |value: &str| hex::encode(Sha256::digest(value.as_bytes()));
        let spec = RemediationVerificationSpec {
            schema_version: REMEDIATION_VERIFICATION_SPEC_VERSION,
            engine: EngineKind::LibFuzzer,
            replay_timeout_secs: 10,
            max_regression_cases: 1,
            follow_up_fuzz_seconds: 1,
            max_mem_mb: 512,
            max_cpus: 1,
            seed: 1,
        };
        let binding = RemediationBinding {
            finding_id: crash.id,
            run_id: run.id,
            source_revision_sha256: digest("source"),
            patch_sha256: digest(patch),
            patch: patch.to_owned(),
            reproducer_sha256: digest("reproducer"),
            harness_sha256: digest("harness"),
            original_binary_sha256: digest("original"),
            sandbox_image_sha256: digest("image"),
            evidence_manifest_sha256: digest("manifest"),
            regression_corpus_sha256: digest("corpus"),
            verification_spec_sha256: spec.sha256().unwrap(),
            verification_spec: spec,
        };
        let passed = VerificationStageEvidence {
            status: VerificationStageStatus::Passed,
            detail_code: "passed".to_owned(),
            cases: 1,
            failures: 0,
            findings: 0,
        };
        let evidence = SandboxVerificationEvidence {
            verification_id: Uuid::new_v4(),
            source_revision_sha256: binding.source_revision_sha256.clone(),
            patch_sha256: binding.patch_sha256.clone(),
            reproducer_sha256: binding.reproducer_sha256.clone(),
            harness_sha256: binding.harness_sha256.clone(),
            original_binary_sha256: binding.original_binary_sha256.clone(),
            patched_binary_sha256: Some(digest("patched")),
            sandbox_image_sha256: binding.sandbox_image_sha256.clone(),
            regression_corpus_sha256: binding.regression_corpus_sha256.clone(),
            verification_spec_sha256: binding.verification_spec_sha256.clone(),
            original_replay: passed.clone(),
            patch_build: passed.clone(),
            patched_replay: passed.clone(),
            regression: passed.clone(),
            follow_up_fuzz: passed,
        };
        let operation_id = Uuid::new_v4();
        let now = Utc::now();
        store
            .insert_remediation_operation(&RemediationOperationRecord {
                id: operation_id,
                run_id: run.id,
                finding_id: crash.id,
                project_root: "/proj".to_owned(),
                target: target.symbol.clone(),
                status: RemediationOperationStatus::Draft,
                current_stage: RemediationOperationStage::Review,
                binding_json: serde_json::to_string(&binding).unwrap(),
                approval_json: None,
                verification_json: None,
                artifact_dir: format!("remediations/{operation_id}"),
                created_at: now,
                updated_at: now,
                ended_at: None,
                failure_code: None,
                failure_message: None,
            })
            .await
            .unwrap();
        store
            .approve_remediation_operation(operation_id, "{}", now)
            .await
            .unwrap();
        store
            .claim_remediation_operation(operation_id, now)
            .await
            .unwrap();
        let evidence_json = serde_json::to_string(&evidence).unwrap();
        store
            .finish_remediation_operation(
                operation_id,
                &RemediationOperationCompletion {
                    status: RemediationOperationStatus::Verified,
                    verification_json: Some(&evidence_json),
                    failure_code: None,
                    failure_message: None,
                    completed_at: now,
                },
            )
            .await
            .unwrap();
    }

    let dashboard = container
        .workbench_dashboard(Some(Path::new("/proj")), None)
        .await
        .unwrap();
    assert_eq!(dashboard.crash_reviews.len(), 103);
    assert!(dashboard.crash_reviews[..3]
        .iter()
        .all(|item| item.disposition.disposition != Disposition::Resolved));
    assert!(dashboard.crash_reviews[3..]
        .iter()
        .all(|item| item.disposition.disposition == Disposition::Resolved));
}

#[tokio::test]
async fn harness_review_items_carry_the_qualification_evidence() {
    let (container, dir) = test_container().await;
    let store = container.store().expect("store configured");
    let project = dir.path().join("evidence-proj");
    let target = sample_target(project.to_string_lossy().as_ref());
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let mut harness = sample_harness(target.id);
    harness.status = HarnessStatus::SmokePassed;
    // A lint-detectable defect in the exact source: the approval surface must
    // recompute and show the lexical findings for this revision.
    harness.source = "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return strlen(data); }".to_owned();
    let qualification_id = Uuid::new_v4();
    harness.smoke_run = Some(SmokeRunSummary {
        duration_secs: 60,
        execs_per_sec: 128.0,
        crashes: 0,
        passed: true,
        source_sha256: Some("a".repeat(64)),
        binary_sha256: Some("b".repeat(64)),
        run_id: Some(qualification_id),
    });
    store.upsert_harness(&harness).await.unwrap();
    // The durable review evidence is the schema-versioned envelope the
    // qualification path writes: provider response plus structured opinion.
    let review_json = serde_json::json!({
        "schema_version": 1,
        "prompt_version": 1,
        "target": "parse_packet",
        "opinion": {
            "exercises_target": true,
            "safe_to_execute": true,
            "reasons": ["drives parse_packet with fuzz input"],
        },
        "response": serde_json::to_value(hf_test_utils::fixtures::make_chat_response(
            r#"{"exercises_target":true,"safe_to_execute":true,"reasons":["drives parse_packet with fuzz input"]}"#,
        ))
        .unwrap(),
    })
    .to_string();
    store
        .record_harness_ai_review(&hf_storage::HarnessAiReviewRecord {
            harness_id: harness.id,
            source_sha256: "a".repeat(64),
            binary_sha256: "b".repeat(64),
            review_json,
            reviewed_at: Utc::now(),
        })
        .await
        .unwrap();

    let items = container
        .harness_review_queue(Some(project.as_path()), Some("parse_packet"))
        .await
        .unwrap();

    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(
        serde_json::to_value(item).unwrap()["smoke_run_id"],
        qualification_id.to_string()
    );
    let review = item.ai_review.as_ref().expect("review evidence attached");
    assert!(review.exercises_target);
    assert!(review.safe_to_execute);
    assert_eq!(review.bypass_source, None, "a model review is not a bypass");
    assert!(
        review.reasons.iter().any(|r| r.contains("parse_packet")),
        "{review:?}"
    );
    assert_eq!(item.source_sha256.as_deref(), Some("a".repeat(64).as_str()));
    assert_eq!(item.binary_sha256.as_deref(), Some("b".repeat(64).as_str()));
    assert!(
        item.lint.iter().any(|f| f.rule == "no-strlen-on-fuzz-data"),
        "{:?}",
        item.lint
    );
    assert_eq!(item.smoke_crashes, 0);
}

#[tokio::test]
async fn harness_review_items_carry_a_retained_smoke_crash() {
    // A smoke run that crashed elsewhere (the one-click flow) must reach the
    // approval surface as a crash, not as an unexplained failed smoke: the
    // only approval it allows is the known-findings one.
    let (container, dir) = test_container().await;
    let store = container.store().expect("store configured");
    let project = dir.path().join("crash-proj");
    let target = sample_target(project.to_string_lossy().as_ref());
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let mut harness = sample_harness(target.id);
    harness.status = HarnessStatus::SmokePassed;
    harness.smoke_run = Some(SmokeRunSummary {
        duration_secs: 1,
        execs_per_sec: 0.0,
        crashes: 1,
        passed: false,
        source_sha256: Some("a".repeat(64)),
        binary_sha256: Some("b".repeat(64)),
        run_id: Some(Uuid::new_v4()),
    });
    store.upsert_harness(&harness).await.unwrap();

    let items = container
        .harness_review_queue(Some(project.as_path()), Some("parse_packet"))
        .await
        .unwrap();

    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert!(!item.smoke_passed);
    assert_eq!(item.smoke_crashes, 1);
    assert_eq!(serde_json::to_value(item).unwrap()["smoke_crashes"], 1);
    assert!(
        item.next_action.contains("known findings"),
        "{}",
        item.next_action
    );
}

#[tokio::test]
async fn harness_review_items_state_missing_evidence_rather_than_hiding_it() {
    let (container, dir) = test_container().await;
    let store = container.store().expect("store configured");
    let project = dir.path().join("no-evidence-proj");
    let target = sample_target(project.to_string_lossy().as_ref());
    store.upsert_target(&target, Utc::now()).await.unwrap();
    // Compiled only: no smoke digests, no persisted review.
    let harness = sample_harness(target.id);
    store.upsert_harness(&harness).await.unwrap();

    let items = container
        .harness_review_queue(Some(project.as_path()), Some("parse_packet"))
        .await
        .unwrap();

    assert_eq!(items.len(), 1);
    let item = &items[0];
    assert_eq!(item.ai_review, None, "no review was recorded");
    assert_eq!(item.source_sha256, None);
    assert_eq!(item.binary_sha256, None);
    assert!(item.lint.is_empty(), "{:?}", item.lint);
}

#[tokio::test]
async fn dashboard_finds_a_project_named_by_a_non_canonical_path() {
    let (container, dir) = test_container().await;
    let store = container.store().unwrap();
    let project = std::fs::canonicalize(dir.path()).unwrap().join("proj");
    std::fs::create_dir_all(project.join("src")).unwrap();
    let target = sample_target(project.to_str().unwrap());
    store.upsert_target(&target, Utc::now()).await.unwrap();

    // The spelling a user types on the command line: the same directory,
    // reached through a `..` component instead of its canonical path.
    let typed = project.join("src").join("..");
    let dashboard = container
        .workbench_dashboard(Some(typed.as_path()), None)
        .await
        .unwrap();

    assert_eq!(dashboard.totals.targets, 1);
}
