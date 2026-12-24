#![cfg(feature = "triage-disposition")]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{Duration, Utc};
use hf_core::crash::{BugReport, CasrReport, Crash, CrashKind, CrashOrigin, CrashSeverity};
use hf_core::engine::{EngineKind, FuzzRunConfig};
use hf_core::harness::{BuildCommand, Harness, HarnessStatus};
use hf_core::target::{
    InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
};
use hf_service::{
    CasrExploitabilityDetermination, FindingDispositionFilter, FindingReviewFilter,
    ServiceContainer,
};
use hf_storage::{RunRecord, RunStatus, Store};
use uuid::Uuid;

fn isolate_workspace() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let root = std::env::temp_dir().join(format!(
            "oxfuzz_finding_review_workspace_{}_{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        std::env::set_var("HF_WORKSPACE_DIR", &root);
        hf_service::initialize_workspace_root().unwrap();
        // Without a pinned config directory these tests read the source
        // tree's `config/`, so a developer's live `defectdojo.toml` turned
        // the publication refusal asserted below into a real push.
        let config = root.join("config");
        std::fs::create_dir_all(&config).unwrap();
        std::env::set_var("HF_CONFIG_DIR", &config);
    });
}

async fn fixture() -> (
    ServiceContainer,
    tempfile::TempDir,
    TargetCandidate,
    Harness,
) {
    isolate_workspace();
    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(
        Store::connect(directory.path().join("findings.db"))
            .await
            .unwrap(),
    );
    let target = TargetCandidate {
        id: Uuid::new_v4(),
        project_root: PathBuf::from("/project-a"),
        language: TargetLanguage::C,
        symbol: "parse_packet".to_owned(),
        kind: TargetKind::Parser,
        location: SourceLocation {
            file: PathBuf::from("src/parser.c"),
            line: 12,
            col: 1,
            end_line: None,
            end_col: None,
        },
        signature: None,
        input_surface: InputSurface::Bytes,
        complexity: 5,
        fit_score: 0.9,
        sanitizers: vec![Sanitizer::Address],
        rationale: "fixture".to_owned(),
        reachable_functions: Vec::new(),
        accumulated_complexity: 0,
    };
    let harness = Harness {
        id: Uuid::new_v4(),
        target_id: target.id,
        engine: EngineKind::LibFuzzer,
        source: "int LLVMFuzzerTestOneInput(const unsigned char *d, size_t n) { return 0; }"
            .to_owned(),
        language: TargetLanguage::C,
        build_cmd: BuildCommand {
            compiler: "clang".to_owned(),
            args: Vec::new(),
            output: PathBuf::from("fuzz_parse_packet"),
            extra_flags: Vec::new(),
        },
        sanitizer: Sanitizer::Address,
        status: HarnessStatus::Promoted,
        smoke_run: None,
        custom_mutator: None,
        cmplog: None,
    };
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    let container =
        ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None).with_store(store);
    (container, directory, target, harness)
}

fn run(project: &str, harness_id: Uuid, engine: EngineKind, offset_minutes: i64) -> RunRecord {
    let mut run = RunRecord::new(
        project,
        engine,
        Some(FuzzRunConfig {
            harness_id,
            engine,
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
        Utc::now() + Duration::minutes(offset_minutes),
    );
    run.status = RunStatus::Done;
    run.ended_at = Some(run.started_at + Duration::seconds(30));
    run
}

fn crash(run: &RunRecord, target: &TargetCandidate, origin: CrashOrigin) -> Crash {
    Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: target.id,
        input_path: PathBuf::from(format!("runs/{}/crashes/input", run.id)),
        stack_signature: Uuid::new_v4().to_string(),
        kind: CrashKind::Asan,
        summary: "heap-buffer-overflow".to_owned(),
        minimized: true,
        bug_report: None,
        casr: None,
        origin,
    }
}

/// A honggfuzz input is never minimized: no step of triage reduces it. Its
/// finding was queued as "Minimization pending" for good. The queue reads
/// the engine of the run that found it.
#[tokio::test]
async fn a_finding_of_an_engine_with_no_minimizer_is_not_queued_for_minimization() {
    use hf_service::triage_disposition::{ClaimCeiling, Disposition};
    let (container, _directory, target, harness) = fixture().await;
    let store = container.store().unwrap();
    let by_honggfuzz = run("/project-a", harness.id, EngineKind::Honggfuzz, -5);
    let by_libfuzzer = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&by_honggfuzz).await.unwrap();
    store.insert_run(&by_libfuzzer).await.unwrap();
    let unminimized = |run: &RunRecord| Crash {
        minimized: false,
        ..crash(run, &target, CrashOrigin::Target)
    };
    let recorded = unminimized(&by_honggfuzz);
    let reducible = unminimized(&by_libfuzzer);
    store.upsert_crash(&recorded).await.unwrap();
    store.upsert_crash(&reducible).await.unwrap();

    let item = container
        .finding_review_for_project(Path::new("/project-a"), recorded.id)
        .await
        .unwrap();
    assert_eq!(
        item.disposition.disposition,
        Disposition::ReachabilityUnproven
    );
    assert_eq!(
        item.disposition.claim_ceiling,
        ClaimCeiling::TargetFaultObserved
    );

    let item = container
        .finding_review_for_project(Path::new("/project-a"), reducible.id)
        .await
        .unwrap();
    assert_eq!(
        item.disposition.disposition,
        Disposition::MinimizationPending
    );
}

#[tokio::test]
async fn historical_detail_resolves_the_crash_original_run_and_action_scope() {
    let (container, _directory, target, harness) = fixture().await;
    let store = container.store().unwrap();
    let old = run("/project-a", harness.id, EngineKind::AflPlusPlus, -5);
    let latest = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&old).await.unwrap();
    store.insert_run(&latest).await.unwrap();
    let old_crash = crash(&old, &target, CrashOrigin::Target);
    store.upsert_crash(&old_crash).await.unwrap();

    let item = container
        .finding_review_for_project(Path::new("/project-a"), old_crash.id)
        .await
        .unwrap();

    assert_eq!(item.crash.id, old_crash.id);
    assert_eq!(item.crash.run_id, old.id);
    assert_eq!(item.engine, EngineKind::AflPlusPlus);
    assert_eq!(item.project_root, "/project-a");
    assert_eq!(item.target_id, target.id);
    assert_eq!(item.target_symbol, "parse_packet");
    assert_eq!(item.target_selector, "parse_packet");
    assert_eq!(item.target_language, TargetLanguage::C);
    assert!(!item.latest_scoped_actions_allowed);
    assert!(item
        .latest_scoped_action_reason
        .as_deref()
        .is_some_and(|reason| reason.contains("historical")));
}

#[tokio::test]
async fn latest_duplicate_symbol_actions_use_each_retained_qualified_selector() {
    let (container, directory, mut target, harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    let mut alternate = target.clone();
    alternate.id = Uuid::new_v4();
    alternate.location.file = PathBuf::from("src/alternate.c");
    let mut alternate_harness = harness.clone();
    alternate_harness.id = Uuid::new_v4();
    alternate_harness.target_id = alternate.id;
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_target(&alternate, Utc::now()).await.unwrap();
    store.upsert_harness(&alternate_harness).await.unwrap();
    let project = directory.path().to_str().unwrap();
    let mut primary_run = run(project, harness.id, EngineKind::LibFuzzer, 0);
    primary_run.config.as_mut().unwrap().seed_corpus = Some(
        hf_service::workspace_dir(directory.path(), "src/parser.c::parse_packet").join("corpus"),
    );
    let mut alternate_run = run(project, alternate_harness.id, EngineKind::LibFuzzer, 0);
    alternate_run.config.as_mut().unwrap().seed_corpus = Some(
        hf_service::workspace_dir(directory.path(), "src/alternate.c::parse_packet").join("corpus"),
    );
    store.insert_run(&primary_run).await.unwrap();
    store.insert_run(&alternate_run).await.unwrap();
    store
        .upsert_crash(&crash(&primary_run, &target, CrashOrigin::Target))
        .await
        .unwrap();
    store
        .upsert_crash(&crash(&alternate_run, &alternate, CrashOrigin::Target))
        .await
        .unwrap();

    let items = container
        .finding_review_queue(directory.path(), FindingReviewFilter::default())
        .await
        .unwrap();
    let primary = items
        .iter()
        .find(|item| item.target_id == target.id)
        .unwrap();
    let other = items
        .iter()
        .find(|item| item.target_id == alternate.id)
        .unwrap();
    assert_eq!(primary.target_selector, "src/parser.c::parse_packet");
    assert_eq!(other.target_selector, "src/alternate.c::parse_packet");
    assert!(primary.latest_scoped_actions_allowed);
    assert!(other.latest_scoped_actions_allowed);

    container
        .generate_report_for_run(
            directory.path(),
            &primary.target_selector,
            hf_service::ReportLanguage::En,
            Some(primary_run.id),
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();
    let publish_error = container
        .push_to_defectdojo_for_run(
            directory.path(),
            Some(&other.target_selector),
            Some(alternate_run.id),
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(!publish_error.contains("ambiguous"));
    assert!(publish_error.contains("DefectDojo") || publish_error.contains("defectdojo"));
}

#[tokio::test]
async fn latest_reproduction_uses_the_retained_qualified_workspace_source() {
    let (container, directory, mut target, mut harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    // A run whose harness revision kept no source falls back to the workspace.
    harness.id = Uuid::new_v4();
    harness.source = String::new();
    let store = container.store().unwrap();
    store.upsert_harness(&harness).await.unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let selector = "src/parser.c::parse_packet";
    let qualified_workspace = hf_service::workspace_dir(directory.path(), selector);
    let bare_workspace = hf_service::workspace_dir(directory.path(), &target.symbol);
    std::fs::create_dir_all(&qualified_workspace).unwrap();
    std::fs::create_dir_all(&bare_workspace).unwrap();
    std::fs::write(
        qualified_workspace.join("harness.source"),
        "qualified retained harness source",
    )
    .unwrap();
    std::fs::write(
        bare_workspace.join("harness.source"),
        "unrelated bare workspace source",
    )
    .unwrap();
    let mut retained = run(
        directory.path().to_str().unwrap(),
        harness.id,
        EngineKind::LibFuzzer,
        0,
    );
    retained.config.as_mut().unwrap().seed_corpus = Some(qualified_workspace.join("corpus"));
    store.insert_run(&retained).await.unwrap();
    let mut finding = crash(&retained, &target, CrashOrigin::Target);
    finding.input_path = directory.path().join("qualified-crash-input");
    std::fs::write(&finding.input_path, b"crash bytes").unwrap();
    store.upsert_crash(&finding).await.unwrap();
    let destination = directory.path().join("reproduction");

    let bundle = container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            Some(&finding.id.to_string()),
            &destination,
        )
        .await
        .unwrap();

    assert_eq!(
        std::fs::read_to_string(bundle.join("harness.c")).unwrap(),
        "qualified retained harness source"
    );
}

/// The workspace harness is edited after a run; the bundle for that run's
/// crash must carry the revision that produced it, not the edited one.
#[tokio::test]
async fn a_reproduction_bundle_carries_the_harness_the_run_used() {
    let (container, directory, mut target, harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let workspace = hf_service::workspace_dir(directory.path(), &target.symbol);
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("harness.source"), "edited after the run").unwrap();
    let retained = run(
        directory.path().to_str().unwrap(),
        harness.id,
        EngineKind::LibFuzzer,
        0,
    );
    store.insert_run(&retained).await.unwrap();
    let mut finding = crash(&retained, &target, CrashOrigin::Target);
    finding.input_path = directory.path().join("crash-input");
    std::fs::write(&finding.input_path, b"crash bytes").unwrap();
    store.upsert_crash(&finding).await.unwrap();

    let bundle = container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            Some(&finding.id.to_string()),
            &directory.path().join("reproduction"),
        )
        .await
        .unwrap();

    assert_eq!(
        std::fs::read_to_string(bundle.join("harness.c")).unwrap(),
        harness.source
    );
    // The bundle is sent to people outside this machine.
    let host = directory.path().to_string_lossy().into_owned();
    for name in ["ADVISORY.md", "ADVISORY.html", "REPRODUCE.md"] {
        let text = std::fs::read_to_string(bundle.join(name)).unwrap();
        assert!(text.contains("fuzz_bin crash_input"), "{name}: {text}");
        assert!(!text.contains(&host), "{name}: {text}");
    }
}

/// A fault of the generated harness is nothing to tell the project's
/// maintainer about, so its bundle holds only the reproducer.
#[tokio::test]
async fn a_harness_fault_gets_a_bundle_without_an_advisory() {
    let (container, directory, mut target, harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let retained = run(
        directory.path().to_str().unwrap(),
        harness.id,
        EngineKind::LibFuzzer,
        0,
    );
    store.insert_run(&retained).await.unwrap();
    let mut finding = crash(&retained, &target, CrashOrigin::Harness);
    finding.input_path = directory.path().join("crash-input");
    std::fs::write(&finding.input_path, b"crash bytes").unwrap();
    store.upsert_crash(&finding).await.unwrap();
    let bundle = container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            None,
            &directory.path().join("reproduction"),
        )
        .await
        .unwrap();
    assert!(bundle.join("REPRODUCE.md").is_file());
    assert!(!bundle.join("ADVISORY.md").exists());

    // Exported over the bundle of a reportable crash, it takes that crash's
    // advisory away with its input and harness.
    for name in ["ADVISORY.md", "ADVISORY.html"] {
        std::fs::write(bundle.join(name), "another crash").unwrap();
    }
    container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            None,
            &bundle,
        )
        .await
        .unwrap();
    assert!(!bundle.join("ADVISORY.md").exists());
    assert!(!bundle.join("ADVISORY.html").exists());
}

/// A verdict outlives the view that asked for it.
#[tokio::test]
async fn a_review_item_carries_the_newest_retained_verdict() {
    let (container, _directory, target, harness) = fixture().await;
    let store = container.store().unwrap();
    let latest = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&latest).await.unwrap();
    let finding = crash(&latest, &target, CrashOrigin::Target);
    store.upsert_crash(&finding).await.unwrap();
    let project = Path::new("/project-a");
    let item = container
        .finding_review_for_project(project, finding.id)
        .await
        .unwrap();
    assert!(item.verdict.is_none());

    let draft = hf_storage::CrashVerifyDraftRecord {
        id: Uuid::new_v4(),
        crash_id: finding.id,
        run_id: latest.id,
        project_root: "/project-a".to_owned(),
        prompt: "judge".to_owned(),
        response: None,
        created_at: Utc::now(),
        completed_at: None,
    };
    store.begin_crash_verify_draft(&draft).await.unwrap();
    store
        .complete_crash_verify_draft(
            draft.id,
            "{\"likely_target_bug\": false, \"confidence\": \"medium\", \
             \"broken_precondition\": \"data must end in NUL\"}",
            Utc::now(),
        )
        .await
        .unwrap();
    let verdict = container
        .finding_review_for_project(project, finding.id)
        .await
        .unwrap()
        .verdict
        .expect("the retained reply is read back");
    assert!(!verdict.likely_target_bug);
    assert_eq!(
        verdict.broken_precondition.as_deref(),
        Some("data must end in NUL")
    );
}

/// A crash-id prefix selects exactly one crash, mirroring `resolve_run_id`:
/// an empty or ambiguous prefix must fail loudly instead of silently
/// bundling the first match.
#[tokio::test]
async fn crash_id_selection_rejects_empty_and_ambiguous_prefixes() {
    let (container, directory, mut target, harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let workspace = hf_service::workspace_dir(directory.path(), &target.symbol);
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("harness.source"), "bundle harness").unwrap();
    let mut retained = run(
        directory.path().to_str().unwrap(),
        harness.id,
        EngineKind::LibFuzzer,
        0,
    );
    retained.config.as_mut().unwrap().seed_corpus = Some(workspace.join("corpus"));
    store.insert_run(&retained).await.unwrap();
    // Two crashes whose ids share their first seven characters.
    let mut first = crash(&retained, &target, CrashOrigin::Target);
    first.id = Uuid::from_u128(0xaaaa_0000_0000_0000_0000_0000_0000_0001);
    first.input_path = directory.path().join("first-input");
    std::fs::write(&first.input_path, b"first").unwrap();
    let mut second = crash(&retained, &target, CrashOrigin::Target);
    second.id = Uuid::from_u128(0xaaaa_0000_0000_0000_0000_0000_0000_0002);
    second.input_path = directory.path().join("second-input");
    std::fs::write(&second.input_path, b"second").unwrap();
    store.upsert_crash(&first).await.unwrap();
    store.upsert_crash(&second).await.unwrap();
    let destination = directory.path().join("prefix-bundle");

    let empty = container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            Some("   "),
            &destination,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        empty.contains("must not be empty"),
        "an empty prefix must not silently bundle the first crash: {empty}"
    );

    let ambiguous = container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            Some("aaaa000"),
            &destination,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(
        ambiguous.contains("ambiguous"),
        "a prefix matching two crashes must not pick one silently: {ambiguous}"
    );

    // The two ids differ only in their final character, so a full id is the
    // shortest unambiguous selector.
    let unambiguous = first.id.to_string();
    let bundle = container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            Some(&unambiguous),
            &destination,
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(bundle.join("crash_input")).unwrap(),
        b"first",
        "an unambiguous prefix selects exactly that crash"
    );
}

#[tokio::test]
async fn queue_requires_persistence_but_an_empty_store_is_a_valid_empty_queue() {
    let without_store = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let error = without_store
        .finding_review_queue(Path::new("/project-a"), FindingReviewFilter::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("requires persistent storage"));

    let (with_store, _directory, _target, _harness) = fixture().await;
    let empty = with_store
        .finding_review_queue(Path::new("/project-a"), FindingReviewFilter::default())
        .await
        .unwrap();
    assert!(empty.is_empty());
}

#[test]
fn a_partial_wire_filter_defaults_to_open() {
    let filter: FindingReviewFilter = serde_json::from_value(serde_json::json!({
        "origin": "target"
    }))
    .unwrap();
    assert_eq!(filter.disposition, FindingDispositionFilter::Open);
    assert!(
        serde_json::from_value::<FindingReviewFilter>(serde_json::json!({
            "disposition": { "mode": "bogus" }
        }))
        .is_err()
    );
}

#[tokio::test]
async fn selected_latest_actions_reject_a_run_that_became_historical() {
    let (container, directory, mut target, harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let project = directory.path().to_string_lossy().into_owned();
    let selected = run(&project, harness.id, EngineKind::LibFuzzer, -5);
    let newer = run(&project, harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&selected).await.unwrap();
    store.insert_run(&newer).await.unwrap();
    let retained = crash(&selected, &target, CrashOrigin::Target);
    store.upsert_crash(&retained).await.unwrap();

    let report_error = container
        .generate_report_for_run(
            directory.path(),
            "parse_packet",
            hf_service::ReportLanguage::En,
            Some(selected.id),
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(report_error.contains("no longer latest"));
    assert!(report_error.contains(&newer.id.to_string()));

    let publish_error = container
        .push_to_defectdojo_for_run(directory.path(), Some("parse_packet"), Some(selected.id))
        .await
        .unwrap_err()
        .to_string();
    assert!(publish_error.contains("no longer latest"));
    assert!(publish_error.contains(&newer.id.to_string()));
}

#[tokio::test]
async fn default_queue_keeps_report_drafts_open_and_filters_deterministically() {
    let (container, _directory, target, harness) = fixture().await;
    let store = container.store().unwrap();
    let run = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&run).await.unwrap();

    let mut report_draft = crash(&run, &target, CrashOrigin::Target);
    report_draft.id = Uuid::from_u128(20);
    report_draft.bug_report = Some(BugReport {
        title: "draft".to_owned(),
        summary: "draft".to_owned(),
        repro_steps: "draft".to_owned(),
        stack: "draft".to_owned(),
        severity_guess: "unknown".to_owned(),
        root_cause: None,
        suggested_fix: None,
    });
    let mut harness_fault = crash(&run, &target, CrashOrigin::Harness);
    harness_fault.id = Uuid::from_u128(10);
    harness_fault.casr = Some(CasrReport {
        severity: CrashSeverity::Exploitable,
        severity_short: "write".to_owned(),
        crashline: "harness.c:1".to_owned(),
        stack: Vec::new(),
        cluster: None,
    });
    store.upsert_crash(&report_draft).await.unwrap();
    store.upsert_crash(&harness_fault).await.unwrap();

    let open = container
        .finding_review_queue(Path::new("/project-a"), FindingReviewFilter::default())
        .await
        .unwrap();
    assert_eq!(open.len(), 2, "a report draft is still unresolved");
    assert_eq!(open[0].crash.id, report_draft.id);

    let filtered = container
        .finding_review_queue(
            Path::new("/project-a"),
            FindingReviewFilter {
                origin: Some(CrashOrigin::Harness),
                severity: Some(CasrExploitabilityDetermination::Exploitable),
                disposition: FindingDispositionFilter::All,
                ..FindingReviewFilter::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].crash.id, harness_fault.id);
}

#[tokio::test]
async fn detail_rejects_wrong_project_and_names_missing_durable_records() {
    let (container, _directory, target, harness) = fixture().await;
    let store = container.store().unwrap();
    let run = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&run).await.unwrap();
    let retained = crash(&run, &target, CrashOrigin::Target);
    store.upsert_crash(&retained).await.unwrap();

    let wrong_project = container
        .finding_review_for_project(Path::new("/project-b"), retained.id)
        .await
        .unwrap_err()
        .to_string();
    assert!(wrong_project.contains("belongs to project"));

    let missing = container
        .finding_review_for_project(Path::new("/project-a"), Uuid::new_v4())
        .await
        .unwrap_err()
        .to_string();
    assert!(missing.contains("finding"));
    assert!(missing.contains("not found"));
}

#[tokio::test]
async fn queue_names_a_missing_run_referenced_by_a_project_finding() {
    let (container, _directory, target, _harness) = fixture().await;
    let orphan = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: Uuid::new_v4(),
        target_id: target.id,
        input_path: PathBuf::from("orphan-input"),
        stack_signature: "orphan".to_owned(),
        kind: CrashKind::Asan,
        summary: "orphan".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: CrashOrigin::Target,
    };
    container
        .store()
        .unwrap()
        .upsert_crash(&orphan)
        .await
        .unwrap();

    let error = container
        .finding_review_queue(Path::new("/project-a"), FindingReviewFilter::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("missing run"));
    assert!(error.contains(&orphan.run_id.to_string()));
}

#[tokio::test]
async fn queue_names_a_missing_target_referenced_by_a_project_run() {
    let (container, _directory, _target, harness) = fixture().await;
    let run = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    let missing_target = Uuid::new_v4();
    let retained = Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::new_v4(),
        run_id: run.id,
        target_id: missing_target,
        input_path: PathBuf::from("missing-target-input"),
        stack_signature: "missing-target".to_owned(),
        kind: CrashKind::Asan,
        summary: "missing target".to_owned(),
        minimized: false,
        bug_report: None,
        casr: None,
        origin: CrashOrigin::Target,
    };
    let store = container.store().unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&retained).await.unwrap();

    let error = container
        .finding_review_queue(Path::new("/project-a"), FindingReviewFilter::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("missing target"));
    assert!(error.contains(&missing_target.to_string()));
}

#[tokio::test]
async fn queue_names_a_missing_harness_referenced_by_a_project_run() {
    let (container, _directory, target, _harness) = fixture().await;
    let missing_harness = Uuid::new_v4();
    let run = run("/project-a", missing_harness, EngineKind::LibFuzzer, 0);
    let retained = crash(&run, &target, CrashOrigin::Target);
    let store = container.store().unwrap();
    store.insert_run(&run).await.unwrap();
    store.upsert_crash(&retained).await.unwrap();

    let error = container
        .finding_review_queue(Path::new("/project-a"), FindingReviewFilter::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("missing harness"));
    assert!(error.contains(&missing_harness.to_string()));
}

#[tokio::test]
async fn issue_export_rejects_a_crash_owned_by_another_project() {
    let (container, _directory, target, harness) = fixture().await;
    let store = container.store().unwrap();
    let run = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&run).await.unwrap();
    let retained = crash(&run, &target, CrashOrigin::Target);
    store.upsert_crash(&retained).await.unwrap();

    let error = container
        .issue_export(Path::new("/project-b"), &retained.id.to_string())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("belongs to project"));
}

#[tokio::test]
async fn issue_filing_rejects_a_crash_owned_by_another_project() {
    let (container, _directory, target, harness) = fixture().await;
    let store = container.store().unwrap();
    let run = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&run).await.unwrap();
    let retained = crash(&run, &target, CrashOrigin::Target);
    store.upsert_crash(&retained).await.unwrap();
    let error = container
        .file_issue(Path::new("/project-b"), &retained.id.to_string())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("belongs to project"), "{error}");
}

#[cfg(feature = "patch-to-proof")]
#[tokio::test]
async fn proof_card_read_rejects_a_finding_owned_by_another_project() {
    let (container, _directory, target, harness) = fixture().await;
    let store = container.store().unwrap();
    let run = run("/project-a", harness.id, EngineKind::LibFuzzer, 0);
    store.insert_run(&run).await.unwrap();
    let retained = crash(&run, &target, CrashOrigin::Target);
    store.upsert_crash(&retained).await.unwrap();

    let error = container
        .finding_proof_card_for_crash(Path::new("/project-b"), retained.id)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("belongs to project"));
}

#[tokio::test]
#[ignore = "manual actual-service profile; no CI timing threshold"]
async fn profile_retained_multi_target_finding_queue() {
    let output = std::env::var_os("OXFUZZ_HISTORY_REPORT")
        .expect("name an output file for retained history samples");
    let runner = std::env::var("OXFUZZ_PERFORMANCE_RUNNER").expect("name the performance runner");
    assert!(!runner.trim().is_empty());
    let output = PathBuf::from(output);
    assert!(output.is_absolute(), "history report path must be absolute");
    let mut cases = Vec::new();
    for (targets_per_project, runs_per_target) in [(80, 20), (80, 40), (160, 40)] {
        let mut first_query_us = Vec::new();
        let mut repeat_query_us = Vec::new();
        let mut preparation_us = Vec::new();
        for trial in 0..5 {
            let (preparation, queries) =
                profile_finding_queue_fixture(targets_per_project, runs_per_target).await;
            preparation_us.push(preparation);
            first_query_us.push(queries[0]);
            repeat_query_us.extend_from_slice(&queries[1..]);
            eprintln!(
                "queue_profile trial={trial} targets={} runs={} preparation_us={preparation} first_query_us={}",
                targets_per_project * 2 + 1,
                targets_per_project * runs_per_target * 2,
                queries[0]
            );
        }
        cases.push(serde_json::json!({
            "targets": targets_per_project * 2 + 1,
            "runs": targets_per_project * runs_per_target * 2,
            "preparation_us": preparation_us,
            "first_query_us": first_query_us,
            "repeat_query_us": repeat_query_us,
        }));
    }
    let command_output = |program: &str, args: &[&str]| {
        let result = std::process::Command::new(program)
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "profile identity command failed");
        String::from_utf8(result.stdout).unwrap().trim().to_owned()
    };
    let report = serde_json::json!({
        "schema_version": 1,
        "environment": {
            "runner": runner,
            "revision": command_output("git", &["rev-parse", "HEAD"]),
            "clean": command_output("git", &["status", "--porcelain"]).is_empty(),
            "rustc": command_output("rustc", &["--version"]),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        },
        "cases": cases,
    });
    std::fs::create_dir_all(output.parent().unwrap()).unwrap();
    std::fs::write(output, serde_json::to_vec_pretty(&report).unwrap()).unwrap();
}

async fn profile_finding_queue_fixture(
    targets_per_project: usize,
    runs_per_target: usize,
) -> (u128, Vec<u128>) {
    let preparation_started = std::time::Instant::now();
    let (container, _directory, template_target, template_harness) = fixture().await;
    let store = container.store().unwrap();
    for project in ["/project-a", "/project-b"] {
        for index in 0..targets_per_project {
            let mut target = template_target.clone();
            target.id = Uuid::new_v4();
            target.project_root = PathBuf::from(project);
            target.symbol = format!("parse_{index}");
            let mut harness = template_harness.clone();
            harness.id = Uuid::new_v4();
            harness.target_id = target.id;
            store.upsert_target(&target, Utc::now()).await.unwrap();
            store.upsert_harness(&harness).await.unwrap();
            for age in 0..runs_per_target {
                let retained = run(
                    project,
                    harness.id,
                    EngineKind::LibFuzzer,
                    -i64::try_from(age).unwrap(),
                );
                store.insert_run(&retained).await.unwrap();
                if index < 20 && age % 5 == 0 {
                    store
                        .upsert_crash(&crash(&retained, &target, CrashOrigin::Target))
                        .await
                        .unwrap();
                }
            }
        }
    }
    let preparation_us = preparation_started.elapsed().as_micros();
    let mut query_us = Vec::with_capacity(6);
    for _ in 0..6 {
        let start = std::time::Instant::now();
        let items = container
            .finding_review_queue(Path::new("/project-a"), FindingReviewFilter::default())
            .await
            .unwrap();
        let elapsed_us = start.elapsed().as_micros();
        assert_eq!(items.len(), 20 * runs_per_target.div_ceil(5));
        assert_eq!(
            items
                .iter()
                .filter(|item| item.latest_scoped_actions_allowed)
                .count(),
            20
        );
        query_us.push(elapsed_us);
    }
    (preparation_us, query_us)
}

#[tokio::test]
async fn queue_does_not_resolve_latest_runs_for_targets_without_findings() {
    let (container, _directory, _target, _harness) = fixture().await;
    let unrelated = run("/project-a", Uuid::new_v4(), EngineKind::LibFuzzer, 0);
    container
        .store()
        .unwrap()
        .insert_run(&unrelated)
        .await
        .unwrap();
    assert!(container
        .finding_review_queue(Path::new("/project-a"), FindingReviewFilter::default())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn queue_stops_before_older_missing_harness_but_rejects_one_before_last_match() {
    let (container, directory, mut target, harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let project = directory.path().to_str().unwrap();
    let latest = run(project, harness.id, EngineKind::LibFuzzer, 0);
    let older = run(project, Uuid::new_v4(), EngineKind::LibFuzzer, -10);
    store.insert_run(&latest).await.unwrap();
    store.insert_run(&older).await.unwrap();
    let finding = crash(&latest, &target, CrashOrigin::Target);
    store.upsert_crash(&finding).await.unwrap();
    let queue = container
        .finding_review_queue(directory.path(), FindingReviewFilter::default())
        .await
        .unwrap();
    assert!(queue[0].latest_scoped_actions_allowed);
    container
        .generate_report_for_run(
            directory.path(),
            &target.symbol,
            hf_service::ReportLanguage::En,
            Some(latest.id),
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap();

    let mut second = target.clone();
    second.id = Uuid::new_v4();
    second.symbol = "second_parser".into();
    let mut second_harness = harness.clone();
    second_harness.id = Uuid::new_v4();
    second_harness.target_id = second.id;
    store.upsert_target(&second, Utc::now()).await.unwrap();
    store.upsert_harness(&second_harness).await.unwrap();
    let second_run = run(project, second_harness.id, EngineKind::LibFuzzer, -20);
    store.insert_run(&second_run).await.unwrap();
    store
        .upsert_crash(&crash(&second_run, &second, CrashOrigin::Target))
        .await
        .unwrap();
    let error = container
        .finding_review_queue(directory.path(), FindingReviewFilter::default())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("missing harness"));
    assert!(error.contains(&older.id.to_string()));
    let report_error = container
        .generate_report_for_run(
            directory.path(),
            &second.symbol,
            hf_service::ReportLanguage::En,
            Some(second_run.id),
            hf_service::AiPolicy::Auto,
        )
        .await
        .unwrap_err()
        .to_string();
    assert!(report_error.contains(&older.id.to_string()));
}

#[tokio::test]
async fn queue_and_report_share_failed_cancelled_selection_and_skip_active_missing_harness() {
    let (container, directory, mut target, harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let project = directory.path().to_str().unwrap();
    let old = run(project, harness.id, EngineKind::LibFuzzer, -10);
    let mut latest = run(project, harness.id, EngineKind::LibFuzzer, -5);
    latest.status = RunStatus::Failed;
    let mut active = run(project, Uuid::new_v4(), EngineKind::LibFuzzer, 0);
    active.status = RunStatus::Running;
    active.ended_at = None;
    for item in [&old, &latest, &active] {
        store.insert_run(item).await.unwrap();
    }
    store
        .upsert_crash(&crash(&latest, &target, CrashOrigin::Target))
        .await
        .unwrap();
    for status in [RunStatus::Failed, RunStatus::Cancelled] {
        store
            .set_run_status(latest.id, status, latest.ended_at)
            .await
            .unwrap();
        let items = container
            .finding_review_queue(directory.path(), FindingReviewFilter::default())
            .await
            .unwrap();
        assert_eq!(items.len(), 1);
        assert!(items[0].latest_scoped_actions_allowed);
        assert_eq!(items[0].crash.run_id, latest.id);
        container
            .generate_report_for_run(
                directory.path(),
                &target.symbol,
                hf_service::ReportLanguage::En,
                Some(latest.id),
                hf_service::AiPolicy::Auto,
            )
            .await
            .unwrap();
    }
}

/// Triage grouped findings by their raw signature, so one overflow whose
/// replays were not symbolized stayed split across runs (the signature names
/// each run's directory). The queue now carries one bug key per bug.
#[tokio::test]
async fn findings_of_one_bug_across_runs_share_a_bug_key() {
    let (container, directory, mut target, harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    let project = directory.path().to_str().unwrap();
    let first = run(project, harness.id, EngineKind::Honggfuzz, -10);
    let second = run(project, harness.id, EngineKind::Honggfuzz, 0);
    store.insert_run(&first).await.unwrap();
    store.insert_run(&second).await.unwrap();
    let mut keyed = Vec::new();
    for owner in [&first, &second] {
        let mut finding = crash(owner, &target, CrashOrigin::Target);
        finding.stack_signature = format!("/work/runs/{}/input/harness+0x111dfc", owner.id);
        store.upsert_crash(&finding).await.unwrap();
        keyed.push(finding.id);
    }
    let mut unrelated = crash(&second, &target, CrashOrigin::Target);
    unrelated.stack_signature = "/work/parser.c:88:3".to_owned();
    store.upsert_crash(&unrelated).await.unwrap();

    let items = container
        .finding_review_queue(
            directory.path(),
            FindingReviewFilter {
                disposition: FindingDispositionFilter::All,
                ..FindingReviewFilter::default()
            },
        )
        .await
        .unwrap();
    let key = |id: Uuid| {
        items
            .iter()
            .find(|item| item.crash.id == id)
            .unwrap()
            .bug_key
            .clone()
    };
    assert_eq!(key(keyed[0]), key(keyed[1]));
    assert_ne!(key(keyed[0]), key(unrelated.id));
}

/// The bundle must build the way the harness built: c-ares' bundle named
/// `acountry.c`/`adig.c` (programs with their own `main`) on a bare clang
/// line without `-I.` or the project's defines, and left `setup_once.h` out
/// under a 64-file cap, so its documented build failed at the first include.
#[tokio::test]
async fn a_reproduction_bundle_builds_like_the_harness_build() {
    let (container, directory, mut target, mut harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    harness.id = Uuid::new_v4();
    harness.build_cmd.extra_flags = vec![
        "-I/work".to_owned(),
        "-I/work/include".to_owned(),
        "-DHAVE_CONFIG_H".to_owned(),
    ];
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    let workspace = hf_service::workspace_dir(directory.path(), &target.symbol);
    std::fs::create_dir_all(workspace.join("include")).unwrap();
    std::fs::create_dir_all(workspace.join("test")).unwrap();
    std::fs::write(
        workspace.join("harness.source"),
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n",
    )
    .unwrap();
    std::fs::write(
        workspace.join("parser.c"),
        "#include \"setup_once.h\"\nint parse(void) { return 0; }\n",
    )
    .unwrap();
    std::fs::write(workspace.join("tool.c"), "int main(void) { return 0; }\n").unwrap();
    std::fs::write(workspace.join("include/setup_once.h"), "#define ONCE 1\n").unwrap();
    std::fs::write(
        workspace.join("test/unrelated_test.c"),
        "int main(void) { return 1; }\n",
    )
    .unwrap();
    hf_harness::project_sources::write_link_units(
        &workspace,
        Some(&["parser.c".to_owned(), "tool.c".to_owned()]),
    )
    .unwrap();
    let retained = run(
        directory.path().to_str().unwrap(),
        harness.id,
        EngineKind::LibFuzzer,
        0,
    );
    store.insert_run(&retained).await.unwrap();
    let mut finding = crash(&retained, &target, CrashOrigin::Target);
    finding.input_path = directory.path().join("crash-input");
    std::fs::write(&finding.input_path, b"crash bytes").unwrap();
    store.upsert_crash(&finding).await.unwrap();

    let bundle = container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            EngineKind::LibFuzzer,
            TargetLanguage::C,
            Some(&finding.id.to_string()),
            &directory.path().join("reproduction"),
        )
        .await
        .unwrap();

    assert!(bundle.join("parser.c").is_file());
    assert!(bundle.join("tool.c").is_file());
    assert!(bundle.join("include/setup_once.h").is_file());
    assert!(
        !bundle.join("test/unrelated_test.c").exists(),
        "only the units the build links"
    );
    let manifest = std::fs::read_to_string(bundle.join("REPRODUCE.md")).unwrap();
    let build = manifest
        .split("## Build\n```sh\n")
        .nth(1)
        .and_then(|rest| rest.split("\n```").next())
        .unwrap();
    assert!(!build.contains("/work"), "{build}");
    assert!(
        build.contains("-I.") && build.contains("-I./include") && build.contains("-DHAVE_CONFIG_H"),
        "{build}"
    );
    assert!(
        build.contains("-Dmain="),
        "a program's main is renamed: {build}"
    );
    assert!(
        build.contains("./'parser.c'") && !build.contains("unrelated_test"),
        "{build}"
    );
}

/// The bundle of the latest finding of a harness `source` in `language`,
/// exported for `engine`; the project's workspace holds `workspace_files`.
async fn bundle_text(
    language: TargetLanguage,
    engine: EngineKind,
    source: &str,
    input: &[u8],
    workspace_files: &[(&str, &str)],
) -> (String, String) {
    bundle_text_of_run(
        language,
        engine,
        source,
        input,
        workspace_files,
        (1, "crash-input"),
    )
    .await
}

/// [`bundle_text`] for a finding of a run that was given `max_cpus` CPUs and
/// saved the input as `artifact`. An `artifact` that ends in `.min` is a
/// minimized input, as triage leaves one: the finding names it, and its
/// replay evidence names the `oom-` file the engine saved.
async fn bundle_text_of_run(
    language: TargetLanguage,
    engine: EngineKind,
    source: &str,
    input: &[u8],
    workspace_files: &[(&str, &str)],
    (max_cpus, artifact): (u32, &str),
) -> (String, String) {
    let (container, directory, mut target, mut harness) = fixture().await;
    target.project_root = directory.path().to_path_buf();
    target.language = language;
    harness.id = Uuid::new_v4();
    harness.language = language;
    harness.engine = engine;
    harness.source = source.to_owned();
    let store = container.store().unwrap();
    store.upsert_target(&target, Utc::now()).await.unwrap();
    store.upsert_harness(&harness).await.unwrap();
    let workspace = hf_service::workspace_dir(directory.path(), &target.symbol);
    std::fs::create_dir_all(&workspace).unwrap();
    for (name, contents) in workspace_files {
        std::fs::write(workspace.join(name), contents).unwrap();
    }
    let mut retained = run(directory.path().to_str().unwrap(), harness.id, engine, 0);
    if let Some(config) = retained.config.as_mut() {
        config.max_cpus = max_cpus;
    }
    store.insert_run(&retained).await.unwrap();
    let mut finding = crash(&retained, &target, CrashOrigin::Target);
    finding.input_path = directory.path().join(artifact);
    std::fs::write(&finding.input_path, input).unwrap();
    if Path::new(artifact)
        .extension()
        .is_some_and(|extension| extension == "min")
    {
        finding.minimized = true;
        finding.reproduction = Some(
            serde_json::from_value(serde_json::json!({
                "original_input": directory.path().join("oom-1a2b"),
                "original_sha256": "",
                "candidate_input": finding.input_path,
                "candidate_sha256": "",
                "binary_sha256": "",
                "image": "",
                "original": [],
                "candidate": [],
                "confirmed": true,
            }))
            .unwrap(),
        );
    }
    store.upsert_crash(&finding).await.unwrap();
    let bundle = container
        .export_repro_bundle_for_latest(
            directory.path(),
            &target.symbol,
            engine,
            language,
            Some(&finding.id.to_string()),
            &directory.path().join("reproduction"),
        )
        .await
        .unwrap();
    (
        std::fs::read_to_string(bundle.join("REPRODUCE.md")).unwrap(),
        std::fs::read_to_string(bundle.join("ADVISORY.md")).unwrap(),
    )
}

/// A harness that owns its input loop reads standard input outside its
/// fuzzer, so `./fuzz_bin crash_input` would wait on an empty terminal. The
/// bundle prints the replay the service itself runs.
#[tokio::test]
async fn a_persistent_harness_bundle_replays_it_on_standard_input() {
    let source = "__AFL_FUZZ_INIT();\nint main(void) {\n  __AFL_INIT();\n  \
                  while (__AFL_LOOP(1000)) { parse(__AFL_FUZZ_TESTCASE_BUF, \
                  __AFL_FUZZ_TESTCASE_LEN); }\n  return 0;\n}\n";
    let (reproduce, advisory) = bundle_text(
        TargetLanguage::C,
        EngineKind::AflPlusPlus,
        source,
        b"crash bytes",
        &[],
    )
    .await;
    let line = "ASAN_OPTIONS=handle_abort=1:detect_leaks=0 UBSAN_OPTIONS=handle_abort=1 \
                MSAN_OPTIONS=handle_abort=1 ./fuzz_bin crash_input < crash_input";
    for (name, text) in [("REPRODUCE.md", reproduce), ("ADVISORY.md", advisory)] {
        assert!(text.contains(line), "{name}: {text}");
        // The loop-owning harness is built without the libFuzzer driver, as
        // the run built it; the driver and the loop cannot link together.
        assert!(!text.contains("-fsanitize=fuzzer"), "{name}: {text}");
    }
}

/// AFL++ and honggfuzz fuzz with leak detection off and the service replays
/// their binaries the same way. The bundle's line carries that setting, so a
/// maintainer who fixes the crash in a target that leaks sees a clean run
/// where a plain `./fuzz_bin crash_input` ends with a `LeakSanitizer` report.
/// A libFuzzer binary keeps the plain line: a leak is one of its findings.
#[tokio::test]
async fn an_entry_point_bundle_runs_under_the_leak_setting_of_its_engine() {
    let source =
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n";
    for (engine, line) in [
        (
            EngineKind::AflPlusPlus,
            "ASAN_OPTIONS=detect_leaks=0 ./fuzz_bin crash_input",
        ),
        (
            EngineKind::Honggfuzz,
            "ASAN_OPTIONS=detect_leaks=0 ./fuzz_bin crash_input",
        ),
        (EngineKind::LibFuzzer, "./fuzz_bin crash_input"),
    ] {
        let (reproduce, advisory) =
            bundle_text(TargetLanguage::C, engine, source, b"crash bytes", &[]).await;
        for (name, text) in [("REPRODUCE.md", reproduce), ("ADVISORY.md", advisory)] {
            assert!(text.contains(line), "{engine:?} {name}: {text}");
            assert_eq!(
                text.contains("detect_leaks"),
                engine != EngineKind::LibFuzzer,
                "{engine:?} {name}: {text}"
            );
        }
    }
}

/// libFuzzer in fork mode (more than one CPU) fuzzes without leak detection,
/// so the bundle of such a run's finding turns it off like the service's own
/// replay of that binary.
#[tokio::test]
async fn a_bundle_of_a_fork_mode_libfuzzer_run_turns_leak_detection_off() {
    let source =
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n";
    let (reproduce, advisory) = bundle_text_of_run(
        TargetLanguage::C,
        EngineKind::LibFuzzer,
        source,
        b"crash bytes",
        &[],
        (4, "crash-input"),
    )
    .await;
    for (name, text) in [("REPRODUCE.md", reproduce), ("ADVISORY.md", advisory)] {
        assert!(
            text.contains("ASAN_OPTIONS=detect_leaks=0 ./fuzz_bin crash_input"),
            "{name}: {text}"
        );
    }
}

/// An out-of-memory input of libFuzzer shows only under a per-allocation
/// limit. The bundle carries the input as `crash_input`, so its run line has
/// to name the limit: `./fuzz_bin crash_input` exits 0 (measured 2026-12-23,
/// fuzz-sandbox 0.2.4). The finding is the same one after it was minimized,
/// when its input is named after the crash id, and the limit is the one the
/// run fuzzed under where that is below a replay's 1024 MiB.
#[tokio::test]
async fn a_bundle_of_an_out_of_memory_finding_runs_under_its_allocation_limit() {
    let source =
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n";
    // The run of the fixture was given 512 MiB: its own limit is three
    // quarters of one process's share.
    for (max_cpus, artifact, line) in [
        (1, "oom-1a2b", "./fuzz_bin -malloc_limit_mb=384 crash_input"),
        (
            1,
            "5e8625d4-e192-4be1-b084-e02b15da173b.min",
            "./fuzz_bin -malloc_limit_mb=384 crash_input",
        ),
        // Four processes share the memory, and fork mode looks for no leaks.
        (
            4,
            "oom-1a2b",
            "ASAN_OPTIONS=detect_leaks=0 ./fuzz_bin -malloc_limit_mb=96 crash_input",
        ),
    ] {
        let (reproduce, advisory) = bundle_text_of_run(
            TargetLanguage::C,
            EngineKind::LibFuzzer,
            source,
            b"O\x40\x06",
            &[],
            (max_cpus, artifact),
        )
        .await;
        for (name, text) in [("REPRODUCE.md", reproduce), ("ADVISORY.md", advisory)] {
            assert!(text.contains(line), "{artifact} in {name}: {text}");
        }
    }
}

/// A harness that owns its honggfuzz loop stops in `HonggfuzzFetchData` when
/// it is run by itself, so `./fuzz_bin crash_input` reproduces nothing. The
/// bundle replays the input under honggfuzz, as the service does.
#[tokio::test]
async fn a_honggfuzz_loop_harness_bundle_replays_it_under_honggfuzz() {
    let source = "#include <stddef.h>\n#include <stdint.h>\n\
                  extern void HF_ITER(const uint8_t **buf, size_t *len);\n\
                  int main(void) {\n  for (;;) {\n    const uint8_t *buf;\n    size_t len;\n    \
                  HF_ITER(&buf, &len);\n    parse(buf, len);\n  }\n}\n";
    let (reproduce, advisory) = bundle_text(
        TargetLanguage::C,
        EngineKind::Honggfuzz,
        source,
        b"crash bytes",
        &[],
    )
    .await;
    // Eleven bytes are reached by the third dry-run step (4, 8, 16).
    let replay = "honggfuzz --input replay/in --output replay/out --workspace /dev/shm \
                  --crashdir replay/out --report replay/out/HONGGFUZZ.REPORT.TXT --threads 1 \
                  --iterations 3 --mutations_per_run 0 --timeout 5 --exit_upon_crash \
                  --linux_keep_aslr -- ./fuzz_bin";
    for (name, text) in [("REPRODUCE.md", reproduce), ("ADVISORY.md", advisory)] {
        assert!(text.contains(replay), "{name}: {text}");
        assert!(
            text.contains("cp crash_input replay/in/input"),
            "{name}: {text}"
        );
        assert!(!text.contains("./fuzz_bin crash_input"), "{name}: {text}");
        assert!(text.contains("hfuzz-cc"), "{name}: {text}");
    }
}

#[cfg(feature = "go-native-fuzzing")]
#[tokio::test]
async fn a_go_bundle_replays_the_saved_input_by_name() {
    let source = "// oxfuzz:package-dir internal/parse\npackage parse\n\n\
                  func FuzzParsePacket(f *testing.F) {\n}\n";
    let (reproduce, advisory) = bundle_text(
        TargetLanguage::Go,
        EngineKind::GoNative,
        source,
        b"go test fuzz v1\n[]byte(\"x\")\n",
        &[],
    )
    .await;
    for (name, text) in [("REPRODUCE.md", reproduce), ("ADVISORY.md", advisory)] {
        assert!(
            text.contains("go test -c '-fuzz=^FuzzParsePacket$' -o ./fuzz_bin ./internal/parse"),
            "{name}: {text}"
        );
        assert!(
            text.contains("./fuzz_bin '-test.run=^FuzzParsePacket$/^crash_input$' -test.v"),
            "{name}: {text}"
        );
        assert!(!text.contains("python3 -I"), "{name}: {text}");
        assert!(!text.contains("./fuzz_bin crash_input"), "{name}: {text}");
    }
}

#[cfg(feature = "python-atheris")]
#[tokio::test]
async fn a_python_bundle_runs_the_script_and_says_what_it_lacks() {
    let (reproduce, advisory) = bundle_text(
        TargetLanguage::Python,
        EngineKind::Atheris,
        "#!/usr/bin/python3 -I\n",
        b"crash bytes",
        &[],
    )
    .await;
    for (name, text) in [("REPRODUCE.md", reproduce), ("ADVISORY.md", advisory)] {
        assert!(
            text.contains("python3 -I harness.py crash_input"),
            "{name}: {text}"
        );
        assert!(text.contains("pip install atheris=="), "{name}: {text}");
        assert!(text.contains("not the project"), "{name}: {text}");
        assert!(!text.contains("python3 -I harness.py -o"), "{name}: {text}");
    }
}

/// Atheris hands its arguments to the libFuzzer inside it, and the service
/// replays an out-of-memory finding of it under the limit the run held one
/// process to: three quarters of the 512 MiB of the fixture's run, whatever
/// its CPU allocation, since a launcher runs one process. The Python steps
/// ran the harness plainly.
#[cfg(feature = "python-atheris")]
#[tokio::test]
async fn a_python_bundle_runs_the_script_under_the_settings_of_the_service_replay() {
    let (reproduce, _) = bundle_text_of_run(
        TargetLanguage::Python,
        EngineKind::Atheris,
        "#!/usr/bin/python3 -I\n",
        b"O\x40\x06",
        &[],
        (4, "oom-1a2b"),
    )
    .await;
    assert!(
        reproduce.contains("python3 -I harness.py -malloc_limit_mb=384 crash_input"),
        "{reproduce}"
    );
    assert!(!reproduce.contains("ASAN_OPTIONS"), "{reproduce}");
}

#[cfg(feature = "jvm-jazzer")]
#[tokio::test]
async fn a_java_bundle_starts_jazzer_on_the_compiled_class() {
    let (reproduce, _) = bundle_text(
        TargetLanguage::Java,
        EngineKind::Jazzer,
        "public final class OxfuzzFuzzTarget {}\n",
        b"crash bytes",
        &[],
    )
    .await;
    assert!(
        reproduce.contains("--target_class=OxfuzzFuzzTarget"),
        "{reproduce}"
    );
    assert!(
        reproduce.contains("javac -proc:none -nowarn"),
        "{reproduce}"
    );
    assert!(
        !reproduce.contains("javac -proc:none -nowarn -encoding UTF-8 OxfuzzFuzzTarget.java"),
        "{reproduce}"
    );
    assert!(reproduce.contains("not the project"), "{reproduce}");
}

#[cfg(feature = "js-jazzer")]
#[tokio::test]
async fn a_javascript_bundle_provides_the_launcher_its_harness_starts() {
    let (reproduce, _) = bundle_text(
        TargetLanguage::JavaScript,
        EngineKind::JazzerJs,
        "#!/bin/sh\n",
        b"crash bytes",
        &[],
    )
    .await;
    assert!(
        reproduce.contains("sh ./harness.mjs crash_input"),
        "{reproduce}"
    );
    assert!(reproduce.contains("@jazzer.js/core@"), "{reproduce}");
    assert!(reproduce.contains("not the project"), "{reproduce}");
}

#[tokio::test]
async fn a_rust_bundle_lays_out_the_cargo_fuzz_crate_the_service_builds() {
    let (reproduce, _) = bundle_text(
        TargetLanguage::Rust,
        EngineKind::LibFuzzer,
        "#![no_main]\n",
        b"crash bytes",
        &[(
            "Cargo.toml",
            "[package]\nname = \"libfoo\"\nversion = \"0.1.0\"\n",
        )],
    )
    .await;
    assert!(
        reproduce.contains("cargo +nightly fuzz build fuzz_bin"),
        "{reproduce}"
    );
    assert!(
        reproduce.contains("cp harness.rs fuzz/fuzz_targets/fuzz_bin.rs"),
        "{reproduce}"
    );
    assert!(reproduce.contains("[dependencies.libfoo]"), "{reproduce}");
    assert!(
        reproduce.contains("./fuzz/target/*/release/fuzz_bin crash_input"),
        "{reproduce}"
    );
    assert!(!reproduce.contains("cargo fuzz build -o"), "{reproduce}");
}

/// A cargo-fuzz binary is a libFuzzer binary, and the service replays an
/// out-of-memory finding of it under the limit, and a finding of a fork-mode
/// run without leak detection. The Rust steps ran the binary plainly.
#[tokio::test]
async fn a_rust_bundle_runs_the_binary_under_the_settings_of_the_service_replay() {
    let (reproduce, _) = bundle_text_of_run(
        TargetLanguage::Rust,
        EngineKind::LibFuzzer,
        "#![no_main]\n",
        b"O\x40\x06",
        &[(
            "Cargo.toml",
            "[package]\nname = \"libfoo\"\nversion = \"0.1.0\"\n",
        )],
        (4, "oom-1a2b"),
    )
    .await;
    // Four processes share the 512 MiB of the fixture's run.
    assert!(
        reproduce.contains(
            "ASAN_OPTIONS=detect_leaks=0 ./fuzz/target/*/release/fuzz_bin \
             -malloc_limit_mb=96 crash_input"
        ),
        "{reproduce}"
    );
}
