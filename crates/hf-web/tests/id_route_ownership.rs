//! Routes addressed by run id, crash id or operation id must authorize the
//! project that owns the record, like the project-addressed routes do.
#![cfg(any(
    feature = "proof-carrying",
    feature = "oracle-studio",
    feature = "patch-to-proof"
))]

use std::sync::Arc;

use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use hf_service::test_support::{RunRecord, RunStatus, Store};
use serde_json::json;
use tower::ServiceExt;

struct Fixture {
    app: axum::Router,
    #[cfg(feature = "proof-carrying")]
    outside_run: uuid::Uuid,
    #[cfg(any(feature = "oracle-studio", feature = "patch-to-proof"))]
    outside_crash: uuid::Uuid,
    _dirs: (tempfile::TempDir, tempfile::TempDir),
}

async fn fixture() -> Fixture {
    let approved = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let store = Arc::new(
        Store::connect(approved.path().join("records.db"))
            .await
            .unwrap(),
    );
    let mut run = RunRecord::new(
        outside.path().to_string_lossy(),
        hf_service::EngineKind::LibFuzzer,
        None,
        chrono::Utc::now(),
    );
    run.status = RunStatus::Done;
    store.insert_run(&run).await.unwrap();
    let crash: hf_core::crash::Crash = serde_json::from_value(json!({
        "id": uuid::Uuid::new_v4(),
        "run_id": run.id,
        "target_id": uuid::Uuid::new_v4(),
        "input_path": outside.path().join("crash-1"),
        "stack_signature": "sig",
        "kind": "Asan",
        "summary": "heap-buffer-overflow",
        "minimized": false,
        "bug_report": null,
    }))
    .unwrap();
    store
        .upsert_crashes(std::slice::from_ref(&crash))
        .await
        .unwrap();
    let container = hf_service::ServiceContainer::stubbed().with_store(store);
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![approved.path().to_path_buf()])
            .unwrap();
    let app = hf_web::build_with_state_and_security(hf_web::AppState::new(container), security);
    Fixture {
        app,
        #[cfg(feature = "proof-carrying")]
        outside_run: run.id,
        #[cfg(any(feature = "oracle-studio", feature = "patch-to-proof"))]
        outside_crash: crash.id,
        _dirs: (approved, outside),
    }
}

async fn assert_forbidden(app: &axum::Router, method: Method, uri: &str, body: serde_json::Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN, "{uri}");
}

#[cfg(feature = "proof-carrying")]
#[tokio::test]
async fn run_id_evidence_routes_reject_a_run_outside_approved_roots() {
    let fx = fixture().await;
    assert_forbidden(
        &fx.app,
        Method::POST,
        "/campaign/evidence",
        json!({"run_id": fx.outside_run, "compute_usd_per_hour": 1.0, "model_cost_usd": 0.0}),
    )
    .await;
}

#[cfg(feature = "oracle-studio")]
#[tokio::test]
async fn oracle_violation_rejects_a_crash_outside_approved_roots() {
    let fx = fixture().await;
    assert_forbidden(
        &fx.app,
        Method::GET,
        &format!("/findings/{}/oracle-violation", fx.outside_crash),
        json!({}),
    )
    .await;
}

#[cfg(feature = "patch-to-proof")]
#[tokio::test]
async fn remediation_routes_reject_a_run_or_crash_outside_approved_roots() {
    let fx = fixture().await;
    assert_forbidden(
        &fx.app,
        Method::GET,
        &format!("/findings/{}/remediation", fx.outside_crash),
        json!({}),
    )
    .await;
    assert_forbidden(
        &fx.app,
        Method::POST,
        "/remediation/operations",
        json!({
            "run_id": fx.outside_run,
            "finding_id": fx.outside_crash,
            "patch": "",
            "follow_up_fuzz_seconds": 0,
            "pricing": {"compute_usd_per_hour": 1.0, "model_cost_usd": 0.0},
        }),
    )
    .await;
}

/// Start a crash scan of `project` that stays registered until the returned
/// sender is dropped: its first progress report blocks the scan.
async fn held_scan(
    container: &hf_service::ServiceContainer,
    project: &std::path::Path,
) -> (
    uuid::Uuid,
    std::sync::mpsc::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let id = uuid::Uuid::new_v4();
    let (registered, on_registered) = tokio::sync::oneshot::channel::<()>();
    let (release, on_release) = std::sync::mpsc::channel::<()>();
    let hold = std::sync::Mutex::new(Some((registered, on_release)));
    let listener = Arc::new(move |_: hf_service::ScanProgress| {
        let first = hold.lock().unwrap().take();
        if let Some((registered, on_release)) = first {
            // The test is waiting for this signal; it cannot have gone away.
            registered.send(()).unwrap();
            // Either a release or the sender being dropped ends the hold.
            let _released = on_release.recv();
        }
    });
    let scan = {
        let container = container.clone();
        let project = project.to_path_buf();
        tokio::spawn(async move {
            // The scan finds no run to classify; only its registration matters.
            let _outcome = container
                .scan_crashes(&project, "parse", id, listener)
                .await;
        })
    };
    on_registered.await.unwrap();
    (id, release, scan)
}

/// A crash scan is addressed by its id alone; cancelling one must authorize
/// the project it scans.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn crash_scan_cancel_rejects_a_scan_outside_approved_roots() {
    let approved = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let container = hf_service::ServiceContainer::stubbed();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![approved.path().to_path_buf()])
            .unwrap();
    let app =
        hf_web::build_with_state_and_security(hf_web::AppState::new(container.clone()), security);
    let (outside_scan, outside_release, outside_task) = held_scan(&container, outside.path()).await;
    let (inside_scan, inside_release, inside_task) = held_scan(&container, approved.path()).await;

    assert_forbidden(
        &app,
        Method::POST,
        &format!("/crashes/scans/{outside_scan}/cancel"),
        json!({}),
    )
    .await;
    for (id, outcome) in [
        (inside_scan, "accepted"),
        (uuid::Uuid::new_v4(), "not_running"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(format!("/crashes/scans/{id}/cancel"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 1024)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            outcome
        );
    }

    drop((outside_release, inside_release));
    outside_task.await.unwrap();
    inside_task.await.unwrap();
}
