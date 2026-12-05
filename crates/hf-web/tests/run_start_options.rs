//! `POST /runs/start` carries the same per-run options as the desktop command.
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use hf_web::{build_with_state_and_security, AppState, WebSecurityConfig};
use tower::ServiceExt;

async fn start_error(extra: serde_json::Value, engine: &str) -> (StatusCode, String) {
    let root = tempfile::tempdir().unwrap();
    let container = hf_service::ServiceContainer::stubbed()
        .with_store_path(root.path().join("run-start-options.db"))
        .await
        .expect("test persistence");
    let security =
        WebSecurityConfig::new(None, true, Vec::new(), vec![root.path().to_path_buf()]).unwrap();
    let app = build_with_state_and_security(AppState::new(container), security);
    let mut body = serde_json::json!({
        "project": root.path(),
        "target": "parse_entry",
        "engine": engine,
        "duration_secs": 60
    });
    for (key, value) in extra.as_object().unwrap() {
        body[key] = value.clone();
    }
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/runs/start")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 8192)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (
        status,
        json["error"].as_str().unwrap_or_default().to_owned(),
    )
}

#[tokio::test]
async fn cpus_reach_the_service_policy() {
    let (status, error) = start_error(serde_json::json!({"cpus": 1_000_000}), "libfuzzer").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error.contains("cpu allocation"), "{error}");
}

#[tokio::test]
async fn cmplog_reaches_the_service_policy() {
    let (status, error) = start_error(serde_json::json!({"cmplog": true}), "libfuzzer").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error.contains("cmplog"), "{error}");
}

#[tokio::test]
async fn timeout_reaches_the_service_policy() {
    let (status, error) = start_error(serde_json::json!({"timeout_ms": 0}), "libfuzzer").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error.contains("timeout"), "{error}");
}

#[tokio::test]
async fn an_unknown_sanitizer_is_rejected_before_launch() {
    let (status, error) = start_error(serde_json::json!({"sanitizer": "bogus"}), "libfuzzer").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error.contains("unknown sanitizer"), "{error}");
}
