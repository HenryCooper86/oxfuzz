//! The harness draft and compile routes accept the build options the desktop
//! commands take.
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use hf_web::{build_with_state_and_security, AppState, WebSecurityConfig};
use tower::ServiceExt;

async fn post(uri: &str, extra: serde_json::Value) -> (StatusCode, String) {
    let root = tempfile::tempdir().unwrap();
    let container = hf_service::ServiceContainer::stubbed()
        .with_store_path(root.path().join("harness-build-options.db"))
        .await
        .expect("test persistence");
    let security =
        WebSecurityConfig::new(None, true, Vec::new(), vec![root.path().to_path_buf()]).unwrap();
    let app = build_with_state_and_security(AppState::new(container), security);
    let mut body = serde_json::json!({
        "project": root.path(),
        "target": "parse_entry",
        "engine": "libfuzzer",
        "source": "int main(void) { return 0; }"
    });
    for (key, value) in extra.as_object().unwrap() {
        body[key] = value.clone();
    }
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 16384)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
    (
        status,
        json["error"].as_str().unwrap_or_default().to_owned(),
    )
}

#[tokio::test]
async fn draft_reads_the_build_sanitizer() {
    let (status, error) = post(
        "/harness/draft",
        serde_json::json!({"build": {"sanitizer": "bogus"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error.contains("unknown sanitizer"), "{error}");
}

#[tokio::test]
async fn compile_reads_the_build_sanitizer() {
    let (status, error) = post(
        "/harness/compile",
        serde_json::json!({"build": {"sanitizer": "bogus"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(error.contains("unknown sanitizer"), "{error}");
}
