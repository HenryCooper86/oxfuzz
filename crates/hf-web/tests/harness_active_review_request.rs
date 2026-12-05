//! The active-review route answers for a target without naming an engine.
use axum::{
    body::Body,
    http::{header, Method, Request, StatusCode},
};
use hf_web::{build_with_state_and_security, AppState, WebSecurityConfig};
use tower::ServiceExt;

#[tokio::test]
async fn active_review_takes_project_and_target_only() {
    let root = tempfile::tempdir().unwrap();
    let container = hf_service::ServiceContainer::stubbed()
        .with_store_path(root.path().join("active-review.db"))
        .await
        .expect("test persistence");
    let security =
        WebSecurityConfig::new(None, true, Vec::new(), vec![root.path().to_path_buf()]).unwrap();
    let app = build_with_state_and_security(AppState::new(container), security);
    let response = app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/harness/active-review")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::json!({"project": root.path(), "target": "parse_entry"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}
