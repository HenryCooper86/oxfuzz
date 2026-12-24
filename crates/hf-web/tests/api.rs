//! Tests for the REST API.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use tower::ServiceExt;

#[test]
fn production_manifest_does_not_depend_on_domain_or_runtime_crates() {
    let manifest = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
    )
    .expect("read hf-web manifest");
    let manifest = manifest
        .parse::<toml::Value>()
        .expect("parse hf-web manifest");
    let dependencies = manifest["dependencies"]
        .as_table()
        .expect("hf-web production dependencies");
    let forbidden = [
        "hf-core",
        "hf-runtime",
        "hf-harness",
        "hf-discovery",
        "hf-corpus",
        "hf-crash",
        "hf-agent",
    ];

    for crate_name in forbidden {
        assert!(
            !dependencies.contains_key(crate_name),
            "hf-web production code must go through hf-service, but depends directly on {crate_name}"
        );
    }
}

/// These integration tests exercise endpoints without a bearer token, so they
/// run in the explicit unauthenticated local-dev mode. Setting the same value
/// in every test (and never `HF_WEB_TOKEN`) keeps the process-global env
/// consistent regardless of test execution order. The fail-closed auth logic
/// itself is covered by the pure `auth_tests` unit tests in `router.rs`.
fn allow_open_dev_mode() {
    // SAFETY: tests in this binary only ever set this to "1" and never set
    // HF_WEB_TOKEN, so there is no conflicting concurrent mutation.
    unsafe {
        std::env::set_var("HF_WEB_TOKEN_OPTIONAL", "1");
    }
}

#[tokio::test]
async fn oversized_json_request_is_rejected_before_handler_execution() {
    allow_open_dev_mode();
    let oversized = serde_json::json!({"project": "x".repeat(1024 * 1024)});

    let response = hf_web::router::build()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/projects/select")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&oversized).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

struct WebRecoveryFixture {
    recovery: hf_service::test_support::OneTimeRecoveryTestFixture,
    app: axum::Router,
}

impl WebRecoveryFixture {
    fn app(&self) -> axum::Router {
        self.app.clone()
    }

    async fn stop(&self) {
        self.recovery.scheduler().stop().await;
    }
}

async fn web_scheduler_with_occurrence(expired: bool) -> WebRecoveryFixture {
    let recovery = hf_service::test_support::one_time_recovery_fixture(expired)
        .await
        .unwrap();
    let app = hf_web::build_with_state_and_security(
        hf_web::router::AppState::new(recovery.container()).with_scheduler(recovery.scheduler()),
        hf_web::WebSecurityConfig::new(
            None,
            true,
            Vec::new(),
            vec![recovery.directory_path().to_path_buf()],
        )
        .unwrap(),
    );
    WebRecoveryFixture { recovery, app }
}

#[tokio::test]
async fn schedule_recovery_list_and_acknowledge_preserve_service_dto() {
    allow_open_dev_mode();
    let fixture = web_scheduler_with_occurrence(true).await;
    let app = fixture.app();

    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/schedule/recovery")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(listed.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(listed.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body[0]["occurrence_id"], "occ-web");
    assert_eq!(body[0]["state"], "running");

    let acknowledged = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule/recovery/occ-web/acknowledge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(acknowledged.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(acknowledged.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["state"], "cancelled");
    fixture.stop().await;
}

#[tokio::test]
async fn recovery_mutation_without_scheduler_is_unavailable() {
    allow_open_dev_mode();
    let response = hf_web::router::build()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule/recovery/occ-1/acknowledge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["code"], "unavailable");
    assert_eq!(
        body["error"],
        "one-time recovery is temporarily unavailable"
    );
}

#[tokio::test]
async fn schedule_recovery_acknowledge_maps_missing_and_live_conflicts() {
    allow_open_dev_mode();
    let fixture = web_scheduler_with_occurrence(false).await;
    let app = fixture.app();
    let live = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule/recovery/occ-web/acknowledge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(live.status(), StatusCode::CONFLICT);
    let live_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(live.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(live_body["code"], "conflict");
    assert_eq!(
        live_body["error"],
        "one-time recovery occurrence cannot be acknowledged"
    );

    let missing = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule/recovery/missing/acknowledge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    let missing_body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(missing.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(missing_body["code"], "not_found");
    assert_eq!(
        missing_body["error"],
        "one-time recovery occurrence was not found"
    );
    fixture.stop().await;
}

#[tokio::test]
async fn schedule_recovery_persistence_failure_redacts_the_host_path() {
    allow_open_dev_mode();
    let fixture = web_scheduler_with_occurrence(true).await;
    std::fs::remove_file(fixture.recovery.schedules_path()).unwrap();
    std::fs::create_dir(fixture.recovery.schedules_path()).unwrap();

    let response = fixture
        .app()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule/recovery/occ-web/acknowledge")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["code"], "unavailable");
    assert_eq!(
        body["error"],
        "one-time recovery is temporarily unavailable"
    );
    let public_body = body.to_string();
    assert!(!public_body.contains("PRIVATE_PATH_MARKER"));
    assert!(!public_body.contains(fixture.recovery.directory_path().to_string_lossy().as_ref()));
    fixture.stop().await;
}

#[tokio::test]
async fn health_returns_ok() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn discover_returns_json() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("tests")
        .join("fixtures")
        .join("sample_c");
    let body = serde_json::json!({
        "project": fixture,
        "lang": "c"
    });
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/discover")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert!(
        json["candidates"].is_array(),
        "response should have candidates array"
    );
    assert!(
        !json["candidates"].as_array().unwrap().is_empty(),
        "fixture project should have candidates"
    );
}

#[tokio::test]
#[cfg(not(feature = "semgrep-enrichment"))]
async fn semgrep_routes_are_absent_without_the_feature() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    for (method, uri) in [
        ("POST", "/semgrep/enrich"),
        (
            "GET",
            "/semgrep/enrich/00000000-0000-0000-0000-000000000001",
        ),
        (
            "POST",
            "/semgrep/enrich/00000000-0000-0000-0000-000000000001/cancel",
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .method(method)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}

#[tokio::test]
#[cfg(not(feature = "semgrep-enrichment"))]
async fn semgrep_availability_is_false_without_the_feature() {
    allow_open_dev_mode();
    let response = hf_web::router::build()
        .oneshot(
            Request::builder()
                .uri("/semgrep/available")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 32)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        false
    );
}

// The Semgrep journal is unix-only and every enrichment fails closed as
// Unsupported elsewhere, so a Windows host must not advertise the capability
// even with the feature compiled in.
#[tokio::test]
#[cfg(all(feature = "semgrep-enrichment", not(unix)))]
async fn semgrep_availability_is_false_off_unix_despite_the_feature() {
    allow_open_dev_mode();
    let response = hf_web::router::build()
        .oneshot(
            Request::builder()
                .uri("/semgrep/available")
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 32)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
        false
    );
}

#[tokio::test]
async fn policy_decisions_returns_a_json_array() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/policy/decisions?limit=5")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert!(
        json.is_array(),
        "policy decisions should return an array, got {json}"
    );
}

#[tokio::test]
async fn corpus_list_returns_json() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/corpus/list")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"project": ".", "target": "x"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body_bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap();
    assert!(json.is_array(), "corpus list should return array");
}

/// POST a JSON body to `uri` and return (status, parsed-json).
async fn post_json(uri: &str, body: serde_json::Value) -> (StatusCode, serde_json::Value) {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri(uri)
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

#[tokio::test]
async fn create_session_without_db_returns_null() {
    // No database in the bare test state -> create returns null, not an error.
    let (status, json) = post_json("/chat/session", serde_json::json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert!(json.is_null(), "expected null session id, got {json}");
}

#[tokio::test]
async fn chat_history_without_db_reports_persistence_error() {
    let (status, json) = post_json("/chat/history", serde_json::json!({"session_id": "s1"})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(json["error"]
        .as_str()
        .is_some_and(|error| error.contains("chat persistence")));
}

#[tokio::test]
async fn config_conversion_endpoints_round_trip_json_and_toml() {
    let (status, json) = post_json(
        "/config/toml_to_value",
        serde_json::json!({"content": "enabled = true"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["enabled"], true);

    let (status, json) = post_json(
        "/config/value_to_toml",
        serde_json::json!({"value": {"enabled": true}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json, "enabled = true\n");
}

#[tokio::test]
async fn fuzzing_config_endpoint_returns_the_service_validated_policy() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/config/fuzzing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024)
        .await
        .unwrap();
    let policy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(policy["enabled_engines"].is_array());
    assert!(policy["default_engine"].is_string());
    assert!(policy["default_duration_secs"].is_number());
    assert!(policy["sandbox"]["max_mem_mb"].is_number());
    assert!(policy["sandbox"]["max_cpus"].is_number());
    assert!(policy["sandbox"]["max_duration_secs"].is_number());
}

#[tokio::test]
async fn agent_and_skill_registries_have_web_crud_parity() {
    allow_open_dev_mode();
    let registry_root = tempfile::tempdir().unwrap();
    std::env::set_var("HF_CONFIG_DIR", registry_root.path());
    let app = hf_web::router::build();

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/agents")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024)
        .await
        .unwrap();
    let agents: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
    let mut agent = agents.first().expect("shipped agents").clone();
    agent["id"] = "web-release-agent".into();
    agent["name"] = "Web Release Agent".into();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/agents/save")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "definition": agent }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(registry_root
        .path()
        .join("agents/web-release-agent.toml")
        .is_file());

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/skills")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 128 * 1024)
        .await
        .unwrap();
    let skills: Vec<serde_json::Value> = serde_json::from_slice(&bytes).unwrap();
    let mut skill = skills.first().expect("shipped skills").clone();
    skill["name"] = "web-release-skill".into();
    skill["description"] = "Web registry parity".into();
    skill["body"] = "Retain release evidence.".into();
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/skills/save")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "definition": skill }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(registry_root
        .path()
        .join("skills/web-release-skill/root.md")
        .is_file());

    for (uri, body) in [
        (
            "/agents/delete",
            serde_json::json!({ "id": "web-release-agent" }),
        ),
        (
            "/skills/delete",
            serde_json::json!({ "name": "web-release-skill" }),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .method("POST")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }
    assert!(!registry_root
        .path()
        .join("agents/web-release-agent.toml")
        .exists());
    assert!(!registry_root
        .path()
        .join("skills/web-release-skill")
        .exists());
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_config_endpoint_round_trips_only_the_typed_policy() {
    allow_open_dev_mode();
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("oxfuzz.toml"),
        "coverage_stagnation_secs = 77\n",
    )
    .unwrap();
    let app = hf_web::router::build_with_state(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed())
            .with_integration_config_dir(directory.path()),
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/config/automotive")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let mut policy: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    // The subsystem is enabled by default; physical bench stays off. Toggle the
    // master switch to prove the typed policy round-trips a change back out.
    assert_eq!(policy["enabled"], true);
    assert_eq!(policy["physical_bench"]["enabled"], false);
    policy["enabled"] = serde_json::Value::Bool(false);

    let response = app
        .oneshot(
            Request::builder()
                .uri("/config/automotive")
                .method("PUT")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "settings": policy }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(saved["enabled"], false);
    let raw = std::fs::read_to_string(directory.path().join("oxfuzz.toml")).unwrap();
    assert!(raw.contains("coverage_stagnation_secs = 77"));
    assert!(raw.contains("[automotive]"));
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_capture_route_rejects_files_outside_the_approved_project() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let outside = directory.path().join("outside.pcap");
    std::fs::write(&outside, b"not accessible to the web route").unwrap();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![project.clone()]).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/automotive/analyze-capture")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "project_root": project,
                        "protocol": "uds",
                        "capture_path": outside,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

/// `/automotive/analyze` was a second spelling of `/automotive/analyze-capture`
/// that no client, test or document used; one path names the operation.
#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_analyze_has_one_route_path() {
    let security = hf_web::WebSecurityConfig::new(None, true, Vec::new(), Vec::new()).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/automotive/analyze")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_import_route_analyzes_an_in_project_capture() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let capture = project.join("trace.log");
    std::fs::write(
        &capture,
        "(1.000000) can0 123#DEADBEEF\n(1.100000) can0 123#DEADBE00\n",
    )
    .unwrap();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![project.clone()]).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/automotive/import-capture")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "project_root": project,
                        "format": "candump",
                        "capture_path": capture,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(value["frame_count"], 2);
    assert_eq!(value["unique_ids"], 1);
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_import_route_rejects_files_outside_the_project() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    std::fs::create_dir(&project).unwrap();
    let outside = directory.path().join("outside.log");
    std::fs::write(&outside, "(1.0) can0 123#00\n").unwrap();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![project.clone()]).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );

    let response = app
        .oneshot(
            Request::builder()
                .uri("/automotive/import-capture")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "project_root": project,
                        "format": "candump",
                        "capture_path": outside,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_replay_route_is_typed_and_rejects_an_incomplete_request() {
    allow_open_dev_mode();
    let app = hf_web::router::build_with_state(hf_web::router::AppState::new(
        hf_service::ServiceContainer::stubbed(),
    ));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/automotive/replay")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

/// An approved project root for the state-corpus routes: `approve_project`
/// needs a real directory, so every fixture hands it one.
#[cfg(feature = "automotive-scapy")]
fn automotive_corpus_project() -> (tempfile::TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("project");
    std::fs::create_dir(&project).unwrap();
    (directory, project)
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_state_corpus_routes_are_typed_and_reject_an_incomplete_request() {
    allow_open_dev_mode();
    let (_dir, project) = automotive_corpus_project();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![project.clone()]).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );

    // The two write routes take JSON bodies; an empty object fails typed
    // deserialization before any gate or store runs.
    let body_cases = [
        "/automotive/state-corpus/promote",
        "/automotive/state-corpus",
    ];
    for uri in body_cases {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .method("POST")
                    .header("content-type", "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            StatusCode::UNPROCESSABLE_ENTITY,
            "{uri} must parse its typed request"
        );
    }

    // The two read routes take query parameters; a missing project_root is
    // rejected by typed deserialization, not by the project gate.
    let operation_path = format!("/automotive/operation/{}", uuid::Uuid::new_v4());
    for path in ["/automotive/state-corpus", operation_path.as_str()] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .method("GET")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        // A `Query` rejection is 400 where a `Json` rejection is 422; what
        // matters is that neither reaches the project gate or the store.
        let status = response.status();
        assert!(
            status == StatusCode::BAD_REQUEST || status == StatusCode::UNPROCESSABLE_ENTITY,
            "{path} must parse its typed request, got {status}"
        );
    }
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_operation_route_never_reads_outside_the_approved_project() {
    allow_open_dev_mode();
    let (_directory, project) = automotive_corpus_project();
    let outside_project =
        std::env::temp_dir().join(format!("oxfuzz-denied-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&outside_project).unwrap();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![outside_project]).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );

    // A valid operation id against a project this server does not serve: the
    // project gate refuses before the store is consulted.
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/automotive/operation/{}?project_root={}",
                    uuid::Uuid::new_v4(),
                    project.display()
                ))
                .method("GET")
                .header("content-type", "application/json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_state_corpus_routes_reach_the_service_boundary() {
    allow_open_dev_mode();

    let (_directory, project) = automotive_corpus_project();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![project.clone()]).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/automotive/state-corpus")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "project_root": project }).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    // The stubbed container has no evidence store: reaching it proves the body
    // parsed and the project was approved, and the missing store surfaces as its
    // classified status rather than a parse or gate error.
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

    let (_directory, project) = automotive_corpus_project();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![project.clone()]).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/automotive/operation/{}?project_root={}",
                    uuid::Uuid::new_v4(),
                    project.display()
                ))
                .method("GET")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
}

#[cfg(feature = "automotive-scapy")]
#[tokio::test]
async fn automotive_report_route_is_typed_and_rejects_an_incomplete_request() {
    allow_open_dev_mode();
    let app = hf_web::router::build_with_state(hf_web::router::AppState::new(
        hf_service::ServiceContainer::stubbed(),
    ));

    let response = app
        .oneshot(
            Request::builder()
                .uri("/automotive/report")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn system_status_returns_json_flags() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/system/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(json["docker"].is_boolean());
    assert!(json["sandbox_image"].is_boolean());
    let retired_status_key = hf_service::RETIRED_ENGINE_ID;
    assert!(json.get(retired_status_key).is_none());
    for key in ["libfuzzer", "aflplusplus", "honggfuzz", "syzkaller"] {
        assert!(json[key].is_boolean(), "{key}");
    }
}

#[tokio::test]
async fn retired_engine_is_rejected_with_actionable_api_error() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let retired_engine_id = hf_service::RETIRED_ENGINE_ID;
    let response = app
        .oneshot(
            Request::builder()
                .uri("/harness/promote")
                .method("POST")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "project": "/project",
                        "target": "parse",
                        "engine": retired_engine_id,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&body).contains("has been retired"));
}

#[tokio::test]
async fn diagnostics_cost_summary_reports_the_current_web_session() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/diagnostics/cost")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["calls"], 0);
    assert_eq!(json["cost_usd"], 0.0);
    assert!(json["by_model"].is_array());
}

#[tokio::test]
async fn knowledge_search_unindexed_returns_empty_array() {
    let (status, json) = post_json(
        "/knowledge/search",
        serde_json::json!({"project": ".", "query": "anything"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(json.is_array(), "search should return an array");
}

#[tokio::test]
async fn knowledge_stats_unindexed_reports_not_indexed() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/knowledge/stats?project=.")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json["indexed"], false);
    assert_eq!(json["files"], 0);
    assert_eq!(json["chunks"], 0);
    assert!(json["documents"].is_number());
    assert!(
        json["configured"]["retrieval_strategy"].is_string(),
        "config summary carries the active strategy"
    );
    assert!(json["configured"]["chunk_max_tokens"].is_number());
}

#[tokio::test]
async fn knowledge_stats_rejects_a_path_outside_the_allowlist() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/knowledge/stats?project=/etc")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn workbench_dashboard_without_db_returns_empty_summary() {
    let (status, json) = post_json(
        "/workbench/dashboard",
        serde_json::json!({"project": ".", "target": "parse_packet"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json["totals"]["targets"], 0);
    assert!(json["next_actions"].is_array());
}

#[cfg(feature = "triage-disposition")]
#[tokio::test]
async fn finding_review_routes_require_an_approved_project_and_do_not_start_work() {
    let (status, json) = post_json(
        "/findings/review",
        serde_json::json!({"project": ".", "filter": {"origin": "target"}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(json
        .to_string()
        .contains("finding review requires persistent storage"));

    allow_open_dev_mode();
    let app = hf_web::router::build();
    let response = app
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/findings/{}/review?project=/etc",
                    uuid::Uuid::new_v4()
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);

    let response = hf_web::router::build()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/findings/{}/usage-review", uuid::Uuid::new_v4()))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({"project": "/etc", "accepted": true}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn report_drafts_can_be_saved_listed_and_deleted() {
    let reports = tempfile::tempdir().unwrap();
    // SAFETY: this integration test owns the report-dir override for the
    // duration of the process and uses a unique temp directory.
    unsafe {
        std::env::set_var("HF_REPORTS_DIR", reports.path());
    }

    // The draft names an owner the router actually approves: `/reports/save`
    // authorizes an explicit project against the web project policy, so the
    // owner must be a real directory inside that policy's roots.
    let project = tempfile::tempdir().unwrap();
    let security =
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![project.path().to_path_buf()])
            .unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        security,
    );

    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/reports/save")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "title": "Parser campaign",
                        "project": project.path(),
                        "target": "parse_packet",
                        "status": "Draft",
                        "content": "# Parser campaign\n\nFinding details."
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let id = saved["id"].as_str().unwrap();
    assert_eq!(saved["title"], "Parser campaign");
    assert_eq!(saved["project"], "<redacted-path>");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/reports")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let listing: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(listing.as_array().map(Vec::len), Some(1));
    assert_eq!(listing[0]["id"], id);

    let response = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/reports/delete")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!({ "id": id }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn schedule_list_without_scheduler_returns_empty_array() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/schedule")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(json.as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn schedule_http_list_preserves_service_preview() {
    let root = tempfile::tempdir().unwrap();
    let scheduler = std::sync::Arc::new(
        hf_service::scheduler::CampaignScheduler::try_start(
            hf_service::ServiceContainer::stubbed(),
            root.path().join("schedules.json"),
            None,
        )
        .await
        .unwrap(),
    );
    let params = hf_service::scheduler::CampaignParams {
        project: root.path().display().to_string(),
        max_runs: Some(5),
        duration_secs: 60,
        ..Default::default()
    };
    scheduler
        .try_create(
            "preview",
            &params,
            hf_service::scheduler::parse_trigger("cron", "CRON_TZ=Asia/Shanghai 0 9 * * *")
                .unwrap(),
        )
        .await
        .unwrap();
    let expected = serde_json::to_value(scheduler.list_views().await.unwrap()).unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed())
            .with_scheduler(scheduler.clone()),
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![root.path().to_path_buf()])
            .unwrap(),
    );
    let response = app
        .oneshot(
            Request::builder()
                .uri("/schedule")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    scheduler.stop().await;
    assert_eq!(value[0]["preview"], expected[0]["preview"]);
    assert_eq!(value[0]["preview"]["timezone"], "Asia/Shanghai");
}

#[tokio::test]
async fn schedule_http_create_passes_event_and_rate_settings_to_the_service() {
    let root = tempfile::tempdir().unwrap();
    let scheduler = std::sync::Arc::new(
        hf_service::scheduler::CampaignScheduler::try_start(
            hf_service::ServiceContainer::stubbed(),
            root.path().join("schedules.json"),
            None,
        )
        .await
        .unwrap(),
    );
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed())
            .with_scheduler(scheduler.clone()),
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![root.path().to_path_buf()])
            .unwrap(),
    );
    let create = |body: serde_json::Value| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri("/schedule")
                        .header("content-type", "application/json")
                        .body(Body::from(body.to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            (status, value)
        }
    };
    let mut body = serde_json::json!({
        "name": "on crash",
        "trigger_kind": "event",
        "trigger_value": "crash.found",
        "project": root.path(),
        "duration_secs": 60,
        "debounce_secs": 30,
        "filter_field": "payload.target",
        "filter_pattern": "parse_*",
        "max_executions_per_hour": 4,
    });

    let (status, views) = create(body.clone()).await;
    assert_eq!(status, StatusCode::OK, "{views}");
    assert_eq!(views[0]["debounce_secs"], 30);
    assert_eq!(views[0]["filter"]["field"], "payload.target");
    assert_eq!(views[0]["filter"]["pattern"], "parse_*");
    assert_eq!(views[0]["max_executions_per_hour"], 4);

    body["filter_pattern"] = serde_json::json!("[unclosed");
    let (status, error) = create(body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert!(
        error["error"].as_str().unwrap().contains("filter pattern"),
        "{error}"
    );
    assert_eq!(scheduler.list_views().await.unwrap().len(), 1);
    scheduler.stop().await;
}

#[tokio::test]
async fn schedule_limits_without_scheduler_are_explicitly_unavailable() {
    allow_open_dev_mode();
    let app = hf_web::router::build();
    let response = app
        .oneshot(
            Request::builder()
                .uri("/schedule/concurrency/limits")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let limits: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(limits["active_fuzz_campaign_limit"], 0);
    assert_eq!(limits["scheduler_workflow_dispatch_limit"], 0);
    assert_eq!(limits["effective_max_concurrent_fuzz_runs"], 0);
}

#[tokio::test]
async fn schedule_mutations_report_missing_ids() {
    allow_open_dev_mode();
    let dir = tempfile::tempdir().unwrap();
    let scheduler = std::sync::Arc::new(
        hf_service::scheduler::CampaignScheduler::try_start(
            hf_service::ServiceContainer::stubbed(),
            dir.path().join("schedules.json"),
            None,
        )
        .await
        .unwrap(),
    );
    let app = hf_web::router::build_with_state(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed())
            .with_scheduler(scheduler),
    );

    let deleted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/schedule/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::NOT_FOUND);

    let enabled = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule/missing/enabled")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enabled.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn provider_thaw_maps_service_errors_to_http() {
    allow_open_dev_mode();
    // The stub container has no provider pool, so a thaw attempt must surface
    // the service's "no LLM provider configured" error as 502 Bad Gateway
    // (the stable ClassifiedError::Provider mapping), not a 404 or 500.
    let app = hf_web::router::build();
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/providers/openai-main/thaw")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert!(
        json["error"]
            .as_str()
            .unwrap_or_default()
            .contains("no LLM provider configured"),
        "unexpected error body: {json}"
    );
}

#[tokio::test]
async fn scheduler_runtime_without_scheduler_is_explicitly_unavailable() {
    allow_open_dev_mode();
    let response = hf_web::router::build_with_state(hf_web::router::AppState::new(
        hf_service::ServiceContainer::stubbed(),
    ))
    .oneshot(
        Request::builder()
            .uri("/schedule/runtime")
            .body(Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
        serde_json::Value::Null
    );
}

#[tokio::test]
async fn schedule_mutations_without_scheduler_are_unavailable() {
    allow_open_dev_mode();
    // Mutations must not report success when no scheduler is attached: an
    // embedded router would otherwise accept creates/deletes that never take
    // effect (2.16). Reads keep their explicit empty/zero payloads.
    let root = tempfile::tempdir().unwrap();
    let app = hf_web::router::build_with_state_and_security(
        hf_web::router::AppState::new(hf_service::ServiceContainer::stubbed()),
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![root.path().to_path_buf()])
            .unwrap(),
    );

    let create = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"name":"n","trigger_kind":"cron","trigger_value":"0 3 * * *","project":"{}","engine":"afl++","duration_secs":60}}"#,
                    root.path().to_string_lossy().replace('\\', "/")
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create.status(), StatusCode::SERVICE_UNAVAILABLE);

    let deleted = app
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri("/schedule/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(deleted.status(), StatusCode::SERVICE_UNAVAILABLE);

    let enabled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule/missing/enabled")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"enabled":true}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enabled.status(), StatusCode::SERVICE_UNAVAILABLE);

    let concurrency = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/schedule/concurrency")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"max_concurrent":2}"#))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(concurrency.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn fuzz_prepare_rejects_an_unknown_engine_before_any_work() {
    let (status, json) = post_json(
        "/fuzz/prepare",
        serde_json::json!({ "project": "/tmp", "engine": "not-an-engine" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
}

#[tokio::test]
async fn fuzz_prepare_reads_every_choice_it_accepts() {
    // Each of these was once accepted and silently dropped. A bad value is
    // now refused, which shows the route reads it.
    for (field, value) in [
        ("lang", serde_json::json!("not-a-language")),
        (
            "build",
            serde_json::json!({ "sanitizer": "not-a-sanitizer" }),
        ),
    ] {
        let mut body = serde_json::json!({ "project": "/tmp" });
        body[field] = value;
        let (status, json) = post_json("/fuzz/prepare", body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {json}");
        assert!(json.to_string().contains("not-a-"), "{field}: {json}");
    }
}

#[tokio::test]
async fn fuzz_prepare_refuses_a_choice_it_does_not_read() {
    // The model-review opt-out is granted only where oxfuzz runs.
    let body = serde_json::json!({ "project": "/tmp", "skipModelReview": true });
    let (status, _) = post_json("/fuzz/prepare", body).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn campaign_advice_route_is_retired() {
    let (status, _) = post_json("/campaign/advice", serde_json::json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn coverage_experiment_routes_are_retired() {
    let (status, _) = post_json("/coverage/experiments", serde_json::json!({})).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
