//! Browser workflow routes retain service approval and project access checks.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::{body::Body, http::Request, http::StatusCode, Router};
use hf_service::{
    Action, ApprovalGate, ClassifiedError, CommandResult, CommandTermination, GuardrailPolicy,
    Guardrails, ResourceLimits, RuntimeAdapter, ServiceContainer,
};
use serde_json::{json, Value};
use tower::ServiceExt;

struct CoverageRuntime;

#[async_trait::async_trait]
impl RuntimeAdapter for CoverageRuntime {
    async fn run_command(
        &self,
        _command: &[String],
        cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        Ok(CommandResult {
            exit_code: 0,
            stdout: json!({"data": [{"functions": [
                {"name": "parse", "count": 4}, {"name": "unreached", "count": 0}
            ]}]})
            .to_string(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: CommandTermination::Completed,
        })
    }

    async fn write_file(&self, _: &Path, _: &str) -> Result<(), ClassifiedError> {
        panic!("coverage query must not ask the runtime to write a file")
    }

    async fn read_file(&self, _: &Path) -> Result<String, ClassifiedError> {
        panic!("coverage query must not ask the runtime to read a file")
    }
}

#[derive(Default)]
struct DenyApproval(Mutex<Vec<Action>>);

#[async_trait::async_trait]
impl ApprovalGate for DenyApproval {
    async fn request_approval(&self, action: &Action, _: &str) -> bool {
        self.0.lock().unwrap().push(action.clone());
        false
    }
}

fn project_fixture() -> (tempfile::TempDir, PathBuf) {
    static WORKSPACE: OnceLock<tempfile::TempDir> = OnceLock::new();
    WORKSPACE.get_or_init(|| {
        let workspace = tempfile::tempdir().unwrap();
        std::env::set_var("HF_WORKSPACE_DIR", workspace.path());
        // Claim the root as the app does before anything is written into it.
        hf_service::initialize_workspace_root().unwrap();
        workspace
    });
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().canonicalize().unwrap();
    let workspace = hf_service::workspace_dir(&project, "parse");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(workspace.join("harness.c"), "retained fixture source").unwrap();
    (directory, project)
}

fn router(container: ServiceContainer, project: &Path) -> Router {
    hf_web::build_with_state_and_security(
        hf_web::AppState::new(container),
        hf_web::WebSecurityConfig::new(None, true, Vec::new(), vec![project.to_path_buf()])
            .unwrap(),
    )
}

async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}

#[tokio::test]
async fn coverage_route_returns_the_service_covered_function_set() {
    let (_directory, project) = project_fixture();
    let app = router(
        ServiceContainer::new(Arc::new(CoverageRuntime), None),
        &project,
    );
    let (status, body) = post(
        &app,
        "/coverage/functions",
        json!({
            "project": project, "target": "parse"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!(["parse"]));
}

#[tokio::test]
async fn workflow_routes_reject_foreign_projects_before_service_approval() {
    let (_directory, project) = project_fixture();
    let (_foreign_directory, foreign_project) = project_fixture();
    let gate = Arc::new(DenyApproval::default());
    let container = ServiceContainer::new(Arc::new(CoverageRuntime), None)
        .with_guardrails(Guardrails::new(GuardrailPolicy::default(), gate.clone()));
    let app = router(container, &project);
    for uri in ["/coverage/functions", "/harness/promote-with-findings"] {
        let (status, body) = post(
            &app,
            uri,
            json!({
                "project": foreign_project, "target": "parse", "engine": "libfuzzer"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri}: {body}");
    }
    assert!(gate.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn workflow_routes_preserve_service_approval_denials() {
    let (_directory, project) = project_fixture();
    let gate = Arc::new(DenyApproval::default());
    let container = ServiceContainer::new(Arc::new(CoverageRuntime), None)
        .with_store_path(project.join("state.db"))
        .await
        .unwrap()
        .with_guardrails(Guardrails::new(GuardrailPolicy::default(), gate.clone()));
    let app = router(container.clone(), &project);
    let (status, body) = post(
        &app,
        "/harness/promote-with-findings",
        json!({
            "project": project, "target": "parse", "engine": "libfuzzer"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body["error"]
        .as_str()
        .unwrap()
        .contains("approval declined"));
    let (status, body) = post(
        &app,
        "/coverage/functions",
        json!({
            "project": project, "target": "parse"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!([]));
    assert_eq!(
        *gate.0.lock().unwrap(),
        vec![Action::PromoteHarness, Action::RunHarness]
    );
    let decisions = container.policy_decisions(10).await.unwrap();
    for origin in ["harness_promote_with_findings", "coverage_measurement"] {
        assert!(
            decisions
                .iter()
                .any(|decision| decision.origin == origin
                    && decision.decision == "denied_by_operator")
        );
    }
}

const TOKEN: &str = "workflow-parity-test-token-0123456789";

fn token_router(container: ServiceContainer, project: &Path) -> Router {
    hf_web::build_with_state_and_security(
        hf_web::AppState::new(container),
        hf_web::WebSecurityConfig::new(
            Some(TOKEN.to_owned()),
            false,
            Vec::new(),
            vec![project.to_path_buf()],
        )
        .unwrap(),
    )
}

async fn post_as_operator(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(uri)
                .header("content-type", "application/json")
                .header("authorization", format!("Bearer {TOKEN}"))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// On a token-authenticated server the workflow request is the operator's
/// decision for that one operation, as a desktop click is; nothing else the
/// server runs inherits it.
#[tokio::test]
async fn an_authenticated_workflow_request_approves_only_its_own_operation() {
    let (_directory, project) = project_fixture();
    let gate = Arc::new(DenyApproval::default());
    let container = ServiceContainer::new(Arc::new(CoverageRuntime), None)
        .with_store_path(project.join("state.db"))
        .await
        .unwrap()
        .with_guardrails(Guardrails::new(GuardrailPolicy::default(), gate.clone()));
    let app = token_router(container.clone(), &project);
    let (_, body) = post_as_operator(
        &app,
        "/harness/promote-with-findings",
        json!({ "project": project, "target": "parse", "engine": "libfuzzer" }),
    )
    .await;
    assert!(
        !body["error"]
            .as_str()
            .unwrap_or_default()
            .contains("approval declined"),
        "{body}"
    );
    // Coverage measurement is not an explicit approval route: the click does
    // not consent to it. The operator is asked over the prompt channel, and
    // with no `/events` client the prompt is refused at once; the server's
    // own gate is never the one that answers.
    let (status, body) = post_as_operator(
        &app,
        "/coverage/functions",
        json!({ "project": project, "target": "parse" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!([]));
    assert!(gate.0.lock().unwrap().is_empty());
    let decisions = container.policy_decisions(10).await.unwrap();
    assert!(decisions.iter().any(|decision| {
        decision.origin == "harness_promote_with_findings" && decision.decision == "approved"
    }));
}

#[tokio::test]
async fn an_explicit_workflow_request_cannot_override_a_hard_policy_denial() {
    let (_directory, project) = project_fixture();
    let container = ServiceContainer::new(Arc::new(CoverageRuntime), None)
        .with_store_path(project.join("state.db"))
        .await
        .unwrap()
        .with_guardrails(Guardrails::new(
            GuardrailPolicy {
                auto_allow_max: hf_service::RiskTier::Low,
                deny_at: Some(hf_service::RiskTier::High),
            },
            Arc::new(DenyApproval::default()),
        ));
    let app = token_router(container, &project);
    let (status, body) = post_as_operator(
        &app,
        "/harness/promote-with-findings",
        json!({ "project": project, "target": "parse", "engine": "libfuzzer" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("denied by policy"),
        "{body}"
    );
}

/// The gate a request reached: the server's own (recorded in `gate`) or none.
async fn token_app_with_deny_gate(project: &Path) -> (Router, Arc<DenyApproval>, ServiceContainer) {
    let gate = Arc::new(DenyApproval::default());
    let container = ServiceContainer::new(Arc::new(CoverageRuntime), None)
        .with_store_path(project.join("state.db"))
        .await
        .unwrap()
        .with_guardrails(Guardrails::new(GuardrailPolicy::default(), gate.clone()));
    (token_router(container.clone(), project), gate, container)
}

/// The desktop asks the operator before a view or a report measures coverage
/// (`with_approval_dialog`). The browser twin asks over the same prompt
/// channel: the server's environment gate is not consulted, and a prompt no
/// `/events` client can see is refused at once instead of being recorded as
/// an operator's decision.
#[tokio::test]
async fn coverage_reads_ask_the_operator_instead_of_the_server_gate() {
    let (_directory, project) = project_fixture();
    let (app, gate, _container) = token_app_with_deny_gate(&project).await;
    for (uri, body, expected) in [(
        "/coverage/functions",
        json!({ "project": project, "target": "parse" }),
        json!([]),
    )] {
        let (status, answer) = post_as_operator(&app, uri, body).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {answer}");
        assert_eq!(answer, expected, "{uri}");
    }
    assert!(
        gate.0.lock().unwrap().is_empty(),
        "the environment gate answered a question meant for the operator: {:?}",
        gate.0.lock().unwrap()
    );
}

/// The Corpus view sends the language as the lowercase name every other
/// route takes; the blocker route used to require the Rust variant name.
#[cfg(feature = "coverage-blockers")]
#[tokio::test]
async fn coverage_blockers_accepts_the_language_name_the_gui_sends() {
    let (_directory, project) = project_fixture();
    let (app, gate, _container) = token_app_with_deny_gate(&project).await;
    let (status, body) = post_as_operator(
        &app,
        "/coverage/blockers",
        json!({ "project": project, "target": "parse", "lang": "c" }),
    )
    .await;
    // The fixture has no discovered target, which is the service's answer:
    // the request was read, not rejected as malformed.
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"].as_str().unwrap().contains("target 'parse'"),
        "{body}"
    );
    assert!(gate.0.lock().unwrap().is_empty());
    let (status, body) = post_as_operator(
        &app,
        "/coverage/blockers",
        json!({ "project": project, "target": "parse", "lang": "cobol" }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("unknown target language"),
        "{body}"
    );
}

/// Opening the Corpus view reads coverage; only "Measure coverage" runs the
/// harness. The read asks nobody and records no refusal, and the measuring
/// click is the operator's decision on a token-authenticated server.
#[tokio::test]
async fn coverage_summary_reads_without_asking_and_measures_on_request() {
    let (_directory, project) = project_fixture();
    let (app, gate, container) = token_app_with_deny_gate(&project).await;
    let (status, body) = post_as_operator(
        &app,
        "/coverage/summary",
        json!({ "project": project, "target": "parse" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, Value::Null, "nothing was measured yet");
    assert!(container.policy_decisions(10).await.unwrap().is_empty());

    let (status, body) = post_as_operator(
        &app,
        "/coverage/summary",
        json!({ "project": project, "target": "parse", "measure": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(gate.0.lock().unwrap().is_empty());
    let decisions = container.policy_decisions(10).await.unwrap();
    assert!(
        decisions.iter().any(|decision| {
            decision.origin == "coverage_measurement" && decision.decision == "approved"
        }),
        "the measuring click was not recorded as approved: {decisions:?}"
    );
}

/// Filing a binary finding publishes it to the issue tracker. The desktop
/// button and `/issues/file` treat the request as the operator's decision
/// to publish; this route stopped at the environment gate, so on a token
/// server it was refused unless the whole server ran with approvals off.
#[cfg(feature = "binary-only-fuzzing")]
#[tokio::test]
async fn filing_a_binary_finding_is_the_operators_decision() {
    let (_directory, project) = project_fixture();
    let (app, gate, _container) = token_app_with_deny_gate(&project).await;
    let (_status, answer) = post_as_operator(
        &app,
        "/binary/file-issue",
        json!({ "project": project, "report": project.join("report.json"), "finding": "none" }),
    )
    .await;
    assert!(
        !answer["error"]
            .as_str()
            .unwrap_or_default()
            .contains("approval declined"),
        "{answer}"
    );
    assert!(
        gate.0.lock().unwrap().is_empty(),
        "the environment gate was asked: {:?}",
        gate.0.lock().unwrap()
    );
}

/// Corpus maintenance buttons are explicit workflow clicks on the desktop
/// (`with_user_approval`). On a token-authenticated server the request is the
/// same decision, so none of them may stop at the environment gate, and each
/// must have a route.
#[tokio::test]
async fn corpus_maintenance_requests_are_the_operators_decision() {
    let (_directory, project) = project_fixture();
    let (app, gate, _container) = token_app_with_deny_gate(&project).await;
    let mut routes = vec![
        (
            "/corpus/afl-cmin",
            json!({ "project": project, "target": "parse" }),
        ),
        (
            "/corpus/regenerate-dead-seeds",
            json!({ "project": project, "target": "parse", "lang": "c" }),
        ),
        (
            "/corpus/absorb-crashes",
            json!({ "project": project, "target": "parse" }),
        ),
    ];
    if cfg!(feature = "concolic-enrichment") {
        routes.push((
            "/corpus/concolic",
            json!({ "project": project, "target": "parse" }),
        ));
    }
    for (uri, body) in routes {
        let (status, answer) = post_as_operator(&app, uri, body).await;
        assert_ne!(status, StatusCode::NOT_FOUND, "{uri} has no route");
        assert!(
            !answer["error"]
                .as_str()
                .unwrap_or_default()
                .contains("unknown op"),
            "{uri} fell through to the generic corpus route: {answer}"
        );
        assert!(
            !answer["error"]
                .as_str()
                .unwrap_or_default()
                .contains("approval declined"),
            "{uri}: {answer}"
        );
    }
    assert!(
        gate.0.lock().unwrap().is_empty(),
        "the environment gate was asked: {:?}",
        gate.0.lock().unwrap()
    );
}
