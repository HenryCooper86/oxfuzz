#![cfg(feature = "automotive-scapy")]

//! Who is asked before `/automotive/replay` sends frames.
//!
//! This integration target owns `HF_CONFIG_DIR`, `HF_DB_PATH` and
//! `HF_WORKSPACE_DIR` for the whole process: a replay reads the persisted
//! operator policy and a physical-bench one reads the approval MAC key beside
//! the database, so all three point into fixtures here.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use hf_core::error::ClassifiedError;
use hf_core::runtime::{CommandResult, ImmutableImageReference, ResourceLimits, RuntimeAdapter};
use hf_service::{Action, ApprovalGate, GuardrailPolicy, Guardrails, ServiceContainer};
use serde_json::{json, Value};
use tower::ServiceExt;

const TOKEN: &str = "correct-horse-battery-staple";

/// A pinned sidecar image without Docker. Nothing a test here expects runs
/// in it: a command that reaches the runtime fails.
struct PinnedSidecarRuntime;

#[async_trait::async_trait]
impl RuntimeAdapter for PinnedSidecarRuntime {
    async fn run_command(
        &self,
        _cmd: &[String],
        _cwd: &Path,
        _limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        Err(ClassifiedError::Sandbox(
            "the sandbox is not available".to_owned(),
        ))
    }

    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<ImmutableImageReference>, ClassifiedError> {
        Ok(Some(
            ImmutableImageReference::from_sha256_id(format!("sha256:{}", "a".repeat(64))).unwrap(),
        ))
    }

    async fn write_file(&self, _path: &Path, _content: &str) -> Result<(), ClassifiedError> {
        Err(ClassifiedError::Sandbox("not implemented".to_owned()))
    }

    async fn read_file(&self, _path: &Path) -> Result<String, ClassifiedError> {
        Err(ClassifiedError::Sandbox("not implemented".to_owned()))
    }
}

/// The server's own gate, standing in for the environment gate: it records
/// what it is asked and refuses.
#[derive(Default)]
struct DenyApproval(Mutex<Vec<Action>>);

#[async_trait::async_trait]
impl ApprovalGate for DenyApproval {
    async fn request_approval(&self, action: &Action, _: &str) -> bool {
        self.0.lock().unwrap().push(action.clone());
        false
    }
}

/// Point the process at fixture directories once, with a policy that allows
/// UDS on the physical interface `can0`.
fn environment() -> &'static Path {
    static ROOT: OnceLock<tempfile::TempDir> = OnceLock::new();
    ROOT.get_or_init(|| {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config");
        let workspace = root.path().join("workspace");
        std::fs::create_dir_all(&config).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        std::env::set_var("HF_CONFIG_DIR", &config);
        std::env::set_var("HF_DB_PATH", root.path().join("state").join("fixture.db"));
        std::env::set_var("HF_WORKSPACE_DIR", &workspace);
        let mut settings = hf_service::config::AutomotiveSettings::default();
        settings.allowed_modes.push("physical_bench".to_owned());
        // The physical-bench adapter profile allows fewer packets than the default.
        settings.limits.max_packets = 1_000;
        settings.physical_bench.enabled = true;
        settings.physical_bench.interfaces = vec!["can0".to_owned()];
        settings.physical_bench.arbitration_ids = vec![0x7e0];
        settings.physical_bench.uds_services = vec![0x22];
        hf_service::config::AutomotiveConfigStore::new(&config)
            .set(settings)
            .expect("install the automotive policy");
        root
    })
    .path()
}

async fn token_app() -> (Router, Arc<DenyApproval>, tempfile::TempDir, PathBuf) {
    let (app, gate, directory, project, _container) = app_with(Some(TOKEN)).await;
    (app, gate, directory, project)
}

/// A server with `token` as its bearer token, or an open-access one.
async fn app_with(
    token: Option<&str>,
) -> (
    Router,
    Arc<DenyApproval>,
    tempfile::TempDir,
    PathBuf,
    ServiceContainer,
) {
    let root = environment();
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().canonicalize().unwrap();
    let gate = Arc::new(DenyApproval::default());
    let container = ServiceContainer::new(Arc::new(PinnedSidecarRuntime), None)
        .with_store_path(root.join(format!("{}.db", uuid::Uuid::new_v4())))
        .await
        .unwrap()
        .with_guardrails(Guardrails::new(GuardrailPolicy::default(), gate.clone()));
    let app = hf_web::build_with_state_and_security(
        hf_web::AppState::new(container.clone()),
        hf_web::WebSecurityConfig::new(
            token.map(str::to_owned),
            token.is_none(),
            Vec::new(),
            vec![project.clone()],
        )
        .unwrap(),
    );
    (app, gate, directory, project, container)
}

async fn post(app: &Router, uri: &str, body: Value) -> (StatusCode, Value) {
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
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn plan(mode: &str) -> Value {
    json!({
        "protocol": "uds",
        "mode": mode,
        "deterministic_seed": 7,
        "steps": [{
            "sequence": 0,
            "delay_micros": 0,
            "action": "send",
            "message": {
                "protocol": "uds",
                "payload_hex": "221234",
                "fields": { "arbitration_id": "0x7e0", "service": "0x22" }
            }
        }]
    })
}

/// A replay on a private virtual bus is what a scan and a monitor already
/// are on a token server: the operator's request is the decision, as the
/// desktop button is. It stopped at the environment gate, so the browser
/// could scan a virtual bus and not replay on one.
#[tokio::test]
async fn a_virtual_bus_replay_is_the_operators_decision() {
    let (app, gate, _directory, project) = token_app().await;
    let (_status, answer) = post(
        &app,
        "/automotive/replay",
        json!({
            "project_root": project,
            "mode": { "mode": "virtual_can", "interface": "vcan0" },
            "plan": plan("virtual_can"),
        }),
    )
    .await;
    let error = answer["error"].as_str().unwrap_or_default();
    assert!(!error.contains("approval declined"), "{answer}");
    // It went on to the sandbox, which this fixture does not have.
    assert!(error.contains("the sandbox is not available"), "{answer}");
    assert!(
        gate.0.lock().unwrap().is_empty(),
        "the environment gate was asked: {:?}",
        gate.0.lock().unwrap()
    );
}

/// A replay on a physical bench is not a decision a web request makes. With
/// valid keyed evidence it still stops at the server's own gate, on a token
/// server as on any other, and the evidence is not used up.
#[tokio::test]
async fn a_physical_bench_replay_still_asks_the_servers_own_gate() {
    let (app, gate, _directory, project) = token_app().await;
    let (status, evidence) = post(
        &app,
        "/automotive/approval/mint",
        json!({ "interface": "can0", "plan": plan("physical_bench"), "approved_by": "operator" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{evidence}");
    let (status, answer) = post(
        &app,
        "/automotive/replay",
        json!({
            "project_root": project,
            "mode": {
                "mode": "physical_bench",
                "interface": "can0",
                "approval_id": evidence["approval_id"],
            },
            "plan": plan("physical_bench"),
            "approval": evidence,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap_or_default()
            .contains("approval declined"),
        "{answer}"
    );
    let asked = gate.0.lock().unwrap();
    assert!(
        matches!(asked.as_slice(), [Action::AutomotivePhysicalBench { .. }]),
        "the server's gate was not the one asked: {asked:?}"
    );
}

fn mint_request() -> Value {
    json!({ "interface": "can0", "plan": plan("physical_bench"), "approved_by": "operator" })
}

/// Approval evidence for a physical bench is what lets frames reach real
/// hardware. Who made it, for which interface and scope, is kept in the
/// policy audit trail with every other approval.
#[tokio::test]
async fn a_minted_approval_is_kept_in_the_audit_trail() {
    let (app, _gate, _directory, _project, container) = app_with(Some(TOKEN)).await;
    let (status, evidence) = post(&app, "/automotive/approval/mint", mint_request()).await;
    assert_eq!(status, StatusCode::OK, "{evidence}");

    let decisions = container.policy_decisions(10).await.unwrap();
    let record = decisions
        .iter()
        .find(|decision| decision.origin == "automotive_approval_mint")
        .unwrap_or_else(|| panic!("the mint left no record: {decisions:?}"));
    assert_eq!(record.action, "automotive_physical_bench");
    assert_eq!(record.decision, "approved");
    let detail = record.detail.as_deref().unwrap_or_default();
    for part in [
        evidence["approval_id"].as_str().unwrap(),
        evidence["scope_sha256"].as_str().unwrap(),
        "operator",
        "can0",
    ] {
        assert!(detail.contains(part), "{detail} does not name {part}");
    }
}

/// A server without a token cannot tell the operator from any other local
/// process, which is why it answers no approval prompt. It makes no approval
/// evidence either.
#[tokio::test]
async fn an_open_access_server_mints_no_approval() {
    let (app, _gate, _directory, _project, container) = app_with(None).await;
    let (status, answer) = post(&app, "/automotive/approval/mint", mint_request()).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{answer}");
    assert!(
        answer["error"]
            .as_str()
            .unwrap_or_default()
            .contains("HF_WEB_TOKEN"),
        "{answer}"
    );
    assert!(container.policy_decisions(10).await.unwrap().is_empty());
}
