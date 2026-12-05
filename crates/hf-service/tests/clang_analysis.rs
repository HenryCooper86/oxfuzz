#![cfg(feature = "clang-analysis")]
use hf_service::clang_analysis::{parse_clang_analysis_settings, StartClangAnalysisRequest};

#[test]
fn symbolic_settings_are_opt_in_and_reject_unused_or_out_of_range_limits() {
    let settings =
        parse_clang_analysis_settings("[clang_analysis.exploration]\nmax_nodes = 123").unwrap();
    let value = serde_json::to_value(settings).unwrap();
    assert_eq!(value["exploration"]["max_nodes"], 123);
    assert_eq!(value["exploration"]["max_records"], 256);
    for setting in [
        "max_nodes = 0",
        "max_records = 10001",
        "max_cfg_blocks = 0",
        "max_block_visits = 65",
        "max_inline_depth = 17",
        "unsupported = 1",
    ] {
        assert!(
            parse_clang_analysis_settings(&format!("[clang_analysis.exploration]\n{setting}"))
                .is_err()
        );
    }
    assert!(
        serde_json::to_value(parse_clang_analysis_settings("").unwrap()).unwrap()["exploration"]
            .is_null()
    );
}
use hf_service::{ServiceContainer, TargetLanguage};
use std::sync::Arc;

#[test]
fn analysis_settings_reject_zero_and_preserve_explicit_limits() {
    assert!(parse_clang_analysis_settings("[clang_analysis]\nmax_targets = 0").is_err());
    let settings = parse_clang_analysis_settings("[clang_analysis]\nmax_targets = 3").unwrap();
    assert_eq!(settings.resolve().unwrap().max_targets, 3);
    assert!(parse_clang_analysis_settings("[clang_analysis]\nunsupported = true").is_err());
}

#[tokio::test]
async fn explicit_analysis_requires_durable_storage_before_runtime() {
    let project = tempfile::tempdir().unwrap();
    let service = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None);
    let error = service
        .start_clang_analysis(StartClangAnalysisRequest {
            project: project.path().to_owned(),
            language: TargetLanguage::C,
            target_ids: vec![],
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("store"));
}

#[tokio::test]
async fn denied_analysis_cannot_reach_the_runtime_or_create_an_operation() {
    let root = tempfile::tempdir().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(root.path().join("denied.db"))
            .await
            .unwrap(),
    );
    let service = ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
        .with_store(store.clone())
        .with_guardrails(hf_guardrails::Guardrails::new(
            hf_guardrails::GuardrailPolicy {
                auto_allow_max: hf_guardrails::RiskTier::Low,
                deny_at: Some(hf_guardrails::RiskTier::Low),
            },
            Arc::new(hf_guardrails::EnvApprovalGate),
        ));
    let error = service
        .start_clang_analysis(StartClangAnalysisRequest {
            project: root.path().to_owned(),
            language: TargetLanguage::C,
            target_ids: vec![],
        })
        .await
        .unwrap_err();
    assert!(error.to_string().contains("guardrail denied"));
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM clang_analysis_operations")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 0);
}

/// A runtime whose sandbox image can be rebuilt between two calls, and which
/// refuses to execute anything.
#[cfg(feature = "build-doctor")]
struct RebuiltImageRuntime {
    digit: std::sync::Mutex<&'static str>,
}

#[cfg(feature = "build-doctor")]
#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for RebuiltImageRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_service::ClassifiedError>
    {
        let digit = *self.digit.lock().unwrap();
        hf_core::runtime::ImmutableImageReference::from_sha256_id(format!(
            "sha256:{}",
            digit.repeat(64)
        ))
        .map(Some)
    }
    async fn run_command(
        &self,
        _cmd: &[String],
        _cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_service::ClassifiedError> {
        panic!("a refused analysis executed in the sandbox")
    }
    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_service::ClassifiedError> {
        panic!("a refused analysis wrote a runtime file")
    }
    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_service::ClassifiedError> {
        panic!("a refused analysis read a runtime file")
    }
}

/// The profile records the image the operator reviewed. Once the tag resolves
/// to another image the profile is stale, and analysis must not run under the
/// new image against a database the old one produced.
#[cfg(feature = "build-doctor")]
#[tokio::test]
async fn analysis_is_refused_when_the_profile_image_was_rebuilt_since_review() {
    use hf_core::target::{InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind};

    let storage = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("CMakeLists.txt"), "# marker\n").unwrap();
    std::fs::write(
        project.path().join("parser.c"),
        "int parse(void){return 0;}\n",
    )
    .unwrap();
    let root = project.path().canonicalize().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(storage.path().join("store.db"))
            .await
            .unwrap(),
    );
    let target = TargetCandidate {
        id: uuid::Uuid::new_v4(),
        project_root: root.clone(),
        symbol: "parse".to_owned(),
        language: TargetLanguage::C,
        kind: TargetKind::Parser,
        location: SourceLocation {
            file: root.join("parser.c"),
            line: 1,
            col: 1,
            end_line: Some(1),
            end_col: None,
        },
        signature: None,
        input_surface: InputSurface::Bytes,
        complexity: 1,
        accumulated_complexity: 1,
        reachable_functions: Vec::new(),
        fit_score: 0.9,
        sanitizers: vec![Sanitizer::Address],
        rationale: "fixture".to_owned(),
    };
    store
        .upsert_target(&target, chrono::Utc::now())
        .await
        .unwrap();
    let runtime = Arc::new(RebuiltImageRuntime {
        digit: std::sync::Mutex::new("a"),
    });
    let service = ServiceContainer::new(runtime.clone(), None).with_store(store.clone());
    service
        .save_build_profile(hf_service::build_profiles::SaveBuildProfileRequest {
            project: root.to_str().unwrap().to_owned(),
            component_root: ".".to_owned(),
            build_system: hf_service::build_profiles::ProfileBuildSystem::CMake,
            compile_database_path: "build/compile_commands.json".to_owned(),
            cmake_definitions: std::collections::BTreeMap::new(),
            dependencies: Vec::new(),
        })
        .await
        .unwrap();

    *runtime.digit.lock().unwrap() = "b";
    let error = service
        .start_clang_analysis(StartClangAnalysisRequest {
            project: root.clone(),
            language: TargetLanguage::C,
            target_ids: vec![target.id],
        })
        .await
        .unwrap_err();

    assert!(
        error.to_string().contains("saved build profile is stale"),
        "{error}"
    );
    let count: i64 = sqlx::query_scalar("SELECT count(*) FROM clang_analysis_operations")
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(count, 0);
}
