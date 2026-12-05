//! The project export names each target's own workspace: two targets that
//! share a symbol in different files keep their workspaces under their
//! file-qualified selectors, and the bare symbol must not stand in for both.

mod common;

use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use hf_core::target::{
    InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
};
use hf_service::ServiceContainer;
use uuid::Uuid;

fn candidate(project: &std::path::Path, file: &str) -> TargetCandidate {
    TargetCandidate {
        id: Uuid::new_v4(),
        project_root: project.to_path_buf(),
        language: TargetLanguage::C,
        symbol: "parse".to_owned(),
        kind: TargetKind::Parser,
        location: SourceLocation {
            file: PathBuf::from(file),
            line: 1,
            col: 1,
            end_line: None,
            end_col: None,
        },
        signature: None,
        input_surface: InputSurface::Bytes,
        complexity: 1,
        fit_score: 1.0,
        sanitizers: vec![Sanitizer::Address],
        rationale: "test".to_owned(),
        reachable_functions: Vec::new(),
        accumulated_complexity: 1,
    }
}

#[tokio::test]
async fn two_targets_sharing_a_symbol_export_their_own_workspaces() {
    common::install_managed_workspace("oxfuzz_export_same_symbol");
    let root = tempfile::tempdir().unwrap();
    let project = std::fs::canonicalize(root.path()).unwrap();
    let first = candidate(&project, "a.c");
    let second = candidate(&project, "b.c");
    for (target, source) in [(&first, "source of a"), (&second, "source of b")] {
        let workspace = hf_service::workspace_dir(
            &project,
            &format!("{}::{}", target.relative_file(), target.symbol),
        );
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::write(workspace.join("harness.source"), source).unwrap();
    }

    let store = Arc::new(
        hf_storage::Store::connect(root.path().join("service.db"))
            .await
            .unwrap(),
    );
    store.upsert_target(&first, Utc::now()).await.unwrap();
    store.upsert_target(&second, Utc::now()).await.unwrap();
    let container =
        ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None).with_store(store);

    let bundle = container.export_project_data(Some(&project)).await.unwrap();

    let sources: std::collections::HashMap<String, String> = bundle["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["target_id"].as_str().unwrap().to_owned(),
                entry["active_harness_source"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned(),
            )
        })
        .collect();
    assert_eq!(sources[&first.id.to_string()], "source of a");
    assert_eq!(sources[&second.id.to_string()], "source of b");
}
