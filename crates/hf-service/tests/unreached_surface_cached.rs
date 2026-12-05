//! The Unreached Surface and Coverage Attribution views read the retained
//! coverage measurements and never produce one: opening a view must not
//! compile or execute a staged harness.

#![cfg(feature = "unreached-surface")]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use hf_core::target::TargetLanguage;
use hf_service::ServiceContainer;

struct CountingRuntime {
    calls: AtomicUsize,
}

#[async_trait::async_trait]
impl hf_core::runtime::RuntimeAdapter for CountingRuntime {
    async fn resolve_image_reference(
        &self,
        _image: &str,
    ) -> Result<Option<hf_core::runtime::ImmutableImageReference>, hf_core::error::ClassifiedError>
    {
        Ok(Some(hf_test_utils::immutable_test_image()?))
    }

    async fn run_command(
        &self,
        _cmd: &[String],
        cwd: &std::path::Path,
        _limits: &hf_core::runtime::ResourceLimits,
    ) -> Result<hf_core::runtime::CommandResult, hf_core::error::ClassifiedError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(hf_core::runtime::CommandResult {
            exit_code: 1,
            stdout: String::new(),
            stderr: String::new(),
            workspace: cwd.to_path_buf(),
            termination: hf_core::runtime::CommandTermination::Completed,
        })
    }

    async fn write_file(
        &self,
        _path: &std::path::Path,
        _content: &str,
    ) -> Result<(), hf_core::error::ClassifiedError> {
        Ok(())
    }

    async fn read_file(
        &self,
        _path: &std::path::Path,
    ) -> Result<String, hf_core::error::ClassifiedError> {
        Ok(String::new())
    }
}

#[tokio::test]
async fn the_surface_views_never_run_a_coverage_measurement() {
    common::install_managed_workspace("oxfuzz_unreached_cached_it");
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("parse.c"),
        "#include <stddef.h>\n#include <stdint.h>\n\
         int parse_entry(const uint8_t *data, size_t size) {\n\
         \x20 if (size > 0 && data[0] == 'A') { return 1; }\n\
         \x20 return 0;\n}\n",
    )
    .unwrap();
    let workspace = hf_service::workspace_dir(project.path(), "parse_entry");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::write(
        workspace.join("harness.c"),
        "int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) { return size && data[0]; }\n",
    )
    .unwrap();

    let store_dir = tempfile::tempdir().unwrap();
    let store = Arc::new(
        hf_storage::Store::connect(store_dir.path().join("service.db"))
            .await
            .unwrap(),
    );
    let runtime = Arc::new(CountingRuntime {
        calls: AtomicUsize::new(0),
    });
    let container = ServiceContainer::new(runtime.clone(), None).with_store(store);

    container
        .unreached_surface(project.path(), TargetLanguage::C)
        .await
        .unwrap();
    container
        .coverage_attribution(project.path(), TargetLanguage::C)
        .await
        .unwrap();

    assert_eq!(
        runtime.calls.load(Ordering::SeqCst),
        0,
        "a view that reads cached measurements must not build or replay in the sandbox"
    );
}
