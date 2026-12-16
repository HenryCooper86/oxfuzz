//! Selectively included fixture: one deployment config folder for the whole
//! test process. Included with `#[path]` by the test files whose fixtures all
//! write the same config, so suites that do not need it never compile it.

use std::path::PathBuf;
use std::sync::OnceLock;

/// Write `oxfuzz_toml` once for this test process and point `HF_CONFIG_DIR`
/// at its folder.
///
/// The variable is one value for every test in the process, and tests run in
/// parallel. A folder inside one test's project is deleted under the tests
/// still running: a settings read that lands during the deletion fails with
/// "No such file or directory", and one that lands later silently gets the
/// built-in defaults. This folder outlives every project.
pub fn install(prefix: &str, oxfuzz_toml: &str) {
    static FOLDER: OnceLock<PathBuf> = OnceLock::new();
    let folder = FOLDER.get_or_init(|| {
        let folder = std::env::temp_dir().join(format!(
            "{prefix}-config-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::env::set_var("HF_CONFIG_DIR", &folder);
        hf_service::config::write_config("oxfuzz", oxfuzz_toml).unwrap();
        folder
    });
    std::env::set_var("HF_CONFIG_DIR", folder);
}
