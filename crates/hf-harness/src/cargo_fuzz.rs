//! cargo-fuzz backend: project scaffold + build command for Rust fuzz targets.
//!
//! Rust targets are fuzzed with cargo-fuzz (libfuzzer-sys under the hood), which
//! is structurally different from the single-file C/C++ compile path in
//! [`crate::generator::try_compile_with_options`]. cargo-fuzz needs a cargo-fuzz project laid
//! out beside the crate under test:
//!
//! ```text
//! <workspace>/            # the crate under test (staged Cargo.toml + src/)
//!   fuzz/
//!     Cargo.toml          # depends on libfuzzer-sys + the crate (path = "..")
//!     fuzz_targets/<name>.rs   # the generated `fuzz_target!` harness
//! ```
//!
//! `cargo fuzz build <name>` (run from the crate root) produces a standard
//! libFuzzer binary at `fuzz/target/<triple>/release/<name>`. Once that binary
//! is copied into the workspace under the `fuzz_<target>` name the run step
//! expects, the existing libFuzzer run path drives it unchanged -- no new engine
//! adapter is needed.
//!
//! The functions here are pure (they render strings and derive names); the file
//! I/O and sandbox invocation live in [`crate::generator`].

/// Render `fuzz/Cargo.toml` for a cargo-fuzz project.
///
/// `crate_name` is the package name of the crate under test (its `[package]
/// name`), depended on by path; `target_name` is the single fuzz binary.
#[must_use]
pub fn fuzz_cargo_toml(crate_name: &str, target_name: &str) -> String {
    format!(
        r#"[package]
name = "{crate_name}-fuzz"
version = "0.0.0"
publish = false
edition = "2021"

[package.metadata]
cargo-fuzz = true

[dependencies]
libfuzzer-sys = "0.4"

[dependencies.{crate_name}]
path = ".."

# Prevent this manifest from being absorbed into a parent workspace.
[workspace]
members = ["."]

[[bin]]
name = "{target_name}"
path = "fuzz_targets/{target_name}.rs"
test = false
doc = false
bench = false
"#
    )
}

/// Extract the `[package] name` from a crate's `Cargo.toml`.
///
/// Returns `None` when the manifest is not valid TOML, has no string
/// `[package] name` (a workspace-inherited or table value is not resolved), or
/// the name is not a valid crate name: it is written into the generated
/// `fuzz/Cargo.toml`.
#[must_use]
pub fn crate_name_from_cargo_toml(cargo_toml: &str) -> Option<String> {
    let manifest: toml::Table = cargo_toml.parse().ok()?;
    let name = manifest.get("package")?.get("name")?.as_str()?;
    let mut chars = name.chars();
    let valid = chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    valid.then(|| name.to_owned())
}

/// Normalize a name to a valid cargo target / Rust binary name: keep ASCII
/// alphanumerics and `_`, map every other byte to `_`, and guarantee a non-empty
/// result. Used for both the `[[bin]]` name and the `fuzz_targets/<name>.rs`
/// filename so they always agree and never need shell quoting.
#[must_use]
pub fn sanitize_target_name(name: &str) -> String {
    let mut out: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        out.push_str("fuzz_target");
    }
    out
}

/// The project directory holding the crates the project carries with it: the
/// tree `cargo vendor` writes.
pub const VENDOR_DIR: &str = "vendor";

/// The image's own vendored crates: `libfuzzer-sys` and what it depends on.
const IMAGE_VENDOR_DIR: &str = "/opt/rust/vendor";

/// Where the build joins the image's crates and the project's crates into
/// the one directory source cargo resolves from.
const MERGED_VENDOR_DIR: &str = "/tmp/oxfuzz-vendor";

/// The bash script that builds a cargo-fuzz `target_name` and copies the produced
/// libFuzzer binary to `<container_ws>/<output_name>` (the path the run step
/// expects). Runs from `container_ws`, the crate root where `fuzz/` lives.
///
/// When the staged project has a [`VENDOR_DIR`], its crates and the image's
/// are linked into one directory and the image's `vendored-sources` source is
/// pointed at it from a config file in the workspace, so the project's
/// crates.io dependencies resolve without a network. Offline mode, set in
/// the image's cargo config, is not touched.
///
/// `target_name` must already be [`sanitize_target_name`]d and `container_ws` is
/// a value we control (`/work`), so no shell quoting is required. Sanitizer
/// selection is left to cargo-fuzz's defaults (`AddressSanitizer`).
#[must_use]
pub fn build_script(target_name: &str, output_name: &str, container_ws: &str) -> String {
    format!(
        "cd {container_ws} && if [ -d {container_ws}/{VENDOR_DIR} ]; then \
         mkdir -p {MERGED_VENDOR_DIR} {container_ws}/.cargo \
         && for crate in {IMAGE_VENDOR_DIR}/*/; do \
         ln -s \"${{crate%/}}\" \"{MERGED_VENDOR_DIR}/image-$(basename \"$crate\")\"; done \
         && for crate in {container_ws}/{VENDOR_DIR}/*/; do \
         ln -s \"${{crate%/}}\" \"{MERGED_VENDOR_DIR}/project-$(basename \"$crate\")\"; done \
         && printf '[source.vendored-sources]\\ndirectory = \"{MERGED_VENDOR_DIR}\"\\n' \
         > {container_ws}/.cargo/config.toml; fi \
         && cargo fuzz build {target_name} \
         && cp {container_ws}/fuzz/target/*/release/{target_name} {container_ws}/{output_name} \
         && chmod +x {container_ws}/{output_name}",
    )
}

#[cfg(test)]
mod tests {
    use super::{build_script, crate_name_from_cargo_toml, fuzz_cargo_toml, sanitize_target_name};

    #[test]
    fn fuzz_manifest_declares_crate_dep_and_binary() {
        let toml = fuzz_cargo_toml("mylib", "fuzz_parse");
        assert!(toml.contains("libfuzzer-sys"));
        assert!(toml.contains("[dependencies.mylib]"));
        assert!(toml.contains("path = \"..\""));
        assert!(toml.contains("name = \"fuzz_parse\""));
        assert!(toml.contains("path = \"fuzz_targets/fuzz_parse.rs\""));
    }

    #[test]
    fn extracts_package_name() {
        let cargo = "[package]\nname = \"my-crate\"\nversion = \"0.1.0\"\n";
        assert_eq!(
            crate_name_from_cargo_toml(cargo).as_deref(),
            Some("my-crate")
        );
    }

    #[test]
    fn ignores_name_outside_package_section() {
        // A `name` under `[dependencies]`/`[[bin]]` must not be mistaken for the
        // package name.
        let cargo = "[dependencies]\nname = \"nope\"\n\n[package]\nname = \"real\"\n";
        assert_eq!(crate_name_from_cargo_toml(cargo).as_deref(), Some("real"));
    }

    #[test]
    fn package_name_tolerates_comments_and_single_quotes() {
        for cargo in [
            "[package]\nname = \"foo\" # lib\n",
            "[package]\nname = 'foo'\n",
            "[package] # the crate\nname=\"foo\"\nversion = \"1\"\n",
        ] {
            assert_eq!(crate_name_from_cargo_toml(cargo).as_deref(), Some("foo"));
        }
    }

    #[test]
    fn a_package_name_that_is_not_a_crate_name_is_refused() {
        for name in ["foo bar", "foo\\\"x", "a/b", "-x", "1abc"] {
            let cargo = format!("[package]\nname = \"{name}\"\n");
            assert_eq!(crate_name_from_cargo_toml(&cargo), None, "{name}");
        }
    }

    #[test]
    fn missing_package_name_is_none() {
        assert_eq!(
            crate_name_from_cargo_toml("[dependencies]\nfoo = \"1\"\n"),
            None
        );
    }

    #[test]
    fn sanitizes_names() {
        assert_eq!(sanitize_target_name("fuzz_parse"), "fuzz_parse");
        assert_eq!(sanitize_target_name("fuzz-my.sym"), "fuzz_my_sym");
        assert_eq!(sanitize_target_name(""), "fuzz_target");
    }

    #[test]
    fn build_script_builds_and_copies_to_expected_name() {
        let s = build_script("fuzz_parse", "fuzz_parse", "/work");
        assert!(s.contains("cargo fuzz build fuzz_parse"));
        assert!(s.contains("/work/fuzz/target/*/release/fuzz_parse"));
        assert!(s.contains("/work/fuzz_parse"));
    }

    #[test]
    fn a_vendored_tree_is_joined_with_the_images_crates_before_the_build() {
        let script = build_script("fuzz_parse", "fuzz_parse", "/work");
        // Only a project that carries a vendor tree changes the source.
        let guard = script.find("if [ -d /work/vendor ]; then").unwrap();
        let build = script.find("cargo fuzz build").unwrap();
        assert!(guard < build);
        assert!(script.contains(
            "for crate in /opt/rust/vendor/*/; do \
             ln -s \"${crate%/}\" \"/tmp/oxfuzz-vendor/image-$(basename \"$crate\")\"; done"
        ));
        assert!(script.contains(
            "for crate in /work/vendor/*/; do \
             ln -s \"${crate%/}\" \"/tmp/oxfuzz-vendor/project-$(basename \"$crate\")\"; done"
        ));
        assert!(script.contains(
            "printf '[source.vendored-sources]\\ndirectory = \"/tmp/oxfuzz-vendor\"\\n' \
             > /work/.cargo/config.toml; fi && cargo fuzz build fuzz_parse"
        ));
        // Nothing in the script turns the network on.
        assert!(!script.contains("offline"));
    }
}
