//! How the project calls a target, gathered for the prompts that need it.
//!
//! A harness draft needs the setup and cleanup around a call; a crash verdict
//! needs to know which arguments a real caller can pass. Both come from the
//! project's own sources, read here under the same containment and size rules
//! as every other prompt source.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use hf_core::crash::Crash;
use hf_core::target::{TargetCandidate, TargetLanguage};
use hf_discovery::usage::{self, HandleRole};
use hf_prompt::{TargetCall, TargetUsage};
use uuid::Uuid;

use super::target_source::{is_header_extension, read_project_file, read_target_definition};

/// Source files searched for callers and type definitions.
const MAX_SEARCHED_FILES: usize = 4000;

/// Source bytes read in one search.
const MAX_SEARCHED_BYTES: usize = 64 * 1024 * 1024;

/// Callers shown.
const MAX_CALLS: usize = 3;

/// Declarations shown per handle role.
const MAX_HANDLE_FUNCTIONS: usize = 6;

/// Gather how the project inside `canonical_root` uses `candidate`.
///
/// Empty for a language other than C and C++, and for a project that cannot be
/// walked: the section is optional context.
fn gather_target_usage(canonical_root: &Path, candidate: &TargetCandidate) -> TargetUsage {
    let mut gathered = TargetUsage::default();
    let types = candidate
        .signature
        .as_deref()
        .map(usage::parameter_types)
        .unwrap_or_default();
    let mut undefined = types.clone();
    let mut calls: Vec<(bool, usize, TargetCall)> = Vec::new();
    let mut read_bytes = 0_usize;
    for relative in source_files(canonical_root, candidate.language) {
        let Some(file) = read_project_file(canonical_root, &relative) else {
            continue;
        };
        read_bytes = read_bytes.saturating_add(file.text.len());
        if read_bytes > MAX_SEARCHED_BYTES {
            tracing::warn!("project sources exceed the caller search limit; the rest is not read");
            break;
        }
        if relative
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(is_header_extension)
        {
            undefined.retain(|name| {
                let definition = file
                    .text
                    .contains(name.as_str())
                    .then(|| usage::type_definition(&file.text, candidate.language, name))
                    .flatten();
                match definition {
                    Some(definition) => {
                        gathered.types.push(definition);
                        false
                    }
                    None => true,
                }
            });
            for name in &types {
                if file.text.contains(name.as_str()) {
                    add_handles(&mut gathered, &file.text, candidate.language, name);
                }
            }
        }
        let short = candidate
            .symbol
            .rsplit("::")
            .next()
            .unwrap_or(&candidate.symbol);
        if file.text.contains(short) {
            let auxiliary = usage::is_auxiliary_path(&relative);
            for site in usage::call_sites(&file.text, candidate.language, &candidate.symbol) {
                let lines = site.text.lines().count();
                calls.push((
                    auxiliary,
                    lines,
                    TargetCall {
                        file: file.relative_file.clone(),
                        function: site.function,
                        line: site.line,
                        text: site.text,
                    },
                ));
            }
        }
    }
    gathered.calls = choose_calls(calls);
    gathered
}

/// [`gather_target_usage`] on a blocking thread: it reads and parses the
/// project's sources.
pub(super) async fn target_usage(
    canonical_root: &Path,
    candidate: &TargetCandidate,
) -> TargetUsage {
    let (root, candidate) = (canonical_root.to_path_buf(), candidate.clone());
    tokio::task::spawn_blocking(move || gather_target_usage(&root, &candidate))
        .await
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "caller search did not finish; callers omitted");
            TargetUsage::default()
        })
}

/// The target's definition followed by the project's own use of it, for a
/// prompt that judges a crash. `None` when the definition cannot be read.
pub(super) async fn target_evidence(
    canonical_root: &Path,
    candidate: &TargetCandidate,
) -> Option<String> {
    let definition = read_target_definition(canonical_root, candidate)?;
    Some(
        hf_prompt::render_target_source_section(
            &definition.relative_file,
            candidate.location.line,
            &definition.excerpt,
        ) + &hf_prompt::render_target_usage_section(&target_usage(canonical_root, candidate).await),
    )
}

/// The evidence of each target that `crashes` belong to, searched once per
/// target: a run's crashes share one.
pub(super) async fn evidence_by_target(
    canonical_root: &Path,
    targets: &[TargetCandidate],
    crashes: &[Crash],
) -> HashMap<Uuid, String> {
    let mut evidence = HashMap::new();
    for target in targets {
        if crashes.iter().any(|crash| crash.target_id == target.id) {
            if let Some(text) = target_evidence(canonical_root, target).await {
                evidence.insert(target.id, text);
            }
        }
    }
    evidence
}

/// The project's C and C++ files in a fixed order, headers of both languages
/// included: a C++ project declares its C interface in `.h` files.
fn source_files(canonical_root: &Path, language: TargetLanguage) -> Vec<PathBuf> {
    if !matches!(language, TargetLanguage::C | TargetLanguage::Cpp) {
        return Vec::new();
    }
    let mut files: Vec<PathBuf> = [TargetLanguage::C, TargetLanguage::Cpp]
        .into_iter()
        // A project that cannot be walked shows no usage; the prompt still
        // carries the target's definition.
        .filter_map(|language| {
            hf_discovery::discoverable_source_files(canonical_root, language).ok()
        })
        .flatten()
        .collect();
    files.sort();
    files.dedup();
    files.truncate(MAX_SEARCHED_FILES);
    files
}

fn add_handles(gathered: &mut TargetUsage, text: &str, language: TargetLanguage, name: &str) {
    for function in usage::handle_functions(text, language, name) {
        let known = match function.role {
            HandleRole::Creates => &mut gathered.creates,
            HandleRole::Releases => &mut gathered.releases,
        };
        if known.len() < MAX_HANDLE_FUNCTIONS && !known.contains(&function.declaration) {
            known.push(function.declaration);
        }
    }
}

/// Choose the callers to show: a test or example first, since it sets the
/// target up from nothing, then library code, since it shows what arguments
/// really arrive, then whatever is left. Short callers are preferred in each
/// group because they are shown whole.
fn choose_calls(mut calls: Vec<(bool, usize, TargetCall)>) -> Vec<TargetCall> {
    calls.sort_by(|a, b| (a.1, &a.2.file, a.2.line).cmp(&(b.1, &b.2.file, b.2.line)));
    let mut chosen = Vec::new();
    for auxiliary in [true, false] {
        if let Some(index) = calls.iter().position(|call| call.0 == auxiliary) {
            chosen.push(calls.remove(index).2);
        }
    }
    chosen.extend(calls.into_iter().map(|call| call.2));
    chosen.truncate(MAX_CALLS);
    chosen
}

#[cfg(test)]
mod tests {
    use super::gather_target_usage;
    use hf_core::target::{
        InputSurface, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
    };
    use std::path::{Path, PathBuf};

    fn candidate(root: &Path) -> TargetCandidate {
        TargetCandidate {
            id: uuid::Uuid::nil(),
            project_root: root.to_path_buf(),
            language: TargetLanguage::C,
            symbol: "parser_feed".to_owned(),
            kind: TargetKind::Parser,
            location: SourceLocation {
                file: PathBuf::from("src/parser.c"),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: Some("parser_feed(parser *p, const char *data)".to_owned()),
            input_surface: InputSurface::Bytes,
            complexity: 1,
            fit_score: 0.5,
            sanitizers: Vec::new(),
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 1,
        }
    }

    fn project(files: &[(&str, &str)]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        for (name, text) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        (dir, root)
    }

    #[test]
    fn callers_handles_and_types_are_gathered_from_the_project() {
        let (_dir, root) = project(&[
            (
                "include/parser.h",
                "typedef struct parser { int depth; } parser;\n\
                 parser *parser_new(void);\nvoid parser_free(parser *p);\n\
                 int parser_feed(parser *p, const char *data);\n",
            ),
            (
                "src/parser.c",
                "int parser_feed(parser *p, const char *data) { return data[0]; }\n",
            ),
            (
                "src/main.c",
                "int load(parser *p) {\n  return parser_feed(p, line());\n}\n",
            ),
            (
                "tests/test_parser.c",
                "int main(void) {\n  parser *p = parser_new();\n  parser_feed(p, \"x\");\n  \
                 parser_free(p);\n}\n",
            ),
        ]);
        let usage = gather_target_usage(&root, &candidate(&root));
        let files: Vec<_> = usage.calls.iter().map(|call| call.file.as_str()).collect();
        assert_eq!(files, ["tests/test_parser.c", "src/main.c"]);
        assert_eq!(usage.creates, ["parser *parser_new(void);"]);
        assert_eq!(usage.releases, ["void parser_free(parser *p);"]);
        assert_eq!(usage.types.len(), 1);

        let section = hf_prompt::render_target_usage_section(&usage);
        for expected in ["parser_new();", "release: void parser_free", "int depth;"] {
            assert!(section.contains(expected), "{expected}: {section}");
        }
    }

    #[test]
    fn a_project_that_never_calls_the_target_renders_no_section() {
        let (_dir, root) = project(&[("src/parser.c", "int parser_feed(void) { return 0; }\n")]);
        let usage = gather_target_usage(&root, &candidate(&root));
        assert!(hf_prompt::render_target_usage_section(&usage).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn a_caller_outside_the_project_is_not_read() {
        let (_outside_dir, outside) = project(&[(
            "secret.c",
            "int leak(parser *p) { return parser_feed(p, \"secret\"); }\n",
        )]);
        let (_dir, root) = project(&[("src/parser.c", "int parser_feed(void) { return 0; }\n")]);
        std::os::unix::fs::symlink(outside.join("secret.c"), root.join("src/link.c")).unwrap();
        assert!(gather_target_usage(&root, &candidate(&root))
            .calls
            .is_empty());
    }
}
