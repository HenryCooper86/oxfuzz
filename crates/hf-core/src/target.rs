//! Fuzzing target taxonomy.
//!
//! See `docs/standards/TARGET_TAXONOMY.md`.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use uuid::Uuid;

/// The language of a fuzzing target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetLanguage {
    C,
    Cpp,
    Rust,
    Go,
    Python,
    Java,
    JavaScript,
}

impl TargetLanguage {
    /// The canonical id used on the wire, in configs, and on the command line.
    /// Round-trips through [`std::str::FromStr`], so a value handed to a frontend
    /// comes back parseable.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::C => "c",
            Self::Cpp => "cpp",
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Python => "python",
            Self::Java => "java",
            Self::JavaScript => "javascript",
        }
    }

    /// Source-file extensions (without the dot) that belong to this language.
    /// The single source of truth for the discovery scanners; the
    /// [`LanguageBackend`] trait delegates here.
    #[must_use]
    pub const fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::C => &["c", "h"],
            Self::Cpp => &["cc", "cpp", "cxx", "hpp", "hh"],
            Self::Rust => &["rs"],
            Self::Go => &["go"],
            Self::Python => &["py"],
            Self::Java => &["java"],
            Self::JavaScript => &["js", "mjs", "cjs"],
        }
    }

    /// The generated harness source filename (e.g. `harness.c`).
    #[must_use]
    pub const fn harness_filename(self) -> &'static str {
        match self {
            Self::C => "harness.c",
            Self::Cpp => "harness.cc",
            Self::Rust => "harness.rs",
            // A `_test.go` file is compiled only by `go test`; the harness is
            // one fuzz test placed beside the package it exercises.
            Self::Go => "oxfuzz_fuzz_test.go",
            Self::Python => "harness.py",
            // The file is named after the public class it declares.
            Self::Java => "OxfuzzFuzzTarget.java",
            Self::JavaScript => "harness.mjs",
        }
    }

    /// Whether a target in this language compiles to a libFuzzer binary, so the
    /// libFuzzer can drive it.
    #[must_use]
    pub const fn libfuzzer_compatible(self) -> bool {
        matches!(self, Self::C | Self::Cpp | Self::Rust)
    }

    /// Every language with a working harness build path, in canonical
    /// presentation order. Membership must agree with [`Self::harnessable`];
    /// the pair exists so the predicate stays `const` while the set is
    /// iterable for user-facing messages.
    pub const HARNESSABLE: &[Self] = &[
        Self::C,
        Self::Cpp,
        Self::Rust,
        Self::Go,
        Self::Python,
        Self::Java,
        Self::JavaScript,
    ];

    /// Whether the harness pipeline can draft, build, and qualify a harness
    /// for this language today.
    ///
    /// This is the single source of truth for the discovery-vs-harnessing
    /// distinction (Engineering Protocol 2.18). Every variant is harnessable
    /// today, but not under every engine: Go runs through the go-native
    /// engine only, Python through the atheris engine only, Java through the
    /// jazzer engine only, and JavaScript through the jazzer-js engine only.
    /// Those engines are outside the default engine set, so such a harness
    /// is still refused until the operator enables its engine
    /// (docs/design/go-native-fuzzing-design.md,
    /// docs/design/python-atheris-fuzzing-design.md,
    /// docs/design/jvm-jazzer-fuzzing-design.md,
    /// docs/design/javascript-jazzerjs-fuzzing-design.md).
    /// Harness authoring operations enforce this predicate directly, so a
    /// discovered-but-unsupported target fails with its language and the
    /// supported set rather than at a late build step.
    ///
    /// Distinct from [`Self::libfuzzer_compatible`]: Go is harnessable but
    /// builds a `go test` binary, not a libFuzzer one.
    #[must_use]
    pub const fn harnessable(self) -> bool {
        matches!(
            self,
            Self::C
                | Self::Cpp
                | Self::Rust
                | Self::Go
                | Self::Python
                | Self::Java
                | Self::JavaScript
        )
    }

    /// The engine a harness in this language runs under when nothing else
    /// is chosen: libFuzzer for the languages that compile to a libFuzzer
    /// binary, Go's native fuzzer for Go, Atheris for Python, Jazzer for
    /// Java, Jazzer.js for JavaScript. `None` for a discovery-only language.
    /// User-facing next-step commands name this engine, so a Go target is
    /// never pointed at an engine that refuses it.
    #[must_use]
    pub const fn default_engine(self) -> Option<crate::engine::EngineKind> {
        match self {
            Self::C | Self::Cpp | Self::Rust => Some(crate::engine::EngineKind::LibFuzzer),
            Self::Go => Some(crate::engine::EngineKind::GoNative),
            Self::Python => Some(crate::engine::EngineKind::Atheris),
            Self::Java => Some(crate::engine::EngineKind::Jazzer),
            Self::JavaScript => Some(crate::engine::EngineKind::JazzerJs),
        }
    }

    /// The canonical ids of the harnessable languages, rendered for
    /// user-facing messages (e.g. "c, cpp, rust"). Membership comes from
    /// [`Self::HARNESSABLE`], mirroring [`crate::engine::EngineKind::advertised_ids`].
    #[must_use]
    pub fn harnessable_ids() -> String {
        Self::HARNESSABLE
            .iter()
            .map(|language| language.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Per-language facts the fuzzing pipeline dispatches on: source extensions, the
/// harness filename, whether the language compiles to a libFuzzer binary, and
/// whether a harness can be built for it at all.
///
/// Centralizing these makes [`TargetLanguage`] the single source of truth,
/// replacing the `match TargetLanguage` arms that were scattered across the
/// discovery, harness, and engine crates. Adding a language means adding a
/// variant plus one arm to each method here -- not editing every dispatch site.
pub trait LanguageBackend {
    /// Source-file extensions (without the dot) that belong to this language.
    fn extensions(&self) -> &'static [&'static str];
    /// The generated harness source filename (e.g. `harness.c`).
    fn harness_filename(&self) -> &'static str;
    /// Whether a target in this language compiles to a libFuzzer binary, so the
    /// libFuzzer can drive it.
    fn libfuzzer_compatible(&self) -> bool;
    /// Whether the harness pipeline can draft, build, and qualify a harness
    /// for this language today.
    fn harnessable(&self) -> bool;
}

impl LanguageBackend for TargetLanguage {
    fn extensions(&self) -> &'static [&'static str] {
        (*self).extensions()
    }

    fn harness_filename(&self) -> &'static str {
        (*self).harness_filename()
    }

    fn libfuzzer_compatible(&self) -> bool {
        (*self).libfuzzer_compatible()
    }

    fn harnessable(&self) -> bool {
        (*self).harnessable()
    }
}

impl std::str::FromStr for TargetLanguage {
    type Err = String;

    /// Parse a language name (case-insensitive, with common aliases). Unknown
    /// names are rejected so entrypoints fail uniformly rather than silently
    /// defaulting to C.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "c" => Ok(Self::C),
            "cpp" | "c++" | "cxx" => Ok(Self::Cpp),
            "rust" | "rs" => Ok(Self::Rust),
            "go" | "golang" => Ok(Self::Go),
            "python" | "py" => Ok(Self::Python),
            "java" => Ok(Self::Java),
            "javascript" | "js" | "node" => Ok(Self::JavaScript),
            other => Err(format!(
                "unknown target language '{other}' (expected one of: \
                 c, cpp, rust, go, python, java, javascript)"
            )),
        }
    }
}

/// The kind of fuzzing target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TargetKind {
    Function,
    Parser,
    ApiEntry,
    Ffi,
    /// The entry point of a fuzz harness the project ships, run as it is.
    ShippedHarness,
}

/// The input surface of a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InputSurface {
    Bytes,
    Structured,
    File,
    Stdin,
}

/// The sanitizer to apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Sanitizer {
    None,
    Address,
    Undefined,
    Memory,
    Thread,
}

impl Sanitizer {
    /// Canonical lowercase id used by the CLI and configuration files.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Address => "address",
            Self::Undefined => "undefined",
            Self::Memory => "memory",
            Self::Thread => "thread",
        }
    }
}

impl std::str::FromStr for Sanitizer {
    type Err = String;

    /// Parse a canonical sanitizer id. Only the exact lowercase ids are
    /// accepted so the CLI, config files, and the REST/IPC wire agree on one
    /// spelling; which ids a build may actually select is a separate policy
    /// decision (see `hf-service` fuzzing settings).
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" => Ok(Self::None),
            "address" => Ok(Self::Address),
            "undefined" => Ok(Self::Undefined),
            "memory" => Ok(Self::Memory),
            "thread" => Ok(Self::Thread),
            other => Err(format!(
                "unknown sanitizer '{other}' (expected one of: address, undefined, memory, thread, none)"
            )),
        }
    }
}

/// A source location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLocation {
    pub file: PathBuf,
    pub line: u32,
    pub col: u32,
    #[serde(default)]
    pub end_line: Option<u32>,
    #[serde(default)]
    pub end_col: Option<u32>,
}

/// A candidate fuzzing target produced by `hf-discovery`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetCandidate {
    pub id: Uuid,
    pub project_root: PathBuf,
    pub language: TargetLanguage,
    pub symbol: String,
    pub kind: TargetKind,
    pub location: SourceLocation,
    pub signature: Option<String>,
    pub input_surface: InputSurface,
    pub complexity: u32,
    pub fit_score: f64,
    pub sanitizers: Vec<Sanitizer>,
    pub rationale: String,
    /// Project functions transitively reachable from this one (direct calls,
    /// capped). Empty until reachability analysis runs.
    #[serde(default)]
    pub reachable_functions: Vec<String>,
    /// Cyclomatic complexity of this function plus all reachable functions --
    /// how much code fuzzing this target exercises.
    #[serde(default)]
    pub accumulated_complexity: u32,
}

impl TargetCandidate {
    /// The defining file relative to the canonical project root, falling back
    /// to the stored path verbatim when it lies outside the root (or is
    /// already relative). This is the file component of the persistence
    /// identity `(project_root, file, symbol)` and of the `file::symbol`
    /// qualifier accepted by target resolution.
    #[must_use]
    pub fn relative_file(&self) -> String {
        self.location
            .file
            .strip_prefix(&self.project_root)
            .unwrap_or(&self.location.file)
            .to_string_lossy()
            .into_owned()
    }
}

/// A ranked inventory of fuzzing targets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInventory {
    pub project_root: PathBuf,
    pub candidates: Vec<TargetCandidate>,
    /// Project-only call adjacency (`caller -> direct project callees`), for the
    /// call-tree view. Empty until reachability/scanning populates it.
    #[serde(default)]
    pub call_graph: std::collections::HashMap<String, Vec<String>>,
}

impl TargetInventory {
    /// Returns candidates sorted by fit score descending.
    #[must_use]
    pub fn ranked(&self) -> Vec<&TargetCandidate> {
        let mut sorted: Vec<&TargetCandidate> = self.candidates.iter().collect();
        sorted.sort_by(|a, b| {
            b.fit_score
                .partial_cmp(&a.fit_score)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
        sorted
    }
}

#[cfg(test)]
mod tests {
    use super::{
        InputSurface, LanguageBackend, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
    };
    use std::path::PathBuf;

    fn candidate(project_root: &str, file: &str) -> TargetCandidate {
        TargetCandidate {
            id: uuid::Uuid::new_v4(),
            project_root: PathBuf::from(project_root),
            language: TargetLanguage::C,
            symbol: "parse_opts".to_owned(),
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
            fit_score: 0.5,
            sanitizers: Vec::new(),
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        }
    }

    #[test]
    fn source_location_reads_legacy_json_without_end_coordinates() {
        let location: SourceLocation =
            serde_json::from_str(r#"{"file":"src/parser.c","line":4,"col":1}"#).unwrap();
        assert_eq!(location.end_line, None);
        assert_eq!(location.end_col, None);
    }

    #[test]
    fn language_backend_delegates_to_inherent_facts() {
        for lang in [
            TargetLanguage::C,
            TargetLanguage::Cpp,
            TargetLanguage::Rust,
            TargetLanguage::Go,
            TargetLanguage::Python,
        ] {
            // The trait is a thin, dyn-capable view over the inherent const
            // methods -- both must agree so the single source of truth holds.
            assert_eq!(LanguageBackend::extensions(&lang), lang.extensions());
            assert_eq!(
                LanguageBackend::harness_filename(&lang),
                lang.harness_filename()
            );
            assert_eq!(
                LanguageBackend::libfuzzer_compatible(&lang),
                lang.libfuzzer_compatible()
            );
            assert_eq!(LanguageBackend::harnessable(&lang), lang.harnessable());
            // The harness filename carries a matching extension.
            let ext = lang.harness_filename().rsplit('.').next().unwrap();
            assert!(lang.extensions().contains(&ext), "{lang:?} harness ext");
        }
        assert!(TargetLanguage::C.libfuzzer_compatible());
        assert!(!TargetLanguage::Go.libfuzzer_compatible());
    }

    #[test]
    fn relative_file_strips_the_project_root_prefix() {
        let c = candidate("/proj", "/proj/src/a.c");
        assert_eq!(c.relative_file(), "src/a.c");
    }

    #[test]
    fn relative_file_falls_back_to_the_absolute_path_outside_the_root() {
        let c = candidate("/proj", "/elsewhere/a.c");
        assert_eq!(c.relative_file(), "/elsewhere/a.c");
    }

    #[test]
    fn relative_file_keeps_an_already_relative_path() {
        let c = candidate("/proj", "src/a.c");
        assert_eq!(c.relative_file(), "src/a.c");
    }

    #[test]
    fn every_language_is_harnessable_under_the_engine_that_runs_it() {
        for (lang, expected) in [
            (TargetLanguage::C, true),
            (TargetLanguage::Cpp, true),
            (TargetLanguage::Rust, true),
            (TargetLanguage::Go, true),
            (TargetLanguage::Python, true),
            (TargetLanguage::Java, true),
            (TargetLanguage::JavaScript, true),
        ] {
            assert_eq!(lang.harnessable(), expected, "{lang:?}");
        }
        assert!(!TargetLanguage::Go.libfuzzer_compatible());
        assert!(TargetLanguage::Go.harness_filename().ends_with("_test.go"));
        // The rendered supported set is derived from the same predicate, so a
        // language that becomes harnessable joins every user-facing message at
        // once.
        assert_eq!(
            TargetLanguage::harnessable_ids(),
            "c, cpp, rust, go, python, java, javascript"
        );
        assert_eq!("js".parse(), Ok(TargetLanguage::JavaScript));
        assert_eq!(
            TargetLanguage::JavaScript.as_str().parse(),
            Ok(TargetLanguage::JavaScript)
        );
        assert_eq!(TargetLanguage::JavaScript.harness_filename(), "harness.mjs");
        assert_eq!(
            TargetLanguage::JavaScript.extensions(),
            ["js", "mjs", "cjs"]
        );
        assert!(!TargetLanguage::JavaScript.libfuzzer_compatible());
        assert_eq!(
            TargetLanguage::JavaScript.default_engine(),
            Some(crate::engine::EngineKind::JazzerJs)
        );
        assert!(!TargetLanguage::Java.libfuzzer_compatible());
        assert_eq!(
            TargetLanguage::Java.default_engine(),
            Some(crate::engine::EngineKind::Jazzer)
        );
        assert!(!TargetLanguage::Python.libfuzzer_compatible());
        // Every harnessable language names the engine that runs it, and that
        // engine accepts the language.
        for language in TargetLanguage::HARNESSABLE {
            let engine = language
                .default_engine()
                .expect("a harnessable language runs");
            assert!(engine.supports_language(*language), "{language:?}");
        }
        assert_eq!(
            TargetLanguage::Go.default_engine(),
            Some(crate::engine::EngineKind::GoNative)
        );
        assert_eq!(
            TargetLanguage::Python.default_engine(),
            Some(crate::engine::EngineKind::Atheris)
        );
        for lang in [
            TargetLanguage::C,
            TargetLanguage::Cpp,
            TargetLanguage::Rust,
            TargetLanguage::Go,
            TargetLanguage::Python,
            TargetLanguage::Java,
            TargetLanguage::JavaScript,
        ] {
            assert_eq!(
                TargetLanguage::HARNESSABLE.contains(&lang),
                lang.harnessable(),
                "{lang:?}"
            );
        }
    }

    #[test]
    fn sanitizer_canonical_ids_round_trip() {
        use super::Sanitizer;
        for (sanitizer, id) in [
            (Sanitizer::None, "none"),
            (Sanitizer::Address, "address"),
            (Sanitizer::Undefined, "undefined"),
            (Sanitizer::Memory, "memory"),
            (Sanitizer::Thread, "thread"),
        ] {
            assert_eq!(sanitizer.as_str(), id);
            assert_eq!(id.parse::<Sanitizer>().unwrap(), sanitizer);
        }
    }

    #[test]
    fn sanitizer_parse_rejects_unknown_ids() {
        use super::Sanitizer;
        let error = "asan".parse::<Sanitizer>().unwrap_err();
        assert!(error.contains("asan"), "{error}");
        assert!(error.contains("address"), "{error}");
        assert!("".parse::<Sanitizer>().is_err());
        assert!("Address".parse::<Sanitizer>().is_err());
    }

    #[test]
    fn test_target_language_serde_roundtrip() {
        for lang in [
            TargetLanguage::C,
            TargetLanguage::Cpp,
            TargetLanguage::Rust,
            TargetLanguage::Go,
            TargetLanguage::Python,
        ] {
            let json = serde_json::to_string(&lang).unwrap();
            let parsed: TargetLanguage = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, lang);
        }
        // The wire representation is the variant name; adding Go/Python must
        // not change the encoding of the existing variants.
        assert_eq!(
            serde_json::to_string(&TargetLanguage::Go).unwrap(),
            "\"Go\""
        );
        assert_eq!(
            serde_json::to_string(&TargetLanguage::Python).unwrap(),
            "\"Python\""
        );
    }
}
