//! Target discovery scanner.
//!
//! Walks a project with the `ignore` crate, parses C/C++ source with
//! Tree-sitter, scans Rust/Go/Python/Java with dependency-free lexical scanners,
//! extracts function definitions, filters trivial ones, scores them with
//! input-surface and complexity heuristics, and returns a `TargetInventory`.
//!
//! See `docs/design/target-discovery-design.md`.

use std::path::{Path, PathBuf};

use hf_core::c_unit::{classify_unit, persistent_engine, UnitRole, LIBFUZZER_ENTRY};
use hf_core::error::ClassifiedError;
use hf_core::target::{
    InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetInventory, TargetKind,
    TargetLanguage,
};
use ignore::WalkBuilder;
use tree_sitter::Parser as TsParser;
use uuid::Uuid;

/// Discover fuzzing targets in a project.
///
/// # Errors
/// Returns `ClassifiedError` if the project root cannot be read.
pub async fn discover(
    project_root: &Path,
    lang: TargetLanguage,
) -> Result<TargetInventory, ClassifiedError> {
    discover_with_signals(project_root, lang)
        .await
        .map(|(inventory, _signals)| inventory)
}

/// Discover fuzzing targets and the native static-analysis signals produced by
/// the same parse.
///
/// The signals come from the trees the scan already built, so obtaining them
/// costs a query-cursor pass rather than a second walk of the project. Feed
/// them to [`crate::enrichment::score_overlay`] with the returned inventory.
///
/// Empty without the `native-analysis` feature, and for any language scanned
/// lexically, since those carry no tree to match against.
///
/// # Errors
/// Returns `ClassifiedError` if the project root cannot be read.
pub async fn discover_with_signals(
    project_root: &Path,
    lang: TargetLanguage,
) -> Result<(TargetInventory, Vec<crate::enrichment::EnrichmentSignal>), ClassifiedError> {
    // The recursive walk plus a tree-sitter parse of every source file is
    // seconds of blocking work on a large tree; running it inline would
    // monopolize a tokio worker and stall every other task on it. Off it goes
    // to the blocking pool, the same shape as `hf_corpus::seed_with_limits`.
    let project_root = project_root.to_path_buf();
    tokio::task::spawn_blocking(move || discover_blocking(&project_root, lang))
        .await
        .map_err(|error| ClassifiedError::Internal(format!("discovery task failed: {error}")))?
}

fn discover_blocking(
    project_root: &Path,
    lang: TargetLanguage,
) -> Result<(TargetInventory, Vec<crate::enrichment::EnrichmentSignal>), ClassifiedError> {
    let project_root = canonical_project_root(project_root)?;
    let (mut candidates, call_graph, signals) = match lang {
        TargetLanguage::C | TargetLanguage::Cpp => scan_c(&project_root, lang)?,
        TargetLanguage::Rust => scan_rust(&project_root)?,
        TargetLanguage::Go => scan_go(&project_root)?,
        TargetLanguage::Python => scan_python(&project_root)?,
        TargetLanguage::Java => scan_java(&project_root)?,
        TargetLanguage::JavaScript => scan_javascript(&project_root)?,
    };
    // Stamp the project root onto every candidate so downstream consumers
    // (persistence dedup keyed on (project, symbol, file), reports, ranking)
    // can tell which project a target belongs to. The scanner builds
    // candidates without it, so set it once here in the single discovery
    // entry point.
    //
    // Also derive a deterministic id from (project_root, relative_file,
    // symbol). A random per-pass id would orphan every harness/corpus/crash/run
    // stored against the target the next time discovery ran. A UUIDv5 over
    // the identity key keeps the id stable across passes and processes while
    // distinct definitions still get distinct ids.
    for c in &mut candidates {
        c.project_root.clone_from(&project_root);
        c.id = deterministic_target_id(c);
    }
    deprioritize_secondary_surface(&mut candidates, &project_root);
    let candidates = one_candidate_per_identity(candidates);
    Ok((
        TargetInventory {
            project_root,
            candidates,
            call_graph,
        },
        signals,
    ))
}

fn canonical_project_root(project_root: &Path) -> Result<PathBuf, ClassifiedError> {
    let canonical = std::fs::canonicalize(project_root).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve project root {}: {error}",
            project_root.display()
        ))
    })?;
    let metadata = std::fs::metadata(&canonical).map_err(|error| {
        ClassifiedError::Validation(format!(
            "inspect project root {}: {error}",
            canonical.display()
        ))
    })?;
    if !metadata.is_dir() {
        return Err(ClassifiedError::Validation(format!(
            "project root {} is not a directory",
            canonical.display()
        )));
    }
    Ok(canonical)
}

/// Fixed namespace for `oxfuzz` target ids so `UUIDv5` derivation is stable
/// across builds and processes.
const TARGET_ID_NAMESPACE: Uuid = Uuid::from_bytes([
    0x8f, 0x2a, 0x1c, 0x9b, 0x4d, 0x6e, 0x47, 0x3a, 0xa1, 0x02, 0x9c, 0x3e, 0x5f, 0x71, 0x8b, 0x40,
]);

/// Derive a deterministic target id from the persistence identity
/// `(project_root, relative_file, symbol)`. Same identity always yields the
/// same id.
///
/// The file component is the candidate's path relative to the canonical
/// project root, so two same-named functions in different files of one
/// project are distinct persisted targets instead of shadowing each other.
/// Storage re-homes onto the row matching the same key
/// (`Store::upsert_target`), so rediscovery keeps the first persisted id.
/// Keep one candidate per target id, in first-seen order.
///
/// A file can define the same function more than once, one definition per
/// preprocessor branch (c-ares `inet_ntop.c` under `#ifdef HAVE_INET_NTOP`).
/// The id covers (project, file, symbol), so those definitions are one
/// target; reporting both gives every consumer keyed on the id -- AI ranking,
/// persistence, `--target file::symbol` -- two rows for one key. The kept
/// definition is the most complex one (the earliest on a tie): a thin wrapper
/// over a system call is rarely the code worth fuzzing.
fn one_candidate_per_identity(candidates: Vec<TargetCandidate>) -> Vec<TargetCandidate> {
    let mut kept: Vec<TargetCandidate> = Vec::with_capacity(candidates.len());
    let mut slot: std::collections::HashMap<Uuid, usize> = std::collections::HashMap::new();
    for candidate in candidates {
        if let Some(&index) = slot.get(&candidate.id) {
            if candidate.complexity > kept[index].complexity {
                kept[index] = candidate;
            }
        } else {
            slot.insert(candidate.id, kept.len());
            kept.push(candidate);
        }
    }
    kept
}

fn deterministic_target_id(candidate: &TargetCandidate) -> Uuid {
    let key = format!(
        "{}::{}::{}",
        candidate.project_root.display(),
        candidate.relative_file(),
        candidate.symbol
    );
    Uuid::new_v5(&TARGET_ID_NAMESPACE, key.as_bytes())
}

/// File extensions considered per language.
fn exts_for(lang: TargetLanguage) -> &'static [&'static str] {
    // Source of truth lives on `TargetLanguage` (hf-core), so adding a language
    // does not require editing this crate's dispatch.
    lang.extensions()
}

/// Return the canonical C/C++ discovery source set as sorted project-relative paths.
///
/// The walk deliberately uses the same hidden-file and git-ignore semantics as
/// normal target discovery. Paths are retained only when they name a regular,
/// non-symlink file that resolves beneath `canonical_root`.
///
/// # Errors
/// Returns a validation error for an unsupported language, a non-canonical
/// project root, or an unsafe source path. Walker failures are surfaced rather
/// than returning a partial source set.
pub fn discoverable_source_files(
    canonical_root: &Path,
    lang: TargetLanguage,
) -> Result<Vec<PathBuf>, ClassifiedError> {
    let mut relative_paths = discoverable_source_files_in_walk_order(canonical_root, lang)?;
    relative_paths.sort();
    Ok(relative_paths)
}

fn discoverable_source_files_in_walk_order(
    canonical_root: &Path,
    lang: TargetLanguage,
) -> Result<Vec<PathBuf>, ClassifiedError> {
    if !matches!(lang, TargetLanguage::C | TargetLanguage::Cpp) {
        return Err(ClassifiedError::Validation(format!(
            "Semgrep source discovery does not support {}",
            lang.as_str()
        )));
    }
    let resolved_root = std::fs::canonicalize(canonical_root).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve project root {}: {error}",
            canonical_root.display()
        ))
    })?;
    if resolved_root != canonical_root {
        return Err(ClassifiedError::Validation(format!(
            "project root is not canonical: {}",
            canonical_root.display()
        )));
    }
    let root_metadata = std::fs::symlink_metadata(canonical_root).map_err(|error| {
        ClassifiedError::Validation(format!(
            "inspect project root {}: {error}",
            canonical_root.display()
        ))
    })?;
    if !root_metadata.file_type().is_dir() {
        return Err(ClassifiedError::Validation(format!(
            "project root is not a regular directory: {}",
            canonical_root.display()
        )));
    }

    let walker = project_walker(canonical_root);
    let extensions = exts_for(lang);
    let mut relative_paths = Vec::new();
    for entry in walker {
        let entry = entry.map_err(|error| ClassifiedError::Internal(error.to_string()))?;
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
            continue;
        };
        if !extensions.contains(&extension) {
            continue;
        }
        let relative = path.strip_prefix(canonical_root).map_err(|_| {
            ClassifiedError::Validation(format!(
                "discovered source escaped project root: {}",
                path.display()
            ))
        })?;
        if relative.as_os_str().is_empty()
            || relative.is_absolute()
            || !relative
                .components()
                .all(|component| matches!(component, std::path::Component::Normal(_)))
        {
            return Err(ClassifiedError::Validation(format!(
                "discovered source has an unsafe relative path: {}",
                relative.display()
            )));
        }
        let metadata = std::fs::symlink_metadata(path).map_err(|error| {
            ClassifiedError::Validation(format!(
                "inspect discovered source {}: {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(ClassifiedError::Validation(format!(
                "discovered source is not a regular file: {}",
                path.display()
            )));
        }
        let resolved = std::fs::canonicalize(path).map_err(|error| {
            ClassifiedError::Validation(format!(
                "resolve discovered source {}: {error}",
                path.display()
            ))
        })?;
        if resolved != path || !resolved.starts_with(canonical_root) {
            return Err(ClassifiedError::Validation(format!(
                "discovered source escaped its canonical project root: {}",
                path.display()
            )));
        }
        relative_paths.push(relative.to_path_buf());
    }
    Ok(relative_paths)
}

type ScanResult = (
    Vec<TargetCandidate>,
    std::collections::HashMap<String, Vec<String>>,
    Vec<crate::enrichment::EnrichmentSignal>,
);

/// Shared walker for the dependency-free lexical scanners (Rust, Go,
/// Python): visit every file with a matching extension, skipping files
/// `skip_file` rejects, and run `extract` over the text. Like the Rust
/// scanner precedent, no call edges are extracted, so the call graph comes
/// back empty and candidates flow into ranking unannotated.
fn scan_lexical(
    root: &Path,
    exts: &'static [&'static str],
    skip_file: fn(&Path) -> bool,
    harness_only: fn(&Path) -> bool,
    extract: fn(&str, &Path, &mut Vec<TargetCandidate>),
) -> Result<ScanResult, ClassifiedError> {
    let walker = project_walker(root);
    let mut files = Vec::new();
    for entry in walker {
        let entry = entry.map_err(|error| ClassifiedError::Internal(error.to_string()))?;
        // A directory whose name looks like a source file (e.g. `pkg.go/`) has a
        // matching extension; without this guard `read_to_string` would fail with
        // "is a directory" and the `?` below would abort the entire scan.
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        // The filters judge the path below the project root: the directories
        // the project itself is checked out under say nothing about it.
        let relative = path.strip_prefix(root).unwrap_or(path);
        if !exts.contains(&ext) || skip_file(relative) {
            continue;
        }
        files.push(path.to_path_buf());
    }
    // Sorted, not raw walk order: readdir order is filesystem-dependent, and
    // candidate order must be identical on every machine.
    files.sort();
    let mut candidates = Vec::new();
    for path in files {
        // A single unreadable or non-UTF-8 source file must not lose every
        // candidate found so far -- skip it and continue the pass.
        let Some(src) = read_source_lossy(&path) else {
            continue;
        };
        let first = candidates.len();
        extract(&src, &path, &mut candidates);
        keep_only_shipped_harness(&mut candidates, first);
        // A file in a test directory offers the harness it ships and nothing
        // else: its other functions are tests and their helpers.
        if harness_only(path.strip_prefix(root).unwrap_or(&path)) {
            let mut index = 0;
            candidates.retain(|candidate| {
                let keep = index < first || candidate.kind == TargetKind::ShippedHarness;
                index += 1;
                keep
            });
        }
    }
    Ok((candidates, std::collections::HashMap::new(), Vec::new()))
}

/// A file that is a fuzz harness offers its entry point and nothing else: its
/// other functions are parts of that harness (as with a C unit).
fn keep_only_shipped_harness(candidates: &mut Vec<TargetCandidate>, first: usize) {
    let is_harness = candidates[first..]
        .iter()
        .any(|candidate| candidate.kind == TargetKind::ShippedHarness);
    if !is_harness {
        return;
    }
    let mut index = 0;
    candidates.retain(|candidate| {
        let keep = index < first || candidate.kind == TargetKind::ShippedHarness;
        index += 1;
        keep
    });
}

/// Mark `candidate` as the entry point of a harness the project ships.
fn mark_shipped_harness(candidate: &mut TargetCandidate) {
    candidate.kind = TargetKind::ShippedHarness;
    candidate.fit_score = SHIPPED_HARNESS_FIT;
    "the project's own fuzz harness".clone_into(&mut candidate.rationale);
}

/// The callback an Atheris script registers: the second argument of
/// `atheris.Setup` in a file that also starts `atheris.Fuzz`.
fn atheris_callback(src: &str) -> Option<String> {
    let mut code = src
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'));
    if !code.any(|line| line.contains("atheris.Fuzz(")) {
        return None;
    }
    let setup = src.find("atheris.Setup(")?;
    let arguments = extract_paren_group(&src[setup..])?;
    let callback = split_top_level(&arguments).get(1)?.trim().to_owned();
    (!callback.is_empty() && callback == read_ident(&callback)).then_some(callback)
}

/// Read a source file for scanning.
///
/// Non-UTF-8 bytes are common in real projects (Latin-1 author names in
/// comments), and skipping such a file hides every function in it. Invalid
/// sequences become U+FFFD: line structure is unchanged, so reported line
/// numbers still match the file. An unreadable file (permissions, races) is
/// skipped with a warning so one bad path does not lose the whole scan.
fn read_source_lossy(path: &Path) -> Option<String> {
    match std::fs::read(path) {
        Ok(bytes) => Some(match String::from_utf8(bytes) {
            Ok(src) => src,
            Err(error) => {
                tracing::debug!(path = %path.display(), "decoding non-UTF-8 source lossily");
                String::from_utf8_lossy(error.as_bytes()).into_owned()
            }
        }),
        Err(error) => {
            tracing::warn!(path = %path.display(), %error, "skipping unreadable source file");
            None
        }
    }
}

/// The file `bazel vendor` writes at the top of a vendor directory.
const BAZEL_VENDOR_MARKER: &str = "VENDOR.bazel";

/// Whether `path`, taken below the project root, lies in a `vendor/` tree.
/// That holds third-party dependencies rather than the project's own
/// targets, and no language scan or main-language count may take it in.
pub(crate) fn is_vendored(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "vendor")
}

/// Walk a project's files, leaving out hidden and git-ignored paths and any
/// Bazel vendor directory.
///
/// A vendor directory holds the build rules and third-party repositories
/// Bazel copied in, under whatever name the project chose, so its marker
/// file identifies it. Those are the project's dependencies, not its own
/// targets, in every language.
pub(crate) fn project_walker(root: &Path) -> ignore::Walk {
    WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(true)
        .filter_entry(|entry| {
            entry.depth() == 0
                || !(entry.file_type().is_some_and(|kind| kind.is_dir())
                    && entry.path().join(BAZEL_VENDOR_MARKER).is_file())
        })
        .build()
}

/// Discover Rust fuzz targets with a dependency-free lexical scan.
///
/// Rust grammar is not vendored here, so this extracts public function
/// definitions (`pub fn`, incl. `async`/`unsafe`) lexically rather than via a
/// full parse. It finds the functions worth a `cargo-fuzz` harness -- public,
/// parameter-bearing, non-test -- and scores them with the same heuristics as
/// the C scanner. It is intentionally conservative: a missed multi-line
/// signature is a lost candidate, never a wrong one.
fn scan_rust(root: &Path) -> Result<ScanResult, ClassifiedError> {
    scan_lexical(
        root,
        exts_for(TargetLanguage::Rust),
        is_vendored,
        |_| false,
        extract_rust_functions,
    )
}

/// Discover Go fuzz targets with a dependency-free lexical scan, in the same
/// conservative style as the Rust scanner: exported (capitalized)
/// package-level functions and methods with at least one parameter.
fn scan_go(root: &Path) -> Result<ScanResult, ClassifiedError> {
    scan_lexical(
        root,
        exts_for(TargetLanguage::Go),
        is_vendored,
        |_| false,
        extract_go_functions,
    )
}

// A Go test file is scanned, for the fuzz tests it defines
// ([`extract_go_fuzz_tests`]).

/// Whether `path` is a Go test file.
fn is_go_test_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(hf_core::go_fuzz_test::is_test_file)
}

/// Offer each fuzz test of a Go test file as a harness the project ships.
/// The file's other functions are tests and their helpers, not library
/// surface, and stay out of the inventory.
fn extract_go_fuzz_tests(src: &str, path: &Path, out: &mut Vec<TargetCandidate>) {
    for test in hf_core::go_fuzz_test::fuzz_tests(src) {
        // One `[]byte` or `string` argument is the fuzz input as it is.
        let one_byte_input = test.arguments.as_deref().is_some_and(
            |arguments| matches!(arguments, [kind] if kind == "[]byte" || kind == "string"),
        );
        let mut candidate = TargetCandidate {
            id: Uuid::new_v4(),
            project_root: PathBuf::new(),
            language: TargetLanguage::Go,
            symbol: test.name,
            kind: TargetKind::Function,
            location: SourceLocation {
                file: path.to_path_buf(),
                line: u32::try_from(test.line).unwrap_or(u32::MAX),
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: Some(test.signature),
            input_surface: if one_byte_input {
                InputSurface::Bytes
            } else {
                InputSurface::Structured
            },
            complexity: 1,
            fit_score: 0.0,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        };
        mark_shipped_harness(&mut candidate);
        out.push(candidate);
    }
}

/// Discover Python fuzz targets with a dependency-free lexical scan, in the
/// same conservative style as the Rust scanner: top-level `def`s and class
/// methods (incl. `async`/decorated) with at least one parameter besides
/// `self`/`cls`.
fn scan_python(root: &Path) -> Result<ScanResult, ClassifiedError> {
    scan_lexical(
        root,
        exts_for(TargetLanguage::Python),
        is_vendored,
        |_| false,
        extract_python_functions,
    )
}

/// Discover Java fuzz targets with a dependency-free lexical scan, in the
/// same conservative style as the other lexical scanners: `public static`
/// methods, with at least one parameter, of the top-level class a file is
/// named after. That is the set a separate harness class can call without
/// constructing an object.
fn scan_java(root: &Path) -> Result<ScanResult, ClassifiedError> {
    scan_lexical(
        root,
        exts_for(TargetLanguage::Java),
        skip_java_file,
        is_java_test_path,
        extract_java_methods,
    )
}

/// The module and package descriptors declare no methods.
fn skip_java_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| matches!(n, "module-info.java" | "package-info.java"))
}

/// Test sources hold tests, not fuzzable library surface. A fuzz test the
/// project ships there is still a harness it offers.
fn is_java_test_path(path: &Path) -> bool {
    path.components()
        .any(|c| c.as_os_str() == "test" || c.as_os_str() == "tests")
}

/// The brace depth at the start of every line of Java source, counting only
/// braces that are code: not in a comment, a string, a text block, or a
/// character literal.
fn java_line_depths(src: &str) -> Vec<u32> {
    #[derive(PartialEq)]
    enum State {
        Code,
        LineComment,
        BlockComment,
        Text,
        TextBlock,
        Character,
    }
    let mut depths = vec![0_u32];
    let mut depth = 0_u32;
    let mut state = State::Code;
    let bytes = src.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        let rest = &bytes[at..];
        if byte == b'\n' {
            if state == State::LineComment {
                state = State::Code;
            }
            depths.push(depth);
            at += 1;
            continue;
        }
        match state {
            State::Code => {
                if rest.starts_with(b"//") {
                    state = State::LineComment;
                    at += 1;
                } else if rest.starts_with(b"/*") {
                    state = State::BlockComment;
                    at += 1;
                } else if rest.starts_with(b"\"\"\"") {
                    state = State::TextBlock;
                    at += 2;
                } else if byte == b'"' {
                    state = State::Text;
                } else if byte == b'\'' {
                    state = State::Character;
                } else if byte == b'{' {
                    depth += 1;
                } else if byte == b'}' {
                    depth = depth.saturating_sub(1);
                }
            }
            State::LineComment => {}
            State::BlockComment => {
                if rest.starts_with(b"*/") {
                    state = State::Code;
                    at += 1;
                }
            }
            State::Text | State::Character => {
                let close = if state == State::Text { b'"' } else { b'\'' };
                if byte == b'\\' {
                    at += 1;
                } else if byte == close {
                    state = State::Code;
                }
            }
            State::TextBlock => {
                if byte == b'\\' {
                    at += 1;
                } else if rest.starts_with(b"\"\"\"") {
                    state = State::Code;
                    at += 2;
                }
            }
        }
        at += 1;
    }
    depths
}

/// Extract `public static` methods of the top-level class a Java file is
/// named after. Methods are named `Class.method`; of several overloads the
/// first is kept, because a candidate is identified by its file and symbol.
/// Conservative like the other lexical scanners: a missed declaration is a
/// lost candidate, never a wrong one.
fn extract_java_methods(src: &str, path: &Path, out: &mut Vec<TargetCandidate>) {
    let Some(file_class) = path.file_stem().and_then(|stem| stem.to_str()) else {
        return;
    };
    let depths = java_line_depths(src);
    let mut in_file_class = false;
    let mut seen: Vec<String> = Vec::new();
    let mut byte_off = 0usize;
    for (idx, raw) in src.split_inclusive('\n').enumerate() {
        let line_start = byte_off;
        byte_off += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim_start();
        let depth = depths.get(idx).copied().unwrap_or(0);
        if depth == 0 {
            // A top-level type declaration opens or closes the scope the
            // candidates come from.
            let words: Vec<&str> = trimmed.split_whitespace().collect();
            let comment = trimmed.starts_with(['/', '*']);
            if let Some(at) = words.iter().position(|word| {
                matches!(
                    word.trim_start_matches('@'),
                    "class" | "interface" | "enum" | "record"
                )
            }) {
                if !comment {
                    let name = words.get(at + 1).map(|word| read_ident(word));
                    in_file_class = name.as_deref() == Some(file_class);
                }
            }
            continue;
        }
        if depth != 1 || !in_file_class || trimmed.starts_with('@') {
            continue;
        }
        let Some(open) = trimmed.find('(') else {
            continue;
        };
        let head = &trimmed[..open];
        if head.contains('=') {
            continue; // a field initializer, not a declaration
        }
        let words: Vec<&str> = head.split_whitespace().collect();
        if words.len() < 4 || !words.contains(&"public") || !words.contains(&"static") {
            continue;
        }
        let name = (*words.last().unwrap_or(&"")).to_owned();
        if name != read_ident(&name) || name == "main" || seen.contains(&name) {
            continue;
        }
        let name_off = line_start + (line.len() - trimmed.len()) + (open - name.len());
        let decl = &src[name_off..];
        let Some(params) = extract_paren_group(decl) else {
            continue;
        };
        let param_count = if params.trim().is_empty() {
            0
        } else {
            params.split(',').filter(|p| !p.trim().is_empty()).count()
        };
        if param_count == 0 {
            continue; // no untrusted input to feed
        }
        let byte_like = [
            "byte[]",
            "String",
            "InputStream",
            "ByteBuffer",
            "Reader",
            "CharSequence",
        ];
        let input_surface = if byte_like.iter().any(|kind| params.contains(kind)) {
            InputSurface::Bytes
        } else {
            InputSurface::Structured
        };
        let lower = name.to_ascii_lowercase();
        let kind = if [
            "parse",
            "decode",
            "deserialize",
            "read",
            "load",
            "unmarshal",
            "frombytes",
        ]
        .iter()
        .any(|k| lower.contains(k))
        {
            TargetKind::Parser
        } else {
            TargetKind::Function
        };
        let complexity = brace_body_complexity(
            decl,
            &[
                "if (", "if(", "for (", "for(", "while (", "while(", "case ", "catch ", "&&", "||",
            ],
        );
        let fit_score = compute_fit_score(
            kind,
            input_surface,
            complexity,
            param_count,
            // An array or string carries its own length.
            input_surface == InputSurface::Bytes,
        );
        // Jazzer's entry point, with either parameter type it accepts.
        let is_harness = name == "fuzzerTestOneInput"
            && param_count == 1
            && ["byte[]", "FuzzedDataProvider"]
                .iter()
                .any(|kind| params.contains(kind));
        seen.push(name.clone());
        out.push(TargetCandidate {
            id: Uuid::new_v4(),
            project_root: PathBuf::new(),
            language: TargetLanguage::Java,
            symbol: format!("{file_class}.{name}"),
            kind,
            location: SourceLocation {
                file: path.to_path_buf(),
                line: (idx + 1) as u32,
                col: (line.len() - trimmed.len() + 1) as u32,
                end_line: None,
                end_col: None,
            },
            signature: Some(trimmed.trim_end_matches('{').trim().to_owned()),
            input_surface,
            complexity,
            fit_score,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        });
        if let Some(candidate) = out.last_mut().filter(|_| is_harness) {
            mark_shipped_harness(candidate);
        }
    }
}

/// Discover JavaScript fuzz targets with a dependency-free lexical scan, in
/// the same conservative style as the other lexical scanners: functions a
/// module declares at its top level and exports under their own name. That
/// is the set a separate harness module can load and call without
/// constructing an object.
fn scan_javascript(root: &Path) -> Result<ScanResult, ClassifiedError> {
    scan_lexical(
        root,
        exts_for(TargetLanguage::JavaScript),
        skip_javascript_file,
        is_javascript_test_path,
        extract_javascript_functions,
    )
}

/// The packages a project carries are not its own targets, and neither are
/// its test files, its minified bundles, or its tool configuration.
fn skip_javascript_file(path: &Path) -> bool {
    path.components().any(|c| c.as_os_str() == "node_modules")
        || path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
            [".test.", ".spec.", ".min.", ".config."]
                .iter()
                .any(|marker| n.contains(marker))
        })
}

/// Test directories hold tests, not fuzzable library surface. A Jazzer.js
/// fuzz test the project ships there is still a harness it offers.
fn is_javascript_test_path(path: &Path) -> bool {
    path.components().any(|c| {
        ["test", "tests", "__tests__", "__mocks__"]
            .iter()
            .any(|dir| c.as_os_str() == *dir)
    })
}

/// The names a JavaScript module exports as themselves, read from its
/// column-zero export statements: `exports.name = name`, `module.exports =
/// { name }`, and `export { name }`. A renamed export is left out, because
/// the candidate is called by the name it is declared under.
fn javascript_exported_names(src: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut byte_off = 0usize;
    for raw in src.split_inclusive('\n') {
        let line_start = byte_off;
        byte_off += raw.len();
        let line = raw.trim_end();
        let member = line
            .strip_prefix("module.exports.")
            .or_else(|| line.strip_prefix("exports."));
        if let Some(member) = member {
            let name = javascript_ident(member);
            let value = member[name.len()..].trim_start().strip_prefix('=');
            if value.is_some_and(|value| javascript_ident(value.trim_start()) == name) {
                names.push(name);
            }
            continue;
        }
        let list = line
            .strip_prefix("module.exports")
            .map(str::trim_start)
            .and_then(|rest| rest.strip_prefix('='))
            .or_else(|| line.strip_prefix("export"))
            .map(str::trim_start)
            .filter(|rest| rest.starts_with('{'));
        if list.is_none() {
            continue;
        }
        let Some(open) = src[line_start..].find('{') else {
            continue;
        };
        let Some(body) = brace_group(&src[line_start + open..]) else {
            continue;
        };
        for entry in split_top_level(&body) {
            let entry = entry.trim();
            let name = javascript_ident(entry);
            let rest = entry[name.len()..].trim();
            let same = rest.is_empty()
                || rest
                    .strip_prefix(':')
                    .is_some_and(|value| value.trim() == name);
            if !name.is_empty() && same {
                names.push(name);
            }
        }
    }
    names
}

/// Read a leading JavaScript identifier (ASCII letters, digits, `_`, `$`).
fn javascript_ident(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '$')
        .collect()
}

/// The contents of the balanced `{...}` group `s` starts with.
fn brace_group(s: &str) -> Option<String> {
    let mut depth = 0i32;
    let mut out = String::new();
    for ch in s.chars() {
        match ch {
            '{' => {
                depth += 1;
                if depth == 1 {
                    continue;
                }
            }
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(out);
                }
            }
            _ => {}
        }
        out.push(ch);
    }
    None
}

/// Split `list` on the commas that are outside every bracket.
fn split_top_level(list: &str) -> Vec<String> {
    let mut depth = 0i32;
    let mut current = String::new();
    let mut out = Vec::new();
    for ch in list.chars() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(ch);
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out
}

/// A top-level JavaScript function declaration read from one line.
struct JavascriptDeclaration {
    name: String,
    is_async: bool,
    /// Whether the line itself exports the function.
    exported: bool,
    /// Byte offset, within the line, where the parameters start.
    parameters_at: usize,
    /// Whether the parameters are one bare name (`data => ...`).
    bare: bool,
}

/// Read the function a column-zero line declares: `function name(`, a
/// `const`/`let`/`var` bound to a function or arrow, or an `exports.name`
/// assignment of one, each optionally `async` and optionally `export`ed.
/// Generators and default exports are not candidates.
fn javascript_declaration(line: &str) -> Option<JavascriptDeclaration> {
    let (mut rest, mut exported) = match line.strip_prefix("export ") {
        Some(rest) => (rest.trim_start(), true),
        None => (line, false),
    };
    if rest.starts_with("default ") {
        return None;
    }
    let offset_of = |rest: &str| line.len() - rest.len();
    let function_parameters = |rest: &str| -> Option<(String, usize)> {
        let after = rest.strip_prefix("function")?;
        // `functional(` is a call of another name, not a declaration.
        if after.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
            return None;
        }
        if after.trim_start().starts_with('*') {
            return None;
        }
        let after = after.trim_start();
        let name = javascript_ident(after);
        let after = after[name.len()..].trim_start();
        after.starts_with('(').then(|| (name, offset_of(after)))
    };
    let strip_async = |rest: &mut &str| {
        let stripped = rest.strip_prefix("async ").map(str::trim_start);
        if let Some(stripped) = stripped {
            *rest = stripped;
        }
        stripped.is_some()
    };

    let mut declaration_async = strip_async(&mut rest);
    if let Some((name, parameters_at)) = function_parameters(rest) {
        return (!name.is_empty()).then_some(JavascriptDeclaration {
            name,
            is_async: declaration_async,
            exported,
            parameters_at,
            bare: false,
        });
    }
    if declaration_async {
        return None;
    }
    // A binding or an export assignment whose value is a function.
    let binding = ["const ", "let ", "var "]
        .iter()
        .find_map(|keyword| rest.strip_prefix(keyword));
    let member = rest
        .strip_prefix("module.exports.")
        .or_else(|| rest.strip_prefix("exports."));
    let target = match (binding, member) {
        (Some(binding), _) => binding.trim_start(),
        (None, Some(member)) if !exported => {
            exported = true;
            member
        }
        _ => return None,
    };
    let name = javascript_ident(target);
    if name.is_empty() {
        return None;
    }
    let mut value = target[name.len()..].trim_start().strip_prefix('=')?;
    if value.starts_with('=') || value.starts_with('>') {
        return None;
    }
    value = value.trim_start();
    declaration_async = strip_async(&mut value);
    if let Some((_, parameters_at)) = function_parameters(value) {
        return Some(JavascriptDeclaration {
            name,
            is_async: declaration_async,
            exported,
            parameters_at,
            bare: false,
        });
    }
    // An arrow function: `(parameters) =>` or `name =>`.
    if value.starts_with('(') {
        let end = paren_group_end(value)?;
        return value[end..]
            .trim_start()
            .starts_with("=>")
            .then_some(JavascriptDeclaration {
                name,
                is_async: declaration_async,
                exported,
                parameters_at: offset_of(value),
                bare: false,
            });
    }
    let parameter = javascript_ident(value);
    (!parameter.is_empty() && value[parameter.len()..].trim_start().starts_with("=>")).then_some(
        JavascriptDeclaration {
            name,
            is_async: declaration_async,
            exported,
            parameters_at: offset_of(value),
            bare: true,
        },
    )
}

/// Whether the `JSDoc` block that ends directly above line `idx` documents a
/// parameter the fuzz input can be handed to as it is.
fn javascript_documents_bytes(lines: &[&str], idx: usize) -> bool {
    let mut at = idx;
    let mut closed = false;
    while let Some(previous) = at.checked_sub(1) {
        at = previous;
        let text = lines[at].trim();
        if !closed {
            if !text.ends_with("*/") {
                return false;
            }
            closed = true;
        }
        if ["{Buffer}", "{Uint8Array}", "{string}", "{String}"]
            .iter()
            .any(|kind| text.contains(kind))
        {
            return true;
        }
        if text.starts_with("/*") {
            return false;
        }
    }
    false
}

/// Extract exported, parameter-bearing top-level function declarations from
/// JavaScript source. The recorded signature is the declaration normalized
/// to `[async ]function name(parameters)`, whatever form declared it.
fn extract_javascript_functions(src: &str, path: &Path, out: &mut Vec<TargetCandidate>) {
    if let Some(candidate) = javascript_shipped_harness(src, path) {
        out.push(candidate);
        return;
    }
    let exported = javascript_exported_names(src);
    let lines: Vec<&str> = src.lines().collect();
    let mut seen: Vec<String> = Vec::new();
    let mut byte_off = 0usize;
    for (idx, raw) in src.split_inclusive('\n').enumerate() {
        let line_start = byte_off;
        byte_off += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let Some(declaration) = javascript_declaration(line) else {
            continue;
        };
        let name = declaration.name;
        if !(declaration.exported || exported.contains(&name)) || seen.contains(&name) {
            continue;
        }
        let decl = &src[line_start + declaration.parameters_at..];
        let params = if declaration.bare {
            javascript_ident(decl)
        } else {
            let Some(params) = extract_paren_group(decl) else {
                continue;
            };
            params.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        let param_count = split_top_level(&params)
            .iter()
            .filter(|p| !p.trim().is_empty())
            .count();
        if param_count == 0 {
            continue; // no untrusted input to feed
        }
        let input_surface = if javascript_documents_bytes(&lines, idx) {
            InputSurface::Bytes
        } else {
            InputSurface::Structured
        };
        let kind = classify(&name);
        let complexity = brace_body_complexity(
            decl,
            &[
                "if (", "if(", "for (", "for(", "while (", "while(", "case ", "catch ", "&&", "||",
            ],
        );
        let fit_score = compute_fit_score(
            kind,
            input_surface,
            complexity,
            param_count,
            // A buffer or a string carries its own length.
            input_surface == InputSurface::Bytes,
        );
        let prefix = if declaration.is_async { "async " } else { "" };
        seen.push(name.clone());
        out.push(TargetCandidate {
            id: Uuid::new_v4(),
            project_root: PathBuf::new(),
            language: TargetLanguage::JavaScript,
            symbol: name.clone(),
            kind,
            location: SourceLocation {
                file: path.to_path_buf(),
                line: (idx + 1) as u32,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: Some(format!("{prefix}function {name}({params})")),
            input_surface,
            complexity,
            fit_score,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        });
    }
}

/// The ways a module exports a Jazzer.js fuzz target, at column zero.
const JAZZER_JS_ENTRIES: [&str; 6] = [
    "module.exports.fuzz",
    "exports.fuzz",
    "export function fuzz",
    "export async function fuzz",
    "export const fuzz",
    "export let fuzz",
];

/// Whether the package a module sits in starts Jazzer.js or depends on it.
fn package_uses_jazzer(path: &Path) -> bool {
    const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
    let Some(manifest) = path.parent().map(|dir| dir.join("package.json")) else {
        return false;
    };
    // A link or an outsized file is not a manifest to read here.
    std::fs::symlink_metadata(&manifest)
        .is_ok_and(|meta| meta.file_type().is_file() && meta.len() <= MAX_MANIFEST_BYTES)
        && read_source_lossy(&manifest).is_some_and(|text| {
            text.contains("\"@jazzer.js/core\"") || text.contains("jazzer fuzz")
        })
}

/// The harness of a module that exports `fuzz` and belongs to Jazzer.js: it
/// names the API, or its package does. An export called `fuzz` alone is not
/// enough: libraries use that name too.
fn javascript_shipped_harness(src: &str, path: &Path) -> Option<TargetCandidate> {
    if !src.contains("@jazzer.js/core") && !package_uses_jazzer(path) {
        return None;
    }
    let line = src.lines().position(|line| {
        JAZZER_JS_ENTRIES.iter().any(|entry| {
            line.strip_prefix(entry).is_some_and(|rest| {
                !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$')
            })
        })
    })?;
    let mut candidate = TargetCandidate {
        id: Uuid::new_v4(),
        project_root: PathBuf::new(),
        language: TargetLanguage::JavaScript,
        symbol: "fuzz".to_owned(),
        kind: TargetKind::Function,
        location: SourceLocation {
            file: path.to_path_buf(),
            line: u32::try_from(line + 1).unwrap_or(u32::MAX),
            col: 1,
            end_line: None,
            end_col: None,
        },
        signature: Some("function fuzz(data)".to_owned()),
        input_surface: InputSurface::Bytes,
        complexity: 1,
        fit_score: 0.0,
        sanitizers: vec![Sanitizer::Address],
        rationale: String::new(),
        reachable_functions: Vec::new(),
        accumulated_complexity: 0,
    };
    mark_shipped_harness(&mut candidate);
    Some(candidate)
}

/// Extract public, parameter-bearing function definitions from Rust source.
fn extract_rust_functions(src: &str, path: &Path, out: &mut Vec<TargetCandidate>) {
    let mut byte_off = 0usize;
    // Iterate with `split_inclusive` so each piece carries its own line
    // terminator: `byte_off += raw.len()` then stays exact on both LF and CRLF
    // files. (`str::lines()` strips a preceding '\r' too, so `line.len() + 1`
    // under-counted by one byte per CRLF line, drifting `line_start` into the
    // previous line and reading parameter lists from the wrong span.)
    for (idx, raw) in src.split_inclusive('\n').enumerate() {
        let line_start = byte_off;
        byte_off += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let Some(after_fn) = strip_pub_fn(line.trim_start()) else {
            continue;
        };
        let name = read_ident(after_fn);
        if name.is_empty() || name == "main" || name.starts_with("test_") {
            continue;
        }
        // Parameters: the argument list is the first balanced `(...)` that
        // follows the identifier and any generic section, so a generic bound
        // such as `Fn(u8)` is not mistaken for the parameter list.
        let Some(params) = extract_rust_param_list(&src[line_start..]) else {
            continue;
        };
        let param_count = if params.trim().is_empty() {
            0
        } else {
            params.split(',').filter(|p| !p.trim().is_empty()).count()
        };
        if param_count == 0 {
            continue; // no untrusted input to feed
        }
        if rust_has_self_receiver(&params) {
            continue; // a method needs an instance a harness cannot name
        }
        let input_surface = rust_input_surface(&params);
        let kind = if ["parse", "decode", "read", "deserialize", "from_bytes"]
            .iter()
            .any(|k| name.contains(k))
        {
            TargetKind::Parser
        } else {
            TargetKind::Function
        };
        let complexity = rust_body_complexity(&src[line_start..]);
        let fit_score = compute_fit_score(
            kind,
            input_surface,
            complexity,
            param_count,
            // A slice or string carries its own length.
            input_surface == InputSurface::Bytes,
        );
        let signature = line.trim().trim_end_matches('{').trim().to_owned();
        out.push(TargetCandidate {
            id: Uuid::new_v4(),
            project_root: PathBuf::new(),
            language: TargetLanguage::Rust,
            symbol: name,
            kind,
            location: SourceLocation {
                file: path.to_path_buf(),
                line: (idx + 1) as u32,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: Some(signature),
            input_surface,
            complexity,
            fit_score,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        });
    }
}

/// Extract exported, parameter-bearing function and method definitions from
/// Go source, or the fuzz tests of a test file. Methods are named
/// `Receiver.Method` so same-named methods of
/// different types do not collide in the name-keyed inventory. Conservative
/// like the Rust scanner: a missed multi-line signature is a lost candidate,
/// never a wrong one.
fn extract_go_functions(src: &str, path: &Path, out: &mut Vec<TargetCandidate>) {
    if is_go_test_file(path) {
        extract_go_fuzz_tests(src, path, out);
        return;
    }
    let mut byte_off = 0usize;
    // Same `split_inclusive` offset discipline as the Rust scanner: CRLF
    // sources must not drift the offsets (see `extract_rust_functions`).
    for (idx, raw) in src.split_inclusive('\n').enumerate() {
        let line_start = byte_off;
        byte_off += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim_start();
        let Some(after_func) = trimmed.strip_prefix("func ") else {
            continue;
        };
        // Byte offset of `after_func` within `src`, so multi-line signatures
        // are read from the full source rather than from this line alone.
        let mut cursor = line_start + (line.len() - trimmed.len()) + "func ".len();
        let after_func = after_func.trim_start();
        cursor += trimmed["func ".len()..].len() - after_func.len();
        // Two declaration forms:
        //   func Name(params) ...             -- package-level function
        //   func (r *Receiver) Name(params)   -- method with a receiver
        let (receiver, rest) = match paren_group_end(after_func) {
            Some(end) => (
                go_receiver_type(&after_func[1..end - 1]),
                after_func[end..].trim_start(),
            ),
            None => (String::new(), after_func),
        };
        cursor += after_func.len() - rest.len();
        let name = read_ident(rest);
        // Only exported (capitalized) API is reachable from a harness; this
        // also excludes the `main`/`init` entry points. Test helpers follow
        // the same exported shape, so they are filtered by name (a
        // `_test.go` file offers only its fuzz tests).
        if name.is_empty()
            || !name.chars().next().is_some_and(char::is_uppercase)
            || name.starts_with("Test")
            || name.starts_with("Benchmark")
        {
            continue;
        }
        // The declaration slice starts at the function name, so the first
        // balanced `(...)` is the parameter list (past the receiver for
        // methods and past any `[T ...]` generic section).
        let decl = &src[cursor..];
        let Some(params) = extract_paren_group(decl) else {
            continue;
        };
        let param_count = if params.trim().is_empty() {
            0
        } else {
            params.split(',').filter(|p| !p.trim().is_empty()).count()
        };
        if param_count == 0 {
            continue; // no untrusted input to feed
        }
        let input_surface = go_input_surface(&params);
        let lower = name.to_ascii_lowercase();
        let kind = if [
            "parse",
            "decode",
            "unmarshal",
            "read",
            "scan",
            "deserialize",
        ]
        .iter()
        .any(|k| lower.contains(k))
        {
            TargetKind::Parser
        } else {
            TargetKind::Function
        };
        let symbol = if receiver.is_empty() {
            name
        } else {
            format!("{receiver}.{name}")
        };
        let complexity = go_body_complexity(decl);
        let fit_score = compute_fit_score(
            kind,
            input_surface,
            complexity,
            param_count,
            // A slice or string carries its own length.
            input_surface == InputSurface::Bytes,
        );
        let signature = line.trim().trim_end_matches('{').trim().to_owned();
        out.push(TargetCandidate {
            id: Uuid::new_v4(),
            project_root: PathBuf::new(),
            language: TargetLanguage::Go,
            symbol,
            kind,
            location: SourceLocation {
                file: path.to_path_buf(),
                line: (idx + 1) as u32,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: Some(signature),
            input_surface,
            complexity,
            fit_score,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        });
    }
}

/// The type name of a Go method receiver: `d *Decoder` -> `Decoder`.
/// Generic instantiations (`*List[T]`) reduce to the base type.
fn go_receiver_type(receiver: &str) -> String {
    let last = receiver.split_whitespace().next_back().unwrap_or("");
    let base = last.trim_start_matches('*');
    let end = base.find('[').unwrap_or(base.len());
    base[..end].to_owned()
}

/// Infer the input surface from a Go parameter list.
fn go_input_surface(params: &str) -> InputSurface {
    // Byte slices, strings, and io readers are all direct untrusted-input
    // surfaces a fuzzer can feed raw bytes into.
    let byte_like = ["[]byte", "string", "io.Reader", "io.ReadCloser"];
    if byte_like.iter().any(|p| params.contains(p)) {
        InputSurface::Bytes
    } else {
        InputSurface::Structured
    }
}

/// Go cyclomatic estimate over the same balanced-brace heuristic as Rust.
fn go_body_complexity(s: &str) -> u32 {
    brace_body_complexity(s, &["if ", "for ", "case ", "&&", "||"])
}

/// Extract parameter-bearing `def` definitions from Python source. Top-level
/// functions and direct class methods are candidates; closures nested inside
/// another `def` are not importable from a harness and are skipped. Methods
/// are named `Class.method` so same-named methods of different classes do not
/// collide, and `self`/`cls` are excluded from the parameter count.
/// Conservative like the Rust scanner: a missed multi-line signature is a
/// lost candidate, never a wrong one.
fn extract_python_functions(src: &str, path: &Path, out: &mut Vec<TargetCandidate>) {
    // Indentation scopes: (indent, class name when the scope is a class).
    // A def is a candidate at module level (empty stack) or directly inside
    // a class; defs push a scope so deeper-nested defs stay non-candidates.
    let mut scopes: Vec<(usize, Option<String>)> = Vec::new();
    let harness_callback = atheris_callback(src);
    // Open brackets of a `def` or `class` header still unclosed: its
    // continuation lines carry no scope of their own.
    let mut header_depth = 0_i32;
    let mut byte_off = 0usize;
    for (idx, raw) in src.split_inclusive('\n').enumerate() {
        let line_start = byte_off;
        byte_off += raw.len();
        let line = raw.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if header_depth > 0 {
            header_depth += bracket_balance(trimmed);
            continue;
        }
        let indent = line.len() - trimmed.len();
        // A line at this indent closes every block that began deeper in.
        while scopes
            .last()
            .is_some_and(|&(scope_indent, _)| indent <= scope_indent)
        {
            scopes.pop();
        }
        if let Some(after_class) = trimmed.strip_prefix("class ") {
            scopes.push((indent, Some(read_ident(after_class))));
            header_depth = bracket_balance(trimmed);
            continue;
        }
        let Some(after_def) = trimmed
            .strip_prefix("async def ")
            .or_else(|| trimmed.strip_prefix("def "))
        else {
            continue;
        };
        header_depth = bracket_balance(trimmed);
        let class = scopes.last().and_then(|(_, class)| class.as_ref()).cloned();
        let nested_in_def = scopes.last().is_some_and(|(_, class)| class.is_none());
        scopes.push((indent, None));
        let name = read_ident(after_def);
        // Underscore-privates (incl. dunders) and test functions are not
        // library surface, and a nested closure is not importable.
        if name.is_empty() || name.starts_with('_') || name.starts_with("test_") || nested_in_def {
            continue;
        }
        // The declaration slice starts at the function name, so the first
        // balanced `(...)` is the parameter list even when it spans lines.
        let name_off =
            line_start + (line.len() - trimmed.len()) + (trimmed.len() - after_def.len());
        let decl = &src[name_off..];
        let Some(params) = extract_paren_group(decl) else {
            continue;
        };
        let mut param_count = if params.trim().is_empty() {
            0
        } else {
            params.split(',').filter(|p| !p.trim().is_empty()).count()
        };
        if class.is_some() {
            // self/cls bind the instance/class; they are not untrusted input.
            param_count = param_count.saturating_sub(
                params
                    .split(',')
                    .filter(|p| matches!(p.trim(), "self" | "cls"))
                    .count(),
            );
        }
        if param_count == 0 {
            continue; // no untrusted input to feed
        }
        let input_surface = python_input_surface(&params);
        let kind = if [
            "parse",
            "decode",
            "deserialize",
            "load",
            "read",
            "from_bytes",
        ]
        .iter()
        .any(|k| name.contains(k))
        {
            TargetKind::Parser
        } else {
            TargetKind::Function
        };
        let symbol = match &class {
            Some(class) => format!("{class}.{name}"),
            None => name,
        };
        let complexity = python_body_complexity(decl, indent);
        let fit_score = compute_fit_score(
            kind,
            input_surface,
            complexity,
            param_count,
            // A slice or string carries its own length.
            input_surface == InputSurface::Bytes,
        );
        let signature = line.trim().trim_end_matches(':').trim().to_owned();
        out.push(TargetCandidate {
            id: Uuid::new_v4(),
            project_root: PathBuf::new(),
            language: TargetLanguage::Python,
            symbol,
            kind,
            location: SourceLocation {
                file: path.to_path_buf(),
                line: (idx + 1) as u32,
                col: (indent + 1) as u32,
                end_line: None,
                end_col: None,
            },
            signature: Some(signature),
            input_surface,
            complexity,
            fit_score,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        });
        if let Some(candidate) = out
            .last_mut()
            .filter(|c| Some(&c.symbol) == harness_callback.as_ref())
        {
            mark_shipped_harness(candidate);
        }
    }
}

/// Infer the input surface from a Python parameter list.
fn python_input_surface(params: &str) -> InputSurface {
    // Python parameters are usually untyped, so surface inference keys on the
    // conventional byte-carrying names and annotations.
    let byte_like = [
        "bytes",
        "bytearray",
        "data",
        "buf",
        "raw",
        "payload",
        ": str",
    ];
    if byte_like.iter().any(|p| params.contains(p)) {
        InputSurface::Bytes
    } else {
        InputSurface::Structured
    }
}

/// Upper bound of `TargetCandidate::complexity`, the scale `compute_fit_score`
/// assumes.
const MAX_COMPLEXITY: u32 = 100;

/// Opening minus closing brackets in `text`.
fn bracket_balance(text: &str) -> i32 {
    text.chars().fold(0, |depth, ch| match ch {
        '(' | '[' | '{' => depth + 1,
        ')' | ']' | '}' => depth - 1,
        _ => depth,
    })
}

/// Python cyclomatic estimate: 1 plus the control-flow keywords in the
/// indented body. The body is every line indented past `def_indent`; the
/// first non-blank line back at or left of it ends the block. Lexical, so it
/// is an estimate, not exact.
fn python_body_complexity(s: &str, def_indent: usize) -> u32 {
    let mut count = 1u32;
    let mut lines = s.split_inclusive('\n');
    let mut header_depth = lines.next().map_or(0, bracket_balance);
    for raw in lines {
        let line = raw.trim_end_matches(['\n', '\r']);
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        if header_depth > 0 {
            header_depth += bracket_balance(trimmed);
            continue;
        }
        if line.len() - trimmed.len() <= def_indent {
            break;
        }
        for kw in [
            "if ", "if(", "elif ", "for ", "while ", "except", "match ", "case ",
        ] {
            if trimmed.starts_with(kw) {
                count += 1;
                break;
            }
        }
        count += u32::try_from(trimmed.matches(" and ").count() + trimmed.matches(" or ").count())
            .unwrap_or(0);
    }
    count.min(MAX_COMPLEXITY)
}

/// If `line` (already left-trimmed) declares a public function, return the slice
/// starting at the function name. Skips `pub(crate)`/`pub(super)` (not public
/// API) and `extern` (FFI declarations).
fn strip_pub_fn(line: &str) -> Option<&str> {
    let mut rest = line.strip_prefix("pub")?.trim_start();
    if rest.starts_with('(') {
        return None; // pub(crate) / pub(super): not public API
    }
    loop {
        if let Some(r) = rest.strip_prefix("async ") {
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix("unsafe ") {
            rest = r.trim_start();
        } else if let Some(r) = rest.strip_prefix("const ") {
            rest = r.trim_start();
        } else if rest.starts_with("extern") {
            return None;
        } else {
            break;
        }
    }
    rest.strip_prefix("fn ").map(str::trim_start)
}

/// Read a leading Rust identifier (letters, digits, `_`).
fn read_ident(s: &str) -> String {
    s.chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

/// Return the Rust parameter list of the first `fn` in `s` (a slice beginning
/// at the function's line), skipping a leading generic parameter section so a
/// generic bound like `Fn(u8)` or `Fn() -> bool` is not mistaken for the
/// argument list. Returns `None` if no `fn`/argument list is found.
fn extract_rust_param_list(s: &str) -> Option<String> {
    let fn_at = s.find("fn ")?;
    // Skip whitespace after `fn`, then the function identifier.
    let after_fn = s[fn_at + 3..].trim_start();
    let ident_len: usize = after_fn
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .map(char::len_utf8)
        .sum();
    let mut rest = after_fn[ident_len..].trim_start();
    // Skip an optional generic section `<...>`, which may itself contain
    // parentheses (`Fn(u8)`) and return arrows (`-> bool`).
    if rest.starts_with('<') {
        rest = &rest[skip_generics(rest)..];
    }
    // The next balanced `(...)` is the real argument list.
    extract_paren_group(rest)
}

/// Given `s` starting at a `<`, return the byte index just past the matching
/// `>`, balancing nested angle brackets. A `>` immediately preceded by `-`
/// (the `->` return arrow inside a bound) does not close a generic.
fn skip_generics(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' => depth += 1,
            b'>' if i == 0 || bytes[i - 1] != b'-' => {
                depth -= 1;
                if depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    s.len()
}

/// Return the contents of the first balanced `(...)` group in `s`, or `None`.
fn extract_paren_group(s: &str) -> Option<String> {
    let start = s.find('(')?;
    let mut depth = 0i32;
    let mut out = String::new();
    for ch in s[start..].chars() {
        match ch {
            '(' => {
                depth += 1;
                if depth == 1 {
                    continue;
                }
            }
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(out);
                }
            }
            _ => {}
        }
        out.push(ch);
    }
    None
}

/// If `s` starts with `(`, return the byte index just past the matching `)`.
fn paren_group_end(s: &str) -> Option<usize> {
    if !s.starts_with('(') {
        return None;
    }
    let mut depth = 0i32;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
    }
    None
}

/// Infer the input surface from a Rust parameter list.
fn rust_input_surface(params: &str) -> InputSurface {
    // Byte slices/vectors and string types are all direct untrusted-input
    // surfaces a fuzzer can feed raw bytes into.
    let byte_like = ["[u8]", "Vec<u8>", "&[ u8", "&str", "String"];
    if byte_like.iter().any(|p| params.contains(p)) {
        InputSurface::Bytes
    } else {
        InputSurface::Structured
    }
}

/// Approximate cyclomatic complexity: 1 plus the number of control-flow
/// keywords/operators in the function body (the first balanced `{...}` after
/// the signature). Lexical, so it is an estimate, not exact.
fn brace_body_complexity(s: &str, keywords: &[&str]) -> u32 {
    let Some(open) = s.find('{') else {
        return 1;
    };
    let mut depth = 0i32;
    let mut body = String::new();
    for ch in s[open..].chars() {
        match ch {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
        body.push(ch);
    }
    let mut count = 1u32;
    for kw in keywords {
        count += u32::try_from(body.matches(kw).count()).unwrap_or(0);
    }
    count.min(MAX_COMPLEXITY)
}

/// Whether the first parameter of a Rust parameter list is a `self` receiver
/// (`self`, `&self`, `&mut self`, `mut self`, `&'a self`, `self: Box<Self>`).
fn rust_has_self_receiver(params: &str) -> bool {
    let first = params.split(',').next().unwrap_or_default().trim();
    let mut rest = first.trim_start_matches('&').trim_start();
    if let Some(after_lifetime) = rest.strip_prefix('\'') {
        rest = after_lifetime
            .trim_start_matches(|c: char| c.is_alphanumeric() || c == '_')
            .trim_start();
    }
    let rest = rest.strip_prefix("mut ").map_or(rest, str::trim_start);
    rest.strip_prefix("self")
        .is_some_and(|after| !after.starts_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// Rust cyclomatic estimate over the balanced-brace body heuristic.
fn rust_body_complexity(s: &str) -> u32 {
    brace_body_complexity(
        s,
        &["if ", "match ", "for ", "while ", "loop ", "&&", "||", "?"],
    )
}

fn scan_c(root: &Path, lang: TargetLanguage) -> Result<ScanResult, ClassifiedError> {
    let mut parser = TsParser::new();
    match lang {
        TargetLanguage::C => {
            parser
                .set_language(&tree_sitter_c::LANGUAGE.into())
                .map_err(|e| ClassifiedError::Internal(format!("tree-sitter-c: {e}")))?;
        }
        TargetLanguage::Cpp => {
            parser
                .set_language(&tree_sitter_cpp::LANGUAGE.into())
                .map_err(|e| ClassifiedError::Internal(format!("tree-sitter-cpp: {e}")))?;
        }
        _ => {}
    }

    let mut candidates = Vec::new();
    // Call graph accumulated across all files: function name -> direct callees,
    // and function name -> complexity (membership = project-defined).
    let mut calls: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut complexity_map: std::collections::HashMap<String, u32> =
        std::collections::HashMap::new();
    let mut signals: Vec<crate::enrichment::EnrichmentSignal> = Vec::new();
    // Header file -> the function names it declares, for the public-entry bonus.
    let mut header_declarations: std::collections::HashMap<String, Vec<PathBuf>> =
        std::collections::HashMap::new();
    // Sorted, not raw walk order: readdir order is filesystem-dependent, and
    // candidate order must be identical on every machine.
    for relative in discoverable_source_files(root, lang)? {
        let path = root.join(&relative);
        let Some(src) = read_source_lossy(&path) else {
            continue;
        };
        let tree = parser.parse(&src, None).ok_or_else(|| {
            ClassifiedError::Internal(format!("parse {}: parser returned no tree", path.display()))
        })?;
        extract_functions(
            &tree,
            &path,
            &src,
            lang,
            &mut candidates,
            &mut calls,
            &mut complexity_map,
        );
        // Same tree, same source: the marginal cost of a signal is a query
        // cursor pass, not another parse.
        signals.extend(analyze_unit(&tree, &src, &relative, lang));
        if is_header(&relative) {
            for name in called_or_declared_names(&src) {
                header_declarations
                    .entry(name)
                    .or_default()
                    .push(relative.clone());
            }
        }
    }
    if lang == TargetLanguage::Cpp {
        index_declaring_headers(root, lang, &mut header_declarations)?;
    }
    // Annotate candidates with reachability + accumulated complexity.
    crate::reachability::analyze(&mut candidates, &calls, &complexity_map);
    mark_public_entry_points(&mut candidates, root, &header_declarations);
    // Project-only call adjacency (drop library/self edges) for the call-tree view.
    let mut call_graph: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    for (caller, callees) in &calls {
        let mut project: Vec<String> = callees
            .iter()
            .filter(|c| *c != caller && complexity_map.contains_key(*c))
            .cloned()
            .collect();
        project.sort();
        project.dedup();
        if !project.is_empty() {
            call_graph.insert(caller.clone(), project);
        }
    }
    Ok((candidates, call_graph, signals))
}

/// Add the declarations of the `.h` and `.hxx` headers of a C++ project to
/// `header_declarations`. Those extensions are not in the C++ source list, so
/// the headers are indexed here without being parsed for definitions.
fn index_declaring_headers(
    root: &Path,
    lang: TargetLanguage,
    header_declarations: &mut std::collections::HashMap<String, Vec<PathBuf>>,
) -> Result<(), ClassifiedError> {
    let mut headers = Vec::new();
    for entry in project_walker(root) {
        let entry = entry.map_err(|error| ClassifiedError::Internal(error.to_string()))?;
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let path = entry.path();
        let Some(extension) = path.extension().and_then(|value| value.to_str()) else {
            continue;
        };
        if matches!(extension, "h" | "hxx") && !exts_for(lang).contains(&extension) {
            if let Ok(relative) = path.strip_prefix(root) {
                headers.push(relative.to_path_buf());
            }
        }
    }
    headers.sort();
    for relative in headers {
        let Some(src) = read_source_lossy(&root.join(&relative)) else {
            continue;
        };
        for name in called_or_declared_names(&src) {
            header_declarations
                .entry(name)
                .or_default()
                .push(relative.clone());
        }
    }
    Ok(())
}

/// Score taken from a candidate outside the library proper: a test, example,
/// demo, benchmark or support program. js-yaml 4.1.0's top candidate was
/// `decode` in `support/demo_template/base64.js`, a browser demo that does
/// not even load under Node.js, scored above the library's `load`.
const AUXILIARY_PENALTY: f64 = 0.3;

/// Score taken from a candidate whose input is a path or a file system, not
/// data: fuzzing it feeds random path strings. BurntSushi/toml's
/// `DecodeFile(path string, v any)` tied with `Decode(data string, v any)`
/// and reached 7 edges in 30 seconds.
const PATH_INPUT_PENALTY: f64 = 0.2;

/// Directories whose sources build programs around a library -- its tests,
/// examples, benchmarks, fuzzers, demos -- rather than the library itself.
pub(crate) const AUXILIARY_DIRS: [&str; 17] = [
    "test",
    "tests",
    "testing",
    "unittest",
    "unittests",
    "example",
    "examples",
    "bench",
    "benches",
    "benchmark",
    "benchmarks",
    "fuzz",
    "fuzzing",
    "demo",
    "demos",
    "sample",
    "samples",
];

/// Directories that only the ranking treats as auxiliary. A candidate there
/// is ranked lower; a compile entry there still contributes build flags,
/// because projects keep library sources under `support/`.
const RANKING_ONLY_AUXILIARY_DIRS: [&str; 4] = ["support", "docs", "doc", "demo_template"];

/// Parameter names that mean "a path to read", not data.
const PATH_PARAMETER_NAMES: [&str; 10] = [
    "path",
    "filename",
    "file",
    "fname",
    "filepath",
    "file_path",
    "pathname",
    "dir",
    "dirname",
    "directory",
];

/// Lower the score of candidates in auxiliary directories and of those whose
/// first input is a path, after every bonus, so the library's own data
/// entry points rank first whatever their language.
fn deprioritize_secondary_surface(candidates: &mut [TargetCandidate], root: &Path) {
    for candidate in candidates
        .iter_mut()
        .filter(|candidate| candidate.kind != TargetKind::ShippedHarness)
    {
        let relative = candidate
            .location
            .file
            .strip_prefix(root)
            .unwrap_or(&candidate.location.file);
        let auxiliary = relative.parent().is_some_and(|parent| {
            parent.components().any(|component| {
                component.as_os_str().to_str().is_some_and(|name| {
                    let name = name.to_ascii_lowercase();
                    AUXILIARY_DIRS.contains(&name.as_str())
                        || RANKING_ONLY_AUXILIARY_DIRS.contains(&name.as_str())
                })
            })
        });
        let mut penalty = 0.0;
        if auxiliary {
            penalty += AUXILIARY_PENALTY;
        }
        if candidate
            .signature
            .as_deref()
            .is_some_and(|signature| first_input_is_a_path(signature, &candidate.symbol))
        {
            penalty += PATH_INPUT_PENALTY;
        }
        if penalty > 0.0 {
            candidate.fit_score = (candidate.fit_score - penalty).clamp(0.0, 1.0);
        }
    }
}

/// Whether the first parameter of `symbol` in `signature` names a path or a
/// file system (`path string`, `const char *filename`, `fsys fs.FS`).
fn first_input_is_a_path(signature: &str, symbol: &str) -> bool {
    let name = symbol.rsplit('.').next().unwrap_or(symbol);
    let Some(open) = signature
        .find(&format!("{name}("))
        .map(|at| at + name.len())
        .or_else(|| signature.find('('))
    else {
        return false;
    };
    let rest = &signature[open + 1..];
    let first = rest.split([',', ')']).next().unwrap_or_default().trim();
    if first.contains("fs.FS") || first.contains("os.File") {
        return true;
    }
    first
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| !word.is_empty())
        .any(|word| PATH_PARAMETER_NAMES.contains(&word.to_ascii_lowercase().as_str()))
}

/// Score added to a function its project declares in a public header.
const PUBLIC_ENTRY_BONUS: f64 = 0.08;

/// Directory names that hold a project's public headers.
const PUBLIC_HEADER_DIRS: [&str; 4] = ["include", "inc", "api", "public"];

fn is_header(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension, "h" | "hh" | "hpp" | "hxx"))
}

/// The function names `text` declares or calls: every identifier followed by
/// `(`, allowing whitespace, and every identifier closing a macro wrapper as
/// in `API(name) (`.
fn called_or_declared_names(text: &str) -> Vec<String> {
    let code = blank_non_declarations(text);
    let text = code.as_str();
    let bytes = text.as_bytes();
    let is_identifier = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'_';
    let skip_space = |mut at: usize| {
        while bytes.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        at
    };
    let mut names = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if !is_identifier(bytes[at]) {
            at += 1;
            continue;
        }
        let start = at;
        while at < bytes.len() && is_identifier(bytes[at]) {
            at += 1;
        }
        let after = skip_space(at);
        let opens = bytes.get(after) == Some(&b'(');
        let wrapped =
            bytes.get(after) == Some(&b')') && bytes.get(skip_space(after + 1)) == Some(&b'(');
        if opens || wrapped {
            names.push(text[start..at].to_owned());
        }
    }
    names
}

/// `text` with comments, string and character literals, and preprocessor
/// directives (with their continuation lines) replaced by spaces, newlines
/// kept: none of them declares a function.
fn blank_non_declarations(text: &str) -> String {
    #[derive(PartialEq)]
    enum State {
        Code,
        Line,
        Block,
        Literal(char),
        Directive,
    }
    let mut out = String::with_capacity(text.len());
    let mut state = State::Code;
    let mut line_is_blank_so_far = true;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        let mut keep = false;
        match state {
            State::Code => match ch {
                '/' if chars.peek() == Some(&'/') => state = State::Line,
                '/' if chars.peek() == Some(&'*') => {
                    chars.next();
                    out.push(' ');
                    state = State::Block;
                }
                '"' | '\'' => state = State::Literal(ch),
                '#' if line_is_blank_so_far => state = State::Directive,
                _ => keep = true,
            },
            State::Line => {
                if ch == '\n' {
                    state = State::Code;
                    keep = true;
                }
            }
            State::Block => {
                if ch == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    out.push(' ');
                    state = State::Code;
                } else {
                    keep = ch == '\n';
                }
            }
            State::Literal(quote) => match ch {
                '\\' => {
                    chars.next();
                    out.push(' ');
                }
                '\n' => {
                    state = State::Code;
                    keep = true;
                }
                c if c == quote => state = State::Code,
                _ => {}
            },
            State::Directive => match ch {
                '\\' if chars.peek() == Some(&'\n') => {
                    chars.next();
                    out.push_str(" \n");
                    continue;
                }
                '\n' => {
                    state = State::Code;
                    keep = true;
                }
                _ => {}
            },
        }
        if keep {
            out.push(ch);
        } else if ch == '\n' {
            out.push('\n');
        } else {
            out.push(' ');
        }
        if ch == '\n' {
            line_is_blank_so_far = true;
        } else if !ch.is_whitespace() {
            line_is_blank_so_far = false;
        }
    }
    out
}

/// Raise the candidates a project exposes: those declared in a header that
/// sits nearer the project root than the definition, or under a directory
/// conventionally holding public headers. In a library whose stage decoders
/// share the entry point's buffer signature, this is what tells them apart.
fn mark_public_entry_points(
    candidates: &mut [TargetCandidate],
    root: &Path,
    header_declarations: &std::collections::HashMap<String, Vec<PathBuf>>,
) {
    for candidate in candidates {
        let Some(headers) = header_declarations.get(&candidate.symbol) else {
            continue;
        };
        let definition = candidate
            .location
            .file
            .strip_prefix(root)
            .unwrap_or(&candidate.location.file);
        let depth = definition.components().count();
        let public = headers.iter().any(|header| {
            header.components().count() < depth
                || header.components().any(|component| {
                    component
                        .as_os_str()
                        .to_str()
                        .is_some_and(|name| PUBLIC_HEADER_DIRS.contains(&name))
                })
        });
        if public {
            candidate.fit_score = (candidate.fit_score + PUBLIC_ENTRY_BONUS).clamp(0.0, 1.0);
            if candidate.kind == TargetKind::Function {
                candidate.kind = TargetKind::ApiEntry;
            }
        }
    }
}

/// Native static-analysis signals for one translation unit.
///
/// Paths are relative to the project root, matching what the enrichment join
/// compares against; an absolute path here would silently attribute nothing.
#[cfg(feature = "native-analysis")]
fn analyze_unit(
    tree: &tree_sitter::Tree,
    src: &str,
    relative: &Path,
    lang: TargetLanguage,
) -> Vec<crate::enrichment::EnrichmentSignal> {
    let Some(rules) = hf_analysis::rules_for(lang) else {
        return Vec::new();
    };
    let analysis = rules.analyze_bounded(tree, src);
    if analysis.truncated {
        tracing::warn!(
            file = %relative.display(),
            "static analysis truncated at the per-file finding cap"
        );
    }
    analysis
        .findings
        .into_iter()
        .map(|finding| crate::enrichment::EnrichmentSignal {
            relative_path: relative.to_path_buf(),
            start_line: finding.span.start_line,
            start_col: finding.span.start_col,
            rule_key: finding.rule_id.to_owned(),
            weight: finding.severity.weight(),
        })
        .collect()
}

/// Native analysis is not built in, so no signals are produced.
#[cfg(not(feature = "native-analysis"))]
fn analyze_unit(
    _tree: &tree_sitter::Tree,
    _src: &str,
    _relative: &Path,
    _lang: TargetLanguage,
) -> Vec<crate::enrichment::EnrichmentSignal> {
    Vec::new()
}

fn extract_functions(
    tree: &tree_sitter::Tree,
    path: &Path,
    src: &str,
    lang: TargetLanguage,
    out: &mut Vec<TargetCandidate>,
    calls: &mut std::collections::HashMap<String, Vec<String>>,
    complexity_map: &mut std::collections::HashMap<String, u32>,
) {
    let root = tree.root_node();
    // A unit that is itself a fuzz harness is left out of the harness link
    // (`hf_core::c_unit`), so nothing it defines can be called from a
    // generated harness. Its functions still feed the call graph.
    let shipped_harness = classify_unit(src) == UnitRole::FuzzEntry;
    let owns_loop = shipped_harness && persistent_engine(src).is_some();

    let mut f = |node: tree_sitter::Node| {
        if node.kind() != "function_definition" {
            return;
        }
        let Some(declarator) = node.child_by_field_name("declarator") else {
            return;
        };
        // `int API(name) (params)` parses as a function `API` returning a
        // function: the real name is the macro's argument and the real
        // parameters are the outer list.
        let wrapped = macro_wrapped_name(declarator);
        let name_node = wrapped
            .or_else(|| function_name_node(declarator))
            .or_else(|| find_identifier(&declarator));
        let Some(name_node) = name_node else {
            return;
        };
        let symbol = name_node.utf8_text(src.as_bytes()).unwrap_or("").to_owned();
        let complexity = compute_complexity(node);
        // Record the call graph for interprocedural reachability analysis
        // before deciding whether this function is itself a candidate: a
        // function a harness cannot call (internal linkage, no parameters,
        // `main`) is still code its callers reach, and in C most of a
        // parser's depth sits in `static` helpers.
        // Identity is name-keyed by design, so two same-named definitions in
        // different files share one slot: merge rather than overwrite, or the
        // second definition would silently drop the first's edges. The union
        // is sorted + deduped for determinism; complexity keeps the max.
        complexity_map
            .entry(symbol.clone())
            .and_modify(|existing| *existing = (*existing).max(complexity))
            .or_insert(complexity);
        let edges = calls.entry(symbol.clone()).or_default();
        edges.extend(extract_calls(node, src));
        edges.sort();
        edges.dedup();

        // The harness itself is a target, run as the project wrote it.
        if shipped_harness {
            if symbol == LIBFUZZER_ENTRY || (owns_loop && symbol == "main") {
                out.push(shipped_harness_candidate(
                    symbol,
                    path,
                    lang,
                    &node,
                    declarator.end_byte(),
                    src,
                ));
            }
            return;
        }

        // Static functions have internal linkage and cannot be called from a
        // separately-compiled harness translation unit. Projects often spell
        // the specifier through a macro (`MEM_STATIC`, `FORCE_INLINE`).
        if has_storage_class_specifier(node, src, "static")
            || has_linkage_macro(node, name_node, src)
        {
            return;
        }
        // A C function defined in a header is an inline helper compiled into
        // every unit that includes it, not an entry point of the project.
        if lang == TargetLanguage::C
            && path.extension().and_then(|extension| extension.to_str()) == Some("h")
        {
            return;
        }
        // The C++ equivalents: an anonymous namespace gives internal linkage,
        // and a private or protected member is not callable from a harness.
        if lang == TargetLanguage::Cpp
            && (in_anonymous_namespace(node) || !is_public_member(node, src))
        {
            return;
        }
        let parameter_list = if wrapped.is_some() {
            declarator.child_by_field_name("parameters")
        } else {
            find_parameter_list(declarator)
        };
        let params = parameter_list.map_or(0, |list| count_parameter_list(&list, src));
        if params == 0 {
            return;
        }
        // Comments are dropped first: projects document parameters inline,
        // and a comment's `*` or a word such as "string" is not a type.
        let parameter_text = strip_comments(
            parameter_list
                .and_then(|list| list.utf8_text(src.as_bytes()).ok())
                .unwrap_or(""),
        );
        let parameter_text = parameter_text.as_str();
        // `main` is the program entry point: a harness cannot call it and the
        // engine driver defines its own. `LLVMFuzzer*` callbacks outside a
        // shipped harness unit are its companions, not code under test.
        if symbol == "main" || symbol.starts_with("LLVMFuzzer") {
            return;
        }

        let kind = classify(&symbol);
        let input_surface = infer_input_surface(parameter_text);
        let fit_score = compute_fit_score(
            kind,
            input_surface,
            complexity,
            params,
            has_buffer_and_length(parameter_text),
        );
        let signature = prototype_text(&node, declarator.end_byte(), src)
            .or_else(|| declarator.utf8_text(src.as_bytes()).ok().map(str::to_owned));
        let location = node_location(&node, path);
        out.push(TargetCandidate {
            id: Uuid::new_v4(),
            project_root: PathBuf::new(),
            language: lang,
            symbol,
            kind,
            location,
            signature,
            input_surface,
            complexity,
            fit_score,
            sanitizers: vec![Sanitizer::Address],
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        });
    };
    walk_nodes(root, &mut f);
}

/// Heuristic score of a shipped harness: above a function that only has
/// parameters, below one with the shape of a parser. One-click orders by tier
/// before score, so this only orders the list. The penalty for auxiliary
/// directories does not apply to it: fuzz harnesses live there.
const SHIPPED_HARNESS_FIT: f64 = 0.4;

/// The candidate of a fuzz harness the project ships.
fn shipped_harness_candidate(
    symbol: String,
    path: &Path,
    lang: TargetLanguage,
    node: &tree_sitter::Node,
    declarator_end: usize,
    src: &str,
) -> TargetCandidate {
    TargetCandidate {
        id: Uuid::new_v4(),
        project_root: PathBuf::new(),
        language: lang,
        symbol,
        kind: TargetKind::ShippedHarness,
        location: node_location(node, path),
        signature: prototype_text(node, declarator_end, src),
        input_surface: InputSurface::Bytes,
        complexity: compute_complexity(*node),
        fit_score: SHIPPED_HARNESS_FIT,
        sanitizers: vec![Sanitizer::Address],
        rationale: "the project's own fuzz harness".to_owned(),
        reachable_functions: Vec::new(),
        accumulated_complexity: 0,
    }
}

/// The prototype of a function definition: the return type and qualifiers
/// before the declarator, and the declarator, but not the body. A signature
/// spanning the body leaks code into every consumer; the declarator alone
/// read `*ares_inet_ntop(...)`, without its return type.
fn prototype_text(node: &tree_sitter::Node, declarator_end: usize, src: &str) -> Option<String> {
    let text = src.get(node.start_byte()..declarator_end)?;
    Some(text.split_whitespace().collect::<Vec<_>>().join(" "))
}

/// Where `node` sits in `path`, one-based.
fn node_location(node: &tree_sitter::Node, path: &Path) -> SourceLocation {
    let start = node.start_position();
    let end = node.end_position();
    SourceLocation {
        file: path.to_path_buf(),
        line: u32::try_from(start.row + 1).unwrap_or(u32::MAX),
        col: u32::try_from(start.column + 1).unwrap_or(u32::MAX),
        end_line: Some(u32::try_from(end.row + 1).unwrap_or(u32::MAX)),
        end_col: Some(u32::try_from(end.column + 1).unwrap_or(u32::MAX)),
    }
}

/// Check whether a function definition has a `storage_class_specifier`
/// child matching `keyword` (e.g. "static").
fn has_storage_class_specifier(node: tree_sitter::Node, src: &str, keyword: &str) -> bool {
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            let child = cursor.node();
            if child.kind() == "storage_class_specifier" {
                let text = child.utf8_text(src.as_bytes()).unwrap_or("").trim();
                if text == keyword {
                    return true;
                }
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    false
}

/// Collect the names of functions directly called within `func` -- the callee
/// identifier of each `call_expression` whose target is a plain identifier
/// (direct calls; function-pointer/method calls are ignored).
fn extract_calls(func: tree_sitter::Node, src: &str) -> Vec<String> {
    let mut callees = Vec::new();
    let mut f = |n: tree_sitter::Node| {
        if n.kind() == "call_expression" {
            if let Some(callee) = n.child_by_field_name("function") {
                if callee.kind() == "identifier" {
                    if let Ok(name) = callee.utf8_text(src.as_bytes()) {
                        callees.push(name.to_owned());
                    }
                }
            }
        }
    };
    walk_nodes(func, &mut f);
    callees
}

/// Visit `node` and every descendant in preorder.
///
/// Iterative on purpose: tree-sitter's error recovery can nest one node per
/// entry of a large table (c-ares `ares_platform.c` parses 43,000 levels
/// deep), and a recursive walk overflows the stack and aborts the process.
pub(crate) fn walk_nodes(node: tree_sitter::Node, f: &mut dyn FnMut(tree_sitter::Node)) {
    let mut cursor = node.walk();
    loop {
        f(cursor.node());
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.node() == node {
                return;
            }
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() {
                return;
            }
        }
    }
}

/// The first descendant of `node` (excluding `node` itself), in preorder,
/// whose kind is `kind`. Iterative for the same reason as [`walk_nodes`].
fn first_descendant_of_kind<'a>(
    node: tree_sitter::Node<'a>,
    kind: &str,
) -> Option<tree_sitter::Node<'a>> {
    let mut cursor = node.walk();
    if !cursor.goto_first_child() {
        return None;
    }
    loop {
        if cursor.node().kind() == kind {
            return Some(cursor.node());
        }
        if cursor.goto_first_child() {
            continue;
        }
        loop {
            if cursor.goto_next_sibling() {
                break;
            }
            if !cursor.goto_parent() || cursor.node() == node {
                return None;
            }
        }
    }
}

/// Whether a C++ definition sits inside an unnamed `namespace { ... }`.
fn in_anonymous_namespace(node: tree_sitter::Node<'_>) -> bool {
    let mut current = node.parent();
    while let Some(ancestor) = current {
        if ancestor.kind() == "namespace_definition"
            && ancestor.child_by_field_name("name").is_none()
        {
            return true;
        }
        current = ancestor.parent();
    }
    false
}

/// Whether a C++ definition is reachable from outside its class: true for
/// free functions, and for members under `public:` (or a `struct`'s default
/// public access when no specifier precedes them).
fn is_public_member(node: tree_sitter::Node<'_>, src: &str) -> bool {
    let Some(body) = node
        .parent()
        .filter(|parent| parent.kind() == "field_declaration_list")
    else {
        return true;
    };
    let mut sibling = node.prev_sibling();
    while let Some(previous) = sibling {
        if previous.kind() == "access_specifier" {
            return previous
                .utf8_text(src.as_bytes())
                .is_ok_and(|text| text.trim().trim_end_matches(':').trim() == "public");
        }
        sibling = previous.prev_sibling();
    }
    body.parent()
        .is_some_and(|owner| owner.kind() == "struct_specifier")
}

/// The node naming a function, reached through the declarator's own
/// `declarator` / `name` fields rather than by searching for the first
/// identifier: in C++ an in-class method is named by a `field_identifier`,
/// and a plain search would land on a parameter name instead. `None` when the
/// chain ends somewhere unexpected; the caller then falls back to
/// [`find_identifier`].
pub(crate) fn function_name_node(node: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
    match node.kind() {
        "identifier" | "field_identifier" | "destructor_name" | "operator_name" => Some(node),
        "qualified_identifier" | "template_function" => node
            .child_by_field_name("name")
            .and_then(function_name_node),
        _ => node
            .child_by_field_name("declarator")
            .and_then(function_name_node),
    }
}

fn find_identifier<'a>(node: &tree_sitter::Node<'a>) -> Option<tree_sitter::Node<'a>> {
    // Preorder, so a function_declarator's own identifier is found before
    // anything nested in its parameters.
    first_descendant_of_kind(*node, "identifier")
}

/// The first parameter list under a function declarator.
pub(crate) fn find_parameter_list(
    declarator: tree_sitter::Node<'_>,
) -> Option<tree_sitter::Node<'_>> {
    // A function declarator may wrap another declarator; preorder finds the
    // outermost list first.
    first_descendant_of_kind(declarator, "parameter_list")
}

/// How many arguments a parameter list declares.
///
/// A prototype `(void)` parses as a single `parameter_declaration` whose type is
/// the primitive `void` with no declarator. It carries no argument, so it
/// counts as zero -- otherwise the `params == 0` filter never fires and
/// `(void)` functions become bogus fuzz candidates.
fn count_parameter_list(list: &tree_sitter::Node<'_>, src: &str) -> usize {
    let mut count = 0;
    let mut cursor = list.walk();
    if cursor.goto_first_child() {
        loop {
            if cursor.node().kind() == "parameter_declaration"
                && !is_void_placeholder(&cursor.node(), src)
            {
                count += 1;
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    count
}

/// The function name of a definition written `ret MACRO(name) (params)`.
///
/// The grammar reads it as a function `MACRO` whose parameter list is the one
/// bare type name `name`, returning a function. Only that exact form matches,
/// so an ordinary function returning a function pointer is left alone.
fn macro_wrapped_name(declarator: tree_sitter::Node<'_>) -> Option<tree_sitter::Node<'_>> {
    if declarator.kind() != "function_declarator" {
        return None;
    }
    let inner = declarator.child_by_field_name("declarator")?;
    if inner.kind() != "function_declarator"
        || inner.child_by_field_name("declarator")?.kind() != "identifier"
    {
        return None;
    }
    let arguments = inner.child_by_field_name("parameters")?;
    let mut cursor = arguments.walk();
    let mut only = None;
    for child in arguments.named_children(&mut cursor) {
        if only.is_some() || child.kind() != "parameter_declaration" {
            return None;
        }
        only = Some(child);
    }
    let only = only?;
    if only.child_by_field_name("declarator").is_some() {
        return None;
    }
    let name = only.child_by_field_name("type")?;
    (name.kind() == "type_identifier").then_some(name)
}

/// Whether the text before a definition's name carries a macro that spells
/// internal linkage or inlining, such as `MEM_STATIC`, `SQLITE_PRIVATE`,
/// `FORCE_INLINE`, or zlib's `local`.
///
/// An export macro (`ZSTDLIB_STATIC_API`) names the opposite and is excluded.
fn has_linkage_macro(
    definition: tree_sitter::Node<'_>,
    name: tree_sitter::Node<'_>,
    src: &str,
) -> bool {
    let prefix = src
        .get(definition.start_byte()..name.start_byte())
        .unwrap_or("");
    prefix
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|token| !token.is_empty())
        .any(|token| {
            // zlib's spelling of `static`.
            if token == "local" {
                return true;
            }
            let upper = token.to_ascii_uppercase();
            // A lowercase `static`/`inline` is a keyword the grammar reports.
            token
                .chars()
                .any(|character| character.is_ascii_uppercase())
                && !upper.contains("API")
                && !upper.contains("EXPORT")
                && (upper.contains("INLINE")
                    || INTERNAL_LINKAGE_SUFFIXES
                        .iter()
                        .any(|suffix| upper.ends_with(suffix)))
        })
}

/// Endings of macro names that expand to `static`: `MEM_STATIC`,
/// `SQLITE_PRIVATE`, `XML_INTERNAL`, `ZEXPORT_LOCAL`.
const INTERNAL_LINKAGE_SUFFIXES: [&str; 4] = ["STATIC", "PRIVATE", "INTERNAL", "LOCAL"];

/// Whether a `parameter_declaration` is the `void` placeholder of a `(void)`
/// prototype: its type is the primitive `void` and it has no declarator (so
/// `void *p`, which has a pointer declarator, is a real parameter and not a
/// placeholder).
fn is_void_placeholder(param: &tree_sitter::Node<'_>, src: &str) -> bool {
    if param.child_by_field_name("declarator").is_some() {
        return false;
    }
    param
        .child_by_field_name("type")
        .is_some_and(|t| t.kind() == "primitive_type" && t.utf8_text(src.as_bytes()) == Ok("void"))
}

/// Name fragments of functions that turn untrusted bytes into structure: the
/// functions whose defects fuzzing finds most often. Matched anywhere in the
/// lowercased symbol.
const PARSER_NAME_PARTS: [&str; 8] = [
    "parse",
    "decode",
    "deserial",
    "unmarshal",
    "unpack",
    "inflate",
    "decompress",
    "tokeniz",
];

fn classify(symbol: &str) -> TargetKind {
    let lower = symbol.to_ascii_lowercase();
    if PARSER_NAME_PARTS.iter().any(|part| lower.contains(part)) {
        TargetKind::Parser
    } else if lower.contains("_ffi") || lower.starts_with("java_") {
        TargetKind::Ffi
    } else {
        TargetKind::Function
    }
}

fn infer_input_surface(parameters: &str) -> InputSurface {
    let has_token = |wanted: &str| {
        parameters
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|token| token == wanted)
    };
    if has_token("FILE") {
        InputSurface::File
    } else if has_token("stdin") {
        InputSurface::Stdin
    } else if split_parameters(parameters).any(is_buffer_parameter) {
        InputSurface::Bytes
    } else {
        // Scalars, or pointers to the project's own state: a harness has to
        // build the arguments from the fuzzer's bytes, as it does for a Rust
        // function without a slice.
        InputSurface::Structured
    }
}

/// `text` without `/* ... */` and `// ...` comments, each replaced by a space.
fn strip_comments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let block = rest.find("/*");
        let line = rest.find("//");
        let (start, block_comment) = match (block, line) {
            (Some(block), Some(line)) => (block.min(line), block < line),
            (Some(block), None) => (block, true),
            (None, Some(line)) => (line, false),
            (None, None) => {
                out.push_str(rest);
                return out;
            }
        };
        out.push_str(&rest[..start]);
        out.push(' ');
        let after = &rest[start + 2..];
        let end = if block_comment {
            after.find("*/").map(|at| at + 2)
        } else {
            after.find('\n')
        };
        match end {
            Some(end) => rest = &after[end..],
            // An unterminated comment runs to the end of the text.
            None => return out,
        }
    }
}

/// The parameters of a parenthesized list, split at top-level commas.
fn split_parameters(parameters: &str) -> impl Iterator<Item = &str> {
    let inner = parameters
        .trim()
        .strip_prefix('(')
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or(parameters);
    let mut depth = 0_i32;
    inner
        .split(move |character: char| {
            match character {
                '(' | '<' | '[' => depth += 1,
                ')' | '>' | ']' => depth -= 1,
                _ => {}
            }
            character == ',' && depth == 0
        })
        .map(str::trim)
        .filter(|parameter| !parameter.is_empty())
}

/// Type names whose pointer, array, or reference is a run of raw bytes.
const BYTE_TYPES: [&str; 12] = [
    "char", "void", "uint8_t", "int8_t", "u8", "uint8", "byte", "uchar", "bytef", "u_char",
    "wchar_t", "char8_t",
];

/// Standard containers that own a run of bytes.
const BYTE_CONTAINERS: [&str; 6] = [
    "string",
    "string_view",
    "u8string",
    "vector",
    "span",
    "array",
];

/// Whether one C or C++ parameter can receive the fuzzer's bytes directly: a
/// pointer, array, or reference to a byte type, or a standard byte container.
/// A pointer to the project's own state (`DState *s`) cannot.
fn is_buffer_parameter(parameter: &str) -> bool {
    let lower = parameter.to_ascii_lowercase();
    let mut tokens = lower
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|token| !token.is_empty());
    if tokens.clone().any(|token| BYTE_CONTAINERS.contains(&token)) {
        return true;
    }
    parameter.contains(['*', '[', '&']) && tokens.any(|token| BYTE_TYPES.contains(&token))
}

/// Whether `token` names a C or C++ integer type: `int`, `size_t`,
/// `uint32_t`, `unsigned`, and the like.
fn is_integer_type_token(token: &str) -> bool {
    const NAMED: [&str; 14] = [
        "size_t",
        "ssize_t",
        "ptrdiff_t",
        "off_t",
        "intptr_t",
        "uintptr_t",
        "long",
        "short",
        "unsigned",
        "signed",
        "usize",
        "isize",
        "u8",
        "u16",
    ];
    if NAMED.contains(&token) || matches!(token, "u32" | "u64" | "i32" | "i64") {
        return true;
    }
    let sized = token
        .strip_prefix('u')
        .unwrap_or(token)
        .strip_prefix("int")
        .map(|rest| rest.strip_suffix("_t").unwrap_or(rest));
    sized.is_some_and(|digits| digits.chars().all(|c| c.is_ascii_digit()))
}

/// Whether a parameter list pairs a byte buffer with an integer right after
/// it: the `(data, len)` signature a harness can call with no decoding.
fn has_buffer_and_length(parameters: &str) -> bool {
    let list: Vec<&str> = split_parameters(parameters).collect();
    list.windows(2).any(|pair| {
        is_buffer_parameter(pair[0]) && !pair[1].contains(['*', '[', '&']) && {
            pair[1]
                .to_ascii_lowercase()
                .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(is_integer_type_token)
        }
    })
}

fn compute_complexity(func: tree_sitter::Node) -> u32 {
    let mut score = 1u32;
    let mut f = |n: tree_sitter::Node| match n.kind() {
        "if_statement" | "for_statement" | "while_statement" | "do_statement"
        | "case_statement" => {
            score += 1;
        }
        "binary_expression" => score += 1,
        _ => {}
    };
    walk_nodes(func, &mut f);
    score.min(MAX_COMPLEXITY)
}

/// The heuristic score before the reachability and public-declaration
/// bonuses (`crate::reachability`). The weights sum to 0.77, which with those
/// two bonuses (0.15 and 0.08) tops out at 1.0, so the best target of a large
/// project is not tied with dozens of others at a clamped maximum.
fn compute_fit_score(
    kind: TargetKind,
    input_surface: InputSurface,
    complexity: u32,
    params: usize,
    buffer_and_length: bool,
) -> f64 {
    let mut score = 0.15; // base: has parameters
    if matches!(kind, TargetKind::Parser) {
        score += 0.25;
    }
    // A raw byte surface needs no input decoding in the harness; a structured
    // one is still fuzzable, through a harness that builds the arguments.
    score += match input_surface {
        InputSurface::Bytes => 0.15,
        InputSurface::Structured => 0.05,
        InputSurface::File | InputSurface::Stdin => 0.0,
    };
    if buffer_and_length {
        score += 0.10;
    }
    score += (f64::from(complexity) / 100.0) * 0.10;
    if params >= 2 {
        score += 0.02;
    }
    score.clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::{
        deterministic_target_id, discoverable_source_files, extract_functions,
        extract_go_functions, extract_python_functions,
    };
    use hf_core::target::{
        InputSurface, TargetCandidate, TargetInventory, TargetKind, TargetLanguage,
    };
    use ignore::WalkBuilder;
    use std::{
        collections::HashMap,
        path::{Path, PathBuf},
    };
    use tree_sitter::Parser as TsParser;

    fn go_candidates(src: &str) -> Vec<TargetCandidate> {
        let mut out = Vec::new();
        extract_go_functions(src, Path::new("parser.go"), &mut out);
        out
    }

    fn java_candidates(file: &str, src: &str) -> Vec<TargetCandidate> {
        let mut out = Vec::new();
        super::extract_java_methods(src, Path::new(file), &mut out);
        out
    }

    #[test]
    fn auxiliary_programs_and_path_inputs_rank_below_the_library_data_entry() {
        let root = Path::new("/project");
        let candidate = |file: &str, symbol: &str, signature: &str, fit: f64| TargetCandidate {
            id: uuid::Uuid::nil(),
            project_root: root.to_path_buf(),
            language: hf_core::target::TargetLanguage::JavaScript,
            symbol: symbol.to_owned(),
            kind: TargetKind::Parser,
            location: hf_core::target::SourceLocation {
                file: root.join(file),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: Some(signature.to_owned()),
            input_surface: InputSurface::Bytes,
            complexity: 1,
            fit_score: fit,
            sanitizers: Vec::new(),
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 0,
        };
        let mut candidates = vec![
            candidate(
                "support/demo_template/base64.js",
                "decode",
                "function decode(data)",
                0.456,
            ),
            candidate(
                "lib/loader.js",
                "load",
                "function load(input, options)",
                0.223,
            ),
            candidate(
                "decode.go",
                "DecodeFile",
                "func DecodeFile(path string, v any) (MetaData, error)",
                0.672,
            ),
            candidate(
                "decode.go",
                "DecodeFS",
                "func DecodeFS(fsys fs.FS, path string, v any) (MetaData, error)",
                0.672,
            ),
            candidate(
                "decode.go",
                "Decode",
                "func Decode(data string, v any) (MetaData, error)",
                0.671,
            ),
            candidate(
                "src/tif_open.c",
                "TIFFOpen",
                "TIFF *TIFFOpen(const char *filename, const char *mode)",
                0.6,
            ),
            candidate(
                "src/parse.c",
                "parse_file_header",
                "int parse_file_header(const uint8_t *data, size_t len)",
                0.6,
            ),
            candidate(
                "fuzz/driver.c",
                "drive_input",
                "int drive_input(const uint8_t *data, size_t len)",
                0.6,
            ),
        ];
        super::deprioritize_secondary_surface(&mut candidates, root);
        let score = |symbol: &str| {
            candidates
                .iter()
                .find(|c| c.symbol == symbol)
                .unwrap()
                .fit_score
        };
        assert!(score("load") > score("decode"), "{candidates:?}");
        assert!(score("Decode") > score("DecodeFile"));
        assert!(score("Decode") > score("DecodeFS"));
        assert!(score("TIFFOpen") < 0.6);
        // "file" in a function name, not a parameter, is no path input.
        assert!((score("parse_file_header") - 0.6).abs() < f64::EPSILON);
        assert!((score("load") - 0.223).abs() < f64::EPSILON);
        assert!((score("drive_input") - 0.3).abs() < f64::EPSILON);
    }

    #[test]
    fn java_finds_public_static_methods_of_the_class_the_file_is_named_after() {
        let src = "package com.example;\n\
                   \n\
                   import java.util.List;\n\
                   \n\
                   /** Frames { not a brace that counts } */\n\
                   public final class Frames {\n\
                   \x20   private static final String OPEN = \"{\";\n\
                   \x20   public static final Pattern P = Pattern.compile(\"a(b)\");\n\
                   \n\
                   \x20   @Deprecated\n\
                   \x20   public static int parse(byte[] data) {\n\
                   \x20       if (data.length > 2 && data[0] == '{') {\n\
                   \x20           return helper(data);\n\
                   \x20       }\n\
                   \x20       return 0;\n\
                   \x20   }\n\
                   \n\
                   \x20   public static int parse(String text) { return 1; }\n\
                   \x20   public int decode(byte[] data) { return 2; }\n\
                   \x20   static int hidden(byte[] data) { return 3; }\n\
                   \x20   public static void main(String[] args) {}\n\
                   \x20   public static long now() { return 4; }\n\
                   \x20   public static Frame fromBytes(final byte[] data, int limit) throws Exception {\n\
                   \x20       return null;\n\
                   \x20   }\n\
                   \n\
                   \x20   static final class Inner {\n\
                   \x20       public static int nested(byte[] data) { return 5; }\n\
                   \x20   }\n\
                   }\n\
                   \n\
                   class Sidecar {\n\
                   \x20   public static int other(byte[] data) { return 6; }\n\
                   }\n";
        let out = java_candidates("src/main/java/com/example/Frames.java", src);
        let symbols: Vec<&str> = out.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(symbols, ["Frames.parse", "Frames.fromBytes"]);
        assert_eq!(out[0].language, TargetLanguage::Java);
        assert_eq!(out[0].location.line, 11);
        assert_eq!(
            out[0].signature.as_deref(),
            Some("public static int parse(byte[] data)")
        );
        assert_eq!(out[0].kind, TargetKind::Parser);
        assert_eq!(out[0].input_surface, InputSurface::Bytes);
        assert!(out[0].complexity >= 3, "{}", out[0].complexity);
        assert_eq!(
            out[1].signature.as_deref(),
            Some("public static Frame fromBytes(final byte[] data, int limit) throws Exception")
        );
    }

    #[test]
    fn java_skips_test_sources_and_descriptors() {
        assert!(super::is_java_test_path(Path::new(
            "src/test/java/com/example/FramesTest.java"
        )));
        assert!(super::skip_java_file(Path::new(
            "src/main/java/module-info.java"
        )));
        assert!(!super::skip_java_file(Path::new(
            "src/main/java/com/example/Frames.java"
        )));
        // A class that is not the one the file is named after yields nothing.
        assert!(java_candidates(
            "Other.java",
            "public class Frames {\n    public static int parse(byte[] d) { return 0; }\n}\n"
        )
        .is_empty());
    }

    fn javascript_candidates(src: &str) -> Vec<TargetCandidate> {
        let mut out = Vec::new();
        super::extract_javascript_functions(src, Path::new("lib/frames.js"), &mut out);
        out
    }

    #[test]
    fn javascript_finds_top_level_functions_exported_under_their_own_name() {
        let src = "'use strict';\n\
                   \n\
                   /**\n\
                   \x20* @param {Buffer} data\n\
                   \x20* @param {number} depth\n\
                   \x20*/\n\
                   function parse(data, depth) {\n\
                   \x20 if (data.length > 2 && data[0] === 0x7b) {\n\
                   \x20   return inner(data);\n\
                   \x20 }\n\
                   \x20 return 0;\n\
                   }\n\
                   \n\
                   function inner(data) { return 1; }\n\
                   async function decode(\n\
                   \x20 text,\n\
                   \x20 options = {},\n\
                   ) {\n\
                   \x20 return text;\n\
                   }\n\
                   const tokenize = (text) => text.split(' ');\n\
                   const widen = value => value * 2;\n\
                   const table = (1 + 2) * 3;\n\
                   function* walk(data) {}\n\
                   function now() { return 4; }\n\
                   function renamed(data) { return 5; }\n\
                   class Codec {\n\
                   \x20 static read(data) { return 6; }\n\
                   }\n\
                   exports.load = async function (data) { return 7; };\n\
                   module.exports.unpack = function unpackImpl(data) { return 8; };\n\
                   exports.widen = widen;\n\
                   exports.other = renamed;\n\
                   module.exports = {\n\
                   \x20 parse,\n\
                   \x20 decode: decode,\n\
                   \x20 tokenize,\n\
                   \x20 walk,\n\
                   \x20 now,\n\
                   \x20 alias: inner,\n\
                   \x20 Codec,\n\
                   };\n";
        let out = javascript_candidates(src);
        let symbols: Vec<&str> = out.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(
            symbols,
            ["parse", "decode", "tokenize", "widen", "load", "unpack"]
        );
        assert_eq!(out[0].language, TargetLanguage::JavaScript);
        assert_eq!(out[0].location.line, 7);
        assert_eq!(
            out[0].signature.as_deref(),
            Some("function parse(data, depth)")
        );
        assert_eq!(out[0].kind, TargetKind::Parser);
        assert_eq!(out[0].input_surface, InputSurface::Bytes);
        assert!(out[0].complexity >= 3, "{}", out[0].complexity);
        // A parameter list over several lines is read whole.
        assert_eq!(
            out[1].signature.as_deref(),
            Some("async function decode(text, options = {},)")
        );
        assert_eq!(out[1].input_surface, InputSurface::Structured);
        assert_eq!(out[2].signature.as_deref(), Some("function tokenize(text)"));
        assert_eq!(out[3].signature.as_deref(), Some("function widen(value)"));
        assert_eq!(
            out[4].signature.as_deref(),
            Some("async function load(data)")
        );
        assert_eq!(out[4].location.line, 30);
        assert_eq!(out[5].signature.as_deref(), Some("function unpack(data)"));
    }

    #[test]
    fn javascript_reads_es_module_exports_and_skips_what_is_not_the_projects() {
        let src = "export function parse(data) { return 1; }\n\
                   export async function decode(text) { return 2; }\n\
                   export const unpack = async (data, limit) => 3;\n\
                   export default function main(data) { return 4; }\n\
                   function inflate(data) { return 5; }\n\
                   function hidden(data) { return 6; }\n\
                   function moved(data) { return 7; }\n\
                   export { inflate, moved as shifted };\n\
                   \x20 export function nested(data) { return 8; }\n";
        let out = javascript_candidates(src);
        let symbols: Vec<&str> = out.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(symbols, ["parse", "decode", "unpack", "inflate"]);
        assert_eq!(
            out[2].signature.as_deref(),
            Some("async function unpack(data, limit)")
        );

        for test_dir in ["test/frames.js", "src/__tests__/frames.js"] {
            assert!(
                super::is_javascript_test_path(Path::new(test_dir)),
                "{test_dir}"
            );
        }
        for skipped in [
            "node_modules/pkg/index.js",
            "src/frames.test.js",
            "src/frames.spec.mjs",
            "dist/bundle.min.js",
            "eslint.config.js",
        ] {
            assert!(super::skip_javascript_file(Path::new(skipped)), "{skipped}");
        }
        assert!(!super::skip_javascript_file(Path::new("src/frames.js")));
        assert!(!super::skip_javascript_file(Path::new("lib/contest/a.cjs")));
    }

    fn python_candidates(src: &str) -> Vec<TargetCandidate> {
        let mut out = Vec::new();
        extract_python_functions(src, Path::new("codec.py"), &mut out);
        out
    }

    fn cpp_candidates(src: &str) -> Vec<TargetCandidate> {
        let mut parser = TsParser::new();
        parser
            .set_language(&tree_sitter_cpp::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let mut out = Vec::new();
        extract_functions(
            &tree,
            Path::new("parser.cpp"),
            src,
            TargetLanguage::Cpp,
            &mut out,
            &mut HashMap::new(),
            &mut HashMap::new(),
        );
        out
    }

    #[test]
    fn cpp_methods_are_named_by_their_own_name_not_a_parameter() {
        // In-class method definitions name the method with a field_identifier;
        // the first plain identifier underneath is a parameter, which used to
        // become the symbol (`p`), colliding every such method into one slot.
        let src = "struct LineParser {\n\
                   int parse_line(const char *p, unsigned n) { return p[0] + n; }\n\
                   };\n\
                   int LineParser_parse_out(const char *q, unsigned n);\n\
                   int Codec::decode(const unsigned char *data, unsigned long size) { return size; }\n\
                   namespace cfg { int parse_config(const unsigned char *buf, unsigned long len) { return len; } }\n";

        let symbols: Vec<String> = cpp_candidates(src).into_iter().map(|c| c.symbol).collect();

        assert!(symbols.contains(&"parse_line".to_owned()), "{symbols:?}");
        assert!(
            !symbols.contains(&"p".to_owned()),
            "a parameter is never the symbol: {symbols:?}"
        );
        assert!(
            symbols.contains(&"decode".to_owned()),
            "out-of-class method keeps its name: {symbols:?}"
        );
        assert!(symbols.contains(&"parse_config".to_owned()), "{symbols:?}");
    }

    #[test]
    fn cpp_internal_linkage_and_non_public_members_are_skipped() {
        // Like a C `static`, anything in an anonymous namespace has internal
        // linkage, and private/protected members cannot be called from a
        // harness translation unit. Public members and named namespaces stay.
        let src = "namespace {\n\
                   int hidden_parse(const char *data, unsigned long n) { return n; }\n\
                   }\n\
                   class Reader {\n\
                   int private_parse(const char *data, unsigned long n) { return n; }\n\
                   public:\n\
                   int read_record(const char *data, unsigned long n) { return n; }\n\
                   protected:\n\
                   int protected_parse(const char *data, unsigned long n) { return n; }\n\
                   };\n\
                   struct Open {\n\
                   int open_parse(const char *data, unsigned long n) { return n; }\n\
                   private:\n\
                   int closed_parse(const char *data, unsigned long n) { return n; }\n\
                   };\n\
                   namespace api { int api_parse(const char *data, unsigned long n) { return n; } }\n";

        let symbols: Vec<String> = cpp_candidates(src).into_iter().map(|c| c.symbol).collect();

        for kept in ["read_record", "open_parse", "api_parse"] {
            assert!(
                symbols.contains(&kept.to_owned()),
                "{kept} kept: {symbols:?}"
            );
        }
        for skipped in [
            "hidden_parse",
            "private_parse",
            "protected_parse",
            "closed_parse",
        ] {
            assert!(
                !symbols.contains(&skipped.to_owned()),
                "{skipped} skipped: {symbols:?}"
            );
        }
    }

    #[test]
    fn a_shipped_fuzz_harness_is_itself_the_only_candidate_of_its_unit() {
        // A unit that is itself a fuzz harness is left out of the harness
        // link, so a helper it defines has no linked definition: offering it
        // ends in "undefined reference". Its call edges still count.
        let libfuzzer = "unsigned int psk_callback(void *ssl, const char *hint) { return hint[0]; }\n\
                         int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return psk_callback(0, (const char *)d); }\n";
        let persistent = "int parse_record(const char *data, int n) { return data[0] + n; }\n\
                          int run(int argc, char **argv) { while (HF_ITER(0, 0)) { parse_record(argv[0], argc); } return 0; }\n";
        let afl = "__AFL_FUZZ_INIT();\n\
                   int helper(const char *data, int n) { return data[0] + n; }\n\
                   int main(void) { while (__AFL_LOOP(1000)) { helper(0, 1); } return 0; }\n";
        for (unit, entry, caller, callee) in [
            (
                libfuzzer,
                Some("LLVMFuzzerTestOneInput"),
                "LLVMFuzzerTestOneInput",
                "psk_callback",
            ),
            // The loop is not in `main`: nothing here can be built alone.
            (persistent, None, "run", "parse_record"),
            (afl, Some("main"), "main", "helper"),
        ] {
            for candidates in [c_candidates(unit), cpp_candidates(unit)] {
                let found: Vec<_> = candidates
                    .iter()
                    .map(|c| (c.symbol.as_str(), c.kind))
                    .collect();
                let expected: Vec<_> = entry
                    .map(|symbol| (symbol, TargetKind::ShippedHarness))
                    .into_iter()
                    .collect();
                assert_eq!(found, expected, "{unit}");
            }

            let mut parser = TsParser::new();
            parser
                .set_language(&tree_sitter_c::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(unit, None).unwrap();
            let mut calls = HashMap::new();
            extract_functions(
                &tree,
                Path::new("client.c"),
                unit,
                TargetLanguage::C,
                &mut Vec::new(),
                &mut calls,
                &mut HashMap::new(),
            );
            assert!(
                calls
                    .get(caller)
                    .is_some_and(|callees| callees.contains(&callee.to_owned())),
                "{caller} still records {callee}: {calls:?}"
            );
        }

        // Library code that only mentions the callback is still a target.
        let library = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n);\n\
                       int parse_record(const char *data, int n) { return data[0] + n; }\n";
        let symbols: Vec<String> = c_candidates(library)
            .into_iter()
            .map(|c| c.symbol)
            .collect();
        assert_eq!(symbols, vec!["parse_record".to_owned()]);
    }

    #[test]
    fn a_managed_fuzz_harness_is_the_only_candidate_of_its_file() {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in [
            (
                "fuzz_custom.py",
                "import atheris\n\
                 def CustomMutator(data, max_size, seed):\n    return data\n\
                 def TestOneInput(data):\n    pass\n\
                 atheris.Setup(sys.argv, TestOneInput, custom_mutator=CustomMutator)\n\
                 atheris.Fuzz()\n",
            ),
            ("lib.py", "def decode(data):\n    return data\n"),
            (
                "ExampleFuzzer.java",
                "public class ExampleFuzzer {\n\
                 \x20 public static void fuzzerTestOneInput(FuzzedDataProvider data) {\n  }\n\
                 \x20 public static int helper(byte[] data) {\n    return 1;\n  }\n}\n",
            ),
            (
                "maze.js",
                "import { jazzer } from \"@jazzer.js/core\";\n\
                 export function fuzz(commands) {}\n\
                 export function helper(data) {}\n",
            ),
            (
                "provider.cjs",
                "const { FuzzedDataProvider } = require('@jazzer.js/core');\n\
                 module.exports.fuzz = function (data) {};\n",
            ),
            ("plain.js", "export function fuzz(data) {}\n"),
            // Jazzer.js's SSRF example names the engine only in its manifest.
            (
                "ssrf/package.json",
                "{\"scripts\": {\"fuzz\": \"jazzer fuzz -h config.js\"}}",
            ),
            (
                "ssrf/fuzz.js",
                "module.exports.fuzz = async function (data) {};\n",
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        let found = |lang| -> Vec<(String, String, bool)> {
            let (inventory, _) = super::discover_blocking(dir.path(), lang).unwrap();
            inventory
                .candidates
                .iter()
                .map(|c| {
                    (
                        c.relative_file(),
                        c.symbol.clone(),
                        c.kind == TargetKind::ShippedHarness,
                    )
                })
                .collect()
        };
        let row = |file: &str, symbol: &str, shipped| (file.to_owned(), symbol.to_owned(), shipped);
        assert_eq!(
            found(TargetLanguage::Python),
            vec![
                row("fuzz_custom.py", "TestOneInput", true),
                row("lib.py", "decode", false)
            ]
        );
        assert_eq!(
            found(TargetLanguage::Java),
            vec![row(
                "ExampleFuzzer.java",
                "ExampleFuzzer.fuzzerTestOneInput",
                true
            )]
        );
        assert_eq!(
            found(TargetLanguage::JavaScript),
            vec![
                row("maze.js", "fuzz", true),
                row("plain.js", "fuzz", false),
                row("provider.cjs", "fuzz", true),
                row("ssrf/fuzz.js", "fuzz", true)
            ]
        );
    }

    #[test]
    fn c_and_cpp_main_is_not_a_candidate() {
        // `main` is the program entry point: a harness cannot call it, and the
        // engine driver defines its own. It still feeds the call graph.
        let src = "int main(int argc, char **argv) { return parse_input(argv[1], argc); }\n\
                   int parse_input(const char *data, int n) { return data[0] + n; }\n";

        for symbols in [
            c_candidates(src)
                .into_iter()
                .map(|c| c.symbol)
                .collect::<Vec<_>>(),
            cpp_candidates(src)
                .into_iter()
                .map(|c| c.symbol)
                .collect::<Vec<_>>(),
        ] {
            assert_eq!(symbols, vec!["parse_input".to_owned()]);
        }

        // A project's own fuzz harness is offered by its entry point only; its
        // other callbacks are not code under test.
        let harness = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return parse_input((const char *)d, n); }\n\
                       int LLVMFuzzerInitialize(int *argc, char ***argv) { return 0; }\n";
        let symbols: Vec<String> = c_candidates(harness)
            .into_iter()
            .map(|c| c.symbol)
            .collect();
        assert_eq!(symbols, vec!["LLVMFuzzerTestOneInput".to_owned()]);

        let mut parser = TsParser::new();
        parser
            .set_language(&tree_sitter_c::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let mut calls = HashMap::new();
        extract_functions(
            &tree,
            Path::new("main.c"),
            src,
            TargetLanguage::C,
            &mut Vec::new(),
            &mut calls,
            &mut HashMap::new(),
        );
        assert!(
            calls
                .get("main")
                .is_some_and(|callees| callees.contains(&"parse_input".to_owned())),
            "main still records its callees: {calls:?}"
        );
    }

    fn c_candidates(src: &str) -> Vec<TargetCandidate> {
        let mut parser = TsParser::new();
        parser
            .set_language(&tree_sitter_c::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let mut out = Vec::new();
        extract_functions(
            &tree,
            Path::new("parser.c"),
            src,
            TargetLanguage::C,
            &mut out,
            &mut HashMap::new(),
            &mut HashMap::new(),
        );
        out
    }

    #[test]
    fn c_and_cpp_source_selection_is_sorted_and_language_specific() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "z.h",
            "a.c",
            "one.cc",
            "two.cpp",
            "three.cxx",
            "four.hpp",
            "five.hh",
            "skip.rs",
        ] {
            std::fs::write(dir.path().join(name), b"source").unwrap();
        }
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        assert_eq!(
            discoverable_source_files(&canonical, TargetLanguage::C).unwrap(),
            vec![PathBuf::from("a.c"), PathBuf::from("z.h")]
        );
        assert_eq!(
            discoverable_source_files(&canonical, TargetLanguage::Cpp).unwrap(),
            vec![
                PathBuf::from("five.hh"),
                PathBuf::from("four.hpp"),
                PathBuf::from("one.cc"),
                PathBuf::from("three.cxx"),
                PathBuf::from("two.cpp"),
            ]
        );
        assert!(
            discoverable_source_files(&canonical, TargetLanguage::Rust).is_err(),
            "Semgrep source selection accepts only C and C++"
        );
    }

    #[tokio::test]
    async fn lexical_walk_orders_candidates_by_sorted_path() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("b.rs"),
            b"pub fn parse_b(data: &[u8]) -> usize { data.len() }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("a.rs"),
            b"pub fn parse_a(data: &[u8]) -> usize { data.len() }\n",
        )
        .unwrap();

        let result = super::discover(dir.path(), TargetLanguage::Rust)
            .await
            .unwrap();
        let symbols: Vec<_> = result
            .candidates
            .iter()
            .map(|candidate| candidate.symbol.clone())
            .collect();
        assert_eq!(symbols, vec!["parse_a".to_owned(), "parse_b".to_owned()]);
    }

    #[test]
    fn c_function_without_a_buffer_parameter_is_not_a_byte_surface() {
        // `scale` cannot be handed the fuzzer's bytes: a harness has to carve
        // integers out of them. It was scored as a raw byte surface, level
        // with a real buffer consumer of the same size.
        let candidates = c_candidates(
            "int scale(int value, int factor) { if (factor > 3) return value; return value * factor; }\n\
             int checksum(const unsigned char *data, unsigned long len) { if (len > 3) return data[0]; return data[0] * 2; }\n",
        );
        let by_symbol = |symbol: &str| {
            candidates
                .iter()
                .find(|candidate| candidate.symbol == symbol)
                .unwrap()
        };
        assert_eq!(by_symbol("scale").input_surface, InputSurface::Structured);
        assert_eq!(by_symbol("checksum").input_surface, InputSurface::Bytes);
        assert!(by_symbol("checksum").fit_score > by_symbol("scale").fit_score);
    }

    #[test]
    fn cpp_reference_and_container_parameters_are_byte_surfaces() {
        let candidates = cpp_candidates(
            "#include <string>\n#include <vector>\n\
             int a(const std::string &text) { return text.size() > 2; }\n\
             int b(std::vector<unsigned char> bytes) { return bytes.size() > 2; }\n\
             int c(std::string_view text) { return text.size() > 2; }\n\
             int d(long count) { return count > 2; }\n",
        );
        let surface = |symbol: &str| {
            candidates
                .iter()
                .find(|candidate| candidate.symbol == symbol)
                .unwrap()
                .input_surface
        };
        assert_eq!(surface("a"), InputSurface::Bytes);
        assert_eq!(surface("b"), InputSurface::Bytes);
        assert_eq!(surface("c"), InputSurface::Bytes);
        assert_eq!(surface("d"), InputSurface::Structured);
    }

    #[test]
    fn decoders_and_deserializers_are_classified_as_parsers() {
        // The bundled `decode_utf8` example is a textbook parser target and
        // was classified as a plain function because only "parse" matched.
        for symbol in [
            "decode_utf8",
            "tlv_record_decode",
            "deserialize_header",
            "msg_unmarshal",
            "unpack_frame",
            "inflate_block",
            "png_decompress",
            "tokenize_line",
            "parse_number",
        ] {
            assert_eq!(super::classify(symbol), TargetKind::Parser, "{symbol}");
        }
        for symbol in ["encode_utf8", "tlv_cursor_init", "checksum", "decorate"] {
            assert_eq!(super::classify(symbol), TargetKind::Function, "{symbol}");
        }
    }

    // The next tests come from scanning real bzip2 1.0.8 and zstd 1.5.7.

    #[test]
    fn a_macro_wrapped_definition_is_named_by_its_function_not_the_macro() {
        // bzip2 defines its whole public API as `int BZ_API(name) (params)`.
        // Every one of those functions was recorded as the target `BZ_API`.
        let candidates = c_candidates(
            "int BZ_API(BZ2_bzBuffToBuffDecompress) ( char* dest, unsigned int* destLen, char* source, unsigned int sourceLen ) { return source[0] + dest[0]; }\n\
             int BZ_API(BZ2_bzDecompressEnd) ( bz_stream *strm ) { return strm != 0; }\n",
        );
        let symbols: Vec<_> = candidates.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(
            symbols,
            ["BZ2_bzBuffToBuffDecompress", "BZ2_bzDecompressEnd"]
        );
        assert_eq!(candidates[0].input_surface, InputSurface::Bytes);
    }

    #[test]
    fn linkage_hidden_behind_a_macro_still_excludes_a_helper() {
        // zstd spells `static inline` as MEM_STATIC, FORCE_INLINE_TEMPLATE and
        // HINT_INLINE; those helpers filled the top of the ranking.
        let candidates = c_candidates(
            "MEM_STATIC unsigned a(const unsigned char *p, unsigned long n) { return p[0] + n; }\n\
             FORCE_INLINE_TEMPLATE unsigned b(const unsigned char *p, unsigned long n) { return p[0] + n; }\n\
             HINT_INLINE unsigned c(const unsigned char *p, unsigned long n) { return p[0] + n; }\n\
             ZSTDLIB_API unsigned d(const unsigned char *p, unsigned long n) { return p[0] + n; }\n\
             unsigned e(const unsigned char *p, unsigned long n) { return a(p, n) + b(p, n) + c(p, n); }\n",
        );
        let symbols: Vec<_> = candidates.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(symbols, ["d", "e"]);
    }

    #[test]
    fn private_and_local_linkage_macros_exclude_a_helper() {
        // The SQLite amalgamation marks every internal function
        // `SQLITE_PRIVATE`, and zlib writes `local`; both expand to `static`.
        // SQLite's internals filled the ranking above its `sqlite3_*` API.
        let candidates = c_candidates(
            "SQLITE_PRIVATE int sqlite3ParseUri(const char *zUri, int n) { return zUri[0] + n; }\n\
             local int inflate_table(const unsigned char *lens, unsigned n) { return lens[0] + n; }\n\
             LIB_INTERNAL int helper(const unsigned char *p, unsigned n) { return p[0] + n; }\n\
             SQLITE_API int sqlite3_deserialize(const unsigned char *pData, long szDb) { return pData[0] + (int)szDb; }\n\
             int local_time(const char *zone, int n) { return zone[0] + n; }\n",
        );
        let symbols: Vec<_> = candidates.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(symbols, ["sqlite3_deserialize", "local_time"]);
    }

    #[test]
    fn comments_inside_a_parameter_list_do_not_change_its_reading() {
        // SQLite documents each parameter inline. The `*` of a comment hid the
        // length of `sqlite3_prepare_v2`, and a word such as "string" in a
        // comment made a state pointer look like a byte container.
        let candidates = c_candidates(
            "int prepare(\n  sqlite3 *db,          /* Database handle. */\n  const char *zSql,     /* UTF-8 encoded SQL statement. */\n  int nBytes            /* Length of zSql in bytes. */\n) { return zSql[0] + nBytes; }\n\
             int plain(const char *zSql, int nBytes) { return zSql[0] + nBytes; }\n\
             int state(Ctx *c /* holds the string table */, int n // a vector index\n) { return n; }\n",
        );
        let by_symbol = |symbol: &str| {
            candidates
                .iter()
                .find(|candidate| candidate.symbol == symbol)
                .unwrap()
        };
        assert!(
            (by_symbol("prepare").fit_score - by_symbol("plain").fit_score).abs() < 0.03,
            "{candidates:?}"
        );
        assert!(
            by_symbol("prepare").fit_score > 0.39,
            "the length is seen: {candidates:?}"
        );
        assert_eq!(by_symbol("state").input_surface, InputSurface::Structured);
    }

    #[test]
    fn a_pointer_to_state_is_not_a_byte_buffer() {
        // `BZ2_decompress(DState* s)` outranked the buffer-to-buffer entry
        // point: any pointer counted as the fuzzer's bytes.
        let candidates = c_candidates(
            "int step(DState* s) { return s->pos > 3; }\n\
             int both(FSE_DState_t* state, BIT_DStream_t* bits) { return state != bits; }\n\
             unsigned long plain(void* dst, unsigned long cap, const void* src, unsigned long n) { return cap + n; }\n\
             int text(const char *s) { return s[0]; }\n\
             int bytes(const BYTE* ip, const BYTE* iend) { return ip < iend; }\n",
        );
        let surface = |symbol: &str| {
            candidates
                .iter()
                .find(|candidate| candidate.symbol == symbol)
                .unwrap()
                .input_surface
        };
        assert_eq!(surface("step"), InputSurface::Structured);
        assert_eq!(surface("both"), InputSurface::Structured);
        assert_eq!(surface("plain"), InputSurface::Bytes);
        assert_eq!(surface("text"), InputSurface::Bytes);
        assert_eq!(surface("bytes"), InputSurface::Bytes);
    }

    #[test]
    fn a_buffer_with_its_length_outranks_a_lone_pointer() {
        let candidates = c_candidates(
            "int with_len(const unsigned char *data, unsigned long len) { if (len > 3) return data[0]; return 1; }\n\
             int lone(const unsigned char *data) { if (data[1] > 3) return data[0]; return 1; }\n",
        );
        assert!(
            candidates[0].fit_score > candidates[1].fit_score,
            "{candidates:?}"
        );
    }

    #[tokio::test]
    async fn a_library_entry_point_outranks_its_internal_decoders() {
        // The shape of zstd: the public function is declared in the header at
        // the library root and reaches everything; the stage decoders have the
        // same buffer signature and are declared in an internal header. All
        // of them scored exactly 1.0, in path order.
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        std::fs::create_dir_all(root.join("common")).unwrap();
        std::fs::create_dir_all(root.join("decompress")).unwrap();
        std::fs::write(
            root.join("lib.h"),
            b"unsigned long LIB_decompress(void* dst, unsigned long cap, const void* src, unsigned long n);\n",
        )
        .unwrap();
        std::fs::write(
            root.join("common/stage.h"),
            b"unsigned long STG_decompress_body(void* dst, unsigned long cap, const void* src, unsigned long n);\n",
        )
        .unwrap();
        std::fs::write(
            root.join("common/stage.c"),
            b"#include \"stage.h\"\n\
              unsigned long STG_decompress_body(void* dst, unsigned long cap, const void* src, unsigned long n) {\n\
                  const unsigned char *p = src; unsigned long i = 0;\n\
                  while (i < n && i < cap) { if (p[i] > 3) i += 2; else i += 1; }\n\
                  return i;\n\
              }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("decompress/lib_decompress.c"),
            b"#include \"../lib.h\"\n#include \"../common/stage.h\"\n\
              unsigned long LIB_decompress(void* dst, unsigned long cap, const void* src, unsigned long n) {\n\
                  if (n < 4) return 0;\n\
                  return STG_decompress_body(dst, cap, src, n);\n\
              }\n",
        )
        .unwrap();

        let inventory = super::discover(root, TargetLanguage::C).await.unwrap();

        let score = |symbol: &str| {
            inventory
                .candidates
                .iter()
                .find(|candidate| candidate.symbol == symbol)
                .unwrap()
                .fit_score
        };
        assert!(
            score("LIB_decompress") > score("STG_decompress_body"),
            "{:?}",
            inventory.candidates
        );
        assert!(
            score("LIB_decompress") < 1.0,
            "the top score keeps headroom"
        );
    }

    #[tokio::test]
    async fn c_functions_defined_in_headers_are_not_candidates() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("bits.h"),
            b"unsigned read_bits(const unsigned char *p, unsigned long n) { return p[0] + n; }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("use.c"),
            b"#include \"bits.h\"\nunsigned parse_all(const unsigned char *p, unsigned long n) { return read_bits(p, n); }\n",
        )
        .unwrap();
        let inventory = super::discover(dir.path(), TargetLanguage::C)
            .await
            .unwrap();
        let symbols: Vec<_> = inventory
            .candidates
            .iter()
            .map(|c| c.symbol.as_str())
            .collect();
        assert_eq!(symbols, ["parse_all"]);
        assert_eq!(inventory.candidates[0].reachable_functions, ["read_bits"]);
    }

    #[tokio::test]
    async fn c_reachability_follows_internal_linkage_helpers() {
        // Most of a C parser's depth sits in `static` helpers. They cannot be
        // fuzzed directly, but the entry point that calls them reaches their
        // code; leaving them out of the call graph made such an entry point
        // look like a leaf and ranked it below shallower functions.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("msg.c"),
            b"#include <stddef.h>\n\
              static void reset_state(void) { }\n\
              static int read_field(const unsigned char *p, size_t n) {\n\
                  if (n < 2) return -1;\n\
                  if (p[0] > 3) return -2;\n\
                  return p[1];\n\
              }\n\
              int msg_decode(const unsigned char *p, size_t n) {\n\
                  reset_state();\n\
                  return read_field(p, n);\n\
              }\n",
        )
        .unwrap();

        let inventory = super::discover(dir.path(), TargetLanguage::C)
            .await
            .unwrap();

        let symbols: Vec<_> = inventory
            .candidates
            .iter()
            .map(|candidate| candidate.symbol.as_str())
            .collect();
        assert_eq!(symbols, ["msg_decode"], "helpers are not candidates");
        let entry = &inventory.candidates[0];
        assert_eq!(entry.reachable_functions, ["read_field", "reset_state"]);
        assert!(
            entry.accumulated_complexity > entry.complexity,
            "the helpers' complexity counts toward what the entry point exercises"
        );
    }

    #[tokio::test]
    async fn cpp_reachability_follows_anonymous_namespace_helpers() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("cfg.cpp"),
            b"#include <cstddef>\n\
              namespace {\n\
              int scan_key(const char *p, std::size_t n) {\n\
                  if (n == 0) return -1;\n\
                  return p[0] == '=' ? 1 : 0;\n\
              }\n\
              }\n\
              int parse_config(const char *p, std::size_t n) { return scan_key(p, n); }\n",
        )
        .unwrap();

        let inventory = super::discover(dir.path(), TargetLanguage::Cpp)
            .await
            .unwrap();

        assert_eq!(inventory.candidates.len(), 1);
        assert_eq!(inventory.candidates[0].symbol, "parse_config");
        assert_eq!(inventory.candidates[0].reachable_functions, ["scan_key"]);
    }

    #[tokio::test]
    async fn centralized_c_walk_preserves_candidate_ids_and_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("a.c"),
            b"int parse_a(const char *s) { return s[0]; }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("b.c"),
            b"int parse_b(const char *s) { return s[0]; }\n",
        )
        .unwrap();

        let first = super::discover(dir.path(), TargetLanguage::C)
            .await
            .unwrap();
        let second = super::discover(dir.path(), TargetLanguage::C)
            .await
            .unwrap();
        let first_identity: Vec<_> = first
            .candidates
            .iter()
            .map(|candidate| (candidate.symbol.clone(), candidate.id))
            .collect();
        let second_identity: Vec<_> = second
            .candidates
            .iter()
            .map(|candidate| (candidate.symbol.clone(), candidate.id))
            .collect();
        assert_eq!(
            first_identity,
            vec![
                ("parse_a".to_owned(), first_identity[0].1),
                ("parse_b".to_owned(), first_identity[1].1),
            ]
        );
        assert_eq!(second_identity, first_identity);
    }

    fn legacy_c_inventory_oracle(root: &Path) -> TargetInventory {
        let mut parser = TsParser::new();
        parser
            .set_language(&tree_sitter_c::LANGUAGE.into())
            .unwrap();
        let mut candidates = Vec::new();
        let mut calls = HashMap::new();
        let mut complexity_map = HashMap::new();
        let walker = WalkBuilder::new(root).hidden(true).git_ignore(true).build();
        let mut paths = Vec::new();
        for entry in walker {
            let entry = entry.unwrap();
            if !entry.file_type().is_some_and(|kind| kind.is_file()) {
                continue;
            }
            let path = entry.path();
            if !path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| TargetLanguage::C.extensions().contains(&extension))
            {
                continue;
            }
            paths.push(path.to_path_buf());
        }
        // The production walk sorts for cross-machine determinism; the oracle
        // mirrors that so the comparison pins fields and IDs, not readdir luck.
        paths.sort();
        for path in &paths {
            let Ok(source) = std::fs::read_to_string(path) else {
                continue;
            };
            let tree = parser.parse(&source, None).unwrap();
            extract_functions(
                &tree,
                path,
                &source,
                TargetLanguage::C,
                &mut candidates,
                &mut calls,
                &mut complexity_map,
            );
        }
        crate::reachability::analyze(&mut candidates, &calls, &complexity_map);
        let mut call_graph = HashMap::new();
        for (caller, callees) in &calls {
            let mut project: Vec<String> = callees
                .iter()
                .filter(|callee| *callee != caller && complexity_map.contains_key(*callee))
                .cloned()
                .collect();
            project.sort();
            project.dedup();
            if !project.is_empty() {
                call_graph.insert(caller.clone(), project);
            }
        }
        for candidate in &mut candidates {
            candidate.project_root = root.to_path_buf();
            candidate.id = deterministic_target_id(candidate);
        }
        TargetInventory {
            project_root: root.to_path_buf(),
            candidates,
            call_graph,
        }
    }

    #[tokio::test]
    async fn c_discovery_matches_the_complete_pre_refactor_oracle() {
        let dir = tempfile::tempdir().unwrap();
        for index in (0..32).rev() {
            std::fs::write(
                dir.path().join(format!("{index:02}.c")),
                format!("int parse_{index:02}(const char *s) {{ return s[0] + {index}; }}\n"),
            )
            .unwrap();
        }
        let canonical = std::fs::canonicalize(dir.path()).unwrap();
        let oracle = legacy_c_inventory_oracle(&canonical);
        let actual = super::discover(&canonical, TargetLanguage::C)
            .await
            .unwrap();

        assert_eq!(
            serde_json::to_value(actual).unwrap(),
            serde_json::to_value(oracle).unwrap(),
            "candidate fields, deterministic IDs, call graph, and legacy order changed"
        );
    }

    #[test]
    fn c_candidate_span_covers_the_complete_definition() {
        let candidates = c_candidates(
            "int parse_packet(const unsigned char *data) {\n\
             if (data[0]) { return 1; }\n\
             return 0;\n\
         }\n",
        );
        let span = &candidates[0].location;
        assert_eq!((span.line, span.col), (1, 1));
        assert_eq!((span.end_line, span.end_col), (Some(4), Some(2)));
    }

    #[test]
    fn go_finds_exported_functions_only() {
        let out = go_candidates(
            "package parser\n\
             func ParsePacket(data []byte, offset int) bool {\n\
             \treturn len(data) > offset\n\
             }\n\
             func helper(x int) int { return x + 1 }\n\
             func main() {}\n\
             func init() {}\n",
        );
        // Only the exported, parameter-bearing function is a candidate;
        // unexported helpers and the main/init entry points are not.
        assert_eq!(out.len(), 1, "unexpected candidates: {out:?}");
        assert_eq!(out[0].symbol, "ParsePacket");
        assert_eq!(out[0].language, TargetLanguage::Go);
        assert_eq!(out[0].kind, TargetKind::Parser);
        assert_eq!(out[0].location.line, 2);
    }

    #[test]
    fn go_qualifies_methods_with_the_receiver_type() {
        let out = go_candidates(
            "package parser\n\
             func (d *Decoder) DecodeFrame(buf []byte) error { return nil }\n\
             func (d Decoder) Name() string { return d.name }\n",
        );
        // The exported method is a candidate named by receiver type so two
        // types with same-named methods do not collide; the unexported
        // zero-parameter method is not fuzzable input.
        assert_eq!(out.len(), 1, "unexpected candidates: {out:?}");
        assert_eq!(out[0].symbol, "Decoder.DecodeFrame");
        assert_eq!(out[0].kind, TargetKind::Parser);
    }

    #[test]
    fn go_skips_test_and_benchmark_functions() {
        let out = go_candidates(
            "package parser\n\
             func TestParse(t *testing.T) {}\n\
             func BenchmarkParse(b *testing.B) {}\n\
             func ParseReal(data []byte) bool { return len(data) > 0 }\n",
        );
        assert_eq!(out.len(), 1, "unexpected candidates: {out:?}");
        assert_eq!(out[0].symbol, "ParseReal");
    }

    #[test]
    fn go_requires_at_least_one_parameter() {
        let out = go_candidates(
            "package parser\n\
             func Version() string { return \"1.0\" }\n\
             func ReadChunk(buf []byte, n int) int { return n }\n",
        );
        assert_eq!(out.len(), 1, "unexpected candidates: {out:?}");
        assert_eq!(out[0].symbol, "ReadChunk");
    }

    #[test]
    fn go_infers_byte_surface_from_byte_slice_string_and_reader_params() {
        let out = go_candidates(
            "package parser\n\
             func ParseBytes(data []byte) bool { return len(data) > 0 }\n\
             func ParseString(s string) bool { return s != \"\" }\n\
             func ParseReader(r io.Reader) bool { return r != nil }\n\
             func Compute(n int) int { return n }\n",
        );
        assert_eq!(out.len(), 4, "unexpected candidates: {out:?}");
        for symbol in ["ParseBytes", "ParseString", "ParseReader"] {
            let c = out
                .iter()
                .find(|c| c.symbol == symbol)
                .unwrap_or_else(|| panic!("{symbol} must be present"));
            assert_eq!(
                c.input_surface,
                InputSurface::Bytes,
                "{symbol} should read untrusted bytes"
            );
        }
        let compute = out.iter().find(|c| c.symbol == "Compute").unwrap();
        assert_eq!(compute.input_surface, InputSurface::Structured);
    }

    #[test]
    fn go_complexity_grows_with_control_flow() {
        let out = go_candidates(
            "package parser\n\
             func Trivial(x int) int { return x }\n\
             func ScanTokens(data []byte) int {\n\
             \tn := 0\n\
             \tfor i := 0; i < len(data); i++ {\n\
             \t\tif data[i] == 0x7f && n < 10 {\n\
             \t\t\tn++\n\
             \t\t}\n\
             \t}\n\
             \treturn n\n\
             }\n",
        );
        let trivial = out.iter().find(|c| c.symbol == "Trivial").unwrap();
        let scan = out.iter().find(|c| c.symbol == "ScanTokens").unwrap();
        assert_eq!(trivial.complexity, 1);
        // 1 + for + if + && -- the branchy scanner is strictly more complex.
        assert!(
            scan.complexity >= 4,
            "ScanTokens complexity {} should reflect its control flow",
            scan.complexity
        );
    }

    /// A Bazel vendor directory holds the build rules and third-party
    /// repositories `bazel vendor` copied in, whatever the directory is
    /// called; `VENDOR.bazel` marks it.
    #[test]
    fn a_bazel_vendor_directory_is_not_scanned_in_any_language() {
        let project = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(project.path()).unwrap();
        let vendored = root.join("third_party/bazel");
        std::fs::create_dir_all(vendored.join("dep+/src")).unwrap();
        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(vendored.join("VENDOR.bazel"), "").unwrap();
        std::fs::write(
            vendored.join("dep+/src/dep.c"),
            "int dep_parse(const char *text, int size) { return text[0] + size; }\n",
        )
        .unwrap();
        std::fs::write(
            vendored.join("dep+/src/dep.py"),
            "def unpack(data):\n    return data\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/frames.c"),
            "int parse_frames(const char *text, int size) { return text[0] + size; }\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/frames.py"),
            "def parse(data):\n    return data\n",
        )
        .unwrap();
        assert_eq!(
            discoverable_source_files(&root, TargetLanguage::C).unwrap(),
            vec![PathBuf::from("src/frames.c")]
        );
        let (candidates, _, _) = super::scan_python(&root).unwrap();
        let symbols: Vec<&str> = candidates
            .iter()
            .map(|candidate| candidate.symbol.as_str())
            .collect();
        assert_eq!(symbols, ["parse"]);
    }

    #[test]
    fn python_vendored_packages_are_not_targets() {
        let project = tempfile::tempdir().unwrap();
        let vendored = project.path().join("vendor/python/tinycodec");
        std::fs::create_dir_all(&vendored).unwrap();
        std::fs::write(
            vendored.join("__init__.py"),
            "def unpack(data):\n    return data\n",
        )
        .unwrap();
        std::fs::write(
            project.path().join("frames.py"),
            "def parse(data):\n    return data\n",
        )
        .unwrap();
        let (candidates, _, _) = super::scan_python(project.path()).unwrap();
        let symbols: Vec<&str> = candidates
            .iter()
            .map(|candidate| candidate.symbol.as_str())
            .collect();
        assert_eq!(symbols, ["parse"]);
    }

    #[test]
    fn python_finds_top_level_defs() {
        let out = python_candidates(
            "def parse_packet(data, offset=0):\n\
             \x20   if not data:\n\
             \x20       return None\n\
             \x20   return data[offset:]\n\
             def helper():\n\
             \x20   return 1\n",
        );
        // The parameter-bearing parser is a candidate; the zero-arg helper
        // has no untrusted input to feed.
        assert_eq!(out.len(), 1, "unexpected candidates: {out:?}");
        assert_eq!(out[0].symbol, "parse_packet");
        assert_eq!(out[0].language, TargetLanguage::Python);
        assert_eq!(out[0].kind, TargetKind::Parser);
        assert_eq!(out[0].location.line, 1);
    }

    #[test]
    fn python_tolerates_decorators_and_async_defs() {
        let out = python_candidates(
            "@functools.lru_cache(maxsize=None)\n\
             def decode_frame(buf):\n\
             \x20   return buf\n\
             async def fetch_payload(url, timeout=10):\n\
             \x20   return url\n",
        );
        let symbols: Vec<&str> = out.iter().map(|c| c.symbol.as_str()).collect();
        assert!(
            symbols.contains(&"decode_frame"),
            "decorated def must count; got {symbols:?}"
        );
        assert!(
            symbols.contains(&"fetch_payload"),
            "async def must count; got {symbols:?}"
        );
    }

    #[test]
    fn python_class_methods_exclude_self_and_cls_from_params() {
        let out = python_candidates(
            "class Decoder:\n\
             \x20   def decode_frame(self, buf):\n\
             \x20       return buf\n\
             \x20   def name(self):\n\
             \x20       return self._name\n\
             \x20   @classmethod\n\
             \x20   def load(cls, raw, strict=False):\n\
             \x20       return raw\n\
             \x20   @staticmethod\n\
             \x20   def from_bytes(payload):\n\
             \x20       return payload\n",
        );
        let symbols: Vec<&str> = out.iter().map(|c| c.symbol.as_str()).collect();
        // `name(self)` has no input parameter once self is excluded.
        assert!(
            !symbols.contains(&"Decoder.name"),
            "self-only method must not be a candidate; got {symbols:?}"
        );
        for symbol in ["Decoder.decode_frame", "Decoder.load", "Decoder.from_bytes"] {
            assert!(
                symbols.contains(&symbol),
                "{symbol} must be a candidate; got {symbols:?}"
            );
        }
        let from_bytes = out
            .iter()
            .find(|c| c.symbol == "Decoder.from_bytes")
            .unwrap();
        assert_eq!(from_bytes.kind, TargetKind::Parser);
    }

    #[test]
    fn python_skips_underscore_test_and_dunder_defs() {
        let out = python_candidates(
            "def _helper(data):\n\
             \x20   return data\n\
             def __repr__(self):\n\
             \x20   return \"x\"\n\
             def test_parse(data):\n\
             \x20   return data\n\
             def parse_real(data):\n\
             \x20   return data\n",
        );
        assert_eq!(out.len(), 1, "unexpected candidates: {out:?}");
        assert_eq!(out[0].symbol, "parse_real");
    }

    #[test]
    fn python_nested_defs_are_not_candidates() {
        let out = python_candidates(
            "def outer(data):\n\
             \x20   def inner(chunk):\n\
             \x20       return chunk\n\
             \x20   return inner(data)\n",
        );
        // A closure nested inside another def is not importable from a
        // harness, so only the outer function is a candidate.
        assert_eq!(out.len(), 1, "unexpected candidates: {out:?}");
        assert_eq!(out[0].symbol, "outer");
    }

    #[test]
    fn python_complexity_stops_at_the_indented_block_end() {
        let out = python_candidates(
            "def branchy(data):\n\
             \x20   if data:\n\
             \x20       for b in data:\n\
             \x20           if b > 0 and b < 10:\n\
             \x20               return True\n\
             \x20   return False\n\
             def other(x):\n\
             \x20   if x:\n\
             \x20       return 1\n\
             \x20   return 0\n",
        );
        let branchy = out.iter().find(|c| c.symbol == "branchy").unwrap();
        let other = out.iter().find(|c| c.symbol == "other").unwrap();
        // 1 + if + for + if + and; the dedented `def other` ends the block,
        // so its `if x` must not leak into branchy's score.
        assert_eq!(branchy.complexity, 5);
        assert_eq!(other.complexity, 2);
    }

    #[tokio::test]
    async fn same_named_functions_in_different_files_get_distinct_stable_ids() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(
            dir.path().join("src/a.c"),
            "int parse_opts(const char *s) { return s[0]; }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("src/b.c"),
            "int parse_opts(const char *s) { return s[1]; }\n",
        )
        .unwrap();

        let inventory = super::discover(dir.path(), TargetLanguage::C)
            .await
            .unwrap();
        let parse_opts: Vec<&TargetCandidate> = inventory
            .candidates
            .iter()
            .filter(|c| c.symbol == "parse_opts")
            .collect();
        assert_eq!(
            parse_opts.len(),
            2,
            "each file's definition is its own candidate"
        );
        assert_ne!(
            parse_opts[0].id, parse_opts[1].id,
            "persistence identity is file-scoped"
        );

        // A rescan derives the same id for the same (file, symbol), so
        // storage can re-home onto the already-persisted row.
        let rescan = super::discover(dir.path(), TargetLanguage::C)
            .await
            .unwrap();
        let mut ids: Vec<_> = parse_opts.iter().map(|c| c.id).collect();
        let mut rescan_ids: Vec<_> = rescan
            .candidates
            .iter()
            .filter(|c| c.symbol == "parse_opts")
            .map(|c| c.id)
            .collect();
        ids.sort();
        rescan_ids.sort();
        assert_eq!(ids, rescan_ids, "ids are deterministic across scans");
    }

    #[tokio::test]
    async fn a_project_checked_out_under_a_test_or_vendor_directory_is_still_scanned() {
        let parent = tempfile::tempdir().unwrap();
        let cases: [(TargetLanguage, &str, &str); 4] = [
            (
                TargetLanguage::Go,
                "parser.go",
                "package p

func Parse(data []byte) int { return 0 }
",
            ),
            (
                TargetLanguage::Python,
                "parser.py",
                "def parse(data):\n    return data\n",
            ),
            (
                TargetLanguage::Java,
                "Frames.java",
                "public class Frames {\n    public static int parse(byte[] data) { return 0; }\n}\n",
            ),
            (
                TargetLanguage::JavaScript,
                "parser.js",
                "function parse(data) { return data; }\nmodule.exports = { parse };\n",
            ),
        ];
        for outer in ["vendor", "test", "tests", "node_modules", "__tests__"] {
            for (lang, file, src) in cases {
                let project = parent.path().join(outer).join(lang.as_str());
                std::fs::create_dir_all(&project).unwrap();
                std::fs::write(project.join(file), src).unwrap();
                let inventory = super::discover(&project, lang).await.unwrap();
                assert!(
                    !inventory.candidates.is_empty(),
                    "{} project under `{outer}` yielded no candidates",
                    lang.as_str()
                );
            }
        }
        // The filters still apply below the project root.
        let project = parent.path().join("proj");
        std::fs::create_dir_all(project.join("vendor")).unwrap();
        std::fs::write(
            project.join("vendor/dep.py"),
            "def parse(data):\n    return data\n",
        )
        .unwrap();
        let inventory = super::discover(&project, TargetLanguage::Python)
            .await
            .unwrap();
        assert!(inventory.candidates.is_empty());
    }

    #[test]
    fn python_multi_line_signature_does_not_close_its_scope_or_zero_its_complexity() {
        let src = "def outer(\n    data,\n    limit=0,\n):\n    def helper(x):\n        return x\n    if data:\n        for b in data:\n            pass\n    return helper(data)\n\n\nclass Codec:\n    def decode(\n        self,\n        data,\n    ):\n        def inner(y):\n            return y\n        if data:\n            return inner(data)\n";
        let found = python_candidates(src);
        let symbols: Vec<&str> = found.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(symbols, ["outer", "Codec.decode"]);
        assert_eq!(found[0].complexity, 3, "if and for in the body");
        assert_eq!(found[1].complexity, 2, "the if in the body");
    }

    #[test]
    fn complexity_is_capped_at_the_scale_the_fit_score_assumes() {
        let branches = "    if a:\n        pass\n".repeat(150);
        let py = python_candidates(&format!("def parse(a):\n{branches}"));
        assert_eq!(py[0].complexity, 100);
        let ifs = "    if a { }\n".repeat(150);
        let mut rs = Vec::new();
        super::extract_rust_functions(
            &format!("pub fn parse(a: &[u8]) {{\n{ifs}}}\n"),
            Path::new("lib.rs"),
            &mut rs,
        );
        assert_eq!(rs[0].complexity, 100);
    }

    #[test]
    fn rust_methods_with_a_self_receiver_are_not_candidates() {
        let src = "impl Reader {\n\
                   \x20   pub fn len(&self) -> usize { 0 }\n\
                   \x20   pub fn feed(&mut self, data: &[u8]) {}\n\
                   \x20   pub fn take(self, data: &[u8]) {}\n\
                   \x20   pub fn take_mut(mut self, data: &[u8]) {}\n\
                   \x20   pub fn boxed(self: Box<Self>, data: &[u8]) {}\n\
                   \x20   pub fn scoped(&'a self, data: &[u8]) {}\n\
                   \x20   pub fn selfish(selfie: &[u8]) {}\n\
                   }\n\
                   pub fn parse(data: &[u8]) {}\n";
        let mut out = Vec::new();
        super::extract_rust_functions(src, Path::new("lib.rs"), &mut out);
        let symbols: Vec<&str> = out.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(symbols, ["selfish", "parse"]);
    }

    #[test]
    fn java_a_later_top_level_type_does_not_lend_its_methods_to_the_file_class() {
        let src = "public class Frames {\n\
                   \x20   public static int parse(byte[] data) { return 0; }\n\
                   }\n\
                   \n\
                   enum Mode {\n\
                   \x20   A;\n\
                   \x20   public static Mode of(String text) { return A; }\n\
                   }\n\
                   interface Sink {\n\
                   \x20   public static int drain(byte[] data) { return 0; }\n\
                   }\n\
                   record Pair(int a) {\n\
                   \x20   public static Pair make(byte[] data) { return null; }\n\
                   }\n";
        let found = java_candidates("Frames.java", src);
        let symbols: Vec<&str> = found.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(symbols, ["Frames.parse"]);
    }

    #[test]
    fn declared_names_ignore_comments_strings_and_macro_bodies() {
        let header = "/* see parse_frame() */\n\
                      // also decode_frame()\n\
                      #define WRAP(x) \\\n    inner_call(x)\n\
                      static const char *msg = \"call log_it() first\";\n\
                      int parse_real(const uint8_t *data, size_t len);\n\
                      API(exported_one) (int a);\n";
        let names = super::called_or_declared_names(header);
        assert!(names.contains(&"parse_real".to_owned()), "{names:?}");
        assert!(names.contains(&"exported_one".to_owned()), "{names:?}");
        for noise in [
            "parse_frame",
            "decode_frame",
            "log_it",
            "inner_call",
            "WRAP",
        ] {
            assert!(!names.contains(&noise.to_owned()), "{noise} in {names:?}");
        }
    }

    #[test]
    fn input_surface_matches_whole_tokens() {
        use super::infer_input_surface;
        assert_eq!(
            infer_input_surface("(const uint8_t *data, size_t len, PROFILE_INFO *p)"),
            InputSurface::Bytes
        );
        assert_eq!(
            infer_input_surface("(const uint8_t *data, size_t len, int FILENAME)"),
            InputSurface::Bytes
        );
        assert_eq!(infer_input_surface("(FILE *fp)"), InputSurface::File);
        assert_eq!(
            infer_input_surface("(const char *stdin_name)"),
            InputSurface::Bytes
        );
        assert_eq!(infer_input_surface("(int stdin)"), InputSurface::Stdin);
    }

    #[test]
    fn a_length_parameter_is_an_integer_type_not_a_name_containing_int() {
        use super::has_buffer_and_length;
        assert!(has_buffer_and_length("(const uint8_t *d, size_t n)"));
        assert!(has_buffer_and_length("(const char *d, uint32_t n)"));
        assert!(has_buffer_and_length("(const char *d, unsigned long n)"));
        assert!(!has_buffer_and_length("(const char *d, point_t p)"));
        assert!(!has_buffer_and_length("(const char *d, printer_t *p)"));
        assert!(!has_buffer_and_length("(const char *d, Config printer)"));
    }

    #[tokio::test]
    async fn cpp_scan_reads_dot_h_headers_for_the_public_entry_bonus() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(root.join("include")).unwrap();
        std::fs::create_dir_all(root.join("src/deep/er")).unwrap();
        std::fs::write(
            root.join("include/frames.h"),
            "int next_frame(const unsigned char *data, unsigned long len);\n",
        )
        .unwrap();
        std::fs::write(
            root.join("src/deep/er/frames.cc"),
            "int next_frame(const unsigned char *data, unsigned long len) { return len && data[0]; }\n\
             int next_internal(const unsigned char *data, unsigned long len) { return len && data[0]; }\n",
        )
        .unwrap();
        let inventory = super::discover(&root, TargetLanguage::Cpp).await.unwrap();
        let kind = |symbol: &str| {
            inventory
                .candidates
                .iter()
                .find(|c| c.symbol == symbol)
                .unwrap_or_else(|| panic!("{symbol} not found"))
                .kind
        };
        assert_eq!(kind("next_frame"), TargetKind::ApiEntry);
        assert_ne!(kind("next_internal"), TargetKind::ApiEntry);
        assert!(
            inventory
                .candidates
                .iter()
                .all(|c| !c.location.file.ends_with("frames.h")),
            "headers feed the index only"
        );
    }
    fn write_files(root: &Path, files: &[(&str, &str)]) {
        for (name, text) in files {
            let path = root.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
    }

    #[test]
    fn rust_scanner_skips_vendored_trees() {
        let dir = tempfile::tempdir().unwrap();
        write_files(
            dir.path(),
            &[
                (
                    "src/lib.rs",
                    "pub fn parse(data: &[u8]) -> usize { data.len() }\n",
                ),
                (
                    "vendor/dep/src/lib.rs",
                    "pub fn dep_parse(data: &[u8]) -> usize { data.len() }\n",
                ),
            ],
        );
        let (inventory, _) = super::discover_blocking(dir.path(), TargetLanguage::Rust).unwrap();
        let symbols: Vec<&str> = inventory
            .candidates
            .iter()
            .map(|c| c.symbol.as_str())
            .collect();
        assert_eq!(symbols, ["parse"]);
    }

    #[test]
    fn shipped_harnesses_under_test_directories_are_found_but_tests_are_not_targets() {
        let dir = tempfile::tempdir().unwrap();
        write_files(
            dir.path(),
            &[
                (
                    "src/test/java/ExampleFuzzer.java",
                    "public class ExampleFuzzer {\n\
                     \x20 public static void fuzzerTestOneInput(FuzzedDataProvider data) {\n  }\n\
                     \x20 public static int helper(byte[] data) {\n    return 1;\n  }\n}\n",
                ),
                (
                    "src/test/java/FramesTest.java",
                    "public class FramesTest {\n    public static int parse(byte[] d) { return 0; }\n}\n",
                ),
                (
                    "test/fuzz.js",
                    "const { FuzzedDataProvider } = require('@jazzer.js/core');\n\
                     module.exports.fuzz = function (data) {};\n",
                ),
                (
                    "test/frames.js",
                    "function parse(data) { return data; }\nmodule.exports = { parse };\n",
                ),
            ],
        );
        let found = |lang| -> Vec<(String, String)> {
            let (inventory, _) = super::discover_blocking(dir.path(), lang).unwrap();
            inventory
                .candidates
                .iter()
                .map(|c| (c.relative_file(), c.symbol.clone()))
                .collect()
        };
        assert_eq!(
            found(TargetLanguage::Java),
            [(
                "src/test/java/ExampleFuzzer.java".to_owned(),
                "ExampleFuzzer.fuzzerTestOneInput".to_owned()
            )]
        );
        assert_eq!(
            found(TargetLanguage::JavaScript),
            [("test/fuzz.js".to_owned(), "fuzz".to_owned())]
        );
    }

    #[test]
    fn javascript_function_keyword_needs_a_word_boundary() {
        for line in [
            "functional(data) {",
            "function_name(data);",
            "const parsed = functionFor(data);",
        ] {
            assert!(super::javascript_declaration(line).is_none(), "{line}");
        }
        assert_eq!(
            super::javascript_declaration("function parse(data) {")
                .unwrap()
                .name,
            "parse"
        );
    }

    #[test]
    fn java_method_with_a_qualified_return_type_is_a_candidate() {
        let found = java_candidates(
            "Frames.java",
            "public class Frames {\n\
             \x20   public static java.util.List<String> parse(byte[] d) { return null; }\n}\n",
        );
        let symbols: Vec<&str> = found.iter().map(|c| c.symbol.as_str()).collect();
        assert_eq!(symbols, ["Frames.parse"]);
    }

    #[test]
    fn main_language_ignores_vendored_trees() {
        let dir = tempfile::tempdir().unwrap();
        write_files(
            dir.path(),
            &[
                ("a.rs", ""),
                ("vendor/x/1.c", ""),
                ("vendor/x/2.c", ""),
                ("third_party/bazel/VENDOR.bazel", ""),
                ("third_party/bazel/dep/1.c", ""),
                ("third_party/bazel/dep/2.c", ""),
            ],
        );
        assert_eq!(
            crate::main_language::main_language(dir.path()),
            Some(TargetLanguage::Rust)
        );
    }
}
