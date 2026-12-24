//! On-disk harness state inside a target workspace.
//!
//! The workspace holds the harness revision currently staged for a target: its
//! source, its id marker, its compiled binary, and the dictionary and seeds
//! derived from it. Reading and writing that state is separated here so the
//! marker-versus-source resolution rules live in one place.

use std::path::{Path, PathBuf};

use hf_core::error::ClassifiedError;
use uuid::Uuid;

use super::crash_inputs::is_regular_file;
use super::workspace_file::{open_workspace_file, replace_workspace_file};

/// Reduce an untrusted `target` to the single directory component that names
/// its workspace.
///
/// The target string is foreign data at the service boundary (`--target`, the
/// REST wire, the desktop IPC), and the documented `file.c::symbol` syntax plus
/// C++ qualified names routinely carry `/`, `:`, `<`, and `>`. Returning a
/// multi-component path from those would nest one target's workspace inside
/// another's (target `a/corpus` landing in target `a`'s corpus directory) and
/// would produce NTFS-illegal names on a Windows host, so the result is always
/// one portable component. Shares [`target_artifact_stem`] with
/// [`harness_binary_name`] so a workspace and the binary inside it are named by
/// the same rule: plain identifiers -- everything the scanners emit -- are kept
/// verbatim, and anything else is folded to `[A-Za-z0-9_-]` plus a hash of the
/// original that keeps distinct targets apart.
pub(super) fn sanitize_target(target: &str) -> PathBuf {
    PathBuf::from(target_artifact_stem(target))
}

/// Stable single-component stem for target-derived artifact filenames.
///
/// Injective up to the appended hash: the hash is added whenever the stem is
/// not the target verbatim, *including* when it is truncated, so two targets
/// sharing the retained prefix never collapse onto one name.
fn target_artifact_stem(target: &str) -> String {
    use sha2::{Digest, Sha256};

    /// Retained prefix length; the hash disambiguates anything cut here.
    const MAX_STEM_CHARS: usize = 64;

    // Every mapped character is ASCII, so the byte truncation below always
    // lands on a character boundary.
    let mut safe: String = target
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .collect();
    let changed = safe != target || safe.is_empty() || safe.len() > MAX_STEM_CHARS;
    if safe.is_empty() {
        safe.push_str("default");
    }
    safe.truncate(MAX_STEM_CHARS);
    if changed {
        let digest = format!("{:x}", Sha256::digest(target.as_bytes()));
        safe.push('-');
        safe.push_str(&digest[..8]);
    }
    safe
}

pub(super) fn harness_binary_name(target: &str) -> String {
    format!("fuzz_{}", target_artifact_stem(target))
}

/// The AFL++ `CmpLog` companion binary name for a target: the main binary's
/// name plus the adapter's companion suffix (the single home for the suffix
/// is `hf_engine::afl::CMPLOG_BINARY_SUFFIX`). Built beside the main binary in
/// the target workspace by a `--cmplog` harness build.
pub(super) fn harness_cmplog_binary_name(target: &str) -> String {
    format!(
        "{}{}",
        harness_binary_name(target),
        hf_engine::afl::CMPLOG_BINARY_SUFFIX
    )
}

// ---------------------------------------------------------------------------
// Seed generation
// ---------------------------------------------------------------------------

/// Whether a corpus entry name belongs to the reserved generated-seed
/// namespace: the `seed_` (heuristic), `llmseed_` (provider), and `regen_`
/// (survival-driven regeneration) prefixes oxfuzz's seed writers use.
///
/// A filesystem listing cannot carry a durable source tag -- every re-list
/// re-tags entries -- so the name is the marker. Only generated seeds are
/// eligible for survival-driven regeneration; every other entry is an input
/// a fuzzer or a human earned.
#[must_use]
pub fn is_generated_seed_name(name: &str) -> bool {
    name.starts_with("seed_") || name.starts_with("llmseed_") || name.starts_with("regen_")
}

/// Map each content digest in `corpus_dir` to the file that holds it, first
/// removing generated seeds that duplicate another input.
///
/// Earlier seeding wrote a model-proposed seed even when its bytes were
/// already in the corpus, leaving two files with one digest and a target whose
/// inventory could no longer be recorded. Only a generated seed
/// ([`is_generated_seed_name`]) is ever removed, and only when another file
/// keeps the same bytes, so no input is lost.
pub(super) fn retire_duplicate_generated_seeds(
    corpus_dir: &Path,
) -> Result<std::collections::HashMap<String, String>, ClassifiedError> {
    let mut held = std::collections::HashMap::new();
    if !corpus_dir.is_dir() {
        return Ok(held);
    }
    let mut entries: Vec<(String, String, PathBuf)> = hf_corpus::list(corpus_dir)?
        .entries
        .into_iter()
        .filter_map(|entry| {
            let name = entry.path.file_name()?.to_str()?.to_owned();
            Some((entry.sha256, name, entry.path))
        })
        .collect();
    // Keep an earned or hand-placed input over a generated one, then the
    // oldest heuristic seed over a model-proposed one.
    entries
        .sort_by_key(|(_, name, _)| (is_generated_seed_name(name), name.starts_with("llmseed_")));
    for (sha, name, path) in entries {
        match held.entry(sha) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(name);
            }
            std::collections::hash_map::Entry::Occupied(_) if is_generated_seed_name(&name) => {
                std::fs::remove_file(&path).map_err(|error| {
                    ClassifiedError::Internal(format!(
                        "remove duplicate generated seed {}: {error}",
                        path.display()
                    ))
                })?;
            }
            // Two non-generated files with one digest are not this function's
            // to resolve; the recording step reports them.
            std::collections::hash_map::Entry::Occupied(_) => {}
        }
    }
    Ok(held)
}

/// Generate target-aware seed inputs for a corpus.
///
/// A format is chosen only when the target's name states it. "parse" alone
/// does not: it names most fuzz targets, and text seeds for a binary parser
/// are misread by its length fields. Unnamed formats get format-neutral seeds.
#[must_use]
pub fn generate_target_seeds(target: &str) -> Vec<(Vec<u8>, String)> {
    let lower = target.to_ascii_lowercase();
    if lower.contains("json") {
        vec![
            (b"{}".to_vec(), "seed_empty_obj".to_owned()),
            (b"[]".to_vec(), "seed_empty_arr".to_owned()),
            (b"[1,2,3]".to_vec(), "seed_array".to_owned()),
            (b"\"hello\"".to_vec(), "seed_string".to_owned()),
            (b"true".to_vec(), "seed_bool".to_owned()),
            (b"null".to_vec(), "seed_null".to_owned()),
            (b"42".to_vec(), "seed_number".to_owned()),
            (b"{\"key\":\"value\"}".to_vec(), "seed_object".to_owned()),
            (b"{\"nested\":{\"a\":1}}".to_vec(), "seed_nested".to_owned()),
            (b"\"".to_vec(), "seed_truncated_string".to_owned()),
            (b"[".to_vec(), "seed_truncated_array".to_owned()),
            (b"{".to_vec(), "seed_truncated_object".to_owned()),
        ]
    } else if lower.contains("xml") {
        vec![
            (b"<root/>".to_vec(), "seed_empty_xml".to_owned()),
            (b"<root>text</root>".to_vec(), "seed_simple_xml".to_owned()),
            (b"<a><b/></a>".to_vec(), "seed_nested_xml".to_owned()),
        ]
    } else if lower.contains("csv") {
        vec![
            (b"a,b,c\n1,2,3\n".to_vec(), "seed_simple_csv".to_owned()),
            (
                b"\"quoted\",\"fields\"\n".to_vec(),
                "seed_quoted_csv".to_owned(),
            ),
        ]
    } else {
        vec![
            (b"\x00".to_vec(), "seed_null_byte".to_owned()),
            (b"\xff".to_vec(), "seed_high_byte".to_owned()),
            (b"AAAA".to_vec(), "seed_repeated".to_owned()),
            ("".as_bytes().to_vec(), "seed_empty".to_owned()),
            (b"test".to_vec(), "seed_ascii".to_owned()),
        ]
    }
}

/// Build a fuzzing dictionary from the C/C++ sources in `workspace`, writing it
/// to `<workspace>/<dict_name>` and returning that path.
///
/// The literals a target compares against (magic bytes, format keywords) are
/// among the cheapest ways to get a fuzzer past shallow `memcmp`/keyword gates,
/// so seeding the engine dictionary with them measurably deepens coverage.
/// The operator's own tokens (stored by `set_user_dictionary`) come first, so
/// an engine that caps its dictionary keeps them, and are enough on their own
/// to produce a dictionary.
/// Returns `None` when no usable tokens were found (so the caller adds no
/// dictionary flag) or the file cannot be written.
pub(super) fn build_workspace_dictionary(workspace: &Path, dict_name: &str) -> Option<PathBuf> {
    let mut tokens: Vec<Vec<u8>> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for token in user_dictionary_tokens(workspace) {
        if seen.insert(token.clone()) {
            tokens.push(token);
        }
    }
    let mut remaining = MAX_DICTIONARY_SOURCE_BYTES;
    for path in dictionary_source_paths(workspace) {
        if remaining == 0 {
            break;
        }
        if let Ok((src, bytes_read)) = read_dictionary_source(workspace, &path, remaining) {
            remaining -= bytes_read;
            for token in hf_engine::dict::extract_tokens(&src) {
                if seen.insert(token.clone()) {
                    tokens.push(token);
                }
            }
        }
    }
    if tokens.is_empty() {
        return None;
    }
    // A dictionary is optional; a failed confined write only disables its run flag.
    replace_workspace_file(
        workspace,
        Path::new(dict_name),
        std::io::Cursor::new(hf_engine::dict::render_dict(&tokens)),
        None,
    )
    .ok()
}

/// The operator-supplied dictionary of a target workspace.
pub(super) const USER_DICTIONARY_FILE: &str = "user.dict";

/// Bytes read from a stored user dictionary: the token and length limits of
/// `parse_user_dict` keep a valid one far below this.
const MAX_USER_DICTIONARY_BYTES: usize = 4 * 1024 * 1024;

/// The stored user dictionary text, or `None` when none is set.
pub(super) fn read_user_dictionary(workspace: &Path) -> Option<String> {
    let (text, _) = read_dictionary_source(
        workspace,
        Path::new(USER_DICTIONARY_FILE),
        MAX_USER_DICTIONARY_BYTES,
    )
    .ok()?;
    (!text.trim().is_empty()).then_some(text)
}

/// Tokens of the stored user dictionary. The workspace is writable by the
/// sandbox, so the file is re-validated here: one that no longer parses is
/// reported and left out rather than handed to the engine.
fn user_dictionary_tokens(workspace: &Path) -> Vec<Vec<u8>> {
    let Some(text) = read_user_dictionary(workspace) else {
        return Vec::new();
    };
    match hf_engine::dict::parse_user_dict(&text) {
        Ok(tokens) => tokens,
        Err(error) => {
            tracing::warn!(%error, "stored user dictionary no longer parses; not using it");
            Vec::new()
        }
    }
}

/// Aggregate safety ceiling for optional dictionary source inspection.
const MAX_DICTIONARY_SOURCE_BYTES: usize = 8 * 1024 * 1024;

fn dictionary_source_paths(workspace: &Path) -> Vec<PathBuf> {
    // Staging preserves each source's project-relative path (`stage_file`
    // recreates `src/foo.c` under the workspace), so dictionary inspection
    // must walk the staged tree rather than the workspace root: a flat
    // `read_dir` never sees the common `src/`-below-root layout and the
    // engine dictionary silently never exists.
    let mut paths = Vec::new();
    let mut inspected = 0usize;
    walk_dictionary_sources(
        workspace,
        Path::new(""),
        workspace,
        &mut paths,
        &mut inspected,
    );
    paths.sort();
    paths
}

/// Bounded recursive descent mirroring `stage_tree`: same skipped directory
/// names, same symlink refusal, same file cap, sorted for determinism.
fn walk_dictionary_sources(
    root: &Path,
    relative: &Path,
    directory: &Path,
    paths: &mut Vec<PathBuf>,
    inspected: &mut usize,
) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        // Dictionary enrichment is optional when the workspace cannot be listed.
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        if *inspected >= MAX_STAGED_FILES {
            tracing::warn!(
                "stopped dictionary inspection {} at the {MAX_STAGED_FILES} file limit",
                root.display()
            );
            return;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        let name = entry.file_name();
        let child_relative = relative.join(&name);
        if kind.is_dir() {
            if STAGING_SKIP_DIRS
                .iter()
                .any(|skipped| std::ffi::OsStr::new(skipped) == name)
            {
                continue;
            }
            walk_dictionary_sources(root, &child_relative, &entry.path(), paths, inspected);
        } else if kind.is_file() {
            *inspected += 1;
            let is_source = matches!(
                Path::new(&name).extension().and_then(|e| e.to_str()),
                Some("c" | "cc" | "cpp" | "cxx" | "h" | "hpp" | "hh")
            ) && Path::new(&name).file_stem()
                != Some(std::ffi::OsStr::new("harness"));
            if is_source {
                paths.push(child_relative);
            }
        }
    }
}

fn read_dictionary_source(
    workspace: &Path,
    relative: &Path,
    max_bytes: usize,
) -> std::io::Result<(String, usize)> {
    let file = open_workspace_file(workspace, relative)?;
    read_dictionary_source_bytes(file, max_bytes)
}

fn read_dictionary_source_bytes(
    reader: impl std::io::Read,
    max_bytes: usize,
) -> std::io::Result<(String, usize)> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    if reader
        .take(max_bytes as u64)
        .read_to_end(&mut bytes)
        .is_err()
    {
        // A partial read cannot supply optional tokens, but its bytes still
        // count against the aggregate source limit.
        return Ok((String::new(), bytes.len()));
    }
    let bytes_read = bytes.len();
    let valid_len = match std::str::from_utf8(&bytes) {
        Ok(_) => bytes.len(),
        Err(error) if error.error_len().is_none() => error.valid_up_to(),
        // Invalid source contributes no tokens, but still consumes the read budget.
        Err(_) => return Ok((String::new(), bytes_read)),
    };
    bytes.truncate(valid_len);
    String::from_utf8(bytes)
        .map(|source| (source, bytes_read))
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// Read the current harness source from a target workspace, trying the known
/// per-language harness filenames. Returns `None` when none exists yet.
pub(super) fn read_current_harness_source(workspace: &Path) -> Option<String> {
    let canonical = workspace.join("harness.source");
    if is_regular_file(&canonical) {
        if let Ok(src) = std::fs::read_to_string(canonical) {
            if !src.trim().is_empty() {
                return Some(src);
            }
        }
    }
    for name in [
        "harness.c",
        "harness.cc",
        "harness.cpp",
        "harness.cxx",
        "harness.rs",
        "harness.go",
    ] {
        let path = workspace.join(name);
        if is_regular_file(&path) {
            if let Ok(src) = std::fs::read_to_string(path) {
                if !src.trim().is_empty() {
                    return Some(src);
                }
            }
        }
    }
    None
}

/// Entry-symbol markers that bound a harness excerpt: the C/C++ entry point
/// every libFuzzer/AFL++/honggfuzz harness defines, the cargo-fuzz macro a
/// Rust harness uses, and the AFL++ persistent-mode loop.
const HARNESS_ENTRY_MARKERS: [&str; 3] = ["LLVMFuzzerTestOneInput", "fuzz_target!", "__AFL_LOOP"];

/// Harness lines a seed prompt carries. The entry function is the part a
/// seed must survive; the bound keeps a whole oversized harness out of the
/// prompt (Engineering Protocol 2.4).
const MAX_HARNESS_ENTRY_EXCERPT_LINES: usize = 80;

/// The staged harness source bounded to its entry function: the lines from
/// the first one naming an entry symbol through
/// [`MAX_HARNESS_ENTRY_EXCERPT_LINES`] more. Falls back to the first bounded
/// lines when no marker is found, so a harness whose entry point is named
/// differently still contributes its head. `None` when no staged source
/// exists yet.
pub(super) fn harness_entry_excerpt(workspace: &Path) -> Option<String> {
    let source = read_current_harness_source(workspace)?;
    let lines: Vec<&str> = source.lines().collect();
    let start = lines
        .iter()
        .position(|line| {
            HARNESS_ENTRY_MARKERS
                .iter()
                .any(|marker| line.contains(marker))
        })
        .unwrap_or(0);
    let end = (start + MAX_HARNESS_ENTRY_EXCERPT_LINES).min(lines.len());
    let excerpt = lines[start..end].join("\n");
    (!excerpt.trim().is_empty()).then_some(excerpt)
}

/// Read the persisted id of the harness revision that produced the active
/// binary. Older workspaces predate this marker and are resolved by source.
pub(super) fn read_current_harness_id(workspace: &Path) -> Option<Uuid> {
    let path = workspace.join("harness.active");
    is_regular_file(&path)
        .then(|| std::fs::read_to_string(path).ok())
        .flatten()
        .and_then(|value| Uuid::parse_str(value.trim()).ok())
}

/// Commit the source corresponding to the active harness binary.
///
/// Compiler input files are attempt-local: a failed compile may overwrite one,
/// while the previously built binary remains active. Keeping a separate
/// canonical source and replacing it only after a successful sandbox build
/// prevents run revision hashes and rollback decisions from describing source
/// that the active binary does not contain.
pub(super) fn write_current_harness_source(
    workspace: &Path,
    source: &str,
) -> Result<(), ClassifiedError> {
    std::fs::create_dir_all(workspace)
        .map_err(|e| ClassifiedError::Internal(format!("mkdir harness workspace: {e}")))?;
    let destination = workspace.join("harness.source");
    let temporary = workspace.join(format!("harness.source.{}.tmp", Uuid::new_v4()));
    std::fs::write(&temporary, source)
        .map_err(|e| ClassifiedError::Internal(format!("stage harness source: {e}")))?;
    if let Err(first) = std::fs::rename(&temporary, &destination) {
        // Windows does not replace an existing destination with `rename`; the
        // retry keeps the same behavior there. POSIX takes the atomic path above.
        if destination.exists() {
            std::fs::remove_file(&destination).map_err(|e| {
                let _ = std::fs::remove_file(&temporary);
                ClassifiedError::Internal(format!(
                    "replace harness source after rename failed ({first}): {e}"
                ))
            })?;
            std::fs::rename(&temporary, &destination).map_err(|e| {
                let _ = std::fs::remove_file(&temporary);
                ClassifiedError::Internal(format!("commit harness source: {e}"))
            })?;
        } else {
            let _ = std::fs::remove_file(&temporary);
            return Err(ClassifiedError::Internal(format!(
                "commit harness source: {first}"
            )));
        }
    }
    Ok(())
}

/// Put the source of `harness`, a recorded revision of the workspace's
/// target, back in the harness file a C or C++ build compiles, when the file
/// holds anything else.
///
/// Every compile attempt writes its source to that file before it compiles,
/// and every build in the sandbox can write it. An attempt that failed
/// leaves its draft there while the build before it stays active, and a
/// later build that compiled the file as it found it (source coverage, the
/// concolic build) built and ran that draft on an approval, or a promotion,
/// of another source. The stored record is the source the caller means: the
/// last one that compiled and became active, or the one a person promoted.
/// The file is replaced, never written through a link a build may have left.
/// A language whose builds compile no such file has nothing to restore.
///
/// The caller holds the target's revision lease, so no compile is writing
/// the file.
///
/// # Errors
/// Returns the I/O error of a replacement that failed; the caller does not
/// build.
pub(super) fn restore_harness_file(
    workspace: &Path,
    harness: &hf_core::harness::Harness,
) -> std::io::Result<()> {
    use hf_core::target::TargetLanguage;
    if !matches!(harness.language, TargetLanguage::C | TargetLanguage::Cpp) {
        return Ok(());
    }
    let name = harness.language.harness_filename();
    let file = workspace.join(name);
    if is_regular_file(&file)
        && std::fs::read_to_string(&file).is_ok_and(|source| source == harness.source)
    {
        return Ok(());
    }
    tracing::info!(
        file = %file.display(),
        "the harness file was not the recorded revision's source; restored before the build"
    );
    replace_workspace_file(
        workspace,
        Path::new(name),
        std::io::Cursor::new(harness.source.as_bytes()),
        None,
    )
    .map(|_| ())
}

/// Link the active binary/source pair to its persisted qualification record.
pub(super) fn write_current_harness_id(workspace: &Path, id: Uuid) -> Result<(), ClassifiedError> {
    replace_workspace_file(
        workspace,
        Path::new("harness.active"),
        std::io::Cursor::new(id.to_string()),
        None,
    )
    .map(|_| ())
    .map_err(|e| ClassifiedError::Internal(format!("write active harness id: {e}")))
}

/// Atomically reactivate an already-verified historical executable.
pub(super) fn write_current_harness_binary(
    workspace: &Path,
    target: &str,
    source: &Path,
) -> Result<PathBuf, ClassifiedError> {
    if !is_regular_file(source) {
        return Err(ClassifiedError::Validation(format!(
            "historical harness binary is not a regular file: {}",
            source.display()
        )));
    }
    let destination = workspace.join(harness_binary_name(target));
    if std::fs::symlink_metadata(&destination).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(ClassifiedError::Validation(format!(
            "active harness destination is a symlink: {}",
            destination.display()
        )));
    }
    let temporary = workspace.join(format!("harness.restore.{}.tmp", Uuid::new_v4()));
    std::fs::copy(source, &temporary).map_err(|error| {
        ClassifiedError::Internal(format!(
            "stage historical harness binary {}: {error}",
            source.display()
        ))
    })?;
    if let Err(first) = std::fs::rename(&temporary, &destination) {
        if is_regular_file(&destination) {
            std::fs::remove_file(&destination).map_err(|error| {
                let _ = std::fs::remove_file(&temporary);
                ClassifiedError::Internal(format!(
                    "replace active harness after rename failed ({first}): {error}"
                ))
            })?;
            std::fs::rename(&temporary, &destination).map_err(|error| {
                let _ = std::fs::remove_file(&temporary);
                ClassifiedError::Internal(format!("commit historical harness binary: {error}"))
            })?;
        } else {
            let _ = std::fs::remove_file(&temporary);
            return Err(ClassifiedError::Internal(format!(
                "commit historical harness binary: {first}"
            )));
        }
    }
    Ok(destination)
}

/// Map a host path inside the workspace to its container path under `/work`
/// (the mount point), falling back to `/work/out/<filename>`.
///
/// The container is Linux, so the result is `/`-separated regardless of the
/// host separator; `rel.display()` would embed `\` on Windows and hand the
/// sandbox a malformed path.
pub(super) fn container_input_path(workspace: &Path, host_path: &Path) -> String {
    super::workspace::strip_workspace_prefix(workspace, host_path).map_or_else(
        || {
            format!(
                "/work/out/{}",
                host_path.file_name().unwrap_or_default().to_string_lossy()
            )
        },
        |rel| format!("/work/{}", hf_core::runtime::posix_relative(&rel)),
    )
}

/// Copy C/C++ source and header files from a project into the workspace
/// so the sandbox can compile the harness + target together.
///
/// For Rust projects it also stages the crate under test -- `Cargo.toml`,
/// `Cargo.lock`, and the `src/` tree -- so the cargo-fuzz project's path
/// dependency on the crate resolves inside the sandbox.
pub fn copy_project_sources(project: &Path, workspace: &Path) {
    let mut staged = Staged::default();
    stage_tree(
        project,
        project,
        workspace,
        &|path| {
            path.extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| STAGED_SOURCE_EXTENSIONS.contains(&extension))
        },
        &mut staged,
    );
    stage_rust_crate(project, workspace, &mut staged);
    stage_go_module(project, workspace, &mut staged);
    stage_python_modules(project, workspace, &mut staged);
    stage_java_sources(project, workspace, &mut staged);
    stage_javascript_project(project, workspace, &mut staged);
    prune_stale_staged(workspace, &staged);
}

/// Source and header extensions staged for a C/C++ build. Headers are only
/// copied (the compile links `.c`/`.cc`/`.cpp`/`.cxx` files), so every common
/// C++ header suffix is staged, including the `.hh` that discovery scans,
/// and so are the files sources include as text under other suffixes:
/// `.inc`, `.inl`, `.ipp`, `.tcc` and `.def`.
const STAGED_SOURCE_EXTENSIONS: [&str; 13] = [
    "c", "h", "cc", "cpp", "cxx", "hpp", "hh", "hxx", "inc", "inl", "ipp", "tcc", "def",
];

/// Header suffixes accepted from the configured build directory. Generated
/// sources are staged only when the compile database references them (see
/// [`stage_generated_build_inputs`]).
const GENERATED_HEADER_EXTENSIONS: [&str; 6] = ["h", "hh", "hpp", "hxx", "inc", "inl"];

/// Stage the configured build's generated inputs into a harness workspace.
///
/// Out-of-tree build systems write generated headers (and sometimes generated
/// sources) into the build directory, which project staging skips by name; the
/// compile database's own `-I` flags already point there as staged `/work`
/// paths, so the flags resolve as soon as the files exist at the same
/// project-relative layout. Headers are staged by suffix from the database's
/// directory; sources are staged only when a database entry references them,
/// because a build directory also holds the build system's probe sources
/// (`CMake`'s `CompilerId`, each with its own `main`) that must never enter the
/// single-link harness compile. Returns the number of staged files.
///
/// # Errors
/// Returns `ClassifiedError` when the database lies outside the project, is
/// unreadable or malformed, or a referenced generated source is not a regular
/// file. Every failure fails closed rather than staging a partial tree.
pub fn stage_generated_build_inputs(
    project: &Path,
    database: &Path,
    workspace: &Path,
) -> Result<usize, ClassifiedError> {
    let build_dir = database.parent().ok_or_else(|| {
        ClassifiedError::Validation("compile database has no parent directory".to_owned())
    })?;
    let build_rel = build_dir.strip_prefix(project).map_err(|_| {
        ClassifiedError::Validation(
            "configured compile database lies outside the project".to_owned(),
        )
    })?;
    let json = super::build_context::read_compile_database_text(database)?;
    let entries = hf_discovery::build_context::parse_compile_database(&json)
        .map_err(|error| ClassifiedError::Validation(error.to_string()))?;

    // Project staging skips the build directory by name, so its workspace
    // counterpart may not exist yet. The destination is a workspace a
    // sandbox build can write, or a project with links of its own: the
    // directory is made, and every file below is written, without following
    // a link at any component under `workspace`.
    if !build_rel.as_os_str().is_empty() {
        super::workspace::ensure_workspace_directory(workspace, build_rel)?;
    }
    let mut tree = Staged::default();
    stage_tree(
        project,
        build_dir,
        workspace,
        &|path| {
            path.extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| GENERATED_HEADER_EXTENSIONS.contains(&extension))
        },
        &mut tree,
    );
    let mut staged = tree.count;
    for entry in &entries {
        let Some(file) = database_file_in_project(&entry.file, project) else {
            continue;
        };
        if !file.starts_with(build_dir) {
            continue;
        }
        let Ok(relative) = file.strip_prefix(project) else {
            continue;
        };
        if relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
        {
            continue;
        }
        stage_one_generated_source(build_dir, &file, workspace, relative, &mut staged)?;
    }
    Ok(staged)
}

/// Resolve a database entry's translation unit onto the caller's project.
///
/// A database produced inside the sandbox records the container mount root
/// (`/work`); a normalized database records host paths. Both forms resolve
/// against the same project layout, so the entry is accepted when it already
/// lies under the project or maps from the container root onto it.
fn database_file_in_project(file: &Path, project: &Path) -> Option<PathBuf> {
    if let Ok(relative) = file.strip_prefix("/work") {
        return Some(project.join(relative));
    }
    file.starts_with(project).then(|| file.to_path_buf())
}

/// Copy one database-referenced generated source at its project-relative path.
///
/// The source must stay inside `root` (the configured build directory) along
/// its whole path: the final-component regular-file check below cannot see an
/// intermediate symlinked directory, and `fs::copy` follows one, which would
/// read attacker-chosen bytes from elsewhere on the host into the sandbox
/// workspace. Canonicalizing source and root and comparing component-wise
/// (`Path::starts_with`) resolves every intermediate link, so only links that
/// stay within the build directory survive.
///
/// The destination is `relative` under `workspace`, written by replacing the
/// file: a link at its name, or at a directory above it, is not followed.
fn stage_one_generated_source(
    root: &Path,
    source: &Path,
    workspace: &Path,
    relative: &Path,
    staged: &mut usize,
) -> Result<(), ClassifiedError> {
    let metadata = std::fs::symlink_metadata(source).map_err(|error| {
        ClassifiedError::Validation(format!(
            "inspect generated source {}: {error}",
            source.display()
        ))
    })?;
    if !metadata.file_type().is_file() {
        return Err(ClassifiedError::Validation(format!(
            "generated source {} is not a regular file",
            source.display()
        )));
    }
    let resolved_root = root.canonicalize().map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve build directory {}: {error}",
            root.display()
        ))
    })?;
    let resolved_source = source.canonicalize().map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve generated source {}: {error}",
            source.display()
        ))
    })?;
    if !resolved_source.starts_with(&resolved_root) {
        return Err(ClassifiedError::Validation(format!(
            "generated source {} resolves outside the configured build directory",
            source.display()
        )));
    }
    let stage_error = |error: std::io::Error| {
        ClassifiedError::Internal(format!(
            "stage generated source {}: {error}",
            source.display()
        ))
    };
    let file = std::fs::File::open(source).map_err(stage_error)?;
    let permissions = file.metadata().map_err(stage_error)?.permissions();
    replace_workspace_file(workspace, relative, file, Some(permissions)).map_err(stage_error)?;
    *staged += 1;
    Ok(())
}

/// The project files one staging pass copied into a workspace.
#[derive(Default)]
struct Staged {
    count: usize,
    /// Project-relative paths of the copied files.
    files: Vec<PathBuf>,
    /// A file or directory could not be read or copied, or a cap stopped the
    /// walk: the set of files is not the whole project.
    incomplete: bool,
}

impl Staged {
    fn record(&mut self, relative: &Path) {
        self.count += 1;
        self.files.push(relative.to_owned());
    }

    /// Take the files of a separately counted dependency tree.
    fn absorb(&mut self, other: Self) {
        self.files.extend(other.files);
        self.incomplete |= other.incomplete;
    }
}

/// Workspace file listing the project files the last staging pass copied, one
/// relative path per line. The next pass removes the entries the project no
/// longer has; files the workspace owns (harness sources, corpus, build
/// output) are never listed and so never removed.
const STAGED_MANIFEST: &str = ".oxfuzz-staged-sources";

/// Cap on the manifest bytes read back.
const MAX_STAGED_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;

/// Remove staged files the project no longer has, then record `staged` as the
/// manifest. A pass that did not see the whole project removes nothing and
/// keeps the earlier entries.
fn prune_stale_staged(workspace: &Path, staged: &Staged) {
    let mut keep = manifest_entries(staged);
    for entry in read_staged_manifest(workspace) {
        if keep.contains(&entry) {
            continue;
        }
        if staged.incomplete || !remove_staged_file(workspace, &entry) {
            keep.insert(entry);
        }
    }
    write_staged_manifest(workspace, &keep);
}

/// The manifest lines of the files `staged` copied.
fn manifest_entries(staged: &Staged) -> std::collections::BTreeSet<String> {
    staged
        .files
        .iter()
        .map(|file| hf_core::runtime::posix_relative(file))
        .collect()
}

/// The entries of the workspace's staged-file manifest. An absent, unreadable
/// or oversized manifest means no entries are known.
fn read_staged_manifest(workspace: &Path) -> Vec<String> {
    use std::io::Read as _;

    let manifest = workspace.join(STAGED_MANIFEST);
    if !is_regular_file(&manifest) {
        return Vec::new();
    }
    let mut text = String::new();
    let read = std::fs::File::open(&manifest).and_then(|file| {
        file.take(MAX_STAGED_MANIFEST_BYTES)
            .read_to_string(&mut text)
    });
    if read.is_ok() {
        text.lines().map(str::to_owned).collect()
    } else {
        Vec::new()
    }
}

fn write_staged_manifest(workspace: &Path, entries: &std::collections::BTreeSet<String>) {
    let text: String = entries
        .iter()
        .flat_map(|line| [line.as_str(), "\n"])
        .collect();
    if let Err(error) = replace_workspace_file(
        workspace,
        Path::new(STAGED_MANIFEST),
        std::io::Cursor::new(text),
        None,
    ) {
        tracing::warn!("failed to record the staged file list: {error}");
    }
}

/// Remove one manifest entry from the workspace. Returns `false` when the
/// entry is not a plain relative path or a link left by the sandbox lies on
/// its path, in which case nothing is touched.
fn remove_staged_file(workspace: &Path, entry: &str) -> bool {
    let relative = Path::new(entry);
    let plain = !entry.is_empty()
        && relative
            .components()
            .all(|component| matches!(component, std::path::Component::Normal(_)));
    if !plain {
        return false;
    }
    let mut path = workspace.to_path_buf();
    let mut components = relative.components().peekable();
    while let Some(component) = components.next() {
        path.push(component);
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            // Already gone.
            return true;
        };
        if components.peek().is_some() {
            if !metadata.file_type().is_dir() {
                return false;
            }
        } else if metadata.file_type().is_dir() {
            return false;
        }
    }
    if std::fs::remove_file(&path).is_err() {
        return false;
    }
    // Drop directories the removal emptied; a directory that still holds
    // files is left alone.
    let mut parent = path.parent();
    while let Some(directory) = parent {
        if directory == workspace || std::fs::remove_dir(directory).is_err() {
            break;
        }
        parent = directory.parent();
    }
    true
}

/// Directory names never staged: version control, build output, and fetched
/// dependencies. Compiling a stale copy out of `build/` is worse than not
/// finding the source at all, because the resulting crash points at code the
/// operator is not editing.
const STAGING_SKIP_DIRS: [&str; 4] = [".git", "target", "build", "node_modules"];

/// Cap on staged files. A project past this is not something we can stage into
/// a sandbox workspace and compile as one unit, and an untrusted project must
/// not be able to turn staging into an unbounded host traversal.
const MAX_STAGED_FILES: usize = 20_000;

/// Recursively copy files accepted by `accept` from `directory` into
/// `workspace`, preserving each file's path relative to `root`.
///
/// Symlinks are refused rather than followed, so a link inside the project
/// cannot pull a file from elsewhere on the host into the sandbox workspace.
/// Returns `false` when [`MAX_STAGED_FILES`] stopped the walk early.
fn stage_tree(
    root: &Path,
    directory: &Path,
    workspace: &Path,
    accept: &dyn Fn(&Path) -> bool,
    staged: &mut Staged,
) -> bool {
    let Ok(entries) = std::fs::read_dir(directory) else {
        // An unreadable directory is not fatal on its own, but a missing source
        // surfaces later as a confusing compile error -- surface it here.
        tracing::warn!("failed to read project directory {}", directory.display());
        staged.incomplete = true;
        return true;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    // Sorted so staging a given project always visits files in the same order,
    // which keeps the file cap deterministic about what it drops.
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        if staged.count >= MAX_STAGED_FILES {
            tracing::warn!(
                "stopped staging {} at the {MAX_STAGED_FILES} file limit",
                root.display()
            );
            staged.incomplete = true;
            return false;
        }
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            tracing::warn!("failed to inspect {}", path.display());
            continue;
        };
        if kind.is_symlink() {
            tracing::warn!("refusing to stage symlink {}", path.display());
            continue;
        }
        if kind.is_dir() {
            let name = entry.file_name();
            if STAGING_SKIP_DIRS
                .iter()
                .any(|skipped| std::ffi::OsStr::new(skipped) == name)
            {
                continue;
            }
            if !stage_tree(root, &path, workspace, accept, staged) {
                return false;
            }
        } else if kind.is_file() && accept(&path) {
            stage_file(root, &path, workspace, staged);
        }
    }
    true
}

/// Copy one staged file, recreating its project-relative directories under
/// `workspace`.
fn stage_file(root: &Path, path: &Path, workspace: &Path, staged: &mut Staged) {
    let Ok(relative) = path.strip_prefix(root) else {
        // `stage_tree` only ever descends from `root`, so this cannot happen;
        // skipping is still the safe response to a path outside the project.
        tracing::warn!("skipping {} from outside the project root", path.display());
        return;
    };
    let source = match std::fs::File::open(path) {
        Ok(source) => source,
        Err(error) => {
            tracing::warn!(
                "failed to open source {} for staging: {error}",
                path.display()
            );
            staged.incomplete = true;
            return;
        }
    };
    let permissions = match source.metadata() {
        Ok(metadata) => metadata.permissions(),
        Err(error) => {
            tracing::warn!(
                "failed to inspect source {} for staging: {error}",
                path.display()
            );
            staged.incomplete = true;
            return;
        }
    };
    if let Err(e) = replace_workspace_file(workspace, relative, source, Some(permissions)) {
        tracing::warn!(
            "failed to copy source {} into workspace: {e}",
            path.display()
        );
        staged.incomplete = true;
        return;
    }
    staged.record(relative);
}

/// Whether `path` is part of a Go module's build: the module files, Go and
/// Go assembly sources, and the vendor manifest. A module's own `_test.go`
/// files are left out: `go test -c` would compile them into a generated
/// harness's binary, where a `TestMain` or a test `init` would run project
/// code outside the fuzz callback. Only a harness that runs one of the
/// project's own fuzz tests gets that package's test files
/// ([`stage_go_fuzz_test_package`]).
fn is_go_module_input(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    if matches!(name, "go.mod" | "go.sum" | "modules.txt") {
        return true;
    }
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("go") => !name.ends_with("_test.go"),
        Some("s") => true,
        _ => false,
    }
}

/// Stage a Go module -- `go.mod`, `go.sum`, its Go sources, and a vendored
/// dependency tree when the project has one -- so `go test -c` builds offline
/// inside the sandbox. A no-op when the project root has no `go.mod` (the
/// project root must be the module root).
fn stage_go_module(project: &Path, workspace: &Path, staged: &mut Staged) {
    if !project.join("go.mod").is_file() {
        return;
    }
    stage_tree(project, project, workspace, &is_go_module_input, staged);
}

/// Stage the test files of the package whose own fuzz test `harness_source`
/// runs, and refuse a source that no longer describes that test. A no-op for
/// every harness but a Go marker (`hf_harness::go_native::ShippedTest`).
///
/// `go test -c` compiles every `_test.go` file of the package directory, so
/// all of them are staged: the fuzz test may use helpers its neighbours
/// define. They are listed in the staged-file manifest, so the next
/// [`copy_project_sources`] pass removes them again and a later build of a
/// generated harness in this workspace does not compile them.
///
/// The marker records the SHA-256 of the test file it was drafted from, which
/// is what a review and an approval of the marker cover. The marker is
/// rendered again from the project's current file and must come out the same.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] when the package directory or the
/// test file is not a plain part of the project, the test file changed since
/// the marker was drafted, or a test file could not be copied.
pub(super) fn stage_go_fuzz_test_package(
    project: &Path,
    workspace: &Path,
    harness_source: &str,
) -> Result<(), ClassifiedError> {
    use std::io::Read as _;

    let Some(recorded) = hf_harness::go_native::shipped_test(harness_source)? else {
        return Ok(());
    };
    let relative = recorded.relative_file();
    let refuse = |reason: String| {
        ClassifiedError::Validation(format!(
            "the project's fuzz test {} {reason}",
            relative.display()
        ))
    };
    let root = std::fs::canonicalize(project)
        .map_err(|error| refuse(format!("cannot be read: {error}")))?;
    let directory = if recorded.directory == "." {
        root.clone()
    } else {
        root.join(&recorded.directory)
    };
    // A link on the way to the package would stage files from somewhere else
    // under the recorded path.
    let resolved = std::fs::canonicalize(&directory)
        .map_err(|error| refuse(format!("cannot be read: {error}")))?;
    if resolved != directory {
        return Err(refuse(
            "is in a directory reached through a link".to_owned(),
        ));
    }
    let test_file = directory.join(&recorded.file);
    if !is_regular_file(&test_file) {
        return Err(refuse("is not a regular file of the project".to_owned()));
    }
    let limit = super::MAX_PREPARED_HARNESS_SOURCE_BYTES;
    let mut bytes = Vec::new();
    std::fs::File::open(&test_file)
        .and_then(|file| file.take(limit as u64 + 1).read_to_end(&mut bytes))
        .map_err(|error| refuse(format!("cannot be read: {error}")))?;
    let changed = || {
        refuse(
            "changed since this harness was drafted, and the review and approval of the harness \
             cover the earlier text; draft the harness again"
                .to_owned(),
        )
    };
    // A file that is no longer text is not the text the marker records.
    let text = String::from_utf8(bytes).map_err(|_| changed())?;
    if !recorded.describes(&text) {
        return Err(changed());
    }

    let entries = std::fs::read_dir(&directory)
        .map_err(|error| refuse(format!("is in a directory that cannot be read: {error}")))?;
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    let mut staged = Staged::default();
    for entry in entries {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if !hf_core::go_fuzz_test::is_test_file(name) || name == hf_harness::go_native::HARNESS_FILE
        {
            continue;
        }
        let path = entry.path();
        // A linked test file is refused like any other staged link.
        if is_regular_file(&path) {
            stage_file(&root, &path, workspace, &mut staged);
        }
    }
    if staged.incomplete {
        return Err(refuse(
            "could not be staged with the other test files of its package".to_owned(),
        ));
    }
    let mut listed: std::collections::BTreeSet<String> =
        read_staged_manifest(workspace).into_iter().collect();
    listed.extend(manifest_entries(&staged));
    write_staged_manifest(workspace, &listed);
    Ok(())
}

/// Stage a project's Python modules at their project-relative paths, which is
/// what makes them importable from the workspace root, and the packages it
/// carries under `vendor/python` as they are: a package reads the data files
/// it ships, so that tree is not filtered by extension. The generated
/// harness script is written by the build, never taken from the project.
fn stage_python_modules(project: &Path, workspace: &Path, staged: &mut Staged) {
    let vendored = project.join(hf_harness::python_atheris::VENDORED_PACKAGES_DIR);
    stage_tree(
        project,
        project,
        workspace,
        &|path| {
            !path.starts_with(&vendored)
                && path.extension().and_then(|extension| extension.to_str()) == Some("py")
                && path.file_name().and_then(|name| name.to_str())
                    != Some(hf_harness::python_atheris::HARNESS_FILE)
        },
        staged,
    );
    let is_directory =
        std::fs::symlink_metadata(&vendored).is_ok_and(|metadata| metadata.file_type().is_dir());
    if is_directory {
        let mut carried = Staged::default();
        let complete = stage_whole_tree(project, &vendored, workspace, &mut carried);
        staged.absorb(carried);
        if !complete {
            staged.incomplete = true;
            tracing::warn!(
                "stopped staging {} at the {MAX_VENDORED_FILES} file limit; a module that \
                 imports a package past it will fail to import",
                vendored.display()
            );
        }
    }
}

/// Stage a project's Java sources, and the jars directly inside its `lib` or
/// `libs` directory, at their project-relative paths. The build decides
/// which sources it compiles (it leaves test directories out); the generated
/// harness class is written by the build, never taken from the project.
fn stage_java_sources(project: &Path, workspace: &Path, staged: &mut Staged) {
    stage_tree(
        project,
        project,
        workspace,
        &|path| {
            let is_source = path.extension().and_then(|extension| extension.to_str())
                == Some("java")
                && path.file_name().and_then(|name| name.to_str())
                    != Some(hf_harness::jvm_jazzer::HARNESS_FILE);
            // The jars a project carries with it are build inputs too.
            is_source
                || path
                    .strip_prefix(project)
                    .is_ok_and(hf_harness::jvm_jazzer::is_vendored_library)
        },
        staged,
    );
}

/// Cap on the text read from a Node.js manifest. A manifest past it is
/// treated as declaring no packages.
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// The text of a Node.js manifest, read up to [`MAX_MANIFEST_BYTES`].
///
/// # Errors
/// Returns the I/O error of the read, or `InvalidData` when the manifest is
/// larger than the cap or is not UTF-8.
pub(super) fn read_manifest_text(manifest: &Path) -> std::io::Result<String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(manifest)?
        .take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).map_or(true, |length| length > MAX_MANIFEST_BYTES) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("larger than {MAX_MANIFEST_BYTES} bytes"),
        ));
    }
    String::from_utf8(bytes)
        .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
}

/// Whether a Node.js manifest declares packages the project's modules load
/// when they run ([`hf_harness::js_jazzer::RUNTIME_DEPENDENCY_FIELDS`]).
fn manifest_declares_packages(manifest: &Path) -> bool {
    // An unreadable manifest declares nothing: the package tree is then not
    // staged, and a module that needs it fails to load with that reason.
    let Ok(text) = read_manifest_text(manifest) else {
        return false;
    };
    let Ok(serde_json::Value::Object(fields)) = serde_json::from_str(&text) else {
        return false;
    };
    hf_harness::js_jazzer::RUNTIME_DEPENDENCY_FIELDS
        .iter()
        .any(|key| {
            fields
                .get(*key)
                .and_then(serde_json::Value::as_object)
                .is_some_and(|packages| !packages.is_empty())
        })
}

/// Stage a Node.js project -- its manifest, its JavaScript modules, and the
/// JSON files they read -- at their project-relative paths, and the packages
/// it carries in `node_modules` when its manifest declares any, so its
/// modules load offline inside the sandbox. A no-op when the project root
/// has no `package.json` (the project root must be the package root). The
/// generated harness is written by the build, never taken from the project.
fn stage_javascript_project(project: &Path, workspace: &Path, staged: &mut Staged) {
    let manifest = project.join(hf_harness::js_jazzer::MANIFEST_FILE);
    if !is_regular_file(&manifest) {
        return;
    }
    stage_tree(
        project,
        project,
        workspace,
        &|path| {
            path.extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| {
                    extension == "json"
                        || hf_harness::js_jazzer::MODULE_EXTENSIONS.contains(&extension)
                })
                && path.file_name().and_then(|name| name.to_str())
                    != Some(hf_harness::js_jazzer::HARNESS_FILE)
        },
        staged,
    );
    let packages = project.join(hf_harness::js_jazzer::DEPENDENCIES_DIR);
    let is_directory =
        std::fs::symlink_metadata(&packages).is_ok_and(|metadata| metadata.file_type().is_dir());
    if is_directory && manifest_declares_packages(&manifest) {
        let mut carried = Staged::default();
        let complete = stage_whole_tree(project, &packages, workspace, &mut carried);
        staged.absorb(carried);
        if !complete {
            staged.incomplete = true;
            tracing::warn!(
                "stopped staging {} at the {MAX_VENDORED_FILES} file limit; a module that \
                 loads a package past it will fail to load",
                packages.display()
            );
        }
    }
}

/// Cap on the files of a dependency tree a project carries. `cargo vendor`
/// and `node_modules` trees are large; cargo verifies every file of a
/// vendored crate, so such a tree is staged whole or the build fails. The
/// cap only bounds the host traversal.
const MAX_VENDORED_FILES: usize = 100_000;

/// Stage Rust manifests and source files, including local workspace members,
/// so cargo-fuzz path dependencies resolve inside the sandbox, and the
/// project's `vendor/` tree when it has one, so its crates.io dependencies
/// do too. A no-op when the project has no `Cargo.toml` (i.e. is not a Rust
/// crate).
fn stage_rust_crate(project: &Path, workspace: &Path, staged: &mut Staged) {
    if !project.join("Cargo.toml").is_file() {
        return;
    }
    let vendor = project.join(hf_harness::cargo_fuzz::VENDOR_DIR);
    stage_tree(
        project,
        project,
        workspace,
        &|path| {
            !path.starts_with(&vendor)
                && (matches!(
                    path.file_name().and_then(|name| name.to_str()),
                    Some("Cargo.toml" | "Cargo.lock")
                ) || path.extension().and_then(|extension| extension.to_str()) == Some("rs"))
        },
        staged,
    );
    let is_directory =
        std::fs::symlink_metadata(&vendor).is_ok_and(|metadata| metadata.file_type().is_dir());
    if is_directory {
        let mut vendored = Staged::default();
        let complete = stage_whole_tree(project, &vendor, workspace, &mut vendored);
        staged.absorb(vendored);
        if !complete {
            staged.incomplete = true;
            tracing::warn!(
                "stopped staging {} at the {MAX_VENDORED_FILES} file limit; the build \
                 will reject the incomplete crates",
                vendor.display()
            );
        }
    }
}

/// Copy a carried dependency tree as it is: every regular file, in every
/// directory. Cargo checks each vendored crate against its recorded file
/// checksums, and a Node.js package loads whatever files it ships, so the
/// name-based skips of [`stage_tree`] would break a crate or a package that
/// has a `build` or `target` directory. Symlinks are refused here too.
/// Returns `false` when [`MAX_VENDORED_FILES`] stopped the walk.
fn stage_whole_tree(root: &Path, directory: &Path, workspace: &Path, staged: &mut Staged) -> bool {
    let Ok(entries) = std::fs::read_dir(directory) else {
        tracing::warn!("failed to read vendored directory {}", directory.display());
        staged.incomplete = true;
        return true;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        if staged.count >= MAX_VENDORED_FILES {
            return false;
        }
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            tracing::warn!("failed to inspect {}", path.display());
            continue;
        };
        if kind.is_symlink() {
            tracing::warn!("refusing to stage symlink {}", path.display());
        } else if kind.is_dir() {
            if !stage_whole_tree(root, &path, workspace, staged) {
                return false;
            }
        } else if kind.is_file() {
            stage_file(root, &path, workspace, staged);
        }
    }
    true
}

#[cfg(test)]
mod container_input_path_tests {
    use std::path::PathBuf;

    #[test]
    fn workspace_paths_map_to_posix_container_paths() {
        // The sandbox is a Linux container, so its paths are `/`-separated no
        // matter which separator the host used to build the input path.
        let workspace = PathBuf::from("ws");
        let input = workspace.join("corpus").join("c");
        assert_eq!(
            super::container_input_path(&workspace, &input),
            "/work/corpus/c"
        );
    }

    #[test]
    fn foreign_paths_fall_back_to_out_by_filename() {
        let workspace = PathBuf::from("ws");
        let foreign = PathBuf::from("elsewhere").join("crash-abc");
        assert_eq!(
            super::container_input_path(&workspace, &foreign),
            "/work/out/crash-abc"
        );
    }
}

#[cfg(test)]
mod harness_binary_name_tests {
    use std::path::Path;

    #[test]
    fn harness_binary_name_is_one_safe_component() {
        for target in ["../../outside", "/etc/passwd", "ns::Parser/read", ""] {
            let name = super::harness_binary_name(target);
            assert!(name.starts_with("fuzz_"));
            assert_eq!(Path::new(&name).components().count(), 1, "{name}");
            assert!(!name.contains(".."), "{name}");
            assert!(!name.contains('/'), "{name}");
            assert!(!name.contains('\\'), "{name}");
        }
        assert_eq!(
            super::harness_binary_name("parse_entry"),
            "fuzz_parse_entry"
        );
    }

    /// The stem truncates at 64 characters, so every target longer than that
    /// must carry the disambiguating hash. Without it two targets sharing a
    /// 64-character prefix name one artifact -- and, since the stem also names
    /// the workspace directory, one workspace.
    #[test]
    fn stem_disambiguates_targets_sharing_a_truncated_prefix() {
        let prefix = "a".repeat(64);
        let first = format!("{prefix}_variant_one");
        let second = format!("{prefix}_variant_two");
        assert_ne!(
            super::harness_binary_name(&first),
            super::harness_binary_name(&second),
        );
    }
}

#[cfg(test)]
mod sanitize_target_tests {
    use std::path::Path;

    /// A target string is foreign data at the service boundary (`--target`,
    /// REST, GUI), and its sanitized form names a workspace directory. One
    /// portable component keeps two targets from sharing a workspace and keeps
    /// the path legal on a Windows host.
    #[test]
    fn sanitize_target_is_one_portable_component() {
        for target in [
            "../../outside",
            "/etc/passwd",
            "ns::Parser::read",
            "src/parser.c::parse_header",
            "std::vector<int>::push_back",
            "a/corpus",
            "",
        ] {
            let sanitized = super::sanitize_target(target);
            let rendered = sanitized.to_string_lossy().into_owned();
            assert_eq!(
                Path::new(&sanitized).components().count(),
                1,
                "{target} -> {rendered}"
            );
            assert!(
                rendered
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-')),
                "{target} -> {rendered}"
            );
        }
    }

    /// Distinct targets never share a workspace directory, including the pairs
    /// that only differ in characters the sanitizer replaces.
    #[test]
    fn sanitize_target_separates_distinct_targets() {
        for (first, second) in [
            ("a/corpus", "a_corpus"),
            ("ns::read", "ns__read"),
            ("mod::parse", "mod/parse"),
        ] {
            assert_ne!(
                super::sanitize_target(first),
                super::sanitize_target(second),
                "{first} vs {second}"
            );
        }
    }

    /// Every symbol the scanners actually emit is a plain identifier, so the
    /// existing on-disk workspace name is preserved byte for byte.
    #[test]
    fn sanitize_target_preserves_plain_identifiers() {
        for target in ["parse_value", "parse_entry", "Parser.read", "fuzz-me"] {
            let expected = target.replace('.', "_");
            let sanitized = super::sanitize_target(target);
            if target == expected {
                assert_eq!(sanitized, Path::new(target), "{target}");
            }
        }
    }

    /// An empty target still yields a usable component, and it is not the one
    /// a target literally named `default` gets -- the two are different
    /// targets and must not share a workspace.
    #[test]
    fn sanitize_target_keeps_the_empty_target_distinct() {
        let empty = super::sanitize_target("");
        assert_eq!(Path::new(&empty).components().count(), 1);
        assert!(empty.to_string_lossy().starts_with("default"));
        assert_ne!(empty, super::sanitize_target("default"));
    }
}

#[cfg(test)]
mod harness_source_tests {
    use super::{harness_entry_excerpt, read_current_harness_source, write_current_harness_source};

    #[test]
    fn canonical_harness_source_wins_over_language_specific_build_inputs() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("harness.c"), "stale C source").unwrap();
        write_current_harness_source(workspace.path(), "active Rust source").unwrap();

        assert_eq!(
            read_current_harness_source(workspace.path()).as_deref(),
            Some("active Rust source")
        );
    }
    #[test]
    fn the_entry_excerpt_starts_at_the_entry_marker_line() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            workspace.path().join("harness.c"),
            "#include <stdint.h>\n#include <stddef.h>\n\
             int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {\n\
             \x20 if (n < 4) { return 0; }\n\
             \x20 return parse_entry(d, n);\n}\n",
        )
        .unwrap();
        let excerpt = harness_entry_excerpt(workspace.path()).unwrap();
        assert!(
            excerpt.starts_with("int LLVMFuzzerTestOneInput"),
            "the excerpt is bounded to the entry function: {excerpt}"
        );
        assert!(!excerpt.contains("#include"), "{excerpt}");
        assert!(excerpt.contains("return parse_entry(d, n);"), "{excerpt}");
    }

    #[test]
    fn the_entry_excerpt_falls_back_to_the_first_bounded_lines() {
        let workspace = tempfile::tempdir().unwrap();
        let mut body = String::new();
        for line in 1..=100 {
            body.push_str("line ");
            body.push_str(&line.to_string());
            body.push('\n');
        }
        std::fs::write(workspace.path().join("harness.cc"), &body).unwrap();
        let excerpt = harness_entry_excerpt(workspace.path()).unwrap();
        let shown = excerpt.lines().count();
        assert!(shown <= 80, "{shown} lines shown");
        assert!(excerpt.starts_with("line 1"), "{excerpt}");
        assert!(!excerpt.contains("line 81"), "{excerpt}");
    }

    #[test]
    fn the_entry_excerpt_is_absent_without_a_staged_source() {
        let workspace = tempfile::tempdir().unwrap();
        assert!(harness_entry_excerpt(workspace.path()).is_none());
    }
}

#[cfg(test)]
mod dictionary_source_tests {
    use super::{build_workspace_dictionary, dictionary_source_paths};
    use std::path::PathBuf;

    /// Staging recreates each source at its project-relative path, so the
    /// common `src/`-below-root layout must still yield dictionary tokens: a
    /// flat scan of the workspace root would find no sources at all.
    #[test]
    fn dictionary_sources_walk_the_staged_tree() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path();
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::create_dir_all(workspace.join("include")).unwrap();
        std::fs::write(
            workspace.join("src/parser.c"),
            b"if (memcmp(tag, \"MAGI\", 4)) { return 1; }",
        )
        .unwrap();
        std::fs::write(
            workspace.join("include/const.h"),
            b"#define MAGIC_KEYWORD \"OPAQUE\"\n",
        )
        .unwrap();
        // The generated harness itself is excluded from dictionary mining.
        std::fs::write(workspace.join("harness.c"), b"\"NOT_A_TOKEN\"").unwrap();
        // Build output is never a source of literals.
        std::fs::create_dir_all(workspace.join("build")).unwrap();
        std::fs::write(workspace.join("build/gen.c"), b"\"BUILD_TOKEN\"").unwrap();

        let paths = dictionary_source_paths(workspace);

        assert_eq!(
            paths,
            vec![
                PathBuf::from("include/const.h"),
                PathBuf::from("src/parser.c")
            ],
            "nested staged sources are found; harness and build output are not"
        );
        let dictionary = build_workspace_dictionary(workspace, "test.dict");
        let dictionary = dictionary.expect("nested literals produce a dictionary");
        let rendered = std::fs::read_to_string(workspace.join("test.dict")).unwrap();
        assert!(dictionary.ends_with("test.dict"));
        assert!(rendered.contains("MAGI"), "{rendered}");
        assert!(rendered.contains("OPAQUE"), "{rendered}");
        assert!(!rendered.contains("NOT_A_TOKEN"), "{rendered}");
        assert!(!rendered.contains("BUILD_TOKEN"), "{rendered}");
    }
}

#[cfg(test)]
mod dictionary_tests {
    use super::build_workspace_dictionary;

    #[cfg(unix)]
    #[test]
    fn dictionary_inputs_do_not_follow_sandbox_created_symlinks() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("private.h");
        std::fs::write(&secret, "const char *secret = \"PRIVATE_TOKEN\";").unwrap();
        std::os::unix::fs::symlink(&secret, workspace.path().join("leak.h")).unwrap();

        assert!(build_workspace_dictionary(workspace.path(), "test.dict").is_none());
    }

    #[test]
    fn dictionary_read_errors_still_consume_the_source_budget() {
        struct FailingReader;
        impl std::io::Read for FailingReader {
            fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("source read failed"))
            }
        }
        use std::io::Read as _;
        let reader = std::io::Cursor::new(b"partial").chain(FailingReader);
        let (source, consumed) = super::read_dictionary_source_bytes(reader, 32).unwrap();
        assert!(source.is_empty());
        assert_eq!(consumed, 7);
    }

    #[test]
    fn builds_dictionary_from_source_literals_excluding_harness() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("parse.c"),
            "int f(){ return strcmp(s, \"MAGIC\"); }",
        )
        .unwrap();
        // The generated harness literals must NOT pollute the dictionary.
        std::fs::write(
            dir.path().join("harness.c"),
            "int LLVMFuzzerTestOneInput(){ puts(\"HARNESS_ONLY\"); return 0; }",
        )
        .unwrap();

        let path = build_workspace_dictionary(dir.path(), "t.dict").expect("dict built");
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("\"MAGIC\""), "missing target literal: {body}");
        assert!(
            !body.contains("HARNESS_ONLY"),
            "harness literal leaked: {body}"
        );
    }

    #[test]
    fn user_tokens_come_first_and_are_enough_on_their_own() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("empty.c"), "int f(){ return 0; }").unwrap();
        std::fs::write(
            dir.path().join(super::USER_DICTIONARY_FILE),
            "\"USER_TOKEN\"\n",
        )
        .unwrap();
        let path = build_workspace_dictionary(dir.path(), "t.dict").expect("user tokens suffice");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "\"USER_TOKEN\"\n");

        std::fs::write(
            dir.path().join("parse.c"),
            "int g(){ return strcmp(s, \"MAGIC\") + strcmp(s, \"USER_TOKEN\"); }",
        )
        .unwrap();
        let path = build_workspace_dictionary(dir.path(), "t.dict").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "\"USER_TOKEN\"\n\"MAGIC\"\n",
            "user tokens lead and a token both sources hold appears once"
        );
    }

    #[test]
    fn a_stored_user_dictionary_that_no_longer_parses_is_left_out() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(super::USER_DICTIONARY_FILE),
            "not a dictionary line\n",
        )
        .unwrap();
        assert!(build_workspace_dictionary(dir.path(), "t.dict").is_none());
        // An emptied file means no user dictionary.
        std::fs::write(dir.path().join(super::USER_DICTIONARY_FILE), "\n").unwrap();
        assert!(super::read_user_dictionary(dir.path()).is_none());
    }

    #[test]
    fn returns_none_when_no_literals() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("empty.c"), "int f(){ return 0; }").unwrap();
        assert!(build_workspace_dictionary(dir.path(), "t.dict").is_none());
    }
}

#[cfg(test)]
mod rust_staging_tests {
    use super::copy_project_sources;

    /// C and C++ libraries include files that are neither sources nor
    /// conventional headers: abseil's `.inc`, inline definitions in `.inl`
    /// and `.ipp`, template bodies in `.tcc`, X-macro tables in `.def`. A
    /// compile that cannot open one fails before the harness is linked.
    #[test]
    fn stages_the_textual_includes_c_and_cpp_sources_depend_on() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("lib")).unwrap();
        for name in [
            "table.c",
            "table.h",
            "table.inc",
            "impl.inl",
            "impl.ipp",
            "body.tcc",
            "opcodes.def",
            "notes.txt",
            "data.bin",
        ] {
            std::fs::write(project.path().join("lib").join(name), "/* text */\n").unwrap();
        }

        copy_project_sources(project.path(), workspace.path());

        for staged in [
            "table.c",
            "table.h",
            "table.inc",
            "impl.inl",
            "impl.ipp",
            "body.tcc",
            "opcodes.def",
        ] {
            assert!(
                workspace.path().join("lib").join(staged).is_file(),
                "{staged} is staged"
            );
        }
        for left_out in ["notes.txt", "data.bin"] {
            assert!(!workspace.path().join("lib").join(left_out).exists());
        }
    }

    #[test]
    fn stages_rust_crate_manifest_and_src_tree() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("Cargo.toml"),
            "[package]\nname = \"lib\"\n",
        )
        .unwrap();
        std::fs::create_dir_all(project.path().join("src").join("inner")).unwrap();
        std::fs::write(project.path().join("src").join("lib.rs"), "pub fn f() {}").unwrap();
        std::fs::write(
            project.path().join("src").join("inner").join("mod.rs"),
            "// nested",
        )
        .unwrap();

        copy_project_sources(project.path(), workspace.path());

        assert!(workspace.path().join("Cargo.toml").is_file());
        assert!(workspace.path().join("src").join("lib.rs").is_file());
        // The src/ tree is copied recursively so multi-file crates build.
        assert!(workspace
            .path()
            .join("src")
            .join("inner")
            .join("mod.rs")
            .is_file());
    }

    #[test]
    fn stages_a_go_module_without_its_own_tests() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let write = |relative: &str, text: &str| {
            let path = project.path().join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write("go.mod", "module example.com/m\n\ngo 1.22\n");
        write("go.sum", "");
        write("wire/parse.go", "package wire\n");
        write("wire/parse_test.go", "package wire\nfunc TestMain() {}\n");
        write("wire/asm_arm64.s", "// asm\n");
        write("vendor/modules.txt", "# example.com/dep v1.0.0\n");
        write("vendor/example.com/dep/dep.go", "package dep\n");
        write("README.md", "docs\n");
        write(".git/config", "x\n");

        copy_project_sources(project.path(), workspace.path());

        for staged in [
            "go.mod",
            "go.sum",
            "wire/parse.go",
            "wire/asm_arm64.s",
            "vendor/modules.txt",
            "vendor/example.com/dep/dep.go",
        ] {
            assert!(workspace.path().join(staged).is_file(), "{staged}");
        }
        for left_out in ["wire/parse_test.go", "README.md", ".git/config"] {
            assert!(!workspace.path().join(left_out).exists(), "{left_out}");
        }
        // Without go.mod at the root, Go sources are not staged at all.
        let bare = tempfile::tempdir().unwrap();
        let bare_workspace = tempfile::tempdir().unwrap();
        std::fs::write(bare.path().join("parse.go"), "package p\n").unwrap();
        copy_project_sources(bare.path(), bare_workspace.path());
        assert!(!bare_workspace.path().join("parse.go").exists());
    }

    #[test]
    fn stages_nested_local_workspace_member_without_build_output() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(
            project.path().join("Cargo.toml"),
            "[package]\nname = \"root\"\n[workspace]\nmembers = [\".\", \"crates/codec\"]\n[dependencies]\ncodec = { path = \"crates/codec\" }\n",
        )
        .unwrap();
        std::fs::create_dir_all(project.path().join("src")).unwrap();
        std::fs::write(project.path().join("src/lib.rs"), "pub fn root() {}").unwrap();
        std::fs::create_dir_all(project.path().join("crates/codec/src")).unwrap();
        std::fs::write(
            project.path().join("crates/codec/Cargo.toml"),
            "[package]\nname = \"codec\"\n",
        )
        .unwrap();
        std::fs::write(
            project.path().join("crates/codec/src/lib.rs"),
            "pub fn codec() {}",
        )
        .unwrap();
        std::fs::create_dir_all(project.path().join("crates/codec/target")).unwrap();
        std::fs::write(project.path().join("crates/codec/target/stale.rs"), "stale").unwrap();

        copy_project_sources(project.path(), workspace.path());

        assert!(workspace.path().join("Cargo.toml").is_file());
        assert!(workspace.path().join("src/lib.rs").is_file());
        assert!(workspace.path().join("crates/codec/Cargo.toml").is_file());
        assert!(workspace.path().join("crates/codec/src/lib.rs").is_file());
        assert!(!workspace.path().join("crates/codec/target").exists());
    }

    #[test]
    fn a_vendored_crate_tree_is_staged_whole() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let write = |relative: &str, text: &str| {
            let path = project.path().join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write("Cargo.toml", "[package]\nname = \"root\"\n");
        write("src/lib.rs", "pub fn root() {}");
        // Cargo verifies every file of a vendored crate, so nothing in the
        // tree is filtered: not by extension, not by directory name.
        let vendored = [
            "vendor/dep/Cargo.toml",
            "vendor/dep/.cargo-checksum.json",
            "vendor/dep/src/lib.rs",
            "vendor/dep/src/target/parser.rs",
            "vendor/dep/build/probe.c",
            "vendor/dep/LICENSE",
        ];
        for relative in vendored {
            write(relative, "x");
        }
        // Outside the vendor tree the usual filter still applies.
        write("notes/LICENSE", "x");
        write("target/debug/stale.rs", "x");
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hosts", project.path().join("vendor/dep/hosts")).unwrap();

        copy_project_sources(project.path(), workspace.path());

        for relative in vendored {
            assert!(workspace.path().join(relative).is_file(), "{relative}");
        }
        assert!(workspace.path().join("src/lib.rs").is_file());
        assert!(!workspace.path().join("notes/LICENSE").exists());
        assert!(!workspace.path().join("target").exists());
        assert!(!workspace.path().join("vendor/dep/hosts").exists());
    }

    #[test]
    fn a_vendor_directory_without_a_crate_manifest_is_not_staged_as_rust() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("vendor/dep")).unwrap();
        std::fs::write(project.path().join("vendor/dep/LICENSE"), "x").unwrap();
        copy_project_sources(project.path(), workspace.path());
        assert!(!workspace.path().join("vendor/dep/LICENSE").exists());
    }

    #[test]
    fn non_rust_project_stages_no_crate() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join("parse.c"), "int f(){ return 0; }").unwrap();

        copy_project_sources(project.path(), workspace.path());

        // C sources copy; no Cargo.toml means no Rust staging.
        assert!(workspace.path().join("parse.c").is_file());
        assert!(!workspace.path().join("Cargo.toml").exists());
        assert!(!workspace.path().join("src").exists());
    }
}

#[cfg(test)]
mod c_staging_tests {
    use super::copy_project_sources;

    #[test]
    fn every_cpp_header_suffix_discovery_accepts_is_staged() {
        // Discovery scans `.hh` C++ sources; a header it can see must also
        // reach the sandbox, or `#include "x.hh"` fails at compile time.
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("include")).unwrap();
        for header in [
            "include/a.hh",
            "include/b.hxx",
            "include/c.hpp",
            "include/d.h",
        ] {
            std::fs::write(project.path().join(header), "#pragma once\n").unwrap();
        }

        copy_project_sources(project.path(), workspace.path());

        for header in [
            "include/a.hh",
            "include/b.hxx",
            "include/c.hpp",
            "include/d.h",
        ] {
            assert!(workspace.path().join(header).is_file(), "{header} staged");
        }
    }

    #[test]
    fn nested_c_sources_stage_at_their_relative_paths() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(project.path().join("src/parser")).unwrap();
        std::fs::create_dir_all(project.path().join("include")).unwrap();
        std::fs::write(
            project.path().join("src/parser/dns.c"),
            "int p(void){return 0;}",
        )
        .unwrap();
        std::fs::write(project.path().join("include/dns.h"), "int p(void);").unwrap();
        std::fs::write(project.path().join("top.c"), "int t(void){return 0;}").unwrap();

        copy_project_sources(project.path(), workspace.path());

        assert!(workspace.path().join("src/parser/dns.c").is_file());
        assert!(workspace.path().join("include/dns.h").is_file());
        assert!(workspace.path().join("top.c").is_file());
    }

    #[test]
    fn staging_refuses_a_symlinked_source_tree() {
        let project = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.c"), "int s(void){return 0;}").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside.path(), project.path().join("linked")).unwrap();
        let workspace = tempfile::tempdir().unwrap();

        copy_project_sources(project.path(), workspace.path());

        // A symlinked directory is never followed, so nothing outside the
        // project root can be staged into the sandbox workspace.
        assert!(!workspace.path().join("linked/secret.c").exists());
    }

    #[test]
    fn build_output_directories_are_not_staged() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        for skipped in [".git", "target", "build", "node_modules"] {
            std::fs::create_dir_all(project.path().join(skipped)).unwrap();
            std::fs::write(
                project.path().join(skipped).join("stale.c"),
                "int stale(void){return 0;}",
            )
            .unwrap();
        }
        std::fs::write(project.path().join("real.c"), "int r(void){return 0;}").unwrap();

        copy_project_sources(project.path(), workspace.path());

        assert!(workspace.path().join("real.c").is_file());
        for skipped in [".git", "target", "build", "node_modules"] {
            assert!(
                !workspace.path().join(skipped).exists(),
                "staged {skipped}, which is build output or version control"
            );
        }
    }
}

#[cfg(all(test, unix))]
mod sandbox_link_tests {
    use super::{
        build_workspace_dictionary, copy_project_sources, stage_generated_build_inputs,
        write_current_harness_id,
    };
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn active_marker_replaces_a_sandbox_link_without_writing_its_target() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), "unchanged").unwrap();
        symlink(outside.path(), workspace.path().join("harness.active")).unwrap();

        let id = uuid::Uuid::new_v4();
        write_current_harness_id(workspace.path(), id).unwrap();

        assert_eq!(
            std::fs::read_to_string(outside.path()).unwrap(),
            "unchanged"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("harness.active")).unwrap(),
            id.to_string()
        );
    }

    #[test]
    fn restaging_replaces_a_sandbox_link_without_writing_its_target() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), "unchanged").unwrap();
        std::fs::write(
            project.path().join("parse.c"),
            "int parse(void) { return 1; }",
        )
        .unwrap();
        symlink(outside.path(), workspace.path().join("parse.c")).unwrap();

        copy_project_sources(project.path(), workspace.path());

        assert_eq!(
            std::fs::read_to_string(outside.path()).unwrap(),
            "unchanged"
        );
        assert_eq!(
            std::fs::read_to_string(workspace.path().join("parse.c")).unwrap(),
            "int parse(void) { return 1; }"
        );
    }

    #[test]
    fn restaging_refuses_a_sandbox_link_in_a_parent_directory() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("src")).unwrap();
        std::fs::write(
            project.path().join("src/parse.c"),
            "int parse(void) { return 1; }",
        )
        .unwrap();
        symlink(outside.path(), workspace.path().join("src")).unwrap();

        copy_project_sources(project.path(), workspace.path());

        assert!(!outside.path().join("parse.c").exists());
    }

    #[test]
    fn dictionary_replaces_a_sandbox_link_without_writing_its_target() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(outside.path(), "unchanged").unwrap();
        std::fs::write(
            workspace.path().join("parse.c"),
            "int parse(void) { return strcmp(input, \"MAGIC\"); }",
        )
        .unwrap();
        symlink(outside.path(), workspace.path().join("fuzzer.dict")).unwrap();

        let dictionary = build_workspace_dictionary(workspace.path(), "fuzzer.dict").unwrap();

        assert_eq!(
            std::fs::read_to_string(outside.path()).unwrap(),
            "unchanged"
        );
        assert!(std::fs::read_to_string(dictionary)
            .unwrap()
            .contains("MAGIC"));
    }

    #[test]
    fn staged_inputs_remain_readable_by_the_sandbox_user() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let source = project.path().join("parse.c");
        std::fs::write(
            &source,
            "int parse(void) { return strcmp(input, \"MAGIC\"); }",
        )
        .unwrap();
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o644)).unwrap();
        let private_source = project.path().join("private.c");
        std::fs::write(&private_source, "int private(void) { return 1; }").unwrap();
        std::fs::set_permissions(&private_source, std::fs::Permissions::from_mode(0o600)).unwrap();

        copy_project_sources(project.path(), workspace.path());
        let dictionary = build_workspace_dictionary(workspace.path(), "fuzzer.dict").unwrap();

        for path in [workspace.path().join("parse.c"), dictionary] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o444, 0o444);
        }
        let private_mode = std::fs::metadata(workspace.path().join("private.c"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(private_mode & 0o777, 0o600);
    }

    #[test]
    fn stages_generated_headers_and_referenced_sources_from_the_build_dir() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let build = project.path().join("build/parser");
        std::fs::create_dir_all(build.join("gen")).unwrap();
        std::fs::write(project.path().join("lib.c"), "int f(void);\n").unwrap();
        std::fs::write(build.join("gen/config.h"), "#define VERSION 1\n").unwrap();
        std::fs::write(build.join("gen/parser.c"), "int f(void) { return 0; }\n").unwrap();
        // Build-system probe sources have their own main() and are never
        // referenced by the project database; staging one would break the
        // single-link harness compile with a duplicate main.
        std::fs::write(build.join("probe.c"), "int main(void) { return 0; }\n").unwrap();
        std::fs::write(build.join("CMakeCache.txt"), "junk\n").unwrap();
        std::fs::write(build.join("libdemo.a"), "junk\n").unwrap();
        let database = build.join("compile_commands.json");
        std::fs::write(
            &database,
            serde_json::json!([
                {
                    "directory": build,
                    "file": project.path().join("lib.c"),
                    "arguments": ["cc", "-I", build, "-c", project.path().join("lib.c")]
                },
                {
                    "directory": build,
                    "file": build.join("gen/parser.c"),
                    "arguments": ["cc", "-I", build, "-c", build.join("gen/parser.c")]
                }
            ])
            .to_string(),
        )
        .unwrap();

        let staged = stage_generated_build_inputs(project.path(), &database, workspace.path())
            .expect("stage generated build inputs");

        // The header lands at its project-relative layout so the database's
        // own -I flags resolve without new plumbing.
        assert!(workspace.path().join("build/parser/gen/config.h").is_file());
        // The database-referenced generated source is staged; the unreferenced
        // probe source and artifacts are not.
        assert!(workspace.path().join("build/parser/gen/parser.c").is_file());
        assert!(!workspace.path().join("build/parser/probe.c").exists());
        assert!(!workspace
            .path()
            .join("build/parser/CMakeCache.txt")
            .exists());
        assert!(!workspace.path().join("build/parser/libdemo.a").exists());
        assert_eq!(staged, 2);
    }

    #[test]
    fn generated_input_staging_resolves_container_mount_paths() {
        // A database produced inside the sandbox records /work paths; its
        // generated-source entries must still stage against the project.
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let build = project.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(build.join("gen.c"), "int f(void) { return 0; }\n").unwrap();
        let database = build.join("compile_commands.json");
        std::fs::write(
            &database,
            serde_json::json!([
                {
                    "directory": "/work",
                    "file": "/work/build/gen.c",
                    "arguments": ["cc", "-I/work/build", "-c", "/work/build/gen.c"]
                }
            ])
            .to_string(),
        )
        .unwrap();

        let staged = stage_generated_build_inputs(project.path(), &database, workspace.path())
            .expect("stage generated build inputs");

        assert!(workspace.path().join("build/gen.c").is_file());
        assert_eq!(staged, 1);
    }

    /// A project with a database, a generated header and a generated source
    /// the database names, all in `build/`.
    #[cfg(unix)]
    fn project_with_generated_inputs() -> (tempfile::TempDir, std::path::PathBuf) {
        let project = tempfile::tempdir().unwrap();
        let build = project.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        std::fs::write(build.join("gen.c"), "int generated(void) { return 0; }\n").unwrap();
        std::fs::write(build.join("gen.h"), "int generated(void);\n").unwrap();
        let database = build.join("compile_commands.json");
        std::fs::write(
            &database,
            serde_json::json!([{
                "directory": "/work",
                "file": "/work/build/gen.c",
                "arguments": ["cc", "-I/work/build", "-c", "/work/build/gen.c"]
            }])
            .to_string(),
        )
        .unwrap();
        (project, database)
    }

    /// The destination is a workspace a sandbox build can write, or, for a
    /// Build Doctor publication, a project that may carry links of its own.
    /// A link at a staged file's name is replaced, never written through.
    #[cfg(unix)]
    #[test]
    fn generated_inputs_are_not_written_through_links_at_their_names() {
        let (project, database) = project_with_generated_inputs();
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(workspace.path().join("build")).unwrap();
        for name in ["gen.c", "gen.h"] {
            let names = outside.path().join(name);
            std::fs::write(&names, "kept").unwrap();
            std::os::unix::fs::symlink(&names, workspace.path().join("build").join(name)).unwrap();
        }

        stage_generated_build_inputs(project.path(), &database, workspace.path())
            .expect("stage generated build inputs");

        for name in ["gen.c", "gen.h"] {
            assert_eq!(
                std::fs::read_to_string(outside.path().join(name)).unwrap(),
                "kept",
                "{name}"
            );
            let staged = workspace.path().join("build").join(name);
            assert!(
                std::fs::symlink_metadata(&staged).unwrap().is_file(),
                "{name}"
            );
        }
    }

    /// A link in place of the build directory would put the staged files in
    /// the directory it names.
    #[cfg(unix)]
    #[test]
    fn generated_inputs_are_not_staged_into_a_linked_build_directory() {
        let (project, database) = project_with_generated_inputs();
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path(), workspace.path().join("build")).unwrap();

        let outcome = stage_generated_build_inputs(project.path(), &database, workspace.path());

        assert!(outcome.is_err(), "{outcome:?}");
        assert_eq!(
            std::fs::read_dir(outside.path()).unwrap().count(),
            0,
            "nothing is created in the directory the link names"
        );
    }

    #[test]
    fn generated_input_staging_rejects_databases_outside_the_project() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let foreign = tempfile::tempdir().unwrap();
        let database = foreign.path().join("compile_commands.json");
        std::fs::write(&database, "[]").unwrap();
        assert!(
            stage_generated_build_inputs(project.path(), &database, workspace.path()).is_err(),
            "a database outside the project must not drive staging"
        );
    }

    #[cfg(unix)]
    #[test]
    fn generated_input_staging_refuses_symlinked_referenced_sources() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let build = project.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("evil.c"),
            "int main(void) { return 0; }\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.path().join("evil.c"), build.join("gen.c")).unwrap();
        let database = build.join("compile_commands.json");
        std::fs::write(
            &database,
            serde_json::json!([
                {
                    "directory": &build,
                    "file": build.join("gen.c"),
                    "arguments": ["cc", "-c", build.join("gen.c")]
                }
            ])
            .to_string(),
        )
        .unwrap();
        assert!(
            stage_generated_build_inputs(project.path(), &database, workspace.path()).is_err(),
            "a symlinked referenced source must fail closed"
        );
        assert!(!workspace.path().join("build/gen.c").exists());
    }

    #[cfg(unix)]
    #[test]
    fn generated_input_staging_refuses_an_intermediate_symlink_directory() {
        // The referenced file itself is a regular file; the directory on its
        // path is a symlink out of the build tree. A final-component-only
        // check passes this shape, and `fs::copy` would follow the link, so
        // the whole path must be resolved and contained (VULN-003).
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let build = project.path().join("build");
        std::fs::create_dir_all(&build).unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(
            outside.path().join("generated.c"),
            "int main(void) { return 0; }\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(outside.path(), build.join("gen")).unwrap();
        let database = build.join("compile_commands.json");
        std::fs::write(
            &database,
            serde_json::json!([
                {
                    "directory": &build,
                    "file": build.join("gen/generated.c"),
                    "arguments": ["cc", "-c", build.join("gen/generated.c")]
                }
            ])
            .to_string(),
        )
        .unwrap();

        let outcome = stage_generated_build_inputs(project.path(), &database, workspace.path());

        assert!(
            outcome.is_err(),
            "a generated source reached through an intermediate symlink outside the build \
             directory must fail closed"
        );
        assert!(!workspace.path().join("build/gen/generated.c").exists());
        assert!(
            !workspace.path().join("build/gen").exists(),
            "no byte of the outside tree may land in the workspace"
        );
    }
}

#[cfg(test)]
mod target_seed_tests {
    use super::generate_target_seeds;

    fn names(target: &str) -> Vec<String> {
        generate_target_seeds(target)
            .into_iter()
            .map(|(_, name)| name)
            .collect()
    }

    /// "parse" names almost every fuzz target and says nothing about the
    /// format: a binary packet parser seeded with JSON text starts from inputs
    /// its length fields misread.
    #[test]
    fn a_parser_that_does_not_name_a_format_gets_format_neutral_seeds() {
        let seeds = names("parse_packet");
        assert!(seeds.contains(&"seed_null_byte".to_owned()), "{seeds:?}");
        assert!(
            !seeds.iter().any(|name| name == "seed_empty_obj"),
            "{seeds:?}"
        );
    }

    #[test]
    fn a_target_that_names_json_keeps_json_seeds() {
        for target in ["parse_json", "json_number", "JsonDecode"] {
            let seeds = names(target);
            assert!(
                seeds.contains(&"seed_empty_obj".to_owned()),
                "{target}: {seeds:?}"
            );
        }
    }
}

#[cfg(test)]
mod stale_staging_tests {
    use super::copy_project_sources;

    #[test]
    fn restaging_drops_files_the_project_no_longer_has() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("lib")).unwrap();
        std::fs::write(project.path().join("keep.c"), "int keep(void){return 0;}").unwrap();
        std::fs::write(project.path().join("old.c"), "int main(void){return 0;}").unwrap();
        std::fs::write(project.path().join("lib/old.h"), "int old(void);").unwrap();
        copy_project_sources(project.path(), workspace.path());
        assert!(workspace.path().join("old.c").is_file());

        std::fs::create_dir(workspace.path().join("corpus")).unwrap();
        std::fs::write(workspace.path().join("corpus/seed"), "x").unwrap();
        std::fs::write(workspace.path().join("harness.c"), "h").unwrap();
        std::fs::write(workspace.path().join("harness.source"), "h").unwrap();

        std::fs::remove_file(project.path().join("old.c")).unwrap();
        std::fs::remove_file(project.path().join("lib/old.h")).unwrap();
        std::fs::write(project.path().join("new.c"), "int fresh(void){return 1;}").unwrap();
        copy_project_sources(project.path(), workspace.path());

        assert!(!workspace.path().join("old.c").exists());
        assert!(!workspace.path().join("lib").exists(), "emptied directory");
        assert!(workspace.path().join("keep.c").is_file());
        assert!(workspace.path().join("new.c").is_file());
        for owned in ["corpus/seed", "harness.c", "harness.source"] {
            assert!(workspace.path().join(owned).is_file(), "{owned} is kept");
        }
    }

    #[cfg(unix)]
    #[test]
    fn restaging_never_follows_a_link_out_of_the_workspace() {
        let project = tempfile::tempdir().unwrap();
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir(project.path().join("sub")).unwrap();
        std::fs::write(project.path().join("sub/gone.c"), "int g(void){return 0;}").unwrap();
        copy_project_sources(project.path(), workspace.path());

        std::fs::write(outside.path().join("gone.c"), "precious").unwrap();
        std::fs::remove_dir_all(workspace.path().join("sub")).unwrap();
        std::os::unix::fs::symlink(outside.path(), workspace.path().join("sub")).unwrap();
        std::fs::remove_file(project.path().join("sub/gone.c")).unwrap();
        copy_project_sources(project.path(), workspace.path());

        assert_eq!(
            std::fs::read_to_string(outside.path().join("gone.c")).unwrap(),
            "precious"
        );
    }

    #[cfg(unix)]
    #[test]
    fn container_input_path_preserves_subpath_when_workspace_ancestor_is_symlinked() {
        let root = tempfile::tempdir().unwrap();
        let real_parent = root.path().join("real-parent");
        let real_workspace = real_parent.join("workspace");
        let staged = real_workspace.join("runs/run-1/input/harness");
        std::fs::create_dir_all(staged.parent().unwrap()).unwrap();
        std::fs::write(&staged, b"bin").unwrap();
        let canonical_staged = std::fs::canonicalize(&staged).unwrap();

        let symlink_parent = root.path().join("symlink-parent");
        std::os::unix::fs::symlink(&real_parent, &symlink_parent).unwrap();
        let symlink_workspace = symlink_parent.join("workspace");

        assert_eq!(
            super::container_input_path(&symlink_workspace, &canonical_staged),
            "/work/runs/run-1/input/harness"
        );
    }
}
