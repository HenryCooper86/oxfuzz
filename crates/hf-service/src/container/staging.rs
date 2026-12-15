//! Approval-to-execution integrity.
//!
//! A human approves a specific harness revision. This module stages that exact
//! source and binary into a run-owned input directory, records their digests,
//! and re-verifies them immediately before launch. If anything changed between
//! approval and execution, the run fails closed rather than fuzzing something
//! the operator never saw.

use std::path::{Component, Path, PathBuf};

use hf_core::error::ClassifiedError;
use hf_core::harness::Harness;
use hf_core::runtime::RuntimeAdapter;
use hf_runtime::SANDBOX_IMAGE;
use hf_storage::RunRecord;
use uuid::Uuid;

use super::workspace::{
    ensure_workspace_directory, resolve_workspace_directory, run_output_relative, workspace_root,
};
use super::{harness_binary_name, is_regular_file, EXACT_DOCKER_IMAGE_REV_PREFIX};

/// Immutable inputs and writable evidence location prepared for one run.
pub(super) struct RunArtifacts {
    pub(super) input_host: PathBuf,
    pub(super) binary_host: PathBuf,
    pub(super) source_host: PathBuf,
    pub(super) corpus_host: PathBuf,
    pub(super) initial_corpus_host: PathBuf,
    pub(super) source_context_host: PathBuf,
    pub(super) corpus_relative: PathBuf,
    pub(super) binary_container: String,
    pub(super) corpus_container: String,
    pub(super) output_host: PathBuf,
    pub(super) output_container: String,
    pub(super) output_relative: PathBuf,
    pub(super) source_sha256: String,
    pub(super) binary_sha256: String,
    /// The staged AFL++ `CmpLog` companion binary (`<binary>.cmplog` beside the
    /// staged main binary) and its digest, present exactly when the run
    /// carries `FuzzRunConfig.cmplog`. The retained-inputs manifest covers it,
    /// so a replay re-executes with the identical companion.
    pub(super) cmplog_binary_host: Option<PathBuf>,
    pub(super) cmplog_binary_sha256: Option<String>,
}

/// Provenance of a replayed run: the original run it re-executes and the exact
/// RNG seed that run recorded. Threaded from `replay_run` into the normal run
/// path so the replayed run's persisted config pins the same seed and links
/// back to the original run.
#[derive(Clone)]
pub(super) struct ReplayProvenance {
    pub(super) original_run_id: Uuid,
    pub(super) seed: u64,
    pub(super) input_manifest_sha256: Option<String>,
    pub(super) inputs: super::run::ReplayInputs,
}

/// Compute a full SHA-256 digest without loading a potentially large binary in
/// memory.
pub(super) fn sha256_file(path: &Path) -> Result<String, ClassifiedError> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;

    let mut file = std::fs::File::open(path).map_err(|e| {
        ClassifiedError::Validation(format!("read run artifact {}: {e}", path.display()))
    })?;
    let mut digest = Sha256::new();
    let mut chunk = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut chunk).map_err(|e| {
            ClassifiedError::Validation(format!("hash run artifact {}: {e}", path.display()))
        })?;
        if read == 0 {
            break;
        }
        digest.update(&chunk[..read]);
    }
    Ok(format!("{:x}", digest.finalize()))
}

/// Move a persisted live-corpus file out of view before its database row is
/// deleted. The caller can atomically restore the returned path if the database
/// mutation fails.
pub(super) fn quarantine_corpus_entry(
    path: &Path,
    expected_sha256: &str,
) -> Result<Option<PathBuf>, ClassifiedError> {
    let root = workspace_root();
    let relative = path.strip_prefix(&root).map_err(|_| {
        ClassifiedError::Validation(format!(
            "persisted corpus path is outside the managed workspace: {}",
            path.display()
        ))
    })?;
    if relative.is_absolute()
        || !relative
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return Err(ClassifiedError::Validation(format!(
            "persisted corpus path is unsafe: {}",
            path.display()
        )));
    }
    let parent_relative = relative.parent().ok_or_else(|| {
        ClassifiedError::Validation(format!(
            "persisted corpus path has no parent: {}",
            path.display()
        ))
    })?;
    let parent = resolve_workspace_directory(&root, parent_relative)?;
    if parent.file_name().and_then(|name| name.to_str()) != Some("corpus") {
        return Err(ClassifiedError::Validation(format!(
            "persisted corpus path is not in a retained corpus directory: {}",
            path.display()
        )));
    }

    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ClassifiedError::Validation(format!(
                "inspect persisted corpus entry {}: {error}",
                path.display()
            )));
        }
    };
    if !metadata.file_type().is_file()
        || metadata.len() > hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes
    {
        return Err(ClassifiedError::Validation(format!(
            "persisted corpus entry is not a bounded regular file: {}",
            path.display()
        )));
    }

    let quarantined = parent.join(format!(".oxfuzz-delete-{}", Uuid::new_v4()));
    std::fs::rename(path, &quarantined).map_err(|error| {
        ClassifiedError::Internal(format!(
            "quarantine corpus entry {}: {error}",
            path.display()
        ))
    })?;
    let quarantined_metadata = std::fs::symlink_metadata(&quarantined);
    let actual_sha256 = match quarantined_metadata {
        Ok(metadata)
            if metadata.file_type().is_file()
                && metadata.len() <= hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes =>
        {
            sha256_file(&quarantined)
        }
        Ok(_) => Err(ClassifiedError::Validation(
            "quarantined corpus entry is not a bounded regular file".to_owned(),
        )),
        Err(error) => Err(ClassifiedError::Validation(format!(
            "inspect quarantined corpus entry: {error}"
        ))),
    };
    let actual_sha256 = match actual_sha256 {
        Ok(actual_sha256) => actual_sha256,
        Err(error) => {
            let restore = std::fs::rename(&quarantined, path);
            let suffix = restore.err().map_or_else(String::new, |restore_error| {
                format!("; restore failed: {restore_error}")
            });
            return Err(ClassifiedError::Validation(format!("{error}{suffix}")));
        }
    };
    if actual_sha256 != expected_sha256 {
        let restore = std::fs::rename(&quarantined, path);
        let suffix = restore
            .err()
            .map_or_else(String::new, |error| format!("; restore failed: {error}"));
        return Err(ClassifiedError::Validation(format!(
            "persisted corpus content no longer matches {expected_sha256}{suffix}"
        )));
    }
    Ok(Some(quarantined))
}

/// Independently verifiable components of one immutable run context.
#[derive(Debug)]
pub(super) struct RunContextDigests {
    combined: String,
    source: String,
    corpus: String,
    sandbox: String,
}

pub(super) fn retain_run_context(run: &mut RunRecord, context: RunContextDigests) {
    run.context_rev = Some(context.combined);
    run.source_rev = Some(context.source);
    run.corpus_rev = Some(context.corpus);
    run.sandbox_rev = Some(format!(
        "{EXACT_DOCKER_IMAGE_REV_PREFIX}{}",
        context.sandbox
    ));
}

/// Digest the immutable comparison context for a coverage run: staged target
/// sources, the starting corpus, and the exact sandbox image identifier.
///
/// The walk is deliberately limited to build inputs staged by
/// `copy_project_sources` plus the corpus. Symlinks and unexpectedly large
/// trees fail closed so an untrusted workspace cannot turn regression
/// bookkeeping into an unbounded host traversal.
/// Directories directly under the workspace root that hold something other
/// than staged build input: the corpus and the Rust crate tree have their own
/// passes, and the rest is run output or a generated scaffold rather than
/// project source. A project directory of the same name deeper in the tree
/// (`lib/fuzz`, `lib/src`) is build input: the harness links it.
const NON_BUILD_INPUT_DIRS: [&str; 6] = ["corpus", "src", "out", "runs", "fuzz", "target"];

/// Collect staged C/C++ build inputs and Rust crate manifests anywhere under
/// the workspace, at their workspace-relative paths.
///
/// Recursive because `copy_project_sources` preserves the project's directory
/// layout: a flat scan of the workspace root would digest only the files that
/// happen to sit at the top level and silently stop covering the rest, which
/// would leave run provenance asserting more than it checked. Symlinks fail
/// closed for the same reason they do in `collect_context_paths`.
fn collect_build_inputs(
    root: &Path,
    directory: &Path,
    paths: &mut Vec<PathBuf>,
) -> Result<(), ClassifiedError> {
    let mut entries = std::fs::read_dir(directory)
        .map_err(|error| {
            ClassifiedError::Validation(format!(
                "read comparison context {}: {error}",
                directory.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            ClassifiedError::Validation(format!("read comparison context entry: {error}"))
        })?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| {
            ClassifiedError::Validation(format!(
                "inspect comparison context {}: {error}",
                path.display()
            ))
        })?;
        if kind.is_symlink() {
            return Err(ClassifiedError::Validation(format!(
                "comparison context contains a symlink: {}",
                path.display()
            )));
        }
        let name = entry.file_name();
        if kind.is_dir() {
            if directory == root
                && NON_BUILD_INPUT_DIRS
                    .iter()
                    .any(|skipped| std::ffi::OsStr::new(skipped) == name)
            {
                continue;
            }
            collect_build_inputs(root, &path, paths)?;
            continue;
        }
        if !kind.is_file() {
            continue;
        }
        let name = name.to_string_lossy();
        let extension = path.extension().and_then(|value| value.to_str());
        let is_source = matches!(extension, Some("c" | "h" | "cc" | "cpp" | "cxx" | "hpp"))
            && !name.starts_with("harness.");
        // A staged Go module: its sources and module files, and the
        // package's own test files when the harness is a marker that
        // compiles them. The harness file oxfuzz writes is retained as the
        // harness source, not as project input.
        let is_go_input = matches!(extension, Some("go"))
            && name != hf_harness::go_native::HARNESS_FILE
            || matches!(name.as_ref(), "go.mod" | "go.sum");
        // A staged Python module. The generated script is the harness
        // source, not project input.
        let is_python_input = matches!(extension, Some("py")) && !name.starts_with("harness.");
        // A staged Java source, likewise without the generated class, and
        // the vendored jars the build compiles against.
        let is_java_input = matches!(extension, Some("java"))
            && name != hf_harness::jvm_jazzer::HARNESS_FILE
            || path
                .strip_prefix(root)
                .is_ok_and(hf_harness::jvm_jazzer::is_vendored_library);
        if is_source
            || is_go_input
            || is_python_input
            || is_java_input
            || matches!(name.as_ref(), "Cargo.toml" | "Cargo.lock")
        {
            paths.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
        }
    }
    Ok(())
}

/// Directories at the workspace root that oxfuzz writes: run input and
/// output, engine state, and analysis results. A staged Node.js project is
/// retained around them.
const WORKSPACE_OWNED_DIRS: [&str; 9] = [
    "corpus",
    "out",
    "runs",
    "fuzz",
    "target",
    "semgrep",
    "semgrep-held",
    "journal",
    "function-coverage",
];

/// Collect a staged Node.js project's manifest, modules, and JSON files at
/// their workspace-relative paths. The project's own `src` and `build`-like
/// directories are part of it, so only the workspace's own root directories
/// are passed over, along with the generated harness, hidden root entries
/// (workspace bookkeeping), and the package tree, which has its own pass.
fn collect_javascript_inputs(
    root: &Path,
    directory: &Path,
    paths: &mut Vec<PathBuf>,
) -> Result<(), ClassifiedError> {
    let at_root = directory == root;
    let mut entries = std::fs::read_dir(directory)
        .map_err(|error| {
            ClassifiedError::Validation(format!(
                "read comparison context {}: {error}",
                directory.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            ClassifiedError::Validation(format!("read comparison context entry: {error}"))
        })?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| {
            ClassifiedError::Validation(format!(
                "inspect comparison context {}: {error}",
                path.display()
            ))
        })?;
        if kind.is_symlink() {
            return Err(ClassifiedError::Validation(format!(
                "comparison context contains a symlink: {}",
                path.display()
            )));
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if at_root && name.starts_with('.') {
            continue;
        }
        if kind.is_dir() {
            let owned = at_root && WORKSPACE_OWNED_DIRS.contains(&name.as_ref());
            if !owned && name != hf_harness::js_jazzer::DEPENDENCIES_DIR {
                collect_javascript_inputs(root, &path, paths)?;
            }
            continue;
        }
        let is_input = path
            .extension()
            .and_then(|value| value.to_str())
            .is_some_and(|extension| {
                extension == "json" || hf_harness::js_jazzer::MODULE_EXTENSIONS.contains(&extension)
            });
        if kind.is_file() && is_input && name != hf_harness::js_jazzer::HARNESS_FILE {
            paths.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
        }
    }
    Ok(())
}

const MAX_RUN_CONTEXT_FILES: usize = 100_000;
const MAX_RUN_CONTEXT_BYTES: u64 = 16 * 1024 * 1024 * 1024;

fn collect_context_paths(
    root: &Path,
    directory: &Path,
    recursive: bool,
    paths: &mut Vec<PathBuf>,
) -> Result<(), ClassifiedError> {
    if !directory.exists() {
        return Ok(());
    }
    let metadata = std::fs::symlink_metadata(directory).map_err(|error| {
        ClassifiedError::Validation(format!(
            "inspect comparison context {}: {error}",
            directory.display()
        ))
    })?;
    if !metadata.file_type().is_dir() {
        return Err(ClassifiedError::Validation(format!(
            "comparison context contains a non-directory component: {}",
            directory.display()
        )));
    }
    let mut entries = std::fs::read_dir(directory)
        .map_err(|error| {
            ClassifiedError::Validation(format!(
                "read comparison context {}: {error}",
                directory.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| {
            ClassifiedError::Validation(format!("read comparison context entry: {error}"))
        })?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type().map_err(|error| {
            ClassifiedError::Validation(format!(
                "inspect comparison context {}: {error}",
                path.display()
            ))
        })?;
        if kind.is_symlink() {
            return Err(ClassifiedError::Validation(format!(
                "comparison context contains a symlink: {}",
                path.display()
            )));
        }
        if kind.is_dir() {
            if recursive {
                collect_context_paths(root, &path, true, paths)?;
            }
        } else if kind.is_file() {
            paths.push(path.strip_prefix(root).unwrap_or(&path).to_path_buf());
        }
    }
    Ok(())
}

fn source_context_paths(root: &Path) -> Result<Vec<PathBuf>, ClassifiedError> {
    let metadata = std::fs::symlink_metadata(root).map_err(|error| {
        ClassifiedError::Validation(format!("inspect source context directory: {error}"))
    })?;
    if !metadata.file_type().is_dir() {
        return Err(ClassifiedError::Validation(
            "source context is not a directory".to_owned(),
        ));
    }
    let mut paths = Vec::new();
    collect_build_inputs(root, root, &mut paths)?;
    collect_context_paths(root, &root.join("src"), true, &mut paths)?;
    // The Python packages a project carries, with the data files they ship.
    collect_context_paths(
        root,
        &root.join(hf_harness::python_atheris::VENDORED_PACKAGES_DIR),
        true,
        &mut paths,
    )?;
    if is_regular_file(&root.join(hf_harness::js_jazzer::MANIFEST_FILE)) {
        collect_javascript_inputs(root, root, &mut paths)?;
        collect_context_paths(
            root,
            &root.join(hf_harness::js_jazzer::DEPENDENCIES_DIR),
            true,
            &mut paths,
        )?;
    }
    paths.sort();
    paths.dedup();
    if paths.len() > MAX_RUN_CONTEXT_FILES {
        return Err(ClassifiedError::Validation(format!(
            "source context exceeds {MAX_RUN_CONTEXT_FILES} files"
        )));
    }
    Ok(paths)
}

fn capture_source_context(root: &Path, destination: &Path) -> Result<(), ClassifiedError> {
    let mut remaining = MAX_RUN_CONTEXT_BYTES;
    for relative in source_context_paths(root)? {
        let output = destination.join(&relative);
        if let Some(parent) = output.parent() {
            std::fs::create_dir_all(parent).map_err(|error| {
                ClassifiedError::Internal(format!(
                    "create retained source context directory: {error}"
                ))
            })?;
        }
        remaining -= copy_source_context_file(&root.join(relative), &output, remaining)?;
    }
    Ok(())
}

fn copy_source_context_file(
    source: &Path,
    destination: &Path,
    maximum_bytes: u64,
) -> Result<u64, ClassifiedError> {
    use std::io::Read as _;

    let metadata = std::fs::symlink_metadata(source).map_err(|error| {
        ClassifiedError::Validation(format!("inspect source context file: {error}"))
    })?;
    if !metadata.file_type().is_file() {
        return Err(ClassifiedError::Validation(
            "source context input is not a regular file".to_owned(),
        ));
    }
    let input = std::fs::File::open(source).map_err(|error| {
        ClassifiedError::Validation(format!("open source context file: {error}"))
    })?;
    let opened = input.metadata().map_err(|error| {
        ClassifiedError::Validation(format!("inspect opened source context file: {error}"))
    })?;
    if !opened.file_type().is_file() {
        return Err(ClassifiedError::Validation(
            "opened source context input is not a regular file".to_owned(),
        ));
    }
    if opened.len() > maximum_bytes {
        return Err(ClassifiedError::Validation(
            "source context exceeds remaining byte budget".to_owned(),
        ));
    }
    let mut output = std::fs::File::create_new(destination).map_err(|error| {
        ClassifiedError::Internal(format!("create retained source context file: {error}"))
    })?;
    let copied = std::io::copy(&mut input.take(maximum_bytes + 1), &mut output)
        .map_err(|error| ClassifiedError::Internal(format!("copy source context file: {error}")))?;
    if copied > maximum_bytes {
        return Err(ClassifiedError::Validation(
            "source context exceeds remaining byte budget".to_owned(),
        ));
    }
    Ok(copied)
}

#[cfg(any(test, feature = "patch-to-proof"))]
pub(super) fn run_context_digests(
    workspace: &Path,
    sandbox_image_sha256: &str,
) -> Result<RunContextDigests, ClassifiedError> {
    context_digests(workspace, &workspace.join("corpus"), sandbox_image_sha256)
}

/// Hash captured source context and starting corpus, never their mutable live trees.
pub(super) fn captured_run_context_digests(
    source_context: &Path,
    captured_corpus: &Path,
    sandbox_image_sha256: &str,
) -> Result<RunContextDigests, ClassifiedError> {
    let metadata = std::fs::symlink_metadata(captured_corpus).map_err(|error| {
        ClassifiedError::Validation(format!("inspect retained starting corpus: {error}"))
    })?;
    if !metadata.file_type().is_dir() {
        return Err(ClassifiedError::Validation(
            "retained starting corpus is not a directory".to_owned(),
        ));
    }
    context_digests(source_context, captured_corpus, sandbox_image_sha256)
}

fn context_digests(
    workspace: &Path,
    corpus_directory: &Path,
    sandbox_image_sha256: &str,
) -> Result<RunContextDigests, ClassifiedError> {
    use sha2::{Digest, Sha256};
    use std::io::Read as _;

    if sandbox_image_sha256.len() != 64
        || !sandbox_image_sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(ClassifiedError::Validation(
            "sandbox image digest must be 64 lowercase hexadecimal characters".to_owned(),
        ));
    }

    let mut relative_paths = source_context_paths(workspace)?;
    let mut corpus_paths = Vec::new();
    collect_context_paths(corpus_directory, corpus_directory, false, &mut corpus_paths)?;
    relative_paths.extend(
        corpus_paths
            .into_iter()
            .map(|path| Path::new("corpus").join(path)),
    );
    relative_paths.sort();
    relative_paths.dedup();
    if relative_paths.len() > MAX_RUN_CONTEXT_FILES {
        return Err(ClassifiedError::Validation(format!(
            "comparison context exceeds {MAX_RUN_CONTEXT_FILES} files"
        )));
    }

    let mut combined_digest = Sha256::new();
    combined_digest.update(b"oxfuzz-run-context-v1\0");
    combined_digest.update(sandbox_image_sha256.as_bytes());
    combined_digest.update(b"\0");
    let mut source_digest = Sha256::new();
    source_digest.update(b"oxfuzz-run-source-v1\0");
    let mut corpus_digest = Sha256::new();
    corpus_digest.update(b"oxfuzz-run-corpus-v1\0");
    let mut total_bytes = 0_u64;
    let mut chunk = [0_u8; 64 * 1024];
    for relative in relative_paths {
        let path = match relative.strip_prefix("corpus") {
            Ok(corpus_path) => corpus_directory.join(corpus_path),
            Err(_) => workspace.join(&relative),
        };
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            ClassifiedError::Validation(format!(
                "inspect comparison input {}: {error}",
                path.display()
            ))
        })?;
        if !metadata.file_type().is_file() {
            return Err(ClassifiedError::Validation(format!(
                "comparison input is not a regular file: {}",
                path.display()
            )));
        }
        total_bytes = total_bytes.checked_add(metadata.len()).ok_or_else(|| {
            ClassifiedError::Validation("comparison context size overflow".to_owned())
        })?;
        if total_bytes > MAX_RUN_CONTEXT_BYTES {
            return Err(ClassifiedError::Validation(format!(
                "comparison context exceeds {MAX_RUN_CONTEXT_BYTES} bytes"
            )));
        }
        let component_digest = if relative.starts_with("corpus") {
            &mut corpus_digest
        } else {
            &mut source_digest
        };
        combined_digest.update(relative.to_string_lossy().as_bytes());
        combined_digest.update(b"\0");
        component_digest.update(relative.to_string_lossy().as_bytes());
        component_digest.update(b"\0");
        let mut file = std::fs::File::open(&path).map_err(|error| {
            ClassifiedError::Validation(format!(
                "read comparison input {}: {error}",
                path.display()
            ))
        })?;
        loop {
            let read = file.read(&mut chunk).map_err(|error| {
                ClassifiedError::Validation(format!(
                    "hash comparison input {}: {error}",
                    path.display()
                ))
            })?;
            if read == 0 {
                break;
            }
            combined_digest.update(&chunk[..read]);
            component_digest.update(&chunk[..read]);
        }
        combined_digest.update(b"\0");
        component_digest.update(b"\0");
    }
    Ok(RunContextDigests {
        combined: format!("{:x}", combined_digest.finalize()),
        source: format!("{:x}", source_digest.finalize()),
        corpus: format!("{:x}", corpus_digest.finalize()),
        sandbox: sandbox_image_sha256.to_owned(),
    })
}

/// Just the source component of [`run_context_digests`], for the remediation
/// pre-flight that revalidates a patch candidate against the run's retained
/// source revision without recomputing the corpus or sandbox components.
#[cfg(feature = "patch-to-proof")]
pub(crate) fn run_context_source_digest(
    workspace: &Path,
    sandbox_image_sha256: &str,
) -> Result<String, ClassifiedError> {
    Ok(run_context_digests(workspace, sandbox_image_sha256)?.source)
}

/// Total byte ceiling for one copied AFL++ resume tree. The resumed run still
/// has to fit the 64 MiB retained-evidence budget alongside this tree, so the
/// copy holds half of it; a session beyond that fails loud instead of
/// silently dropping AFL-internal state.
pub(super) const MAX_AFL_RESUME_TREE_BYTES: u64 = 32 * 1024 * 1024;

/// File-count ceiling for one copied AFL++ resume tree, mirroring the run
/// context walk's bound.
pub(super) const MAX_AFL_RESUME_TREE_FILES: usize = 100_000;

/// Whether an output tree holds resumable AFL++ session state: at least one
/// instance directory (`default`, `main`, `sK`, ...) with a `fuzzer_stats`
/// snapshot and a queue -- either `queue/` or the `_resume/` staging dir an
/// interrupted in-place import leaves behind. Only real directories and files
/// qualify; anything else is simply not a donor.
pub(super) fn afl_tree_has_session(tree: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(tree) else {
        return false;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if !kind.is_dir() {
            continue;
        }
        let instance = entry.path();
        let stats = instance.join(hf_engine::afl::AFL_FUZZER_STATS_FILE);
        let has_stats = std::fs::symlink_metadata(&stats)
            .map(|metadata| metadata.file_type().is_file())
            .unwrap_or(false);
        let has_queue = ["queue", "_resume"].iter().any(|name| {
            std::fs::symlink_metadata(instance.join(name))
                .map(|metadata| metadata.file_type().is_dir())
                .unwrap_or(false)
        });
        if has_stats && has_queue {
            return true;
        }
    }
    false
}

/// Copy one donor AFL++ output tree's ordinary filenames and file contents
/// verbatim into a fresh run output directory, within the byte/file ceilings.
///
/// The copy is what `afl-fuzz` resumes against under `AFL_AUTORESUME`:
/// instance queues (queue position and `.state` bookkeeping), `fuzzer_stats`
/// (the per-instance resume trigger), crashes/hangs, and any `_resume`
/// staging left by an interrupted import. Symlinks and non-regular files fail
/// closed, and the tree must fit [`MAX_AFL_RESUME_TREE_BYTES`] and
/// [`MAX_AFL_RESUME_TREE_FILES`] -- beyond that the operator gets an error
/// naming the ceiling rather than a silently cold-started run.
/// NTFS named streams are not AFL session data and are not copied. Each file
/// is opened once, copied within the remaining byte budget, and checked for
/// excess data; destination files must not already exist.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] for an unsafe or over-budget donor
/// tree, and [`ClassifiedError::Internal`] for copy failures.
pub(super) fn copy_afl_resume_tree(donor: &Path, output: &Path) -> Result<(), ClassifiedError> {
    let mut remaining_bytes = MAX_AFL_RESUME_TREE_BYTES;
    let mut remaining_files = MAX_AFL_RESUME_TREE_FILES;
    let mut stack = vec![(donor.to_path_buf(), output.to_path_buf())];
    while let Some((from, to)) = stack.pop() {
        let mut read = std::fs::read_dir(&from).map_err(|error| {
            ClassifiedError::Internal(format!(
                "read AFL++ resume tree {}: {error}",
                from.display()
            ))
        })?;
        let mut entries = Vec::new();
        for entry in &mut read {
            let entry = entry.map_err(|error| {
                ClassifiedError::Internal(format!("read AFL++ resume tree entry: {error}"))
            })?;
            entries.push(entry);
        }
        entries.sort_by_key(std::fs::DirEntry::file_name);
        for entry in entries {
            let source = entry.path();
            let kind = entry.file_type().map_err(|error| {
                ClassifiedError::Internal(format!(
                    "inspect AFL++ resume tree entry {}: {error}",
                    source.display()
                ))
            })?;
            let target = to.join(entry.file_name());
            if kind.is_symlink() || (!kind.is_dir() && !kind.is_file()) {
                return Err(ClassifiedError::Validation(format!(
                    "AFL++ resume tree contains a symlink or non-regular entry: {}",
                    source.display()
                )));
            }
            if kind.is_dir() {
                std::fs::create_dir(&target).map_err(|error| {
                    ClassifiedError::Internal(format!(
                        "create resumed output directory {}: {error}",
                        target.display()
                    ))
                })?;
                stack.push((source, target));
                continue;
            }
            if remaining_files == 0 {
                return Err(ClassifiedError::Validation(format!(
                    "AFL++ resume tree exceeds {MAX_AFL_RESUME_TREE_FILES} files"
                )));
            }
            remaining_files -= 1;
            remaining_bytes -= copy_afl_resume_file(&source, &target, remaining_bytes)?;
        }
    }
    Ok(())
}

fn afl_resume_byte_ceiling_error() -> ClassifiedError {
    ClassifiedError::Validation(format!(
        "AFL++ resume tree exceeds the {MAX_AFL_RESUME_TREE_BYTES}-byte ceiling"
    ))
}

fn copy_afl_resume_file(
    source: &Path,
    target: &Path,
    remaining_bytes: u64,
) -> Result<u64, ClassifiedError> {
    let mut input = std::fs::File::open(source).map_err(|error| {
        ClassifiedError::Internal(format!(
            "open AFL++ resume tree file {}: {error}",
            source.display()
        ))
    })?;
    let metadata = input.metadata().map_err(|error| {
        ClassifiedError::Internal(format!(
            "inspect opened AFL++ resume tree file {}: {error}",
            source.display()
        ))
    })?;
    if !metadata.is_file() {
        return Err(ClassifiedError::Validation(format!(
            "opened AFL++ resume tree entry is not a regular file: {}",
            source.display()
        )));
    }
    if metadata.len() > remaining_bytes {
        return Err(afl_resume_byte_ceiling_error());
    }
    let mut output = std::fs::File::create_new(target).map_err(|error| {
        ClassifiedError::Internal(format!(
            "create AFL++ resume tree file {}: {error}",
            target.display()
        ))
    })?;
    let copied = copy_afl_resume_contents(&mut input, &mut output, remaining_bytes)?;
    output
        .set_permissions(metadata.permissions())
        .map_err(|error| {
            ClassifiedError::Internal(format!(
                "set AFL++ resume tree file permissions {}: {error}",
                target.display()
            ))
        })?;
    Ok(copied)
}

fn copy_afl_resume_contents(
    input: &mut impl std::io::Read,
    output: &mut impl std::io::Write,
    remaining_bytes: u64,
) -> Result<u64, ClassifiedError> {
    let mut bounded = std::io::Read::take(&mut *input, remaining_bytes);
    let copied = std::io::copy(&mut bounded, output).map_err(|error| {
        ClassifiedError::Internal(format!("copy AFL++ resume tree file contents: {error}"))
    })?;
    let mut excess = [0_u8];
    if input.read(&mut excess).map_err(|error| {
        ClassifiedError::Internal(format!("check AFL++ resume tree file length: {error}"))
    })? != 0
    {
        return Err(afl_resume_byte_ceiling_error());
    }
    Ok(copied)
}

/// Find the output tree a resume-enabled AFL++ run should continue: the newest
/// terminal AFL++ campaign run for the same project workspace executing the
/// exact same harness binary (`binary_rev`), with its session tree still on
/// disk. Smoke runs, in-flight runs, other engines, and other harness
/// revisions are never donors; a candidate whose tree is missing or holds no
/// session is skipped for the next one.
///
/// # Errors
/// Returns [`ClassifiedError::Storage`] when the run history cannot be read:
/// resume cannot decide without it, so the run fails rather than guessing.
pub(super) async fn afl_resume_donor(
    store: &hf_storage::Store,
    workspace: &Path,
    project_root: &str,
    binary_sha256: &str,
    current_run_id: Uuid,
) -> Result<Option<(Uuid, PathBuf)>, ClassifiedError> {
    let mut runs = store
        .list_runs(Some(project_root))
        .await
        .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
    // list_runs is newest first; the sort only pins the tie-break.
    runs.sort_by_key(|run| std::cmp::Reverse(run.started_at));
    for run in runs {
        let terminal = matches!(
            run.status,
            hf_storage::RunStatus::Done
                | hf_storage::RunStatus::Failed
                | hf_storage::RunStatus::Cancelled
        );
        if run.id == current_run_id
            || run.engine != hf_core::engine::EngineKind::AflPlusPlus
            || run.kind != hf_storage::RunKind::Campaign
            || !terminal
            || run.binary_rev.as_deref() != Some(binary_sha256)
            || run.evidence_dir.is_none()
        {
            continue;
        }
        // A mismatched or pruned evidence directory is skipped, not fatal:
        // resume searches for *a* usable donor, and the run simply cold-starts
        // when none qualifies.
        let Ok(output) = run_output_dir(workspace, &run) else {
            continue;
        };
        if afl_tree_has_session(&output) {
            return Ok(Some((run.id, output)));
        }
    }
    Ok(None)
}

/// Resolve one runtime image reference before persisting or executing a run.
/// Docker returns a content-addressed `sha256:` ID. Proof-carrying runs reject
/// adapters without an immutable image identity.
pub(super) async fn resolve_run_sandbox_image(
    runtime: &dyn RuntimeAdapter,
) -> Result<hf_core::runtime::ImmutableImageReference, ClassifiedError> {
    runtime
        .resolve_image_reference(SANDBOX_IMAGE)
        .await?
        .ok_or_else(|| {
            ClassifiedError::Sandbox(
                "proof-carrying fuzz runs require an immutable sandbox image identity".to_owned(),
            )
        })
}

/// Copy the exact approved source/binary into a run-owned input directory and
/// create its isolated output directory. The primary workspace is mounted
/// read-only during execution, so these staged inputs cannot be rewritten by
/// the engine.
///
/// `cmplog_companion` is the workspace `CmpLog` companion binary (already
/// verified against the harness revision's recorded digest by the caller) for
/// a run that opted into `CmpLog`; it is staged beside the main binary under
/// the adapter's companion name (`harness.cmplog`) so the AFL++ `-c` path
/// derived from the staged binary resolves.
pub(super) fn stage_run_artifacts(
    workspace: &Path,
    run_id: Uuid,
    source: &str,
    binary: &Path,
    cmplog_companion: Option<&Path>,
) -> Result<RunArtifacts, ClassifiedError> {
    if !is_regular_file(binary) {
        return Err(ClassifiedError::Validation(format!(
            "approved harness binary is not a regular workspace file: {}",
            binary.display()
        )));
    }
    let workspace_root = std::fs::canonicalize(workspace).map_err(|e| {
        ClassifiedError::Validation(format!("resolve workspace {}: {e}", workspace.display()))
    })?;
    let approved_binary = std::fs::canonicalize(binary).map_err(|e| {
        ClassifiedError::Validation(format!(
            "resolve approved harness binary {}: {e}",
            binary.display()
        ))
    })?;
    if !approved_binary.starts_with(&workspace_root) {
        return Err(ClassifiedError::Validation(format!(
            "approved harness binary resolves outside workspace: {}",
            binary.display()
        )));
    }
    let approved_companion = match cmplog_companion {
        Some(companion) => {
            if !is_regular_file(companion) {
                return Err(ClassifiedError::Validation(format!(
                    "CmpLog companion binary is not a regular workspace file: {}",
                    companion.display()
                )));
            }
            let resolved = std::fs::canonicalize(companion).map_err(|e| {
                ClassifiedError::Validation(format!(
                    "resolve CmpLog companion binary {}: {e}",
                    companion.display()
                ))
            })?;
            if !resolved.starts_with(&workspace_root) {
                return Err(ClassifiedError::Validation(format!(
                    "CmpLog companion binary resolves outside workspace: {}",
                    companion.display()
                )));
            }
            Some(resolved)
        }
        None => None,
    };
    let runs_dir = ensure_workspace_directory(workspace, Path::new("runs"))?;
    let run_root = runs_dir.join(run_id.to_string());
    std::fs::create_dir(&run_root).map_err(|e| {
        ClassifiedError::Internal(format!(
            "create unique run directory {}: {e}",
            run_root.display()
        ))
    })?;
    let staged = (|| {
        let input_dir = run_root.join("input");
        let corpus_relative = PathBuf::from("runs")
            .join(run_id.to_string())
            .join("corpus");
        let corpus_host = workspace.join(&corpus_relative);
        let output_relative = run_output_relative(run_id);
        let output_host = workspace.join(&output_relative);
        std::fs::create_dir(&input_dir)
            .map_err(|e| ClassifiedError::Internal(format!("create run input directory: {e}")))?;
        std::fs::create_dir(&corpus_host)
            .map_err(|e| ClassifiedError::Internal(format!("create run corpus directory: {e}")))?;
        std::fs::create_dir(&output_host)
            .map_err(|e| ClassifiedError::Internal(format!("create run output directory: {e}")))?;

        let binary_host = input_dir.join("harness");
        std::fs::copy(&approved_binary, &binary_host).map_err(|e| {
            ClassifiedError::Validation(format!(
                "stage approved harness binary {}: {e}",
                binary.display()
            ))
        })?;
        let source_host = input_dir.join("harness.source");
        std::fs::write(&source_host, source).map_err(|e| {
            ClassifiedError::Internal(format!("stage approved harness source: {e}"))
        })?;
        let cmplog_binary_host = match approved_companion {
            Some(companion) => {
                let staged =
                    input_dir.join(format!("harness{}", hf_engine::afl::CMPLOG_BINARY_SUFFIX));
                std::fs::copy(&companion, &staged).map_err(|e| {
                    ClassifiedError::Validation(format!(
                        "stage CmpLog companion binary {}: {e}",
                        companion.display()
                    ))
                })?;
                Some(staged)
            }
            None => None,
        };

        let live_corpus = ensure_workspace_directory(workspace, Path::new("corpus"))?;
        let initial_corpus_host = input_dir.join("corpus");
        std::fs::create_dir(&initial_corpus_host).map_err(|e| {
            ClassifiedError::Internal(format!("create retained corpus directory: {e}"))
        })?;
        hf_corpus::snapshot(&live_corpus, &initial_corpus_host)?;
        hf_corpus::snapshot(&initial_corpus_host, &corpus_host)?;

        let source_context_host = input_dir.join("source-context");
        std::fs::create_dir(&source_context_host).map_err(|error| {
            ClassifiedError::Internal(format!("create retained source context: {error}"))
        })?;
        capture_source_context(workspace, &source_context_host)?;

        let source_sha256 = sha256_file(&source_host)?;
        let binary_sha256 = sha256_file(&binary_host)?;
        let cmplog_binary_sha256 = match &cmplog_binary_host {
            Some(companion) => Some(sha256_file(companion)?),
            None => None,
        };
        let run_container_root = format!("/work/runs/{run_id}");
        Ok(RunArtifacts {
            input_host: input_dir,
            binary_host,
            source_host,
            corpus_host,
            initial_corpus_host,
            source_context_host,
            corpus_relative,
            binary_container: format!("{run_container_root}/input/harness"),
            corpus_container: format!("{run_container_root}/corpus"),
            output_host,
            output_container: format!("{run_container_root}/out"),
            output_relative,
            source_sha256,
            binary_sha256,
            cmplog_binary_host,
            cmplog_binary_sha256,
        })
    })();
    if staged.is_err() {
        if let Err(error) = std::fs::remove_dir_all(&run_root) {
            tracing::warn!(%error, "failed to remove unreferenced run staging directory");
        }
    }
    staged
}

/// Create a new writable run around verified retained historical inputs.
pub(super) fn stage_replay_artifacts(
    workspace: &Path,
    run_id: Uuid,
    original_id: Uuid,
    config: &hf_core::engine::FuzzRunConfig,
) -> Result<(RunArtifacts, String), ClassifiedError> {
    let runs = ensure_workspace_directory(workspace, Path::new("runs"))?;
    let original =
        resolve_workspace_directory(&runs, &PathBuf::from(original_id.to_string()).join("input"))?;
    let run_root = runs.join(run_id.to_string());
    std::fs::create_dir(&run_root).map_err(|error| {
        ClassifiedError::Validation(format!("create replay directory: {error}"))
    })?;
    let result = (|| {
        let input_host = run_root.join("input");
        std::fs::create_dir(&input_host).map_err(|error| {
            ClassifiedError::Validation(format!("create replay inputs: {error}"))
        })?;
        let image = super::retained_inputs::copy_verified(&original, &input_host, config)?;
        let corpus_relative = PathBuf::from("runs")
            .join(run_id.to_string())
            .join("corpus");
        let output_relative = run_output_relative(run_id);
        let corpus_host = workspace.join(&corpus_relative);
        let output_host = workspace.join(&output_relative);
        for directory in [&corpus_host, &output_host] {
            std::fs::create_dir(directory).map_err(|error| {
                ClassifiedError::Validation(format!("create replay output: {error}"))
            })?;
        }
        let initial_corpus_host = input_host.join("corpus");
        hf_corpus::snapshot(&initial_corpus_host, &corpus_host)?;
        let binary_host = input_host.join("harness");
        let source_host = input_host.join("harness.source");
        let source_sha256 = sha256_file(&source_host)?;
        let binary_sha256 = sha256_file(&binary_host)?;
        // A CmpLog run replays with the identical companion: the retained
        // inputs were verified against the original run's manifest, which
        // covers the companion, so presence follows `config.cmplog` exactly.
        let cmplog_binary_host = config
            .cmplog
            .then(|| input_host.join(format!("harness{}", hf_engine::afl::CMPLOG_BINARY_SUFFIX)));
        let cmplog_binary_sha256 = match &cmplog_binary_host {
            Some(companion) => Some(sha256_file(companion)?),
            None => None,
        };
        let root = format!("/work/runs/{run_id}");
        Ok((
            RunArtifacts {
                source_context_host: input_host.join("source-context"),
                input_host,
                binary_host,
                source_host,
                initial_corpus_host,
                corpus_host,
                output_host,
                corpus_relative,
                output_relative,
                source_sha256,
                binary_sha256,
                binary_container: format!("{root}/input/harness"),
                corpus_container: format!("{root}/corpus"),
                output_container: format!("{root}/out"),
                cmplog_binary_host,
                cmplog_binary_sha256,
            },
            image,
        ))
    })();
    if result.is_err() {
        if let Err(error) = std::fs::remove_dir_all(&run_root) {
            tracing::warn!(%error, "failed to remove unreferenced replay staging");
        }
    }
    result
}

/// Fail closed if a staged source/binary changed between approval and launch.
pub(super) fn verify_run_artifacts(artifacts: &RunArtifacts) -> Result<(), ClassifiedError> {
    let source = sha256_file(&artifacts.source_host)?;
    if source != artifacts.source_sha256 {
        return Err(ClassifiedError::Validation(
            "approved harness source digest changed before launch".to_owned(),
        ));
    }
    let binary = sha256_file(&artifacts.binary_host)?;
    if binary != artifacts.binary_sha256 {
        return Err(ClassifiedError::Validation(
            "approved harness binary digest changed before launch".to_owned(),
        ));
    }
    if let (Some(companion), Some(recorded)) = (
        &artifacts.cmplog_binary_host,
        &artifacts.cmplog_binary_sha256,
    ) {
        if sha256_file(companion)? != *recorded {
            return Err(ClassifiedError::Validation(
                "CmpLog companion binary digest changed before launch".to_owned(),
            ));
        }
    }
    Ok(())
}

/// Resolve the immutable source/binary pair proven by a persisted smoke run.
pub(super) fn qualification_evidence(
    harness: &Harness,
) -> Result<(Uuid, &str, &str), ClassifiedError> {
    super::managed_mutator::require_self_test(harness)?;
    let smoke = harness.smoke_run.as_ref().ok_or_else(|| {
        ClassifiedError::Validation("harness has no persisted smoke qualification".to_owned())
    })?;
    let run_id = smoke.run_id.ok_or_else(|| {
        ClassifiedError::Validation(
            "harness qualification predates digest evidence; run smoke qualification again"
                .to_owned(),
        )
    })?;
    let source_sha256 = smoke.source_sha256.as_deref().ok_or_else(|| {
        ClassifiedError::Validation(
            "harness qualification has no source digest; run smoke qualification again".to_owned(),
        )
    })?;
    let binary_sha256 = smoke.binary_sha256.as_deref().ok_or_else(|| {
        ClassifiedError::Validation(
            "harness qualification has no binary digest; run smoke qualification again".to_owned(),
        )
    })?;
    Ok((run_id, source_sha256, binary_sha256))
}

/// Ensure the copy prepared for a run is the exact smoke-qualified pair.
pub(super) fn verify_staged_qualification(
    harness: &Harness,
    artifacts: &RunArtifacts,
) -> Result<(), ClassifiedError> {
    let (_, expected_source, expected_binary) = qualification_evidence(harness)?;
    if artifacts.source_sha256 != expected_source {
        return Err(ClassifiedError::Validation(
            "active harness source digest does not match smoke qualification".to_owned(),
        ));
    }
    if artifacts.binary_sha256 != expected_binary {
        return Err(ClassifiedError::Validation(
            "active harness binary digest does not match smoke qualification".to_owned(),
        ));
    }
    Ok(())
}

/// Hardened fuzzer profile: immutable primary workspace with only this run's
/// disposable corpus snapshot and output directory overlaid writable.
pub(super) fn run_sandbox_options(
    artifacts: &RunArtifacts,
    sandbox_image: Option<String>,
    engine: hf_core::engine::EngineKind,
) -> hf_core::runtime::SandboxOptions {
    let honggfuzz = engine == hf_core::engine::EngineKind::Honggfuzz;
    hf_core::runtime::SandboxOptions {
        // Go writes failing inputs to `testdata/fuzz/` under its working
        // directory; the run's output directory is the writable place the
        // crash scan reads.
        workdir: (engine == hf_core::engine::EngineKind::GoNative)
            .then(|| artifacts.output_container.clone()),
        extra_mounts: vec![
            hf_core::runtime::SandboxMount::writable(
                artifacts.corpus_host.clone(),
                artifacts.corpus_container.clone(),
            ),
            hf_core::runtime::SandboxMount::writable(
                artifacts.output_host.clone(),
                artifacts.output_container.clone(),
            ),
        ],
        workspace_read_only: true,
        max_file_size_bytes: Some(hf_engine::runner::run_file_size_limit_bytes(engine)),
        shm_size_mb: honggfuzz.then_some(hf_engine::honggfuzz::SHARED_MEMORY_MB),
        image: sandbox_image,
        ..hf_core::runtime::SandboxOptions::default()
    }
}

/// Hardened corpus-reduction profile: the primary workspace stays immutable
/// and only the bounded, disposable reduction output can be written. The
/// run's corpus snapshot is read-only for a pure merge and writable for
/// afl-cmin, which writes a `.afl-cmin.test` hardlink probe into its input
/// directory (AFL++ 4.09c); the retained corpus is never mounted either way.
fn reduction_sandbox_options(
    artifacts: &RunArtifacts,
    corpus_writable: bool,
) -> hf_core::runtime::SandboxOptions {
    let corpus = hf_core::runtime::SandboxMount {
        host_path: artifacts.corpus_host.clone(),
        container_path: artifacts.corpus_container.clone(),
        read_only: !corpus_writable,
    };
    hf_core::runtime::SandboxOptions {
        extra_mounts: vec![
            corpus,
            hf_core::runtime::SandboxMount::writable(
                artifacts.output_host.clone(),
                artifacts.output_container.clone(),
            ),
        ],
        workspace_read_only: true,
        max_file_size_bytes: Some(hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes),
        ..hf_core::runtime::SandboxOptions::default()
    }
}

/// Hardened libFuzzer merge profile: the starting snapshot remains immutable
/// and only the bounded, disposable merge result can be written.
pub(super) fn minimization_sandbox_options(
    artifacts: &RunArtifacts,
) -> hf_core::runtime::SandboxOptions {
    reduction_sandbox_options(artifacts, false)
}

/// Hardened afl-cmin profile: the corpus snapshot must be writable for the
/// input-directory link probe, everything else matches the merge profile.
pub(super) fn cmin_sandbox_options(artifacts: &RunArtifacts) -> hf_core::runtime::SandboxOptions {
    reduction_sandbox_options(artifacts, true)
}

pub(super) fn minimization_failure_with_rollback(
    corpus_dir: &Path,
    snapshot_dir: &Path,
    error: ClassifiedError,
) -> ClassifiedError {
    match hf_corpus::minimize(corpus_dir, snapshot_dir) {
        Ok(_) => error,
        Err(rollback_error) => ClassifiedError::Internal(format!(
            "{error}; restoring the retained corpus snapshot also failed: {rollback_error}"
        )),
    }
}

/// Resolve a persisted run's output directory, retaining the legacy flat path
/// as a read-only fallback for records created before run-scoped evidence.
pub(super) fn run_output_dir(
    workspace: &Path,
    run: &RunRecord,
) -> Result<PathBuf, ClassifiedError> {
    let Some(recorded) = run.evidence_dir.as_deref() else {
        return Ok(workspace.join("out"));
    };
    let expected = run_output_relative(run.id);
    if Path::new(recorded) != expected {
        return Err(ClassifiedError::Validation(format!(
            "run {} has invalid evidence directory '{}' (expected '{}')",
            run.id,
            recorded,
            expected.display()
        )));
    }
    resolve_workspace_directory(workspace, &expected)
}

/// Resolve the exact staged executable for a run, with the active binary only
/// as a compatibility fallback for legacy records.
pub(super) fn run_binary_path(
    workspace: &Path,
    run: &RunRecord,
    target: &str,
) -> Result<PathBuf, ClassifiedError> {
    let (relative, expected_digest) = run.binary_rev.as_deref().map_or_else(
        || (PathBuf::from(harness_binary_name(target)), None),
        |digest| {
            (
                PathBuf::from("runs")
                    .join(run.id.to_string())
                    .join("input")
                    .join("harness"),
                Some(digest),
            )
        },
    );
    if relative.is_absolute()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return Err(ClassifiedError::Validation(format!(
            "run {} binary path is unsafe",
            run.id
        )));
    }
    let root = std::fs::canonicalize(workspace).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve workspace {}: {error}",
            workspace.display()
        ))
    })?;
    let candidate = root.join(&relative);
    if !is_regular_file(&candidate) {
        return Err(ClassifiedError::Validation(format!(
            "run {} binary is missing or not a regular file: {}",
            run.id,
            candidate.display()
        )));
    }
    let resolved = std::fs::canonicalize(&candidate).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve run binary {}: {error}",
            candidate.display()
        ))
    })?;
    if !resolved.starts_with(&root) {
        return Err(ClassifiedError::Validation(format!(
            "run {} binary resolves outside its workspace",
            run.id
        )));
    }
    if let Some(expected) = expected_digest {
        let actual = sha256_file(&resolved)?;
        if actual != expected {
            return Err(ClassifiedError::Validation(format!(
                "run {} binary digest does not match persisted evidence",
                run.id
            )));
        }
    }
    Ok(resolved)
}

/// Resolve and verify the immutable harness source staged for a modern run.
pub(super) fn run_source_path(
    workspace: &Path,
    run: &RunRecord,
) -> Result<PathBuf, ClassifiedError> {
    let expected_digest = run.harness_rev.as_deref().ok_or_else(|| {
        ClassifiedError::Validation(format!("run {} predates immutable source evidence", run.id))
    })?;
    let root = std::fs::canonicalize(workspace).map_err(|error| {
        ClassifiedError::Validation(format!(
            "resolve workspace {}: {error}",
            workspace.display()
        ))
    })?;
    let source = root
        .join("runs")
        .join(run.id.to_string())
        .join("input")
        .join("harness.source");
    if !is_regular_file(&source) {
        return Err(ClassifiedError::Validation(format!(
            "run {} source is missing or not a regular file: {}",
            run.id,
            source.display()
        )));
    }
    let resolved = std::fs::canonicalize(&source).map_err(|error| {
        ClassifiedError::Validation(format!("resolve run source {}: {error}", source.display()))
    })?;
    if !resolved.starts_with(&root) || sha256_file(&resolved)? != expected_digest {
        return Err(ClassifiedError::Validation(format!(
            "run {} source digest does not match persisted evidence",
            run.id
        )));
    }
    Ok(resolved)
}

#[cfg(test)]
mod staging_tests {
    use super::{
        afl_resume_donor, afl_tree_has_session, copy_afl_resume_tree, resolve_run_sandbox_image,
        run_binary_path, run_context_digests, run_output_dir, stage_run_artifacts,
        verify_run_artifacts,
    };
    use crate::container::workspace::workspace_relative_record;

    /// A marker harness compiles the package's own test files, so a run's
    /// source digest covers them; the harness file oxfuzz writes is retained
    /// as the harness source instead.
    #[test]
    fn build_inputs_cover_a_go_packages_staged_test_files() {
        let workspace = tempfile::tempdir().unwrap();
        for file in [
            "go.mod",
            "main.go",
            "reverse_test.go",
            "wire/helper_test.go",
            "oxfuzz_fuzz_test.go",
            "wire/oxfuzz_fuzz_test.go",
        ] {
            let path = workspace.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "package main\n").unwrap();
        }
        let mut paths = Vec::new();
        super::collect_build_inputs(workspace.path(), workspace.path(), &mut paths).unwrap();
        let mut found: Vec<String> = paths
            .iter()
            .map(|path| hf_core::runtime::posix_relative(path))
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                "go.mod",
                "main.go",
                "reverse_test.go",
                "wire/helper_test.go"
            ]
        );
    }

    /// The harness links a project directory named like one of the
    /// workspace's own (`lib/fuzz`, `lib/out`) when it is not at the root, so
    /// the run's source digest has to cover it too.
    #[test]
    fn build_inputs_skip_the_workspace_directories_only_at_the_root() {
        let workspace = tempfile::tempdir().unwrap();
        for file in [
            "parse.c",
            "lib/fuzz/support.c",
            "lib/out/table.c",
            "lib/src/inner.c",
            "out/crash.c",
            "runs/old/input/copy.c",
            "fuzz/scaffold.c",
        ] {
            let path = workspace.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "int x;").unwrap();
        }
        let mut paths = Vec::new();
        super::collect_build_inputs(workspace.path(), workspace.path(), &mut paths).unwrap();
        let mut found: Vec<String> = paths
            .iter()
            .map(|path| hf_core::runtime::posix_relative(path))
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                "lib/fuzz/support.c",
                "lib/out/table.c",
                "lib/src/inner.c",
                "parse.c"
            ]
        );
    }

    #[test]
    fn afl_tree_has_session_requires_stats_and_a_queue() {
        let dir = tempfile::tempdir().unwrap();
        assert!(!afl_tree_has_session(dir.path()));
        let instance = dir.path().join("default");
        std::fs::create_dir(&instance).unwrap();
        std::fs::write(instance.join("fuzzer_stats"), b"start_time : 1\n").unwrap();
        assert!(
            !afl_tree_has_session(dir.path()),
            "stats without a queue is not a resumable session"
        );
        std::fs::create_dir(instance.join("queue")).unwrap();
        assert!(afl_tree_has_session(dir.path()));
        // An interrupted in-place import leaves `_resume` in place of `queue`;
        // afl-fuzz resumes from it directly.
        std::fs::rename(instance.join("queue"), instance.join("_resume")).unwrap();
        assert!(afl_tree_has_session(dir.path()));
    }

    #[test]
    fn resume_copy_is_verbatim() {
        // AFL++'s SIMPLE_FILES names remain regular files on Windows, where
        // colon-delimited names select alternate data streams or are invalid.
        assert_resume_copy_is_verbatim("id_000000", "id_000001_06");
    }

    #[cfg(unix)]
    #[test]
    fn resume_copy_preserves_colon_delimited_names() {
        assert_resume_copy_is_verbatim("id:000000,orig:seed", "id:000001,sig:06");
    }

    fn assert_resume_copy_is_verbatim(queue_name: &str, crash_name: &str) {
        let donor = tempfile::tempdir().unwrap();
        let instance = donor.path().join("main");
        std::fs::create_dir_all(instance.join("queue")).unwrap();
        std::fs::create_dir_all(instance.join("crashes")).unwrap();
        std::fs::write(instance.join("queue").join(queue_name), b"queue input").unwrap();
        std::fs::write(instance.join("crashes").join(crash_name), b"crash input").unwrap();
        std::fs::write(
            instance.join("fuzzer_stats"),
            b"start_time : 1\nlast_update : 2\n",
        )
        .unwrap();

        let out = tempfile::tempdir().unwrap();
        let output = out.path().join("out");
        std::fs::create_dir(&output).unwrap();
        copy_afl_resume_tree(donor.path(), &output).unwrap();

        assert_eq!(
            std::fs::read(output.join("main/queue").join(queue_name)).unwrap(),
            b"queue input"
        );
        assert_eq!(
            std::fs::read(output.join("main/crashes").join(crash_name)).unwrap(),
            b"crash input"
        );
        assert_eq!(
            std::fs::read(output.join("main/fuzzer_stats")).unwrap(),
            b"start_time : 1\nlast_update : 2\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resume_copy_fails_closed_on_a_symlink() {
        use std::os::unix::fs::symlink;

        let donor = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"secret").unwrap();
        std::fs::create_dir(donor.path().join("default")).unwrap();
        symlink(
            outside.path().join("secret"),
            donor.path().join("default/fuzzer_stats"),
        )
        .unwrap();

        let out = tempfile::tempdir().unwrap();
        let output = out.path().join("out");
        std::fs::create_dir(&output).unwrap();
        let error = copy_afl_resume_tree(donor.path(), &output).unwrap_err();
        assert!(error.to_string().contains("symlink"), "{error}");
    }

    #[test]
    fn resume_copy_rejects_a_tree_over_its_byte_ceiling() {
        let donor = tempfile::tempdir().unwrap();
        let instance = donor.path().join("default");
        std::fs::create_dir_all(instance.join("queue")).unwrap();
        std::fs::File::create(instance.join("queue/id_000000"))
            .unwrap()
            .set_len(super::MAX_AFL_RESUME_TREE_BYTES + 1)
            .unwrap();

        let out = tempfile::tempdir().unwrap();
        let output = out.path().join("out");
        std::fs::create_dir(&output).unwrap();
        let error = copy_afl_resume_tree(donor.path(), &output).unwrap_err();
        assert!(error.to_string().contains("resume tree"), "{error}");
    }

    #[test]
    fn resume_copy_does_not_overwrite_existing_destination_files() {
        let donor = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        std::fs::write(donor.path().join("fuzzer_stats"), b"donor stats").unwrap();
        std::fs::write(output.path().join("fuzzer_stats"), b"existing stats").unwrap();

        let error = copy_afl_resume_tree(donor.path(), output.path()).unwrap_err();
        assert!(error.to_string().contains("resume tree"), "{error}");
        assert_eq!(
            std::fs::read(output.path().join("fuzzer_stats")).unwrap(),
            b"existing stats"
        );
    }

    #[test]
    fn resume_copy_rejects_aggregate_bytes_over_the_ceiling() {
        let donor = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        std::fs::File::create(donor.path().join("first"))
            .unwrap()
            .set_len(super::MAX_AFL_RESUME_TREE_BYTES)
            .unwrap();
        std::fs::write(donor.path().join("second"), b"x").unwrap();

        let error = copy_afl_resume_tree(donor.path(), output.path()).unwrap_err();
        assert!(error.to_string().contains("byte ceiling"), "{error}");
        assert_eq!(
            std::fs::metadata(output.path().join("first"))
                .unwrap()
                .len(),
            super::MAX_AFL_RESUME_TREE_BYTES
        );
        assert!(!output.path().join("second").exists());
    }

    #[test]
    fn resume_copy_stops_writing_at_the_remaining_byte_budget() {
        let mut input = std::io::Cursor::new(b"grown input");
        let mut output = Vec::new();

        let error = super::copy_afl_resume_contents(&mut input, &mut output, 4).unwrap_err();
        assert!(error.to_string().contains("byte ceiling"), "{error}");
        assert_eq!(output, b"grow");
        assert_eq!(input.position(), 5, "only one excess byte is inspected");
    }

    #[test]
    fn resume_copy_reports_actual_bytes_below_the_remaining_budget() {
        let mut input = std::io::Cursor::new(b"input");
        let mut output = Vec::new();

        let copied = super::copy_afl_resume_contents(&mut input, &mut output, 8).unwrap();
        assert_eq!(copied, 5);
        assert_eq!(output, b"input");
    }

    #[cfg(windows)]
    #[test]
    fn resume_copy_does_not_copy_ntfs_named_streams() {
        let donor = tempfile::tempdir().unwrap();
        let output = tempfile::tempdir().unwrap();
        std::fs::write(donor.path().join("id_000000"), b"queue input").unwrap();
        std::fs::File::create(donor.path().join("id_000000:hidden"))
            .unwrap()
            .set_len(super::MAX_AFL_RESUME_TREE_BYTES + 1)
            .unwrap();

        copy_afl_resume_tree(donor.path(), output.path()).unwrap();
        assert_eq!(
            std::fs::read(output.path().join("id_000000")).unwrap(),
            b"queue input"
        );
        let error = std::fs::File::open(output.path().join("id_000000:hidden")).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn comparison_context_tracks_target_and_corpus_bytes() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir(workspace.path().join("src")).unwrap();
        std::fs::create_dir(workspace.path().join("corpus")).unwrap();
        std::fs::write(workspace.path().join("src/lib.rs"), "pub fn parse() {}").unwrap();
        std::fs::write(workspace.path().join("corpus/seed"), b"one").unwrap();

        let first = run_context_digests(workspace.path(), &"a".repeat(64))
            .unwrap()
            .combined;
        assert_eq!(
            first,
            run_context_digests(workspace.path(), &"a".repeat(64))
                .unwrap()
                .combined
        );
        std::fs::write(workspace.path().join("corpus/seed"), b"two").unwrap();
        assert_ne!(
            first,
            run_context_digests(workspace.path(), &"a".repeat(64))
                .unwrap()
                .combined
        );
    }

    #[test]
    fn comparison_context_covers_nested_staged_sources() {
        // `copy_project_sources` preserves the project's directory layout, so a
        // header under `include/` is a real build input. A flat root scan would
        // digest none of it and run provenance would stop meaning anything.
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(workspace.path().join("include")).unwrap();
        std::fs::create_dir_all(workspace.path().join("lib/parser")).unwrap();
        std::fs::write(workspace.path().join("include/dns.h"), "int p(void);").unwrap();
        std::fs::write(
            workspace.path().join("lib/parser/dns.c"),
            "int p(void){return 0;}",
        )
        .unwrap();

        let first = run_context_digests(workspace.path(), &"a".repeat(64)).unwrap();
        std::fs::write(workspace.path().join("include/dns.h"), "int p(int);").unwrap();
        let second = run_context_digests(workspace.path(), &"a".repeat(64)).unwrap();
        assert_ne!(first.source, second.source, "nested header not digested");

        std::fs::write(
            workspace.path().join("lib/parser/dns.c"),
            "int p(void){return 1;}",
        )
        .unwrap();
        let third = run_context_digests(workspace.path(), &"a".repeat(64)).unwrap();
        assert_ne!(second.source, third.source, "nested source not digested");
    }

    #[test]
    fn comparison_context_retains_independent_provenance_components() {
        let workspace = tempfile::tempdir().unwrap();
        std::fs::create_dir(workspace.path().join("src")).unwrap();
        std::fs::create_dir(workspace.path().join("corpus")).unwrap();
        std::fs::write(workspace.path().join("src/lib.rs"), "pub fn parse() {}").unwrap();
        std::fs::write(workspace.path().join("corpus/seed"), b"one").unwrap();

        let first = run_context_digests(workspace.path(), &"a".repeat(64)).unwrap();
        std::fs::write(workspace.path().join("corpus/seed"), b"two").unwrap();
        let second = run_context_digests(workspace.path(), &"a".repeat(64)).unwrap();

        assert_eq!(first.source, second.source);
        assert_ne!(first.corpus, second.corpus);
        assert_ne!(first.combined, second.combined);
        assert_eq!(first.sandbox, second.sandbox);
        assert_eq!(first.sandbox.len(), 64);
        assert_eq!(first.sandbox, "a".repeat(64));

        let rebuilt_image = run_context_digests(workspace.path(), &"b".repeat(64)).unwrap();
        assert_ne!(second.combined, rebuilt_image.combined);
        assert_eq!(rebuilt_image.sandbox, "b".repeat(64));
    }

    #[cfg(unix)]
    #[test]
    fn comparison_context_rejects_symlinked_inputs() {
        use std::os::unix::fs::symlink;

        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), b"secret").unwrap();
        std::fs::create_dir(workspace.path().join("corpus")).unwrap();
        symlink(
            outside.path().join("secret"),
            workspace.path().join("corpus/seed"),
        )
        .unwrap();

        let error = run_context_digests(workspace.path(), &"a".repeat(64)).unwrap_err();
        assert!(error.to_string().contains("symlink"));
    }

    #[test]
    fn comparison_context_rejects_non_digest_sandbox_identity() {
        let workspace = tempfile::tempdir().unwrap();

        let error = run_context_digests(workspace.path(), "oxfuzz/fuzz-sandbox:0.2.4").unwrap_err();

        assert!(error.to_string().contains("sandbox image digest"));
    }

    #[tokio::test]
    async fn proof_carrying_runs_reject_runtimes_without_immutable_image_identity() {
        let error = resolve_run_sandbox_image(&hf_runtime::StubRuntime)
            .await
            .unwrap_err();

        assert!(error
            .to_string()
            .contains("immutable sandbox image identity"));
    }

    #[test]
    fn staged_run_artifacts_are_digest_verified_before_launch() {
        let workspace = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        std::fs::create_dir(workspace.path().join("corpus")).unwrap();
        std::fs::write(workspace.path().join("corpus/seed"), b"retained").unwrap();
        let run_id = uuid::Uuid::new_v4();

        let artifacts =
            stage_run_artifacts(workspace.path(), run_id, "approved source", &binary, None)
                .unwrap();
        assert_eq!(artifacts.source_sha256.len(), 64);
        assert_eq!(artifacts.binary_sha256.len(), 64);
        assert!(artifacts.output_host.is_dir());
        assert_eq!(
            std::fs::read(artifacts.corpus_host.join("seed")).unwrap(),
            b"retained"
        );
        std::fs::write(artifacts.corpus_host.join("seed"), b"run-local").unwrap();
        assert_eq!(
            std::fs::read(workspace.path().join("corpus/seed")).unwrap(),
            b"retained"
        );
        verify_run_artifacts(&artifacts).unwrap();

        std::fs::write(&artifacts.binary_host, b"tampered binary").unwrap();
        let error = verify_run_artifacts(&artifacts).unwrap_err();
        assert!(error.to_string().contains("binary digest changed"));
    }

    #[test]
    fn staged_cmplog_companion_lands_beside_the_binary_and_is_digest_verified() {
        let workspace = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        let companion = workspace.path().join("fuzz_parse.cmplog");
        std::fs::write(&companion, b"approved cmplog companion").unwrap();
        std::fs::create_dir(workspace.path().join("corpus")).unwrap();
        let run_id = uuid::Uuid::new_v4();

        let artifacts = stage_run_artifacts(
            workspace.path(),
            run_id,
            "approved source",
            &binary,
            Some(&companion),
        )
        .unwrap();
        // The companion is staged under the name the AFL++ adapter derives
        // from the staged binary path (`-c <binary>.cmplog`).
        let staged = artifacts
            .cmplog_binary_host
            .as_ref()
            .expect("companion staged");
        assert!(
            staged.ends_with(format!("harness{}", hf_engine::afl::CMPLOG_BINARY_SUFFIX)),
            "{staged:?}"
        );
        assert!(staged.starts_with(&artifacts.input_host));
        assert_eq!(std::fs::read(staged).unwrap(), b"approved cmplog companion");
        assert_eq!(
            artifacts.cmplog_binary_sha256.as_deref().map(str::len),
            Some(64)
        );
        verify_run_artifacts(&artifacts).unwrap();

        // Tampering with the staged companion is a hard failure at launch,
        // exactly like the main binary.
        std::fs::write(staged, b"tampered companion").unwrap();
        let error = verify_run_artifacts(&artifacts).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("CmpLog companion binary digest changed"),
            "{error}"
        );
    }

    #[test]
    fn staged_run_artifacts_reject_a_companion_outside_the_workspace() {
        let workspace = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        let outside = tempfile::tempdir().unwrap();
        let companion = outside.path().join("fuzz_parse.cmplog");
        std::fs::write(&companion, b"outside companion").unwrap();

        let result = stage_run_artifacts(
            workspace.path(),
            uuid::Uuid::new_v4(),
            "approved source",
            &binary,
            Some(&companion),
        );
        let Err(error) = result else {
            panic!("a companion outside the workspace must not stage")
        };
        assert!(error.to_string().contains("outside workspace"), "{error}");
    }

    #[test]
    fn retained_starting_corpus_survives_engine_and_canonical_changes() {
        let workspace = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        let live = workspace.path().join("corpus");
        std::fs::create_dir(&live).unwrap();
        std::fs::write(live.join("seed"), b"original input").unwrap();
        let run_id = uuid::Uuid::new_v4();
        let artifacts =
            stage_run_artifacts(workspace.path(), run_id, "source", &binary, None).unwrap();
        let initial = workspace
            .path()
            .join("runs")
            .join(run_id.to_string())
            .join("input/corpus");
        assert_eq!(
            std::fs::read(initial.join("seed")).unwrap(),
            b"original input"
        );

        std::fs::write(artifacts.corpus_host.join("seed"), b"engine mutation").unwrap();
        std::fs::write(live.join("seed"), b"later canonical input").unwrap();
        assert_eq!(
            std::fs::read(initial.join("seed")).unwrap(),
            b"original input"
        );
        let options =
            super::run_sandbox_options(&artifacts, None, hf_core::engine::EngineKind::LibFuzzer);
        assert!(options.workspace_read_only);
        assert!(options
            .extra_mounts
            .iter()
            .all(|mount| mount.read_only || !initial.starts_with(&mount.host_path)));
    }

    #[test]
    fn honggfuzz_campaign_bounds_feedback_shared_memory() {
        let workspace = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        let artifacts = stage_run_artifacts(
            workspace.path(),
            uuid::Uuid::new_v4(),
            "source",
            &binary,
            None,
        )
        .unwrap();
        let options =
            super::run_sandbox_options(&artifacts, None, hf_core::engine::EngineKind::Honggfuzz);
        assert_eq!(
            options.shm_size_mb,
            Some(hf_engine::honggfuzz::SHARED_MEMORY_MB)
        );
        assert_eq!(
            options.max_file_size_bytes,
            Some(hf_engine::honggfuzz::SHARED_MEMORY_BYTES)
        );
        assert!(options.workspace_read_only);
    }

    #[test]
    fn captured_context_uses_retained_bytes_and_rejects_missing_snapshot() {
        let workspace = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        let live = workspace.path().join("corpus");
        std::fs::create_dir(&live).unwrap();
        std::fs::write(live.join("seed"), b"original input").unwrap();
        let image = "a".repeat(64);
        let expected = run_context_digests(workspace.path(), &image).unwrap();
        let artifacts = stage_run_artifacts(
            workspace.path(),
            uuid::Uuid::new_v4(),
            "source",
            &binary,
            None,
        )
        .unwrap();
        std::fs::write(live.join("seed"), b"later input").unwrap();
        let captured = super::captured_run_context_digests(
            workspace.path(),
            &artifacts.initial_corpus_host,
            &image,
        )
        .unwrap();
        assert_eq!(expected.corpus, captured.corpus);
        assert_eq!(expected.combined, captured.combined);
        assert_ne!(
            run_context_digests(workspace.path(), &image)
                .unwrap()
                .corpus,
            captured.corpus
        );
        std::fs::remove_dir_all(&artifacts.initial_corpus_host).unwrap();
        assert!(super::captured_run_context_digests(
            workspace.path(),
            &artifacts.initial_corpus_host,
            &image
        )
        .is_err());
    }

    #[test]
    fn retained_source_context_survives_live_source_and_header_changes() {
        let workspace = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        std::fs::create_dir_all(workspace.path().join("component/include")).unwrap();
        std::fs::create_dir(workspace.path().join("src")).unwrap();
        std::fs::write(
            workspace.path().join("component/parse.c"),
            b"original C source",
        )
        .unwrap();
        std::fs::write(
            workspace.path().join("component/include/config.h"),
            b"original header",
        )
        .unwrap();
        std::fs::write(workspace.path().join("src/lib.rs"), b"original Rust source").unwrap();
        let image = "a".repeat(64);
        let expected = run_context_digests(workspace.path(), &image).unwrap();
        let run_id = uuid::Uuid::new_v4();
        let artifacts =
            stage_run_artifacts(workspace.path(), run_id, "harness source", &binary, None).unwrap();
        let retained = workspace
            .path()
            .join("runs")
            .join(run_id.to_string())
            .join("input/source-context");
        assert_eq!(
            std::fs::read(retained.join("component/parse.c")).unwrap(),
            b"original C source"
        );
        assert_eq!(
            std::fs::read(retained.join("src/lib.rs")).unwrap(),
            b"original Rust source"
        );
        std::fs::write(
            workspace.path().join("component/parse.c"),
            b"changed source",
        )
        .unwrap();
        std::fs::write(
            workspace.path().join("component/include/config.h"),
            b"changed header",
        )
        .unwrap();
        let captured =
            super::captured_run_context_digests(&retained, &artifacts.initial_corpus_host, &image)
                .unwrap();
        assert_eq!(captured.source, expected.source);
        assert_eq!(captured.combined, expected.combined);
        assert_ne!(
            run_context_digests(workspace.path(), &image)
                .unwrap()
                .source,
            captured.source
        );
        let options =
            super::run_sandbox_options(&artifacts, None, hf_core::engine::EngineKind::LibFuzzer);
        assert!(options
            .extra_mounts
            .iter()
            .all(|mount| mount.read_only || !retained.starts_with(&mount.host_path)));
        std::fs::remove_dir_all(&retained).unwrap();
        assert!(super::captured_run_context_digests(
            &retained,
            &artifacts.initial_corpus_host,
            &image
        )
        .is_err());
    }

    #[test]
    fn source_context_copy_rejects_files_above_its_remaining_budget() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source.c");
        let destination = directory.path().join("copy.c");
        std::fs::write(&source, b"eight123").unwrap();
        let error = super::copy_source_context_file(&source, &destination, 3).unwrap_err();
        assert!(error.to_string().contains("source context exceeds"));
        assert!(!destination.exists());
    }

    #[test]
    fn failed_staging_removes_its_unique_unreferenced_directory() {
        let workspace = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        std::fs::write(workspace.path().join("corpus"), b"not a corpus directory").unwrap();
        let run_id = uuid::Uuid::new_v4();
        assert!(stage_run_artifacts(workspace.path(), run_id, "source", &binary, None).is_err());
        assert!(!workspace
            .path()
            .join("runs")
            .join(run_id.to_string())
            .exists());
        assert!(binary.exists());
    }

    #[test]
    fn persisted_run_evidence_never_falls_back_after_tampering() {
        let workspace = tempfile::tempdir().unwrap();
        let active = workspace.path().join("fuzz_parse");
        std::fs::write(&active, b"mutable active binary").unwrap();
        let run_id = uuid::Uuid::new_v4();
        let artifacts =
            stage_run_artifacts(workspace.path(), run_id, "source", &active, None).unwrap();
        let mut run = hf_storage::RunRecord::new(
            "/project",
            hf_core::engine::EngineKind::LibFuzzer,
            None,
            chrono::Utc::now(),
        );
        run.id = run_id;
        run.binary_rev = Some(artifacts.binary_sha256.clone());
        run.evidence_dir = Some(workspace_relative_record(&artifacts.output_relative));

        assert_eq!(
            run_output_dir(workspace.path(), &run).unwrap(),
            std::fs::canonicalize(&artifacts.output_host).unwrap()
        );
        assert_eq!(
            run_binary_path(workspace.path(), &run, "parse").unwrap(),
            std::fs::canonicalize(&artifacts.binary_host).unwrap()
        );

        std::fs::write(&artifacts.binary_host, b"tampered").unwrap();
        let error = run_binary_path(workspace.path(), &run, "parse").unwrap_err();
        assert!(error.to_string().contains("digest"));
        std::fs::remove_file(&artifacts.binary_host).unwrap();
        let error = run_binary_path(workspace.path(), &run, "parse").unwrap_err();
        assert!(error.to_string().contains("missing"));
    }

    #[test]
    fn persisted_run_rejects_mismatched_evidence_directory() {
        let workspace = tempfile::tempdir().unwrap();
        let mut run = hf_storage::RunRecord::new(
            "/project",
            hf_core::engine::EngineKind::LibFuzzer,
            None,
            chrono::Utc::now(),
        );
        std::fs::create_dir_all(
            workspace
                .path()
                .join("runs")
                .join(run.id.to_string())
                .join("out"),
        )
        .unwrap();
        run.evidence_dir = Some("out".to_owned());

        let error = run_output_dir(workspace.path(), &run).unwrap_err();
        assert!(error.to_string().contains("invalid evidence directory"));
    }

    #[test]
    fn staged_run_artifacts_reject_a_lexical_parent_escape() {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let outside = root.path().join("outside-binary");
        std::fs::write(&outside, b"outside").unwrap();
        let escaped = workspace.join("..").join("outside-binary");

        let result = stage_run_artifacts(
            &workspace,
            uuid::Uuid::new_v4(),
            "approved source",
            &escaped,
            None,
        );
        assert!(result.is_err(), "parent traversal staged an outside binary");
    }

    #[cfg(unix)]
    #[test]
    fn staged_run_artifacts_reject_a_symlinked_runs_directory() {
        use std::os::unix::fs::symlink;

        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let binary = workspace.path().join("fuzz_parse");
        std::fs::write(&binary, b"approved binary").unwrap();
        symlink(outside.path(), workspace.path().join("runs")).unwrap();

        let result = stage_run_artifacts(
            workspace.path(),
            uuid::Uuid::new_v4(),
            "approved source",
            &binary,
            None,
        );
        let Err(error) = result else {
            panic!("a build-created symlink redirected run evidence");
        };

        assert!(error.to_string().contains("runs"));
        assert!(std::fs::read_dir(outside.path()).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn afl_resume_donor_prefers_the_newest_matching_finished_campaign() {
        use super::run_output_relative;

        let dir = tempfile::tempdir().unwrap();
        let store = hf_storage::Store::connect(dir.path().join("resume.db"))
            .await
            .unwrap();
        let workspace = dir.path().join("workspace");
        std::fs::create_dir(&workspace).unwrap();
        let binary = "b".repeat(64);
        let other_binary = "c".repeat(64);

        let insert = |engine: hf_core::engine::EngineKind,
                      kind: hf_storage::RunKind,
                      status: hf_storage::RunStatus,
                      binary_rev: Option<String>,
                      minutes_ago: i64| {
            let store = &store;
            async move {
                let mut run = hf_storage::RunRecord::new(
                    "/project",
                    engine,
                    None,
                    chrono::Utc::now() - chrono::Duration::minutes(minutes_ago),
                );
                run.kind = kind;
                run.status = status;
                run.binary_rev = binary_rev;
                run.evidence_dir = Some(workspace_relative_record(&run_output_relative(run.id)));
                store.insert_run(&run).await.unwrap();
                run.id
            }
        };

        // Eligible donor: finished AFL++ campaign with a session tree.
        let eligible = insert(
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_storage::RunKind::Campaign,
            hf_storage::RunStatus::Done,
            Some(binary.clone()),
            20,
        )
        .await;
        let tree = workspace
            .join("runs")
            .join(eligible.to_string())
            .join("out");
        std::fs::create_dir_all(tree.join("default/queue")).unwrap();
        std::fs::write(tree.join("default/fuzzer_stats"), b"start_time : 1\n").unwrap();

        // Newer but ineligible rows must not win: another engine, a smoke run,
        // a still-running run, and a different harness binary.
        insert(
            hf_core::engine::EngineKind::LibFuzzer,
            hf_storage::RunKind::Campaign,
            hf_storage::RunStatus::Done,
            Some(binary.clone()),
            1,
        )
        .await;
        insert(
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_storage::RunKind::Smoke,
            hf_storage::RunStatus::Done,
            Some(binary.clone()),
            2,
        )
        .await;
        insert(
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_storage::RunKind::Campaign,
            hf_storage::RunStatus::Running,
            Some(binary.clone()),
            3,
        )
        .await;
        insert(
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_storage::RunKind::Campaign,
            hf_storage::RunStatus::Done,
            Some(other_binary),
            4,
        )
        .await;
        // A matching finished run whose tree was pruned is skipped, not fatal.
        insert(
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_storage::RunKind::Campaign,
            hf_storage::RunStatus::Failed,
            Some(binary.clone()),
            5,
        )
        .await;

        let donor = afl_resume_donor(
            &store,
            &workspace,
            "/project",
            &binary,
            uuid::Uuid::new_v4(),
        )
        .await
        .unwrap();
        assert_eq!(donor.map(|(id, _)| id), Some(eligible));

        // A newer matching campaign with a tree wins over the older one.
        let newer = insert(
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_storage::RunKind::Campaign,
            hf_storage::RunStatus::Cancelled,
            Some(binary.clone()),
            10,
        )
        .await;
        let tree = workspace.join("runs").join(newer.to_string()).join("out");
        std::fs::create_dir_all(tree.join("main/queue")).unwrap();
        std::fs::write(tree.join("main/fuzzer_stats"), b"start_time : 1\n").unwrap();
        let donor = afl_resume_donor(
            &store,
            &workspace,
            "/project",
            &binary,
            uuid::Uuid::new_v4(),
        )
        .await
        .unwrap();
        assert_eq!(donor.map(|(id, _)| id), Some(newer));
    }
}
