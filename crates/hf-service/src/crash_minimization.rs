//! Run-owned crash-minimization staging and publication.

use std::path::{Path, PathBuf};

use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_core::runtime::{SandboxMount, SandboxOptions};
use uuid::Uuid;

/// Maximum number of native minimizer invocations in one triage pass.
pub(crate) const MAX_CRASH_MINIMIZATIONS: usize = 20;

const MAX_MINIMIZED_CRASH_BYTES: u64 = hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes;

/// A minimization request may be unsupported, already complete, or ready to run.
pub(crate) enum PreparedMinimization {
    Unsupported,
    Complete(PathBuf),
    Run(Box<MinimizationRun>),
}

/// One sandbox command and its unpublished derived output.
pub(crate) struct MinimizationRun {
    pub(crate) command: Vec<String>,
    pub(crate) sandbox: SandboxOptions,
    partial_path: PathBuf,
    final_path: PathBuf,
    published: bool,
}

impl MinimizationRun {
    /// Atomically publish a non-empty, bounded regular output file.
    pub(crate) fn publish(mut self) -> Result<PathBuf, ClassifiedError> {
        validate_output(&self.partial_path)?;
        // The sync handle must be writable: Windows FlushFileBuffers rejects a
        // read-only handle with access denied, while POSIX fsync accepts one.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&self.partial_path)
            .and_then(|file| file.sync_all())
            .map_err(|error| {
                ClassifiedError::Storage(format!(
                    "sync minimized crash {}: {error}",
                    self.partial_path.display()
                ))
            })?;

        if self.final_path.exists() {
            validate_output(&self.final_path)?;
            std::fs::remove_file(&self.partial_path).map_err(|error| {
                ClassifiedError::Storage(format!(
                    "remove redundant minimized crash {}: {error}",
                    self.partial_path.display()
                ))
            })?;
        } else {
            std::fs::rename(&self.partial_path, &self.final_path).map_err(|error| {
                ClassifiedError::Storage(format!(
                    "publish minimized crash {}: {error}",
                    self.final_path.display()
                ))
            })?;
        }
        #[cfg(unix)]
        {
            let parent = self.final_path.parent().ok_or_else(|| {
                ClassifiedError::Internal("minimized crash has no parent directory".to_owned())
            })?;
            sync_parent(parent)?;
        }
        validate_output(&self.final_path)?;
        self.published = true;
        Ok(self.final_path.clone())
    }
}

impl Drop for MinimizationRun {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_file(&self.partial_path);
        }
    }
}

/// Remove the minimized input an earlier pass left for `crash_id` in the run.
///
/// [`prepare`] takes a minimized input on disk for finished work. That holds
/// only for one a confirmation names: the minimizer's output is published
/// before its replays, so a candidate no replay confirmed stays behind, and
/// keeping it would keep the finding from ever being minimized again.
pub(crate) fn discard_unconfirmed(
    workspace: &Path,
    run_id: Uuid,
    crash_id: Uuid,
) -> Result<(), ClassifiedError> {
    let minimized = workspace
        .join("runs")
        .join(run_id.to_string())
        .join("triage")
        .join("minimized");
    // Only a file in the run's own directory is removed. `prepare` refuses a
    // link in place of either directory, and nothing is removed through one.
    for directory in [minimized.parent().unwrap_or(&minimized), &minimized] {
        if !std::fs::symlink_metadata(directory).is_ok_and(|metadata| metadata.is_dir()) {
            return Ok(());
        }
    }
    let leftover = minimized.join(format!("{crash_id}.min"));
    match std::fs::remove_file(&leftover) {
        Ok(()) => Ok(()),
        // Nothing was left: the usual case.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ClassifiedError::Validation(format!(
            "remove unconfirmed minimized crash {}: {error}",
            leftover.display()
        ))),
    }
}

/// Validate exact run-owned inputs and construct an argv-only minimizer command.
///
/// `input_timeout` is the run's resolved per-input budget (`input_timeout` on
/// the retained run config); `None` keeps the pinned AFL++ default.
/// `libfuzzer_flags` are the flags a replay of the finding runs the binary
/// with, which libFuzzer's minimizer has to judge its candidates under.
pub(crate) fn prepare(
    workspace: &Path,
    run_id: Uuid,
    engine: EngineKind,
    binary: &Path,
    crash_input: &Path,
    crash_id: Uuid,
    input_timeout: Option<std::time::Duration>,
    stdin_input: bool,
    libfuzzer_flags: &[String],
) -> Result<PreparedMinimization, ClassifiedError> {
    if !matches!(engine, EngineKind::LibFuzzer | EngineKind::AflPlusPlus) {
        return Ok(PreparedMinimization::Unsupported);
    }

    let workspace = canonical_directory(workspace, "workspace")?;
    let run_root = canonical_directory(
        &workspace.join("runs").join(run_id.to_string()),
        "run evidence",
    )?;
    require_below(&workspace, &run_root, "run evidence")?;

    let expected_binary = run_root.join("input").join("harness");
    let binary = canonical_regular_file(binary, "run harness")?;
    if binary != canonical_regular_file(&expected_binary, "run harness")? {
        return Err(ClassifiedError::Validation(format!(
            "crash minimization binary is not owned by run {run_id}"
        )));
    }

    let output_root = canonical_directory(&run_root.join("out"), "run output")?;
    let crash_input = canonical_regular_file(crash_input, "crash input")?;
    require_below(&output_root, &crash_input, "crash input")?;
    let input_size = std::fs::metadata(&crash_input)
        .map_err(|error| {
            ClassifiedError::Validation(format!(
                "inspect crash input {}: {error}",
                crash_input.display()
            ))
        })?
        .len();
    if input_size == 0 || input_size > MAX_MINIMIZED_CRASH_BYTES {
        return Err(ClassifiedError::Validation(format!(
            "crash input must contain 1..={MAX_MINIMIZED_CRASH_BYTES} bytes"
        )));
    }

    let triage = ensure_child_directory(&run_root, "triage")?;
    let minimized = ensure_child_directory(&triage, "minimized")?;
    let final_path = minimized.join(format!("{crash_id}.min"));
    match std::fs::symlink_metadata(&final_path) {
        Ok(_) => {
            validate_output(&final_path)?;
            return Ok(PreparedMinimization::Complete(final_path));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ClassifiedError::Validation(format!(
                "inspect minimized crash {}: {error}",
                final_path.display()
            )));
        }
    }

    let partial_path = minimized.join(format!(".{crash_id}.{}.partial", Uuid::new_v4()));
    let binary_container = container_path(&workspace, &binary)?;
    let input_container = container_path(&workspace, &crash_input)?;
    let output_container = container_path(&workspace, &partial_path)?;
    let command = hf_crash::build_minimize_args_under(
        engine,
        &binary_container,
        &input_container,
        &output_container,
        input_timeout.unwrap_or(hf_crash::AFL_TMIN_DEFAULT_TIMEOUT),
        stdin_input,
        libfuzzer_flags,
    )
    .ok_or_else(|| ClassifiedError::Validation("engine has no crash minimizer".to_owned()))?;
    let minimized_container = container_path(&workspace, &minimized)?;
    Ok(PreparedMinimization::Run(Box::new(MinimizationRun {
        command,
        sandbox: SandboxOptions {
            extra_mounts: vec![SandboxMount::writable(minimized, minimized_container)],
            workspace_read_only: true,
            max_file_size_bytes: Some(MAX_MINIMIZED_CRASH_BYTES),
            ..SandboxOptions::default()
        },
        partial_path,
        final_path,
        published: false,
    })))
}

/// One control input staged for a sandbox replay.
#[cfg(feature = "control-replay")]
pub(crate) struct StagedControlInput {
    pub(crate) kind: hf_core::crash::CrashControlKind,
    pub(crate) container_path: String,
    pub(crate) sha256: String,
}

/// Control inputs in a private run-owned directory, removed on drop: they are
/// derivable from their kind and the candidate length.
#[cfg(feature = "control-replay")]
pub(crate) struct StagedControls {
    root: PathBuf,
    inputs: Vec<StagedControlInput>,
}

#[cfg(feature = "control-replay")]
impl StagedControls {
    pub(crate) fn inputs(&self) -> &[StagedControlInput] {
        &self.inputs
    }
}

#[cfg(feature = "control-replay")]
impl Drop for StagedControls {
    fn drop(&mut self) {
        // A leftover directory holds only benign derived bytes and is ignored
        // by later replays, which always stage a fresh directory.
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Write each control input for a candidate of `candidate_len` bytes.
///
/// # Errors
/// Returns an error when a run-owned path is not a regular directory or a
/// control cannot be written.
#[cfg(feature = "control-replay")]
pub(crate) fn stage_controls(
    workspace: &Path,
    run_id: Uuid,
    crash_id: Uuid,
    candidate_len: usize,
) -> Result<StagedControls, ClassifiedError> {
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let workspace = canonical_directory(workspace, "workspace")?;
    let run_root = canonical_directory(
        &workspace.join("runs").join(run_id.to_string()),
        "run evidence",
    )?;
    require_below(&workspace, &run_root, "run evidence")?;
    let triage = ensure_child_directory(&run_root, "triage")?;
    let controls = ensure_child_directory(&triage, "controls")?;
    let root = controls.join(format!("{crash_id}-{}", Uuid::new_v4()));
    std::fs::create_dir(&root).map_err(|error| {
        ClassifiedError::Storage(format!(
            "create control directory {}: {error}",
            root.display()
        ))
    })?;
    let mut staged = StagedControls {
        root,
        inputs: Vec::with_capacity(hf_core::crash::CrashControlKind::ALL.len()),
    };
    for (index, kind) in hf_core::crash::CrashControlKind::ALL
        .into_iter()
        .enumerate()
    {
        let bytes = kind.input(candidate_len);
        let path = staged.root.join(format!("control-{index}"));
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut file| file.write_all(&bytes))
            .map_err(|error| {
                ClassifiedError::Storage(format!("write control {}: {error}", path.display()))
            })?;
        staged.inputs.push(StagedControlInput {
            kind,
            container_path: container_path(&workspace, &path)?,
            sha256: format!("{:x}", Sha256::digest(&bytes)),
        });
    }
    Ok(staged)
}

fn canonical_directory(path: &Path, label: &str) -> Result<PathBuf, ClassifiedError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        ClassifiedError::Validation(format!("inspect {label} {}: {error}", path.display()))
    })?;
    if !metadata.file_type().is_dir() {
        return Err(ClassifiedError::Validation(format!(
            "{label} is not a regular directory: {}",
            path.display()
        )));
    }
    std::fs::canonicalize(path).map_err(|error| {
        ClassifiedError::Validation(format!("resolve {label} {}: {error}", path.display()))
    })
}

fn canonical_regular_file(path: &Path, label: &str) -> Result<PathBuf, ClassifiedError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        ClassifiedError::Validation(format!("inspect {label} {}: {error}", path.display()))
    })?;
    if !metadata.file_type().is_file() {
        return Err(ClassifiedError::Validation(format!(
            "{label} is not a regular file: {}",
            path.display()
        )));
    }
    std::fs::canonicalize(path).map_err(|error| {
        ClassifiedError::Validation(format!("resolve {label} {}: {error}", path.display()))
    })
}

fn ensure_child_directory(parent: &Path, name: &str) -> Result<PathBuf, ClassifiedError> {
    let candidate = parent.join(name);
    match std::fs::symlink_metadata(&candidate) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => {
            return Err(ClassifiedError::Validation(format!(
                "derived crash path is not a regular directory: {}",
                candidate.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(&candidate).map_err(|create_error| {
                ClassifiedError::Storage(format!(
                    "create derived crash directory {}: {create_error}",
                    candidate.display()
                ))
            })?;
        }
        Err(error) => {
            return Err(ClassifiedError::Validation(format!(
                "inspect derived crash directory {}: {error}",
                candidate.display()
            )));
        }
    }
    let resolved = canonical_directory(&candidate, "derived crash directory")?;
    require_below(parent, &resolved, "derived crash directory")?;
    Ok(resolved)
}

fn require_below(root: &Path, path: &Path, label: &str) -> Result<(), ClassifiedError> {
    if path == root || !path.starts_with(root) {
        return Err(ClassifiedError::Validation(format!(
            "{label} escapes its approved root: {}",
            path.display()
        )));
    }
    Ok(())
}

fn container_path(workspace: &Path, host: &Path) -> Result<String, ClassifiedError> {
    let relative = crate::container::strip_workspace_prefix(workspace, host).ok_or_else(|| {
        ClassifiedError::Validation(format!(
            "minimization path escapes workspace: {}",
            host.display()
        ))
    })?;
    if relative.is_absolute()
        || !relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
    {
        return Err(ClassifiedError::Validation(format!(
            "minimization path is unsafe: {}",
            host.display()
        )));
    }
    Ok(format!(
        "/work/{}",
        hf_core::runtime::posix_relative(&relative)
    ))
}

fn validate_output(path: &Path) -> Result<(), ClassifiedError> {
    let metadata = std::fs::symlink_metadata(path).map_err(|error| {
        ClassifiedError::Validation(format!(
            "inspect minimized crash {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_MINIMIZED_CRASH_BYTES
    {
        return Err(ClassifiedError::Validation(format!(
            "minimized crash is not a non-empty bounded regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
/// Directory fsync is a POSIX durability idiom: `File::open` on a directory
/// is refused on Windows, and rename durability is filesystem-managed there.
/// The call site compiles the sync out on non-Unix platforms.
#[cfg(unix)]
fn sync_parent(parent: &Path) -> Result<(), ClassifiedError> {
    std::fs::File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| {
            ClassifiedError::Storage(format!(
                "sync minimized crash directory {}: {error}",
                parent.display()
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::prepare;
    use hf_core::engine::EngineKind;
    use uuid::Uuid;

    fn run_layout(root: &std::path::Path) -> std::path::PathBuf {
        let workspace = root.join("workspace");
        let run_root = workspace
            .join("runs")
            .join("11111111-1111-1111-1111-111111111111");
        std::fs::create_dir_all(run_root.join("input")).unwrap();
        std::fs::create_dir_all(run_root.join("out")).unwrap();
        std::fs::write(run_root.join("input").join("harness"), b"binary").unwrap();
        std::fs::write(run_root.join("out").join("crash-input"), b"crash").unwrap();
        std::fs::create_dir_all(run_root.join("triage").join("minimized")).unwrap();
        workspace
    }

    fn command_with(timeout: Option<std::time::Duration>) -> Vec<String> {
        let root = tempfile::tempdir().unwrap();
        let workspace = run_layout(root.path());
        let run_root = workspace
            .join("runs")
            .join("11111111-1111-1111-1111-111111111111");
        let prepared = prepare(
            &workspace,
            uuid::Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            EngineKind::AflPlusPlus,
            &run_root.join("input").join("harness"),
            &run_root.join("out").join("crash-input"),
            Uuid::nil(),
            timeout,
            false,
            &[],
        )
        .unwrap();
        let command = match prepared {
            super::PreparedMinimization::Run(run) => run.command.clone(),
            super::PreparedMinimization::Unsupported => {
                panic!("expected a runnable minimization, got Unsupported")
            }
            super::PreparedMinimization::Complete(path) => {
                panic!("expected a runnable minimization, got Complete({path:?})")
            }
        };
        command
    }

    #[test]
    fn resolved_input_timeout_reaches_the_minimizer_argv() {
        let argv = command_with(Some(std::time::Duration::from_millis(2500)));
        let position = argv.iter().position(|arg| arg == "-t").expect("-t flag");
        assert_eq!(argv[position + 1], "2500");
    }

    #[test]
    fn absent_input_timeout_keeps_the_pinned_default() {
        let argv = command_with(None);
        let position = argv.iter().position(|arg| arg == "-t").expect("-t flag");
        assert_eq!(argv[position + 1], "1000");
    }

    #[cfg(unix)]
    #[test]
    fn container_path_accepts_canonical_child_under_symlinked_workspace_ancestor() {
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
            super::container_path(&symlink_workspace, &canonical_staged).unwrap(),
            "/work/runs/run-1/input/harness"
        );
    }
}
