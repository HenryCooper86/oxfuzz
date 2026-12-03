//! Replay many inputs through `afl-showmap`, a group per container.
//!
//! One container per input spent a ten-minute budget starting containers on any
//! corpus of about a thousand inputs. The replays stay separate processes, so
//! each input keeps its own map and exit status.

use std::path::{Path, PathBuf};

use hf_core::error::ClassifiedError;
use hf_core::runtime::{ResourceLimits, SandboxMount, SandboxOptions};

use super::harness_workspace::container_input_path;
use super::ServiceContainer;

/// Inputs one container replays. Their paths are command-line arguments.
const INPUTS_PER_CONTAINER: usize = 256;
/// Ceiling on one map: 64 Ki edges of at most twelve characters a line.
const MAX_MAP_BYTES: u64 = 1024 * 1024;
const MAPS_TARGET: &str = "/maps";

/// One input's replay.
pub(super) struct InputMap {
    /// Exit status of `afl-showmap`; 124 and 137 mean its time limit ended it.
    pub(super) exit_code: i32,
    /// The map, as `afl-showmap` prints it; empty when it wrote none.
    pub(super) map: String,
}

impl InputMap {
    /// Whether the target ran this input and crashed or hit its time limit, as
    /// opposed to `afl-showmap` failing: it exits 2 for a crash and 1 for a time
    /// limit, but 1 for its own errors too, which write no map.
    pub(super) fn target_failed(&self) -> bool {
        self.exit_code == 2 || (self.exit_code == 1 && !self.map.trim().is_empty())
    }

    /// Whether the replay was ended by its time limit.
    pub(super) const fn timed_out(&self) -> bool {
        matches!(self.exit_code, 124 | 137)
    }
}

/// What a batch replays with.
pub(super) struct ShowmapBatch<'a> {
    pub(super) workspace: &'a Path,
    /// Container path of the AFL-instrumented binary.
    pub(super) binary: &'a str,
    pub(super) image: Option<String>,
    pub(super) max_mem_mb: u64,
    pub(super) max_cpus: u32,
    pub(super) seconds_per_input: u64,
    pub(super) deadline: tokio::time::Instant,
    /// Names the operation in errors.
    pub(super) operation: &'static str,
}

impl ServiceContainer {
    /// Replay `inputs`, in order, returning one [`InputMap`] each.
    ///
    /// # Errors
    /// Returns `ClassifiedError::Sandbox` when the deadline passes or a container
    /// fails, and `Internal` when the maps it wrote cannot be read.
    pub(super) async fn replay_showmaps(
        &self,
        batch: &ShowmapBatch<'_>,
        inputs: &[PathBuf],
    ) -> Result<Vec<InputMap>, ClassifiedError> {
        let over_budget = || {
            ClassifiedError::Sandbox(format!(
                "{} exceeded its 10-minute operation budget",
                batch.operation
            ))
        };
        let mut replayed = Vec::with_capacity(inputs.len());
        for group in inputs.chunks(INPUTS_PER_CONTAINER) {
            let remaining = batch
                .deadline
                .checked_duration_since(tokio::time::Instant::now())
                .filter(|remaining| remaining.as_secs() > 0)
                .ok_or_else(over_budget)?;
            // Beside the corpus, so it is inside the approved workspace.
            let maps = batch
                .workspace
                .join(format!(".showmap-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir(&maps).map_err(|error| {
                ClassifiedError::Internal(format!("create coverage map directory: {error}"))
            })?;
            let outcome = self.replay_group(batch, group, &maps, remaining).await;
            if let Err(error) = std::fs::remove_dir_all(&maps) {
                tracing::warn!(path = %maps.display(), %error, "remove coverage maps");
            }
            match outcome? {
                Some(group) => replayed.extend(group),
                None => return Err(over_budget()),
            }
        }
        Ok(replayed)
    }

    /// Replay one group; `None` when the time that remained ended it.
    async fn replay_group(
        &self,
        batch: &ShowmapBatch<'_>,
        inputs: &[PathBuf],
        maps: &Path,
        remaining: std::time::Duration,
    ) -> Result<Option<Vec<InputMap>>, ClassifiedError> {
        let paths: Vec<String> = inputs
            .iter()
            .map(|input| container_input_path(batch.workspace, input))
            .collect();
        let args = hf_engine::showmap::build_showmap_batch_args(
            batch.binary,
            MAPS_TARGET,
            batch.seconds_per_input,
            &paths,
            super::triage::CrashReplay::of_workspace(batch.workspace).afl_delivery(),
        );
        let limits = ResourceLimits {
            max_mem_mb: batch.max_mem_mb,
            max_cpus: batch.max_cpus,
            max_duration_secs: remaining.as_secs(),
            env: std::collections::HashMap::new(),
            ptrace: false,
        };
        let sandbox = SandboxOptions {
            image: batch.image.clone(),
            workspace_read_only: true,
            extra_mounts: vec![SandboxMount::writable(maps.to_path_buf(), MAPS_TARGET)],
            max_file_size_bytes: Some(MAX_MAP_BYTES),
            ..SandboxOptions::default()
        };
        let result = self
            .runtime
            .run_command_opts(&args, batch.workspace, &limits, &sandbox)
            .await?;
        if result.termination == hf_core::runtime::CommandTermination::TimedOut {
            return Ok(None);
        }
        let result = result.require_completed(batch.operation)?;
        if result.exit_code != 0 {
            return Err(ClassifiedError::Sandbox(format!(
                "{} exited with status {}: {}",
                batch.operation,
                result.exit_code,
                result.stderr.trim()
            )));
        }
        (0..inputs.len())
            .map(|number| read_input_map(maps, number))
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }
}

fn read_input_map(maps: &Path, number: usize) -> Result<InputMap, ClassifiedError> {
    let exit = read_bounded(&maps.join(format!("{number}.exit")))?;
    let exit_code = exit
        .as_deref()
        .and_then(|status| status.trim().parse().ok())
        .ok_or_else(|| {
            ClassifiedError::Internal(format!("coverage replay {number} recorded no exit status"))
        })?;
    // A replay that writes no map has none to report, which is not an error.
    let map = read_bounded(&maps.join(number.to_string()))?.unwrap_or_default();
    Ok(InputMap { exit_code, map })
}

/// Read a regular file the sandbox wrote, or `None` when there is none.
fn read_bounded(path: &Path) -> Result<Option<String>, ClassifiedError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ClassifiedError::Internal(format!(
                "inspect coverage map: {error}"
            )))
        }
    };
    if !metadata.file_type().is_file() || metadata.len() > MAX_MAP_BYTES {
        return Err(ClassifiedError::Sandbox(
            "a coverage map is not a regular file of the expected size".to_owned(),
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|error| ClassifiedError::Internal(format!("read coverage map: {error}")))?;
    Ok(Some(String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_map_is_empty_and_a_missing_status_is_an_error() {
        let maps = tempfile::tempdir().unwrap();
        assert!(read_input_map(maps.path(), 0).is_err());
        std::fs::write(maps.path().join("0.exit"), "1\n").unwrap();
        let replay = read_input_map(maps.path(), 0).unwrap();
        assert_eq!((replay.exit_code, replay.map.as_str()), (1, ""));
        std::fs::write(maps.path().join("1.exit"), "124\n").unwrap();
        assert!(read_input_map(maps.path(), 1).unwrap().timed_out());
    }

    #[test]
    fn a_target_failure_is_told_from_a_failure_to_measure() {
        let replay = |exit_code, map: &str| InputMap {
            exit_code,
            map: map.to_owned(),
        };
        assert!(replay(2, "1:1\n").target_failed());
        assert!(replay(2, "").target_failed());
        assert!(replay(1, "1:1\n").target_failed());
        assert!(!replay(1, "").target_failed());
        assert!(!replay(0, "1:1\n").target_failed());
        assert!(!replay(127, "").target_failed());
    }

    #[cfg(unix)]
    #[test]
    fn a_map_the_target_replaced_is_refused() {
        // The target runs beside its own maps and may write there.
        let maps = tempfile::tempdir().unwrap();
        std::fs::write(maps.path().join("0.exit"), "0").unwrap();
        std::os::unix::fs::symlink("/etc/hosts", maps.path().join("0")).unwrap();
        assert!(read_input_map(maps.path(), 0).is_err());
        std::fs::write(maps.path().join("1.exit"), "0").unwrap();
        let oversized = vec![b'1'; usize::try_from(MAX_MAP_BYTES).unwrap() + 1];
        std::fs::write(maps.path().join("1"), oversized).unwrap();
        assert!(read_input_map(maps.path(), 1).is_err());
    }
}
