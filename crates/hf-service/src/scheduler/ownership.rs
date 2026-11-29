//! Single-owner lock for a schedules file.
//!
//! A scheduler loads `schedules.json` once and from then on treats its own
//! in-memory copy as the truth: it ticks, fires, and writes that copy back. A
//! second process writing the same file is invisible to it, and the
//! write-generation check then refuses every later write of the first. So
//! one process owns the file at a time: it holds an exclusive OS lock on a
//! sibling file for as long as it may write, and the OS releases the lock if
//! the owner dies. This lock is separate from the short path lease
//! (`.schedules.json.lock`) that serializes each individual write.
//!
//! A lock that stays busy for the whole wait is a live owner. A lock busy only
//! for a moment is not: a short `oxfuzz schedule` edit holds it briefly, and a
//! process being spawned when the owner closed its lock carries a copy of the
//! descriptor until it execs (see `crate::recovery::lock_held_by_live_owner`).

use std::fs::{File, OpenOptions, TryLockError};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::campaign_state::StateFileError;

use super::CampaignSchedulerError;

/// How often a busy owner lock is retried while waiting.
const OWNER_LOCK_POLL: Duration = Duration::from_millis(20);

/// The exclusive owner lock of one schedules file, released on drop.
pub(super) struct ScheduleOwnerLock {
    file: File,
}

impl Drop for ScheduleOwnerLock {
    fn drop(&mut self) {
        crate::advisory_lock::unlock_advisory_file(&self.file);
    }
}

/// `.schedules.json.owner.lock` beside `schedules.json`.
fn owner_lock_path(schedules_path: &Path) -> PathBuf {
    let name = schedules_path
        .file_name()
        .map_or_else(|| "schedules.json".into(), |name| name.to_string_lossy());
    let lock_name = format!(".{name}.owner.lock");
    schedules_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(
            || PathBuf::from(&lock_name),
            |parent| parent.join(&lock_name),
        )
}

fn io_error(
    operation: &'static str,
    path: &Path,
    source: std::io::Error,
) -> CampaignSchedulerError {
    CampaignSchedulerError::State(StateFileError::Io {
        operation,
        path: path.to_path_buf(),
        source,
    })
}

/// Take the owner lock of `schedules_path`, waiting up to `wait` for a brief
/// holder to let go.
///
/// # Errors
/// Returns [`CampaignSchedulerError::OwnedByAnotherProcess`] when the lock
/// stays held for the whole wait, or a state-file error when the lock file
/// cannot be created or locked.
pub(super) async fn acquire(
    schedules_path: &Path,
    wait: Duration,
) -> Result<ScheduleOwnerLock, CampaignSchedulerError> {
    let path = owner_lock_path(schedules_path);
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|source| io_error("create lock directory for", &path, source))?;
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|source| io_error("open owner lock", &path, source))?;
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(ScheduleOwnerLock { file }),
            Err(TryLockError::WouldBlock) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep_until(
                    deadline.min(tokio::time::Instant::now() + OWNER_LOCK_POLL),
                )
                .await;
            }
            Err(TryLockError::WouldBlock) => {
                return Err(CampaignSchedulerError::OwnedByAnotherProcess {
                    path: schedules_path.to_path_buf(),
                })
            }
            Err(TryLockError::Error(source)) => {
                return Err(io_error("lock owner lock", &path, source))
            }
        }
    }
}
