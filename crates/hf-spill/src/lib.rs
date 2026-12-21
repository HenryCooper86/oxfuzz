//! Overflow store for oversized tool and engine output.
//!
//! oxfuzz produces some of the largest tool output in the business: `ASan`
//! stack traces, AFL++ `fuzzer_stats` and plot data, `llvm-cov` reports, corpus
//! listings, syzkaller logs. Against a 4,000-token prompt budget
//! (`docs/design/agent-prompt-security-design.md` section 4) these either blow
//! the budget or get truncated with the interesting part thrown away.
//!
//! Spilling writes the artifact to disk and replaces it in the conversation
//! with a head/tail preview plus a locator. The full output survives as
//! retained evidence, and the model can be told where to look.
//!
//! Two properties are the actual craft, and both are tested:
//!
//! - The replacement is sized so that **preview plus notice stays within the
//!   cap**. A preview sized at the cap with a notice appended would make the
//!   result bigger than the input, which is the one thing this must never do.
//! - The store is hostile-input safe: a private root, a digest-keyed
//!   subdirectory, a random filename component, a sanitized suggested name, and
//!   exclusive owner-only creation so a planted symlink cannot redirect the
//!   write. This is `docs/standards/DEFENSIVE_PATTERNS.md` rule 6's spill
//!   clause, implemented rather than described.
//!
//! Callers treat a save failure as "keep the inline result": spilling is an
//! optimization, and turning a successful tool call into an error because its
//! transcript could not be written would be failing worse than not spilling.
//!
//! See `docs/standards/DEFENSIVE_PATTERNS.md` section 6.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

/// Why an artifact could not be spilled.
#[derive(Debug, Error)]
pub enum SpillError {
    /// The store could not be created or written.
    #[error("spill store io: {0}")]
    Io(#[from] io::Error),
}

/// A successfully spilled artifact.
#[derive(Debug, Clone)]
pub struct Spilled {
    /// Where the full artifact lives.
    pub locator: PathBuf,
    /// Size of the artifact in bytes.
    pub bytes: usize,
    /// Human-readable pointer, suitable for embedding in a notice.
    pub retrieval_hint: String,
}

/// How much the store keeps before it starts evicting.
#[derive(Debug, Clone, Copy)]
pub struct Retention {
    /// Target total size of the store, in bytes.
    ///
    /// A target rather than a guarantee: the artifact just written is never
    /// evicted, so a single artifact larger than the whole budget is kept. The
    /// alternative -- writing it and immediately deleting it -- would hand the
    /// caller a locator pointing at nothing.
    pub max_total_bytes: u64,
}

/// 256 MiB. Spill artifacts are large by nature (`llvm-cov` reports, corpus
/// listings), so a journal-sized budget would evict the previous artifact on
/// almost every save and make the store useless. Large enough to hold a real
/// working set, small enough that an unattended machine does not fill up.
const DEFAULT_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;

impl Default for Retention {
    fn default() -> Self {
        Self {
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

/// One artifact on disk, as the eviction decision sees it.
#[derive(Debug, Clone)]
struct Entry {
    path: PathBuf,
    bytes: u64,
    modified: std::time::SystemTime,
}

/// Which artifacts to remove so the store fits `max_total_bytes`, oldest first.
///
/// Pure, so the ordering is testable without depending on how fast the
/// filesystem's clock ticks. `keep` is never returned: it is the artifact whose
/// locator the caller is about to hand out.
fn evictions(mut entries: Vec<Entry>, max_total_bytes: u64, keep: &Path) -> Vec<PathBuf> {
    let mut total: u64 = entries.iter().map(|entry| entry.bytes).sum();
    if total <= max_total_bytes {
        return Vec::new();
    }

    entries.sort_by(|a, b| a.modified.cmp(&b.modified));

    let mut evicted = Vec::new();
    for entry in entries {
        if total <= max_total_bytes {
            break;
        }
        if entry.path == keep {
            continue;
        }
        total = total.saturating_sub(entry.bytes);
        evicted.push(entry.path);
    }
    evicted
}

/// A private on-disk store for spilled artifacts.
pub struct SpillStore {
    root: PathBuf,
    retention: Retention,
}

impl SpillStore {
    /// Create (or adopt) a store rooted at `root`.
    ///
    /// # Errors
    /// Returns [`SpillError::Io`] if the root cannot be created.
    pub fn new(root: PathBuf) -> Result<Self, SpillError> {
        Self::with_retention(root, Retention::default())
    }

    /// Create (or adopt) a store with an explicit retention budget.
    ///
    /// # Errors
    /// Returns [`SpillError::Io`] if the root cannot be created.
    pub fn with_retention(root: PathBuf, retention: Retention) -> Result<Self, SpillError> {
        create_private_dir(&root)?;
        Ok(Self { root, retention })
    }

    /// The store's root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The directory holding the artifacts `owner` saved. A caller that lets a
    /// read tool open spilled files grants that directory and no wider part of
    /// the store, so one owner cannot read another owner's artifacts.
    #[must_use]
    pub fn owner_dir(&self, owner: &str) -> PathBuf {
        self.root.join(format!("session-{}", digest_of(owner)))
    }

    /// Write `content` to the store and return where it landed.
    ///
    /// `owner` scopes the artifact (a session or run id); it is hashed rather
    /// than spelled out, because the path may reach a log and the identifier
    /// may not be something to leak there. `suggested_name` is advisory: it is
    /// sanitized to a single path-free component, and a random prefix keeps two
    /// saves of the same name from colliding.
    ///
    /// # Errors
    /// Returns [`SpillError::Io`] if the artifact cannot be written.
    pub fn save_text(
        &self,
        owner: &str,
        suggested_name: &str,
        content: &str,
    ) -> Result<Spilled, SpillError> {
        let dir = self.owner_dir(owner);
        create_private_dir(&dir)?;

        let path = dir.join(format!(
            "{}-{}",
            Uuid::new_v4().simple(),
            safe_name(suggested_name)
        ));
        write_private_new(&path, content.as_bytes())?;
        self.sweep(&path);

        Ok(Spilled {
            bytes: content.len(),
            retrieval_hint: format!("at {}", path.display()),
            locator: path,
        })
    }
}

impl SpillStore {
    /// Bring the store back within its budget, keeping `just_written`.
    ///
    /// Best-effort and deliberately silent about individual failures: the save
    /// already succeeded and its locator is about to be returned, so a failed
    /// cleanup must not turn that into an error. A store that cannot be swept
    /// grows, which is worse than tidy but better than losing the artifact.
    fn sweep(&self, just_written: &Path) {
        let entries = collect_entries(&self.root);
        for path in evictions(entries, self.retention.max_total_bytes, just_written) {
            if let Err(error) = fs::remove_file(&path) {
                tracing::warn!(%error, path = %path.display(), "could not evict a spilled artifact");
            }
        }
        prune_empty_dirs(&self.root);
    }
}

/// Every artifact under `root`, with the size and age eviction needs.
///
/// Unreadable entries are skipped rather than failing the walk: a file being
/// written by another process is not a reason to abandon the sweep.
fn collect_entries(root: &Path) -> Vec<Entry> {
    let mut entries = Vec::new();
    let Ok(dir) = fs::read_dir(root) else {
        return entries;
    };
    for item in dir.flatten() {
        let Ok(meta) = item.metadata() else {
            continue;
        };
        let path = item.path();
        if meta.is_dir() {
            entries.extend(collect_entries(&path));
        } else if meta.is_file() {
            entries.push(Entry {
                bytes: meta.len(),
                modified: meta.modified().unwrap_or(std::time::UNIX_EPOCH),
                path,
            });
        }
    }
    entries
}

/// Remove owner directories left empty by eviction, so the root does not
/// accumulate one directory per session forever.
fn prune_empty_dirs(root: &Path) {
    let Ok(dir) = fs::read_dir(root) else {
        return;
    };
    for item in dir.flatten() {
        if item.file_type().is_ok_and(|kind| kind.is_dir()) {
            let path = item.path();
            if fs::read_dir(&path).is_ok_and(|mut dir| dir.next().is_none()) {
                if let Err(error) = fs::remove_dir(&path) {
                    tracing::warn!(%error, path = %path.display(), "could not prune an empty spill directory");
                }
            }
        }
    }
}

/// The replacement for `content` when it exceeds `max_bytes`, or `None` when it
/// fits and should be left exactly as it is.
///
/// The result is guaranteed to be at most `max_bytes` long. That is the whole
/// contract: a caller replaces an oversized result with this and can be sure
/// the substitution did not cost more than the thing it replaced.
#[must_use]
pub fn preview_replacing(content: &str, max_bytes: usize, retrieval_hint: &str) -> Option<String> {
    if content.len() <= max_bytes {
        return None;
    }

    // The omitted count is bounded above by the whole input, so sizing the
    // notice with that figure can only over-reserve, never overflow.
    let notice = format!(
        "\n[... {} bytes omitted; full output {retrieval_hint} ...]\n",
        content.len()
    );

    // A budget too small to hold the notice cannot describe itself; truncate
    // rather than return something longer than asked for.
    let Some(budget) = max_bytes.checked_sub(notice.len()) else {
        return Some(head_within(content, max_bytes).to_owned());
    };

    let head = head_within(content, budget / 2);
    let tail = tail_within(content, budget - budget / 2);
    Some(format!("{head}{notice}{tail}"))
}

/// The longest prefix of `s` that fits `max` bytes without splitting a
/// character.
fn head_within(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// The longest suffix of `s` that fits `max` bytes without splitting a
/// character.
fn tail_within(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut start = s.len() - max;
    while start < s.len() && !s.is_char_boundary(start) {
        start += 1;
    }
    &s[start..]
}

/// A short stable digest of `owner`, safe to use as a directory name.
fn digest_of(owner: &str) -> String {
    let digest = Sha256::digest(owner.as_bytes());
    digest.iter().take(8).fold(String::new(), |mut acc, byte| {
        use std::fmt::Write;
        let _ = write!(acc, "{byte:02x}");
        acc
    })
}

/// `suggested_name` reduced to one harmless path component.
///
/// Separators, parent references, and anything outside a conservative set are
/// dropped rather than escaped, because the name is advisory: it exists to make
/// a directory listing readable, not to round-trip.
fn safe_name(suggested_name: &str) -> String {
    let cleaned: String = suggested_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // A name of dots would still be a parent reference after cleaning.
    let cleaned = cleaned.trim_matches('.').to_owned();
    if cleaned.is_empty() {
        "artifact".to_owned()
    } else {
        head_within(&cleaned, 64).to_owned()
    }
}

fn create_private_dir(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    if fs::symlink_metadata(path)?.is_dir() {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "spill path is not a regular directory",
        ))
    }
}

/// Create `path` exclusively and write `bytes`.
///
/// `create_new` is the point: it fails if anything already exists at the path,
/// including a symbolic link, so a planted link cannot redirect the write
/// somewhere else.
fn write_private_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;

    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, SpillStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SpillStore::new(dir.path().join("spill")).expect("store");
        (dir, store)
    }

    #[test]
    fn a_saved_artifact_is_readable_at_its_locator() {
        let (_dir, store) = store();
        let saved = store
            .save_text("session-1", "asan.txt", "boom")
            .expect("save");
        assert_eq!(std::fs::read_to_string(&saved.locator).unwrap(), "boom");
        assert_eq!(saved.bytes, 4);
    }

    #[test]
    fn two_saves_of_the_same_name_do_not_collide() {
        let (_dir, store) = store();
        let first = store.save_text("s", "fuzzer_stats", "a").expect("save");
        let second = store.save_text("s", "fuzzer_stats", "b").expect("save");
        assert_ne!(first.locator, second.locator);
        assert_eq!(std::fs::read_to_string(&first.locator).unwrap(), "a");
        assert_eq!(std::fs::read_to_string(&second.locator).unwrap(), "b");
    }

    #[test]
    fn an_owner_is_not_spelled_out_in_the_path() {
        // The session id is a secret-ish identifier and the path may appear in
        // logs, so the directory is keyed by its digest, not its text.
        let (_dir, store) = store();
        let saved = store
            .save_text("project-alpha-secret-id", "out.txt", "x")
            .expect("save");
        assert!(!saved
            .locator
            .to_string_lossy()
            .contains("project-alpha-secret-id"));
    }

    #[test]
    fn a_hostile_suggested_name_cannot_escape_the_store() {
        let (_dir, store) = store();
        let saved = store
            .save_text("s", "../../../../etc/passwd", "x")
            .expect("save");
        assert!(
            saved.locator.starts_with(store.root()),
            "spilled artifact escaped the store root: {:?}",
            saved.locator
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_root_and_the_artifact_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, store) = store();
        let saved = store.save_text("s", "out.txt", "x").expect("save");
        let root_mode = std::fs::metadata(store.root())
            .unwrap()
            .permissions()
            .mode();
        let file_mode = std::fs::metadata(&saved.locator)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(root_mode & 0o777, 0o700, "spill root must be private");
        assert_eq!(file_mode & 0o777, 0o600, "spilled artifact must be private");
    }

    #[cfg(unix)]
    #[test]
    fn saving_rejects_a_symlinked_owner_directory() {
        use std::os::unix::fs::symlink;

        let (dir, store) = store();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        symlink(
            &outside,
            store.root().join(format!("session-{}", digest_of("s"))),
        )
        .unwrap();

        assert!(store.save_text("s", "out.txt", "retained output").is_err());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn retention_does_not_delete_files_through_directory_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let store =
            SpillStore::with_retention(dir.path().join("spill"), Retention { max_total_bytes: 0 })
                .unwrap();
        let outside = dir.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let unrelated = outside.join("unrelated.txt");
        fs::write(&unrelated, "not a spilled artifact").unwrap();
        symlink(&outside, store.root().join("linked-directory")).unwrap();

        let saved = store.save_text("s", "out.txt", "retained output").unwrap();

        assert_eq!(
            fs::read_to_string(&unrelated).unwrap(),
            "not a spilled artifact"
        );
        assert_eq!(
            fs::read_to_string(saved.locator).unwrap(),
            "retained output"
        );
    }

    // -- retention ---------------------------------------------------------

    fn entry(path: &str, bytes: u64, age_secs: u64) -> Entry {
        Entry {
            path: PathBuf::from(path),
            bytes,
            modified: std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000 - age_secs),
        }
    }

    #[test]
    fn a_store_within_budget_evicts_nothing() {
        let entries = vec![entry("a", 10, 30), entry("b", 10, 20)];
        assert!(evictions(entries, 100, Path::new("b")).is_empty());
    }

    #[test]
    fn the_oldest_artifacts_are_evicted_until_the_store_fits() {
        // 60 bytes against a 25-byte budget: the two oldest go, the rest stay.
        let entries = vec![
            entry("oldest", 20, 300),
            entry("older", 20, 200),
            entry("newest", 20, 100),
        ];
        let evicted = evictions(entries, 25, Path::new("newest"));
        assert_eq!(
            evicted,
            vec![PathBuf::from("oldest"), PathBuf::from("older")]
        );
    }

    #[test]
    fn the_artifact_just_written_is_never_evicted() {
        // Its locator was just handed to the model; deleting it would leave a
        // notice pointing at nothing.
        let entries = vec![entry("old", 10, 300), entry("just-written", 500, 0)];
        let evicted = evictions(entries, 20, Path::new("just-written"));
        assert_eq!(evicted, vec![PathBuf::from("old")]);
    }

    #[test]
    fn an_artifact_larger_than_the_whole_budget_still_survives() {
        // The budget is a target, not a guarantee: one oversized artifact is
        // kept rather than written and immediately deleted.
        let entries = vec![entry("huge", 5_000, 0)];
        assert!(evictions(entries, 100, Path::new("huge")).is_empty());
    }

    #[test]
    fn saving_past_the_budget_evicts_older_artifacts_from_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SpillStore::with_retention(
            dir.path().join("spill"),
            Retention {
                max_total_bytes: 4_000,
            },
        )
        .expect("store");

        let mut last = None;
        for i in 0..8 {
            last = Some(
                store
                    .save_text("s", "out.txt", &"x".repeat(1_000))
                    .expect("save")
                    .locator,
            );
            assert!(
                total_bytes_under(store.root()) <= 5_000,
                "store grew past its budget on save {i}"
            );
        }

        let last = last.expect("at least one save");
        assert!(last.exists(), "the newest artifact was evicted");
    }

    #[test]
    fn retention_applies_across_owners() {
        // Two sessions sharing one root must not each get the full budget.
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SpillStore::with_retention(
            dir.path().join("spill"),
            Retention {
                max_total_bytes: 3_000,
            },
        )
        .expect("store");

        for i in 0..6 {
            store
                .save_text(&format!("session-{i}"), "out.txt", &"y".repeat(1_000))
                .expect("save");
        }
        assert!(total_bytes_under(store.root()) <= 4_000);
    }

    fn total_bytes_under(root: &Path) -> u64 {
        let mut total = 0;
        let Ok(entries) = std::fs::read_dir(root) else {
            return 0;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                total += total_bytes_under(&path);
            } else if let Ok(meta) = std::fs::metadata(&path) {
                total += meta.len();
            }
        }
        total
    }

    // -- preview sizing ----------------------------------------------------

    #[test]
    fn a_small_result_is_left_alone() {
        assert_eq!(preview_replacing("short", 100, "at /tmp/x"), None);
    }

    #[test]
    fn the_replacement_never_exceeds_the_cap() {
        // The whole point: spilling must not be able to *add* bytes. A notice
        // appended to a preview sized at the cap would do exactly that.
        let content = "x".repeat(10_000);
        for cap in [200_usize, 500, 1_000, 4_000] {
            let replacement =
                preview_replacing(&content, cap, "at /tmp/spill/abc").expect("capped");
            assert!(
                replacement.len() <= cap,
                "cap {cap} exceeded: replacement was {} bytes",
                replacement.len()
            );
        }
    }

    #[test]
    fn the_replacement_keeps_a_head_and_a_tail_and_names_the_locator() {
        let content = format!("HEAD{}TAIL", "x".repeat(5_000));
        let replacement = preview_replacing(&content, 400, "at /tmp/spill/abc").expect("capped");
        assert!(replacement.starts_with("HEAD"));
        assert!(replacement.trim_end().ends_with("TAIL"));
        assert!(replacement.contains("/tmp/spill/abc"));
    }

    #[test]
    fn a_cap_too_small_for_a_notice_still_respects_the_cap() {
        // Degenerate but reachable if a caller passes a tiny budget; it must
        // truncate rather than overflow or panic.
        let content = "x".repeat(1_000);
        let replacement = preview_replacing(&content, 20, "at /tmp/x").expect("capped");
        assert!(replacement.len() <= 20);
    }

    #[test]
    fn a_multibyte_result_is_previewed_on_character_boundaries() {
        let content = "\u{65e5}".repeat(5_000);
        for cap in 300..303 {
            let replacement = preview_replacing(&content, cap, "at /tmp/x").expect("capped");
            assert!(replacement.len() <= cap);
            assert!(replacement.starts_with('\u{65e5}'));
            assert!(replacement.ends_with('\u{65e5}'));
        }
    }
}
