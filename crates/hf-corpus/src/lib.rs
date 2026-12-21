//! `hf-corpus` provides bounded, no-follow corpus I/O.
//!
//! | Area | API |
//! | --- | --- |
//! | Retained inputs | [`seed`], [`list`], [`prune`] |
//! | Outside inputs | [`import`], [`import_seeds`] |
//! | Engine discoveries | [`grow`], [`absorb`], [`minimize`] |
//! | Run isolation | [`snapshot`], [`merge_snapshot`] |

use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{DirEntry, File};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use hf_core::corpus::{Corpus, CorpusEntry, CorpusSource};
use hf_core::error::ClassifiedError;
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Maximum bounded I/O accepted by corpus operations.
///
/// Callers of explicit-limit APIs may lower these fields relative to
/// [`DEFAULT_CORPUS_LIMITS`], but may not raise them.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CorpusLimits {
    /// Maximum number of directory entries inspected in one operation.
    pub max_entries: usize,
    /// Maximum bytes accepted from one corpus input.
    pub max_input_bytes: u64,
    /// Maximum aggregate bytes accepted across one corpus.
    pub max_total_bytes: u64,
}

/// Default corpus I/O budget: 100,000 entries, 16 MiB per input, 512 MiB total.
pub const DEFAULT_CORPUS_LIMITS: CorpusLimits = CorpusLimits {
    max_entries: 100_000,
    max_input_bytes: 16 * 1024 * 1024,
    max_total_bytes: 512 * 1024 * 1024,
};

#[derive(Debug)]
struct PreparedInput {
    name: OsString,
    data: Vec<u8>,
    sha256: String,
}

/// Exact accounting for one external flat-directory import.
#[derive(Debug)]
pub struct ImportOutcome {
    /// Corpus inventory after the accepted writes.
    pub corpus: Corpus,
    /// Source directory entries inspected, including skipped entries.
    pub inspected: usize,
    /// Nonempty regular source inputs that were eligible for deduplication.
    pub eligible: usize,
    /// Eligible inputs whose content was already retained or repeated in-source.
    pub duplicates: usize,
    /// Empty, nonregular, vanished, or uninspectable source entries skipped.
    pub skipped: usize,
    /// New inputs committed to the retained corpus.
    pub added: usize,
    /// Bytes in the newly committed inputs.
    pub added_bytes: u64,
}

/// Seed a corpus with initial inputs.
///
/// Each input is written to `corpus_root/<name>`. The returned corpus is the
/// full root inventory after the writes (the same contract as [`grow`],
/// [`remove`], and [`minimize`]): existing entries appear alongside the new
/// seeds, so a caller that persists the result keeps the retained corpus
/// intact. Entries this call wrote are tagged [`CorpusSource::Seed`]; every
/// other listed entry carries the listing's [`CorpusSource::Manual`].
///
/// # Errors
/// Returns `ClassifiedError` if validation, bounded listing, or writing fails.
pub async fn seed(
    target_id: Uuid,
    corpus_root: &Path,
    inputs: Vec<(Vec<u8>, String)>,
) -> Result<Corpus, ClassifiedError> {
    seed_with_limits(target_id, corpus_root, inputs, DEFAULT_CORPUS_LIMITS).await
}

/// Seed a corpus under an explicit I/O budget.
///
/// Every occupied filename counts toward the resulting entry limit. Regular
/// entries and all replacements determine the final aggregate-byte total,
/// independent of input order, before the first payload is written.
///
/// # Errors
/// Returns `ClassifiedError` if validation, bounded listing, or writing fails.
pub async fn seed_with_limits(
    target_id: Uuid,
    corpus_root: &Path,
    inputs: Vec<(Vec<u8>, String)>,
    limits: CorpusLimits,
) -> Result<Corpus, ClassifiedError> {
    let corpus_root = corpus_root.to_path_buf();
    tokio::task::spawn_blocking(move || seed_blocking(target_id, &corpus_root, inputs, limits))
        .await
        .map_err(|error| ClassifiedError::Internal(format!("seed task failed: {error}")))?
}

fn seed_blocking(
    target_id: Uuid,
    corpus_root: &Path,
    inputs: Vec<(Vec<u8>, String)>,
    limits: CorpusLimits,
) -> Result<Corpus, ClassifiedError> {
    validate_limits(limits)?;
    validate_seed_inputs(&inputs, limits)?;
    ensure_regular_directory(corpus_root)?;
    validate_seed_result(corpus_root, &inputs, limits)?;
    // The final listing cannot know provenance, so remember the on-disk
    // names this call writes and re-tag exactly those entries as `Seed`.
    let mut written: HashSet<OsString> = HashSet::with_capacity(inputs.len());
    for (data, name) in inputs {
        let name = safe_entry_name(&name)?;
        written.insert(name.to_owned());
        let path = corpus_root.join(name);
        atomic_write(&path, &data)?;
    }
    // End with a bounded listing of the full root, exactly like `remove` and
    // `absorb`: the returned inventory must cover entries the run did not
    // write, or a caller replacing its durable record from this corpus would
    // silently drop them. Entries written above are re-tagged so a first-time
    // seed keeps its `Seed` provenance through the relist.
    let mut corpus = list_with_limits(corpus_root, limits)?;
    for entry in &mut corpus.entries {
        if entry
            .path
            .file_name()
            .is_some_and(|name| written.contains(name))
        {
            entry.source = CorpusSource::Seed;
        }
    }
    corpus.target_id = target_id;
    Ok(corpus)
}

/// Remove named entries from a corpus root, returning the corpus as it stands
/// after removal. The inverse of [`seed`] for generated seeds a measurement
/// has disqualified.
///
/// Removal is confined to regular files directly inside `corpus_root`,
/// addressed by names that pass the same `safe_entry_name` confinement as
/// writes. A named entry that does not exist, or is not a regular file, is an
/// error rather than a silent skip: a concurrent mutation must never let a
/// caller believe it replaced something it did not. Repeated names are rejected
/// before deletion. The root itself is
/// re-listed (bounded) before and after, so the returned corpus is exact.
///
/// # Errors
/// Returns `ClassifiedError` when the root is not a regular directory, a name
/// is not one safe path component, a named entry is missing or not a regular
/// file, or the filesystem refuses the removal.
pub fn remove(corpus_root: &Path, names: &[String]) -> Result<Corpus, ClassifiedError> {
    remove_with_limits(corpus_root, names, DEFAULT_CORPUS_LIMITS)
}

/// Remove named entries under an explicit I/O budget.
///
/// # Errors
/// Returns `ClassifiedError` under the same conditions as [`remove`], plus a
/// limit violation during the surrounding listings.
pub fn remove_with_limits(
    corpus_root: &Path,
    names: &[String],
    limits: CorpusLimits,
) -> Result<Corpus, ClassifiedError> {
    validate_limits(limits)?;
    ensure_regular_directory(corpus_root)?;
    enforce_entry_limit(names.len(), limits)?;
    let mut unique_names = HashSet::with_capacity(names.len());
    let mut paths = Vec::with_capacity(names.len());
    // Validate every name against the filesystem before deleting anything, so
    // a bad name cannot leave a half-removed corpus. The check is on
    // `symlink_metadata` (the exact inode to be unlinked): `list_with_limits`
    // skips non-regular entries rather than failing, so listing membership
    // could neither prove existence nor regularity here.
    for name in names {
        let safe = safe_entry_name(name)?;
        if !unique_names.insert(safe) {
            return Err(ClassifiedError::Validation(format!(
                "duplicate corpus entry name: {name}"
            )));
        }
        let path = corpus_root.join(safe);
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_file() => {}
            Ok(_) => {
                return Err(ClassifiedError::Validation(format!(
                    "corpus entry to remove is not a regular file: {name}"
                )));
            }
            Err(_) => {
                return Err(ClassifiedError::Validation(format!(
                    "corpus entry to remove does not exist: {name}"
                )));
            }
        }
        paths.push(path);
    }
    list_with_limits(corpus_root, limits)?;
    for path in paths {
        std::fs::remove_file(&path).map_err(|error| {
            ClassifiedError::Internal(format!(
                "cannot remove corpus entry {}: {error}",
                path.display()
            ))
        })?;
    }
    list_with_limits(corpus_root, limits)
}

fn validate_seed_result(
    corpus_root: &Path,
    inputs: &[(Vec<u8>, String)],
    limits: CorpusLimits,
) -> Result<(), ClassifiedError> {
    let existing = list_with_limits(corpus_root, limits)?;
    let mut inspected = 0;
    let mut names: HashSet<OsString> =
        sorted_directory_entries(corpus_root, &mut inspected, limits)?
            .iter()
            .map(DirEntry::file_name)
            .collect();
    let mut sizes_by_name: HashMap<OsString, u64> = existing
        .entries
        .iter()
        .filter_map(|entry| {
            entry
                .path
                .file_name()
                .map(|name| (name.to_owned(), entry.size))
        })
        .collect();
    for (data, name) in inputs {
        let name = safe_entry_name(name)?.to_owned();
        names.insert(name.clone());
        sizes_by_name.insert(name, data_len_u64(data)?);
    }
    enforce_entry_limit(names.len(), limits)?;
    sizes_by_name
        .values()
        .try_fold(0, |total, size| checked_total(total, *size, limits))?;
    Ok(())
}

fn validate_seed_inputs(
    inputs: &[(Vec<u8>, String)],
    limits: CorpusLimits,
) -> Result<(), ClassifiedError> {
    enforce_entry_limit(inputs.len(), limits)?;
    let mut names = HashSet::new();
    let mut total_bytes = 0_u64;
    for (data, name) in inputs {
        let name = safe_entry_name(name)?;
        if !names.insert(name.to_owned()) {
            return Err(ClassifiedError::Validation(format!(
                "duplicate corpus entry name: {}",
                name.to_string_lossy()
            )));
        }
        let size = u64::try_from(data.len()).map_err(|_| {
            ClassifiedError::Validation("corpus input size does not fit in u64".to_owned())
        })?;
        enforce_input_size(size, limits, name.to_string_lossy().as_ref())?;
        total_bytes = checked_total(total_bytes, size, limits)?;
    }
    Ok(())
}

/// Grow the corpus by pulling new coverage-inducing inputs from the engine
/// output directory.
///
/// New inputs live in different places per engine: AFL++ writes them to a
/// `queue/` directory (nested under an instance dir for single-instance runs,
/// e.g. `out/default/queue/`), while libFuzzer writes them in place into the
/// corpus directory itself -- so its `out/` holds only crash artifacts. This
/// pulls from the queue directories and any plausible top-level inputs, while
/// excluding crash artifacts (`crash-*`, `SIG*.PC.*`, ...) and engine
/// bookkeeping (`fuzzer_stats`, `plot_data`, ...) that must not enter the
/// corpus. Files already present (by sha256) are skipped.
///
/// # Errors
/// Returns `ClassifiedError` if a pulled input cannot be copied.
pub fn grow(corpus_root: &Path, engine_out: &Path) -> Result<Corpus, ClassifiedError> {
    let limits = DEFAULT_CORPUS_LIMITS;
    ensure_regular_directory(corpus_root)?;
    let existing = list_with_limits(corpus_root, limits)?;
    let mut seen: HashSet<String> = existing.entries.iter().map(|e| e.sha256.clone()).collect();
    let mut entries = existing.entries;
    let mut reserved_names = HashSet::new();
    let mut total_bytes = corpus_size(&entries, limits)?;

    for path in collect_candidate_inputs(engine_out, limits)? {
        let Some(data) = read_regular_file_bounded(&path, limits)? else {
            continue;
        };
        if data.is_empty() {
            continue;
        }
        let hash = sha256_hex(&data);
        if !seen.insert(hash.clone()) {
            continue;
        }
        enforce_entry_limit(entries.len().saturating_add(1), limits)?;
        total_bytes = checked_total(total_bytes, data_len_u64(&data)?, limits)?;
        let preferred = path
            .file_name()
            .map_or_else(|| OsString::from(&hash), std::ffi::OsStr::to_owned);
        let name = unique_destination_name(corpus_root, &preferred, &hash, &mut reserved_names)?;
        let dest = corpus_root.join(name);
        atomic_write(&dest, &data)?;
        entries.push(make_entry(&dest, &data, CorpusSource::Fuzzer));
    }
    Ok(Corpus {
        id: Uuid::new_v4(),
        target_id: Uuid::nil(),
        root: corpus_root.to_path_buf(),
        entries,
    })
}

/// How much larger than its raw bytes an engine-encoded corpus file may be:
/// a text encoding that escapes every byte (`\xNN`) is four times the input.
const ENCODED_EXPANSION: u64 = 4;
/// Fixed room for an encoding's header and delimiters.
const ENCODED_OVERHEAD_BYTES: u64 = 256;

/// The read budget for engine-encoded files whose decoded bytes must fit
/// `limits`.
fn encoded_limits(limits: CorpusLimits) -> CorpusLimits {
    CorpusLimits {
        max_input_bytes: limits
            .max_input_bytes
            .saturating_mul(ENCODED_EXPANSION)
            .saturating_add(ENCODED_OVERHEAD_BYTES),
        ..limits
    }
}

/// Write every input of a flat corpus into `destination` in an engine's own
/// corpus encoding, for an engine that does not read raw input files (Go's
/// native fuzzer). Each file is named by the SHA-256 of its raw bytes, so the
/// same corpus always produces the same directory. Returns the number of
/// files written.
///
/// # Errors
/// Returns `ClassifiedError` when the corpus is not a safe flat directory
/// within the default limits, `destination` cannot be created as a regular
/// directory, or a file cannot be written.
pub fn export_encoded(
    corpus_root: &Path,
    destination: &Path,
    encode: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Result<usize, ClassifiedError> {
    let prepared = prepare_flat_directory(corpus_root, DEFAULT_CORPUS_LIMITS)?;
    ensure_regular_directory(destination)?;
    ensure_distinct_directories(corpus_root, destination)?;
    for input in &prepared {
        atomic_write(&destination.join(&input.sha256), &encode(&input.data))?;
    }
    Ok(prepared.len())
}

/// Grow the corpus from a directory of engine-encoded inputs (the
/// counterpart of [`export_encoded`]).
///
/// Only regular files directly inside `encoded_dir` are read, under a size
/// budget derived from the corpus limits; symlinks and directories are
/// skipped. A file `decode` refuses, or one that decodes to no bytes, is
/// skipped. Decoded inputs already present (by SHA-256) are skipped; new ones
/// are written under their hash and tagged [`CorpusSource::Fuzzer`]. A missing
/// `encoded_dir` means the engine kept nothing.
///
/// # Errors
/// Returns `ClassifiedError` when the corpus cannot be listed, a limit is
/// exceeded, or a decoded input cannot be written.
pub fn grow_decoded(
    corpus_root: &Path,
    encoded_dir: &Path,
    decode: &dyn Fn(&[u8]) -> Option<Vec<u8>>,
) -> Result<Corpus, ClassifiedError> {
    let limits = DEFAULT_CORPUS_LIMITS;
    ensure_regular_directory(corpus_root)?;
    let existing = list_with_limits(corpus_root, limits)?;
    let mut seen: HashSet<String> = existing.entries.iter().map(|e| e.sha256.clone()).collect();
    let mut entries = existing.entries;
    let mut reserved_names = HashSet::new();
    let mut total_bytes = corpus_size(&entries, limits)?;

    if is_regular_directory(encoded_dir) {
        let mut inspected = 0_usize;
        for entry in sorted_directory_entries(encoded_dir, &mut inspected, limits)? {
            let path = entry.path();
            let Some(encoded) = read_regular_file_bounded(&path, encoded_limits(limits))? else {
                continue;
            };
            let Some(data) = decode(&encoded).filter(|data| !data.is_empty()) else {
                continue;
            };
            let size = data_len_u64(&data)?;
            enforce_input_size(size, limits, &path.display().to_string())?;
            let hash = sha256_hex(&data);
            if !seen.insert(hash.clone()) {
                continue;
            }
            enforce_entry_limit(entries.len().saturating_add(1), limits)?;
            total_bytes = checked_total(total_bytes, size, limits)?;
            let name = unique_destination_name(
                corpus_root,
                std::ffi::OsStr::new(&hash),
                &hash,
                &mut reserved_names,
            )?;
            let dest = corpus_root.join(name);
            atomic_write(&dest, &data)?;
            entries.push(make_entry(&dest, &data, CorpusSource::Fuzzer));
        }
    }
    Ok(Corpus {
        id: Uuid::new_v4(),
        target_id: Uuid::nil(),
        root: corpus_root.to_path_buf(),
        entries,
    })
}

/// Copy a retained flat corpus into an empty run-local directory.
///
/// The source is fully preflighted before the first destination write. Any
/// symlink or non-regular source entry fails closed. Files are copied in
/// deterministic filename order through fresh-inode atomic writes.
///
/// # Errors
/// Returns `ClassifiedError` when either directory is unsafe, the destination
/// is not empty, an I/O limit is exceeded, or a file cannot be copied.
pub fn snapshot(corpus_root: &Path, run_root: &Path) -> Result<Corpus, ClassifiedError> {
    snapshot_with_limits(corpus_root, run_root, DEFAULT_CORPUS_LIMITS)
}

/// Copy a retained flat corpus under an explicit I/O budget.
///
/// See [`snapshot`] for safety and ordering guarantees.
///
/// # Errors
/// Returns `ClassifiedError` when validation, bounded reading, or copying
/// fails.
pub fn snapshot_with_limits(
    corpus_root: &Path,
    run_root: &Path,
    limits: CorpusLimits,
) -> Result<Corpus, ClassifiedError> {
    validate_limits(limits)?;
    let prepared = prepare_flat_directory(corpus_root, limits)?;
    ensure_regular_directory(run_root)?;
    ensure_distinct_directories(corpus_root, run_root)?;
    ensure_empty_directory(run_root, limits)?;

    let mut entries = Vec::with_capacity(prepared.len());
    for input in prepared {
        let destination = run_root.join(&input.name);
        atomic_write(&destination, &input.data)?;
        entries.push(make_entry(&destination, &input.data, CorpusSource::Manual));
    }
    Ok(Corpus {
        id: Uuid::new_v4(),
        target_id: Uuid::nil(),
        root: run_root.to_path_buf(),
        entries,
    })
}

/// Merge new inputs from a run-local snapshot into the retained corpus.
///
/// Both flat directories are fully preflighted before the first retained
/// corpus write. Symlinks and non-regular entries fail closed. Content already
/// present in the retained corpus is skipped by SHA-256; unique inputs are
/// added through fresh-inode atomic writes and tagged [`CorpusSource::Fuzzer`].
/// The returned count is the number of newly retained inputs.
///
/// # Errors
/// Returns `ClassifiedError` when a directory is unsafe, the combined corpus
/// exceeds a limit, or an atomic write fails.
pub fn merge_snapshot(
    corpus_root: &Path,
    run_root: &Path,
) -> Result<(Corpus, usize), ClassifiedError> {
    merge_snapshot_with_limits(corpus_root, run_root, DEFAULT_CORPUS_LIMITS)
}

/// Merge a run-local snapshot under an explicit I/O budget.
///
/// See [`merge_snapshot`] for safety, deduplication, and ordering guarantees.
///
/// # Errors
/// Returns `ClassifiedError` when preflight, bounded reading, or copying fails.
pub fn merge_snapshot_with_limits(
    corpus_root: &Path,
    run_root: &Path,
    limits: CorpusLimits,
) -> Result<(Corpus, usize), ClassifiedError> {
    validate_limits(limits)?;
    ensure_regular_directory(corpus_root)?;
    ensure_distinct_directories(corpus_root, run_root)?;
    let retained = list_flat_directory(corpus_root, limits)?;
    let discovered = prepare_flat_directory(run_root, limits)?;

    let mut seen: HashSet<String> = retained.iter().map(|entry| entry.sha256.clone()).collect();
    let mut names: HashSet<OsString> = retained
        .iter()
        .filter_map(|entry| entry.path.file_name().map(std::ffi::OsStr::to_owned))
        .collect();
    let mut total_bytes = corpus_size(&retained, limits)?;
    let mut additions = Vec::new();
    for mut input in discovered {
        if !seen.insert(input.sha256.clone()) {
            continue;
        }
        enforce_entry_limit(retained.len().saturating_add(additions.len() + 1), limits)?;
        total_bytes = checked_total(total_bytes, data_len_u64(&input.data)?, limits)?;
        input.name = unique_input_name(&input.name, &input.sha256, &mut names);
        additions.push(input);
    }

    let mut entries = retained;
    for input in &additions {
        let destination = corpus_root.join(&input.name);
        atomic_write(&destination, &input.data)?;
        entries.push(make_entry(&destination, &input.data, CorpusSource::Fuzzer));
    }
    let added = additions.len();
    Ok((
        Corpus {
            id: Uuid::new_v4(),
            target_id: Uuid::nil(),
            root: corpus_root.to_path_buf(),
            entries,
        },
        added,
    ))
}

/// Collect candidate coverage-input files from an engine output directory:
/// every file directly under a `queue/` dir (AFL++, including the nested
/// `out/<instance>/queue/` layout) plus top-level files that look like inputs
/// rather than crash artifacts or bookkeeping.
fn collect_candidate_inputs(
    engine_out: &Path,
    limits: CorpusLimits,
) -> Result<Vec<PathBuf>, ClassifiedError> {
    let mut candidates = Vec::new();
    if !is_regular_directory(engine_out) {
        return Ok(candidates);
    }

    let mut queue_dirs = vec![engine_out.join("queue")];
    let mut inspected = 0_usize;
    let top_entries = sorted_directory_entries(engine_out, &mut inspected, limits)?;
    for entry in &top_entries {
        let file_type = entry.file_type().map_err(|error| {
            ClassifiedError::Internal(format!("inspect engine output entry: {error}"))
        })?;
        if file_type.is_dir() {
            let queue = entry.path().join("queue");
            if is_regular_directory(&queue) {
                queue_dirs.push(queue);
            }
        } else if file_type.is_file()
            && is_coverage_input_name(&entry.file_name().to_string_lossy())
        {
            candidates.push(entry.path());
        }
    }
    queue_dirs.sort();
    queue_dirs.dedup();
    for dir in queue_dirs {
        if !is_regular_directory(&dir) {
            continue;
        }
        for entry in sorted_directory_entries(&dir, &mut inspected, limits)? {
            let file_type = entry.file_type().map_err(|error| {
                ClassifiedError::Internal(format!("inspect engine queue entry: {error}"))
            })?;
            if file_type.is_file() {
                candidates.push(entry.path());
            }
        }
    }

    candidates.sort();
    candidates.dedup();
    enforce_entry_limit(candidates.len(), limits)?;
    Ok(candidates)
}

/// Whether a top-level engine-output filename is a coverage input rather than a
/// crash artifact or engine bookkeeping file.
fn is_coverage_input_name(name: &str) -> bool {
    const ARTIFACT_PREFIXES: &[&str] = &["crash-", "leak-", "timeout-", "oom-", "slow-unit-"];
    const BOOKKEEPING: &[&str] = &[
        "fuzzer_stats",
        "fuzzer_setup",
        "cmdline",
        "plot_data",
        "fastresume.bin",
        ".cur_input",
        "README.txt",
        "HONGGFUZZ.REPORT.TXT",
        hf_core::engine::HONGGFUZZ_STATS_FILE,
    ];
    if ARTIFACT_PREFIXES.iter().any(|p| name.starts_with(p)) || BOOKKEEPING.contains(&name) {
        return false;
    }
    // honggfuzz crash files: SIG<signal>.PC.<...>.
    !(name.starts_with("SIG") && name.contains(".PC."))
}

/// Whether `path` is a real directory rather than a symlink to one.
fn is_regular_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_dir())
}

/// Create a directory if needed, then reject symlinks and non-directories.
fn ensure_regular_directory(path: &Path) -> Result<(), ClassifiedError> {
    std::fs::create_dir_all(path)
        .map_err(|e| ClassifiedError::Internal(format!("mkdir {}: {e}", path.display())))?;
    if is_regular_directory(path) {
        Ok(())
    } else {
        Err(ClassifiedError::Validation(format!(
            "corpus path is not a regular directory: {}",
            path.display()
        )))
    }
}

/// Accept one filename component only; absolute paths and traversal escape the
/// corpus boundary and are never valid seed names.
fn safe_entry_name(name: &str) -> Result<&std::ffi::OsStr, ClassifiedError> {
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) => Ok(name),
        _ => Err(ClassifiedError::Validation(format!(
            "corpus entry name must be one path component: {name}"
        ))),
    }
}

/// Replace a corpus entry through a fresh inode so an attacker-planted
/// destination symlink is replaced rather than followed.
fn atomic_write(path: &Path, data: &[u8]) -> Result<(), ClassifiedError> {
    use std::io::Write as _;

    let parent = path.parent().ok_or_else(|| {
        ClassifiedError::Validation(format!("corpus entry has no parent: {}", path.display()))
    })?;
    if !is_regular_directory(parent) {
        return Err(ClassifiedError::Validation(format!(
            "corpus entry parent is not a regular directory: {}",
            parent.display()
        )));
    }
    let mut temporary = tempfile::Builder::new()
        .prefix(".oxfuzz-corpus-")
        .tempfile_in(parent)
        .map_err(|e| ClassifiedError::Internal(format!("create corpus temp: {e}")))?;
    temporary
        .write_all(data)
        .map_err(|e| ClassifiedError::Internal(format!("write corpus temp: {e}")))?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|e| ClassifiedError::Internal(format!("sync corpus temp: {e}")))?;
    temporary
        .persist(path)
        .map_err(|e| ClassifiedError::Internal(format!("commit corpus entry: {}", e.error)))?;
    Ok(())
}

/// Import an external corpus directory (for example an OSS-Fuzz corpus
/// checkout) into a corpus root: bounded listing, content-addressed
/// destination names, hash-deduplicated against the retained corpus and
/// within the import itself, committed through fresh-inode atomic writes.
///
/// Unlike [`grow`], whose input filter is engine-output-shaped (`queue/`
/// directories, coverage-input naming), an external corpus is a flat
/// directory of input files and every regular file is imported, tagged
/// [`CorpusSource::Fuzzer`] -- a fuzzer earned them, just not ours. The
/// source must be a regular directory: an import from a mistyped path
/// silently importing nothing would be a swallowed misconfiguration.
///
/// Returns exact import accounting and the resulting corpus. Re-importing the
/// same directory adds nothing because the second pass finds every content
/// hash already retained.
///
/// # Errors
/// Returns `ClassifiedError` when either root is not a regular directory, a
/// limit is exceeded, or a payload cannot be read or written safely.
pub fn import(corpus_root: &Path, source: &Path) -> Result<ImportOutcome, ClassifiedError> {
    import_with_limits(corpus_root, source, DEFAULT_CORPUS_LIMITS)
}

/// Import an external flat corpus under an explicit I/O budget.
///
/// Every source candidate and the final retained entry/byte totals are
/// validated before the first destination payload is written. Individual
/// destination writes are atomic, but a later I/O failure is not rolled back.
///
/// # Errors
/// Returns `ClassifiedError` when either root is unsafe, a limit is exceeded,
/// or a payload cannot be read or written safely.
pub fn import_with_limits(
    corpus_root: &Path,
    source: &Path,
    limits: CorpusLimits,
) -> Result<ImportOutcome, ClassifiedError> {
    validate_limits(limits)?;
    if !is_regular_directory(source) {
        return Err(ClassifiedError::Validation(format!(
            "import source is not a regular directory: {}",
            source.display()
        )));
    }
    let existing = list_with_limits(corpus_root, limits)?;
    let occupied_entries = if corpus_root.exists() {
        let mut inspected = 0_usize;
        sorted_directory_entries(corpus_root, &mut inspected, limits)?
    } else {
        Vec::new()
    };
    let occupied_count = occupied_entries.len();
    let mut seen: HashSet<String> = existing.entries.iter().map(|e| e.sha256.clone()).collect();
    let mut entries = existing.entries;
    let mut reserved_names: HashSet<OsString> =
        occupied_entries.iter().map(DirEntry::file_name).collect();
    let mut total_bytes = corpus_size(&entries, limits)?;
    let mut inspected = 0_usize;
    let mut eligible = 0_usize;
    let mut duplicates = 0_usize;
    let mut skipped = 0_usize;
    let mut prepared = Vec::new();
    let mut added_bytes = 0_u64;
    for entry in sorted_directory_entries(source, &mut inspected, limits)? {
        // Swallowed: an entry whose type cannot be inspected is skipped --
        // the bounded budget still counted it, and one unreadable member
        // must not cost the rest of the import.
        let Ok(file_type) = entry.file_type() else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        if !file_type.is_file() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let Some(data) = read_regular_file_bounded(&entry.path(), limits)? else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        if data.is_empty() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        eligible = eligible.saturating_add(1);
        let hash = sha256_hex(&data);
        if !seen.insert(hash.clone()) {
            duplicates = duplicates.saturating_add(1);
            continue;
        }
        enforce_entry_limit(
            occupied_count
                .saturating_add(prepared.len())
                .saturating_add(1),
            limits,
        )?;
        let size = data_len_u64(&data)?;
        total_bytes = checked_total(total_bytes, size, limits)?;
        added_bytes = added_bytes.checked_add(size).ok_or_else(|| {
            ClassifiedError::Validation("imported corpus byte count overflow".to_owned())
        })?;
        let preferred = OsString::from(format!("imported_{}", &hash[..16.min(hash.len())]));
        prepared.push(PreparedInput {
            name: unique_destination_name(corpus_root, &preferred, &hash, &mut reserved_names)?,
            data,
            sha256: hash,
        });
    }

    ensure_regular_directory(corpus_root)?;
    for input in &prepared {
        let dest = corpus_root.join(&input.name);
        atomic_write(&dest, &input.data)?;
        entries.push(make_entry(&dest, &input.data, CorpusSource::Fuzzer));
    }
    Ok(ImportOutcome {
        corpus: Corpus {
            id: Uuid::new_v4(),
            target_id: Uuid::nil(),
            root: corpus_root.to_path_buf(),
            entries,
        },
        inspected,
        eligible,
        duplicates,
        skipped,
        added: prepared.len(),
        added_bytes,
    })
}

/// Caps on the seeds copied from one directory a project ships.
///
/// Unlike [`CorpusLimits`], which reject an operation that exceeds them, these
/// bound a best-effort copy: what is past a cap is left out and counted.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SeedCaps {
    /// Most files copied from the directory.
    pub max_files: usize,
    /// Largest file copied; a larger one is skipped.
    pub max_file_bytes: u64,
    /// Most bytes copied from the directory in all.
    pub max_total_bytes: u64,
}

/// The caps for a seed directory a project ships: 1,000 files, 1 MiB each,
/// 64 MiB in all. A seed is a starting point, and an engine spends time on
/// every one before it mutates anything.
pub const PROJECT_SEED_CAPS: SeedCaps = SeedCaps {
    max_files: 1_000,
    max_file_bytes: 1024 * 1024,
    max_total_bytes: 64 * 1024 * 1024,
};

/// Exact accounting for one [`import_seeds`] pass.
#[derive(Debug)]
pub struct SeedImportOutcome {
    /// Corpus inventory after the accepted writes.
    pub corpus: Corpus,
    /// Source directory entries looked at.
    pub inspected: usize,
    /// New inputs committed to the retained corpus.
    pub added: usize,
    /// Bytes in the newly committed inputs.
    pub added_bytes: u64,
    /// Files whose content the corpus already held or the source repeats.
    pub duplicates: usize,
    /// Entries that are not a non-empty regular file: directories, symlinks,
    /// empty files, and files that vanished.
    pub skipped: usize,
    /// Files larger than [`SeedCaps::max_file_bytes`].
    pub oversized: usize,
    /// Files past [`SeedCaps::max_files`] or [`SeedCaps::max_total_bytes`],
    /// or past what the retained corpus has room for.
    pub left_out: usize,
}

/// Copy the seeds a project ships in the flat directory `source` into a
/// corpus root, as far as `caps` and the retained corpus's own limits allow.
///
/// The directory is untrusted project content, so the copy is defensive
/// rather than strict: a symlink is never followed, a directory is not
/// entered, a file past a cap is left out and counted instead of failing the
/// pass, and each copy is named `project_<digest>` after its content, never
/// after the project's file name. Files are taken in name order, so one
/// directory always yields the same seeds. Content the corpus already holds
/// is not copied again, which makes a repeated pass add nothing. Copies are
/// tagged [`CorpusSource::Seed`].
///
/// # Errors
/// Returns `ClassifiedError` when `source` is not a regular directory or
/// holds more entries than a corpus listing may inspect, when `caps` exceed
/// the corpus defaults, or when the retained corpus cannot be read or written.
pub fn import_seeds(
    corpus_root: &Path,
    source: &Path,
    caps: SeedCaps,
) -> Result<SeedImportOutcome, ClassifiedError> {
    let limits = DEFAULT_CORPUS_LIMITS;
    let read_limits = CorpusLimits {
        max_input_bytes: caps.max_file_bytes,
        ..limits
    };
    validate_limits(read_limits)?;
    if !is_regular_directory(source) {
        return Err(ClassifiedError::Validation(format!(
            "seed directory is not a regular directory: {}",
            source.display()
        )));
    }
    let existing = list_with_limits(corpus_root, limits)?;
    let occupied_entries = if corpus_root.exists() {
        let mut inspected = 0_usize;
        sorted_directory_entries(corpus_root, &mut inspected, limits)?
    } else {
        Vec::new()
    };
    let retained_bytes = corpus_size(&existing.entries, limits)?;
    // The retained corpus has its own limits; a seed that would pass them is
    // left out like one past the caps.
    let file_budget = caps
        .max_files
        .min(limits.max_entries.saturating_sub(occupied_entries.len()));
    let byte_budget = caps
        .max_total_bytes
        .min(limits.max_total_bytes.saturating_sub(retained_bytes));
    let mut seen: HashSet<String> = existing.entries.iter().map(|e| e.sha256.clone()).collect();
    let mut entries = existing.entries;
    let mut reserved_names: HashSet<OsString> =
        occupied_entries.iter().map(DirEntry::file_name).collect();
    let mut inspected = 0_usize;
    let (mut duplicates, mut skipped) = (0_usize, 0_usize);
    let (mut oversized, mut left_out) = (0_usize, 0_usize);
    let mut prepared: Vec<PreparedInput> = Vec::new();
    let mut added_bytes = 0_u64;
    for entry in sorted_directory_entries(source, &mut inspected, limits)? {
        let path = entry.path();
        // `symlink_metadata` describes the entry itself, so a symlink is
        // neither a file nor followed. An entry that cannot be inspected or
        // vanished is skipped: one such member must not cost the others.
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        if !metadata.file_type().is_file() || metadata.len() == 0 {
            skipped = skipped.saturating_add(1);
            continue;
        }
        if metadata.len() > caps.max_file_bytes {
            oversized = oversized.saturating_add(1);
            continue;
        }
        if prepared.len() >= file_budget {
            left_out = left_out.saturating_add(1);
            continue;
        }
        let Some(data) = read_regular_file_bounded(&path, read_limits)? else {
            skipped = skipped.saturating_add(1);
            continue;
        };
        if data.is_empty() {
            skipped = skipped.saturating_add(1);
            continue;
        }
        let hash = sha256_hex(&data);
        if seen.contains(&hash) {
            duplicates = duplicates.saturating_add(1);
            continue;
        }
        let size = data_len_u64(&data)?;
        if added_bytes.saturating_add(size) > byte_budget {
            left_out = left_out.saturating_add(1);
            continue;
        }
        seen.insert(hash.clone());
        added_bytes = added_bytes.saturating_add(size);
        let preferred = OsString::from(format!("project_{}", &hash[..16.min(hash.len())]));
        prepared.push(PreparedInput {
            name: unique_destination_name(corpus_root, &preferred, &hash, &mut reserved_names)?,
            data,
            sha256: hash,
        });
    }

    if !prepared.is_empty() {
        ensure_regular_directory(corpus_root)?;
    }
    for input in &prepared {
        let dest = corpus_root.join(&input.name);
        atomic_write(&dest, &input.data)?;
        entries.push(make_entry(&dest, &input.data, CorpusSource::Seed));
    }
    Ok(SeedImportOutcome {
        corpus: Corpus {
            id: Uuid::new_v4(),
            target_id: Uuid::nil(),
            root: corpus_root.to_path_buf(),
            entries,
        },
        inspected,
        added: prepared.len(),
        added_bytes,
        duplicates,
        skipped,
        oversized,
        left_out,
    })
}

/// Prune redundant corpus entries, deleting their files.
///
/// An entry is redundant when another kept entry already covers it. The dedup
/// key is the `coverage_hash` when the engine has populated one (true
/// coverage-based merge); otherwise it falls back to the content `sha256`, so
/// byte-for-byte duplicate inputs are removed. Of the entries sharing a key the
/// smallest survives (ties by file name), since it exercises the same coverage
/// at the lowest cost per execution. The returned corpus contains only the
/// surviving entries, in their original order.
///
/// # Errors
/// Returns `ClassifiedError` if files cannot be removed.
pub fn prune(mut corpus: Corpus) -> Result<Corpus, ClassifiedError> {
    // Coverage hash is the strongest signal; the content hash guarantees we
    // at least collapse identical files even when coverage data is absent.
    let key_of = |entry: &CorpusEntry| {
        entry
            .coverage_hash
            .clone()
            .unwrap_or_else(|| entry.sha256.clone())
    };
    let mut best: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (index, entry) in corpus.entries.iter().enumerate() {
        best.entry(key_of(entry))
            .and_modify(|kept| {
                let current = &corpus.entries[*kept];
                if (entry.size, entry.path.file_name()) < (current.size, current.path.file_name()) {
                    *kept = index;
                }
            })
            .or_insert(index);
    }
    let mut keep = Vec::new();
    let corpus_root = corpus.root.clone();
    for (index, entry) in std::mem::take(&mut corpus.entries).into_iter().enumerate() {
        if best.get(&key_of(&entry)) == Some(&index) {
            keep.push(entry);
        } else if is_direct_regular_entry(&corpus_root, &entry.path) {
            std::fs::remove_file(&entry.path).map_err(|error| {
                ClassifiedError::Internal(format!(
                    "remove redundant corpus input {}: {error}",
                    entry.path.display()
                ))
            })?;
        }
    }
    corpus.entries = keep;
    Ok(corpus)
}

fn is_direct_regular_entry(corpus_root: &Path, path: &Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    path == corpus_root.join(name)
        && std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

/// Absorb crash reproducer inputs back into the corpus.
///
/// Each path in `inputs` is a crash-triggering input surfaced by triage. Inputs
/// whose content is not already in the corpus (by sha256) are copied into
/// `corpus_root` tagged `CorpusSource::Fuzzer` -- they are exactly the inputs
/// the harness should keep exercising, closing the run -> triage -> corpus
/// loop. Returns the full corpus and the number of newly added entries.
///
/// # Errors
/// Returns `ClassifiedError` if the corpus cannot be read or an input cannot be
/// copied.
pub fn absorb(
    corpus_root: &Path,
    inputs: &[std::path::PathBuf],
) -> Result<(Corpus, usize), ClassifiedError> {
    let limits = DEFAULT_CORPUS_LIMITS;
    enforce_entry_limit(inputs.len(), limits)?;
    ensure_regular_directory(corpus_root)?;
    let existing = list_with_limits(corpus_root, limits)?;
    let mut seen: HashSet<String> = existing.entries.iter().map(|e| e.sha256.clone()).collect();
    let mut entries = existing.entries;
    let mut reserved_names = HashSet::new();
    let mut total_bytes = corpus_size(&entries, limits)?;
    let mut added = 0usize;
    let mut ordered_inputs = inputs.to_vec();
    ordered_inputs.sort();
    for input in &ordered_inputs {
        let Some(data) = read_regular_file_bounded(input, limits)? else {
            continue;
        };
        let hash = sha256_hex(&data);
        if !seen.insert(hash.clone()) {
            continue;
        }
        enforce_entry_limit(entries.len().saturating_add(1), limits)?;
        total_bytes = checked_total(total_bytes, data_len_u64(&data)?, limits)?;
        // Name absorbed entries distinctly so they never collide with an
        // existing corpus file of the same basename.
        let stem = input
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("crash");
        let preferred = OsString::from(format!("crash_{stem}"));
        let name = unique_destination_name(corpus_root, &preferred, &hash, &mut reserved_names)?;
        let dest = corpus_root.join(name);
        atomic_write(&dest, &data)?;
        entries.push(make_entry(&dest, &data, CorpusSource::Fuzzer));
        added += 1;
    }
    Ok((
        Corpus {
            id: Uuid::new_v4(),
            target_id: Uuid::nil(),
            root: corpus_root.to_path_buf(),
            entries,
        },
        added,
    ))
}

/// Adopt a coverage-minimized input set as the live corpus.
///
/// `minimized_dir` holds the survivors of an out-of-band coverage-guided merge
/// (e.g. libFuzzer `-merge=1`). Every file in `corpus_root` that is not part of
/// the minimized set is deleted, the minimized inputs are written into
/// `corpus_root`, and the returned `Corpus` tags each survivor
/// `CorpusSource::Minimized`. Inputs already present (by content) are left in
/// place; only redundant ones are dropped.
///
/// # Errors
/// Returns `ClassifiedError` if the directories cannot be read or written, or
/// if `minimized_dir` yields no survivors: an empty minimized set is rejected
/// before anything is written or deleted, so a failed out-of-band merge can
/// never wipe the live corpus.
pub fn minimize(corpus_root: &Path, minimized_dir: &Path) -> Result<Corpus, ClassifiedError> {
    let limits = DEFAULT_CORPUS_LIMITS;
    ensure_regular_directory(corpus_root)?;
    let kept = prepare_flat_directory(minimized_dir, limits)?;
    if kept.is_empty() {
        return Err(ClassifiedError::Validation(format!(
            "refusing to adopt an empty minimized set for corpus {}",
            corpus_root.display()
        )));
    }
    let live = list_with_limits(corpus_root, limits)?.entries;
    let mut live_by_hash: HashMap<String, Vec<PathBuf>> = HashMap::new();
    let mut reserved_names: HashSet<OsString> = HashSet::new();
    for entry in &live {
        live_by_hash
            .entry(entry.sha256.clone())
            .or_default()
            .push(entry.path.clone());
        if let Some(name) = entry.path.file_name() {
            reserved_names.insert(name.to_owned());
        }
    }

    // Prefer one existing path for each surviving content hash. A merge tool
    // may rename an input, but writing that second name would leave duplicate
    // bytes in the retained corpus and make the returned inventory inexact.
    let mut seen_hashes = HashSet::new();
    let mut selected_existing = HashSet::new();
    let mut entries = Vec::new();
    let mut additions = Vec::new();
    for mut input in kept {
        if !seen_hashes.insert(input.sha256.clone()) {
            continue;
        }
        if let Some(paths) = live_by_hash.get_mut(&input.sha256) {
            if let Some(path) = paths.first().cloned() {
                selected_existing.insert(path.clone());
                entries.push(make_entry(&path, &input.data, CorpusSource::Minimized));
                continue;
            }
        }
        input.name = unique_input_name(&input.name, &input.sha256, &mut reserved_names);
        additions.push(input);
    }

    // Write new survivors before deleting redundant live inputs. Names are
    // reserved against every regular live entry, so these writes cannot replace
    // an existing input. `atomic_write` also replaces a same-name symlink rather
    // than following it.
    for input in additions {
        let destination = corpus_root.join(&input.name);
        atomic_write(&destination, &input.data)?;
        entries.push(make_entry(
            &destination,
            &input.data,
            CorpusSource::Minimized,
        ));
    }
    for entry in live {
        if !selected_existing.contains(&entry.path) {
            std::fs::remove_file(&entry.path).map_err(|error| {
                ClassifiedError::Internal(format!(
                    "remove redundant corpus input {}: {error}",
                    entry.path.display()
                ))
            })?;
        }
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(Corpus {
        id: Uuid::new_v4(),
        target_id: Uuid::nil(),
        root: corpus_root.to_path_buf(),
        entries,
    })
}

/// List all entries in a corpus directory.
///
/// # Errors
/// Returns `ClassifiedError` if the directory cannot be read.
pub fn list(corpus_root: &Path) -> Result<Corpus, ClassifiedError> {
    list_with_limits(corpus_root, DEFAULT_CORPUS_LIMITS)
}

/// List corpus entries under an explicit I/O budget.
///
/// Entries are returned in filename order. Symlinks and non-regular files are
/// ignored for compatibility with existing retained corpora, but every
/// directory entry is counted against `limits.max_entries`.
///
/// # Errors
/// Returns `ClassifiedError` if the root is not a regular directory, a limit
/// is exceeded, or a regular input cannot be read safely.
pub fn list_with_limits(
    corpus_root: &Path,
    limits: CorpusLimits,
) -> Result<Corpus, ClassifiedError> {
    validate_limits(limits)?;
    match std::fs::symlink_metadata(corpus_root) {
        Ok(metadata) if metadata.file_type().is_dir() => {}
        Ok(_) => {
            return Err(ClassifiedError::Validation(format!(
                "corpus path is not a regular directory: {}",
                corpus_root.display()
            )));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Corpus {
                id: Uuid::new_v4(),
                target_id: Uuid::nil(),
                root: corpus_root.to_path_buf(),
                entries: Vec::new(),
            });
        }
        Err(error) => {
            return Err(ClassifiedError::Internal(format!(
                "inspect corpus: {error}"
            )));
        }
    }
    let entries = list_directory_entries(corpus_root, limits, false)?;
    Ok(Corpus {
        id: Uuid::new_v4(),
        target_id: Uuid::nil(),
        root: corpus_root.to_path_buf(),
        entries,
    })
}

fn list_flat_directory(
    corpus_root: &Path,
    limits: CorpusLimits,
) -> Result<Vec<CorpusEntry>, ClassifiedError> {
    ensure_existing_regular_directory(corpus_root)?;
    list_directory_entries(corpus_root, limits, true)
}

fn list_directory_entries(
    corpus_root: &Path,
    limits: CorpusLimits,
    strict: bool,
) -> Result<Vec<CorpusEntry>, ClassifiedError> {
    let mut inspected = 0_usize;
    let dir = sorted_directory_entries(corpus_root, &mut inspected, limits)?;
    let mut entries = Vec::with_capacity(dir.len());
    let mut total_bytes = 0_u64;
    for entry in dir {
        let path = entry.path();
        let file_type = entry.file_type().map_err(|error| {
            ClassifiedError::Internal(format!("inspect corpus entry {}: {error}", path.display()))
        })?;
        if !file_type.is_file() {
            if strict {
                return Err(ClassifiedError::Validation(format!(
                    "flat corpus contains a non-regular entry: {}",
                    path.display()
                )));
            }
            continue;
        }
        let data = read_regular_file_bounded(&path, limits)?;
        let Some(data) = data else {
            if strict {
                return Err(ClassifiedError::Validation(format!(
                    "corpus entry changed during preflight: {}",
                    path.display()
                )));
            }
            continue;
        };
        total_bytes = checked_total(total_bytes, data_len_u64(&data)?, limits)?;
        entries.push(make_entry(&path, &data, CorpusSource::Manual));
    }
    Ok(entries)
}

fn make_entry(path: &Path, data: &[u8], source: CorpusSource) -> CorpusEntry {
    CorpusEntry {
        path: path.to_path_buf(),
        sha256: sha256_hex(data),
        size: u64::try_from(data.len()).unwrap_or(u64::MAX),
        source,
        coverage_hash: None,
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn prepare_flat_directory(
    directory: &Path,
    limits: CorpusLimits,
) -> Result<Vec<PreparedInput>, ClassifiedError> {
    ensure_existing_regular_directory(directory)?;
    let mut inspected = 0_usize;
    let entries = sorted_directory_entries(directory, &mut inspected, limits)?;
    let mut prepared = Vec::with_capacity(entries.len());
    let mut total_bytes = 0_u64;
    for entry in entries {
        let path = entry.path();
        let file_type = entry.file_type().map_err(|error| {
            ClassifiedError::Internal(format!("inspect corpus entry {}: {error}", path.display()))
        })?;
        if !file_type.is_file() {
            return Err(ClassifiedError::Validation(format!(
                "flat corpus contains a non-regular entry: {}",
                path.display()
            )));
        }
        let data = read_regular_file_bounded(&path, limits)?.ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "corpus entry changed during preflight: {}",
                path.display()
            ))
        })?;
        total_bytes = checked_total(total_bytes, data_len_u64(&data)?, limits)?;
        prepared.push(PreparedInput {
            name: entry.file_name(),
            sha256: sha256_hex(&data),
            data,
        });
    }
    Ok(prepared)
}

fn ensure_existing_regular_directory(path: &Path) -> Result<(), ClassifiedError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_dir() => Ok(()),
        Ok(_) => Err(ClassifiedError::Validation(format!(
            "corpus path is not a regular directory: {}",
            path.display()
        ))),
        Err(error) => Err(ClassifiedError::Internal(format!(
            "inspect corpus directory {}: {error}",
            path.display()
        ))),
    }
}

fn ensure_empty_directory(path: &Path, limits: CorpusLimits) -> Result<(), ClassifiedError> {
    let mut inspected = 0_usize;
    if let Some(entry) = sorted_directory_entries(path, &mut inspected, limits)?.first() {
        return Err(ClassifiedError::Validation(format!(
            "run corpus destination is not empty: {}",
            entry.path().display()
        )));
    }
    Ok(())
}

fn ensure_distinct_directories(left: &Path, right: &Path) -> Result<(), ClassifiedError> {
    let left = std::fs::canonicalize(left).map_err(|error| {
        ClassifiedError::Internal(format!(
            "resolve corpus directory {}: {error}",
            left.display()
        ))
    })?;
    let right = std::fs::canonicalize(right).map_err(|error| {
        ClassifiedError::Internal(format!(
            "resolve corpus directory {}: {error}",
            right.display()
        ))
    })?;
    if left == right {
        return Err(ClassifiedError::Validation(
            "retained and run-local corpus directories must differ".to_owned(),
        ));
    }
    Ok(())
}

fn unique_input_name(
    preferred: &std::ffi::OsStr,
    sha256: &str,
    names: &mut HashSet<OsString>,
) -> OsString {
    if names.insert(preferred.to_owned()) {
        return preferred.to_owned();
    }
    let hash_name = OsString::from(format!("hf-{sha256}"));
    if names.insert(hash_name.clone()) {
        return hash_name;
    }
    let mut suffix = 1_u64;
    loop {
        let candidate = OsString::from(format!("hf-{sha256}-{suffix}"));
        if names.insert(candidate.clone()) {
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

fn unique_destination_name(
    corpus_root: &Path,
    preferred: &std::ffi::OsStr,
    sha256: &str,
    names: &mut HashSet<OsString>,
) -> Result<OsString, ClassifiedError> {
    let mut suffix: Option<u64> = None;
    loop {
        let candidate = match suffix {
            None => preferred.to_owned(),
            Some(0) => OsString::from(format!("hf-{sha256}")),
            Some(value) => OsString::from(format!("hf-{sha256}-{value}")),
        };
        if !names.contains(&candidate) {
            match std::fs::symlink_metadata(corpus_root.join(&candidate)) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    names.insert(candidate.clone());
                    return Ok(candidate);
                }
                Err(error) => {
                    return Err(ClassifiedError::Internal(format!(
                        "inspect corpus destination {}: {error}",
                        corpus_root.join(&candidate).display()
                    )));
                }
            }
        }
        suffix = Some(match suffix {
            None => 0,
            Some(value) => value.checked_add(1).ok_or_else(|| {
                ClassifiedError::Validation("corpus name suffix overflow".to_owned())
            })?,
        });
    }
}

fn data_len_u64(data: &[u8]) -> Result<u64, ClassifiedError> {
    u64::try_from(data.len()).map_err(|_| {
        ClassifiedError::Validation("corpus input size does not fit in u64".to_owned())
    })
}

fn validate_limits(limits: CorpusLimits) -> Result<(), ClassifiedError> {
    if limits.max_entries > DEFAULT_CORPUS_LIMITS.max_entries
        || limits.max_input_bytes > DEFAULT_CORPUS_LIMITS.max_input_bytes
        || limits.max_total_bytes > DEFAULT_CORPUS_LIMITS.max_total_bytes
    {
        return Err(ClassifiedError::Validation(
            "corpus I/O limits may be lowered but not raised above the safety defaults".to_owned(),
        ));
    }
    Ok(())
}

fn enforce_entry_limit(count: usize, limits: CorpusLimits) -> Result<(), ClassifiedError> {
    if count > limits.max_entries {
        return Err(ClassifiedError::Validation(format!(
            "corpus entry limit exceeded: {count} > {}",
            limits.max_entries
        )));
    }
    Ok(())
}

fn enforce_input_size(
    size: u64,
    limits: CorpusLimits,
    display_name: &str,
) -> Result<(), ClassifiedError> {
    if size > limits.max_input_bytes {
        return Err(ClassifiedError::Validation(format!(
            "corpus input exceeds {} bytes: {display_name} ({size} bytes)",
            limits.max_input_bytes
        )));
    }
    Ok(())
}

fn checked_total(current: u64, added: u64, limits: CorpusLimits) -> Result<u64, ClassifiedError> {
    let total = current
        .checked_add(added)
        .ok_or_else(|| ClassifiedError::Validation("corpus aggregate size overflow".to_owned()))?;
    if total > limits.max_total_bytes {
        return Err(ClassifiedError::Validation(format!(
            "corpus aggregate limit exceeded: {total} > {} bytes",
            limits.max_total_bytes
        )));
    }
    Ok(total)
}

fn corpus_size(entries: &[CorpusEntry], limits: CorpusLimits) -> Result<u64, ClassifiedError> {
    entries.iter().try_fold(0_u64, |total, entry| {
        checked_total(total, entry.size, limits)
    })
}

fn sorted_directory_entries(
    directory: &Path,
    inspected: &mut usize,
    limits: CorpusLimits,
) -> Result<Vec<DirEntry>, ClassifiedError> {
    let mut entries = Vec::new();
    let read_dir = std::fs::read_dir(directory).map_err(|error| {
        ClassifiedError::Internal(format!("read directory {}: {error}", directory.display()))
    })?;
    for entry in read_dir {
        *inspected = inspected
            .checked_add(1)
            .ok_or_else(|| ClassifiedError::Validation("corpus entry count overflow".to_owned()))?;
        enforce_entry_limit(*inspected, limits)?;
        entries.push(entry.map_err(|error| {
            ClassifiedError::Internal(format!(
                "read directory entry in {}: {error}",
                directory.display()
            ))
        })?);
    }
    entries.sort_by_key(DirEntry::file_name);
    Ok(entries)
}

fn read_regular_file_bounded(
    path: &Path,
    limits: CorpusLimits,
) -> Result<Option<Vec<u8>>, ClassifiedError> {
    let before = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => metadata,
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(ClassifiedError::Internal(format!(
                "inspect corpus input {}: {error}",
                path.display()
            )));
        }
    };
    enforce_input_size(before.len(), limits, &path.display().to_string())?;

    let mut file = File::open(path).map_err(|error| {
        ClassifiedError::Internal(format!("open corpus input {}: {error}", path.display()))
    })?;
    let opened = file.metadata().map_err(|error| {
        ClassifiedError::Internal(format!(
            "inspect open corpus input {}: {error}",
            path.display()
        ))
    })?;
    if !opened.file_type().is_file() || !same_file(&before, &opened) {
        return Err(ClassifiedError::Validation(format!(
            "corpus input changed while opening: {}",
            path.display()
        )));
    }
    enforce_input_size(opened.len(), limits, &path.display().to_string())?;

    let read_limit = limits.max_input_bytes.saturating_add(1);
    let mut data = Vec::new();
    file.by_ref()
        .take(read_limit)
        .read_to_end(&mut data)
        .map_err(|error| {
            ClassifiedError::Internal(format!("read corpus input {}: {error}", path.display()))
        })?;
    let size = u64::try_from(data.len()).map_err(|_| {
        ClassifiedError::Validation("corpus input size does not fit in u64".to_owned())
    })?;
    enforce_input_size(size, limits, &path.display().to_string())?;
    Ok(Some(data))
}

#[cfg(unix)]
fn same_file(before: &std::fs::Metadata, opened: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    before.dev() == opened.dev() && before.ino() == opened.ino()
}

#[cfg(not(unix))]
fn same_file(_before: &std::fs::Metadata, _opened: &std::fs::Metadata) -> bool {
    true
}
