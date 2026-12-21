//! Crash artifact and CASR report collection.
//!
//! Engines lay out their findings differently, and older runs used a flat
//! layout. This module normalizes both into the input paths and CASR reports
//! triage consumes, and derives the stable crash identity used for dedup.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use uuid::Uuid;

pub(super) fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file())
}

fn is_regular_directory(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_dir())
}

/// How many crash inputs were staged for CASR, and how many could not be.
///
/// `skipped > 0` means crash artifacts exist that triage would not see;
/// callers must treat that as a staging failure rather than as "no crashes".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) struct StagedCrashInputs {
    pub(super) staged: usize,
    pub(super) skipped: usize,
    /// Inputs left out of this replay pass because the run retained more
    /// than [`CASR_REPLAY_LIMIT`]. They stay in the run's output directory.
    pub(super) held_back: usize,
}

/// The most crash inputs one CASR pass replays.
///
/// CASR replays each input under the sanitizer and again under a debugger,
/// then clusters the reports at the end. Measured on the reference sandbox it
/// finishes about 1.3 inputs a second with its two jobs, so the 240 second
/// budget covers roughly 300; a run that retained more was cut off before
/// clustering, with only the first inputs in directory order replayed. 128
/// finishes in under half the budget on a target several times slower, and
/// [`replay_sample`] takes them from across the whole run.
pub(super) const CASR_REPLAY_LIMIT: usize = 128;

/// At most `limit` of `inputs`, evenly spaced and in their original order.
///
/// A fuzzer that floods its output with crashing inputs writes them over the
/// length of the run. Replaying a prefix sees only the first seconds; an even
/// spread is as likely to meet a second bug that appeared late.
pub(super) fn replay_sample<T>(inputs: Vec<T>, limit: usize) -> Vec<T> {
    let total = inputs.len();
    if total <= limit || limit == 0 {
        return inputs;
    }
    inputs
        .into_iter()
        .enumerate()
        // Input `index` is kept when it is the first to reach a new one of the
        // `limit` equal slices of the run.
        .filter(|(index, _)| {
            *index == 0 || index * limit / total != (index - 1) * limit / total
        })
        .map(|(_, input)| input)
        .collect()
}

/// Stage a run's crash inputs into a clean flat directory for CASR: all of
/// them, or an even sample of [`CASR_REPLAY_LIMIT`] when the run retained
/// more than one pass can replay.
///
/// Returns an error only when the staging directory itself cannot be prepared;
/// per-input copy failures are counted in [`StagedCrashInputs::skipped`] and
/// logged, so the caller can fail the triage step instead of silently triaging
/// a subset of the run's crashes.
pub(super) fn stage_crash_inputs(
    engine: EngineKind,
    out_dir: &Path,
    staging: &Path,
) -> Result<StagedCrashInputs, ClassifiedError> {
    if !is_regular_directory(out_dir) {
        return Ok(StagedCrashInputs::default());
    }
    std::fs::create_dir_all(staging).map_err(|error| {
        ClassifiedError::Internal(format!(
            "create CASR staging directory {}: {error}",
            staging.display()
        ))
    })?;
    if !is_regular_directory(staging) {
        return Err(ClassifiedError::Internal(format!(
            "CASR staging path {} is not a regular directory",
            staging.display()
        )));
    }
    let mut outcome = StagedCrashInputs::default();
    let retained = collect_crash_inputs(engine, out_dir);
    let total = retained.len();
    let replayed = replay_sample(retained, CASR_REPLAY_LIMIT);
    outcome.held_back = total - replayed.len();
    for path in replayed {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            tracing::warn!(
                path = %path.display(),
                "crash input has no usable file name; not staged for CASR triage"
            );
            outcome.skipped += 1;
            continue;
        };
        let staged_name = casr_staged_name(name);
        match std::fs::copy(&path, staging.join(staged_name)) {
            Ok(_) => outcome.staged += 1,
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "could not stage crash input for CASR triage"
                );
                outcome.skipped += 1;
            }
        }
    }
    Ok(outcome)
}

/// CASR selects crash-prefixed names; an opaque basename also avoids collisions
/// between engine prefixes and metacharacters in GDB's run command.
fn casr_staged_name(name: &str) -> String {
    format!(
        "crash-{}",
        Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes()).simple()
    )
}

/// Collect crash input file paths from a run output directory, skipping engine
/// bookkeeping. Looks both at the top level (flat-output engines) and one level
/// down under `<instance>/crashes/` (AFL++ output layout).
pub(super) fn collect_crash_inputs(engine: EngineKind, out_dir: &Path) -> Vec<PathBuf> {
    hf_crash::ingest_for_engine(out_dir, engine, Uuid::nil(), Uuid::nil()).map_or_else(
        |error| {
            tracing::warn!(path = %out_dir.display(), %error, "crash artifact scan failed");
            Vec::new()
        },
        |result| {
            if result.is_truncated() {
                tracing::warn!(
                    path = %out_dir.display(),
                    artifact_limit_reached = result.artifact_limit_reached,
                    report_limit_reached = result.report_limit_reached,
                    "crash artifact scan reached a safety limit"
                );
            }
            result
                .crashes
                .into_iter()
                .map(|crash| crash.input_path)
                .collect()
        },
    )
}

pub(super) fn collect_legacy_crash_inputs(out_dir: &Path) -> Vec<PathBuf> {
    // Current runs keep their output under `runs/<id>/`; most workspaces never
    // had the legacy tree. Its absence is the normal case, not a lost scan,
    // so it is not reported on every inventory read.
    if matches!(
        std::fs::symlink_metadata(out_dir),
        Err(ref error) if error.kind() == std::io::ErrorKind::NotFound
    ) {
        return Vec::new();
    }
    hf_crash::ingest(out_dir, Uuid::nil(), Uuid::nil()).map_or_else(
        // Swallowed: a legacy output tree that cannot be scanned holds no
        // collectible crash inputs; logged like the engine-aware sibling
        // above so a lost scan is observable, never a silent empty set.
        |error| {
            tracing::warn!(path = %out_dir.display(), %error, "legacy crash artifact scan failed");
            Vec::new()
        },
        |crashes| crashes.into_iter().map(|crash| crash.input_path).collect(),
    )
}

/// Collect legacy flat evidence plus every isolated run output for a target.
pub(super) fn collect_workspace_crash_inputs(workspace: &Path) -> Vec<PathBuf> {
    let mut inputs = collect_legacy_crash_inputs(&workspace.join("out"));
    let runs = workspace.join("runs");
    if !is_regular_directory(&runs) {
        return inputs;
    }
    if let Ok(entries) = std::fs::read_dir(runs) {
        for entry in entries.flatten() {
            let run = entry.path();
            if is_regular_directory(&run) {
                inputs.extend(collect_legacy_crash_inputs(&run.join("out")));
            }
        }
    }
    inputs
}

#[cfg(test)]
mod replay_sample_tests {
    use hf_core::engine::EngineKind;

    use super::{replay_sample, stage_crash_inputs, CASR_REPLAY_LIMIT};

    #[test]
    fn a_crash_flood_is_sampled_across_the_whole_run_not_cut_at_a_prefix() {
        let inputs: Vec<u32> = (0..1024).collect();
        let sample = replay_sample(inputs, 128);

        assert_eq!(sample.len(), 128);
        assert_eq!(sample[0], 0, "the first input is always replayed");
        assert!(
            *sample.last().unwrap() >= 1000,
            "the sample reaches the end of the run: {:?}",
            sample.last()
        );
        assert!(sample.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(sample, replay_sample((0..1024).collect(), 128));
    }

    #[test]
    fn a_run_within_the_limit_is_replayed_whole() {
        assert_eq!(replay_sample(vec![1, 2, 3], 128), [1, 2, 3]);
        assert_eq!(
            replay_sample((0..128).collect::<Vec<u32>>(), 128).len(),
            128
        );
    }

    #[test]
    fn staging_holds_back_what_one_replay_pass_cannot_finish() {
        // honggfuzz retained 1,024 inputs for one overflow; CASR replayed 317
        // of them in its 240 s and never reached its clustering stage.
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("out");
        let staging = root.path().join("staging");
        std::fs::create_dir_all(&out).unwrap();
        let total = CASR_REPLAY_LIMIT + 72;
        for index in 0..total {
            std::fs::write(out.join(format!("crash-{index:04}")), index.to_string()).unwrap();
        }

        let staged = stage_crash_inputs(EngineKind::LibFuzzer, &out, &staging).unwrap();

        assert_eq!(staged.staged, CASR_REPLAY_LIMIT);
        assert_eq!(staged.held_back, 72);
        assert_eq!(staged.skipped, 0);
        assert_eq!(
            std::fs::read_dir(&staging).unwrap().count(),
            CASR_REPLAY_LIMIT
        );
    }
}

#[cfg(all(test, unix))]
mod crash_input_boundary_tests {
    use super::{collect_crash_inputs, stage_crash_inputs};
    use hf_core::engine::EngineKind;

    #[test]
    fn crash_staging_and_collection_ignore_symlinks() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("out");
        let staging = root.path().join("staging");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("crash-real"), b"real crash").unwrap();

        let outside = root.path().join("outside-secret");
        std::fs::write(&outside, b"must not be staged").unwrap();
        symlink(&outside, out.join("crash-link")).unwrap();

        let collected = collect_crash_inputs(EngineKind::LibFuzzer, &out);
        assert_eq!(collected, vec![out.join("crash-real")]);
        assert_eq!(
            stage_crash_inputs(EngineKind::LibFuzzer, &out, &staging).unwrap(),
            super::StagedCrashInputs {
                staged: 1,
                skipped: 0,
                held_back: 0
            }
        );
        assert_eq!(
            std::fs::read(staging.join(super::casr_staged_name("crash-real"))).unwrap(),
            b"real crash"
        );
        assert!(!staging.join(super::casr_staged_name("crash-link")).exists());

        let external_out = root.path().join("external-out");
        std::fs::create_dir_all(&external_out).unwrap();
        std::fs::write(external_out.join("crash-secret"), b"outside").unwrap();
        let linked_out = root.path().join("linked-out");
        symlink(&external_out, &linked_out).unwrap();
        assert!(collect_crash_inputs(EngineKind::LibFuzzer, &linked_out).is_empty());
        assert_eq!(
            stage_crash_inputs(
                EngineKind::LibFuzzer,
                &linked_out,
                &root.path().join("linked-staging")
            )
            .unwrap(),
            super::StagedCrashInputs::default()
        );
    }

    #[test]
    fn crash_staging_distinguishes_missing_output_from_failed_staging() {
        let root = tempfile::tempdir().unwrap();

        // No output directory at all: no artifacts to stage, not a failure.
        let missing = stage_crash_inputs(
            EngineKind::LibFuzzer,
            &root.path().join("absent"),
            &root.path().join("staging-a"),
        )
        .unwrap();
        assert_eq!(missing, super::StagedCrashInputs::default());

        // A staging path whose parent is a regular file cannot be created:
        // a staging failure, not "no crashes".
        let out = root.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("crash-real"), b"real crash").unwrap();
        std::fs::write(root.path().join("blocker"), b"file").unwrap();
        let error = stage_crash_inputs(
            EngineKind::LibFuzzer,
            &out,
            &root.path().join("blocker").join("staging"),
        )
        .unwrap_err();
        assert!(error.to_string().contains("CASR staging"));
    }

    #[test]
    fn staging_names_do_not_collide_or_expose_debugger_metacharacters() {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("out");
        let staging = root.path().join("staging");
        std::fs::create_dir_all(&out).unwrap();
        for name in ["timeout-one", "crash-timeout-one", "crash-$(bad).gdb"] {
            std::fs::write(out.join(name), name).unwrap();
        }
        let result = stage_crash_inputs(EngineKind::LibFuzzer, &out, &staging).unwrap();
        assert_eq!(result.staged, 3);
        let staged: Vec<_> = std::fs::read_dir(&staging)
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert_eq!(staged.len(), 3);
        for entry in staged {
            let name = entry.file_name().to_str().unwrap().to_owned();
            assert!(name.starts_with("crash-"));
            assert!(name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'));
            let original = std::fs::read_to_string(entry.path()).unwrap();
            let resolved = super::casrep_input_path(
                &out,
                &staging.join(format!("{name}.gdb.casrep")),
                &collect_crash_inputs(EngineKind::LibFuzzer, &out),
            );
            assert_eq!(resolved, out.join(original));
        }
    }

    #[test]
    fn honggfuzz_staging_uses_casr_eligible_names_and_preserves_input_provenance() {
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("out");
        let staging = root.path().join("staging");
        std::fs::create_dir_all(&out).unwrap();
        let original = out.join("SIGABRT.PC.123.STACK.456");
        std::fs::write(&original, b"MAGC").unwrap();
        let staged = stage_crash_inputs(EngineKind::Honggfuzz, &out, &staging).unwrap();
        assert_eq!(staged.staged, 1);
        let name = super::casr_staged_name("SIGABRT.PC.123.STACK.456");
        assert_eq!(std::fs::read(staging.join(&name)).unwrap(), b"MAGC");
        assert_eq!(
            super::casrep_input_path(
                &out,
                &staging.join(format!("{name}.casrep")),
                std::slice::from_ref(&original)
            ),
            original
        );
    }

    #[test]
    fn crash_staging_counts_uncopyable_inputs_as_skipped() {
        // The copy fails at the destination: a directory already holds the
        // staged name. Permission bits on the source would not do, because
        // root (the user CI containers run as) reads a mode-000 file.
        let root = tempfile::tempdir().unwrap();
        let out = root.path().join("out");
        let staging = root.path().join("staging");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("crash-fine"), b"fine").unwrap();
        std::fs::write(out.join("crash-blocked"), b"blocked").unwrap();
        std::fs::create_dir_all(staging.join(super::casr_staged_name("crash-blocked"))).unwrap();

        let outcome = stage_crash_inputs(EngineKind::LibFuzzer, &out, &staging).unwrap();
        assert_eq!(outcome.staged, 1);
        assert_eq!(outcome.skipped, 1);
    }
}

/// Recursively collect and parse every `.casrep` report under `dir`.
/// Collapse crashes that CASR placed in the same cluster to one representative
/// (the first seen).
///
/// A crash without a cluster id falls back to the stack signature: the first
/// with each signature is kept, and one with no signature always is, since
/// nothing says it repeats another. CASR clusters at the end of its run, so a
/// run stopped by its time budget or by the operator leaves every report it
/// wrote unclustered; passing those through whole turned one overflow found
/// by 317 inputs into 317 findings.
pub(super) fn bucket_by_cluster(crashes: Vec<hf_core::crash::Crash>) -> Vec<hf_core::crash::Crash> {
    let mut seen_clusters = std::collections::HashSet::new();
    let mut seen_identities = std::collections::HashSet::new();
    let mut kept = Vec::with_capacity(crashes.len());
    for crash in crashes {
        // CASR clusters by how alike two stacks are, and separate leaks share the
        // project's allocator, separate aborts libc's `abort`.
        let cluster = crash
            .casr
            .as_ref()
            .and_then(|casr| casr.cluster)
            .filter(|_| {
                !matches!(
                    crash.kind,
                    hf_core::crash::CrashKind::Leak | hf_core::crash::CrashKind::Abort
                )
            });
        let first_of_its_kind = if let Some(cluster) = cluster {
            seen_clusters.insert(cluster)
        } else {
            // The signature, or another identity of the same bug (the same
            // faulting addresses when symbolization failed for this replay).
            let keys = hf_crash::identity_keys(&crash);
            let new = keys.iter().all(|key| !seen_identities.contains(key));
            seen_identities.extend(keys);
            new
        };
        if first_of_its_kind {
            kept.push(crash);
        }
    }
    kept
}

/// One parsed CASR report: where it lies, what it classified, and the
/// sanitizer output it was derived from when CASR captured any.
pub(super) type CollectedCasrep = (PathBuf, hf_core::crash::CasrReport, Option<String>);

pub(super) fn collect_casreps(dir: &Path) -> Vec<CollectedCasrep> {
    let mut collection = CasrepCollection::default();
    if is_regular_directory(dir) {
        collect_casreps_into(dir, 0, &mut collection);
    }
    if collection.truncated {
        tracing::warn!(
            path = %dir.display(),
            reports = collection.reports.len(),
            bytes = collection.bytes,
            "CASR report collection reached a safety limit"
        );
    }
    collection.reports
}

#[cfg(test)]
mod cluster_bucketing_tests {
    use hf_core::crash::{Crash, CrashKind, CrashOrigin};
    use uuid::Uuid;

    use super::bucket_by_cluster;

    fn crash(signature: &str, cluster: Option<u32>) -> Crash {
        Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: Uuid::new_v4(),
            run_id: Uuid::nil(),
            target_id: Uuid::nil(),
            input_path: std::path::PathBuf::from("out/crash"),
            stack_signature: signature.to_owned(),
            kind: CrashKind::Asan,
            summary: signature.to_owned(),
            minimized: false,
            bug_report: None,
            origin: CrashOrigin::Unknown,
            casr: Some(hf_core::crash::CasrReport {
                cluster,
                ..hf_crash::parse_casrep(r#"{"CrashLine":"parse.c:1:1","Stacktrace":["parse"]}"#)
                    .unwrap()
            }),
        }
    }

    #[test]
    fn reports_casr_never_clustered_collapse_by_stack_signature() {
        // CASR clusters at the end of its run. Cut off by its time budget on a
        // honggfuzz flood, it left 317 reports for one overflow unclustered,
        // and each became its own finding.
        let mut crashes: Vec<Crash> = (0..3).map(|_| crash("utf8.c:31:27", None)).collect();
        crashes.push(crash("harness+0x111dfc", None));
        crashes.push(crash("harness+0x111dfc", None));

        let kept = bucket_by_cluster(crashes);

        let signatures: Vec<&str> = kept.iter().map(|c| c.stack_signature.as_str()).collect();
        assert_eq!(signatures, ["utf8.c:31:27", "harness+0x111dfc"]);
    }

    #[test]
    fn aborts_in_one_cluster_with_different_signatures_stay_separate() {
        let abort = |signature: &str| {
            let mut crash = crash(signature, Some(1));
            crash.kind = CrashKind::Abort;
            crash
        };
        let kept = bucket_by_cluster(vec![abort("a.c:1:1"), abort("b.c:2:2"), abort("a.c:1:1")]);
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn clusters_and_unsigned_reports_keep_their_existing_treatment() {
        let kept = bucket_by_cluster(vec![
            crash("a.c:1:1", Some(1)),
            crash("a.c:2:2", Some(1)),
            crash("b.c:1:1", Some(2)),
            // No signature to compare: nothing says these are one bug.
            crash("", None),
            crash("", None),
        ]);
        let clusters: Vec<Option<u32>> = kept
            .iter()
            .map(|c| c.casr.as_ref().and_then(|casr| casr.cluster))
            .collect();
        assert_eq!(clusters, [Some(1), Some(2), None, None]);
    }
}

#[cfg(test)]
mod casrep_collection_boundary_tests {
    use super::collect_casreps;

    const REPORT: &str = r#"{"CrashLine":"parse.c:1:1","Stacktrace":["parse"]}"#;

    #[cfg(unix)]
    #[test]
    fn casrep_collection_never_follows_report_or_directory_symlinks() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let reports = root.path().join("reports");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&reports).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(reports.join("real.casrep"), REPORT).unwrap();
        std::fs::write(outside.join("secret.casrep"), REPORT).unwrap();
        symlink(outside.join("secret.casrep"), reports.join("linked.casrep")).unwrap();
        symlink(&outside, reports.join("linked-dir")).unwrap();

        let collected = collect_casreps(&reports);

        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].0, reports.join("real.casrep"));
    }

    #[test]
    fn casrep_collection_rejects_an_oversized_normalized_report() {
        let root = tempfile::tempdir().unwrap();
        let mut oversized = REPORT.to_owned();
        oversized.push_str(&" ".repeat(hf_crash::MAX_SANITIZER_REPORT_BYTES));
        std::fs::write(root.path().join("oversized.casrep"), oversized).unwrap();

        assert!(collect_casreps(root.path()).is_empty());
    }
}

const MAX_CASREP_DEPTH: usize = 8;

#[derive(Default)]
struct CasrepCollection {
    reports: Vec<CollectedCasrep>,
    bytes: usize,
    truncated: bool,
}

fn collect_casreps_into(dir: &Path, depth: usize, collection: &mut CasrepCollection) {
    if depth > MAX_CASREP_DEPTH || collection.reports.len() >= hf_crash::MAX_CRASH_ARTIFACTS {
        collection.truncated = true;
        return;
    }
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        tracing::warn!(path = %dir.display(), "could not enumerate CASR report directory");
        return;
    };
    let mut entries = Vec::new();
    for entry in read_dir {
        match entry {
            Ok(entry) => entries.push(entry),
            Err(error) => {
                tracing::warn!(path = %dir.display(), %error, "could not inspect CASR directory entry");
            }
        }
    }
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if metadata.file_type().is_dir() {
            collect_casreps_into(&path, depth + 1, collection);
            continue;
        }
        if !metadata.file_type().is_file()
            || path.extension().and_then(|extension| extension.to_str()) != Some("casrep")
        {
            continue;
        }
        if collection.reports.len() >= hf_crash::MAX_CRASH_ARTIFACTS
            || metadata.len() > hf_crash::MAX_SANITIZER_REPORT_BYTES as u64
            || collection.bytes.saturating_add(metadata.len() as usize)
                > hf_crash::MAX_AGGREGATE_REPORT_BYTES
        {
            collection.truncated = true;
            continue;
        }
        let Ok(file) = std::fs::File::open(&path) else {
            continue;
        };
        let Ok(opened) = file.metadata() else {
            continue;
        };
        if !opened.is_file() || opened.len() != metadata.len() {
            continue;
        }
        let mut content = String::new();
        if file
            .take((hf_crash::MAX_SANITIZER_REPORT_BYTES + 1) as u64)
            .read_to_string(&mut content)
            .is_err()
            || content.len() > hf_crash::MAX_SANITIZER_REPORT_BYTES
        {
            collection.truncated = true;
            continue;
        }
        if let Ok(mut report) = hf_crash::parse_casrep(&content) {
            // CASR groups equivalent crashes into `cl<N>` dirs; carry the
            // cluster id so triage can bucket by it.
            report.cluster = hf_crash::cluster_from_path(&path);
            collection.bytes += content.len();
            let sanitizer_log = hf_crash::casrep_sanitizer_log(&content);
            collection.reports.push((path, report, sanitizer_log));
            if collection.reports.len() >= hf_crash::MAX_CRASH_ARTIFACTS {
                collection.truncated = true;
            }
        }
    }
}

/// Map a `.casrep` path back to the crash input it analyzed. CASR names each
/// report after its input file (`id:000….casrep` -> `id:000…`); match that
/// filename against the actual crash inputs so an AFL++ input nested under
/// `out/<instance>/crashes/` resolves to its real location rather than a
/// nonexistent `out/<name>` (which broke `verify_regressions`/reproduce). Falls
/// back to the flat `out_dir/<name>` layout (libFuzzer) when not found.
pub(super) fn casrep_input_path(
    out_dir: &Path,
    casrep: &Path,
    crash_inputs: &[PathBuf],
) -> PathBuf {
    let Some(stem) = casrep.file_stem().and_then(|s| s.to_str()) else {
        return casrep.to_path_buf();
    };
    // casr-gdb adds a second extension before .casrep.
    let stem = stem.strip_suffix(".gdb").unwrap_or(stem);
    crash_inputs
        .iter()
        .find(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name == stem || casr_staged_name(name) == stem)
        })
        .cloned()
        .unwrap_or_else(|| out_dir.join(stem))
}

/// A stable crash id derived from its run, stack signature, and input file, so
/// re-triaging the same run replaces each crash row rather than inserting a new
/// one (the `crashes` table is keyed on `id`; a fresh random UUID per triage
/// pass would accumulate identical duplicate rows). The complete input path keeps
/// worker-local crash files distinct even when their names and signatures match.
pub(super) fn deterministic_crash_id(run_id: Uuid, signature: &str, input: &Path) -> Uuid {
    let signature_id = Uuid::new_v5(&run_id, signature.as_bytes());
    Uuid::new_v5(&signature_id, input.as_os_str().as_encoded_bytes())
}

#[cfg(test)]
mod casrep_path_tests {
    use super::casrep_input_path;
    use std::path::{Path, PathBuf};

    #[test]
    fn resolves_afl_nested_crash_input() {
        // AFL++ nests the input under out/<instance>/crashes/; the casrep sits in
        // casr_out. The resolved path must point at the real nested file.
        let out = Path::new("/work/out");
        let nested = PathBuf::from("/work/out/default/crashes/id:000001,sig:06");
        let inputs = vec![nested.clone()];
        let casrep = Path::new("/work/casr_out/id:000001,sig:06.casrep");
        assert_eq!(casrep_input_path(out, casrep, &inputs), nested);
        let gdb = Path::new("/work/casr_out/id:000001,sig:06.gdb.casrep");
        assert_eq!(casrep_input_path(out, gdb, &inputs), nested);
    }

    #[test]
    fn falls_back_to_flat_layout_for_libfuzzer() {
        // libFuzzer crashes sit directly in out/; when the input list does not
        // contain a match, fall back to out/<name>.
        let out = Path::new("/work/out");
        let casrep = Path::new("/work/casr_out/crash-abc.casrep");
        assert_eq!(
            casrep_input_path(out, casrep, &[]),
            PathBuf::from("/work/out/crash-abc")
        );
    }
}

#[cfg(test)]
mod crash_id_tests {
    use super::deterministic_crash_id;
    use std::path::Path;
    use uuid::Uuid;

    #[test]
    fn worker_inputs_with_the_same_filename_have_distinct_ids() {
        let run = Uuid::new_v4();
        let first = Path::new("/work/out/worker-a/crashes/id:000001,sig:06");
        let second = Path::new("/work/out/worker-b/crashes/id:000001,sig:06");
        assert_ne!(
            deterministic_crash_id(run, "sig", first),
            deterministic_crash_id(run, "sig", second)
        );
    }

    #[test]
    fn same_run_signature_and_input_yield_the_same_id() {
        // Re-triaging the same crash must produce the same id (idempotent
        // persistence -> INSERT OR REPLACE collapses the duplicate).
        let run = Uuid::new_v4();
        let a = deterministic_crash_id(run, "sig", Path::new("/work/out/crash-abc"));
        let b = deterministic_crash_id(run, "sig", Path::new("/work/out/crash-abc"));
        assert_eq!(a, b);
    }

    #[test]
    fn distinct_inputs_runs_or_signatures_yield_distinct_ids() {
        let run = Uuid::new_v4();
        let base = deterministic_crash_id(run, "sig", Path::new("/work/out/crash-abc"));
        // Different input file -> different id (keeps distinct crashes apart).
        assert_ne!(
            base,
            deterministic_crash_id(run, "sig", Path::new("/work/out/crash-def"))
        );
        // Different signature -> different id.
        assert_ne!(
            base,
            deterministic_crash_id(run, "other", Path::new("/work/out/crash-abc"))
        );
        // Different run -> different id.
        assert_ne!(
            base,
            deterministic_crash_id(Uuid::new_v4(), "sig", Path::new("/work/out/crash-abc"))
        );
    }
}
