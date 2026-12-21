//! Tests for corpus management operations.

use hf_core::corpus::CorpusSource;
use hf_corpus::{
    absorb, grow, import_seeds, import_with_limits, list, list_with_limits, merge_snapshot,
    merge_snapshot_with_limits, minimize, prune, seed, seed_with_limits, snapshot,
    snapshot_with_limits, CorpusLimits, SeedCaps, DEFAULT_CORPUS_LIMITS, PROJECT_SEED_CAPS,
};
use std::fs::{self, File};
use tempfile::TempDir;
use uuid::Uuid;

fn target_id() -> Uuid {
    Uuid::new_v4()
}

#[tokio::test]
async fn seed_writes_inputs_and_computes_sha256() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let inputs = vec![
        (b"hello".to_vec(), "seed1".to_owned()),
        (b"world".to_vec(), "seed2".to_owned()),
    ];
    let corpus = seed(target_id(), &corpus_root, inputs).await.unwrap();
    assert_eq!(corpus.entries.len(), 2);
    assert!(corpus_root.join("seed1").exists());
    assert!(corpus_root.join("seed2").exists());
    // sha256 of "hello" is known.
    let hello_entry = corpus
        .entries
        .iter()
        .find(|e| e.path.file_name().unwrap() == "seed1")
        .unwrap();
    assert_eq!(
        hello_entry.sha256,
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    );
    // The written entry keeps its Seed provenance even though the returned
    // inventory is a fresh root listing (see
    // `seed_tags_written_entries_and_keeps_preexisting_sources`).
    assert!(matches!(hello_entry.source, CorpusSource::Seed));
}

#[tokio::test]
async fn seed_returns_the_full_root_inventory() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::write(corpus_root.join("retained"), b"already-here").unwrap();

    let corpus = seed(
        target_id(),
        &corpus_root,
        vec![(b"hello".to_vec(), "seed1".to_owned())],
    )
    .await
    .unwrap();

    // Every other corpus write operation (grow, absorb, remove, minimize)
    // returns the inventory of the full root after the writes. The service
    // persists the returned corpus as a replacement, so a seed that reported
    // only its own inputs would drop retained entries from the durable
    // record.
    let names: Vec<String> = corpus
        .entries
        .iter()
        .map(|e| e.path.file_name().unwrap().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["retained", "seed1"], "full root expected");
}

#[tokio::test]
async fn seed_tags_written_entries_and_keeps_preexisting_sources() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::write(corpus_root.join("retained"), b"already-here").unwrap();

    let corpus = seed(
        target_id(),
        &corpus_root,
        vec![(b"hello".to_vec(), "seed1".to_owned())],
    )
    .await
    .unwrap();

    let seeded = corpus
        .entries
        .iter()
        .find(|e| e.path.file_name().unwrap() == "seed1")
        .unwrap();
    assert!(
        matches!(seeded.source, CorpusSource::Seed),
        "a first-time seed must keep its Seed provenance through the relist, \
         or the durable record the caller persists loses it"
    );
    let retained = corpus
        .entries
        .iter()
        .find(|e| e.path.file_name().unwrap() == "retained")
        .unwrap();
    assert!(
        matches!(retained.source, CorpusSource::Manual),
        "entries this call did not write keep the listing's source"
    );
}

#[tokio::test]
async fn seed_replaces_an_existing_entry() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");

    seed(
        target_id(),
        &corpus_root,
        vec![(b"first".to_vec(), "stable-name".to_owned())],
    )
    .await
    .unwrap();
    seed(
        target_id(),
        &corpus_root,
        vec![(b"replacement".to_vec(), "stable-name".to_owned())],
    )
    .await
    .unwrap();

    assert_eq!(
        fs::read(corpus_root.join("stable-name")).unwrap(),
        b"replacement"
    );
}

#[tokio::test]
async fn seed_rejects_names_that_escape_the_corpus_root() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");

    let result = seed(
        target_id(),
        &corpus_root,
        vec![(b"escaped".to_vec(), "../escaped-seed".to_owned())],
    )
    .await;

    assert!(result.is_err());
    assert!(!dir.path().join("escaped-seed").exists());
}

#[tokio::test]
async fn seed_rejects_inputs_outside_the_corpus_budget() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let oversized = vec![0; DEFAULT_CORPUS_LIMITS.max_input_bytes as usize + 1];

    let result = seed(
        target_id(),
        &corpus_root,
        vec![(oversized, "too-large".to_owned())],
    )
    .await;

    assert!(result.is_err());
    assert!(!corpus_root.join("too-large").exists());
}

#[tokio::test]
async fn seed_preflights_the_resulting_corpus_budget_before_writing() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::write(corpus_root.join("existing"), b"old").unwrap();
    let limits = CorpusLimits {
        max_total_bytes: 5,
        ..DEFAULT_CORPUS_LIMITS
    };

    let result = seed_with_limits(
        target_id(),
        &corpus_root,
        vec![(b"new".to_vec(), "new".to_owned())],
        limits,
    )
    .await;

    assert!(result.is_err());
    assert!(!corpus_root.join("new").exists());
    assert_eq!(fs::read(corpus_root.join("existing")).unwrap(), b"old");
}

#[tokio::test]
async fn seed_preflight_counts_nonregular_entries_before_writing() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(corpus_root.join("reserved")).unwrap();

    let result = seed_with_limits(
        target_id(),
        &corpus_root,
        vec![(b"new".to_vec(), "new".to_owned())],
        CorpusLimits {
            max_entries: 1,
            ..DEFAULT_CORPUS_LIMITS
        },
    )
    .await;

    assert!(result.is_err());
    assert!(!corpus_root.join("new").exists());
    assert!(corpus_root.join("reserved").is_dir());
}

#[tokio::test]
async fn seed_preflight_accounts_for_all_replacements_before_checking_bytes() {
    for reverse in [false, true] {
        let dir = TempDir::new().unwrap();
        let corpus_root = dir.path().join("corpus");
        fs::create_dir_all(&corpus_root).unwrap();
        fs::write(corpus_root.join("a"), b"a").unwrap();
        fs::write(corpus_root.join("b"), b"bbbbbbb").unwrap();
        let mut inputs = vec![
            (b"aaaaaaa".to_vec(), "a".to_owned()),
            (b"b".to_vec(), "b".to_owned()),
        ];
        if reverse {
            inputs.reverse();
        }

        let corpus = seed_with_limits(
            target_id(),
            &corpus_root,
            inputs,
            CorpusLimits {
                max_total_bytes: 8,
                ..DEFAULT_CORPUS_LIMITS
            },
        )
        .await
        .unwrap();

        assert_eq!(corpus.entries.len(), 2);
        assert_eq!(fs::read(corpus_root.join("a")).unwrap(), b"aaaaaaa");
        assert_eq!(fs::read(corpus_root.join("b")).unwrap(), b"b");
    }
}

#[tokio::test]
async fn grow_copies_new_inputs_from_engine_output() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let engine_out = dir.path().join("out");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&engine_out).unwrap();
    // Seed the corpus first.
    seed(
        target_id(),
        &corpus_root,
        vec![(b"old".to_vec(), "seed1".to_owned())],
    )
    .await
    .unwrap();
    // Simulate engine output with new coverage-inducing inputs.
    fs::write(engine_out.join("new_input_1"), b"new1").unwrap();
    fs::write(engine_out.join("new_input_2"), b"new2").unwrap();
    // Also write a file that already exists in corpus (by content).
    fs::write(engine_out.join("dup"), b"old").unwrap();

    let grown = grow(&corpus_root, &engine_out).unwrap();
    assert!(
        grown.entries.len() >= 3,
        "should have at least 3 entries after grow"
    );
    assert!(corpus_root.join("new_input_1").exists());
    assert!(corpus_root.join("new_input_2").exists());
}

#[test]
fn grow_preserves_inputs_when_fallback_names_are_occupied() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let engine_out = dir.path().join("out");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&engine_out).unwrap();
    let occupied = [
        ("input", b"original".as_slice()),
        ("input-2cf24dba", b"legacy fallback".as_slice()),
        (
            "hf-2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            b"hash fallback".as_slice(),
        ),
    ];
    for (name, data) in occupied {
        fs::write(corpus_root.join(name), data).unwrap();
    }
    fs::write(engine_out.join("input"), b"hello").unwrap();

    let grown = grow(&corpus_root, &engine_out).unwrap();

    for (name, data) in occupied {
        assert_eq!(fs::read(corpus_root.join(name)).unwrap(), data, "{name}");
    }
    assert_eq!(list(&corpus_root).unwrap().entries.len(), 4);
    assert_eq!(grown.entries.len(), 4);
    assert!(grown.entries.iter().any(|entry| {
        fs::read(&entry.path).unwrap() == b"hello" && matches!(entry.source, CorpusSource::Fuzzer)
    }));
}

#[tokio::test]
async fn grow_pulls_afl_queue_and_skips_artifacts() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let out = dir.path().join("out");
    fs::create_dir_all(&corpus_root).unwrap();

    // Single-instance AFL++ layout: coverage inputs in out/default/queue/, with
    // crashes and bookkeeping that must NOT be pulled into the corpus.
    let queue = out.join("default").join("queue");
    fs::create_dir_all(&queue).unwrap();
    // Real AFL++ queue names contain ':' (id:000000,orig:seed), which NTFS
    // rejects. grow treats queue entries as opaque names, so portable
    // stand-ins keep this fixture writable on every platform.
    fs::write(queue.join("id_000000,orig_seed"), b"cov-input-a").unwrap();
    fs::write(queue.join("id_000001,src_000000"), b"cov-input-b").unwrap();
    fs::create_dir_all(out.join("default").join("crashes")).unwrap();
    fs::write(out.join("default").join("fuzzer_stats"), b"stats...").unwrap();
    // A libFuzzer-style crash artifact at the top level must be skipped.
    fs::write(out.join("crash-deadbeef"), b"crashing-input").unwrap();
    fs::write(out.join("honggfuzz.stats"), b"stats...").unwrap();

    let grown = grow(&corpus_root, &out).unwrap();
    let contents: Vec<String> = grown
        .entries
        .iter()
        .map(|e| fs::read_to_string(&e.path).unwrap_or_default())
        .collect();

    assert!(
        contents.iter().any(|c| c == "cov-input-a"),
        "queue input a missing"
    );
    assert!(
        contents.iter().any(|c| c == "cov-input-b"),
        "queue input b missing"
    );
    assert!(
        !contents.iter().any(|c| c == "crashing-input"),
        "crash artifact was pulled into the corpus"
    );
    assert!(
        !contents.iter().any(|c| c == "stats..."),
        "bookkeeping was pulled into the corpus"
    );
}

#[tokio::test]
async fn grow_leaves_every_libfuzzer_artifact_out_of_the_corpus() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let out = dir.path().join("out");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&out).unwrap();
    fs::write(out.join("0123abcd"), b"coverage-input").unwrap();
    for name in ["crash-a", "leak-b", "timeout-c", "oom-d", "slow-unit-e"] {
        fs::write(out.join(name), b"artifact").unwrap();
    }

    let grown = grow(&corpus_root, &out).unwrap();
    let contents: Vec<String> = grown
        .entries
        .iter()
        .map(|e| fs::read_to_string(&e.path).unwrap_or_default())
        .collect();
    assert_eq!(contents, ["coverage-input"]);
}

#[tokio::test]
async fn grow_rejects_an_oversized_engine_input_without_copying_it() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let engine_out = dir.path().join("out");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&engine_out).unwrap();
    let oversized = File::create(engine_out.join("oversized-input")).unwrap();
    oversized
        .set_len(DEFAULT_CORPUS_LIMITS.max_input_bytes + 1)
        .unwrap();

    let result = grow(&corpus_root, &engine_out);

    assert!(result.is_err());
    assert!(fs::read_dir(&corpus_root).unwrap().next().is_none());
}

#[tokio::test]
async fn grow_processes_engine_inputs_in_filename_order() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let engine_out = dir.path().join("out");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&engine_out).unwrap();
    fs::write(engine_out.join("z-input"), b"z").unwrap();
    fs::write(engine_out.join("a-input"), b"a").unwrap();

    let names: Vec<_> = grow(&corpus_root, &engine_out)
        .unwrap()
        .entries
        .into_iter()
        .map(|entry| entry.path.file_name().unwrap().to_owned())
        .collect();

    assert_eq!(names, ["a-input", "z-input"]);
}

#[tokio::test]
async fn prune_removes_duplicate_coverage_entries() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    // Create entries with duplicate coverage_hash.
    fs::write(corpus_root.join("a"), b"aaa").unwrap();
    fs::write(corpus_root.join("b"), b"bbb").unwrap();
    fs::write(corpus_root.join("c"), b"ccc").unwrap();
    let mut corpus = list(&corpus_root).unwrap();
    // Assign coverage hashes: a and b share the same hash, c is different.
    corpus.entries[0].coverage_hash = Some("hash1".to_owned());
    corpus.entries[1].coverage_hash = Some("hash1".to_owned());
    corpus.entries[2].coverage_hash = Some("hash2".to_owned());

    let pruned = prune(corpus).unwrap();
    // a and b share hash1 -> one removed. c kept. => 2 entries.
    assert_eq!(pruned.entries.len(), 2, "should prune to 2");
}

#[tokio::test]
async fn prune_keeps_the_smallest_input_of_identical_coverage() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    // `a-big` sorts first but is the largest; `b-same` ties `c-same` on size.
    fs::write(corpus_root.join("a-big"), b"aaaaaaaaaa").unwrap();
    fs::write(corpus_root.join("b-same"), b"bb").unwrap();
    fs::write(corpus_root.join("c-same"), b"cc").unwrap();
    let mut corpus = list(&corpus_root).unwrap();
    for entry in &mut corpus.entries {
        entry.coverage_hash = Some("same-coverage".to_owned());
    }

    let pruned = prune(corpus).unwrap();

    let names: Vec<_> = pruned
        .entries
        .iter()
        .map(|entry| entry.path.file_name().unwrap().to_owned())
        .collect();
    assert_eq!(names, ["b-same"]);
    assert!(!corpus_root.join("a-big").exists());
    assert!(!corpus_root.join("c-same").exists());
}

#[tokio::test]
async fn prune_never_deletes_a_path_outside_the_corpus_root() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::write(corpus_root.join("a"), b"aaa").unwrap();
    fs::write(corpus_root.join("b"), b"bbb").unwrap();
    let outside = dir.path().join("outside");
    fs::write(&outside, b"must survive").unwrap();
    let mut corpus = list(&corpus_root).unwrap();
    corpus.entries[0].coverage_hash = Some("same-coverage".to_owned());
    corpus.entries[1].coverage_hash = Some("same-coverage".to_owned());
    corpus.entries[1].path = outside.clone();

    let _ = prune(corpus).unwrap();

    assert_eq!(fs::read(outside).unwrap(), b"must survive");
}

#[cfg(unix)]
#[tokio::test]
async fn prune_propagates_a_failed_removal() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::write(corpus_root.join("a"), b"aaa").unwrap();
    fs::write(corpus_root.join("b"), b"bbb").unwrap();
    let mut corpus = list(&corpus_root).unwrap();
    // a and b share a coverage hash: prune keeps one and must delete the other.
    corpus.entries[0].coverage_hash = Some("dup".to_owned());
    corpus.entries[1].coverage_hash = Some("dup".to_owned());

    let original = fs::metadata(&corpus_root).unwrap().permissions();
    // A read-only directory blocks removal of the redundant entry inside it.
    fs::set_permissions(&corpus_root, fs::Permissions::from_mode(0o555)).unwrap();

    // Skip where directory permissions are not enforced (e.g. running as root):
    // the deletion would succeed and there would be nothing to propagate.
    let enforced = fs::write(corpus_root.join(".probe"), b"x").is_err();
    if !enforced {
        fs::remove_file(corpus_root.join(".probe")).ok();
        fs::set_permissions(&corpus_root, original).unwrap();
        return;
    }

    let result = prune(corpus);
    // Restore write permission so the TempDir can be cleaned up.
    fs::set_permissions(&corpus_root, original).unwrap();

    assert!(
        result.is_err(),
        "prune must return an error when a redundant entry cannot be removed"
    );
}

#[tokio::test]
async fn merge_snapshot_combines_without_duplicates() {
    let dir = TempDir::new().unwrap();
    let root_a = dir.path().join("a");
    let root_b = dir.path().join("b");
    fs::create_dir_all(&root_a).unwrap();
    fs::create_dir_all(&root_b).unwrap();
    fs::write(root_a.join("file1"), b"content1").unwrap();
    fs::write(root_b.join("file2"), b"content2").unwrap();
    fs::write(root_b.join("file1_dup"), b"content1").unwrap(); // same content as file1

    let (merged, added) = merge_snapshot(&root_a, &root_b).unwrap();
    // file1 and file1_dup have the same sha256 -> deduped. file2 is unique.
    assert_eq!(merged.entries.len(), 2, "should merge to 2 unique entries");
    assert_eq!(added, 1, "only file2 is a new retained input");
}

#[tokio::test]
async fn minimize_swaps_in_the_minimized_set_and_tags_it() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let minimized = dir.path().join("corpus_min");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&minimized).unwrap();
    // The live corpus has three inputs.
    fs::write(corpus_root.join("a"), b"aaa").unwrap();
    fs::write(corpus_root.join("b"), b"bbb").unwrap();
    fs::write(corpus_root.join("c"), b"ccc").unwrap();
    // A coverage-guided merge kept only the two that contribute coverage.
    fs::write(minimized.join("a"), b"aaa").unwrap();
    fs::write(minimized.join("c"), b"ccc").unwrap();

    let result = minimize(&corpus_root, &minimized).unwrap();

    assert_eq!(
        result.entries.len(),
        2,
        "should keep only the minimized set"
    );
    assert!(corpus_root.join("a").exists());
    assert!(corpus_root.join("c").exists());
    assert!(!corpus_root.join("b").exists(), "redundant input removed");
    assert!(
        result
            .entries
            .iter()
            .all(|e| matches!(e.source, CorpusSource::Minimized)),
        "survivors tagged Minimized"
    );
}

#[test]
fn minimize_does_not_duplicate_a_survivor_when_the_merge_renames_it() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let minimized = dir.path().join("corpus_min");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&minimized).unwrap();
    fs::write(corpus_root.join("original"), b"surviving bytes").unwrap();
    fs::write(corpus_root.join("redundant"), b"drop these bytes").unwrap();
    fs::write(minimized.join("renamed"), b"surviving bytes").unwrap();

    let result = minimize(&corpus_root, &minimized).unwrap();
    let on_disk = list(&corpus_root).unwrap();

    assert_eq!(result.entries.len(), 1);
    assert_eq!(on_disk.entries.len(), 1, "one survivor must remain on disk");
    assert_eq!(result.entries[0].path, corpus_root.join("original"));
    assert_eq!(on_disk.entries[0].path, corpus_root.join("original"));
    assert!(!corpus_root.join("renamed").exists());
    assert!(!corpus_root.join("redundant").exists());
}

#[tokio::test]
async fn minimize_rejects_oversized_output_before_deleting_the_live_corpus() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let minimized = dir.path().join("corpus_min");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&minimized).unwrap();
    fs::write(corpus_root.join("retained"), b"must survive").unwrap();
    File::create(minimized.join("oversized"))
        .unwrap()
        .set_len(DEFAULT_CORPUS_LIMITS.max_input_bytes + 1)
        .unwrap();

    let result = minimize(&corpus_root, &minimized);

    assert!(result.is_err());
    assert_eq!(
        fs::read(corpus_root.join("retained")).unwrap(),
        b"must survive"
    );
}

#[test]
fn minimize_rejects_an_empty_survivor_set_without_touching_the_live_corpus() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let minimized = dir.path().join("corpus_min");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&minimized).unwrap();
    fs::write(corpus_root.join("a"), b"aaa").unwrap();
    fs::write(corpus_root.join("b"), b"bbb").unwrap();
    // A failed/empty out-of-band merge yields zero survivors. Adopting it must
    // fail closed rather than deleting every live input.
    let result = minimize(&corpus_root, &minimized);

    assert!(result.is_err(), "an empty survivor set must fail closed");
    assert_eq!(fs::read(corpus_root.join("a")).unwrap(), b"aaa");
    assert_eq!(fs::read(corpus_root.join("b")).unwrap(), b"bbb");
}

#[tokio::test]
async fn absorb_adds_unique_crash_inputs_and_skips_dups() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    // The corpus already contains one input.
    fs::write(corpus_root.join("existing"), b"already-here").unwrap();

    // Crash reproducers found during triage: one new, one a content-dup of the
    // existing entry.
    let crash_dir = dir.path().join("crashes");
    fs::create_dir_all(&crash_dir).unwrap();
    let new_crash = crash_dir.join("crash-001");
    let dup_crash = crash_dir.join("crash-002");
    fs::write(&new_crash, b"boom").unwrap();
    fs::write(&dup_crash, b"already-here").unwrap();

    let (corpus, added) = absorb(&corpus_root, &[new_crash, dup_crash]).unwrap();

    assert_eq!(added, 1, "only the genuinely new crash is absorbed");
    assert_eq!(corpus.entries.len(), 2);
    // The new crash now lives in the corpus, tagged as fuzzer-derived.
    let absorbed = corpus
        .entries
        .iter()
        .find(|e| std::fs::read(&e.path).unwrap() == b"boom")
        .expect("new crash present");
    assert!(matches!(absorbed.source, CorpusSource::Fuzzer));
}

#[tokio::test]
async fn absorb_keeps_distinct_inputs_that_share_a_basename() {
    // Two different crash reproducers pulled from different run dirs can share a
    // file name. Absorb must keep both on disk, not silently overwrite one.
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();

    let run_a = dir.path().join("a");
    let run_b = dir.path().join("b");
    fs::create_dir_all(&run_a).unwrap();
    fs::create_dir_all(&run_b).unwrap();
    let crash_a = run_a.join("crash-abc");
    let crash_b = run_b.join("crash-abc"); // same basename, different content
    fs::write(&crash_a, b"first-distinct-input").unwrap();
    fs::write(&crash_b, b"second-distinct-input").unwrap();

    let (corpus, added) = absorb(&corpus_root, &[crash_a, crash_b]).unwrap();

    assert_eq!(added, 2, "both distinct inputs are absorbed");
    // Both byte payloads must survive on disk under distinct files.
    let has_first = corpus
        .entries
        .iter()
        .any(|e| std::fs::read(&e.path).unwrap() == b"first-distinct-input");
    let has_second = corpus
        .entries
        .iter()
        .any(|e| std::fs::read(&e.path).unwrap() == b"second-distinct-input");
    assert!(has_first && has_second, "neither input was overwritten");
}

#[test]
fn absorb_preserves_inputs_when_fallback_names_are_occupied() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    let occupied = [
        ("crash_input", b"original".as_slice()),
        ("crash_input-2cf24dba", b"legacy fallback".as_slice()),
        (
            "hf-2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824",
            b"hash fallback".as_slice(),
        ),
    ];
    for (name, data) in occupied {
        fs::write(corpus_root.join(name), data).unwrap();
    }
    let crash = dir.path().join("input");
    fs::write(&crash, b"hello").unwrap();

    let (corpus, added) = absorb(&corpus_root, &[crash]).unwrap();

    for (name, data) in occupied {
        assert_eq!(fs::read(corpus_root.join(name)).unwrap(), data, "{name}");
    }
    assert_eq!(added, 1);
    assert_eq!(list(&corpus_root).unwrap().entries.len(), 4);
    assert_eq!(corpus.entries.len(), 4);
    assert!(corpus.entries.iter().any(|entry| {
        fs::read(&entry.path).unwrap() == b"hello" && matches!(entry.source, CorpusSource::Fuzzer)
    }));
}

#[tokio::test]
async fn absorb_rejects_an_oversized_crash_input_without_copying_it() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let crash_dir = dir.path().join("crashes");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&crash_dir).unwrap();
    let crash = crash_dir.join("crash-oversized");
    File::create(&crash)
        .unwrap()
        .set_len(DEFAULT_CORPUS_LIMITS.max_input_bytes + 1)
        .unwrap();

    let result = absorb(&corpus_root, &[crash]);

    assert!(result.is_err());
    assert!(fs::read_dir(&corpus_root).unwrap().next().is_none());
}

#[tokio::test]
async fn list_returns_correct_metadata() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::write(corpus_root.join("x"), b"12345").unwrap();
    let corpus = list(&corpus_root).unwrap();
    assert_eq!(corpus.entries.len(), 1);
    let entry = &corpus.entries[0];
    assert_eq!(entry.size, 5);
    assert!(!entry.sha256.is_empty());
    assert!(matches!(entry.source, CorpusSource::Manual));
}

#[tokio::test]
async fn list_orders_entries_deterministically() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    for name in ["z-last", "a-first", "m-middle"] {
        fs::write(corpus_root.join(name), name).unwrap();
    }

    let names: Vec<_> = list(&corpus_root)
        .unwrap()
        .entries
        .into_iter()
        .map(|entry| entry.path.file_name().unwrap().to_owned())
        .collect();

    assert_eq!(names, ["a-first", "m-middle", "z-last"]);
}

#[tokio::test]
async fn list_rejects_oversized_inputs_before_allocating_their_contents() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    File::create(corpus_root.join("sparse-oversized"))
        .unwrap()
        .set_len(DEFAULT_CORPUS_LIMITS.max_input_bytes + 1)
        .unwrap();

    assert!(list(&corpus_root).is_err());
}

#[tokio::test]
async fn list_rejects_directories_with_excessive_entries() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    for name in ["a", "b", "c"] {
        fs::write(corpus_root.join(name), name).unwrap();
    }
    let limits = CorpusLimits {
        max_entries: 2,
        ..DEFAULT_CORPUS_LIMITS
    };

    assert!(list_with_limits(&corpus_root, limits).is_err());
}

#[tokio::test]
async fn explicit_limits_cannot_raise_the_corpus_safety_ceiling() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    let limits = CorpusLimits {
        max_input_bytes: DEFAULT_CORPUS_LIMITS.max_input_bytes + 1,
        ..DEFAULT_CORPUS_LIMITS
    };

    assert!(list_with_limits(&corpus_root, limits).is_err());
}

#[tokio::test]
async fn merge_snapshot_adds_only_new_regular_inputs() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let snapshot = dir.path().join("run-corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&snapshot).unwrap();
    fs::write(corpus_root.join("retained"), b"existing").unwrap();
    fs::write(snapshot.join("retained-copy"), b"existing").unwrap();
    fs::write(snapshot.join("new-input"), b"new coverage").unwrap();
    let (merged, added) = merge_snapshot(&corpus_root, &snapshot).unwrap();

    assert_eq!(added, 1);
    assert_eq!(merged.entries.len(), 2);
    assert!(merged
        .entries
        .iter()
        .any(|entry| entry.source == CorpusSource::Fuzzer
            && fs::read(&entry.path).unwrap() == b"new coverage"));
}

#[tokio::test]
async fn snapshot_copies_a_flat_corpus_in_deterministic_order() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let run_root = dir.path().join("run-corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&run_root).unwrap();
    fs::write(corpus_root.join("z"), b"last").unwrap();
    fs::write(corpus_root.join("a"), b"first").unwrap();

    let copied = snapshot(&corpus_root, &run_root).unwrap();
    let names: Vec<_> = copied
        .entries
        .iter()
        .map(|entry| entry.path.file_name().unwrap())
        .collect();

    assert_eq!(names, ["a", "z"]);
    assert_eq!(fs::read(run_root.join("a")).unwrap(), b"first");
    assert_eq!(fs::read(run_root.join("z")).unwrap(), b"last");
}

#[tokio::test]
async fn snapshot_preflights_limits_before_writing() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let run_root = dir.path().join("run-corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&run_root).unwrap();
    fs::write(corpus_root.join("a"), b"one").unwrap();
    fs::write(corpus_root.join("b"), b"two").unwrap();
    let limits = CorpusLimits {
        max_total_bytes: 5,
        ..DEFAULT_CORPUS_LIMITS
    };

    let result = snapshot_with_limits(&corpus_root, &run_root, limits);

    assert!(result.is_err());
    assert!(fs::read_dir(&run_root).unwrap().next().is_none());
}

#[tokio::test]
async fn snapshot_rejects_a_nonempty_run_destination() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let run_root = dir.path().join("run-corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&run_root).unwrap();
    fs::write(corpus_root.join("source"), b"source").unwrap();
    fs::write(run_root.join("stale"), b"stale").unwrap();

    assert!(snapshot(&corpus_root, &run_root).is_err());
    assert_eq!(fs::read(run_root.join("stale")).unwrap(), b"stale");
    assert!(!run_root.join("source").exists());
}

#[tokio::test]
async fn snapshot_and_merge_reject_non_regular_entries() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let run_root = dir.path().join("run-corpus");
    fs::create_dir_all(corpus_root.join("nested-directory")).unwrap();
    fs::create_dir_all(&run_root).unwrap();

    assert!(snapshot(&corpus_root, &run_root).is_err());

    fs::remove_dir(corpus_root.join("nested-directory")).unwrap();
    fs::create_dir(run_root.join("nested-directory")).unwrap();
    assert!(merge_snapshot(&corpus_root, &run_root).is_err());
    assert!(fs::read_dir(&corpus_root).unwrap().next().is_none());
}

#[tokio::test]
async fn merge_snapshot_obeys_the_combined_corpus_budget() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let snapshot = dir.path().join("run-corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&snapshot).unwrap();
    fs::write(corpus_root.join("existing"), b"a").unwrap();
    fs::write(snapshot.join("new"), b"b").unwrap();
    let limits = CorpusLimits {
        max_entries: 1,
        ..DEFAULT_CORPUS_LIMITS
    };

    let result = merge_snapshot_with_limits(&corpus_root, &snapshot, limits);

    assert!(result.is_err());
    assert!(!corpus_root.join("new").exists());
}

#[tokio::test]
async fn merge_snapshot_never_overwrites_a_same_named_retained_input() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let snapshot = dir.path().join("run-corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&snapshot).unwrap();
    fs::write(corpus_root.join("same-name"), b"retained").unwrap();
    fs::write(snapshot.join("same-name"), b"new discovery").unwrap();

    let (merged, added) = merge_snapshot(&corpus_root, &snapshot).unwrap();

    assert_eq!(added, 1);
    assert_eq!(
        fs::read(corpus_root.join("same-name")).unwrap(),
        b"retained"
    );
    assert!(merged
        .entries
        .iter()
        .any(|entry| fs::read(&entry.path).unwrap() == b"new discovery"));
}

#[cfg(unix)]
#[tokio::test]
async fn corpus_operations_ignore_symlinked_inputs() {
    use std::os::unix::fs::symlink;

    let dir = TempDir::new().unwrap();
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    let host_file = outside.join("host-data");
    fs::write(&host_file, b"must-not-be-ingested").unwrap();

    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    symlink(&host_file, corpus_root.join("linked-entry")).unwrap();
    assert!(
        list(&corpus_root).unwrap().entries.is_empty(),
        "corpus listing followed a symlink"
    );
    let snapshot_destination = dir.path().join("snapshot-destination");
    fs::create_dir_all(&snapshot_destination).unwrap();
    assert!(
        snapshot(&corpus_root, &snapshot_destination).is_err(),
        "snapshot accepted a symlink in the retained corpus"
    );
    assert!(fs::read_dir(&snapshot_destination)
        .unwrap()
        .next()
        .is_none());

    let engine_out = dir.path().join("out");
    fs::create_dir_all(&engine_out).unwrap();
    symlink(&host_file, engine_out.join("queue-entry")).unwrap();
    assert!(
        grow(&corpus_root, &engine_out).unwrap().entries.is_empty(),
        "corpus growth followed a symlink"
    );

    let (corpus, added) = absorb(&corpus_root, &[engine_out.join("queue-entry")]).unwrap();
    assert_eq!(added, 0, "crash absorption followed a symlink");
    assert!(corpus.entries.is_empty());

    let external_corpus = outside.join("external-corpus");
    fs::create_dir_all(&external_corpus).unwrap();
    fs::write(external_corpus.join("host-seed"), b"outside corpus").unwrap();
    let linked_corpus = dir.path().join("linked-corpus");
    symlink(&external_corpus, &linked_corpus).unwrap();
    assert!(
        list(&linked_corpus).is_err(),
        "a symlink must not become a writable corpus root"
    );
    assert!(seed(
        target_id(),
        &linked_corpus,
        vec![(b"write".to_vec(), "new-seed".to_owned())],
    )
    .await
    .is_err());
    assert!(!external_corpus.join("new-seed").exists());

    let linked_engine_out = dir.path().join("linked-engine-out");
    symlink(&external_corpus, &linked_engine_out).unwrap();
    let grown = grow(&corpus_root, &linked_engine_out).unwrap();
    assert!(grown.entries.is_empty());

    let clean_corpus = dir.path().join("clean-corpus");
    fs::create_dir_all(&clean_corpus).unwrap();
    let run_snapshot = dir.path().join("run-snapshot");
    fs::create_dir_all(&run_snapshot).unwrap();
    symlink(&host_file, run_snapshot.join("linked-discovery")).unwrap();
    fs::create_dir(run_snapshot.join("nested-directory")).unwrap();
    assert!(
        merge_snapshot(&clean_corpus, &run_snapshot).is_err(),
        "snapshot merge accepted a symlink"
    );
    assert!(fs::read_dir(&clean_corpus).unwrap().next().is_none());

    let minimized = dir.path().join("minimized");
    fs::create_dir_all(&minimized).unwrap();
    fs::write(minimized.join("keep"), b"safe survivor").unwrap();
    symlink(&host_file, corpus_root.join("keep")).unwrap();
    let result = minimize(&corpus_root, &minimized).unwrap();
    assert_eq!(
        fs::read(corpus_root.join("keep")).unwrap(),
        b"safe survivor"
    );
    assert!(result
        .entries
        .iter()
        .any(|entry| entry.path == corpus_root.join("keep")));
    assert_eq!(fs::read(&host_file).unwrap(), b"must-not-be-ingested");
}

#[tokio::test]
async fn remove_deletes_only_named_entries_and_returns_the_survivors() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    seed(
        target_id(),
        &corpus_root,
        vec![
            (b"first".to_vec(), "keep".to_owned()),
            (b"second".to_vec(), "drop".to_owned()),
        ],
    )
    .await
    .unwrap();
    std::fs::write(corpus_root.join("earned"), b"fuzzer found me").unwrap();

    let survivors = hf_corpus::remove(&corpus_root, &["drop".to_owned()]).unwrap();

    assert!(!corpus_root.join("drop").exists(), "named entry removed");
    assert!(corpus_root.join("keep").exists(), "other seeds stay");
    assert!(corpus_root.join("earned").exists(), "unnamed entries stay");
    let names: Vec<String> = survivors
        .entries
        .iter()
        .map(|entry| {
            entry
                .path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names, vec!["earned".to_owned(), "keep".to_owned()]);
}

#[test]
fn remove_preflight_rejects_repeated_names_without_deleting() {
    for repeated in ["drop", "drop/"] {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("drop"), b"keep until validation succeeds").unwrap();

        let result = hf_corpus::remove(dir.path(), &["drop".to_owned(), repeated.to_owned()]);

        assert!(result.is_err());
        assert_eq!(
            fs::read(dir.path().join("drop")).unwrap(),
            b"keep until validation succeeds"
        );
    }
}

#[test]
fn remove_preflight_checks_corpus_limits_before_deleting() {
    for limits in [
        CorpusLimits {
            max_entries: 1,
            ..DEFAULT_CORPUS_LIMITS
        },
        CorpusLimits {
            max_input_bytes: 2,
            ..DEFAULT_CORPUS_LIMITS
        },
        CorpusLimits {
            max_total_bytes: 2,
            ..DEFAULT_CORPUS_LIMITS
        },
    ] {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("drop"), b"a").unwrap();
        fs::write(dir.path().join("keep1"), b"bbb").unwrap();
        fs::write(dir.path().join("keep2"), b"c").unwrap();

        let result = hf_corpus::remove_with_limits(dir.path(), &["drop".to_owned()], limits);

        assert!(result.is_err());
        assert_eq!(fs::read(dir.path().join("drop")).unwrap(), b"a");
        assert_eq!(fs::read(dir.path().join("keep1")).unwrap(), b"bbb");
        assert_eq!(fs::read(dir.path().join("keep2")).unwrap(), b"c");
    }
}

#[test]
fn remove_rejects_a_name_absent_from_the_corpus() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();

    let error = hf_corpus::remove(&corpus_root, &["missing".to_owned()]).unwrap_err();
    assert!(
        error.to_string().contains("missing"),
        "the denial must name the entry: {error}"
    );
}

#[test]
fn remove_rejects_traversal_names() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    std::fs::write(dir.path().join("outside"), b"stay").unwrap();

    let error = hf_corpus::remove(&corpus_root, &["../outside".to_owned()]).unwrap_err();
    assert!(error.to_string().contains("one path component"), "{error}");
    assert!(
        std::fs::read(dir.path().join("outside")).is_ok(),
        "nothing outside the corpus root may be touched"
    );
}

#[test]
fn remove_rejects_a_non_regular_named_entry() {
    // A symlink inside the corpus root must never be followed to its target.
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    std::fs::write(dir.path().join("target"), b"precious").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.path().join("target"), corpus_root.join("evil")).unwrap();

    #[cfg(unix)]
    {
        let error = hf_corpus::remove(&corpus_root, &["evil".to_owned()]).unwrap_err();
        assert!(error.to_string().contains("regular file"), "{error}");
        assert!(
            std::fs::read(dir.path().join("target")).is_ok(),
            "the symlink target must be untouched"
        );
    }
}

#[tokio::test]
async fn import_copies_new_content_and_skips_duplicates() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    seed(
        target_id(),
        &corpus_root,
        vec![(b"already-here".to_vec(), "seed_existing".to_owned())],
    )
    .await
    .unwrap();
    let external = dir.path().join("external");
    fs::create_dir_all(&external).unwrap();
    fs::write(external.join("oss_input_a"), b"from oss-fuzz").unwrap();
    // Same content the corpus already retains, under another name.
    fs::write(external.join("oss_input_dup"), b"already-here").unwrap();
    // Duplicate content within the import itself.
    fs::write(external.join("oss_input_b"), b"from oss-fuzz").unwrap();
    // OSS-Fuzz corpus seeds are never empty, and neither is an import.
    fs::write(external.join("empty"), b"").unwrap();

    fs::create_dir(external.join("nested")).unwrap();

    let outcome = import_with_limits(&corpus_root, &external, DEFAULT_CORPUS_LIMITS).unwrap();
    let corpus = &outcome.corpus;

    assert_eq!(outcome.inspected, 5);
    assert_eq!(outcome.eligible, 3);
    assert_eq!(outcome.duplicates, 2);
    assert_eq!(outcome.skipped, 2);
    assert_eq!(outcome.added, 1, "only genuinely new content is added");
    assert_eq!(outcome.added_bytes, b"from oss-fuzz".len() as u64);
    let names: Vec<String> = corpus
        .entries
        .iter()
        .map(|entry| {
            entry
                .path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert!(names.contains(&"seed_existing".to_owned()), "{names:?}");
    // Content-addressed naming: the imported input lands under its hash.
    let imported = corpus
        .entries
        .iter()
        .find(|entry| {
            entry.sha256 == {
                use sha2::Digest as _;
                let mut hasher = sha2::Sha256::new();
                hasher.update(b"from oss-fuzz");
                format!("{:x}", hasher.finalize())
            }
        })
        .expect("the imported input is retained");
    assert!(matches!(imported.source, CorpusSource::Fuzzer));
    assert!(corpus_root
        .join(imported.path.file_name().unwrap())
        .exists());
}

#[test]
fn import_validates_every_candidate_before_writing() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let external = dir.path().join("external");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&external).unwrap();
    fs::write(corpus_root.join("retained"), b"old").unwrap();
    fs::write(external.join("a-valid"), b"new").unwrap();
    fs::write(external.join("z-oversized"), b"too large").unwrap();
    let limits = CorpusLimits {
        max_input_bytes: 4,
        max_total_bytes: 32,
        ..DEFAULT_CORPUS_LIMITS
    };

    let error = import_with_limits(&corpus_root, &external, limits)
        .expect_err("a later invalid candidate must reject the whole validation phase");

    assert!(error.to_string().contains("z-oversized"), "{error}");
    assert_eq!(
        fs::read_dir(&corpus_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>(),
        ["retained"],
        "validation failure must occur before the first destination write"
    );
    assert_eq!(fs::read(corpus_root.join("retained")).unwrap(), b"old");
}

#[test]
fn import_counts_retained_and_prepared_inputs_against_the_entry_limit() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let external = dir.path().join("external");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&external).unwrap();
    fs::write(corpus_root.join("retained"), b"old").unwrap();
    fs::write(external.join("a-new"), b"new-a").unwrap();
    fs::write(external.join("b-new"), b"new-b").unwrap();
    let limits = CorpusLimits {
        max_entries: 2,
        ..DEFAULT_CORPUS_LIMITS
    };

    let error = import_with_limits(&corpus_root, &external, limits)
        .expect_err("the retained and prepared inputs exceed the combined limit");

    assert!(error.to_string().contains("entry limit"), "{error}");
    assert_eq!(
        fs::read_dir(&corpus_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>(),
        ["retained"],
        "entry-limit validation must finish before any import write"
    );
}

#[test]
fn import_counts_nonregular_retained_members_against_the_entry_limit() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let external = dir.path().join("external");
    fs::create_dir_all(corpus_root.join("retained-directory")).unwrap();
    fs::create_dir_all(&external).unwrap();
    fs::write(corpus_root.join("retained"), b"old").unwrap();
    fs::write(external.join("new"), b"new").unwrap();
    let limits = CorpusLimits {
        max_entries: 2,
        ..DEFAULT_CORPUS_LIMITS
    };

    let error = import_with_limits(&corpus_root, &external, limits)
        .expect_err("every occupied destination member counts against the limit");

    assert!(error.to_string().contains("entry limit"), "{error}");
    assert_eq!(fs::read(corpus_root.join("retained")).unwrap(), b"old");
    assert!(corpus_root.join("retained-directory").is_dir());
    assert!(!corpus_root.join("new").exists());
}

#[test]
fn import_preserves_a_retained_input_that_occupies_the_hash_derived_name() {
    use sha2::Digest as _;

    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let external = dir.path().join("external");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&external).unwrap();
    let incoming = b"new imported content";
    let incoming_hash = format!("{:x}", sha2::Sha256::digest(incoming));
    let occupied_name = format!("imported_{}", &incoming_hash[..16]);
    fs::write(
        corpus_root.join(&occupied_name),
        b"unrelated retained bytes",
    )
    .unwrap();
    fs::write(external.join("incoming"), incoming).unwrap();

    let outcome =
        hf_corpus::import(&corpus_root, &external).expect("import should choose a free name");

    assert_eq!(outcome.added, 1);
    assert_eq!(
        fs::read(corpus_root.join(&occupied_name)).unwrap(),
        b"unrelated retained bytes",
        "a hash-derived filename must never replace retained content"
    );
    assert_eq!(outcome.corpus.entries.len(), 2);
    assert!(outcome
        .corpus
        .entries
        .iter()
        .any(|entry| fs::read(&entry.path).unwrap() == incoming));
}

#[test]
fn import_preserves_a_case_aliased_hash_derived_destination() {
    use sha2::Digest as _;

    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let external = dir.path().join("external");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::create_dir_all(&external).unwrap();
    let incoming = b"case alias incoming";
    let incoming_hash = format!("{:x}", sha2::Sha256::digest(incoming));
    let occupied_name = format!("IMPORTED_{}", &incoming_hash[..16].to_uppercase());
    fs::write(
        corpus_root.join(&occupied_name),
        b"case aliased retained bytes",
    )
    .unwrap();
    fs::write(external.join("incoming"), incoming).unwrap();

    let outcome = hf_corpus::import(&corpus_root, &external)
        .expect("import should use an actually free destination");

    assert_eq!(outcome.added, 1);
    assert_eq!(
        fs::read(corpus_root.join(&occupied_name)).unwrap(),
        b"case aliased retained bytes"
    );
    assert_eq!(outcome.corpus.entries.len(), 2);
    assert!(outcome
        .corpus
        .entries
        .iter()
        .any(|entry| fs::read(&entry.path).unwrap() == incoming));
}

#[test]
fn import_fails_loudly_when_the_source_is_not_a_directory() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();

    let missing = dir.path().join("typo-path");
    let error = hf_corpus::import(&corpus_root, &missing).unwrap_err();
    assert!(
        error.to_string().contains("typo-path"),
        "the denial must name the source: {error}"
    );

    let file_source = dir.path().join("afile");
    fs::write(&file_source, b"x").unwrap();
    let error = hf_corpus::import(&corpus_root, &file_source).unwrap_err();
    assert!(
        error.to_string().contains("directory"),
        "a non-directory source must be rejected: {error}"
    );
}

/// A stand-in for an engine's own corpus encoding: a one-line header.
fn framed(data: &[u8]) -> Vec<u8> {
    [b"v1\n".as_slice(), data].concat()
}

fn unframed(file: &[u8]) -> Option<Vec<u8>> {
    file.strip_prefix(b"v1\n").map(<[u8]>::to_vec)
}

#[test]
fn an_encoded_engine_cache_round_trips_through_the_flat_corpus() {
    let dir = tempfile::tempdir().unwrap();
    let corpus = dir.path().join("corpus");
    let cache = dir.path().join("out/cache/FuzzParse");
    std::fs::create_dir(&corpus).unwrap();
    std::fs::write(corpus.join("seed-a"), b"alpha").unwrap();
    std::fs::write(corpus.join("seed-b"), b"beta").unwrap();

    let written = hf_corpus::export_encoded(&corpus, &cache, &framed).unwrap();
    assert_eq!(written, 2);
    let mut exported: Vec<Vec<u8>> = std::fs::read_dir(&cache)
        .unwrap()
        .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
        .collect();
    exported.sort();
    assert_eq!(exported, [b"v1\nalpha".to_vec(), b"v1\nbeta".to_vec()]);

    // The engine adds one input, rewrites nothing, and leaves one file the
    // decoder refuses and one empty value; only the new input is retained.
    std::fs::write(cache.join("0123456789abcdef"), b"v1\ngamma").unwrap();
    std::fs::write(cache.join("not-a-corpus-file"), b"garbage").unwrap();
    std::fs::write(cache.join("empty-value"), b"v1\n").unwrap();
    let grown = hf_corpus::grow_decoded(&corpus, &cache, &unframed).unwrap();
    assert_eq!(grown.entries.len(), 3);
    let mut contents: Vec<Vec<u8>> = std::fs::read_dir(&corpus)
        .unwrap()
        .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
        .collect();
    contents.sort();
    assert_eq!(
        contents,
        [b"alpha".to_vec(), b"beta".to_vec(), b"gamma".to_vec()]
    );
    // A missing cache directory is an engine that kept nothing.
    let none = hf_corpus::grow_decoded(&corpus, &dir.path().join("absent"), &unframed).unwrap();
    assert_eq!(none.entries.len(), 3);
}

#[cfg(unix)]
#[test]
fn a_symlinked_engine_cache_entry_is_never_followed() {
    let dir = tempfile::tempdir().unwrap();
    let corpus = dir.path().join("corpus");
    let cache = dir.path().join("cache");
    std::fs::create_dir(&corpus).unwrap();
    std::fs::create_dir(&cache).unwrap();
    let secret = dir.path().join("secret");
    std::fs::write(&secret, b"v1\nhost data").unwrap();
    std::os::unix::fs::symlink(&secret, cache.join("link")).unwrap();
    let grown = hf_corpus::grow_decoded(&corpus, &cache, &unframed).unwrap();
    assert!(grown.entries.is_empty());
    assert_eq!(std::fs::read_dir(&corpus).unwrap().count(), 0);
}

#[test]
fn project_seeds_are_copied_by_content_and_tagged_as_seeds() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("workspace").join("corpus");
    fs::create_dir_all(&corpus_root).unwrap();
    fs::write(corpus_root.join("earned"), b"already-here").unwrap();
    let shipped = dir.path().join("project").join("corpus");
    fs::create_dir_all(&shipped).unwrap();
    fs::write(shipped.join("test.zip"), b"PK\x03\x04 seed").unwrap();
    fs::write(shipped.join("same-as-earned"), b"already-here").unwrap();
    fs::write(shipped.join("twin.zip"), b"PK\x03\x04 seed").unwrap();
    fs::write(shipped.join("empty"), b"").unwrap();
    fs::create_dir(shipped.join("nested")).unwrap();
    fs::write(shipped.join("nested").join("inner"), b"not flat").unwrap();

    let outcome = import_seeds(&corpus_root, &shipped, PROJECT_SEED_CAPS).unwrap();

    assert_eq!(outcome.inspected, 5);
    assert_eq!(outcome.added, 1);
    assert_eq!(outcome.added_bytes, 9);
    assert_eq!(outcome.duplicates, 2);
    assert_eq!(outcome.skipped, 2, "the empty file and the directory");
    assert_eq!((outcome.oversized, outcome.left_out), (0, 0));
    // The copy is named by its content, never by the project's file name.
    let added: Vec<_> = outcome
        .corpus
        .entries
        .iter()
        .filter(|entry| entry.source == CorpusSource::Seed)
        .collect();
    assert_eq!(added.len(), 1);
    let name = added[0].path.file_name().unwrap().to_string_lossy();
    assert!(name.starts_with("project_") && name.len() == 24, "{name}");
    assert_eq!(added[0].path.parent().unwrap(), corpus_root);
    assert_eq!(fs::read(&added[0].path).unwrap(), b"PK\x03\x04 seed");
    assert_eq!(outcome.corpus.entries.len(), 2, "the earned input stays");
    // The project's directory is read, never written.
    assert_eq!(fs::read_dir(&shipped).unwrap().count(), 5);

    // A second pass finds every content already held.
    let again = import_seeds(&corpus_root, &shipped, PROJECT_SEED_CAPS).unwrap();
    assert_eq!((again.added, again.duplicates), (0, 3));
    assert_eq!(fs::read_dir(&corpus_root).unwrap().count(), 2);
}

#[test]
fn project_seeds_past_a_cap_are_left_out_not_fatal() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let shipped = dir.path().join("shipped");
    fs::create_dir_all(&shipped).unwrap();
    fs::write(shipped.join("a"), b"aaaa").unwrap();
    fs::write(shipped.join("b-large"), b"0123456789").unwrap();
    fs::write(shipped.join("c"), b"cccc").unwrap();
    fs::write(shipped.join("d"), b"dddd").unwrap();
    fs::write(shipped.join("e"), b"eeee").unwrap();

    // The per-file cap skips one file; the count cap stops after two.
    let by_count = import_seeds(
        &corpus_root,
        &shipped,
        SeedCaps {
            max_files: 2,
            max_file_bytes: 8,
            max_total_bytes: 1024,
        },
    )
    .unwrap();
    assert_eq!(by_count.added, 2);
    assert_eq!(by_count.oversized, 1);
    assert_eq!(by_count.left_out, 2);
    assert_eq!(by_count.added_bytes, 8);
    let mut kept: Vec<Vec<u8>> = fs::read_dir(&corpus_root)
        .unwrap()
        .map(|entry| fs::read(entry.unwrap().path()).unwrap())
        .collect();
    kept.sort();
    assert_eq!(kept, [b"aaaa".to_vec(), b"cccc".to_vec()], "name order");

    // The total cap leaves out what does not fit.
    let other_root = dir.path().join("other");
    let by_total = import_seeds(
        &other_root,
        &shipped,
        SeedCaps {
            max_files: 100,
            max_file_bytes: 8,
            max_total_bytes: 9,
        },
    )
    .unwrap();
    assert_eq!((by_total.added, by_total.added_bytes), (2, 8));
    assert_eq!((by_total.oversized, by_total.left_out), (1, 2));

    // A cap above the corpus defaults is a programming error, not a bigger
    // budget.
    let raised = import_seeds(
        &other_root,
        &shipped,
        SeedCaps {
            max_file_bytes: DEFAULT_CORPUS_LIMITS.max_input_bytes + 1,
            ..PROJECT_SEED_CAPS
        },
    )
    .unwrap_err();
    assert!(raised.to_string().contains("may be lowered"), "{raised}");
}

#[cfg(unix)]
#[test]
fn project_seeds_never_follow_a_symlink() {
    let dir = TempDir::new().unwrap();
    let corpus_root = dir.path().join("corpus");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret"), b"host secret").unwrap();
    let shipped = dir.path().join("shipped");
    fs::create_dir_all(&shipped).unwrap();
    fs::write(shipped.join("real"), b"real seed").unwrap();
    std::os::unix::fs::symlink(outside.join("secret"), shipped.join("link-to-file")).unwrap();
    std::os::unix::fs::symlink(&outside, shipped.join("link-to-dir")).unwrap();

    let outcome = import_seeds(&corpus_root, &shipped, PROJECT_SEED_CAPS).unwrap();
    assert_eq!((outcome.added, outcome.skipped), (1, 2));
    let contents: Vec<Vec<u8>> = fs::read_dir(&corpus_root)
        .unwrap()
        .map(|entry| fs::read(entry.unwrap().path()).unwrap())
        .collect();
    assert_eq!(contents, [b"real seed".to_vec()]);

    // A source that is itself a symlink is refused.
    let linked = dir.path().join("linked-corpus");
    std::os::unix::fs::symlink(&outside, &linked).unwrap();
    let refused = import_seeds(&corpus_root, &linked, PROJECT_SEED_CAPS).unwrap_err();
    assert!(
        refused.to_string().contains("not a regular directory"),
        "{refused}"
    );
}
