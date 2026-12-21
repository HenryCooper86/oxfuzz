//! The bridge between the flat run corpus and Go's own fuzz cache.
//!
//! Go's native fuzzer reads and keeps its corpus as text files in its own
//! encoding under `<cache>/<FuzzXxx>/` and ignores raw input files, while
//! every other part of the service (seeding, snapshots, merge-back,
//! minimization) works on a flat directory of raw inputs. The run's fuzz
//! cache lives under its output directory; seeds are encoded into it before
//! the run and Go's discoveries are decoded back into the run corpus
//! afterwards. See `docs/design/go-native-fuzzing-design.md`.

use std::path::Path;

use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_crash::go_corpus;
use hf_engine::go_native::FUZZ_CACHE_DIR;

/// Most fuzz-test directories read back from one cache. A run fuzzes one
/// fuzz test; the bound keeps a hostile output tree cheap.
const MAX_CACHE_DIRECTORIES: usize = 8;

/// The fuzz test a run of `harness_source` selects by name
/// (`FuzzRunConfig.fuzz_test`): the test a Go harness defines or, for a
/// marker, the project's own test it records. `None` for every other engine.
///
/// # Errors
/// Returns [`ClassifiedError::Harness`] when a Go harness source names no
/// fuzz test.
pub(super) fn fuzz_test_of(
    engine: EngineKind,
    harness_source: &str,
) -> Result<Option<String>, ClassifiedError> {
    if engine != EngineKind::GoNative {
        return Ok(None);
    }
    hf_harness::go_native::fuzz_test(harness_source).map(Some)
}

/// Encode the run corpus into the fuzz cache of the harness's fuzz test.
/// Returns the number of seeds staged.
///
/// # Errors
/// Returns [`ClassifiedError::Harness`] when the harness source names no
/// fuzz test with one `[]byte` or `string` input, and the corpus errors of
/// [`hf_corpus::export_encoded`].
pub(super) fn stage_seeds(
    run_corpus: &Path,
    run_output: &Path,
    harness_source: &str,
) -> Result<usize, ClassifiedError> {
    let fuzz_test = hf_harness::go_native::fuzz_test(harness_source)?;
    let kind = hf_harness::go_native::harness_input_kind(harness_source).ok_or_else(|| {
        ClassifiedError::Harness(
            "the Go harness callback does not take one []byte or string input, so the corpus \
             cannot be encoded for it"
                .to_owned(),
        )
    })?;
    let cache = run_output.join(FUZZ_CACHE_DIR).join(fuzz_test);
    hf_corpus::export_encoded(run_corpus, &cache, &|data| {
        go_corpus::encode(kind, data).into_bytes()
    })
}

/// Decode the inputs Go kept in the run's fuzz cache into the run corpus.
///
/// # Errors
/// Returns the corpus errors of [`hf_corpus::grow_decoded`].
pub(super) fn collect_discoveries(
    run_corpus: &Path,
    run_output: &Path,
) -> Result<(), ClassifiedError> {
    let cache = run_output.join(FUZZ_CACHE_DIR);
    let Ok(entries) = std::fs::read_dir(&cache) else {
        return Ok(());
    };
    let mut directories: Vec<_> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry.file_type().is_ok_and(|kind| kind.is_dir())
                && hf_core::go_fuzz_test::is_fuzz_test_name(&entry.file_name().to_string_lossy())
        })
        .map(|entry| entry.path())
        .collect();
    // Sorted before the bound, so the directories kept do not depend on the
    // order the file system lists them in.
    directories.sort();
    directories.truncate(MAX_CACHE_DIRECTORIES);
    for directory in directories {
        hf_corpus::grow_decoded(run_corpus, &directory, &|file| {
            go_corpus::decode(file).ok().map(|(_, data)| data)
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hf_crash::go_corpus::GoInputKind;

    fn cache_entry(output: &Path, test: &str, data: &[u8]) {
        let directory = output.join(FUZZ_CACHE_DIR).join(test);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(
            directory.join("entry"),
            go_corpus::encode(GoInputKind::Bytes, data),
        )
        .unwrap();
    }

    fn corpus_files(corpus: &Path) -> usize {
        std::fs::read_dir(corpus).map_or(0, Iterator::count)
    }

    #[test]
    fn discoveries_of_the_first_eight_fuzz_tests_by_name_are_kept() {
        let temp = tempfile::tempdir().unwrap();
        let (corpus, output) = (temp.path().join("corpus"), temp.path().join("out"));
        for (index, name) in [
            "Fuzz", "FuzzB", "FuzzC", "FuzzD", "FuzzE", "FuzzF", "FuzzG", "FuzzH", "FuzzI", "FuzzJ",
        ]
        .into_iter()
        .enumerate()
        {
            cache_entry(&output, name, format!("input-{index}").as_bytes());
        }
        // Not a fuzz test name: its directory is ignored.
        cache_entry(&output, "Fuzzy", b"ignored");
        collect_discoveries(&corpus, &output).unwrap();
        assert_eq!(corpus_files(&corpus), 8);
        let kept: Vec<Vec<u8>> = std::fs::read_dir(&corpus)
            .unwrap()
            .map(|entry| std::fs::read(entry.unwrap().path()).unwrap())
            .collect();
        for index in 0..8 {
            assert!(
                kept.contains(&format!("input-{index}").into_bytes()),
                "input-{index} missing from {kept:?}"
            );
        }
    }
}
