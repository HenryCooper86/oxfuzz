//! The seed corpus a project ships for a target.
//!
//! A project that carries example inputs for its fuzz target (Jazzer.js's
//! `corpus/test.zip`, a `seeds/` directory beside a parser) has already said
//! what a well-formed input looks like. The one-click preparation copies
//! those files into the target's corpus, so the campaign does not start from
//! nothing and rediscover the format one byte at a time.
//!
//! The directories are project content and therefore untrusted: only real
//! directories inside the project are read, no symlink is followed, the copy
//! is capped ([`hf_corpus::PROJECT_SEED_CAPS`] across all of a target's
//! directories), and every copy lands in the target's workspace under a name
//! made from its content.

use std::path::{Component, Path, PathBuf};

use hf_core::error::ClassifiedError;
use hf_core::target::{TargetCandidate, TargetLanguage};
use hf_guardrails::Action;

use super::harness_workspace::read_manifest_text;
use super::project_identity::canonical_project_root;
use super::workspace::workspace_dir;
use super::{prepare_configured_workspace_root, ServiceContainer};

/// The directory names projects keep seed inputs under, at the project root
/// or beside the target's file. Go's `testdata/fuzz` is not among them: its
/// files are in Go's own corpus encoding, not raw inputs.
const SEED_DIRECTORY_NAMES: [&str; 3] = ["corpus", "seeds", "seed_corpus"];

/// The most seed directories read for one target.
const MAX_SEED_DIRECTORIES: usize = 8;

/// The Jazzer.js options that take no value, as `jazzer-js --help` of the
/// pinned image lists them. Every other option takes exactly one, including
/// the repeatable ones (`-i a b` reads `b` as a corpus directory).
const JAZZER_JS_FLAGS: [&str; 10] = [
    "-d",
    "--dryRun",
    "--dry_run",
    "--sync",
    "-v",
    "--verbose",
    "--coverage",
    "--cov",
    "--help",
    "--version",
];

/// What copying a project's shipped seeds into a target's corpus did.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct ProjectSeedImport {
    /// The project-relative directories that were read, `/`-separated.
    pub directories: Vec<String>,
    /// New inputs copied into the target's corpus.
    pub added: usize,
    /// Bytes in the copied inputs.
    pub added_bytes: u64,
    /// Files whose content the corpus already held.
    pub duplicates: usize,
    /// Entries that are not a non-empty regular file (directories, symlinks,
    /// empty files).
    pub skipped: usize,
    /// Files larger than the per-file cap.
    pub oversized: usize,
    /// Files past the count or total-size cap.
    pub left_out: usize,
    /// Directories that could not be read, each with its reason.
    pub unreadable: Vec<String>,
}

impl ProjectSeedImport {
    /// One line for the operator, or `None` when the project ships no seed
    /// directory for the target.
    #[must_use]
    pub fn summary(&self) -> Option<String> {
        if self.directories.is_empty() && self.unreadable.is_empty() {
            return None;
        }
        let quoted = |names: &[String]| {
            names
                .iter()
                .map(|name| format!("'{name}'"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let mut line = format!(
            "copied {} seed(s) ({} bytes) the project ships in {} into the corpus",
            self.added,
            self.added_bytes,
            quoted(&self.directories)
        );
        let mut notes = Vec::new();
        for (count, what) in [
            (self.duplicates, "already held"),
            (self.skipped, "not a non-empty regular file"),
            (self.oversized, "larger than the per-seed cap"),
            (self.left_out, "past the seed count or size cap"),
        ] {
            if count > 0 {
                notes.push(format!("{count} {what}"));
            }
        }
        if !notes.is_empty() {
            line.push_str("; left out: ");
            line.push_str(&notes.join(", "));
        }
        if !self.unreadable.is_empty() {
            line.push_str("; not read: ");
            line.push_str(&self.unreadable.join("; "));
        }
        Some(line)
    }
}

/// `relative` as a path of plain components, or `None` when it is absolute,
/// climbs with `..`, or is empty. A leading `./` is dropped.
fn plain_relative(relative: &str) -> Option<PathBuf> {
    let mut plain = PathBuf::new();
    for component in Path::new(relative).components() {
        match component {
            Component::Normal(part) => plain.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    (!plain.as_os_str().is_empty()).then_some(plain)
}

/// Whether every component of `relative` below `project` is a real directory.
/// A symlink anywhere on the way could lead out of the project, so it is not
/// one.
fn is_directory_inside(project: &Path, relative: &Path) -> bool {
    let mut path = project.to_path_buf();
    relative.components().all(|component| {
        path.push(component);
        std::fs::symlink_metadata(&path).is_ok_and(|metadata| metadata.file_type().is_dir())
    })
}

/// A module path without its leading `./` and its module extension, so the
/// `fuzz` of a script and the `fuzz.js` of a target compare equal.
fn module_stem(path: &str) -> &str {
    let path = path.strip_prefix("./").unwrap_or(path);
    hf_harness::js_jazzer::MODULE_EXTENSIONS
        .iter()
        .find_map(|extension| path.strip_suffix(extension)?.strip_suffix('.'))
        .unwrap_or(path)
}

/// The corpus directories the `fuzz` script of a Node.js manifest hands to
/// Jazzer.js for `target_file`: the words after the fuzz target that are not
/// options or option values, up to the `--` that starts libFuzzer's own.
/// Empty when the script fuzzes another module, since its corpus is then for
/// another target.
fn script_seed_directories(manifest: &str, target_file: &str) -> Vec<String> {
    // A manifest that does not parse names no script.
    let Ok(manifest) = serde_json::from_str::<serde_json::Value>(manifest) else {
        return Vec::new();
    };
    let Some(command) = manifest["scripts"]["fuzz"].as_str() else {
        return Vec::new();
    };
    let mut words = command
        .split_whitespace()
        .skip_while(|word| !word.ends_with("jazzer"))
        .skip(1)
        .take_while(|word| *word != "--");
    let mut positionals = Vec::new();
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            positionals.push(word);
        } else if !word.contains('=') && !JAZZER_JS_FLAGS.contains(&word) {
            // The option's value.
            words.next();
        }
    }
    match positionals.split_first() {
        Some((fuzz_target, directories))
            if module_stem(fuzz_target) == module_stem(target_file) =>
        {
            directories.iter().map(|word| (*word).to_owned()).collect()
        }
        _ => Vec::new(),
    }
}

/// The project-relative directories that hold seeds for a target, most
/// specific first: the ones the project's own `fuzz` script names (Node.js,
/// when the script fuzzes the target's module), then the conventional names
/// ([`SEED_DIRECTORY_NAMES`]) at the project root and beside the target's
/// file, where a subdirectory named after the function wins over the
/// directory itself. Only real directories inside the project are returned,
/// each once, at most [`MAX_SEED_DIRECTORIES`].
fn seed_directories(
    project: &Path,
    target_file: &str,
    symbol: &str,
    manifest: Option<&str>,
) -> Vec<PathBuf> {
    let mut candidates: Vec<PathBuf> = manifest
        .map(|manifest| script_seed_directories(manifest, target_file))
        .unwrap_or_default()
        .iter()
        .filter_map(|directory| plain_relative(directory))
        .collect();
    let beside = Path::new(target_file)
        .parent()
        .and_then(|parent| plain_relative(&parent.to_string_lossy()));
    let per_target = plain_relative(symbol).filter(|name| name.components().count() == 1);
    for base in [Some(PathBuf::new()), beside].into_iter().flatten() {
        for name in SEED_DIRECTORY_NAMES {
            let shared = base.join(name);
            let own = per_target.as_ref().map(|symbol| shared.join(symbol));
            match own {
                Some(own) if is_directory_inside(project, &own) => candidates.push(own),
                _ => candidates.push(shared),
            }
        }
    }
    let mut directories: Vec<PathBuf> = Vec::new();
    for candidate in candidates {
        if directories.len() < MAX_SEED_DIRECTORIES
            && !directories.contains(&candidate)
            && is_directory_inside(project, &candidate)
        {
            directories.push(candidate);
        }
    }
    directories
}

/// The seed directories of a discovered candidate ([`seed_directories`]).
fn candidate_seed_directories(project: &Path, candidate: &TargetCandidate) -> Vec<PathBuf> {
    // A manifest that cannot be read names no script; the conventional
    // directories are still looked at.
    let manifest = (candidate.language == TargetLanguage::JavaScript)
        .then(|| read_manifest_text(&project.join(hf_harness::js_jazzer::MANIFEST_FILE)).ok())
        .flatten();
    seed_directories(
        project,
        &candidate.relative_file().replace('\\', "/"),
        &candidate.symbol,
        manifest.as_deref(),
    )
}

impl ServiceContainer {
    /// Copy the seed corpus the project ships for `target` into the target's
    /// corpus. Content the corpus already holds is not copied again, so the
    /// call can be repeated. A project that ships none is left alone: no
    /// corpus directory is created and nothing is recorded.
    ///
    /// A seed directory that cannot be read is named in the result and the
    /// others are still used.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when the target cannot be resolved, the
    /// corpus operation is denied, or the target's corpus cannot be read,
    /// written or recorded.
    pub async fn import_project_seeds(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<ProjectSeedImport, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();
        let candidate = self
            .resolve_target_candidate_any_language(project, target)
            .await?
            .ok_or_else(|| ClassifiedError::Validation(format!("target '{target}' not found")))?;
        let directories = candidate_seed_directories(project, &candidate);
        let mut report = ProjectSeedImport::default();
        if directories.is_empty() {
            return Ok(report);
        }
        self.authorize_recorded(Action::CorpusOp, "import_project_seeds", Some(project))
            .await?;
        prepare_configured_workspace_root()?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let corpus_dir = workspace_dir(project, target).join("corpus");
        // A corpus that cannot be listed fails here, so an error below is
        // about the directory being read.
        hf_corpus::list(&corpus_dir)?;
        let caps = hf_corpus::PROJECT_SEED_CAPS;
        let mut copied = std::collections::HashSet::new();
        for directory in directories {
            let name = directory.to_string_lossy().replace('\\', "/");
            let remaining = hf_corpus::SeedCaps {
                max_files: caps.max_files.saturating_sub(report.added),
                max_total_bytes: caps.max_total_bytes.saturating_sub(report.added_bytes),
                ..caps
            };
            match hf_corpus::import_seeds(&corpus_dir, &project.join(&directory), remaining) {
                Ok(outcome) => {
                    report.directories.push(name);
                    report.added += outcome.added;
                    report.added_bytes += outcome.added_bytes;
                    report.duplicates += outcome.duplicates;
                    report.skipped += outcome.skipped;
                    report.oversized += outcome.oversized;
                    report.left_out += outcome.left_out;
                    copied.extend(
                        outcome
                            .corpus
                            .entries
                            .into_iter()
                            .filter(|entry| entry.source == hf_core::corpus::CorpusSource::Seed)
                            .map(|entry| entry.path),
                    );
                }
                Err(error) => report.unreadable.push(format!("'{name}': {error}")),
            }
        }
        if report.added > 0 {
            // A listing cannot know provenance: the entries copied above are
            // marked as the seeds they are before the inventory is recorded.
            let mut corpus = hf_corpus::list(&corpus_dir)?;
            for entry in &mut corpus.entries {
                if copied.contains(&entry.path) {
                    entry.source = hf_core::corpus::CorpusSource::Seed;
                }
            }
            corpus.target_id = candidate.id;
            self.persist_corpus(candidate.id, &corpus).await?;
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `fuzz` script of Jazzer.js's `examples/bug-detectors/path-traversal`.
    const PATH_TRAVERSAL_MANIFEST: &str = r#"{
        "name": "path-traversal-example",
        "main": "fuzz.js",
        "dependencies": { "jszip": "3.7.1" },
        "scripts": {
            "fuzz": "jazzer fuzz -i fuzz.js -i jszip -x Error corpus -- -runs=10000000 -max_len=600",
            "dryRun": "jazzer fuzz --sync -x Error -- -runs=100000"
        }
    }"#;

    fn manifest(script: &str) -> String {
        serde_json::json!({ "scripts": { "fuzz": script } }).to_string()
    }

    fn directory(root: &Path, relative: &str) {
        std::fs::create_dir_all(root.join(relative)).unwrap();
    }

    fn found(project: &Path, file: &str, symbol: &str, manifest: Option<&str>) -> Vec<String> {
        seed_directories(project, file, symbol, manifest)
            .iter()
            .map(|path| path.to_string_lossy().replace('\\', "/"))
            .collect()
    }

    #[test]
    fn the_fuzz_script_names_the_corpus_of_the_module_it_fuzzes() {
        assert_eq!(
            script_seed_directories(PATH_TRAVERSAL_MANIFEST, "fuzz.js"),
            ["corpus"]
        );
        // The script fuzzes another module: its corpus is not this target's.
        assert!(script_seed_directories(PATH_TRAVERSAL_MANIFEST, "lib/parse.js").is_empty());
        for (script, expected) in [
            // A flag takes no value; every other option takes one.
            ("jazzer ./fuzz.js --sync seeds", vec!["seeds"]),
            ("npx jazzer fuzz -v -i lib a b", vec!["a", "b"]),
            ("jazzer fuzz --timeout=100 a", vec!["a"]),
            ("jazzer fuzz --timeout 100 a", vec!["a"]),
            ("jazzer fuzz -- corpus", vec![]),
            ("jazzer fuzz", vec![]),
            ("jazzer", vec![]),
            ("jest --fuzz corpus", vec![]),
        ] {
            assert_eq!(
                script_seed_directories(&manifest(script), "fuzz.js"),
                expected,
                "{script}"
            );
        }
        assert!(script_seed_directories("not json", "fuzz.js").is_empty());
        assert!(script_seed_directories("{}", "fuzz.js").is_empty());
    }

    #[test]
    fn seed_directories_are_the_scripts_then_the_conventional_ones() {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        assert!(found(root, "fuzz.js", "fuzz", Some(PATH_TRAVERSAL_MANIFEST)).is_empty());

        directory(root, "corpus");
        assert_eq!(
            found(root, "fuzz.js", "fuzz", Some(PATH_TRAVERSAL_MANIFEST)),
            ["corpus"],
            "named by the script and by convention: once"
        );
        assert_eq!(found(root, "src/parse.c", "parse", None), ["corpus"]);

        directory(root, "inputs/zips");
        directory(root, "seeds");
        directory(root, "src/seed_corpus");
        assert_eq!(
            found(
                root,
                "src/fuzz.js",
                "fuzz",
                Some(&manifest("jazzer src/fuzz inputs/zips missing"))
            ),
            ["inputs/zips", "corpus", "seeds", "src/seed_corpus"]
        );

        // A directory named after the function is that function's corpus;
        // the shared directory beside it then belongs to the others.
        directory(root, "corpus/parse");
        assert_eq!(
            found(root, "src/parse.c", "parse", None),
            ["corpus/parse", "seeds", "src/seed_corpus"]
        );
        assert_eq!(
            found(root, "src/lex.c", "lex", None),
            ["corpus", "seeds", "src/seed_corpus"]
        );
    }

    #[test]
    fn a_seed_directory_outside_the_project_is_never_returned() {
        let outer = tempfile::tempdir().unwrap();
        let root = outer.path().join("project");
        directory(&root, "src");
        directory(outer.path(), "elsewhere");
        for script in [
            "jazzer fuzz ../elsewhere",
            "jazzer fuzz /etc",
            "jazzer fuzz src/../../elsewhere",
        ] {
            assert!(
                found(&root, "fuzz.js", "fuzz", Some(&manifest(script))).is_empty(),
                "{script}"
            );
        }
        // A function name is one path component or it names no directory.
        directory(&root, "corpus");
        assert_eq!(found(&root, "a.c", "../elsewhere", None), ["corpus"]);
        assert_eq!(found(&root, "a.c", "ns/parse", None), ["corpus"]);

        #[cfg(unix)]
        {
            let linked = outer.path().join("linked");
            directory(&linked, "src");
            std::os::unix::fs::symlink(outer.path().join("elsewhere"), linked.join("corpus"))
                .unwrap();
            directory(outer.path(), "elsewhere/seeds");
            std::os::unix::fs::symlink(outer.path().join("elsewhere"), linked.join("src/lib"))
                .unwrap();
            // The directory is a symlink, or a symlink is on the way to it.
            assert!(found(&linked, "src/a.c", "parse", None).is_empty());
            assert!(found(&linked, "src/lib/a.c", "parse", None).is_empty());
        }
    }

    #[test]
    fn at_most_eight_directories_are_read() {
        let project = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..12).map(|index| format!("d{index:02}")).collect();
        for name in &names {
            directory(project.path(), name);
        }
        let script = format!("jazzer fuzz {}", names.join(" "));
        let directories = found(project.path(), "fuzz.js", "fuzz", Some(&manifest(&script)));
        assert_eq!(directories.len(), MAX_SEED_DIRECTORIES);
        assert_eq!(directories[0], "d00");
    }

    #[test]
    fn the_summary_names_what_was_copied_and_what_was_left_out() {
        assert_eq!(ProjectSeedImport::default().summary(), None);
        let report = ProjectSeedImport {
            directories: vec!["corpus".to_owned()],
            added: 1,
            added_bytes: 470,
            ..ProjectSeedImport::default()
        };
        assert_eq!(
            report.summary().as_deref(),
            Some("copied 1 seed(s) (470 bytes) the project ships in 'corpus' into the corpus")
        );
        let partial = ProjectSeedImport {
            duplicates: 2,
            oversized: 1,
            left_out: 4,
            unreadable: vec!["'seeds': read directory: denied".to_owned()],
            ..report
        };
        assert_eq!(
            partial.summary().as_deref(),
            Some(
                "copied 1 seed(s) (470 bytes) the project ships in 'corpus' into the corpus; \
                 left out: 2 already held, 1 larger than the per-seed cap, 4 past the seed count \
                 or size cap; not read: 'seeds': read directory: denied"
            )
        );
    }
}
