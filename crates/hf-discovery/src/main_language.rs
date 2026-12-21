//! Which language a project is mainly written in.

use std::path::Path;

use hf_core::target::TargetLanguage;

use crate::scanner::{is_vendored, project_walker};

/// Files looked at before the answer is taken as it stands. The walk follows
/// the ignore and vendor rules of target discovery and reads file names only.
const MAX_FILES: usize = 20_000;

/// The languages discovery scans, in the order that decides a tie.
const LANGUAGES: [TargetLanguage; 7] = [
    TargetLanguage::C,
    TargetLanguage::Cpp,
    TargetLanguage::Rust,
    TargetLanguage::Go,
    TargetLanguage::Python,
    TargetLanguage::Java,
    TargetLanguage::JavaScript,
];

/// The language with the most source files below `root`, or `None` when no
/// file belongs to a scanned language.
#[must_use]
pub fn main_language(root: &Path) -> Option<TargetLanguage> {
    let mut counts = [0usize; LANGUAGES.len()];
    let files = project_walker(root)
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_some_and(|kind| kind.is_file()))
        .filter(|entry| !is_vendored(entry.path().strip_prefix(root).unwrap_or(entry.path())))
        .take(MAX_FILES);
    for file in files {
        let Some(extension) = file.path().extension().and_then(|ext| ext.to_str()) else {
            continue;
        };
        // A `.h` file belongs to C and C++ alike, so it decides nothing.
        if extension == "h" {
            continue;
        }
        for (language, count) in LANGUAGES.iter().zip(&mut counts) {
            if language.extensions().contains(&extension) {
                *count += 1;
            }
        }
    }
    let most = *counts.iter().max()?;
    (most > 0).then(|| {
        LANGUAGES
            .into_iter()
            .zip(counts)
            .find_map(|(language, count)| (count == most).then_some(language))
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(files: &[&str]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for file in files {
            let path = dir.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "").unwrap();
        }
        dir
    }

    #[test]
    fn the_language_with_the_most_files_wins() {
        let go = project(&["go.mod", "a.go", "b.go", "helper.c"]);
        assert_eq!(main_language(go.path()), Some(TargetLanguage::Go));
        let cpp = project(&["a.cc", "b.cc", "c.c", "x.h", "y.h", "z.h"]);
        assert_eq!(main_language(cpp.path()), Some(TargetLanguage::Cpp));
    }

    #[test]
    fn a_tie_takes_the_first_language_and_no_source_takes_none() {
        let tie = project(&["a.c", "a.py"]);
        assert_eq!(main_language(tie.path()), Some(TargetLanguage::C));
        assert_eq!(main_language(project(&["README.md"]).path()), None);
    }
}
