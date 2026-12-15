//! Jazzer.js engine adapter (coverage-guided Node.js fuzzing).
//!
//! A Jazzer.js harness artifact is one executable file that is both a shell
//! script and an ES module: its second line is a comment to JavaScript and
//! a command to the shell. Jazzer.js decides how to load a fuzz target from
//! its file name, so the artifact writes its module text to a scratch path
//! ending in `.mjs` and starts the image's launcher on that copy, telling
//! the copy where the artifact lives. Jazzer.js hands the rest of its argv
//! to the libFuzzer it embeds, so the command line is libFuzzer's.
//!
//! The copy is an ES module because that is what lets it `import()` the
//! selected module: Jazzer.js instruments an ES module only when it is
//! imported, and a `CommonJS` module is instrumented either way.
//! See `docs/design/javascript-jazzerjs-fuzzing-design.md`.

use hf_core::engine::FuzzRunConfig;
use hf_core::error::ClassifiedError;

/// The image's launcher: the pinned Node.js on the pinned Jazzer.js command
/// line.
pub const LAUNCHER: &str = "jazzer-js";

/// The image's pinned Node.js. The syntax-only build names it directly.
pub const NODE: &str = "/opt/node/bin/node";

/// The pinned Jazzer.js package inside the image. A harness loads the data
/// provider from this absolute path, because module resolution from the
/// workspace would otherwise find a copy the project carries.
pub const API_MODULE: &str = "/opt/jazzerjs/node_modules/@jazzer.js/core";

/// The name a module loads the Jazzer.js API by.
pub const API_PACKAGE: &str = "@jazzer.js/core";

/// The file [`API_PACKAGE`] resolves to inside the image.
pub const API_ENTRY: &str = "/opt/jazzerjs/node_modules/@jazzer.js/core/dist/core.js";

/// Where the artifact writes its module text before Jazzer.js loads it.
pub const HARNESS_COPY: &str = "/tmp/oxfuzz-harness.mjs";

/// How many lines start the artifact before its module text: the
/// interpreter line and the launcher line. The copy leaves them out, because
/// Jazzer.js's ES module instrumentation does not accept an interpreter line.
const LAUNCHER_LINE_COUNT: u32 = 2;

/// The environment variable that tells the copy which directory the
/// artifact is in: the workspace for a build or a smoke, the run's input
/// directory for a campaign and its replays.
pub const HARNESS_DIR_ENV: &str = "OXFUZZ_HARNESS_DIR";

/// Jazzer.js's own per-input timeout in milliseconds when the run sets none.
/// It replaces libFuzzer's `-timeout`, so the launcher always states it.
const DEFAULT_TIMEOUT_MS: u32 = 5000;

/// The directory beside a run's harness that holds the run's retained
/// project sources. The harness loads the selected module from it when it
/// exists, and the launcher names the code to instrument below it.
pub const RETAINED_SOURCES_DIR: &str = "source-context";

/// Where a Node.js project carries the packages its modules load.
pub const DEPENDENCIES_DIR: &str = "node_modules";

/// The longest package name the npm registry accepts, in bytes.
const MAX_PACKAGE_NAME_BYTES: usize = 214;

/// The name of a package a project carries below [`DEPENDENCIES_DIR`]:
/// `name` or `@scope/name`. Each part starts with an ASCII letter or digit and
/// holds only ASCII letters, digits, `.`, `_` and `-`.
///
/// The name is written into the launcher line between double quotes and into
/// the harness's directive line as one field, so nothing a shell expands, no
/// separator of either line, and no path component that climbs out of the
/// package directory is accepted. A package whose name is outside this set
/// (npm once allowed `~` and `'`) is not instrumented.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageName(String);

impl PackageName {
    /// The package name `text` spells, when it is one.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let part = |part: &str| {
            part != DEPENDENCIES_DIR
                && part.starts_with(|first: char| first.is_ascii_alphanumeric())
                && part.chars().all(|character| {
                    character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
                })
        };
        let plain = match text.strip_prefix('@') {
            Some(scoped) => scoped
                .split_once('/')
                .is_some_and(|(scope, name)| part(scope) && part(name)),
            None => part(text),
        };
        (plain && text.len() <= MAX_PACKAGE_NAME_BYTES).then(|| Self(text.to_owned()))
    }

    /// The name as the manifest spells it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The two lines that start a harness artifact. To the shell the second
/// line runs `:` and then the launcher; to JavaScript it is a string
/// statement followed by a comment.
///
/// Jazzer.js is not put in its synchronous mode: the harness returns what
/// the selected function returns, so a function that answers with a promise
/// is awaited and its rejection is a finding, whether or not the function
/// is declared `async`. A function that returns a plain value costs one
/// turn of the event loop per input.
///
/// libFuzzer's `-timeout=<seconds>` is read from the argv and restated as
/// Jazzer.js's `--timeout <milliseconds>`, which would otherwise override
/// it with its default.
///
/// `packages` are the packages to instrument besides the project's own code.
/// Jazzer.js instruments a file whose path contains one of its includes and
/// none of its excludes, and by default includes everything and excludes
/// [`DEPENDENCIES_DIR`]. Giving any include clears that exclude, and no pair
/// of substrings says "everything outside the package directory, and these
/// packages", so with packages the launcher names each part: the harness
/// copy, every entry directly below the source root other than the package
/// directory, and the directory of each package. Without packages the
/// defaults already cover the project and the line states no filter.
#[must_use]
pub fn launcher_lines(packages: &[PackageName]) -> String {
    let timeout = format!(
        "t={DEFAULT_TIMEOUT_MS}; for a in \"$@\"; do case \"$a\" in \
         -timeout=*) t=$((${{a#-timeout=}} * 1000));; esac; done; \
         d=\"$(cd \"$(dirname \"$0\")\" && pwd)\""
    );
    let copy = format!(
        "tail -n +{first} \"$0\" > {HARNESS_COPY} \
         && {HARNESS_DIR_ENV}=\"$d\" exec {LAUNCHER} {HARNESS_COPY} --timeout \"$t\"",
        first = LAUNCHER_LINE_COUNT + 1,
    );
    if packages.is_empty() {
        return format!("#!/bin/sh\n':' //; {timeout} && {copy} -- \"$@\"\n");
    }
    let named = packages.iter().fold(String::new(), |mut named, package| {
        named.push_str(" -i \"$r/");
        named.push_str(DEPENDENCIES_DIR);
        named.push('/');
        named.push_str(package.as_str());
        named.push_str("/\"");
        named
    });
    format!(
        "#!/bin/sh\n\
         ':' //; {timeout} \
         && r=\"$d/{RETAINED_SOURCES_DIR}\" && {{ [ -d \"$r\" ] || r=\"$d\"; }} \
         && r=\"$(cd \"$r\" && pwd -P)\" \
         && set -- -- \"$@\" \
         && for f in \"$r\"/*; do case \"$f\" in */{DEPENDENCIES_DIR}) ;; \
         *) if [ -d \"$f\" ]; then f=\"$f/\"; fi; set -- -i \"$f\" \"$@\";; esac; done \
         && set -- -i {HARNESS_COPY}{named} \"$@\" \
         && {copy} \"$@\"\n"
    )
}

/// Construct the Jazzer.js argument list for a fuzz run. The run is one
/// Node.js process whatever the CPU allocation.
///
/// # Errors
/// Returns [`ClassifiedError::Validation`] when `extra_args` asks for fork or
/// job mode.
pub fn build_run_args(
    cfg: &FuzzRunConfig,
    artifact: &str,
    corpus: &str,
    out: &str,
) -> Result<Vec<String>, ClassifiedError> {
    crate::libfuzzer::build_single_process_args(LAUNCHER, cfg, artifact, corpus, out)
}

/// Whether the launcher stopped before or outside fuzzing: any exit other
/// than a clean finish (0), a finding (77), or a per-input timeout (70). A
/// module that fails to load exits 1 and is a failed run, never a finding.
#[must_use]
pub const fn exited_outside_fuzzing(exit_code: i32) -> bool {
    !matches!(exit_code, 0 | 70 | 77)
}

/// The Jazzer.js engine adapter. See [`build_run_args`] and the
/// [`EngineAdapter`](crate::registry::EngineAdapter) impl in `registry`.
pub struct JazzerJs;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_launcher_line_is_a_shell_command_and_a_javascript_comment() {
        let lines = launcher_lines(&[]);
        let mut split = lines.lines();
        assert_eq!(split.next(), Some("#!/bin/sh"));
        let command = split.next().unwrap();
        assert_eq!(split.next(), None, "exactly two lines");
        // JavaScript reads a string statement and then a comment.
        assert!(command.starts_with("':' //; "));
        assert_eq!(
            command,
            "':' //; t=5000; for a in \"$@\"; do case \"$a\" in \
             -timeout=*) t=$((${a#-timeout=} * 1000));; esac; done; \
             d=\"$(cd \"$(dirname \"$0\")\" && pwd)\" \
             && tail -n +3 \"$0\" > /tmp/oxfuzz-harness.mjs \
             && OXFUZZ_HARNESS_DIR=\"$d\" exec jazzer-js /tmp/oxfuzz-harness.mjs \
             --timeout \"$t\" -- \"$@\""
        );
        // A promise the function returns is awaited: no synchronous mode.
        assert!(!command.contains("--sync"));
        // Without packages Jazzer.js keeps its own filters.
        assert!(!command.contains(" -i "));
    }

    fn packages(names: &[&str]) -> Vec<PackageName> {
        names
            .iter()
            .map(|name| PackageName::parse(name).unwrap())
            .collect()
    }

    #[test]
    fn a_package_name_is_one_or_two_plain_parts() {
        for name in [
            "jszip",
            "js-yaml",
            "lodash.merge",
            "JSONStream",
            "@scope/pkg_1",
            "7zip",
        ] {
            assert_eq!(PackageName::parse(name).unwrap().as_str(), name, "{name}");
        }
        let long = "a".repeat(215);
        for name in [
            "",
            ".",
            "..",
            ".hidden",
            "_private",
            "-flag",
            "a/b",
            "@scope",
            "@scope/",
            "@/pkg",
            "@scope/a/b",
            "@scope/.pkg",
            "node_modules",
            "@scope/node_modules",
            "has space",
            "quote\"",
            "dollar$HOME",
            "tick`id`",
            "semi;rm",
            "back\\slash",
            "star*",
            "caf\u{e9}",
            "new\nline",
            long.as_str(),
        ] {
            assert!(PackageName::parse(name).is_none(), "{name:?}");
        }
    }

    #[test]
    fn the_launcher_instruments_the_project_and_the_packages_it_names() {
        let lines = launcher_lines(&packages(&["jszip", "@scope/pkg"]));
        let mut split = lines.lines();
        assert_eq!(split.next(), Some("#!/bin/sh"));
        let command = split.next().unwrap();
        assert_eq!(split.next(), None, "exactly two lines");
        assert!(command.starts_with("':' //; "));
        assert_eq!(
            command,
            "':' //; t=5000; for a in \"$@\"; do case \"$a\" in \
             -timeout=*) t=$((${a#-timeout=} * 1000));; esac; done; \
             d=\"$(cd \"$(dirname \"$0\")\" && pwd)\" \
             && r=\"$d/source-context\" && { [ -d \"$r\" ] || r=\"$d\"; } \
             && r=\"$(cd \"$r\" && pwd -P)\" \
             && set -- -- \"$@\" \
             && for f in \"$r\"/*; do case \"$f\" in */node_modules) ;; \
             *) if [ -d \"$f\" ]; then f=\"$f/\"; fi; set -- -i \"$f\" \"$@\";; esac; done \
             && set -- -i /tmp/oxfuzz-harness.mjs \
             -i \"$r/node_modules/jszip/\" -i \"$r/node_modules/@scope/pkg/\" \"$@\" \
             && tail -n +3 \"$0\" > /tmp/oxfuzz-harness.mjs \
             && OXFUZZ_HARNESS_DIR=\"$d\" exec jazzer-js /tmp/oxfuzz-harness.mjs \
             --timeout \"$t\" \"$@\""
        );
        // An include alone clears Jazzer.js's default exclude of node_modules;
        // an exclude would take the named packages out again.
        assert!(!command.contains(" -e "));
        assert!(!command.contains("--excludes"));
    }

    #[test]
    fn only_a_clean_finish_a_finding_or_a_timeout_is_fuzzing() {
        for code in [0, 70, 77] {
            assert!(!exited_outside_fuzzing(code), "{code}");
        }
        for code in [1, 2, 126, 127, 137] {
            assert!(exited_outside_fuzzing(code), "{code}");
        }
    }
}
