//! Staged project translation units and how each one enters a harness link.
//!
//! A harness build links every staged C/C++ unit so multi-file targets
//! resolve. Each unit's [`UnitRole`] (from `hf_core::c_unit`, shared with
//! discovery) decides how: an entry program is compiled alone with `main`
//! renamed and its object goes into one static archive, so every other symbol
//! it defines stays available while a program the harness does not need is
//! never linked; a fuzz entry (a harness the project already ships) is left
//! out.
//!
//! The archive matters for a project that ships several programs. bzip2 has
//! `bzip2.c`, `bzip2recover.c` and `unzcrash.c`, each with its own `progName`:
//! linked as plain objects they collide, and no harness repair can fix that.
//! The linker takes an archive member only to resolve a symbol something
//! already needs.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

pub use hf_core::c_unit::{classify_unit, UnitRole};

/// Workspace directories, directly under the staged project root, that never
/// hold project source.
///
/// `corpus` and `out` hold attacker-controlled bytes, which may carry a source
/// file's name; compiling one would build the fuzzer's own input. `fuzz` is the
/// generated cargo-fuzz scaffold. `runs` holds retained per-run evidence
/// including `input/source-context` copies of the project sources; compiling
/// those alongside the staged sources duplicates every target symbol after the
/// first campaign.
const NON_SOURCE_DIRS: [&str; 4] = ["corpus", "out", "fuzz", "runs"];

/// Whether `name` inside `directory` is one of the workspace's own
/// directories, which sit directly under the staged project `root`. A project
/// directory of the same name deeper in the tree (`src/out`, `lib/fuzz`) is
/// project source.
fn is_workspace_directory(root: &Path, directory: &Path, name: &std::ffi::OsStr) -> bool {
    directory == root
        && NON_SOURCE_DIRS
            .iter()
            .any(|skipped| std::ffi::OsStr::new(skipped) == name)
}

/// Workspace file listing the translation units the project's own build
/// compiles, one workspace-relative path per line. When present, only those
/// units are linked.
///
/// A source tree holds more than its build does: libxml2 ships `os400/`,
/// `win32/`, examples and test programs that its build never compiles on this
/// platform and that do not compile here. The compile database is the
/// project's statement of which units make up the library.
pub const LINK_UNITS_FILE: &str = "harness.units";

/// Record, or with `None` clear, the units [`ProjectLinkInputs::collect`]
/// links for `workspace`.
///
/// # Errors
/// Returns the I/O error of the write or removal.
///
/// The workspace is writable by every sandbox build, so the list replaces
/// what holds its name: it is written to a new file beside it and renamed
/// over it. Written in place, a link a build left there was followed and the
/// file it named, anywhere on the host, was overwritten.
pub fn write_link_units(workspace: &Path, units: Option<&[String]>) -> std::io::Result<()> {
    use std::io::Write as _;

    let path = workspace.join(LINK_UNITS_FILE);
    match units {
        Some(units) => {
            let temporary =
                workspace.join(format!(".{LINK_UNITS_FILE}.{}.tmp", uuid::Uuid::new_v4()));
            // `create_new` refuses a name that exists, a link included.
            let written = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .and_then(|mut file| file.write_all(units.join("\n").as_bytes()))
                .and_then(|()| std::fs::rename(&temporary, &path));
            if written.is_err() {
                // The new file is disposable once the write or rename failed;
                // the error returned is that failure's.
                let _cleanup_failed = std::fs::remove_file(&temporary);
            }
            written
        }
        None => match std::fs::remove_file(path) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    }
}

/// The recorded unit list of `workspace`, when one is present and names at
/// least one unit that exists there. A list naming nothing present describes
/// some other tree and is ignored.
fn recorded_link_units(
    workspace: &Path,
    found: &[String],
) -> Option<std::collections::HashSet<String>> {
    let text = std::fs::read_to_string(workspace.join(LINK_UNITS_FILE)).ok()?;
    let units: std::collections::HashSet<String> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect();
    found
        .iter()
        .any(|path| units.contains(path))
        .then_some(units)
}

/// Cap on translation units handed to one compile. A project past this is not
/// something a single-command harness build links.
const MAX_EXTRA_SOURCES: usize = 5_000;

/// Units larger than this are linked as library code without being read.
const MAX_CLASSIFIED_BYTES: u64 = 16 * 1024 * 1024;

/// The staged project units one harness build links, by role. Paths are
/// workspace-relative with `/` separators, sorted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProjectLinkInputs {
    library: Vec<String>,
    entry_programs: Vec<String>,
    fuzz_entries: Vec<String>,
    /// System libraries the linked code's includes call for, in
    /// [`SYSTEM_LIBRARIES`] order.
    system_libraries: Vec<&'static str>,
}

/// System headers whose library the project's own build links, mapped to the
/// libraries the pinned sandbox image ships for them. `configure` and `CMake`
/// enable optional codecs when they find these (`LibTIFF` compiles its ZIP and
/// LZMA codecs against zlib and liblzma), but a compile database records no
/// link line, so without them the harness link fails on undefined symbols.
/// A header whose library the image lacks (libjpeg, libpng) is absent on
/// purpose: naming it would fail the link with "cannot find -l...".
const SYSTEM_LIBRARIES: [(&str, &[&str]); 13] = [
    ("zlib.h", &["z"]),
    ("lzma.h", &["lzma"]),
    ("zstd.h", &["zstd"]),
    ("openssl/", &["ssl", "crypto"]),
    ("libxml/", &["xml2"]),
    ("expat.h", &["expat"]),
    ("pcre2.h", &["pcre2-8"]),
    ("ffi.h", &["ffi"]),
    ("glib.h", &["glib-2.0"]),
    ("pixman.h", &["pixman-1"]),
    ("math.h", &["m"]),
    ("pthread.h", &["pthread"]),
    ("dlfcn.h", &["dl"]),
];

/// Cap on header files read for system includes.
const MAX_SCANNED_HEADERS: usize = 5_000;

/// The headers a source text includes with `#include <...>` or `"..."`.
fn included_headers(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter_map(|line| {
        let rest = line.trim_start().strip_prefix('#')?.trim_start();
        let rest = rest.strip_prefix("include")?.trim_start();
        let (open, close) = match rest.chars().next()? {
            '<' => ('<', '>'),
            '"' => ('"', '"'),
            _ => return None,
        };
        let inner = rest.strip_prefix(open)?;
        inner.split(close).next()
    })
}

/// The system libraries called for by the includes of `files`.
fn system_libraries_for(files: &[PathBuf]) -> Vec<&'static str> {
    let mut wanted = [false; SYSTEM_LIBRARIES.len()];
    for file in files {
        let readable = std::fs::metadata(file).is_ok_and(|meta| meta.len() <= MAX_CLASSIFIED_BYTES);
        if !readable {
            continue;
        }
        let Ok(bytes) = std::fs::read(file) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        for header in included_headers(&text) {
            for (index, (prefix, _)) in SYSTEM_LIBRARIES.iter().enumerate() {
                let matches = if prefix.ends_with('/') {
                    header.starts_with(prefix)
                } else {
                    header == *prefix
                };
                wanted[index] |= matches;
            }
        }
    }
    let mut libraries = Vec::new();
    for (index, (_, names)) in SYSTEM_LIBRARIES.iter().enumerate() {
        if wanted[index] {
            for name in *names {
                if !libraries.contains(name) {
                    libraries.push(*name);
                }
            }
        }
    }
    libraries
}

/// Every header file under `directory`, bounded and without following links.
/// Every project header under `workspace`, workspace-relative and sorted, as
/// the harness build's include directories see them.
#[must_use]
pub fn project_headers(workspace: &Path) -> Vec<String> {
    let mut found = Vec::new();
    collect_headers(workspace, workspace, &mut found);
    let mut relative: Vec<String> = found
        .iter()
        .filter_map(|path| path.strip_prefix(workspace).ok())
        .map(|path| path.to_string_lossy().replace('\\', "/"))
        .collect();
    relative.sort();
    relative
}

fn collect_headers(root: &Path, directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        if found.len() >= MAX_SCANNED_HEADERS {
            return;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if kind.is_dir() {
            if !is_workspace_directory(root, directory, &entry.file_name()) {
                collect_headers(root, &path, found);
            }
        } else if kind.is_file()
            && path
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| matches!(extension, "h" | "hh" | "hpp" | "hxx"))
        {
            found.push(path);
        }
    }
}

impl ProjectLinkInputs {
    /// Walk `workspace` for C/C++ translation units, leaving out
    /// `excluded_names` (bare file names such as the harness source).
    ///
    /// Recursive because project staging preserves the directory layout;
    /// symlinks are not followed, and the walk is bounded and sorted so one
    /// project always produces one command.
    #[must_use]
    pub fn collect(workspace: &Path, excluded_names: &[&str]) -> Self {
        let mut relative = Vec::new();
        collect_source_files(workspace, workspace, excluded_names, &mut relative);
        if let Some(units) = recorded_link_units(workspace, &relative) {
            relative.retain(|path| units.contains(path));
        }
        relative.sort();
        relative.truncate(MAX_EXTRA_SOURCES);
        let mut inputs = Self::default();
        for path in relative {
            match classify_file(&workspace.join(&path)) {
                UnitRole::Library => inputs.library.push(path),
                UnitRole::EntryProgram => inputs.entry_programs.push(path),
                UnitRole::FuzzEntry => inputs.fuzz_entries.push(path),
            }
        }
        // A shipped harness is not linked as a unit, but when it is the harness
        // being built its own includes call for the same libraries. A library
        // the link does not use is dropped by `--as-needed`.
        let has_source = !inputs.library.is_empty()
            || !inputs.entry_programs.is_empty()
            || !inputs.fuzz_entries.is_empty();
        if has_source {
            let mut scanned: Vec<PathBuf> = inputs
                .library
                .iter()
                .chain(&inputs.entry_programs)
                .chain(&inputs.fuzz_entries)
                .map(|path| workspace.join(path))
                .collect();
            collect_headers(workspace, workspace, &mut scanned);
            inputs.system_libraries = system_libraries_for(&scanned);
            // A C++ unit linked by the C driver (a C harness) needs the C++
            // standard library named; the C++ driver adds it on its own, and
            // `--as-needed` drops the duplicate.
            let has_cpp_unit = inputs
                .library
                .iter()
                .chain(&inputs.entry_programs)
                .any(|path| is_cpp_source(path));
            if has_cpp_unit {
                inputs.system_libraries.push("stdc++");
            }
        }
        inputs
    }

    /// Units that are fuzz harnesses shipped by the project, left out of the
    /// link.
    #[must_use]
    pub fn fuzz_entries(&self) -> &[String] {
        &self.fuzz_entries
    }

    /// The workspace-relative translation units the harness build compiles:
    /// the library units and the programs whose `main` it renames.
    pub fn linked_units(&self) -> impl Iterator<Item = &str> {
        self.library
            .iter()
            .chain(&self.entry_programs)
            .map(String::as_str)
    }

    /// Split a harness build's project `flags` by language, when its units
    /// mix C and C++ in a way one compile command cannot build: a `-std=`
    /// standard of one language is rejected for a source of the other, and
    /// the C++ driver compiles a `.c` input as C++.
    ///
    /// `None` when one command compiles every unit. Otherwise the flags of
    /// the harness's own command (and of units in its language) and those of
    /// the units in the other language, which
    /// [`precompile_script_with`](Self::precompile_script_with) compiles
    /// apart. The `-std=` standard goes to whichever side shares its
    /// language; every other flag goes to both.
    #[must_use]
    pub fn language_split(
        &self,
        flags: &[String],
        harness_cpp: bool,
    ) -> Option<(Vec<String>, Vec<String>)> {
        let standard = flags.iter().find(|flag| flag.starts_with("-std="));
        let foreign = self
            .linked_units()
            .any(|path| is_cpp_source(path) != harness_cpp);
        if !foreign || (standard.is_none() && !harness_cpp) {
            return None;
        }
        let standard_cpp = standard.is_some_and(|flag| flag.contains("++"));
        let side = |cpp: bool| -> Vec<String> {
            flags
                .iter()
                .filter(|flag| !flag.starts_with("-std=") || standard_cpp == cpp)
                .cloned()
                .collect()
        };
        Some((side(harness_cpp), side(!harness_cpp)))
    }

    /// Shell steps that compile each entry program alone, with `main` renamed,
    /// into `/tmp`. `compile_prefix` is the compiler with its arguments and
    /// flags, already quoted. Each step ends with `&& ` so the result is
    /// prepended to the link command; empty when there is no entry program.
    ///
    /// With `foreign = Some((prefix, harness_cpp))` also the units in the other
    /// language than the harness, each compiled alone with `prefix` (from the
    /// second half of [`language_split`](Self::language_split)) into `/tmp`.
    /// A C unit under the C++ driver is compiled as C. Pass the same
    /// `harness_cpp` to [`link_args_with`](Self::link_args_with).
    #[must_use]
    pub fn precompile_script_with(
        &self,
        compile_prefix: &str,
        foreign: Option<(&str, bool)>,
        container_ws: &str,
    ) -> String {
        let prefix_for = |path: &str| -> String {
            match foreign {
                Some((prefix, harness_cpp)) if is_cpp_source(path) != harness_cpp => {
                    if harness_cpp {
                        format!("{prefix} -x c")
                    } else {
                        prefix.to_owned()
                    }
                }
                _ => compile_prefix.to_owned(),
            }
        };
        let mut script = String::new();
        if let Some((_, harness_cpp)) = foreign {
            for (index, path) in self
                .library
                .iter()
                .filter(|path| is_cpp_source(path) != harness_cpp)
                .enumerate()
            {
                // Writing to a String cannot fail.
                let _ = write!(
                    script,
                    "{prefix} -c {container_ws}/{source} -o {object} && ",
                    prefix = prefix_for(path),
                    source = sh_quote(path),
                    object = unit_object(index),
                );
            }
        }
        for (index, path) in self.entry_programs.iter().enumerate() {
            // Writing to a String cannot fail.
            let _ = write!(
                script,
                "{prefix} -Dmain={symbol} -c {container_ws}/{source} -o {object} && ",
                prefix = prefix_for(path),
                symbol = renamed_main(index),
                source = sh_quote(path),
                object = entry_object(index),
            );
        }
        if !self.entry_programs.is_empty() {
            let objects = (0..self.entry_programs.len())
                .map(entry_object)
                .collect::<Vec<_>>()
                .join(" ");
            // Writing to a String cannot fail.
            let _ = write!(
                script,
                "rm -f {ENTRY_PROGRAM_ARCHIVE} && ar rcs {ENTRY_PROGRAM_ARCHIVE} {objects} && "
            );
        }
        script
    }

    /// Link arguments: the library units as container paths, then the archive
    /// of entry-program objects [`precompile_script_with`](Self::precompile_script_with)
    /// produces, last so it resolves what the units before it left undefined.
    /// Every path from the project is shell-quoted.
    ///
    /// The units `precompile_script_with` compiled apart for a harness of
    /// `foreign_from` (`Some(harness_cpp)`) are linked as their objects, in
    /// place.
    #[must_use]
    pub fn link_args_with(&self, container_ws: &str, foreign_from: Option<bool>) -> String {
        // System libraries come last, after every object that may need them,
        // and `--as-needed` drops any the link does not use (an include under
        // a disabled `#ifdef` still names one).
        let libraries = (!self.system_libraries.is_empty()).then(|| {
            std::iter::once("-Wl,--as-needed".to_owned())
                .chain(self.system_libraries.iter().map(|name| format!("-l{name}")))
                .collect::<Vec<_>>()
                .join(" ")
        });
        let mut foreign_index = 0usize;
        self.library
            .iter()
            .map(|path| match foreign_from {
                Some(harness_cpp) if is_cpp_source(path) != harness_cpp => {
                    foreign_index += 1;
                    unit_object(foreign_index - 1)
                }
                _ => format!("{container_ws}/{}", sh_quote(path)),
            })
            .chain((!self.entry_programs.is_empty()).then(|| ENTRY_PROGRAM_ARCHIVE.to_owned()))
            .chain(libraries)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// The static archive holding every entry program's object.
const ENTRY_PROGRAM_ARCHIVE: &str = "/tmp/oxfuzz_project_programs.a";

/// The symbol an entry program's `main` is renamed to.
fn renamed_main(index: usize) -> String {
    format!("oxfuzz_project_main_{index}")
}

/// Container path of the object of a library unit compiled apart.
fn unit_object(index: usize) -> String {
    format!("/tmp/oxfuzz_project_unit_{index}.o")
}

/// Whether a translation unit is C++ source, by its extension.
#[must_use]
pub fn is_cpp_source(path: &str) -> bool {
    Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension, "cc" | "cpp" | "cxx"))
}

/// Container path of an entry program's renamed object.
fn entry_object(index: usize) -> String {
    format!("/tmp/{}.o", renamed_main(index))
}

/// Read and classify one staged unit. An unreadable or oversized file is
/// linked as library code, as it was before classification existed.
fn classify_file(path: &Path) -> UnitRole {
    let readable = std::fs::metadata(path).is_ok_and(|meta| meta.len() <= MAX_CLASSIFIED_BYTES);
    if !readable {
        return UnitRole::Library;
    }
    // Swallowed: a read error leaves the unit as library code, which is the
    // pre-classification behavior; the compiler reports the file itself.
    std::fs::read(path).map_or(UnitRole::Library, |bytes| {
        classify_unit(&String::from_utf8_lossy(&bytes))
    })
}

/// Collect workspace-relative source paths beneath `directory`.
fn collect_source_files(
    root: &Path,
    directory: &Path,
    excluded_names: &[&str],
    found: &mut Vec<String>,
) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        if found.len() >= MAX_EXTRA_SOURCES {
            return;
        }
        let path = entry.path();
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_symlink() {
            continue;
        }
        if kind.is_dir() {
            if is_workspace_directory(root, directory, &entry.file_name()) {
                continue;
            }
            collect_source_files(root, &path, excluded_names, found);
            continue;
        }
        if !kind.is_file()
            || excluded_names
                .iter()
                .any(|&excluded| entry.file_name() == excluded)
        {
            continue;
        }
        let is_source = path
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| matches!(extension, "c" | "cc" | "cpp" | "cxx"));
        if !is_source {
            continue;
        }
        if let Ok(rel) = path.strip_prefix(root) {
            found.push(hf_core::runtime::posix_relative(rel));
        }
    }
}

/// Shell-quote each flag and join them with spaces, for interpolation into a
/// POSIX shell command (project flags come from an untrusted compile
/// database).
#[must_use]
pub fn shell_quoted(flags: &[String]) -> String {
    flags
        .iter()
        .map(|flag| sh_quote(flag))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Single-quote a string for safe interpolation into a POSIX shell command.
pub(crate) fn sh_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::write_link_units;
    use super::{project_headers, ProjectLinkInputs, MAX_EXTRA_SOURCES};

    #[test]
    fn a_shipped_harness_links_the_libraries_its_own_includes_call_for() {
        // compiler-rt's CompressedTest: one harness, no library unit, zlib.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("CompressedTest.cpp"),
            "#include <zlib.h>\nextern \"C\" int LLVMFuzzerTestOneInput(const unsigned char *d, \
             unsigned long n) { return 0; }\n",
        )
        .unwrap();
        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.cc"]);
        assert_eq!(inputs.linked_units().count(), 0);
        assert!(inputs.link_args_with("/work", None).contains("-lz"));
    }

    #[test]
    fn libraries_the_project_includes_are_linked_last_and_as_needed() {
        // LibTIFF 4.0.4: configure found zlib and liblzma, so tif_zip.c and
        // tif_lzma.c call them; the harness link failed on inflateInit_ and
        // lzma_code until the libraries were named.
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "libtiff/tif_zip.c",
            "#include \"tiffiop.h\"\n#include \"zlib.h\"\nint z;",
        );
        write(
            dir.path(),
            "libtiff/tif_lzma.c",
            "#include \"lzma.h\"\nint l;",
        );
        write(
            dir.path(),
            "libtiff/tiffiop.h",
            "#  include <math.h>\n#include <jpeglib.h>\n",
        );
        write(dir.path(), "tools/tiffinfo.c", "int main(void){return 0;}");

        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);
        let args = inputs.link_args_with("/work", None);

        assert!(
            args.ends_with("/tmp/oxfuzz_project_programs.a -Wl,--as-needed -lz -llzma -lm"),
            "{args}"
        );
        assert!(
            !args.contains("-ljpeg"),
            "the image ships no libjpeg: {args}"
        );
    }

    #[test]
    fn a_cpp_unit_in_a_c_link_brings_the_cpp_standard_library() {
        // LibTIFF 4.0.4 builds tif_stream.cxx (std::ostream) next to its C
        // units; a C harness linked by `clang` left std::ostream undefined.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "libtiff/tif_open.c", "int o;");
        write(
            dir.path(),
            "libtiff/tif_stream.cxx",
            "#include <ostream>\nint s;",
        );
        let args =
            ProjectLinkInputs::collect(dir.path(), &["harness.c"]).link_args_with("/work", None);
        assert!(args.ends_with("-Wl,--as-needed -lstdc++"), "{args}");

        let plain = tempfile::tempdir().unwrap();
        write(plain.path(), "a.c", "int a;");
        let args =
            ProjectLinkInputs::collect(plain.path(), &["harness.c"]).link_args_with("/work", None);
        assert!(!args.contains("stdc++"), "{args}");
    }

    #[test]
    fn a_link_with_no_project_units_names_no_system_library() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "harness.c", "#include <zlib.h>\nint h;");
        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);
        assert_eq!(inputs.link_args_with("/work", None), "");
    }

    #[test]
    fn workspace_directories_are_excluded_only_at_the_root() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "corpus/evil.c", "int c;");
        write(dir.path(), "runs/r1/input/source-context/a.c", "int r;");
        write(dir.path(), "out/o.c", "int o;");
        write(dir.path(), "src/out/emit.c", "int e;");
        write(dir.path(), "lib/fuzz/support.c", "int s;");
        write(dir.path(), "tools/runs/x.c", "int x;");
        write(dir.path(), "lib/fuzz/support.h", "");
        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);
        assert_eq!(
            inputs.link_args_with("/work", None),
            "/work/'lib/fuzz/support.c' /work/'src/out/emit.c' /work/'tools/runs/x.c'"
        );
        write(dir.path(), "corpus/x.h", "");
        assert_eq!(project_headers(dir.path()), ["lib/fuzz/support.h"]);
    }

    #[test]
    fn above_the_cap_the_retained_units_are_the_first_in_sorted_order() {
        let dir = tempfile::tempdir().unwrap();
        for index in 0..MAX_EXTRA_SOURCES + 20 {
            write(dir.path(), &format!("u{index:05}.c"), "int u;");
        }
        let inputs = ProjectLinkInputs::collect(dir.path(), &[]);
        let units: Vec<&str> = inputs.linked_units().collect();
        assert_eq!(units.len(), MAX_EXTRA_SOURCES);
        assert_eq!(units.last().copied(), Some("u04999.c"));
    }

    fn write(dir: &std::path::Path, path: &str, content: &str) {
        let path = dir.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, content).unwrap();
    }

    #[test]
    fn entry_programs_are_precompiled_with_main_renamed() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "lib/parse.c",
            "int parse(const char *s){return s[0];}",
        );
        write(
            dir.path(),
            "tools/cli.c",
            "int main(int c, char **v){return parse(v[1]);}",
        );
        write(dir.path(), "tools/dump.c", "int main(void){return 0;}");

        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);

        assert_eq!(
            inputs.precompile_script_with("clang -fsanitize=fuzzer -I/work", None, "/work"),
            "clang -fsanitize=fuzzer -I/work -Dmain=oxfuzz_project_main_0 -c /work/'tools/cli.c' \
             -o /tmp/oxfuzz_project_main_0.o && \
             clang -fsanitize=fuzzer -I/work -Dmain=oxfuzz_project_main_1 -c /work/'tools/dump.c' \
             -o /tmp/oxfuzz_project_main_1.o && \
             rm -f /tmp/oxfuzz_project_programs.a && \
             ar rcs /tmp/oxfuzz_project_programs.a /tmp/oxfuzz_project_main_0.o \
             /tmp/oxfuzz_project_main_1.o && "
        );
        // The programs are linked as one archive, after the library units, so
        // two programs defining the same global do not collide: only a member
        // the harness needs is pulled in.
        assert_eq!(
            inputs.link_args_with("/work", None),
            "/work/'lib/parse.c' /tmp/oxfuzz_project_programs.a"
        );
    }

    #[test]
    fn a_recorded_unit_list_limits_the_link_to_the_projects_own_build() {
        // libxml2: `os400/xmlcatlgcl.c` includes a header that exists only on
        // that platform. The project's build does not compile it; the harness
        // build did, and failed.
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "parser.c",
            "int parse(const char *s){return s[0];}",
        );
        write(dir.path(), "tree.c", "int tree(int x){return x;}");
        write(
            dir.path(),
            "os400/xmlcatlgcl.c",
            "#include <qshell.h>\nint q(void){return 0;}",
        );
        write(dir.path(), "example/demo.c", "int main(void){return 0;}");

        let all = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);
        assert!(
            all.link_args_with("/work", None).contains("os400"),
            "{all:?}"
        );

        write_link_units(
            dir.path(),
            Some(&["parser.c".to_owned(), "tree.c".to_owned()]),
        )
        .unwrap();
        let limited = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);
        assert_eq!(
            limited.link_args_with("/work", None),
            "/work/'parser.c' /work/'tree.c'"
        );
        assert_eq!(limited.precompile_script_with("clang", None, "/work"), "");

        // A list that names nothing in this tree is not this tree's list.
        write_link_units(dir.path(), Some(&["elsewhere/a.c".to_owned()])).unwrap();
        assert_eq!(ProjectLinkInputs::collect(dir.path(), &["harness.c"]), all);

        write_link_units(dir.path(), None).unwrap();
        assert_eq!(ProjectLinkInputs::collect(dir.path(), &["harness.c"]), all);
        write_link_units(dir.path(), None).unwrap();
    }

    /// The list is written into a workspace every sandbox build can write.
    /// A link a build left at its name is replaced, not written through.
    #[cfg(unix)]
    #[test]
    fn the_unit_list_is_not_written_through_a_link_a_build_left() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let names = outside.path().join("a-file-of-the-user");
        std::fs::write(&names, "kept").unwrap();
        let list = dir.path().join(super::LINK_UNITS_FILE);
        std::os::unix::fs::symlink(&names, &list).unwrap();

        write_link_units(dir.path(), Some(&["parser.c".to_owned()])).unwrap();

        assert_eq!(std::fs::read_to_string(&names).unwrap(), "kept");
        assert!(std::fs::symlink_metadata(&list).unwrap().is_file());
        assert_eq!(std::fs::read_to_string(&list).unwrap(), "parser.c");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temporary file is left"
        );
    }

    #[test]
    fn a_project_without_entry_programs_builds_no_archive() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "parse.c",
            "int parse(const char *s){return s[0];}",
        );
        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);
        assert_eq!(inputs.precompile_script_with("clang", None, "/work"), "");
        assert_eq!(inputs.link_args_with("/work", None), "/work/'parse.c'");
    }

    #[test]
    fn shipped_fuzz_harnesses_are_left_out_of_the_link() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "parse.c",
            "int parse(const char *s){return s[0];}",
        );
        write(
            dir.path(),
            "tests/fuzz_parse.c",
            "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n){return parse((const char*)d);}",
        );

        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);

        assert_eq!(inputs.link_args_with("/work", None), "/work/'parse.c'");
        assert_eq!(inputs.precompile_script_with("clang", None, "/work"), "");
        assert_eq!(inputs.fuzz_entries(), ["tests/fuzz_parse.c".to_owned()]);
    }

    #[test]
    fn nested_sources_are_linked_at_their_relative_paths() {
        // Project staging keeps the project's layout, so the compiler must be
        // handed nested translation units too; listing only the workspace
        // root leaves every one of them out of the link.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "src/parser/dns.c", "int p(void){return 0;}");
        write(dir.path(), "top.c", "int t(void){return 0;}");

        let listed =
            ProjectLinkInputs::collect(dir.path(), &["harness.c"]).link_args_with("/work", None);

        assert_eq!(listed, "/work/'src/parser/dns.c' /work/'top.c'");
    }

    #[test]
    fn corpus_run_output_and_retained_run_context_are_never_compiled() {
        // A corpus input is attacker-controlled bytes that may be named like a
        // source file; retained run context duplicates every project symbol.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "corpus/seed.c", "int evil(void){return 0;}");
        write(dir.path(), "out/crash.c", "int evil2(void){return 0;}");
        write(
            dir.path(),
            "runs/00000000-0000-0000-0000-000000000000/input/source-context/real.c",
            "int r(void){return 0;}",
        );
        write(dir.path(), "real.c", "int r(void){return 0;}");

        let listed =
            ProjectLinkInputs::collect(dir.path(), &["harness.c"]).link_args_with("/work", None);

        assert_eq!(listed, "/work/'real.c'");
    }

    #[test]
    fn every_given_excluded_name_is_left_out() {
        // The concolic build excludes two staged non-project files (the
        // harness and a driver).
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "harness.c", "int main(void){return 0;}");
        write(dir.path(), "symcc_driver.c", "int main(void){return 0;}");
        write(dir.path(), "real.c", "int r(void){return 0;}");

        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.c", "symcc_driver.c"]);

        assert_eq!(inputs.link_args_with("/work", None), "/work/'real.c'");
        assert_eq!(inputs.precompile_script_with("clang", None, "/work"), "");
    }

    #[test]
    fn linked_sources_are_deterministically_ordered() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "b/two.c", "int two(void){return 0;}");
        write(dir.path(), "a.c", "int a(void){return 0;}");

        let first = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);

        assert_eq!(
            first,
            ProjectLinkInputs::collect(dir.path(), &["harness.c"])
        );
        assert_eq!(
            first.link_args_with("/work", None),
            "/work/'a.c' /work/'b/two.c'"
        );
    }

    #[test]
    fn project_paths_are_shell_quoted() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "evil; touch pwned.c", "int x;");
        write(dir.path(), "it's main.c", "int main(void){return 0;}");

        let inputs = ProjectLinkInputs::collect(dir.path(), &["harness.c"]);

        assert!(
            inputs
                .link_args_with("/work", None)
                .contains("/work/'evil; touch pwned.c'"),
            "{inputs:?}"
        );
        assert!(
            inputs
                .precompile_script_with("clang", None, "/work")
                .contains("/work/'it'\\''s main.c'"),
            "{inputs:?}"
        );
    }
}
