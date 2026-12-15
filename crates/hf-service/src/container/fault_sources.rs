//! Source excerpts retained with a finding at triage.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use hf_core::crash::{Crash, CrashOrigin, FaultFrame, FaultSite, SourceExcerpt};

use uuid::Uuid;

use super::target_source::read_source_site;

/// Lines shown on each side of a named line.
const EXCERPT_RADIUS: u32 = 6;

/// Characters kept of one source line.
const MAX_LINE_CHARS: usize = 200;

/// Source files of the JVM languages. A stack trace names one by its class's
/// package and its file name, not by its path.
const JVM_SOURCE_EXTENSIONS: [&str; 5] = ["java", "kt", "kts", "scala", "groovy"];

/// Directory entries read, and directory levels entered, while looking for a
/// JVM source file among the retained sources. Past either, no file is named.
const MAX_SOURCE_ENTRIES: usize = 20_000;
const MAX_SOURCE_DEPTH: usize = 24;

/// Record on each crash what the sanitizer measured about its current input,
/// and copy the source around the fault, allocation and free onto it.
///
/// The lines come from the copy of the sources the run retained, never from the
/// target's shared workspace: a later harness build restages that, and the same
/// line number would then mark other code. A run without the copy, or a stack
/// that names no line in it, leaves the crash with the excerpts it has.
pub(super) fn attach_fault_evidence(
    workspace: &Path,
    run_id: Uuid,
    logs: &HashMap<PathBuf, String>,
    crashes: &mut [Crash],
) {
    let retained = format!("runs/{run_id}/input/source-context");
    // Excerpts are optional evidence: a legacy run retained no sources.
    let root = std::fs::canonicalize(workspace.join(&retained)).ok();
    for crash in crashes {
        let log = logs.get(&crash.input_path).map_or("", String::as_str);
        if let Some(mut facts) = hf_crash::fault_facts(log) {
            if let Some(root) = &root {
                name_jvm_sources(root, &mut facts.access_frames);
            }
            crash.fault = Some(facts);
        }
        let Some(root) = &root else { continue };
        let excerpts = excerpts_of(root, &format!("/work/{retained}/"), crash, log);
        if !excerpts.is_empty() {
            crash.source_excerpts = excerpts;
        }
    }
}

/// Name the file of each JVM frame as the retained sources hold it.
///
/// A Java stack trace prints `Codec.java`, and `hf_crash` puts the package's
/// directories before it: `com/example/Codec.java`. The source root above
/// them (`src/main/java`) is known only from the tree. A frame keeps its
/// package path when no retained file ends with it, when more than one does,
/// and when the tree is larger than this reads.
fn name_jvm_sources(root: &Path, frames: &mut [FaultFrame]) {
    let unnamed = |frame: &FaultFrame| {
        let file = Path::new(&frame.file);
        !frame.harness
            && file.is_relative()
            && file
                .extension()
                .and_then(|extension| extension.to_str())
                .is_some_and(|extension| JVM_SOURCE_EXTENSIONS.contains(&extension))
            && !root.join(file).is_file()
    };
    if !frames.iter().any(unnamed) {
        return;
    }
    let Some(sources) = jvm_sources(root) else {
        return;
    };
    for frame in frames.iter_mut().filter(|frame| unnamed(frame)) {
        let suffix = format!("/{}", frame.file);
        let mut fitting = sources.iter().filter(|source| source.ends_with(&suffix));
        if let (Some(only), None) = (fitting.next(), fitting.next()) {
            frame.file.clone_from(only);
        }
    }
}

/// The JVM source files below `root`, as `/`-separated paths relative to it.
/// Links are not followed. `None` when the tree exceeds [`MAX_SOURCE_ENTRIES`]
/// or [`MAX_SOURCE_DEPTH`], or a directory cannot be read: a partial list
/// cannot show that only one file fits.
fn jvm_sources(root: &Path) -> Option<Vec<String>> {
    let mut sources = Vec::new();
    let mut pending = vec![(root.to_path_buf(), 0_usize)];
    let mut read = 0_usize;
    while let Some((directory, depth)) = pending.pop() {
        for entry in std::fs::read_dir(&directory).ok()? {
            let entry = entry.ok()?;
            read += 1;
            if read > MAX_SOURCE_ENTRIES {
                return None;
            }
            let path = entry.path();
            // `file_type` does not follow a link, so one is neither entered
            // nor listed.
            let kind = entry.file_type().ok()?;
            if kind.is_dir() {
                if depth >= MAX_SOURCE_DEPTH {
                    return None;
                }
                pending.push((path, depth + 1));
            } else if kind.is_file()
                && path
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .is_some_and(|extension| JVM_SOURCE_EXTENSIONS.contains(&extension))
            {
                let relative = path.strip_prefix(root).ok()?;
                sources.push(hf_core::runtime::posix_relative(relative));
            }
        }
    }
    Some(sources)
}

fn excerpts_of(root: &Path, mount: &str, crash: &Crash, log: &str) -> Vec<SourceExcerpt> {
    let fault = crash.fault.as_ref();
    let project_frame = |frames: &[FaultFrame]| {
        frames
            .iter()
            .find(|frame| !frame.harness)
            .map(|frame| (frame.file.clone(), frame.line, Some(frame.function.clone())))
    };
    let access = fault
        .and_then(|fault| project_frame(&fault.access_frames))
        .or_else(|| {
            // A leak has no faulting access, and a harness fault no project
            // line: CASR's crash line would name the allocator or the harness.
            let described = fault.is_some_and(|fault| !fault.allocation_frames.is_empty());
            if described || crash.origin == CrashOrigin::Harness {
                return None;
            }
            hf_crash::fault_location(log, crash.casr.as_ref())
                .map(|(file, line)| (file, line, None))
        });
    let sites = [
        (FaultSite::Access, access),
        (
            FaultSite::Allocation,
            fault.and_then(|fault| project_frame(&fault.allocation_frames)),
        ),
        (
            FaultSite::Free,
            fault.and_then(|fault| project_frame(&fault.free_frames)),
        ),
    ];
    let mut excerpts: Vec<SourceExcerpt> = Vec::new();
    for (site, place) in sites {
        let Some((file, line, function)) = place else {
            continue;
        };
        // An interpreted target runs from the retained copy itself.
        let file = file.strip_prefix(mount).unwrap_or(&file);
        let Some(read) = read_source_site(root, file, line, EXCERPT_RADIUS) else {
            continue;
        };
        let seen = excerpts
            .iter()
            .any(|kept| kept.file == read.relative_file && kept.line == read.crash_line);
        if seen {
            continue;
        }
        excerpts.push(SourceExcerpt {
            site,
            function,
            file: read.relative_file,
            first_line: read.first_line,
            line: read.crash_line,
            text: read
                .excerpt
                .lines()
                .map(|line| line.chars().take(MAX_LINE_CHARS).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n"),
        });
    }
    excerpts
}

#[cfg(test)]
mod tests {
    use super::attach_fault_evidence;
    use hf_core::crash::{Crash, CrashKind, CrashOrigin, FaultSite};
    use std::collections::HashMap;
    use std::path::PathBuf;

    const RUN: uuid::Uuid = uuid::Uuid::nil();

    fn retained(workspace: &std::path::Path) -> PathBuf {
        workspace.join(format!("runs/{RUN}/input/source-context"))
    }

    fn crash(log: &str) -> (Crash, HashMap<PathBuf, String>) {
        let input = PathBuf::from("/run/out/crash-1");
        let crash = Crash {
            control_replay: None,
            fault: hf_crash::fault_facts(log),
            source_excerpts: Vec::new(),
            reproduction: None,
            id: uuid::Uuid::nil(),
            run_id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            input_path: input.clone(),
            stack_signature: String::new(),
            kind: CrashKind::Asan,
            summary: String::new(),
            minimized: false,
            bug_report: None,
            casr: None,
            origin: CrashOrigin::Target,
        };
        (crash, HashMap::from([(input, log.to_owned())]))
    }

    fn workspace(file: &str) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let lines: Vec<String> = (1..=220).map(|n| format!("line {n}")).collect();
        std::fs::create_dir_all(retained(dir.path())).unwrap();
        std::fs::write(retained(dir.path()).join(file), lines.join("\n")).unwrap();
        dir
    }

    #[test]
    fn the_access_and_the_allocation_are_both_shown() {
        let dir = workspace("ares_create_query.c");
        let (finding, logs) = crash(include_str!(
            "../../../hf-crash/tests/fixtures/sanitizer/c_ares_heap_write.txt"
        ));
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        let sites: Vec<_> = findings[0]
            .source_excerpts
            .iter()
            .map(|excerpt| (excerpt.site, excerpt.line, excerpt.first_line))
            .collect();
        assert_eq!(
            sites,
            [
                (FaultSite::Access, 201, 195),
                (FaultSite::Allocation, 133, 127)
            ]
        );
        assert!(findings[0].source_excerpts[0].text.contains("line 201"));
    }

    #[test]
    fn a_leak_shows_its_allocation_and_no_faulting_line() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(retained(dir.path()).join("libexif")).unwrap();
        let lines: Vec<String> = (1..=30).map(|n| format!("line {n}")).collect();
        std::fs::write(
            retained(dir.path()).join("libexif/exif-mem.c"),
            lines.join("\n"),
        )
        .unwrap();
        let (finding, logs) = crash(include_str!(
            "../../../hf-crash/tests/fixtures/sanitizer/libexif_leak.txt"
        ));
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        let sites: Vec<_> = findings[0]
            .source_excerpts
            .iter()
            .map(|excerpt| (excerpt.site, excerpt.file.as_str(), excerpt.line))
            .collect();
        assert_eq!(sites, [(FaultSite::Allocation, "libexif/exif-mem.c", 15)]);
    }

    /// A later pass that cannot read the source does not erase what an earlier
    /// one copied.
    #[test]
    fn an_unreadable_source_keeps_the_retained_excerpts() {
        let dir = workspace("ares_create_query.c");
        let (finding, logs) = crash(include_str!(
            "../../../hf-crash/tests/fixtures/sanitizer/c_ares_heap_write.txt"
        ));
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        let kept = findings[0].source_excerpts.clone();
        std::fs::remove_file(retained(dir.path()).join("ares_create_query.c")).unwrap();
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        assert_eq!(findings[0].source_excerpts, kept);
    }

    /// The shared workspace is restaged by the next harness build; its lines no
    /// longer belong to this run.
    #[test]
    fn a_restaged_workspace_does_not_replace_the_source_the_run_compiled() {
        let dir = workspace("ares_create_query.c");
        std::fs::write(
            dir.path().join("ares_create_query.c"),
            "int edited;\n".repeat(220),
        )
        .unwrap();
        let (finding, logs) = crash(include_str!(
            "../../../hf-crash/tests/fixtures/sanitizer/c_ares_heap_write.txt"
        ));
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        assert!(findings[0].source_excerpts[0].text.contains("line 201"));
        std::fs::remove_dir_all(retained(dir.path())).unwrap();
        findings[0].source_excerpts.clear();
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        assert!(findings[0].source_excerpts.is_empty());
    }

    /// The replay logs of the Atheris, Jazzer and Jazzer.js findings of the
    /// 2026-12-15 walk.
    const ATHERIS: &str =
        include_str!("../../../hf-crash/tests/fixtures/managed/atheris_fuzzing_example.txt");
    const JAZZER: &str =
        include_str!("../../../hf-crash/tests/fixtures/managed/jazzer_path_traversal.txt");
    const JAZZER_JS: &str =
        include!("../../../hf-crash/tests/fixtures/managed/jazzerjs_path_traversal.rs");

    const JAVA_SOURCES: &str = "src/main/java/com/example";

    fn retain(workspace: &std::path::Path, file: &str) {
        let path = retained(workspace).join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let lines: Vec<String> = (1..=60).map(|n| format!("line {n}")).collect();
        std::fs::write(path, lines.join("\n")).unwrap();
    }

    fn shown(finding: &Crash) -> Vec<(FaultSite, &str, u32, Option<&str>)> {
        finding
            .source_excerpts
            .iter()
            .map(|excerpt| {
                (
                    excerpt.site,
                    excerpt.file.as_str(),
                    excerpt.line,
                    excerpt.function.as_deref(),
                )
            })
            .collect()
    }

    #[test]
    fn a_python_traceback_shows_the_line_that_raised() {
        let dir = tempfile::tempdir().unwrap();
        retain(dir.path(), "example_library.py");
        let (mut finding, logs) = crash(ATHERIS);
        finding.fault = None;
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        assert_eq!(
            shown(&findings[0]),
            [(
                FaultSite::Access,
                "example_library.py",
                19,
                Some("CodeBeingFuzzed")
            )]
        );
        assert!(findings[0].source_excerpts[0].text.contains("line 19"));
        let stack = &findings[0]
            .fault
            .as_ref()
            .expect("the stack is kept")
            .access_frames;
        assert_eq!(stack.len(), 2);
    }

    #[test]
    fn a_node_stack_trace_shows_the_line_that_called() {
        let dir = tempfile::tempdir().unwrap();
        retain(dir.path(), "fuzz.js");
        let (finding, logs) = crash(JAZZER_JS);
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        assert_eq!(
            shown(&findings[0]),
            [(FaultSite::Access, "fuzz.js", 35, Some("<anonymous>"))]
        );
    }

    /// A Java stack trace names a class and a file name. The directories
    /// above the package are known from the sources the run retained.
    #[test]
    fn a_java_frame_is_named_by_the_source_file_the_run_retained() {
        let dir = tempfile::tempdir().unwrap();
        let hooks = format!("{JAVA_SOURCES}/ExamplePathTraversalFuzzerHooks.java");
        let fuzzer = format!("{JAVA_SOURCES}/ExamplePathTraversalFuzzer.java");
        retain(dir.path(), &hooks);
        retain(dir.path(), &fuzzer);
        let (finding, logs) = crash(JAZZER);
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        let files: Vec<&str> = findings[0]
            .fault
            .as_ref()
            .expect("the stack is kept")
            .access_frames
            .iter()
            .map(|frame| frame.file.as_str())
            .collect();
        assert_eq!(
            files,
            [
                hooks.as_str(),
                fuzzer.as_str(),
                fuzzer.as_str(),
                "OxfuzzFuzzTarget.java"
            ],
            "the generated harness is not among the project's sources"
        );
        assert_eq!(
            shown(&findings[0]),
            [(
                FaultSite::Access,
                hooks.as_str(),
                49,
                Some("com.example.ExamplePathTraversalFuzzerHooks.fileConstructorHook")
            )]
        );
    }

    /// Two source roots can hold the same package and file name. Naming
    /// either would be a guess.
    #[test]
    fn a_java_frame_two_retained_files_fit_keeps_its_package_path() {
        let dir = tempfile::tempdir().unwrap();
        for root in ["src/main/java", "src/test/java"] {
            retain(
                dir.path(),
                &format!("{root}/com/example/ExamplePathTraversalFuzzerHooks.java"),
            );
        }
        let (finding, logs) = crash(JAZZER);
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        assert_eq!(
            findings[0].fault.as_ref().unwrap().access_frames[0].file,
            "com/example/ExamplePathTraversalFuzzerHooks.java"
        );
        assert!(findings[0].source_excerpts.is_empty());
    }

    /// A link in the retained sources is not followed out of them.
    #[cfg(unix)]
    #[test]
    fn a_java_frame_is_not_named_through_a_link() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside/com/example");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(
            outside.join("ExamplePathTraversalFuzzerHooks.java"),
            "x\n".repeat(60),
        )
        .unwrap();
        std::fs::create_dir_all(retained(dir.path())).unwrap();
        std::os::unix::fs::symlink(dir.path().join("outside"), retained(dir.path()).join("src"))
            .unwrap();
        let (finding, logs) = crash(JAZZER);
        let mut findings = [finding];
        attach_fault_evidence(dir.path(), RUN, &logs, &mut findings);
        assert_eq!(
            findings[0].fault.as_ref().unwrap().access_frames[0].file,
            "com/example/ExamplePathTraversalFuzzerHooks.java"
        );
        assert!(findings[0].source_excerpts.is_empty());
    }
}
