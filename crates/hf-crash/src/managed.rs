//! Stack traces of the managed runtimes: Python, the JVM and Node.js.
//!
//! Atheris, Jazzer and Jazzer.js report an uncaught exception, or a bug
//! detector's finding, with the trace their runtime prints. That trace names
//! the file and the line, so it gives a finding its location, its stack and
//! the layer it lies in, as a sanitizer's frames do for native code.
//!
//! The log is untrusted program output, and the program writes the exception's
//! message. A line is a frame only in exactly the form the runtime prints, a
//! trace is read for a fixed number of lines, and a frame that does not parse
//! is left out: a missing frame costs a location, a wrong one misplaces the
//! finding.

use std::path::Path;
use std::sync::OnceLock;

use hf_core::crash::CrashOrigin;
use regex::Regex;

use crate::classify::{
    jazzer_js_report, JAVA_EXCEPTION_MARK, JAZZER_JS_EXCEPTION_MARK, RETAINED_SOURCES_MARK,
    WORKSPACE_MOUNT,
};
use crate::fault_facts::MAX_PATH_CHARS;

/// Lines read of one trace. A longer one is not read at all: its innermost
/// frames may lie past the limit.
const MAX_TRACE_LINES: usize = 4096;

/// Bytes of a line that can still be a frame.
const MAX_FRAME_LINE_BYTES: usize = 2048;

/// The class of a trace whose exception line names none this module accepts.
const UNNAMED_CLASS: &str = "uncaught exception";

/// The line Python prints above the frames of an exception.
const PYTHON_TRACEBACK: &str = "Traceback (most recent call last):";

/// The class of every Java harness oxfuzz writes
/// (`hf_core::target::TargetLanguage::harness_filename`); it has no package.
const JAVA_HARNESS_CLASS: &str = "OxfuzzFuzzTarget";

/// Where the launcher of a JavaScript harness copies it before Jazzer.js loads
/// it (`hf_engine::jazzerjs::HARNESS_COPY`).
const JAVASCRIPT_HARNESS_COPY: &str = "/tmp/oxfuzz-harness.";

/// Jazzer and the JDK. A class below one of these is the runtime's.
const JAVA_RUNTIME_PACKAGES: [&str; 6] = [
    "com.code_intelligence.jazzer.",
    "java.",
    "javax.",
    "jdk.",
    "sun.",
    "com.sun.",
];

/// The modules of the JDK, as a frame prefixes them: `java.base/java.io.File`.
const JAVA_RUNTIME_MODULES: [&str; 2] = ["java.", "jdk."];

/// Source files the JVM languages compile from.
const JVM_SOURCE_EXTENSIONS: [&str; 5] = [".java", ".kt", ".kts", ".scala", ".groovy"];

/// Jazzer.js inside a project's own `node_modules`.
const JAZZER_JS_PACKAGE: &str = "/node_modules/@jazzer.js/";

/// One frame of the project or of the generated harness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManagedFrame {
    /// The function as the runtime printed it.
    pub(crate) function: String,
    /// The source file and its 1-indexed line. A project file is named below
    /// the project. `None` when the runtime printed no source position.
    pub(crate) place: Option<(String, u32)>,
    /// The frame is the generated harness rather than the project.
    pub(crate) harness: bool,
}

/// The trace of the exception or bug-detector finding a log reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManagedTrace {
    /// The exception's type, or the bug detector's title, as printed.
    pub(crate) class: String,
    /// Innermost first, without the runtime's and the engine's frames, down to
    /// and including the first frame of the generated harness. Never empty.
    pub(crate) frames: Vec<ManagedFrame>,
}

impl ManagedTrace {
    /// The layer the innermost frame outside the runtime belongs to.
    pub(crate) fn origin(&self) -> CrashOrigin {
        match self.frames.first() {
            Some(frame) if frame.harness => CrashOrigin::Harness,
            Some(_) => CrashOrigin::Target,
            None => CrashOrigin::Unknown,
        }
    }

    /// The innermost project line. `None` when the fault lies in the harness.
    pub(crate) fn location(&self) -> Option<(String, u32)> {
        self.frames
            .iter()
            .take_while(|frame| !frame.harness)
            .find_map(|frame| frame.place.clone())
    }
}

/// Read the trace of the failure `log` reports.
///
/// `None` when the log holds no trace of a managed runtime, when the trace is
/// longer than this module reads, and when none of its frames is the
/// project's or the harness's.
pub(crate) fn trace(log: &str) -> Option<ManagedTrace> {
    python_trace(log)
        .or_else(|| java_trace(log))
        .or_else(|| javascript_trace(log))
}

/// Whether `path` is a Python harness oxfuzz wrote: installed as `harness.py`,
/// or under the harness binary's extensionless name. A script among the
/// retained project sources is the project's, whatever its name.
pub(crate) fn is_generated_python_harness(path: &str) -> bool {
    let name = Path::new(path);
    !path.contains(RETAINED_SOURCES_MARK)
        && (name.extension().is_none()
            || (name.file_name().is_some_and(|f| f == "harness.py") && !in_project_package(path)))
}

/// Whether `path` lies in a subdirectory of the project mount, where the
/// project's own `harness.py` would be. The generated script sits in the
/// mount's root, or in a run's build directory (`runs/<run>/input/`).
fn in_project_package(path: &str) -> bool {
    let Some(below) = path.strip_prefix(WORKSPACE_MOUNT) else {
        return false;
    };
    let in_build_dir = below
        .strip_prefix("runs/")
        .and_then(|rest| rest.split_once('/'))
        .and_then(|(_, rest)| rest.strip_prefix("input/"));
    in_build_dir.unwrap_or(below).contains('/')
}

fn pattern(cell: &'static OnceLock<Regex>, source: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(source).expect("pattern is a compile-time constant"))
}

/// A trace from innermost-first frames: cut after the first harness frame,
/// and `None` when it has none.
fn finished(class: Option<String>, frames: Vec<ManagedFrame>) -> Option<ManagedTrace> {
    let mut kept = Vec::new();
    for frame in frames {
        let harness = frame.harness;
        kept.push(frame);
        if harness {
            break;
        }
    }
    (!kept.is_empty()).then(|| ManagedTrace {
        class: class.unwrap_or_else(|| UNNAMED_CLASS.to_owned()),
        frames: kept,
    })
}

/// `path` below the project, when it lies below the sandbox's project mount:
/// `/work/pkg/a.py`, or the copy a run retained at
/// `/work/runs/<run>/input/source-context/pkg/a.py`.
///
/// `None` for any other path, and for one that is not plainly a file below
/// the mount: one with `..`, an empty component or a control character.
fn project_file(path: &str) -> Option<String> {
    let below = path.strip_prefix(WORKSPACE_MOUNT)?;
    let relative = retained_copy(below).unwrap_or(below);
    let plain = relative
        .split('/')
        .all(|part| !part.is_empty() && part != "." && part != "..")
        && !relative.chars().any(char::is_control)
        && relative.chars().count() <= MAX_PATH_CHARS;
    plain.then(|| relative.to_owned())
}

/// `pkg/a.py` of `runs/<run>/input/source-context/pkg/a.py`.
fn retained_copy(below_mount: &str) -> Option<&str> {
    let (run, rest) = below_mount.strip_prefix("runs/")?.split_once('/')?;
    let relative = rest
        .strip_prefix("input")?
        .strip_prefix(RETAINED_SOURCES_MARK)?;
    (!run.is_empty()).then_some(relative)
}

/// A 1-indexed line number. `None` for 0 and for a number that does not fit.
fn line_number(digits: &str) -> Option<u32> {
    digits.parse::<u32>().ok().filter(|line| *line > 0)
}

/// `text` when it is a dotted name such as `pkg.module.Error` or
/// `com.example.Outer$Inner`.
fn dotted_name(text: &str) -> Option<String> {
    static NAME: OnceLock<Regex> = OnceLock::new();
    pattern(
        &NAME,
        r"^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*$",
    )
    .is_match(text)
    .then(|| text.to_owned())
}

/// The type an exception line starts with: `ValueError: bad literal`.
fn exception_class(line: &str) -> Option<String> {
    dotted_name(line.split(':').next()?.trim())
}

/// The last traceback of `log`: with chained exceptions, the one that was not
/// handled.
///
/// A traceback lists the outermost call first and ends with the exception's
/// own line. One cut off before that line has lost its innermost frames and is
/// not read.
fn python_trace(log: &str) -> Option<ManagedTrace> {
    static FRAME: OnceLock<Regex> = OnceLock::new();
    let frame = pattern(&FRAME, r#"^ {2}File "([^"]+)", line (\d+), in (\S.*)$"#);
    let lines: Vec<&str> = log.lines().collect();
    let start = lines
        .iter()
        .rposition(|line| line.trim_end() == PYTHON_TRACEBACK)?;
    let mut frames = Vec::new();
    let mut class = None;
    let mut closed = false;
    for line in lines[start + 1..].iter().take(MAX_TRACE_LINES) {
        // Frames, their source text and its markers are indented; the
        // exception's line is not.
        if !line.starts_with([' ', '\t']) {
            closed = !line.is_empty();
            class = exception_class(line);
            break;
        }
        if line.len() > MAX_FRAME_LINE_BYTES {
            continue;
        }
        let Some(captures) = frame.captures(line) else {
            continue;
        };
        let (Some(file), Some(number)) = (project_file(&captures[1]), line_number(&captures[2]))
        else {
            continue;
        };
        frames.push(ManagedFrame {
            function: captures[3].trim().to_owned(),
            place: Some((file, number)),
            harness: is_generated_python_harness(&captures[1]),
        });
    }
    if !closed {
        return None;
    }
    frames.reverse();
    finished(class, frames)
}

/// The frames a report ends with: the last unbroken run of `at` lines among
/// `lines`, read until `ends` holds. A message can carry lines that look like
/// frames; the runtime prints its own after the message.
///
/// `None` when the report does not end within [`MAX_TRACE_LINES`].
fn last_frame_run<'a>(
    lines: impl Iterator<Item = &'a str>,
    ends: impl Fn(&str) -> bool,
    parse: impl Fn(&str) -> Option<ManagedFrame>,
) -> Option<Vec<ManagedFrame>> {
    let mut run = Vec::new();
    let mut in_run = false;
    let mut read = 0;
    for line in lines {
        if ends(line) {
            break;
        }
        read += 1;
        if read > MAX_TRACE_LINES {
            return None;
        }
        let Some(frame) = line.trim().strip_prefix("at ") else {
            in_run = false;
            continue;
        };
        if !in_run {
            run.clear();
            in_run = true;
        }
        if line.len() <= MAX_FRAME_LINE_BYTES {
            run.extend(parse(frame));
        }
    }
    Some(run)
}

/// The trace below Jazzer's `== Java Exception:` line: the frames of the
/// exception it reports, not those of a cause or a suppressed exception.
fn java_trace(log: &str) -> Option<ManagedTrace> {
    let mut lines = log.lines();
    let reported = lines.find_map(|line| line.strip_prefix(JAVA_EXCEPTION_MARK))?;
    let ends = |line: &str| {
        let line = line.trim_start();
        ["== ", "DEDUP_TOKEN:", "Caused by:", "Suppressed:"]
            .iter()
            .any(|end| line.starts_with(end))
    };
    let frames = last_frame_run(lines, ends, java_frame)?;
    finished(exception_class(reported), frames)
}

/// One `pkg.Class.method(File.java:N)` frame, without its leading `at `.
/// `None` for the runtime's frames and for a line of any other form.
fn java_frame(frame: &str) -> Option<ManagedFrame> {
    static FRAME: OnceLock<Regex> = OnceLock::new();
    static PLACE: OnceLock<Regex> = OnceLock::new();
    let captures = pattern(
        &FRAME,
        r"^((?:[A-Za-z0-9_.@$-]*/)*)([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*)\.([A-Za-z_$][A-Za-z0-9_$]*|<init>|<clinit>)\(([^()]*)\)$",
    )
    .captures(frame)?;
    let (modules, class, method, position) =
        (&captures[1], &captures[2], &captures[3], &captures[4]);
    let runtime = modules.split('/').any(|module| {
        JAVA_RUNTIME_MODULES
            .iter()
            .any(|prefix| module.starts_with(prefix))
    }) || JAVA_RUNTIME_PACKAGES
        .iter()
        .any(|package| class.starts_with(package));
    if runtime {
        return None;
    }
    // A stack trace prints the file's name only. Its directory is the class's
    // package, below a source root this module cannot know.
    let directory = class
        .rsplit_once('.')
        .map_or_else(String::new, |(package, _)| {
            format!("{}/", package.replace('.', "/"))
        });
    let place = pattern(&PLACE, r"^([A-Za-z0-9_$][A-Za-z0-9_$.-]*):(\d+)$")
        .captures(position)
        .filter(|place| {
            JVM_SOURCE_EXTENSIONS
                .iter()
                .any(|extension| place[1].ends_with(extension))
        })
        .and_then(|place| Some((format!("{directory}{}", &place[1]), line_number(&place[2])?)))
        .filter(|(file, _)| file.chars().count() <= MAX_PATH_CHARS);
    Some(ManagedFrame {
        function: format!("{class}.{method}"),
        place,
        harness: class == JAVA_HARNESS_CLASS
            || class
                .strip_prefix(JAVA_HARNESS_CLASS)
                .is_some_and(|nested| nested.starts_with('$')),
    })
}

/// The trace below a Jazzer.js report line.
fn javascript_trace(log: &str) -> Option<ManagedTrace> {
    let mut lines = log.lines();
    let report = lines.find_map(jazzer_js_report)?;
    // libFuzzer's line after a replayed input, and after a finding of a run.
    let ends = |line: &str| line.starts_with("Executed ") || line.starts_with("MS: ");
    let frames = last_frame_run(lines, ends, javascript_frame)?;
    finished(javascript_class(report), frames)
}

/// The exception's type, or the title of a bug detector's finding.
fn javascript_class(report: &str) -> Option<String> {
    static TITLE: OnceLock<Regex> = OnceLock::new();
    let uncaught = report
        .get(..JAZZER_JS_EXCEPTION_MARK.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(JAZZER_JS_EXCEPTION_MARK));
    if uncaught {
        return exception_class(&report[JAZZER_JS_EXCEPTION_MARK.len()..]);
    }
    let title = report.trim();
    pattern(&TITLE, r"^[A-Za-z][A-Za-z0-9 _-]{0,79}$")
        .is_match(title)
        .then(|| title.to_owned())
}

/// One `function (file:line:column)` or `file:line:column` frame, without its
/// leading `at `. `None` for Node.js internals, Jazzer.js, a frame with no
/// file, and a line of any other form.
fn javascript_frame(frame: &str) -> Option<ManagedFrame> {
    static NAMED: OnceLock<Regex> = OnceLock::new();
    static BARE: OnceLock<Regex> = OnceLock::new();
    let frame = frame.strip_prefix("async ").unwrap_or(frame);
    let (function, path, line) = if let Some(captures) = pattern(
        &NAMED,
        r"^(\S(?:.*\S)?) \((?:file://)?(/[^\s():]+):(\d+):\d+\)$",
    )
    .captures(frame)
    {
        (
            captures[1].to_owned(),
            captures[2].to_owned(),
            line_number(&captures[3])?,
        )
    } else {
        let captures = pattern(&BARE, r"^(?:file://)?(/[^\s():]+):(\d+):\d+$").captures(frame)?;
        (
            "<anonymous>".to_owned(),
            captures[1].to_owned(),
            line_number(&captures[2])?,
        )
    };
    if path.starts_with(JAVASCRIPT_HARNESS_COPY) {
        return (path.chars().count() <= MAX_PATH_CHARS).then_some(ManagedFrame {
            function,
            place: Some((path, line)),
            harness: true,
        });
    }
    if path.contains(JAZZER_JS_PACKAGE) {
        return None;
    }
    Some(ManagedFrame {
        function,
        place: Some((project_file(&path)?, line)),
        harness: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_java_harness_class_is_the_one_the_harness_file_declares() {
        assert_eq!(
            hf_core::target::TargetLanguage::Java.harness_filename(),
            format!("{JAVA_HARNESS_CLASS}.java")
        );
    }

    #[test]
    fn only_a_file_below_the_project_mount_is_a_project_file() {
        assert_eq!(project_file("/work/pkg/a.py").as_deref(), Some("pkg/a.py"));
        assert_eq!(
            project_file("/work/runs/7d0c/input/source-context/pkg/a.py").as_deref(),
            Some("pkg/a.py")
        );
        // Only the run's own copy is the retained one.
        assert_eq!(
            project_file("/work/runs/7d0c/input/harness").as_deref(),
            Some("runs/7d0c/input/harness")
        );
        for outside in [
            "/usr/lib/python3.12/json/decoder.py",
            "/workspace/a.py",
            "work/a.py",
            "<frozen runpy>",
            "/work/",
            "/work/a/../../etc/passwd",
            "/work/a//b.py",
            "/work/./a.py",
            "/work/a\u{1b}[31m.py",
        ] {
            assert_eq!(project_file(outside), None, "{outside}");
        }
    }

    #[test]
    fn a_traceback_cut_off_before_its_exception_line_is_not_read() {
        let cut = "Traceback (most recent call last):\n\
                   \x20 File \"/work/pkg/api.py\", line 3, in get\n\
                   \x20   return decode(data)\n";
        assert_eq!(trace(cut), None);
        let whole = format!("{cut}ValueError: bad\n");
        assert_eq!(trace(&whole).unwrap().class, "ValueError");
    }

    #[test]
    fn a_class_this_module_does_not_accept_is_not_stored() {
        let python = "Traceback (most recent call last):\n\
                      \x20 File \"/work/pkg/api.py\", line 3, in get\n\
                      <b>not a type</b>: text\n";
        assert_eq!(trace(python).unwrap().class, UNNAMED_CLASS);
        let javascript = "==7== Uncaught Exception: a thrown string\n\
                          \x20   at decode (/work/src/frames.js:5:25)\n";
        assert_eq!(trace(javascript).unwrap().class, UNNAMED_CLASS);
    }

    #[test]
    fn a_report_longer_than_the_limit_is_not_read() {
        let mut java = String::from("== Java Exception: java.lang.Error: x\n");
        java.push_str(&"padding\n".repeat(MAX_TRACE_LINES));
        java.push_str("\tat com.example.A.run(A.java:1)\n");
        assert_eq!(trace(&java), None);
    }

    #[test]
    fn a_frame_of_an_application_module_is_the_projects() {
        let frame = java_frame("app//com.example.Codec.decode(Codec.java:40)").unwrap();
        assert_eq!(frame.function, "com.example.Codec.decode");
        assert_eq!(frame.place, Some(("com/example/Codec.java".to_owned(), 40)));
        assert_eq!(
            java_frame("java.base/java.io.File.<init>(File.java:277)"),
            None
        );
        let nested = java_frame("OxfuzzFuzzTarget$1.run(OxfuzzFuzzTarget.java:9)").unwrap();
        assert!(nested.harness);
        let other = java_frame("OxfuzzFuzzTargets.run(OxfuzzFuzzTargets.java:9)").unwrap();
        assert!(!other.harness);
    }
}
