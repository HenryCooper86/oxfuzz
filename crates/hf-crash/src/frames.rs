//! Stack frame parsing and origin classification.
//!
//! oxfuzz's harnesses are written by a language model, so a fault inside the
//! harness is an expected failure mode rather than an unusual one. Without this
//! module every downstream artifact -- report, SARIF, issue tracker -- presents
//! a harness defect as a finding about the project under test.
//!
//! Classification keys on names oxfuzz itself writes. The harness source is
//! always `harness.<ext>` (`hf_core::target::TargetLanguage::harness_filename`),
//! and the engine entry points are fixed, so this is a lookup rather than a
//! heuristic.
//!
//! The frames parsed here are a sanitizer's, a debugger's and honggfuzz's.
//! Python, JVM and Node.js traces are read by the `managed` module, and
//! [`crash_origin`] and [`fault_location`] use them when a log holds no frame
//! of the first kind.

use std::sync::OnceLock;

use hf_core::crash::CrashOrigin;
use regex::Regex;

/// Function names that are the harness entry point itself.
const HARNESS_FUNCTIONS: [&str; 2] = ["LLVMFuzzerTestOneInput", "rust_fuzzer_test_input"];

/// Base-name prefix of every harness source file oxfuzz writes.
const HARNESS_FILE_PREFIX: &str = "harness.";

/// Allocator and entry-point names that mean a frame belongs to the runtime.
///
/// Matched exactly rather than by substring: a target function named
/// `dns_free_message` contains `free` and is not the allocator.
const RUNTIME_EXACT_FUNCTIONS: [&str; 6] = [
    "malloc",
    "calloc",
    "realloc",
    "free",
    "_start",
    "HonggfuzzMain",
];

/// Prefixes that mean a frame belongs to the sanitizer runtime, the C++
/// allocator, or the libFuzzer driver.
const RUNTIME_FUNCTION_PREFIXES: [&str; 7] = [
    "operator new",
    "operator delete",
    "__libc_start",
    "__asan",
    "__sanitizer",
    "__interceptor",
    "fuzzer::",
];

/// Driver frames that appear without a recognizable prefix.
const RUNTIME_FUNCTION_FRAGMENTS: [&str; 3] = ["FuzzerDriver", "ExecuteCallback", "RunOneTest"];

/// Path prefixes holding toolchain and system code rather than project code.
/// Rust's standard library names its sources below `/rustc/<commit>/`.
const RUNTIME_PATH_PREFIXES: [&str; 4] = ["/usr/", "/lib/", "/build/", "/rustc/"];

/// The crate that drives a Rust harness, wherever it is vendored. Its panic hook
/// is what aborts a panicking harness.
const RUST_DRIVER_PATH: &str = "/libfuzzer-sys";

/// One parsed sanitizer stack frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackFrame {
    /// Frame index as the sanitizer printed it.
    pub index: u32,
    /// Symbolized function name.
    pub function: String,
    /// Source path as the sanitizer printed it.
    pub file: Option<String>,
    /// 1-indexed source line.
    pub line: Option<u32>,
}

/// Which layer a frame belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameOrigin {
    /// The generated harness itself.
    Harness,
    /// Fuzzer driver, sanitizer runtime, or libc.
    Runtime,
    /// The project under test.
    Target,
}

/// The frame line a symbolized sanitizer report prints.
fn frame_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*#(\d+)\s+0x[0-9a-fA-F]+\s+in\s+(.+?)(?:\s+(/[^\s:]+)(?::(\d+))?(?::\d+)?)?\s*$",
        )
        .expect("frame pattern is a compile-time constant")
    })
}

/// The frame line a `TSan` report prints: no address column, the source
/// location (or `<null>`) after the function, then the module offset.
fn tsan_frame_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*#(\d+)\s+(\S.*?)\s+(?:(/[^\s:]+)(?::(\d+))?(?::\d+)?|<null>)\s+\([^()\s]*\+0x[0-9a-fA-F]+\)",
        )
        .expect("frame pattern is a compile-time constant")
    })
}

/// The frame line honggfuzz 2.6 writes under `STACK:` in `HONGGFUZZ.REPORT.TXT`:
/// `<0xADDR> [func:NAME file:PATH line:N module:MOD]`.
fn honggfuzz_frame_pattern() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(
            r"(?m)^\s*<0x[0-9a-fA-F]+>\s+\[func:(.*?)\s+file:(.*?)\s+line:(\d+)\s+module:(.*?)\]\s*$",
        )
        .expect("honggfuzz frame pattern is a compile-time constant")
    })
}

/// One parsed line from a honggfuzz `HONGGFUZZ.REPORT.TXT` `STACK:` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HonggfuzzFrame {
    pub(crate) index: u32,
    pub(crate) function: String,
    pub(crate) file: Option<String>,
    pub(crate) line: Option<u32>,
    pub(crate) module: Option<String>,
}

/// Parse `<0xADDR> [func:... file:... line:... module:...]` lines in order.
pub(crate) fn parse_honggfuzz_frames(log: &str) -> Vec<HonggfuzzFrame> {
    honggfuzz_frame_pattern()
        .captures_iter(log)
        .enumerate()
        .map(|(index, captures)| {
            let raw_func = captures[1].trim();
            let function = raw_func
                .split_once(" (")
                .map_or(raw_func, |(name, _)| name.trim())
                .to_owned();
            let raw_file = captures[2].trim();
            let file = (raw_file.starts_with('/') || raw_file.contains('.'))
                .then(|| raw_file.to_owned())
                .filter(|path| !path.starts_with('('));
            let line = captures[3]
                .parse::<u32>()
                .ok()
                .filter(|number| *number > 0 && file.is_some());
            let raw_module = captures[4].trim();
            let module = (!raw_module.is_empty()).then(|| raw_module.to_owned());
            HonggfuzzFrame {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                function,
                file,
                line,
                module,
            }
        })
        .collect()
}

/// Parse `#N 0xADDR in FUNC FILE:LINE:COL` frames, in printed order.
///
/// Frames without an `in <function>` clause are skipped. Those are
/// unsymbolized, and classifying the origin of a frame with no name would be a
/// guess; `classify::extract_top_frames` already handles them for dedup, which
/// needs a stable key rather than a layer.
#[must_use]
pub fn parse_frames(log: &str) -> Vec<StackFrame> {
    let frames: Vec<StackFrame> = frames_matching(frame_pattern(), log);
    if !frames.is_empty() {
        return frames;
    }
    // `TSan` frames carry no address column, so the pattern above matches none
    // of them. A frame the first pattern would have matched starts with its
    // address and is not a `TSan` frame.
    let tsan: Vec<StackFrame> = frames_matching(tsan_frame_pattern(), log)
        .into_iter()
        .filter(|frame| !frame.function.starts_with("0x") && frame.function != "<null>")
        .collect();
    if !tsan.is_empty() {
        return tsan;
    }
    parse_honggfuzz_frames(log)
        .into_iter()
        .filter(|frame| !frame.function.is_empty() && frame.function != "UNKNOWN")
        .map(|frame| StackFrame {
            index: frame.index,
            function: frame.function,
            file: frame.file.or_else(|| {
                frame
                    .module
                    .as_deref()
                    .and_then(|module| module.split_once("+0x").map(|(path, _)| path))
                    .filter(|path| is_runtime_path(path))
                    .map(str::to_owned)
            }),
            line: frame.line,
        })
        .collect()
}

fn frames_matching(pattern: &Regex, log: &str) -> Vec<StackFrame> {
    pattern
        .captures_iter(log)
        .filter(|captures| !captures[2].trim_start().starts_with("??"))
        .map(|captures| {
            let function = captures[2].trim();
            let source = captures.get(3).map(|file| file.as_str());
            StackFrame {
                index: captures[1].parse().unwrap_or(0),
                // `malloc (/work/harness+0x1)` is malloc, whatever holds it.
                function: crate::classify::strip_module_suffix(function),
                file: source
                    .or_else(|| system_module(function))
                    .map(str::to_owned),
                line: captures.get(4).and_then(|line| line.as_str().parse().ok()),
            }
        })
        .collect()
}

/// The system library of a frame that names no source file: the module in
/// `abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc) (BuildId: 345a)`.
fn system_module(function: &str) -> Option<&str> {
    let (_, module) = function.split_once(" (")?;
    let (path, _) = module.split_once("+0x")?;
    is_runtime_path(path).then_some(path)
}

/// Whether a frame's source file is the generated harness.
fn is_harness_file(frame: &StackFrame) -> bool {
    frame.file.as_deref().is_some_and(|file| {
        std::path::Path::new(file)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(HARNESS_FILE_PREFIX))
    })
}

/// Whether a frame belongs to the fuzzer driver, sanitizer, or system libraries.
fn is_runtime_frame(frame: &StackFrame) -> bool {
    let function = frame.function.as_str();
    if RUNTIME_EXACT_FUNCTIONS.contains(&function)
        || RUNTIME_FUNCTION_PREFIXES
            .iter()
            .any(|prefix| function.starts_with(prefix))
        || RUNTIME_FUNCTION_FRAGMENTS
            .iter()
            .any(|fragment| function.contains(fragment))
    {
        return true;
    }
    frame
        .file
        .as_deref()
        .is_some_and(|file| is_runtime_path(file) || file.contains(RUST_DRIVER_PATH))
}

/// Whether a source file or module belongs to the toolchain or the system.
pub(crate) fn is_runtime_path(path: &str) -> bool {
    RUNTIME_PATH_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// Which layer one frame belongs to.
///
/// The harness is checked first: it is the most specific signal, and a frame
/// naming the harness entry point is the harness whatever else it resembles.
#[must_use]
pub fn frame_origin(frame: &StackFrame) -> FrameOrigin {
    if HARNESS_FUNCTIONS.contains(&frame.function.as_str()) || is_harness_file(frame) {
        return FrameOrigin::Harness;
    }
    if is_runtime_frame(frame) {
        return FrameOrigin::Runtime;
    }
    FrameOrigin::Target
}

/// The first frame that is neither runtime nor harness: the frame naming the
/// target code responsible for the fault.
#[must_use]
pub fn root_target_frame(frames: &[StackFrame]) -> Option<&StackFrame> {
    frames
        .iter()
        .find(|frame| frame_origin(frame) == FrameOrigin::Target)
}

/// Where in the code under test a crash faulted, as `(file, line)` in the
/// form the report printed (a sandbox path such as `/work/src/a.c`, or a
/// relative path).
///
/// Prefers the root target frame of the sanitizer log, which names the
/// innermost project function. A log without sanitizer frames is read for the
/// trace of a managed runtime (the `managed` module), whose innermost project
/// frame names a path below the project. Falls back to CASR's crashline
/// (`file:line[:col]`). `None` when none of them names a project line,
/// including a fault that only touches harness and runtime frames.
#[must_use]
pub fn fault_location(
    log: &str,
    casr: Option<&hf_core::crash::CasrReport>,
) -> Option<(String, u32)> {
    let frames = parse_frames(log);
    if let Some(frame) = root_target_frame(&frames) {
        if let (Some(file), Some(line)) = (&frame.file, frame.line) {
            if line > 0 {
                return Some((file.clone(), line));
            }
        }
    }
    if frames.is_empty() {
        if let Some(place) = crate::managed::trace(log).and_then(|trace| trace.location()) {
            return Some(place);
        }
    }
    let crashline = casr?.crashline.trim();
    let mut parts = crashline.split(':');
    let file = parts.next().filter(|file| !file.is_empty())?;
    let line = parts.next()?.parse::<u32>().ok().filter(|line| *line > 0)?;
    Some((file.to_owned(), line))
}

/// Which layer a whole sanitizer report blames.
///
/// Keys on the first frame that is not runtime. An `ASan` frame `#0` is the
/// faulting access, so a target bug reached through the harness still reports
/// `#0` inside the target; only a fault whose innermost non-runtime frame is
/// the harness is a harness defect.
///
/// A log without sanitizer frames is read for the trace of a managed runtime
/// (the `managed` module): a Python traceback, or the stack trace below a Jazzer
/// or Jazzer.js report.
#[must_use]
pub fn crash_origin(log: &str) -> CrashOrigin {
    let frames = parse_frames(log);
    if frames.is_empty() {
        return crate::managed::trace(log).map_or(CrashOrigin::Unknown, |trace| trace.origin());
    }
    frames
        .iter()
        .map(frame_origin)
        .find(|origin| *origin != FrameOrigin::Runtime)
        .map_or(CrashOrigin::Unknown, |origin| match origin {
            FrameOrigin::Harness => CrashOrigin::Harness,
            FrameOrigin::Target => CrashOrigin::Target,
            // Filtered out above; a runtime frame never decides the verdict.
            FrameOrigin::Runtime => CrashOrigin::Runtime,
        })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const HARNESS_FAULT: &str = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000118
    #0 0x4f1a2b in __asan_memcpy /build/llvm/asan_interceptors_memintrinsics.cpp:22
    #1 0x51b3c4 in LLVMFuzzerTestOneInput /work/harness.c:14:5
    #2 0x41d0f9 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) /build/FuzzerLoop.cpp:611
";

    pub(crate) const TARGET_FAULT: &str = "\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000118
    #0 0x4f1a2b in dns_parse_name /work/src/parser/dns.c:88:11
    #1 0x4f2c30 in dns_parse_message /work/src/parser/dns.c:140:9
    #2 0x51b3c4 in LLVMFuzzerTestOneInput /work/harness.c:14:5
";

    /// Captured from a libFuzzer `-fsanitize=thread` run in sandbox image 0.2.2.
    pub(crate) const TSAN_RACE: &str = "\
WARNING: ThreadSanitizer: data race (pid=45)
  Write of size 4 at 0xaaaad35e7920 by thread T3:
    #0 w /work/tsan.c:5:35 (t+0x1294f8) (BuildId: 62f281dae895bb4a0d88cec48fa7e02ce30ba699)

  Previous write of size 4 at 0xaaaad35e7920 by thread T2:
    #0 w /work/tsan.c:5:35 (t+0x1294f8) (BuildId: 62f281dae895bb4a0d88cec48fa7e02ce30ba699)

  Thread T3 (tid=49, running) created by main thread at:
    #0 pthread_create <null> (t+0xa051c) (BuildId: 62f281dae895bb4a0d88cec48fa7e02ce30ba699)
    #1 LLVMFuzzerTestOneInput /work/tsan.c:9:40 (t+0x129440) (BuildId: 62f281dae895bb4a0d88cec48fa7e02ce30ba699)
    #2 fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) <null> (t+0x571cc) (BuildId: 62f281dae895bb4a0d88cec48fa7e02ce30ba699)

SUMMARY: ThreadSanitizer: data race /work/tsan.c:5:35 in w
";

    #[test]
    fn tsan_frames_parse_without_an_address_column() {
        let frames = parse_frames(TSAN_RACE);
        assert_eq!(frames[0].function, "w");
        assert_eq!(frames[0].file.as_deref(), Some("/work/tsan.c"));
        assert_eq!(frames[0].line, Some(5));
        let create = frames
            .iter()
            .find(|frame| frame.function == "pthread_create")
            .expect("runtime frame parsed");
        assert_eq!(create.file, None);
        assert!(frames.iter().any(|frame| frame.function
            == "fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long)"));
        assert_eq!(crash_origin(TSAN_RACE), CrashOrigin::Target);
    }

    #[test]
    fn gdb_source_frames_attribute_the_fault_and_unknown_symbols_do_not() {
        let runtime = "#0 0xffff in ?? () from /lib/aarch64-linux-gnu/libc.so.6\n#1 0xffff in abort () from /lib/aarch64-linux-gnu/libc.so.6";
        let target = format!("{runtime}\n#2 0xaaaa in match_magic (data=0xffff, len=4) at /work/magic.c:12\n#3 0xbbbb in LLVMFuzzerTestOneInput (data=0xffff, size=4) at /work/harness.c:15");
        assert_eq!(crash_origin(&target), CrashOrigin::Target);
        let harness = format!("{runtime}\n#2 0xbbbb in LLVMFuzzerTestOneInput (data=0xffff, size=4) at /work/harness.c:15");
        assert_eq!(crash_origin(&harness), CrashOrigin::Harness);
        assert_eq!(crash_origin("#0 0xffff in ?? ()"), CrashOrigin::Unknown);
    }

    /// libc frames come without a source path, only their module. They are the
    /// runtime's: an `abort` a harness calls itself is the harness's fault.
    #[test]
    fn a_frame_in_a_system_module_is_runtime() {
        let log = |caller: &str| {
            format!(
                "==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1\n\
                 \x20   #0 0xffff  (/lib/aarch64-linux-gnu/libc.so.6+0x874b8) (BuildId: 345a)\n\
                 \x20   #1 0xffff in raise (/lib/aarch64-linux-gnu/libc.so.6+0x3cb38) (BuildId: 345a)\n\
                 \x20   #2 0xffff in abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc) (BuildId: 345a)\n\
                 \x20   #3 0xaaaa in {caller}\n"
            )
        };
        assert_eq!(
            crash_origin(&log("LLVMFuzzerTestOneInput /work/harness.c:9:7")),
            CrashOrigin::Harness
        );
        assert_eq!(
            crash_origin(&log("check /work/src/parse.c:9:7")),
            CrashOrigin::Target
        );
        // A module of the program itself says nothing about the layer.
        assert_eq!(
            parse_frames("#0 0xaa in decode (/work/runs/1/input/harness+0x89) (BuildId: 1)\n")
                .iter()
                .map(frame_origin)
                .collect::<Vec<_>>(),
            [FrameOrigin::Target]
        );
    }

    #[test]
    fn parses_index_function_file_and_line() {
        let frames = parse_frames(TARGET_FAULT);
        assert_eq!(frames.len(), 3, "{frames:?}");
        assert_eq!(frames[0].index, 0);
        assert_eq!(frames[0].function, "dns_parse_name");
        assert_eq!(frames[0].file.as_deref(), Some("/work/src/parser/dns.c"));
        assert_eq!(frames[0].line, Some(88));
    }

    #[test]
    fn classifies_sanitizer_and_driver_frames_as_runtime() {
        let frames = parse_frames(HARNESS_FAULT);
        assert_eq!(frame_origin(&frames[0]), FrameOrigin::Runtime);
        assert_eq!(frame_origin(&frames[2]), FrameOrigin::Runtime);
    }

    #[test]
    fn classifies_the_harness_entry_point_as_harness() {
        let frames = parse_frames(HARNESS_FAULT);
        assert_eq!(frame_origin(&frames[1]), FrameOrigin::Harness);
    }

    #[test]
    fn classifies_a_harness_source_file_as_harness() {
        let frame = StackFrame {
            index: 0,
            function: "read_header".to_owned(),
            file: Some("/work/harness.cc".to_owned()),
            line: Some(9),
        };
        assert_eq!(frame_origin(&frame), FrameOrigin::Harness);
    }

    #[test]
    fn classifies_project_code_as_target() {
        let frames = parse_frames(TARGET_FAULT);
        assert_eq!(frame_origin(&frames[0]), FrameOrigin::Target);
        assert_eq!(frame_origin(&frames[1]), FrameOrigin::Target);
    }

    #[test]
    fn root_target_frame_skips_runtime_and_harness_frames() {
        let frames = parse_frames(TARGET_FAULT);
        assert_eq!(
            root_target_frame(&frames).unwrap().function,
            "dns_parse_name"
        );
    }

    #[test]
    fn a_harness_only_stack_has_no_root_target_frame() {
        let frames = parse_frames(HARNESS_FAULT);
        assert!(root_target_frame(&frames).is_none());
    }

    #[test]
    fn a_log_without_frames_parses_to_nothing() {
        assert!(parse_frames("==1==ERROR: libFuzzer: deadly signal").is_empty());
    }

    #[test]
    fn an_unsymbolized_frame_is_skipped() {
        // Origin classification on a frame with no name would be a guess;
        // dedup already handles unsymbolized frames through its own path.
        let frames = parse_frames("    #0 0x4f1a2b  (/work/fuzz_p+0x1a2b)\n");
        assert!(frames.is_empty(), "{frames:?}");
    }

    fn casr(crashline: &str) -> hf_core::crash::CasrReport {
        hf_core::crash::CasrReport {
            severity: hf_core::crash::CrashSeverity::NotExploitable,
            severity_short: String::new(),
            crashline: crashline.to_owned(),
            stack: Vec::new(),
            cluster: None,
        }
    }

    #[test]
    fn the_fault_location_is_the_root_target_frame_of_the_log() {
        let log = "    #0 0x1 in parse_value /work/parser.c:7:9\n    #1 0x2 in LLVMFuzzerTestOneInput /work/harness.c:6:12\n";
        assert_eq!(
            fault_location(log, Some(&casr("/work/other.c:1:1"))),
            Some(("/work/parser.c".to_owned(), 7)),
            "a symbolized log frame is more specific than a crashline"
        );
    }

    #[test]
    fn without_a_target_frame_the_casr_crashline_locates_the_fault() {
        assert_eq!(
            fault_location("no frames", Some(&casr("/work/src/a.c:42:7"))),
            Some(("/work/src/a.c".to_owned(), 42))
        );
        assert_eq!(
            fault_location("", Some(&casr("src/a.c:42"))),
            Some(("src/a.c".to_owned(), 42))
        );
    }

    #[test]
    fn an_unusable_crashline_locates_nothing() {
        for crashline in ["", "a.c", "a.c:zero", "a.c:0"] {
            assert_eq!(
                fault_location("", Some(&casr(crashline))),
                None,
                "{crashline}"
            );
        }
        assert_eq!(fault_location("", None), None);
    }

    #[test]
    fn a_harness_only_log_does_not_locate_a_target_fault() {
        assert_eq!(fault_location(HARNESS_FAULT, None), None);
    }

    #[test]
    fn honggfuzz_report_frames_locate_target_and_classify_origin() {
        let log = "\
STACK:
 <0x0000aaaac0ae2468> [func:FuzzMe file:/work/fuzz_me.c line:12 module:]
 <0x0000aaaac0ae20c8> [func:LLVMFuzzerTestOneInput file:/work/harness.c line:11 module:]
 <0x0000aaaac0aed00c> [func:HonggfuzzMain (/work/runs/r/input/harness+0x11d00c) file:(BuildId line:910 module:]
";
        let frames = parse_frames(log);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].function, "FuzzMe");
        assert_eq!(frames[0].file.as_deref(), Some("/work/fuzz_me.c"));
        assert_eq!(frames[0].line, Some(12));
        assert_eq!(frame_origin(&frames[2]), FrameOrigin::Runtime);
        assert_eq!(
            fault_location(log, None),
            Some(("/work/fuzz_me.c".to_owned(), 12))
        );
        assert_eq!(crash_origin(log), CrashOrigin::Target);
    }
}
