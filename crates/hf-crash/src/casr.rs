//! Parsing of CASR `.casrep` crash reports.
//!
//! CASR (`casr-san`/`casr-libfuzzer`/`casr-afl`) emits one JSON `.casrep` per
//! unique crash with an exploitability classification, crash location, and a
//! normalized stack trace. We extract the fields oxfuzz surfaces into
//! [`CasrReport`]; the report contains many more fields we ignore.

use hf_core::crash::{CasrReport, CrashKind, CrashSeverity, FaultAccess};
use hf_core::engine::EngineKind;

/// Build the CASR triage command to run inside the sandbox over a crash dir.
///
/// `casr-afl` is used for AFL++ output trees; `casr-libfuzzer` for libFuzzer /
/// honggfuzz and everything else (their harnesses share the libFuzzer file-arg
/// ABI). Both reproduce each crash, classify severity, and cluster/deduplicate,
/// writing `.casrep` reports under `out_dir`. Paths are container paths.
///
/// Note the input expectations differ: `casr-afl` needs the AFL *output tree*
/// (`<instance>/crashes/...`) and reads the target from `--`, so it gets
/// `--ignore-cmdline`; `casr-libfuzzer` takes a flat directory of crash inputs.
#[must_use]
pub fn casr_command(
    engine: EngineKind,
    bin: &str,
    crash_dir: &str,
    out_dir: &str,
    timeout_secs: u64,
) -> Vec<String> {
    match engine {
        EngineKind::AflPlusPlus => vec![
            "casr-afl".to_owned(),
            "--ignore-cmdline".to_owned(),
            "-t".to_owned(),
            timeout_secs.to_string(),
            "-j".to_owned(),
            "2".to_owned(),
            "-i".to_owned(),
            crash_dir.to_owned(),
            "-o".to_owned(),
            out_dir.to_owned(),
            "--".to_owned(),
            bin.to_owned(),
            "@@".to_owned(),
        ],
        _ => vec![
            "casr-libfuzzer".to_owned(),
            "-j".to_owned(),
            "2".to_owned(),
            "-t".to_owned(),
            timeout_secs.to_string(),
            "-i".to_owned(),
            crash_dir.to_owned(),
            "-o".to_owned(),
            out_dir.to_owned(),
            "--".to_owned(),
            bin.to_owned(),
        ],
    }
}

/// Derive a CASR cluster id from a `.casrep` path.
///
/// `casr-libfuzzer`/`casr-afl` group equivalent crashes into `cl<N>`
/// subdirectories. We read the cluster id from any `cl<digits>` path component,
/// so crashes CASR considers the same bug share a cluster id. Returns `None`
/// when the report was not clustered (e.g. a single crash, or CASR ran without
/// clustering) -- callers then fall back to stack-signature dedup.
#[must_use]
pub fn cluster_from_path(path: &std::path::Path) -> Option<u32> {
    path.components().rev().find_map(|c| {
        let name = c.as_os_str().to_str()?;
        let digits = name.strip_prefix("cl")?;
        if digits.is_empty() {
            return None;
        }
        digits.parse::<u32>().ok()
    })
}

/// The direction of an access violation CASR names by its faulting operand:
/// `SourceAv` read and `DestAv` wrote, either with `NearNull` appended in the
/// zero page. `None` for every other class.
///
/// The sanitizer calls the same fault `SEGV` and gives the direction on the
/// line after it, so neither name contains the other.
#[must_use]
pub fn access_violation(short: &str) -> Option<FaultAccess> {
    match short.strip_suffix("NearNull").unwrap_or(short) {
        "SourceAv" => Some(FaultAccess::Read),
        "DestAv" => Some(FaultAccess::Write),
        _ => None,
    }
}

/// Whether CASR names a fault at the program counter or an illegal instruction:
/// a signal like the `SourceAv` pair, with no direction. The sanitizer reports
/// it as `SEGV`.
#[must_use]
pub fn control_flow_violation(short: &str) -> bool {
    let short = short.to_ascii_lowercase();
    ["callav", "returnav", "branchav", "segfaultonpc"]
        .iter()
        .any(|class| short.contains(class))
}

/// Infer oxfuzz's [`CrashKind`] from a CASR short description.
#[must_use]
pub fn kind_from_short(short: &str) -> CrashKind {
    if access_violation(short).is_some() {
        return CrashKind::Segv;
    }
    let s = short.to_ascii_lowercase();
    // CASR's "Undefined" names the absence of a class, not undefined
    // behavior; matched exactly, ahead of the `undefined` substring below.
    if s.trim() == "undefined" {
        return CrashKind::Other;
    }
    if s.contains("leak") {
        // Before the `sanitizer` catch-all below: a CASR leak description names
        // `LeakSanitizer`, which would otherwise be read as an `ASan` finding.
        CrashKind::Leak
    } else if s.contains("uninitialized") || s.contains("memorysanitizer") {
        // Also ahead of the catch-all, for the same reason.
        CrashKind::Msan
    } else if s.contains("data race") || s.contains("threadsanitizer") {
        CrashKind::Tsan
    } else if s.contains("overflow")
        || s.contains("underflow")
        || s.contains("use-after")
        || s.contains("double-free")
        || s.contains("bad-free")
        || s.contains("invalid-free")
        || s.contains("alloc-dealloc-mismatch")
        || s.contains("new-delete-type-mismatch")
        || s.contains("negative-size")
        || s.contains("param-overlap")
        || s.contains("allocation-size-too-big")
        || s.contains("asan")
        || s.contains("sanitizer")
    {
        CrashKind::Asan
    } else if s.contains("undefined") || s.contains("ubsan") {
        CrashKind::Ubsan
    } else if s.contains("segv")
        || s.contains("segmentation")
        || s.contains("access-violation")
        || control_flow_violation(short)
    {
        CrashKind::Segv
    } else if s.contains("abort") || s.contains("assert") {
        CrashKind::Abort
    } else {
        CrashKind::Other
    }
}

/// The subset of the `.casrep` JSON we consume.
#[derive(serde::Deserialize)]
struct RawCasrep {
    #[serde(rename = "CrashSeverity")]
    crash_severity: Option<RawSeverity>,
    #[serde(rename = "CrashLine")]
    crash_line: Option<String>,
    #[serde(rename = "Stacktrace")]
    stacktrace: Option<Vec<String>>,
}

#[derive(serde::Deserialize)]
struct RawSeverity {
    #[serde(rename = "Type")]
    severity: Option<String>,
    #[serde(rename = "ShortDescription")]
    short_description: Option<String>,
}

/// Map a CASR severity `Type` string to [`CrashSeverity`].
#[must_use]
pub fn severity_from_str(s: &str) -> CrashSeverity {
    match s {
        "EXPLOITABLE" => CrashSeverity::Exploitable,
        "PROBABLY_EXPLOITABLE" => CrashSeverity::ProbablyExploitable,
        "NOT_EXPLOITABLE" => CrashSeverity::NotExploitable,
        _ => CrashSeverity::Undefined,
    }
}

/// Parse a CASR `.casrep` JSON document into a [`CasrReport`].
///
/// Missing fields degrade gracefully (empty strings / `Undefined`); only
/// malformed JSON is an error. A crash line CASR left as a module offset is
/// replaced by the first source frame of the stack (see `source_crash_line`).
///
/// # Errors
/// Returns the `serde_json` error if `json` is not valid JSON.
pub fn parse_casrep(json: &str) -> Result<CasrReport, serde_json::Error> {
    let raw: RawCasrep = serde_json::from_str(json)?;
    let severity_obj = raw.crash_severity;
    let stack = raw.stacktrace.unwrap_or_default();
    Ok(CasrReport {
        severity: severity_obj
            .as_ref()
            .and_then(|s| s.severity.as_deref())
            .map_or(CrashSeverity::Undefined, severity_from_str),
        severity_short: severity_obj
            .and_then(|s| s.short_description)
            .unwrap_or_default(),
        crashline: source_crash_line(raw.crash_line.unwrap_or_default(), &stack),
        stack,
        cluster: None,
    })
}

/// CASR's crash line, or, when CASR could only name a module offset
/// (`[dir/]module+0xOFF`), the source location of the first stack frame that
/// names one and is not runtime code.
///
/// The offset is a faulting frame without debug info, such as an interceptor
/// linked into the binary (`fgets` in honggfuzz' `badcode1.c`). It sits in the
/// run's own directory and says nothing a reader can open; the caller's line
/// is the bug.
fn source_crash_line(crashline: String, stack: &[String]) -> String {
    let tail = crashline.rsplit('/').next().unwrap_or(&crashline);
    if !crate::dedup::is_module_offset(tail) {
        return crashline;
    }
    stack
        .iter()
        .find_map(|frame| frame_source_location(frame))
        .unwrap_or(crashline)
}

/// `file:line[:col]` of one stack frame line, as the frame printed it, when
/// the frame names a source line outside the runtime.
fn frame_source_location(text: &str) -> Option<String> {
    let frame = crate::frames::parse_frames(text).into_iter().next()?;
    if frame.line.is_none()
        || crate::frames::frame_origin(&frame) == crate::frames::FrameOrigin::Runtime
    {
        return None;
    }
    let file = frame.file?;
    let start = text.rfind(&file)?;
    text[start..].split_whitespace().next().map(str::to_owned)
}

/// The sanitizer report fields of a `.casrep`, in the order CASR fills them.
#[derive(serde::Deserialize)]
struct RawSanitizerReports {
    #[serde(rename = "AsanReport", default)]
    asan: Vec<String>,
    #[serde(rename = "UbsanReport", default)]
    ubsan: Vec<String>,
    #[serde(rename = "MsanReport", default)]
    msan: Vec<String>,
}

/// The sanitizer output CASR captured while it analyzed the crash, as one log.
///
/// This is the text the classification in the same report was derived from,
/// so a later replay can be compared against it. `None` when the document is
/// not a CASR report or carries no sanitizer output (a plain signal analyzed
/// under the debugger).
#[must_use]
pub fn casrep_sanitizer_log(json: &str) -> Option<String> {
    let raw: RawSanitizerReports = serde_json::from_str(json).ok()?;
    [raw.asan, raw.ubsan, raw.msan]
        .into_iter()
        .find(|lines| !lines.is_empty())
        .map(|lines| lines.join("\n"))
}

#[cfg(test)]
mod tests {
    #[test]
    fn casr_undefined_class_is_not_undefined_behavior() {
        // CASR's "Undefined" short description means it assigned no class;
        // UBSan findings carry their own descriptions.
        assert_eq!(
            super::kind_from_short("Undefined"),
            hf_core::crash::CrashKind::Other
        );
        assert_eq!(
            super::kind_from_short("UndefinedBehavior"),
            hf_core::crash::CrashKind::Ubsan
        );
    }

    use super::*;

    // A trimmed but realistic casr-san report for a heap overflow.
    const SAMPLE: &str = r##"{
        "ExecutablePath": "/work/fuzz_copy_chunk",
        "ProcCmdline": "/work/fuzz_copy_chunk crash-abc",
        "CrashSeverity": {
            "Type": "PROBABLY_EXPLOITABLE",
            "ShortDescription": "heap-buffer-overflow(write)",
            "Description": "Heap buffer overflow",
            "Explanation": ""
        },
        "CrashLine": "chunk.c:20:5",
        "Stacktrace": [
            "#0 0x4ff in copy_chunk chunk.c:20:5",
            "#1 0x5aa in LLVMFuzzerTestOneInput harness.c:10:5"
        ],
        "Source": ["  18 |", "  19 |", "  20 |    memcpy(buf, data + 1, n);"]
    }"##;

    /// A casrep whose crash line and stack are the given values.
    fn report_with(crashline: &str, stack: &[&str]) -> CasrReport {
        let json = serde_json::json!({ "CrashLine": crashline, "Stacktrace": stack });
        parse_casrep(&json.to_string()).unwrap()
    }

    /// honggfuzz' `badcode1.c` overflow: the faulting frame is a statically
    /// linked `fgets` interceptor without debug info, so CASR's crash line is a
    /// module offset in the run's directory. The bug is the caller's line.
    #[test]
    fn an_unsymbolized_crash_line_becomes_the_first_source_frame() {
        let report = report_with(
            "/work/runs/4420eb53/input/harness+0x52f88",
            &[
                "    #0 0xaaaaaaaf2f88 in fgets (/work/runs/4420eb53/input/harness+0x52f88) (BuildId: af8d04a0)",
                "    #1 0xaaaaaabb24f0 in output /work/targets/badcode1.c:15:8",
                "    #2 0xaaaaaabb21dc in LLVMFuzzerTestOneInput /work/harness.c:43:5",
            ],
        );
        assert_eq!(report.crashline, "/work/targets/badcode1.c:15:8");
    }

    #[test]
    fn a_source_frame_without_a_column_keeps_its_line() {
        let report = report_with(
            "harness+0x52f88",
            &[
                "#0 0x1 in fgets (/w/harness+0x52f88)",
                "#1 0x2 in parse /src/p.c:9",
            ],
        );
        assert_eq!(report.crashline, "/src/p.c:9");
    }

    #[test]
    fn runtime_frames_with_source_do_not_become_the_crash_line() {
        let report = report_with(
            "/work/runs/r/input/harness+0x10",
            &[
                "#0 0x1 in fgets (/work/runs/r/input/harness+0x10)",
                "#1 0x2 in __asan_memcpy /build/llvm/asan_interceptors.cpp:63:3",
                "#2 0x3 in decode /work/src/d.c:7:2",
            ],
        );
        assert_eq!(report.crashline, "/work/src/d.c:7:2");
    }

    #[test]
    fn a_crash_line_casr_symbolized_is_kept() {
        let report = report_with(
            "/work/src/a.c:3:1",
            &[
                "#0 0x1 in f /work/src/a.c:3:1",
                "#1 0x2 in g /work/src/b.c:4:1",
            ],
        );
        assert_eq!(report.crashline, "/work/src/a.c:3:1");
    }

    #[test]
    fn an_offset_without_any_source_frame_is_kept() {
        let report = report_with(
            "/work/runs/r/input/harness+0x10",
            &["#0 0x1 in fgets (/work/runs/r/input/harness+0x10)"],
        );
        assert_eq!(report.crashline, "/work/runs/r/input/harness+0x10");
    }

    #[test]
    fn parses_severity_line_and_stack() {
        let r = parse_casrep(SAMPLE).unwrap();
        assert_eq!(r.severity, CrashSeverity::ProbablyExploitable);
        assert_eq!(r.severity_short, "heap-buffer-overflow(write)");
        assert_eq!(r.crashline, "chunk.c:20:5");
        assert_eq!(r.stack.len(), 2);
        assert!(r.stack[0].contains("copy_chunk"));
    }

    #[test]
    fn the_sanitizer_report_of_a_casrep_is_returned_as_one_log() {
        let json = r#"{
            "CrashLine": "chunk.c:20:5",
            "AsanReport": [
                "==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1",
                "    #0 0x4ff in copy_chunk chunk.c:20:5"
            ],
            "UbsanReport": []
        }"#;
        assert_eq!(
            casrep_sanitizer_log(json).as_deref(),
            Some(
                "==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n    #0 0x4ff in copy_chunk chunk.c:20:5"
            )
        );
    }

    #[test]
    fn a_casrep_without_a_sanitizer_report_has_no_log() {
        assert_eq!(casrep_sanitizer_log(SAMPLE), None);
        assert_eq!(casrep_sanitizer_log(r#"{"AsanReport":[]}"#), None);
        assert_eq!(casrep_sanitizer_log("not json"), None);
    }

    #[test]
    fn missing_fields_degrade_to_undefined() {
        let r = parse_casrep("{}").unwrap();
        assert_eq!(r.severity, CrashSeverity::Undefined);
        assert!(r.severity_short.is_empty());
        assert!(r.stack.is_empty());
    }

    #[test]
    fn libfuzzer_and_afl_commands_differ() {
        let lf = casr_command(
            EngineKind::LibFuzzer,
            "/work/fuzz_t",
            "/work/out",
            "/work/casr",
            30,
        );
        assert_eq!(lf[0], "casr-libfuzzer");
        assert!(lf.contains(&"/work/fuzz_t".to_owned()) && lf.contains(&"30".to_owned()));
        assert!(lf.ends_with(&["--".to_owned(), "/work/fuzz_t".to_owned()]));

        let hf = casr_command(
            EngineKind::Honggfuzz,
            "/work/fuzz_t",
            "/work/out",
            "/work/casr",
            30,
        );
        assert_eq!(hf[0], "casr-libfuzzer");

        let afl = casr_command(
            EngineKind::AflPlusPlus,
            "/work/fuzz_t",
            "/work/out",
            "/work/casr",
            30,
        );
        assert_eq!(afl[0], "casr-afl");
        assert!(afl.contains(&"--ignore-cmdline".to_owned()));
        assert_eq!(afl.last().unwrap(), "@@");
        for command in [&afl, &lf, &hf] {
            assert!(command.windows(2).any(|pair| pair == ["-t", "30"]));
            assert!(command.windows(2).any(|pair| pair == ["-j", "2"]));
        }
    }

    #[test]
    fn cluster_id_from_casrep_path() {
        use std::path::Path;
        assert_eq!(
            cluster_from_path(Path::new("/work/casr_out/cl3/crash-abc.casrep")),
            Some(3)
        );
        assert_eq!(
            cluster_from_path(Path::new("/work/casr_out/cl12/x.casrep")),
            Some(12)
        );
        // No cluster directory -> None (falls back to signature dedup).
        assert_eq!(
            cluster_from_path(Path::new("/work/casr_out/crash-abc.casrep")),
            None
        );
        // A 'class' dir must not be mistaken for a cluster.
        assert_eq!(cluster_from_path(Path::new("/work/classes/x.casrep")), None);
    }

    #[test]
    fn kind_inference_from_short() {
        assert_eq!(
            kind_from_short("heap-buffer-overflow(write)"),
            CrashKind::Asan
        );
        assert_eq!(kind_from_short("SEGV on unknown address"), CrashKind::Segv);
        assert_eq!(kind_from_short("abort"), CrashKind::Abort);
        assert_eq!(kind_from_short("something else"), CrashKind::Other);
        for short in ["SourceAv", "SourceAvNearNull", "DestAv", "DestAvNearNull"] {
            assert_eq!(kind_from_short(short), CrashKind::Segv, "{short}");
        }
        for short in ["CallAv", "ReturnAv", "BranchAv", "SegFaultOnPc"] {
            assert_eq!(kind_from_short(short), CrashKind::Segv, "{short}");
        }
        for short in [
            "double-free",
            "bad-free",
            "invalid-free",
            "alloc-dealloc-mismatch",
            "new-delete-type-mismatch",
            "heap-buffer-underflow(read)",
            "stack-buffer-underflow",
            "negative-size-param",
            "memcpy-param-overlap",
            "allocation-size-too-big",
        ] {
            assert_eq!(kind_from_short(short), CrashKind::Asan, "{short}");
        }
        // Ahead of the `sanitizer` catch-all, which would read this as `ASan`.
        assert_eq!(
            kind_from_short("LeakSanitizer: detected memory leaks"),
            CrashKind::Leak
        );
        assert_eq!(
            kind_from_short("use-of-uninitialized-value"),
            CrashKind::Msan
        );
        assert_eq!(
            kind_from_short("ThreadSanitizer: data race"),
            CrashKind::Tsan
        );
    }

    #[test]
    fn an_access_violation_names_its_direction() {
        for (short, access) in [
            ("SourceAv", Some(FaultAccess::Read)),
            ("SourceAvNearNull", Some(FaultAccess::Read)),
            ("DestAv", Some(FaultAccess::Write)),
            ("DestAvNearNull", Some(FaultAccess::Write)),
            // Other violations of CASR's do not say read or write.
            ("AccessViolation", None),
            ("CallAv", None),
            ("heap-buffer-overflow(read)", None),
            ("", None),
        ] {
            assert_eq!(access_violation(short), access, "{short}");
        }
    }

    #[test]
    fn maps_all_severity_strings() {
        assert_eq!(severity_from_str("EXPLOITABLE"), CrashSeverity::Exploitable);
        assert_eq!(
            severity_from_str("NOT_EXPLOITABLE"),
            CrashSeverity::NotExploitable
        );
        assert_eq!(severity_from_str("UNDEFINED"), CrashSeverity::Undefined);
        assert_eq!(severity_from_str("garbage"), CrashSeverity::Undefined);
    }
}
