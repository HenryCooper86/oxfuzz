//! Location, stack and origin of findings from the managed-language engines.
//!
//! The three logs are the replay output of the findings the 2026-12-15 walk of
//! release 0.9.16 stored for the examples Atheris, Jazzer and Jazzer.js
//! publish, taken from the retained triage prompts.

use hf_core::crash::{CrashKind, CrashOrigin, FaultFrame};
use hf_crash::{classify, crash_origin, fault_facts, fault_location};

/// Atheris 3.0.0, `example_fuzzers/fuzzing_example.py`.
const ATHERIS: &str = include_str!("fixtures/managed/atheris_fuzzing_example.txt");

/// Jazzer 0.30.0, its `ExamplePathTraversalFuzzer` example.
const JAZZER: &str = include_str!("fixtures/managed/jazzer_path_traversal.txt");

/// Jazzer.js 4.0.0, `examples/bug-detectors/path-traversal`. The detector
/// quotes the archive's bytes, line feeds included, so the message runs over
/// several lines.
const JAZZER_JS: &str = include!("fixtures/managed/jazzerjs_path_traversal.rs");

fn frame(function: &str, file: &str, line: u32, harness: bool) -> FaultFrame {
    FaultFrame {
        function: function.to_owned(),
        file: file.to_owned(),
        line,
        harness,
    }
}

fn stack(log: &str) -> Vec<FaultFrame> {
    fault_facts(log).expect("the trace is read").access_frames
}

#[test]
fn a_python_traceback_locates_the_raise_in_the_project() {
    assert_eq!(
        fault_location(ATHERIS, None),
        Some(("example_library.py".to_owned(), 19))
    );
    assert_eq!(crash_origin(ATHERIS), CrashOrigin::Target);
    let facts = fault_facts(ATHERIS).expect("the trace is read");
    assert_eq!(facts.class, "RuntimeError");
    assert_eq!(
        facts.access_frames,
        [
            frame("CodeBeingFuzzed", "example_library.py", 19, false),
            frame("TestOneInput", "fuzzing_example.py", 45, false),
        ],
        "innermost first; the project's own TestOneInput is code under test"
    );
    assert!(facts.allocation_frames.is_empty() && facts.free_frames.is_empty());
    assert_eq!(
        (facts.access, facts.region, facts.detail),
        (None, None, None)
    );
}

#[test]
fn a_java_stack_trace_locates_the_throw_in_the_project() {
    assert_eq!(
        fault_location(JAZZER, None),
        Some((
            "com/example/ExamplePathTraversalFuzzerHooks.java".to_owned(),
            49
        ))
    );
    assert_eq!(crash_origin(JAZZER), CrashOrigin::Target);
    let facts = fault_facts(JAZZER).expect("the trace is read");
    assert_eq!(
        facts.class,
        "com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh"
    );
    assert_eq!(
        facts.access_frames,
        [
            frame(
                "com.example.ExamplePathTraversalFuzzerHooks.fileConstructorHook",
                "com/example/ExamplePathTraversalFuzzerHooks.java",
                49,
                false
            ),
            frame(
                "com.example.ExamplePathTraversalFuzzer.uploadFile",
                "com/example/ExamplePathTraversalFuzzer.java",
                37,
                false
            ),
            frame(
                "com.example.ExamplePathTraversalFuzzer.fuzzerTestOneInput",
                "com/example/ExamplePathTraversalFuzzer.java",
                31,
                false
            ),
            frame(
                "OxfuzzFuzzTarget.fuzzerTestOneInput",
                "OxfuzzFuzzTarget.java",
                7,
                true
            ),
        ],
        "down to the generated harness class"
    );
}

#[test]
fn a_node_stack_trace_locates_the_call_in_the_project() {
    assert_eq!(
        fault_location(JAZZER_JS, None),
        Some(("fuzz.js".to_owned(), 35))
    );
    assert_eq!(crash_origin(JAZZER_JS), CrashOrigin::Target);
    let facts = fault_facts(JAZZER_JS).expect("the trace is read");
    assert_eq!(facts.class, "Path Traversal");
    assert_eq!(
        facts.access_frames,
        [frame("<anonymous>", "fuzz.js", 35, false)],
        "`node:path` is the runtime's"
    );
}

/// The location is new; what the findings are filed under is not. These are
/// the signatures release 0.9.16 stored for the three findings.
#[test]
fn the_stored_findings_keep_their_kind_and_signature() {
    for (log, signature) in [
        (
            ATHERIS,
            "5a84aa28510a8d21d93a9ccdaa81ede9b6eec7a71e4090051373fe67590d4c1c",
        ),
        (
            JAZZER,
            "daf9e3038dc19aa4a36c0e2403238208cccddd8abde65236f434f47f93817eeb",
        ),
        (
            JAZZER_JS,
            "c3f73aa8b35e92e16f4e7dd98227ed6f765caa578d31d3ab80ef0af938bf93aa",
        ),
    ] {
        let (kind, signed, _) = classify(log);
        assert_eq!(kind, CrashKind::Panic);
        assert_eq!(signed, signature);
    }
}

/// A replay loads the project from the workspace mount, a run from its
/// retained copy. Both name the same project file.
#[test]
fn a_workspace_path_and_a_retained_path_are_one_project_file() {
    let python_run = "/work/runs/3636d29c-41fc-4010-af0b-c6279039ec1d/input/source-context/";
    let replayed = ATHERIS.replace(python_run, "/work/");
    assert_ne!(replayed, ATHERIS);
    assert_eq!(stack(&replayed), stack(ATHERIS));

    let node_run = "/work/runs/01cc799c-39ea-46b1-9e67-2275d8d8e208/input/source-context/";
    let replayed = JAZZER_JS.replace(&format!("at {node_run}"), "at file:///work/");
    assert_ne!(replayed, JAZZER_JS);
    assert_eq!(stack(&replayed), stack(JAZZER_JS));

    // A project directory of the same name is not the retained copy.
    let nested = ATHERIS.replace(
        &format!("{python_run}example_library.py"),
        "/work/lib/source-context/example_library.py",
    );
    assert_eq!(
        fault_location(&nested, None),
        Some(("lib/source-context/example_library.py".to_owned(), 19))
    );
}

/// An exception the generated harness raises is the harness's, as for a
/// native harness.
#[test]
fn a_fault_in_the_generated_harness_is_a_harness_defect() {
    let python = " === Uncaught Python exception: ===\n\
        TypeError: a bytes-like object is required, not 'str'\n\
        Traceback (most recent call last):\n\
        \x20 File \"/work/runs/7d0c/input/harness\", line 17, in TestOneInput\n\
        \x20   oxfuzz_target.parse(data.decode())\n\
        TypeError: a bytes-like object is required, not 'str'\n";
    assert_eq!(crash_origin(python), CrashOrigin::Harness);
    assert_eq!(fault_location(python, None), None);
    assert_eq!(
        stack(python),
        [frame("TestOneInput", "runs/7d0c/input/harness", 17, true)]
    );

    let java = "== Java Exception: java.lang.NullPointerException\n\
        \tat OxfuzzFuzzTarget.fuzzerTestOneInput(OxfuzzFuzzTarget.java:5)\n\
        == libFuzzer crashing input ==\n";
    assert_eq!(crash_origin(java), CrashOrigin::Harness);
    assert_eq!(fault_location(java, None), None);

    // A run's log, with libFuzzer's status line before the report.
    let javascript = "#2\tINITED cov: 4 ft: 4 corp: 1/1b exec/s: 0 rss: 176Mb\n\
        ==7== Uncaught Exception: TypeError: data.at is not a function\n\
        \x20   at fuzz (file:///tmp/oxfuzz-harness.mjs:19:17)\n\
        \x20   at /opt/jazzerjs/node_modules/@jazzer.js/core/core.ts:403:15\n\
        MS: 1 ChangeBit-; base unit: 11ec\n";
    assert_eq!(crash_origin(javascript), CrashOrigin::Harness);
    assert_eq!(fault_location(javascript, None), None);
    assert_eq!(fault_facts(javascript).unwrap().class, "TypeError");
}

/// Frames of the interpreter, the JDK and the engines name no layer of the
/// project, so a trace made of them alone attributes nothing.
#[test]
fn runtime_and_engine_frames_are_not_project_frames() {
    let python = "Traceback (most recent call last):\n\
        \x20 File \"<frozen runpy>\", line 291, in run_path\n\
        \x20 File \"/usr/local/lib/python3.12/dist-packages/atheris/import_hook.py\", line 12, in load\n\
        \x20 File \"/usr/lib/python3.12/json/decoder.py\", line 355, in raw_decode\n\
        json.decoder.JSONDecodeError: Expecting value\n";
    assert_eq!(crash_origin(python), CrashOrigin::Unknown);
    assert_eq!(fault_location(python, None), None);
    assert_eq!(fault_facts(python), None);

    // The runtime's frames above the project's are skipped, not the trace.
    let through_json = "Traceback (most recent call last):\n\
        \x20 File \"/work/pkg/config.py\", line 9, in load\n\
        \x20   return json.loads(text)\n\
        \x20          ^^^^^^^^^^^^^^^^\n\
        \x20 File \"/usr/lib/python3.12/json/decoder.py\", line 355, in raw_decode\n\
        \x20   raise JSONDecodeError(\"Expecting value\", s, err.value) from None\n\
        json.decoder.JSONDecodeError: Expecting value: line 1 column 1 (char 0)\n";
    assert_eq!(crash_origin(through_json), CrashOrigin::Target);
    assert_eq!(
        fault_location(through_json, None),
        Some(("pkg/config.py".to_owned(), 9))
    );
    assert_eq!(
        fault_facts(through_json).unwrap().class,
        "json.decoder.JSONDecodeError"
    );

    let java = "== Java Exception: com.code_intelligence.jazzer.api.FuzzerSecurityIssueHigh: Output contains </script\n\
        \tat com.code_intelligence.jazzer.sanitizers.FilePathTraversal.check(FilePathTraversal.java:120)\n\
        \tat java.base/java.io.File.<init>(File.java:277)\n\
        \tat java.base/jdk.internal.reflect.DirectMethodHandleAccessor.invoke(DirectMethodHandleAccessor.java:103)\n\
        \tat com.example.JsonSanitizer.sanitize(JsonSanitizer.java:310)\n\
        \tat com.example.Outer$Inner.run(Outer.java:12)\n\
        \tat com.example.Native.call(Native Method)\n\
        \tat OxfuzzFuzzTarget.fuzzerTestOneInput(OxfuzzFuzzTarget.java:7)\n\
        == libFuzzer crashing input ==\n";
    assert_eq!(crash_origin(java), CrashOrigin::Target);
    assert_eq!(
        stack(java),
        [
            frame(
                "com.example.JsonSanitizer.sanitize",
                "com/example/JsonSanitizer.java",
                310,
                false
            ),
            frame(
                "com.example.Outer$Inner.run",
                "com/example/Outer.java",
                12,
                false
            ),
            frame(
                "OxfuzzFuzzTarget.fuzzerTestOneInput",
                "OxfuzzFuzzTarget.java",
                7,
                true
            ),
        ],
        "a frame without a source line is not stored"
    );

    let javascript = "==22== Uncaught Exception: RangeError: bad prefix 4\n\
        \x20   at new Promise (<anonymous>)\n\
        \x20   at processTicksAndRejections (node:internal/process/task_queues:104:5)\n\
        \x20   at /work/node_modules/@jazzer.js/core/core.ts:403:15\n\
        \x20   at async Module.decode (file:///work/esm/codec.js:13:13)\n\
        \x20   at fuzz (file:///tmp/oxfuzz-harness.mjs:19:17)\n\
        Executed /work/out/crash-ed69 in 0 ms\n";
    assert_eq!(crash_origin(javascript), CrashOrigin::Target);
    assert_eq!(
        stack(javascript),
        [
            frame("Module.decode", "esm/codec.js", 13, false),
            frame("fuzz", "/tmp/oxfuzz-harness.mjs", 19, true),
        ]
    );
}

/// The exception that ended the run is the last one Python prints, and the one
/// Jazzer reports, not what it was raised from.
#[test]
fn the_reported_exception_is_located_not_its_cause() {
    let python = "Traceback (most recent call last):\n\
        \x20 File \"/work/pkg/table.py\", line 4, in lookup\n\
        \x20   return table[key]\n\
        KeyError: 7\n\
        \n\
        During handling of the above exception, another exception occurred:\n\
        \n\
        Traceback (most recent call last):\n\
        \x20 File \"/work/pkg/api.py\", line 30, in get\n\
        \x20   return lookup(key)\n\
        \x20 File \"/work/pkg/table.py\", line 6, in lookup\n\
        \x20   raise LookupFailed(key)\n\
        pkg.table.LookupFailed: 7\n";
    assert_eq!(
        fault_location(python, None),
        Some(("pkg/table.py".to_owned(), 6))
    );
    assert_eq!(fault_facts(python).unwrap().class, "pkg.table.LookupFailed");

    let java = "== Java Exception: java.lang.IllegalStateException: decode failed\n\
        \tat com.example.Codec.decode(Codec.java:40)\n\
        \tat OxfuzzFuzzTarget.fuzzerTestOneInput(OxfuzzFuzzTarget.java:7)\n\
        Caused by: java.lang.ArithmeticException: / by zero\n\
        \tat com.example.Codec.ratio(Codec.java:12)\n\
        \t... 2 more\n\
        == libFuzzer crashing input ==\n";
    assert_eq!(
        fault_location(java, None),
        Some(("com/example/Codec.java".to_owned(), 40))
    );
}

/// The program writes the message. Lines of it that look like frames are not
/// the stack the runtime printed after it.
#[test]
fn frame_like_lines_of_a_message_are_not_the_stack() {
    let java = "== Java Exception: com.example.Rejected: unexpected input\n\
        \tat forged.Elsewhere.run(Elsewhere.java:1)\n\
        end of message\n\
        \tat com.example.Parser.parse(Parser.java:64)\n\
        \tat OxfuzzFuzzTarget.fuzzerTestOneInput(OxfuzzFuzzTarget.java:6)\n\
        DEDUP_TOKEN: 7304058fe7f522b1\n\
        \tat noise.After.report(After.java:1)\n";
    assert_eq!(
        fault_location(java, None),
        Some(("com/example/Parser.java".to_owned(), 64))
    );

    let javascript = "==7== Uncaught Exception: Error: first line\n\
        \x20   at forged (/work/src/elsewhere.js:1:1)\n\
        second line\n\
        \x20   at decode (/work/src/frames.js:5:25)\n\
        \x20   at fuzz (file:///tmp/oxfuzz-harness.mjs:27:17)\n\
        Executed /work/out/crash-1 in 1 ms\n\
        \x20   at noise (/work/src/after.js:1:1)\n";
    assert_eq!(
        fault_location(javascript, None),
        Some(("src/frames.js".to_owned(), 5))
    );

    let python = "Traceback (most recent call last):\n\
        \x20 File \"/work/pkg/parse.py\", line 8, in parse\n\
        \x20   raise ValueError(text)\n\
        ValueError: bad\n\
        \x20 File \"/work/pkg/forged.py\", line 1, in forged\n";
    assert_eq!(
        fault_location(python, None),
        Some(("pkg/parse.py".to_owned(), 8))
    );
}

/// A line that is not exactly a frame is left out rather than guessed at.
#[test]
fn a_malformed_frame_is_skipped() {
    let python = "Traceback (most recent call last):\n\
        \x20 File \"/work/pkg/parse.py\", line 8, in parse\n\
        \x20 File \"/work/pkg/deep.py\", line 99999999999, in deep\n\
        \x20 File \"/work/pkg/zero.py\", line 0, in zero\n\
        \x20 File \"../../etc/passwd\", line 1, in relative\n\
        \x20 File \"/work/pkg/../../etc/passwd\", line 1, in escaping\n\
        ValueError: bad\n";
    assert_eq!(
        stack(python),
        [frame("parse", "pkg/parse.py", 8, false)],
        "a line number that does not parse, a line 0 and a path that leaves \
         the project name no project line"
    );

    let java = "== Java Exception: java.lang.Error\n\
        \tat com.example.A.run(A.java:x)\n\
        \tat com.example.B.run(../B.java:3)\n\
        \tat com.example.C.run(C.java:4) trailing\n\
        \tat com.example.D.run(D.java:5)\n\
        == libFuzzer crashing input ==\n";
    assert_eq!(
        stack(java),
        [frame("com.example.D.run", "com/example/D.java", 5, false)]
    );

    let javascript = "==7== Uncaught Exception: Error: x\n\
        \x20   at a (/work/src/a.js:1)\n\
        \x20   at b (/work/src/../../etc/b.js:2:2)\n\
        \x20   at c (/work/src/c.js:3:3)\n\
        Executed /work/out/crash-1 in 1 ms\n";
    assert_eq!(stack(javascript), [frame("c", "src/c.js", 3, false)]);
}

/// The log is untrusted and bounded by its reader; the trace parser has its
/// own limits and gives up past them instead of reading on.
#[test]
fn an_oversized_trace_is_bounded() {
    use std::fmt::Write as _;

    let mut deep = String::from("Traceback (most recent call last):\n");
    for line in 1..=20_000 {
        let _ = writeln!(deep, "  File \"/work/pkg/deep.py\", line {line}, in f");
    }
    deep.push_str("RecursionError: maximum recursion depth exceeded\n");
    assert_eq!(fault_facts(&deep), None);
    assert_eq!(crash_origin(&deep), CrashOrigin::Unknown);

    let long_path = format!("/work/{}.py", "a".repeat(600));
    let python = format!(
        "Traceback (most recent call last):\n\
         \x20 File \"/work/pkg/api.py\", line 3, in get\n\
         \x20 File \"{long_path}\", line 4, in inner\n\
         ValueError: bad\n"
    );
    assert_eq!(
        stack(&python),
        [frame("get", "pkg/api.py", 3, false)],
        "half a path names the wrong file, so the frame is dropped"
    );
    let long_name = "n".repeat(300);
    let javascript = format!(
        "==7== Uncaught Exception: Error: x\n\
         \x20   at {long_name} (/work/src/a.js:1:1)\n\
         Executed /work/out/crash-1 in 1 ms\n"
    );
    assert_eq!(stack(&javascript)[0].function.chars().count(), 80);
}

/// A sanitizer's report in the same log is the fault; its frames decide.
#[test]
fn a_sanitizer_report_outranks_a_managed_trace() {
    let log = format!(
        "{ATHERIS}==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000118\n\
         READ of size 1 at 0x602000000118 thread T0\n\
         \x20   #0 0x4f1a2b in decode /work/ext/codec.c:88:11\n\
         \x20   #1 0x51b3c4 in LLVMFuzzerTestOneInput /work/harness.c:14:5\n"
    );
    assert_eq!(
        fault_location(&log, None),
        Some(("/work/ext/codec.c".to_owned(), 88))
    );
    assert_eq!(fault_facts(&log).unwrap().class, "heap-buffer-overflow");
}
