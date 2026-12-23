//! Fault facts parsed from reports real sanitizer builds printed.
//!
//! The `c_ares_*` and `libexif_*` fixtures come from campaigns against those
//! projects; the others from small programs built with clang in the sandbox
//! image. Only the shadow-memory dumps were removed.

use hf_core::crash::{FaultAccess, FaultFacts, FaultPosition, FaultRegion, FaultRegionKind};
use hf_crash::fault_facts;

fn facts(log: &str) -> FaultFacts {
    fault_facts(log).expect("the fixture describes a sanitizer fault")
}

/// `function:file-name:line` of each frame, with harness frames marked.
fn sites(frames: &[hf_core::crash::FaultFrame]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| {
            let file = frame.file.rsplit('/').next().unwrap_or_default();
            let mark = if frame.harness { "!" } else { "" };
            format!("{mark}{}:{file}:{}", frame.function, frame.line)
        })
        .collect()
}

#[test]
fn a_heap_overflow_names_the_write_the_region_and_who_allocated_it() {
    let facts = facts(include_str!("fixtures/sanitizer/c_ares_heap_write.txt"));
    assert_eq!(facts.class, "heap-buffer-overflow");
    assert_eq!(facts.access, Some(FaultAccess::Write));
    assert_eq!(facts.access_size, Some(11));
    assert_eq!(
        facts.region,
        Some(FaultRegion {
            kind: FaultRegionKind::Heap,
            name: None,
            size: 29,
            position: FaultPosition::After,
            distance: 0,
            engine_input: false,
        })
    );
    assert_eq!(
        sites(&facts.access_frames),
        [
            "ares_create_query:ares_create_query.c:201",
            "!LLVMFuzzerTestOneInput:harness.c:26"
        ]
    );
    assert_eq!(
        sites(&facts.allocation_frames),
        [
            "ares_create_query:ares_create_query.c:133",
            "!LLVMFuzzerTestOneInput:harness.c:26"
        ]
    );
    assert!(facts.free_frames.is_empty());
    assert!(!facts.near_null);
}

/// libFuzzer hands the target its own heap copy of the input, so an over-read
/// of that buffer is an over-read of the fuzz input itself.
#[test]
fn a_region_the_engine_allocated_is_the_fuzz_input() {
    let facts = facts(include_str!("fixtures/sanitizer/libexif_heap_read.txt"));
    assert_eq!(facts.access, Some(FaultAccess::Read));
    assert_eq!(facts.access_size, Some(1));
    let region = facts.region.expect("a heap region");
    assert_eq!((region.size, region.distance), (8, 0));
    assert!(region.engine_input);
    assert!(facts.allocation_frames.is_empty());
}

#[test]
fn a_use_after_free_names_the_free_and_the_allocation_separately() {
    let facts = facts(include_str!("fixtures/sanitizer/use_after_free.txt"));
    assert_eq!(facts.class, "heap-use-after-free");
    let region = facts.region.expect("a heap region");
    assert_eq!(region.position, FaultPosition::Inside);
    assert_eq!((region.size, region.distance), (8, 3));
    assert_eq!(sites(&facts.access_frames)[0], "use_after:t.c:13");
    assert_eq!(sites(&facts.free_frames)[0], "drop:t.c:12");
    assert_eq!(sites(&facts.allocation_frames)[0], "make:t.c:11");
}

#[test]
fn a_double_free_is_named_without_the_word_attempting() {
    let facts = facts(include_str!("fixtures/sanitizer/double_free.txt"));
    assert_eq!(facts.class, "double-free");
    assert_eq!(facts.access, None);
    assert_eq!(
        sites(&facts.access_frames)[..2],
        ["drop:t.c:12", "twice:t.c:14"]
    );
    assert_eq!(sites(&facts.free_frames)[1], "twice:t.c:14");
}

#[test]
fn a_stack_overflow_names_the_variable() {
    let facts = facts(include_str!("fixtures/sanitizer/stack_overflow_write.txt"));
    assert_eq!(facts.class, "stack-buffer-overflow");
    assert_eq!(facts.access_size, Some(20));
    assert_eq!(
        facts.region,
        Some(FaultRegion {
            kind: FaultRegionKind::Stack,
            name: Some("name".to_owned()),
            size: 16,
            position: FaultPosition::After,
            distance: 0,
            engine_input: false,
        })
    );
    // The frame that owns the variable is not a second access frame.
    assert_eq!(
        sites(&facts.access_frames),
        ["fill_stack:t.c:8", "main:t.c:22"]
    );
}

#[test]
fn a_global_overflow_names_the_variable() {
    let facts = facts(include_str!("fixtures/sanitizer/global_overflow.txt"));
    assert_eq!(
        facts.region,
        Some(FaultRegion {
            kind: FaultRegionKind::Global,
            name: Some("table".to_owned()),
            size: 16,
            position: FaultPosition::After,
            distance: 4,
            engine_input: false,
        })
    );
}

#[test]
fn an_underflow_lies_before_its_region() {
    let facts = facts(include_str!("fixtures/sanitizer/heap_underflow.txt"));
    let region = facts.region.expect("a heap region");
    assert_eq!(region.position, FaultPosition::Before);
    assert_eq!((region.size, region.distance), (8, 2));
}

/// Older compiler runtimes print the side as a direction.
#[test]
fn the_older_left_and_right_wording_is_read() {
    let after = facts(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2\n\
         READ of size 1 at 0x1 thread T0\n\
         0x1 is located 3 bytes to the right of 8-byte region [0x1,0x9)\n",
    );
    let region = after.region.expect("a heap region");
    assert_eq!(
        (region.position, region.distance),
        (FaultPosition::After, 3)
    );
    let before = facts(
        "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2\n\
         0x1 is located 2 bytes to the left of 8-byte region [0x1,0x9)\n",
    );
    assert_eq!(
        before.region.expect("a heap region").position,
        FaultPosition::Before
    );
}

#[test]
fn a_null_read_is_told_apart_from_a_wild_read() {
    let null = facts(include_str!("fixtures/sanitizer/null_read.txt"));
    assert_eq!(null.class, "SEGV");
    assert_eq!(null.access, Some(FaultAccess::Read));
    assert!(null.near_null);
    assert!(null.region.is_none());

    let wild = facts(include_str!("fixtures/sanitizer/libexif_wild_read.txt"));
    assert_eq!(wild.access, Some(FaultAccess::Read));
    assert!(!wild.near_null);
    assert_eq!(
        sites(&wild.access_frames)[0],
        "exif_get_sshort:exif-utils.c:94"
    );
}

#[test]
fn undefined_behavior_keeps_the_sanitizers_explanation() {
    let facts = facts(include_str!("fixtures/sanitizer/ubsan_signed_overflow.txt"));
    assert_eq!(facts.class, "undefined-behavior");
    assert_eq!(
        facts.detail.as_deref(),
        Some("signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'")
    );
    assert_eq!(sites(&facts.access_frames)[0], "add:t.c:17");
}

#[test]
fn an_uninitialized_read_names_where_the_memory_came_from() {
    let facts = facts(include_str!("fixtures/sanitizer/msan_heap_origin.txt"));
    assert_eq!(facts.class, "use-of-uninitialized-value");
    assert_eq!(
        sites(&facts.access_frames),
        ["uninit:t.c:18", "main:t.c:28"]
    );
    assert_eq!(sites(&facts.allocation_frames)[0], "uninit:t.c:18");
}

#[test]
fn a_leak_names_its_total_and_the_allocation() {
    let facts = facts(include_str!("fixtures/sanitizer/libexif_leak.txt"));
    assert_eq!(facts.class, "memory-leak");
    assert_eq!(
        facts.detail.as_deref(),
        Some("424 byte(s) leaked in 13 allocation(s)")
    );
    assert!(facts.access_frames.is_empty());
    assert_eq!(
        sites(&facts.allocation_frames)[0],
        "exif_mem_alloc_func:exif-mem.c:15"
    );
}

#[test]
fn text_without_a_sanitizer_report_yields_no_facts() {
    for log in [
        "",
        "Execution successful.",
        "TIFFReadDirectory: IO error during reading of \"Compression\".",
        "tomllib.TOMLDecodeError: Invalid statement (at line 1, column 1)",
    ] {
        assert!(fault_facts(log).is_none(), "{log}");
    }
}

/// The log is untrusted output of the fuzzed program.
#[test]
fn hostile_text_is_bounded_and_never_panics() {
    let long = "x".repeat(50_000);
    let facts = facts(&format!(
        "==1==ERROR: AddressSanitizer: {long} on address 0x1\n\
         READ of size 99999999999999999999999999 at 0x1\n\
         0x1 is located 99999999999999999999999999 bytes after 8-byte region [0x1,0x9)\n\
         #0 0x1 in {long} /work/{long}.c:99999999999999\n"
    ));
    assert!(facts.class.len() <= 80);
    assert_eq!(facts.access_size, None);
    assert!(facts.region.is_none());
    assert!(facts.access_frames.is_empty());
}

/// The program prints to the same stream before it faults.
#[test]
fn program_output_before_the_report_is_not_read_as_the_report() {
    let facts = facts(&format!(
        "SUMMARY: 3 records\nkey is located 9 bytes after 4-byte region\n\
         READ of size 7 at 0x0\n{}",
        include_str!("fixtures/sanitizer/c_ares_heap_write.txt")
    ));
    assert_eq!(facts.access_size, Some(11));
    assert_eq!(facts.region.as_ref().map(|region| region.size), Some(29));
    assert_eq!(facts.access_frames.len(), 2);
}

#[test]
fn a_readable_report_drops_frames_that_name_no_source() {
    let log = include_str!("fixtures/sanitizer/c_ares_heap_write.txt");
    let report = hf_crash::readable_report(log, 40).unwrap();
    assert!(report.contains("ares_create_query.c:201"), "{report}");
    assert!(report.contains("ares_create_query.c:133"), "{report}");
    assert!(report.lines().last().unwrap().starts_with("SUMMARY:"));
    for hidden in ["BuildId", "+0x", "fuzzer::Fuzzer"] {
        assert!(!report.contains(hidden), "{hidden}: {report}");
    }
    assert_eq!(
        hf_crash::readable_report(log, 2).unwrap().lines().count(),
        2
    );
    assert_eq!(hf_crash::readable_report("exited 0", 40), None);
}

/// Both aborts are raised below the same three libFuzzer frames.
#[test]
fn the_project_stack_tells_aborts_and_leaks_apart() {
    let lines = |log: &str| {
        hf_crash::project_stack(log)
            .iter()
            .map(|frame| format!("{}:{}", frame.function, frame.line))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        lines(include_str!("fixtures/sanitizer/libfuzzer_abort_first.txt")),
        ["parse:15", "LLVMFuzzerTestOneInput:5"]
    );
    assert_eq!(
        lines(include_str!(
            "fixtures/sanitizer/libfuzzer_abort_second.txt"
        )),
        ["parse:16", "LLVMFuzzerTestOneInput:5"]
    );
    assert_eq!(
        lines(include_str!("fixtures/sanitizer/libfuzzer_leak.txt")),
        ["leak:8", "parse:13", "LLVMFuzzerTestOneInput:5"]
    );
    // Text the program printed before the report is not part of it.
    let echoed = format!(
        "    #0 0x1 in fake /work/fake.c:1:1\n{}",
        include_str!("fixtures/sanitizer/libfuzzer_abort_first.txt")
    );
    assert_eq!(lines(&echoed)[0], "parse:15");
    assert!(lines("#0 0x1 in parse /work/parse.c:1:1\nAborted\n").is_empty());
}

/// libFuzzer reports an allocation above its limit itself, not through a
/// sanitizer: the allocator's and its own frames lead, and the program's
/// follow a blank line after the header (fuzz-sandbox 0.2.4, 2026-12-23).
/// The report gave no project frames, so nothing told one such allocation
/// from another.
#[test]
fn the_project_stack_of_an_out_of_memory_report_is_its_allocation_site() {
    let log = include_str!("fixtures/sanitizer/libfuzzer_out_of_memory.txt");
    let frames: Vec<String> = hf_crash::project_stack(log)
        .iter()
        .map(|frame| format!("{}:{}", frame.function, frame.line))
        .collect();
    assert_eq!(frames, ["LLVMFuzzerTestOneInput:10"]);
}
