//! Tests for crash classification and ingestion.

use hf_core::crash::CrashKind;
use hf_crash::{classify, ingest};
use std::fs;
use tempfile::TempDir;
use uuid::Uuid;

const ASAN_LOG: &str = r"==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000034
READ of size 1 at 0x602000000034 thread T0
    #0 0x4f2a80 in parse_string src/json.c:14:20
    #1 0x4f3c10 in parse_value_inner src/json.c:58:12
    #2 0x4f4a20 in parse_value src/json.c:150:5
    #3 0x4f5a30 in LLVMFuzzerTestOneInput fuzz_parse_value.c:8:5
    #4 0x7f8a2b3c4d5e in main
";

const SEGV_LOG: &str = r"==99999==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
PC: 0x4f2a80 bp: 0x7ffd sp: 0x7ffd
    #0 0x4f2a80 in parse_value src/json.c:150:5
    #1 0x4f5a30 in LLVMFuzzerTestOneInput fuzz_parse_value.c:8:5
";

const TIMEOUT_LOG: &str = r"ALARM: working on the last Unit for 1200 seconds
       timeout: 1200
";

#[test]
fn classify_asan_log() {
    let (kind, sig, summary) = classify(ASAN_LOG);
    assert_eq!(kind, CrashKind::Asan, "should classify as Asan");
    assert!(!sig.is_empty(), "stack signature should not be empty");
    assert!(
        summary.contains("heap-buffer-overflow"),
        "summary should contain the error type: {summary}"
    );
}

#[test]
fn classify_segv_log() {
    let (kind, _sig, _summary) = classify(SEGV_LOG);
    // SEGV could be classified as Segv or Asan depending on how ASan reports it.
    assert!(
        matches!(kind, CrashKind::Segv | CrashKind::Asan),
        "SEGV log should be Segv or Asan, got {kind:?}"
    );
}

#[test]
fn classify_timeout_log() {
    let (kind, _sig, _summary) = classify(TIMEOUT_LOG);
    assert_eq!(kind, CrashKind::Timeout, "should classify as Timeout");
}

#[test]
fn asan_report_mentioning_timeout_in_the_stack_stays_asan() {
    // A heap-buffer-overflow whose path/symbols contain "timeout" must not be
    // relabeled: the timeout token is stack content, not a fuzzer verdict.
    let log = r"==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000034
READ of size 1 at 0x602000000034 thread T0
    #0 0x4f2a80 in handle_timeout net/timeout.c:14:20
    #1 0x4f3c10 in parse_value src/json.c:58:12
SUMMARY: AddressSanitizer: heap-buffer-overflow net/timeout.c:14:20 in handle_timeout
";
    let (kind, _sig, _summary) = classify(log);
    assert_eq!(
        kind,
        CrashKind::Asan,
        "an incidental 'timeout' in the stack must not relabel an ASan report"
    );
}

#[test]
fn libfuzzer_timeout_headline_classifies_as_timeout() {
    // libFuzzer's own timeout verdict, on an ASan-instrumented binary (the
    // stack mentions __asan), is a Timeout, not an ASan finding.
    let log = r"==12345==ERROR: libFuzzer: timeout after 61 seconds
    #0 0x5a1b2c in __asan_report_load4 (/work/fuzz_bin+0x5a1b2c)
    #1 0x4f2a80 in parse_value src/json.c:150:5
SUMMARY: libFuzzer: timeout
";
    let (kind, _sig, _summary) = classify(log);
    assert_eq!(
        kind,
        CrashKind::Timeout,
        "libFuzzer's 'timeout after N seconds' verdict must classify as Timeout"
    );
}

#[test]
fn unresolved_frame_addresses_do_not_leak_into_the_signature() {
    // Two logs of the same crash from different processes: ASLR slides the
    // raw addresses of unresolved ("<unknown module>") frames, but the
    // signature must be identical or dedup sees two crashes.
    let log_a = r"==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
    #0 0x4f2a80 in parse_value src/json.c:150:5
    #1 0x00007f8a1b2c  (<unknown module>)
    #2 0x00007f8a9f10  (<unknown module>)
";
    let log_b = r"==1==ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
    #0 0x5b3c91 in parse_value src/json.c:150:5
    #1 0x000055f0beef99  (<unknown module>)
    #2 0x000055f0c01234  (<unknown module>)
";
    let (_, sig_a, _) = classify(log_a);
    let (_, sig_b, _) = classify(log_b);
    assert!(
        !sig_a.is_empty(),
        "frames are present, so a signature exists"
    );
    assert_eq!(
        sig_a, sig_b,
        "ASLR-slid addresses must not change the stack signature"
    );
}

#[test]
fn classify_empty_log_is_other() {
    let (kind, _sig, _summary) = classify("nothing interesting\n");
    assert_eq!(kind, CrashKind::Other);
}

#[test]
fn stack_signature_is_deterministic() {
    let (kind1, sig1, _) = classify(ASAN_LOG);
    let (kind2, sig2, _) = classify(ASAN_LOG);
    assert_eq!(kind1, kind2);
    assert_eq!(sig1, sig2, "same log -> same signature");
}

#[test]
fn ingest_finds_crash_artifacts() {
    let dir = TempDir::new().unwrap();
    let run_id = Uuid::new_v4();
    // Simulate libFuzzer crash artifacts.
    fs::write(dir.path().join("crash-abc"), b"crash input 1").unwrap();
    fs::write(dir.path().join("crash-def"), b"crash input 2").unwrap();
    fs::write(dir.path().join("log-abc.txt"), ASAN_LOG).unwrap();
    fs::write(dir.path().join("normal_file"), b"not a crash").unwrap();

    let crashes = ingest(dir.path(), run_id, Uuid::new_v4()).unwrap();
    assert_eq!(
        crashes.len(),
        2,
        "should find 2 crash artifacts, got {}",
        crashes.len()
    );
    assert!(crashes
        .iter()
        .all(|c| c.kind != CrashKind::Other || c.summary.is_empty()));
}

#[test]
fn ingest_finds_afl_nested_instance_crashes() {
    // Single-instance AFL++ (no -M/-S) nests crashes under out/default/crashes,
    // not out/crashes -- the ingester must walk into the instance directory.
    let dir = TempDir::new().unwrap();
    let crashes_dir = dir.path().join("default").join("crashes");
    fs::create_dir_all(&crashes_dir).unwrap();
    // Real AFL names carry ':' (id:000000,sig:06); NTFS rejects it and the
    // ingester treats crash names as opaque apart from README.txt, so portable
    // stand-ins keep this fixture writable everywhere.
    fs::write(crashes_dir.join("id_000000,sig_06,src_000000"), b"boom").unwrap();
    fs::write(crashes_dir.join("id_000001,sig_11,src_000001"), b"bang").unwrap();
    // AFL drops a README.txt in the crashes dir; it must not count as a crash.
    fs::write(crashes_dir.join("README.txt"), b"these are crashes").unwrap();

    let crashes = ingest(dir.path(), Uuid::new_v4(), Uuid::new_v4()).unwrap();
    assert_eq!(
        crashes.len(),
        2,
        "expected 2 nested AFL crashes, got {}",
        crashes.len()
    );
}

#[test]
fn ingest_empty_dir_returns_empty() {
    let dir = TempDir::new().unwrap();
    let crashes = ingest(dir.path(), Uuid::new_v4(), Uuid::new_v4()).unwrap();
    assert!(crashes.is_empty());
}

#[test]
fn ingest_finds_honggfuzz_crash_artifacts() {
    let dir = TempDir::new().unwrap();
    // honggfuzz names crash files SIG<signal>.PC.<...>.<ext> and writes a
    // HONGGFUZZ.REPORT.TXT alongside them.
    fs::write(
        dir.path()
            .join("SIGSEGV.PC.7ffff7a9c0c0.STACK.18d50d2e.CODE.1.ADDR.0.INSTR.mov.fuzz"),
        b"crashing input",
    )
    .unwrap();
    fs::write(dir.path().join("HONGGFUZZ.REPORT.TXT"), ASAN_LOG).unwrap();
    fs::write(dir.path().join("input.fuzz"), b"not a crash").unwrap();

    let crashes = ingest(dir.path(), Uuid::new_v4(), Uuid::new_v4()).unwrap();
    assert_eq!(
        crashes.len(),
        1,
        "should find the honggfuzz SIG-prefixed crash, got {}",
        crashes.len()
    );
    // The uppercase .TXT report should be picked up for classification.
    assert_eq!(crashes[0].kind, CrashKind::Asan);
}

#[test]
fn an_asan_report_after_a_panic_prefixed_stdout_line_is_asan() {
    let log = "panic: bad state in the C harness\n\
timeout: waiting for input\n\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000034\n\
    #0 0x4f2a80 in parse_string src/json.c:14:20\n\
    #1 0x4f3c10 in parse_value src/json.c:58:12\n";
    let (kind, noisy_sig, _summary) = classify(log);
    assert_eq!(kind, CrashKind::Asan);
    let quiet = log.lines().skip(2).collect::<Vec<_>>().join("\n");
    let (_, quiet_sig, _) = classify(&quiet);
    assert_eq!(noisy_sig, quiet_sig, "stdout noise must not split the bug");
}

#[test]
fn a_function_named_abort_handler_does_not_make_a_deadly_signal_an_abort() {
    let log = "==1==ERROR: libFuzzer: deadly signal\n\
    #0 0x4f2a80 in abort_handler src/sig.c:14:20\n\
    #1 0x4f3c10 in parse_value src/json.c:58:12\n";
    let (kind, _sig, _summary) = classify(log);
    assert_eq!(kind, CrashKind::Other);
    let (kind, _, _) = classify("==1==ERROR: libFuzzer: deadly signal\n    #0 0x1 in abort\n");
    assert_eq!(kind, CrashKind::Abort);
    let (kind, _, _) = classify("==1==ERROR: libFuzzer: deadly signal\nSIGABRT\n");
    assert_eq!(kind, CrashKind::Abort);
}

#[test]
fn libfuzzer_status_lines_are_not_frames() {
    let log = "#2\tINITED cov: 3 ft: 3 corp: 1/1b exec/s: 0 rss: 25Mb\n\
#1234\tNEW    cov: 9 ft: 9 corp: 4/9b lim: 4 exec/s: 0 rss: 26Mb L: 3/4 MS: 1 ChangeBit-\n\
==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000034\n\
    #0 0x4f2a80 in parse_string src/json.c:14:20\n\
    #1 0x4f3c10 in parse_value src/json.c:58:12\n";
    let (_, noisy, _) = classify(log);
    let (_, quiet, _) = classify(&log.lines().skip(2).collect::<Vec<_>>().join("\n"));
    assert_eq!(noisy, quiet, "engine status lines must not be hashed");
    assert!(!noisy.is_empty());
}

#[test]
fn a_debugger_innermost_frame_without_an_address_is_a_frame() {
    // gdb prints the innermost frame without a program counter when it sits
    // at the start of a source line.
    let trace = |callee: &str| {
        format!(
            "Program received signal SIGSEGV, Segmentation fault.\n\
#0  {callee} (data=0x1, len=4) at /work/magic.c:12\n\
#1  0x0000aaaa in LLVMFuzzerTestOneInput (data=0x1, size=4) at /work/harness.c:15\n"
        )
    };
    let (_, first, _) = classify(&trace("match_magic"));
    let (_, second, _) = classify(&trace("match_header"));
    assert_ne!(
        first, second,
        "the innermost frame is part of the signature"
    );
}

#[test]
fn a_short_input_name_does_not_erase_the_fault_report() {
    // A replay driver echoes the input path, and honggfuzz names a saved
    // input after its signal, so the name is left out of the fault check. A
    // corpus entry may be named anything, including one letter.
    let report = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n\
    #0 0x4f2a80 in parse /work/parse.c:3:1\nExecuting /work/corpus/a\n";
    for name in ["a", "e", "r", "SUMMARY", "parse.c"] {
        assert!(
            hf_crash::replay_reports_fault(report, Some(name)),
            "an input named {name} hid the report"
        );
    }
    // The name alone, wherever a path ends in it, is not a report.
    let echoed = "Running: /work/out/SIGSEGV.PC.4f2a80.fuzz\nExecuted in 1 ms\n";
    assert!(!hf_crash::replay_reports_fault(
        echoed,
        Some("SIGSEGV.PC.4f2a80.fuzz")
    ));
    assert!(hf_crash::replay_reports_fault(echoed, None));
}

#[test]
fn a_leak_report_outranks_the_oom_kill_marker() {
    let log = format!(
        "{}\n==1==ERROR: LeakSanitizer: detected memory leaks\n\
Direct leak of 8 bytes in 1 object(s) allocated from:\n    #0 0x4f2a80 in malloc\n    #1 0x4f3c10 in make src/a.c:3:1\n",
        hf_crash::OOM_KILL_MARKER
    );
    let (kind, sig, _) = classify(&log);
    assert_eq!(kind, CrashKind::Leak);
    assert_ne!(sig, "out-of-memory-kill");
}

/// Captured in sandbox image 0.2.4. The footer libFuzzer prints below a signal
/// advises `AddressSanitizer`, which did not report anything.
#[test]
fn a_libfuzzer_abort_is_not_an_address_sanitizer_finding() {
    let log = include_str!("fixtures/sanitizer/libfuzzer_abort_first.txt");
    assert!(log.contains("Combine libFuzzer with AddressSanitizer"));
    assert_eq!(classify(log).0, CrashKind::Abort);
}

const LIBFUZZER_ABORT: &str = include_str!("fixtures/sanitizer/libfuzzer_abort_first.txt");
const ASAN_ABORT: &str = include_str!("fixtures/sanitizer/asan_abort.txt");
const RUST_PANIC: &str = include_str!("fixtures/sanitizer/rust_panic.txt");

/// An abort is raised in libc and reported from libFuzzer's handler, so its
/// innermost frames are the same in every program. Four saved runs of two AFL++
/// programs shared one signature, and their separate aborts one finding.
#[test]
fn separate_aborts_have_separate_signatures() {
    let signature = |log: &str| classify(log).1;
    assert_ne!(
        signature(LIBFUZZER_ABORT),
        signature(include_str!(
            "fixtures/sanitizer/libfuzzer_abort_second.txt"
        ))
    );
    for (log, place) in [
        (LIBFUZZER_ABORT, "parse.c:15:22"),
        (ASAN_ABORT, "parse.c:12:22"),
        (RUST_PANIC, "lib.rs:48:18"),
    ] {
        assert!(log.contains(place));
        let elsewhere = log.replace(place, "other.c:90:1");
        assert_ne!(signature(log), signature(&elsewhere), "{place}");
        // The same abort in another process and another run.
        let replayed = log
            .replace("0xaaaa", "0xbbbb")
            .replace("0xffff", "0xeeee")
            .replace("/work/harness+", "/work/runs/7/input/harness+");
        assert_eq!(signature(log), signature(&replayed), "{place}");
    }
}

/// Without symbols the offset in the harness still locates an abort; the run's
/// directory in front of it must not.
#[test]
fn an_unsymbolized_abort_is_signed_by_its_harness_offset() {
    let abort = |run: &str, offset: &str| {
        let log = format!(
            "==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1 (pc 0x2 T0)\n    #0 0xb1  (/lib/aarch64-linux-gnu/libc.so.6+0x874b8)\n    #1 0xb2 in abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc)\n    #2 0xb3  (/work/runs/{run}/input/harness+{offset}) (BuildId: 00)\n"
        );
        classify(&log).1
    };
    assert_eq!(abort("a", "0x100"), abort("b", "0x100"));
    assert_ne!(abort("a", "0x100"), abort("a", "0x200"));
    // With no frame outside the runtime there is nothing better to sign.
    let bare = "==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1\n    #0 0xb2 in abort (/lib/aarch64-linux-gnu/libc.so.6+0x27dfc)\n";
    assert!(!classify(bare).1.is_empty());
}

/// Findings saved before carry the signature of the runtime's frames. These two
/// are in the databases of earlier releases.
#[test]
fn the_earlier_signature_of_an_abort_is_still_known() {
    assert_eq!(
        hf_crash::earlier_signature(ASAN_ABORT).as_deref(),
        Some("714fcbc6b0e502a7b7e2902393104ae6218f4f539855e12e37198318a57b9273")
    );
    assert_eq!(
        hf_crash::earlier_signature(RUST_PANIC).as_deref(),
        Some("69e8a4b44429b7b9b0c39d83938ebc204f5f3c372271ccc0bd196cf14fc0db34")
    );
    let overflow = "==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n    #0 0x1 in parse /work/parse.c:1:1\n";
    assert_eq!(hf_crash::earlier_signature(overflow), None);
}

/// A Rust panic unwinds through the standard library and aborts in the hook
/// libfuzzer-sys installs.
#[test]
fn a_rust_panic_is_located_in_the_project() {
    assert_eq!(
        hf_crash::fault_location(RUST_PANIC, None),
        Some(("/work/src/lib.rs".to_owned(), 48))
    );
    assert_eq!(
        hf_crash::crash_origin(RUST_PANIC),
        hf_core::crash::CrashOrigin::Target
    );
}

const LEAKED_NAME: &str = include_str!("fixtures/sanitizer/lsan_name.txt");
const LEAKED_TAG: &str = include_str!("fixtures/sanitizer/lsan_tag.txt");
const LEAKED_BOTH: &str = include_str!("fixtures/sanitizer/lsan_both.txt");

/// A project that allocates through its own wrappers has the same innermost
/// frames in every leak. Every leak of libexif is at `exif-mem.c:15`.
#[test]
fn separate_leaks_behind_one_allocator_have_separate_signatures() {
    let signature = |log: &str| classify(log).1;
    assert_ne!(signature(LEAKED_NAME), signature(LEAKED_TAG));
    // An input that leaks both is the leak its report starts with, which is the
    // one CASR keeps it for.
    assert_eq!(signature(LEAKED_BOTH), signature(LEAKED_TAG));
    let replayed = LEAKED_TAG
        .replace("0xaaaa", "0xbbbb")
        .replace("/work/harness+", "/work/runs/7/input/harness+")
        .replace("33 byte(s)", "65 byte(s)");
    assert_eq!(signature(LEAKED_TAG), signature(&replayed));
    // The stack a CASR report carries is signed as the log it was read from.
    let stack: Vec<String> = LEAKED_TAG
        .lines()
        .filter(|line| line.trim_start().starts_with('#'))
        .map(str::to_owned)
        .collect();
    assert_eq!(
        hf_crash::leak_signature(&stack.join("\n")),
        Some(signature(LEAKED_TAG))
    );
}

#[test]
fn a_leak_of_a_cpp_object_is_signed_by_the_code_that_made_it() {
    let leak = |caller: &str| {
        let log = format!(
            "==1==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 8 byte(s) in 1 object(s) allocated from:\n    #0 0xa1 in operator new(unsigned long) (/work/harness+0x1)\n    #1 0xa2 in allocate /usr/lib/llvm-19/include/c++/v1/allocator.h:1:1\n    #2 0xa3 in {caller}\n    #3 0xa4 in LLVMFuzzerTestOneInput /work/harness.cc:5:5\n"
        );
        classify(&log).1
    };
    assert_ne!(leak("a /work/a.cc:1:1"), leak("b /work/a.cc:2:1"));
    // Only the engine's own frames: nothing better than the raw stack to sign.
    let engine = "==1==ERROR: LeakSanitizer: detected memory leaks\n\nDirect leak of 8 byte(s) in 1 object(s) allocated from:\n    #0 0xa1 in malloc (/work/harness+0x1)\n    #1 0xa2 in fuzzer::Fuzzer::Loop() (/work/harness+0x2)\n";
    assert!(!classify(engine).1.is_empty());
    assert_eq!(hf_crash::leak_signature(engine), None);
}

/// The value release 0.9.15 gives this log.
#[test]
fn the_earlier_signature_of_a_leak_is_still_known() {
    assert_eq!(
        hf_crash::earlier_signature(LEAKED_TAG).as_deref(),
        Some("1354fa28641322c941fbc39c40da59aea18f693d898ecbfa59990fa6f6740868")
    );
    assert_eq!(
        hf_crash::earlier_signature(LEAKED_TAG),
        hf_crash::earlier_signature(LEAKED_NAME)
    );
}

/// The sanitizer's `malloc` is linked into the harness, so its frame names the
/// harness binary. It is still not the project's code.
#[test]
fn a_leak_only_the_harness_makes_is_not_blamed_on_the_project() {
    let harness_only = LEAKED_TAG
        .lines()
        .filter(|line| !line.contains("/work/mem.c") && !line.contains("/work/parse.c"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(
        hf_crash::crash_origin(&harness_only),
        hf_core::crash::CrashOrigin::Harness
    );
    assert_eq!(
        hf_crash::crash_origin(LEAKED_TAG),
        hf_core::crash::CrashOrigin::Target
    );
}

/// libFuzzer's report of an allocation above its limit, as a real build
/// prints it (fuzz-sandbox 0.2.4): its own frames and the allocator's lead.
fn out_of_memory_report(bytes: u64, site: &str) -> String {
    format!(
        "==6== ERROR: libFuzzer: out-of-memory (malloc({bytes}))\n\
         \x20  To change the out-of-memory limit use -rss_limit_mb=<N>\n\n\
         \x20   #0 0xaaaa01 in __sanitizer_print_stack_trace (/work/fuzz+0x6d2b0)\n\
         \x20   #1 0xaaaa02 in fuzzer::PrintStackTrace() (/work/fuzz+0x5c0a8)\n\
         \x20   #2 0xaaaa03 in fuzzer::Fuzzer::HandleMalloc(unsigned long) (/work/fuzz+0x4f0d4)\n\
         \x20   #3 0xaaaa04 in fuzzer::MallocHook(void const volatile*, unsigned long) (/work/fuzz+0x4f02c)\n\
         \x20   #4 0xaaaa05 in __asan::asan_malloc(unsigned long, __sanitizer::BufferedStackTrace*) (/work/fuzz+0x6cb2c)\n\
         \x20   #5 0xaaaa06 in malloc (/work/fuzz+0x10a4f8)\n\
         \x20   #6 0xaaaa07 in {site}\n\
         \x20   #7 0xaaaa08 in LLVMFuzzerTestOneInput /work/harness.c:4:3\n\
         \x20   #8 0xaaaa09 in fuzzer::Fuzzer::ExecuteCallback(unsigned char const*, unsigned long) (/work/fuzz+0x52fcc)\n\n\
         SUMMARY: libFuzzer: out-of-memory\n"
    )
}

/// The three innermost frames of every such report are libFuzzer's, so a
/// signature made of them was the same for every allocation of a program:
/// two places that trust a length became one finding, and the second was
/// never shown. The signature is made of the program's frames, as an abort's
/// is, and does not change with the size the input asks for.
#[test]
fn an_out_of_memory_report_is_signed_by_where_the_program_allocates() {
    let signature = |log: &str| hf_crash::classify(log).1;
    let record = out_of_memory_report(1_677_721_600, "parse_record /work/parse.c:10:15");
    let table = out_of_memory_report(1_677_721_600, "read_table /work/table.c:44:9");
    assert!(!signature(&record).is_empty());
    assert_ne!(signature(&record), signature(&table));
    assert_eq!(
        signature(&record),
        signature(&out_of_memory_report(
            68_518_150_144,
            "parse_record /work/parse.c:10:15"
        ))
    );
    // A real report signs, too.
    assert!(!signature(include_str!(
        "fixtures/sanitizer/libfuzzer_out_of_memory.txt"
    ))
    .is_empty());
    // A finding an earlier release saved carries the signature of libFuzzer's
    // own frames, which is still known.
    let earlier = hf_crash::earlier_signature(&record).expect("a changed signature");
    assert_ne!(earlier, signature(&record));
    assert_eq!(hf_crash::earlier_signature(&table), Some(earlier));
}
