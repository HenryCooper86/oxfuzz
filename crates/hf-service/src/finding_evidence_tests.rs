use super::{fault_statement, hexdump, numbered_excerpt, InputPreview, MAX_INPUT_PREVIEW_BYTES};
use crate::report::ReportLanguage;
use hf_core::crash::{FaultSite, SourceExcerpt};

fn statement(log: &str, language: ReportLanguage) -> String {
    fault_statement(&hf_crash::fault_facts(log).unwrap(), language)
}

macro_rules! report {
    ($name:literal) => {
        include_str!(concat!(
            "../../hf-crash/tests/fixtures/sanitizer/",
            $name,
            ".txt"
        ))
    };
}

/// The 2026-11-27 c-ares report offered three guesses in place of this.
#[test]
fn a_heap_overflow_is_stated_with_its_sizes_and_allocation_site() {
    assert_eq!(
        statement(report!("c_ares_heap_write"), ReportLanguage::En),
        "`heap-buffer-overflow`: a write of 11 bytes in `ares_create_query` at \
         `ares_create_query.c:201`. The first invalid address is directly after the end of a \
         heap block of 29 bytes. The memory was allocated in `ares_create_query` at \
         `ares_create_query.c:133`."
    );
}

#[test]
fn an_over_read_of_the_fuzz_input_says_so() {
    let text = statement(report!("libexif_heap_read"), ReportLanguage::En);
    assert!(text.contains("a read of 1 byte in"), "{text}");
    assert!(
        text.contains("the fuzzer's own copy of the input"),
        "{text}"
    );
}

#[test]
fn freed_memory_names_both_sites() {
    let text = statement(report!("use_after_free"), ReportLanguage::En);
    assert!(
        text.contains("3 bytes into a heap block of 8 bytes"),
        "{text}"
    );
    assert!(text.contains("allocated in `make` at `t.c:11`"), "{text}");
    assert!(text.contains("freed in `drop` at `t.c:12`"), "{text}");
}

#[test]
fn named_variables_and_signals_are_stated() {
    let stack = statement(report!("stack_overflow_write"), ReportLanguage::En);
    assert!(
        stack.contains("the stack variable `name` of 16 bytes"),
        "{stack}"
    );
    let null = statement(report!("null_read"), ReportLanguage::En);
    assert!(
        null.starts_with("`SEGV` on a read in `null_field`"),
        "{null}"
    );
    assert!(null.contains("zero page"), "{null}");
    let undefined = statement(report!("ubsan_signed_overflow"), ReportLanguage::En);
    assert!(undefined.contains("signed integer overflow"), "{undefined}");
}

#[test]
fn the_chinese_statement_keeps_symbols_and_figures_verbatim() {
    let text = statement(report!("c_ares_heap_write"), ReportLanguage::Zh);
    for kept in [
        "`heap-buffer-overflow`",
        "写入 11 字节",
        "29 字节的堆内存块",
        "`ares_create_query.c:133`",
    ] {
        assert!(text.contains(kept), "{kept}: {text}");
    }
}

#[test]
fn a_hexdump_shows_offsets_bytes_and_text() {
    assert_eq!(
        hexdump(b"\\."),
        format!("00000000  5c 2e{}  |\\.|", "   ".repeat(14))
    );
    let two_rows = hexdump(&[0x41; 17]);
    assert_eq!(two_rows.lines().count(), 2);
    assert!(two_rows.lines().nth(1).unwrap().starts_with("00000010  41"));
    assert_eq!(hexdump(b""), "");
}

#[test]
fn an_input_preview_is_bounded_and_digests_the_whole_file() {
    use sha2::Digest as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("crash-1");
    let bytes = vec![7_u8; MAX_INPUT_PREVIEW_BYTES * 3];
    std::fs::write(&path, &bytes).unwrap();
    let preview = InputPreview::read(&path).unwrap();
    assert_eq!(preview.name, "crash-1");
    assert_eq!(preview.size, bytes.len() as u64);
    assert_eq!(preview.head.len(), MAX_INPUT_PREVIEW_BYTES);
    assert_eq!(
        preview.sha256.unwrap(),
        format!("{:x}", sha2::Sha256::digest(&bytes))
    );
    assert!(InputPreview::read(&dir.path().join("absent")).is_none());
    assert!(InputPreview::read(dir.path()).is_none());
}

#[cfg(unix)]
#[test]
fn a_symlinked_input_is_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("secret"), b"x").unwrap();
    let link = dir.path().join("crash-1");
    std::os::unix::fs::symlink(dir.path().join("secret"), &link).unwrap();
    assert!(InputPreview::read(&link).is_none());
}

#[test]
fn an_excerpt_marks_the_named_line() {
    let excerpt = SourceExcerpt {
        site: FaultSite::Access,
        function: None,
        file: "a.c".to_owned(),
        first_line: 9,
        line: 10,
        text: "int a;\nint b;".to_owned(),
    };
    assert_eq!(
        numbered_excerpt(&excerpt),
        "      9 | int a;\n>    10 | int b;"
    );
}

/// The replay log of the Atheris finding of the 2026-12-15 walk.
const ATHERIS: &str =
    include_str!("../../hf-crash/tests/fixtures/managed/atheris_fuzzing_example.txt");

fn finding(log: &str) -> hf_core::crash::Crash {
    let (kind, stack_signature, summary) = hf_crash::classify(log);
    hf_core::crash::Crash {
        control_replay: None,
        fault: hf_crash::fault_facts(log),
        source_excerpts: Vec::new(),
        reproduction: None,
        id: uuid::Uuid::nil(),
        run_id: uuid::Uuid::nil(),
        target_id: uuid::Uuid::nil(),
        input_path: std::path::PathBuf::from("/run/out/crash-1"),
        stack_signature,
        kind,
        summary,
        minimized: false,
        bug_report: None,
        casr: None,
        origin: hf_crash::crash_origin(log),
    }
}

#[test]
fn an_uncaught_exception_is_stated_with_its_type_and_the_line_that_raised_it() {
    assert_eq!(
        statement(ATHERIS, ReportLanguage::En),
        "`RuntimeError` in `CodeBeingFuzzed` at `example_library.py:19`."
    );
    assert_eq!(
        statement(ATHERIS, ReportLanguage::Zh),
        "`RuntimeError`，位于 `CodeBeingFuzzed`（`example_library.py:19`）。"
    );
}

#[test]
fn a_finding_is_located_by_the_innermost_project_frame_of_its_stack() {
    use super::frame_location;

    assert_eq!(
        frame_location(&finding(ATHERIS)),
        Some(("example_library.py".to_owned(), 19))
    );
    // A sanitizer names the file below the sandbox's project mount.
    assert_eq!(
        frame_location(&finding(report!("c_ares_heap_write"))),
        Some(("ares_create_query.c".to_owned(), 201))
    );
    // A leak has no faulting access, and a harness fault no project line.
    assert_eq!(frame_location(&finding(report!("libexif_leak"))), None);
    let in_harness = "Traceback (most recent call last):\n\
        \x20 File \"/work/runs/7d0c/input/harness\", line 17, in TestOneInput\n\
        TypeError: a bytes-like object is required\n";
    assert_eq!(frame_location(&finding(in_harness)), None);
    let mut unread = finding(ATHERIS);
    unread.fault = None;
    assert_eq!(frame_location(&unread), None);
}
