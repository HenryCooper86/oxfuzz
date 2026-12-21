//! Weakness classification and remediation guidance for findings.

use std::path::PathBuf;

use hf_core::crash::{CasrReport, Crash, CrashKind, CrashSeverity};
use hf_service::report::ReportLanguage;
use hf_service::sarif::{cwe_for, security_severity};
use hf_service::weakness::{classify, guidance, WeaknessClass};
use uuid::Uuid;

fn crash(kind: CrashKind, severity: CrashSeverity, short: &str) -> Crash {
    Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::nil(),
        run_id: Uuid::nil(),
        target_id: Uuid::nil(),
        input_path: PathBuf::from("/work/out/crash-1"),
        stack_signature: "/work/utf8.c:31:27".to_owned(),
        kind,
        summary: format!("{short} at /work/utf8.c:31:27"),
        minimized: false,
        bug_report: None,
        casr: Some(CasrReport {
            severity,
            severity_short: short.to_owned(),
            crashline: "/work/utf8.c:31:27".to_owned(),
            stack: vec![],
            cluster: None,
        }),
        origin: hf_core::crash::CrashOrigin::Target,
    }
}

/// CASR short descriptions as CASR prints them, mapped to the weakness a
/// reader should fix. `stack-overflow` is stack exhaustion through unbounded
/// recursion, not a stack buffer overflow; it used to be reported as CWE-121.
#[test]
fn casr_classes_map_to_the_weakness_they_name() {
    let cases = [
        ("heap-buffer-overflow(read)", "CWE-125"),
        ("heap-buffer-overflow(write)", "CWE-787"),
        ("global-buffer-overflow(read)", "CWE-125"),
        ("stack-buffer-overflow(write)", "CWE-121"),
        ("stack-buffer-overflow(read)", "CWE-125"),
        ("stack-overflow", "CWE-674"),
        ("heap-use-after-free(read)", "CWE-416"),
        ("double-free", "CWE-415"),
        ("bad-free", "CWE-590"),
        ("alloc-dealloc-mismatch", "CWE-762"),
        ("stack-use-after-return(read)", "CWE-562"),
        ("use-after-poison(read)", "CWE-119"),
        ("SourceAvNearNull", "CWE-476"),
        ("FPE", "CWE-369"),
        ("allocation-size-too-big", "CWE-789"),
        ("out-of-memory", "CWE-400"),
        ("memory-leaks", "CWE-401"),
    ];
    for (short, expected) in cases {
        let finding = crash(CrashKind::Asan, CrashSeverity::NotExploitable, short);
        assert_eq!(cwe_for(&finding).id, expected, "{short}");
    }
}

/// An access below a buffer is out of bounds in the direction CASR names. A
/// read below the buffer used to fall back to the kind's default, a write.
#[test]
fn a_buffer_underflow_is_out_of_bounds_in_the_direction_it_names() {
    for (short, cwe) in [
        ("heap-buffer-underflow(read)", "CWE-125"),
        ("stack-buffer-underflow(read)", "CWE-125"),
        ("stack-buffer-underflow(write)", "CWE-787"),
        ("heap-buffer-underflow", "CWE-787"),
    ] {
        let finding = crash(CrashKind::Asan, CrashSeverity::Exploitable, short);
        assert_eq!(cwe_for(&finding).id, cwe, "{short}");
    }
}

#[test]
fn a_crash_without_casr_falls_back_to_its_kind() {
    let mut finding = crash(CrashKind::Timeout, CrashSeverity::Undefined, "");
    finding.casr = None;
    assert_eq!(classify(&finding), WeaknessClass::ExcessiveIteration);
    assert_eq!(cwe_for(&finding).id, "CWE-834");
}

/// CASR rates code-execution exploitability. An out-of-bounds read it calls
/// not exploitable still discloses memory, so it is not reported at the
/// lowest band next to a leak.
#[test]
fn memory_safety_findings_are_at_least_medium_severity() {
    let read = crash(
        CrashKind::Asan,
        CrashSeverity::NotExploitable,
        "heap-buffer-overflow(read)",
    );
    assert!(security_severity(&read) >= 4.0);
    let mut leak = crash(
        CrashKind::Leak,
        CrashSeverity::NotExploitable,
        "memory-leaks",
    );
    leak.casr = None;
    assert!(security_severity(&leak) < 4.0);
    let exploitable = crash(
        CrashKind::Asan,
        CrashSeverity::Exploitable,
        "heap-buffer-overflow(write)",
    );
    assert!(security_severity(&exploitable) >= 9.0);
}

#[test]
fn every_class_has_actionable_guidance_in_both_languages() {
    for class in WeaknessClass::ALL {
        for language in [ReportLanguage::En, ReportLanguage::Zh] {
            let text = guidance(class, language);
            assert!(!text.impact.trim().is_empty(), "{class:?} {language:?}");
            assert!(text.remediation.len() >= 2, "{class:?} {language:?}");
            assert!(text.remediation.iter().all(|step| !step.trim().is_empty()));
        }
    }
}

#[test]
fn out_of_bounds_read_guidance_names_the_bounds_check() {
    let text = guidance(WeaknessClass::OutOfBoundsRead, ReportLanguage::En);
    let joined = text.remediation.join(" ").to_ascii_lowercase();
    assert!(joined.contains("length"), "{joined}");
    assert!(joined.contains("before"), "{joined}");
}

#[test]
fn msan_and_tsan_findings_map_to_their_own_weaknesses() {
    let mut msan = crash(CrashKind::Msan, CrashSeverity::Undefined, "");
    msan.casr = None;
    assert_eq!(classify(&msan).cwe().0, "CWE-457");
    let mut tsan = crash(CrashKind::Tsan, CrashSeverity::Undefined, "");
    tsan.casr = None;
    assert_eq!(classify(&tsan).cwe().0, "CWE-362");
    // Both can corrupt or disclose memory: not the availability-only band.
    assert!(security_severity(&msan) >= 4.0);
    assert!(security_severity(&tsan) >= 4.0);
}

fn without_casr(kind: CrashKind, summary: &str) -> Crash {
    let mut finding = crash(kind, CrashSeverity::Undefined, "");
    finding.casr = None;
    summary.clone_into(&mut finding.summary);
    finding
}

/// `AFLplusplus` `utils/persistent_mode`: a planted `abort()` in an `ASan` build.
/// `ASan` handled the signal and measured no memory error, yet the report said
/// "CWE-787 Out-of-bounds Write ... commonly exploitable for code execution".
#[test]
fn an_abort_asan_only_handled_is_a_reachable_assertion() {
    let mut finding = without_casr(
        CrashKind::Asan,
        "AddressSanitizer: ABRT on unknown address 0x000000000001",
    );
    finding.fault = Some(serde_json::from_value(serde_json::json!({ "class": "ABRT" })).unwrap());
    assert_eq!(classify(&finding), WeaknessClass::ReachableAssertion);
    assert_eq!(cwe_for(&finding).id, "CWE-617");
    assert!(security_severity(&finding) <= 4.0);

    finding.fault = Some(serde_json::from_value(serde_json::json!({ "class": "FPE" })).unwrap());
    assert_eq!(cwe_for(&finding).id, "CWE-369");
    finding.fault = Some(
        serde_json::from_value(serde_json::json!({ "class": "SEGV", "near_null": true })).unwrap(),
    );
    assert_eq!(cwe_for(&finding).id, "CWE-476");
    finding.fault = Some(
        serde_json::from_value(serde_json::json!({ "class": "SEGV", "access": "read" })).unwrap(),
    );
    assert_eq!(cwe_for(&finding).id, "CWE-125");

    // An `ASan` error nothing describes further stays the serious default.
    finding.fault = None;
    assert_eq!(cwe_for(&finding).id, "CWE-787");
    assert!(security_severity(&finding) >= 6.0);
}

/// Without a CASR report the sanitizer's own error class decides the weakness;
/// it used to be filed as the kind's default, an out-of-bounds write.
#[test]
fn an_asan_finding_without_casr_is_filed_by_its_error_class() {
    let mut finding = without_casr(CrashKind::Asan, "AddressSanitizer: heap-use-after-free");
    for (class, cwe) in [
        ("heap-use-after-free", "CWE-416"),
        ("double-free", "CWE-415"),
        ("alloc-dealloc-mismatch", "CWE-762"),
        ("stack-use-after-return", "CWE-562"),
    ] {
        finding.fault =
            Some(serde_json::from_value(serde_json::json!({ "class": class })).unwrap());
        assert_eq!(cwe_for(&finding).id, cwe, "{class}");
    }
    finding.fault = Some(
        serde_json::from_value(
            serde_json::json!({ "class": "heap-buffer-overflow", "access": "read" }),
        )
        .unwrap(),
    );
    assert_eq!(cwe_for(&finding).id, "CWE-125");
    // A class nothing maps keeps the serious default.
    finding.fault =
        Some(serde_json::from_value(serde_json::json!({ "class": "odd-new-class" })).unwrap());
    assert_eq!(cwe_for(&finding).id, "CWE-787");
}

/// Jazzer's `ExamplePathTraversalFuzzer` and Jazzer.js's `path-traversal`
/// example were both reported as "CWE-248 Uncaught Exception", Medium 5.0.
#[test]
fn a_bug_detector_finding_is_filed_under_its_own_weakness() {
    const JAZZER: &str = "com.code_intelligence.jazzer.api.FuzzerSecurityIssue";
    let cases = [
        (
            format!("{JAZZER}High: Path traversal discovered: '/app/upload/..' --> '/app'"),
            "CWE-22",
            8.0,
        ),
        (
            format!("{JAZZER}Critical: File path traversal: /tmp/../etc/passwd"),
            "CWE-22",
            9.5,
        ),
        (
            format!("{JAZZER}Critical: OS Command Injection"),
            "CWE-78",
            9.5,
        ),
        (format!("{JAZZER}High: SQL Injection"), "CWE-89", 8.0),
        (
            format!("{JAZZER}High: Remote Code Execution"),
            "CWE-94",
            8.0,
        ),
        (
            format!("{JAZZER}High: Deserialization of arbitrary classes"),
            "CWE-502",
            8.0,
        ),
        (
            format!("{JAZZER}Medium: Server Side Request Forgery (SSRF)"),
            "CWE-918",
            5.5,
        ),
        (
            format!("{JAZZER}Low: Regular Expression Injection"),
            "CWE-74",
            3.0,
        ),
        (format!("{JAZZER}High: LDAP Injection"), "CWE-74", 8.0),
        (
            "Path Traversal in normalize(): called with '/work/../../jaz_zer'".to_owned(),
            "CWE-22",
            8.0,
        ),
        (
            "Command Injection in execSync(): called with 'jaz_zer'".to_owned(),
            "CWE-78",
            8.0,
        ),
        (
            "Prototype Pollution: Prototype of Object changed".to_owned(),
            "CWE-1321",
            8.0,
        ),
    ];
    for (summary, cwe, score) in cases {
        let finding = without_casr(CrashKind::Panic, &summary);
        assert_eq!(cwe_for(&finding).id, cwe, "{summary}");
        assert!(
            (security_severity(&finding) - score).abs() < f64::EPSILON,
            "{summary}: {}",
            security_severity(&finding)
        );
    }

    // A project's own detector: the level is Jazzer's, the weakness unnamed.
    let custom = without_casr(
        CrashKind::Panic,
        &format!("{JAZZER}High: token written to the log"),
    );
    assert_eq!(classify(&custom), WeaknessClass::ReportedSecurityIssue);
    assert!(security_severity(&custom) >= 7.0);
}

#[test]
fn an_exception_that_mentions_a_detector_word_stays_an_uncaught_exception() {
    for summary in [
        "ValueError: path traversal attempt rejected",
        "java.lang.IllegalStateException: SQL Injection guard tripped",
        "Error: Path Traversal in the archive",
        "RuntimeError: Number was seventeen!",
    ] {
        let finding = without_casr(CrashKind::Panic, summary);
        assert_eq!(
            classify(&finding),
            WeaknessClass::UncaughtException,
            "{summary}"
        );
        assert!((security_severity(&finding) - 5.0).abs() < f64::EPSILON);
    }
    // The words alone do not make a native crash a detector finding.
    let native = without_casr(CrashKind::Segv, "Path Traversal in normalize()");
    assert_eq!(classify(&native), WeaknessClass::NullDereference);
}
