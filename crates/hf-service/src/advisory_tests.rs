use super::{finding_sections, input_command, is_reportable, public_text, render_advisory};
use crate::finding_evidence::InputPreview;
use crate::repro::ReproManifest;
use hf_core::crash::{BugReport, Crash, CrashOrigin, CrashReplayObservation, CrashReproduction};
use std::path::PathBuf;

const LOG: &str = "reading /home/fuzz/secret\n\
    ==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6020000000fb at pc 0x1\n\
    WRITE of size 1 at 0x6020000000fb thread T0\n    \
    #0 0x1 in parse /work/src/parse.c:12:3\n    \
    #1 0x2 in LLVMFuzzerTestOneInput /work/harness.c:9:3\n\n\
    0x6020000000fb is located 0 bytes after 11-byte region [0x6020000000f0,0x6020000000fb)\n\
    allocated by thread T0 here:\n    \
    #0 0x3 in malloc (/work/fuzz_bin+0x3)\n    \
    #1 0x4 in make_buffer /work/src/buffer.c:4:10\n\n\
    SUMMARY: AddressSanitizer: heap-buffer-overflow /work/src/parse.c:12:3 in parse\n\
    Shadow bytes around the buggy address:\n";

fn replay(matches_reference: bool, error: Option<&str>) -> CrashReplayObservation {
    CrashReplayObservation {
        exit_code: Some(1),
        termination: Some(hf_core::runtime::CommandTermination::Completed),
        log: if error.is_none() { LOG } else { "" }.to_owned(),
        matches_reference,
        error: error.map(str::to_owned),
    }
}

fn crash() -> Crash {
    let (kind, stack_signature, summary) = hf_crash::classify(LOG);
    let input_path = PathBuf::from("/srv/someone/workspaces/lib/out/crash-1");
    Crash {
        id: uuid::Uuid::nil(),
        run_id: uuid::Uuid::nil(),
        target_id: uuid::Uuid::nil(),
        stack_signature,
        kind,
        summary,
        minimized: true,
        control_replay: None,
        fault: hf_crash::fault_facts(LOG),
        source_excerpts: Vec::new(),
        reproduction: Some(CrashReproduction {
            version: 1,
            run_id: uuid::Uuid::nil(),
            crash_id: uuid::Uuid::nil(),
            requested_runs: 3,
            reference_log: Some(LOG.to_owned()),
            original_input: input_path.clone(),
            original_sha256: String::new(),
            candidate_input: input_path.clone(),
            candidate_sha256: String::new(),
            binary_sha256: String::new(),
            image: String::new(),
            original: vec![
                replay(true, None),
                replay(true, None),
                replay(false, Some("x")),
            ],
            candidate: Vec::new(),
            confirmed: false,
        }),
        bug_report: Some(BugReport {
            title: "One-byte heap overflow".to_owned(),
            summary: String::new(),
            repro_steps: String::new(),
            stack: String::new(),
            severity_guess: "high".to_owned(),
            root_cause: Some(format!("The length of {} is wrong.", input_path.display())),
            suggested_fix: Some("--- a/src/buffer.c\n@@ -4 +4 @@".to_owned()),
        }),
        casr: None,
        origin: CrashOrigin::Target,
        input_path,
    }
}

fn manifest() -> ReproManifest {
    ReproManifest {
        project: "lib".to_owned(),
        target: "parse".to_owned(),
        language: "C".to_owned(),
        engine: "libfuzzer".to_owned(),
        sanitizer: "address".to_owned(),
        build_command: "clang -fsanitize=address harness.c src/parse.c -o fuzz_bin".to_owned(),
        harness_filename: "harness.c".to_owned(),
        input_filename: "crash_input".to_owned(),
        bundled_sources: Vec::new(),
        omitted_sources: 0,
        binary_name: "fuzz_bin".to_owned(),
        crash_kind: "Asan".to_owned(),
        crash_summary: "heap-buffer-overflow".to_owned(),
        stack_signature: "sig".to_owned(),
        minimized: true,
        replay: crate::repro::ReproReplay::Argument,
    }
}

#[test]
fn an_advisory_is_enough_on_its_own_and_names_no_host_path() {
    let input = InputPreview {
        name: "crash-1".to_owned(),
        size: 2,
        sha256: None,
        head: b"\\.".to_vec(),
    };
    let text = render_advisory(
        &crash(),
        None,
        &manifest(),
        "int LLVMFuzzerTestOneInput(void) { return parse(); }",
        b"\\.",
        Some(&input),
    );
    for expected in [
        "One-byte heap overflow",
        "CWE-787",
        "src/buffer.c:4",
        "2 of 2 replays showed the same fault",
        "Drafted by a language model",
        "```diff",
        "printf '\\134\\056' > crash_input",
        "clang -fsanitize=address harness.c src/parse.c -o fuzz_bin",
        "./fuzz_bin crash_input",
        "SUMMARY: AddressSanitizer: heap-buffer-overflow src/parse.c:12:3 in parse",
        "return parse();",
    ] {
        assert!(text.contains(expected), "{expected}:\n{text}");
    }
    for hidden in [
        "/srv/someone",
        "/work/",
        "/home/fuzz",
        "Shadow bytes",
        "fuzz_bin+0x3",
    ] {
        assert!(!text.contains(hidden), "{hidden}:\n{text}");
    }
}

/// The advisory prints the run line of the bundle it accompanies, not its own.
#[test]
fn an_advisory_prints_the_run_line_of_its_bundle() {
    let mut loop_owner = manifest();
    loop_owner.replay = crate::repro::ReproReplay::Stdin;
    let mut managed = manifest();
    managed.replay =
        crate::repro::ReproReplay::Steps("python3 -I harness.py crash_input".to_owned());
    for manifest in [loop_owner, managed] {
        let text = render_advisory(&crash(), None, &manifest, "harness", b"x", None);
        assert!(text.contains(&manifest.run_command()), "{text}");
        assert!(!text.contains("\n./fuzz_bin crash_input\n"), "{text}");
    }
}

#[test]
fn an_input_too_large_to_paste_is_left_to_the_bundle() {
    assert_eq!(input_command(b"", "f").as_deref(), Some("printf '' > f"));
    assert!(input_command(&[0; 1024], "f").is_some());
    assert!(input_command(&[0; 1025], "f").is_none());
}

#[test]
fn a_harness_fault_is_not_put_to_the_maintainer() {
    let mut finding = crash();
    assert!(is_reportable(&finding));
    finding.origin = CrashOrigin::Harness;
    assert!(!is_reportable(&finding));
}

#[test]
fn a_finding_nothing_is_known_about_has_no_empty_sections() {
    let mut finding = crash();
    finding.fault = None;
    finding.reproduction = None;
    finding.bug_report = None;
    assert!(finding_sections(&finding, None, None).is_empty());
}

#[test]
fn the_input_path_is_reduced_to_its_name() {
    let finding = crash();
    assert_eq!(
        public_text(
            "open /srv/someone/workspaces/lib/out/crash-1 then /work/src/a.c",
            &finding,
            None
        ),
        "open crash-1 then src/a.c"
    );
}

/// Run by a real shell, since the command is only worth printing if it works.
#[cfg(unix)]
#[test]
fn the_input_command_recreates_every_byte() {
    let dir = tempfile::tempdir().unwrap();
    let bytes: Vec<u8> = (0..=255).collect();
    let status = std::process::Command::new("sh")
        .arg("-c")
        .arg(input_command(&bytes, "f").unwrap())
        .current_dir(dir.path())
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(std::fs::read(dir.path().join("f")).unwrap(), bytes);
}

/// A finding without a retained sanitizer log has nothing to compare a replay
/// with. "0 of 3 replays showed the same fault" would tell a maintainer the
/// crash is not real.
#[test]
fn replays_without_a_comparable_log_are_reported_as_faults() {
    use crate::container::crash_confirmation::measured_reproduction;

    let mut finding = crash();
    finding.minimized = false;
    let evidence = finding.reproduction.as_mut().unwrap();
    evidence.original = vec![replay(false, None); 3];
    evidence.reference_log = None;
    let text = finding_sections(&finding, None, None);
    assert!(
        text.contains("3 of 3 replays ended in a fault; no retained log"),
        "{text}"
    );
    assert!(!text.contains("0 of 3"), "{text}");
    assert_eq!(measured_reproduction(&finding), None);

    finding.reproduction.as_mut().unwrap().original[1].log = String::new();
    assert_eq!(measured_reproduction(&finding), Some(false));
}

#[test]
fn a_replay_that_could_not_run_does_not_count_against_the_finding() {
    use crate::container::crash_confirmation::measured_reproduction;

    let mut finding = crash();
    finding.minimized = false;
    assert_eq!(measured_reproduction(&finding), None);
    finding.reproduction.as_mut().unwrap().original.pop();
    assert_eq!(measured_reproduction(&finding), Some(true));
}

#[test]
fn only_a_path_that_starts_there_loses_its_prefix() {
    let public = |text: &str| public_text(text, &crash(), None);
    assert_eq!(public("src/work/queue.c:3"), "src/work/queue.c:3");
    assert_eq!(public("-I/work/include"), "-Iinclude");
    assert_eq!(public("(/work/a.c) \"/work/b.c\""), "(a.c) \"b.c\"");
}
