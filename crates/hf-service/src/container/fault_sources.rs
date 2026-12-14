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
        if let Some(facts) = hf_crash::fault_facts(log) {
            crash.fault = Some(facts);
        }
        let Some(root) = &root else { continue };
        let excerpts = excerpts_of(root, &format!("/work/{retained}/"), crash, log);
        if !excerpts.is_empty() {
            crash.source_excerpts = excerpts;
        }
    }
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
}
