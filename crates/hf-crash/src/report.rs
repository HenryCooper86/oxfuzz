//! Bug-report parsing.
//!
//! The service renders the drafting prompt (`hf_prompt::render_bug_report_prompt`),
//! retains it, and dispatches it; this module turns the model's answer into a
//! [`BugReport`].

use hf_core::crash::{BugReport, Crash};
use serde::Deserialize;

/// Turn a bug-report model response into a [`BugReport`].
///
/// The response is expected to be a JSON object; surrounding prose or code
/// fences are tolerated. An unparseable response yields a minimal report from
/// the crash evidence itself, so a malformed answer never loses the finding.
#[must_use]
pub fn bug_report_from_response(crash: &Crash, response: &str) -> BugReport {
    let Some(report) = parse_report_json(response) else {
        return BugReport {
            title: title_from_crash(crash),
            summary: crash.summary.clone(),
            // The report is meant for an issue tracker: name the input, never
            // its host path.
            repro_steps: format!(
                "Replay the crash input `{}` through the harness. `oxfuzz repro` exports a \
                 self-contained bundle: the harness, the input and the build.",
                crash
                    .input_path
                    .file_name()
                    .map_or_else(|| "crash input".into(), |name| name.to_string_lossy())
            ),
            stack: crash
                .casr
                .as_ref()
                .map(|casr| casr.stack.join("\n"))
                .unwrap_or_default(),
            severity_guess: "uncertain".to_owned(),
            root_cause: None,
            suggested_fix: None,
        };
    };
    // The title heads a tracker issue: one line, and the crash's own when the
    // model gave none (`null`, an empty list or blank text all parse).
    let title = report
        .title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    BugReport {
        title: if title.is_empty() {
            title_from_crash(crash)
        } else {
            title
        },
        summary: report.summary,
        repro_steps: report.repro_steps,
        stack: report.stack,
        severity_guess: report.severity_guess,
        root_cause: non_empty(&report.root_cause),
        suggested_fix: non_empty(&report.suggested_fix),
    }
}

/// Whether `title` is the placeholder earlier versions stored when a model's
/// answer could not be parsed (`Asan in target`): it names neither the bug nor
/// its location, so a reader is better served by the crash summary.
#[must_use]
pub fn is_fallback_title(crash: &Crash, title: &str) -> bool {
    title == legacy_fallback_title(crash)
}

/// The title of a report the model did not title: the crash's own summary,
/// which names the class and the location.
fn title_from_crash(crash: &Crash) -> String {
    if crash.summary.trim().is_empty() {
        legacy_fallback_title(crash)
    } else {
        crash.summary.clone()
    }
}

fn legacy_fallback_title(crash: &Crash) -> String {
    format!("{:?} in target", crash.kind)
}

/// Parse the first JSON object out of a model response, tolerating surrounding
/// prose or code fences.
fn parse_report_json(text: &str) -> Option<BugReportUpdate> {
    if let Ok(r) = serde_json::from_str::<BugReportUpdate>(text) {
        return Some(r);
    }
    let start = text.find('{')?;
    serde_json::Deserializer::from_str(&text[start..])
        .into_iter::<BugReportUpdate>()
        .next()?
        .ok()
}

/// Map an empty/blank string to `None` so absent fields are not stored as `""`.
fn non_empty(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

#[derive(Debug, Deserialize)]
struct BugReportUpdate {
    #[serde(deserialize_with = "text_or_lines")]
    title: String,
    #[serde(deserialize_with = "text_or_lines")]
    summary: String,
    #[serde(deserialize_with = "text_or_lines")]
    repro_steps: String,
    #[serde(deserialize_with = "text_or_lines")]
    stack: String,
    #[serde(deserialize_with = "text_or_lines")]
    severity_guess: String,
    #[serde(default, deserialize_with = "text_or_lines")]
    root_cause: String,
    #[serde(default, deserialize_with = "text_or_lines")]
    suggested_fix: String,
}

/// A text field as models write it: one string, or a JSON array with one
/// string per step, frame or line. The prompt asks for a string, but a list
/// is the natural JSON form of steps and of a stack, and rejecting it loses
/// the whole answer. A `null` (a model with nothing to say) is empty text and
/// a number (`"severity_guess": 7`) is its decimal text.
#[derive(Deserialize)]
#[serde(untagged)]
enum TextOrLines {
    Text(String),
    Lines(Vec<String>),
    Number(serde_json::Number),
    Null(()),
}

fn text_or_lines<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Ok(match TextOrLines::deserialize(deserializer)? {
        TextOrLines::Text(text) => text,
        TextOrLines::Lines(lines) => lines.join("\n"),
        TextOrLines::Number(number) => number.to_string(),
        TextOrLines::Null(()) => String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_root_cause_and_fix_from_json() {
        let json = r#"{"title":"UAF","summary":"use after free","repro_steps":"run","stack":"f->g",
            "severity_guess":"high","root_cause":"frees buf then reads it",
            "suggested_fix":"--- a\n+++ b\n@@ move free after read"}"#;
        let r = parse_report_json(json).expect("valid json");
        assert_eq!(
            non_empty(&r.root_cause).as_deref(),
            Some("frees buf then reads it")
        );
        assert!(non_empty(&r.suggested_fix)
            .unwrap()
            .contains("move free after read"));
    }

    #[test]
    fn a_json_object_inside_prose_is_found() {
        let text = "Here is the report:\n```json\n{\"title\":\"t\",\"summary\":\"s\",\"repro_steps\":\"r\",\"stack\":\"st\",\"severity_guess\":\"low\"}\n```";
        assert_eq!(parse_report_json(text).expect("embedded json").title, "t");
    }

    /// An unparseable answer used to title the finding "Asan in target", which
    /// names neither the bug nor where it is.
    #[test]
    fn an_unparseable_answer_is_titled_by_the_crash_itself() {
        let crash = Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: uuid::Uuid::nil(),
            run_id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            input_path: std::path::PathBuf::from("/work/out/crash-1"),
            stack_signature: "/work/utf8.c:31:27".to_owned(),
            kind: hf_core::crash::CrashKind::Asan,
            summary: "heap-buffer-overflow(read) at /work/utf8.c:31:27".to_owned(),
            minimized: false,
            bug_report: None,
            casr: None,
            origin: hf_core::crash::CrashOrigin::Target,
        };
        let report = bug_report_from_response(&crash, "not json");
        assert_eq!(
            report.title,
            "heap-buffer-overflow(read) at /work/utf8.c:31:27"
        );
        assert!(is_fallback_title(&crash, "Asan in target"));
        assert!(!is_fallback_title(&crash, "Heap overflow in decode_utf8"));
    }

    /// A model with nothing to say for the title writes `null` or an empty
    /// list, and one that splits it writes a list. The title is posted as an
    /// issue title, so it is one line and never empty.
    #[test]
    fn an_answer_without_a_title_is_titled_by_the_crash_and_a_title_is_one_line() {
        let crash = Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: uuid::Uuid::nil(),
            run_id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            input_path: std::path::PathBuf::from("/work/out/crash-1"),
            stack_signature: "/work/utf8.c:31:27".to_owned(),
            kind: hf_core::crash::CrashKind::Asan,
            summary: "heap-buffer-overflow(read) at /work/utf8.c:31:27".to_owned(),
            minimized: false,
            bug_report: None,
            casr: None,
            origin: hf_core::crash::CrashOrigin::Target,
        };
        let rest = r#""summary":"s","repro_steps":"r","stack":"st","severity_guess":"low""#;
        for title in ["null", "\"  \"", "[]"] {
            let report = bug_report_from_response(&crash, &format!("{{\"title\":{title},{rest}}}"));
            assert_eq!(
                report.title, "heap-buffer-overflow(read) at /work/utf8.c:31:27",
                "title {title}"
            );
            assert_eq!(report.summary, "s", "the rest of the answer is kept");
        }
        let report = bug_report_from_response(
            &crash,
            &format!("{{\"title\":[\"Heap overflow\",\" in decode_utf8 \"],{rest}}}"),
        );
        assert_eq!(report.title, "Heap overflow in decode_utf8");
    }

    #[test]
    fn an_unparseable_answer_reproduces_by_input_name_not_host_path() {
        // libpng: the fallback report said "Run fuzzer with crash input:
        // /Users/.../runs/<id>/out/oom-85fe...", a host path in a report
        // meant for an issue tracker.
        let crash = Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: uuid::Uuid::nil(),
            run_id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            input_path: std::path::PathBuf::from("/Users/someone/app/runs/r/out/oom-85fe"),
            stack_signature: String::new(),
            kind: hf_core::crash::CrashKind::Other,
            summary: "out of memory: malloc(1934642261)".to_owned(),
            minimized: false,
            bug_report: None,
            casr: None,
            origin: hf_core::crash::CrashOrigin::Unknown,
        };
        let report = bug_report_from_response(&crash, "not json");
        assert!(
            !report.repro_steps.contains("/Users/someone"),
            "{}",
            report.repro_steps
        );
        assert!(
            report.repro_steps.contains("`oom-85fe`"),
            "{}",
            report.repro_steps
        );
        assert!(
            report.repro_steps.contains("oxfuzz repro"),
            "{}",
            report.repro_steps
        );
    }

    /// The model answered every triage of the 2026-12-15 walk with the
    /// reproduction steps and the stack as JSON arrays. The whole answer was
    /// rejected and the fallback template stored in its place.
    #[test]
    fn steps_and_stack_given_as_arrays_are_joined_line_by_line() {
        let json = r##"{"title":"Null write in Foo()","summary":"s",
            "repro_steps":["Build the harness.","Run it on the 1-byte input."],
            "stack":["#0 Foo harness.cc:13","#1 LLVMFuzzerTestOneInput harness.cc:20"],
            "severity_guess":"medium","root_cause":["p is null","Foo writes through it"],
            "suggested_fix":"check p"}"##;
        let r = parse_report_json(json).expect("arrays of strings are text");
        assert_eq!(r.title, "Null write in Foo()");
        assert_eq!(
            r.repro_steps,
            "Build the harness.\nRun it on the 1-byte input."
        );
        assert_eq!(
            r.stack,
            "#0 Foo harness.cc:13\n#1 LLVMFuzzerTestOneInput harness.cc:20"
        );
        assert_eq!(r.root_cause, "p is null\nFoo writes through it");
    }

    #[test]
    fn null_and_numeric_fields_do_not_fail_the_parse() {
        let json = r#"{"title":["Null write","in Foo"],"summary":null,"repro_steps":"r",
            "stack":"st","severity_guess":7,"root_cause":null,"suggested_fix":null}"#;
        let r = parse_report_json(json).expect("null and numbers are tolerated");
        assert_eq!(r.title, "Null write\nin Foo");
        assert_eq!(r.summary, "");
        assert_eq!(r.severity_guess, "7");
        assert_eq!(non_empty(&r.root_cause), None);
        assert_eq!(non_empty(&r.suggested_fix), None);
    }

    #[test]
    fn a_field_that_is_neither_text_nor_lines_still_fails_the_parse() {
        let json = r#"{"title":"t","summary":"s","repro_steps":{"step":1},"stack":"st",
            "severity_guess":"low"}"#;
        assert!(parse_report_json(json).is_none());
        let nested = r#"{"title":"t","summary":"s","repro_steps":[["a"]],"stack":"st",
            "severity_guess":"low"}"#;
        assert!(parse_report_json(nested).is_none());
    }

    #[test]
    fn empty_fix_becomes_none() {
        assert_eq!(non_empty(""), None);
        assert_eq!(non_empty("  "), None);
        assert_eq!(non_empty("x"), Some("x".to_owned()));
    }

    #[test]
    fn tolerates_missing_root_cause_and_fix_fields() {
        // Older-style response without the new fields still parses.
        let json =
            r#"{"title":"t","summary":"s","repro_steps":"r","stack":"st","severity_guess":"low"}"#;
        let r = parse_report_json(json).expect("valid json");
        assert_eq!(r.root_cause, "");
        assert_eq!(r.suggested_fix, "");
    }
}
