//! A finding written for the maintainer of the code it was found in.
//!
//! That reader has no oxfuzz, no access to the machine that found the crash,
//! and one question: is this real, and where do I look? The advisory answers
//! it from the sanitizer's measurements, the project's own source, and the
//! commands that show the fault again. What a model wrote is labelled as such.
//!
//! The text leaves this machine, so it names files by project-relative path.

use std::fmt::Write as _;

use hf_core::crash::{Crash, CrashOrigin};
use hf_core::target::TargetCandidate;

use crate::container::crash_confirmation::{control_finding, tally_replays};
use crate::finding_evidence::{input_log, render_evidence, InputPreview};
use crate::report::{escape_markdown_text, fenced_code_block, inline_code, ReportLanguage};
use crate::repro::ReproManifest;

/// Largest input written into the document as a command that recreates it.
const MAX_EMBEDDED_INPUT_BYTES: usize = 1024;

/// Lines of the sanitizer's report shown as the expected output.
const MAX_REPORT_LINES: usize = 40;

/// Characters of the harness source written into the document.
const MAX_HARNESS_CHARS: usize = 16_000;

/// Whether `crash` can be put to a maintainer as a defect of their project.
///
/// The rule SARIF and `DefectDojo` apply: not a fault of the generated harness,
/// and not one held because it does not depend on the input.
#[must_use]
pub fn is_reportable(crash: &Crash) -> bool {
    crash.origin != CrashOrigin::Harness && !crate::finding_proof::held_for_usage_review(crash)
}

/// `text` without this machine's paths.
///
/// Model-written text and sanitizer logs can quote the crash input, the
/// project or the sandbox mount by absolute path.
#[must_use]
pub fn public_text(text: &str, crash: &Crash, target: Option<&TargetCandidate>) -> String {
    public_text_in(
        text,
        crash,
        target.map(|target| target.project_root.as_path()),
    )
}

/// [`public_text`] for a caller that knows the project's root but holds no
/// target record.
#[must_use]
pub fn public_text_in(text: &str, crash: &Crash, project_root: Option<&std::path::Path>) -> String {
    let mut text = text.to_owned();
    if let Some(name) = crash.input_path.file_name() {
        text = text.replace(
            &crash.input_path.display().to_string(),
            &name.to_string_lossy(),
        );
    }
    if let Some(root) = project_root.map(|root| root.display().to_string()) {
        if root.len() > 1 {
            text = replace_path(&text, &format!("{root}/"), "");
            text = replace_path(&text, &root, "<project>");
        }
    }
    text = replace_path(&text, "/work/", "");
    if let Some(home) = std::env::var_os("HOME").map(|home| home.to_string_lossy().into_owned()) {
        if home.len() > 1 {
            text = text.replace(&home, "~");
        }
    }
    text
}

/// Replace the absolute path `prefix` where one starts, so `/work/` is not cut
/// out of `src/work/queue.c`. `-I/work/include` is a flag and its path.
fn replace_path(text: &str, prefix: &str, with: &str) -> String {
    // A path of several components cannot be the middle of a relative one by
    // chance, and missing it would publish this machine's layout.
    if prefix.trim_end_matches('/').matches('/').count() > 1 {
        return text.replace(prefix, with);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(prefix) {
        let before = &text[..text.len() - rest.len() + at];
        let word = before
            .rsplit(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '/')))
            .next()
            .unwrap_or_default();
        let flag = word.starts_with('-') && !word.contains('/');
        out.push_str(&rest[..at]);
        out.push_str(if word.is_empty() || word.ends_with('/') || flag {
            with
        } else {
            prefix
        });
        rest = &rest[at + prefix.len()..];
    }
    out.push_str(rest);
    out
}

/// What replaying the input showed, as a Markdown list. Empty when no replay
/// ran.
fn confirmation(crash: &Crash) -> String {
    let mut lines = Vec::new();
    if let Some(reproduction) = &crash.reproduction {
        for (label, observations) in [
            ("Original input", &reproduction.original),
            ("Minimized input", &reproduction.candidate),
        ] {
            let tally = tally_replays(crash, reproduction, observations);
            lines.extend(tally.describe().map(|text| format!("- {label}: {text}")));
        }
    }
    if let Some(finding) = control_finding(crash) {
        lines.push(format!("- Unrelated control inputs: {finding}"));
    }
    lines.join("\n")
}

/// The evidence sections an issue and an advisory share: what happened, how
/// often it did, and the cause and fix when one was drafted.
#[must_use]
pub fn finding_sections(
    crash: &Crash,
    target: Option<&TargetCandidate>,
    input: Option<&InputPreview>,
) -> String {
    let public = |text: &str| public_text(text, crash, target);
    let mut md = String::new();
    let evidence = render_evidence(crash, input, ReportLanguage::En);
    if !evidence.trim().is_empty() {
        let _ = writeln!(md, "## Evidence\n\n{}\n", public(evidence.trim_end()));
    }
    let confirmation = confirmation(crash);
    if !confirmation.is_empty() {
        let _ = writeln!(md, "## Confirmation\n\n{confirmation}\n");
    }
    let drafted = |text: &Option<String>| {
        text.as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(public)
    };
    if let Some(report) = &crash.bug_report {
        let (cause, fix) = (drafted(&report.root_cause), drafted(&report.suggested_fix));
        if cause.is_some() || fix.is_some() {
            md.push_str(
                "## Analysis\n\nDrafted by a language model from the evidence above. Check it \
                 before relying on it.\n\n",
            );
        }
        if let Some(cause) = cause {
            let _ = writeln!(md, "**Root cause.** {}\n", escape_markdown_text(&cause));
        }
        if let Some(fix) = fix {
            let info = if fix.contains("@@") || fix.starts_with("---") {
                "diff"
            } else {
                ""
            };
            let _ = writeln!(
                md,
                "**Suggested fix.**\n\n{}\n",
                fenced_code_block(info, &fix)
            );
        }
    }
    md
}

/// The sanitizer's report of the input the bundle carries.
fn expected_output(crash: &Crash, target: Option<&TargetCandidate>) -> Option<String> {
    let report = hf_crash::readable_report(input_log(crash)?, MAX_REPORT_LINES)?;
    Some(public_text(&report, crash, target))
}

/// The shell command that recreates a small input byte for byte.
///
/// Octal escapes are the one form POSIX `printf` defines, so the command needs
/// no tool a minimal build image may lack.
fn input_command(input: &[u8], file: &str) -> Option<String> {
    if input.len() > MAX_EMBEDDED_INPUT_BYTES {
        return None;
    }
    let mut octal = String::with_capacity(input.len() * 4);
    for byte in input {
        // Writing to a String is infallible.
        let _ = write!(octal, "\\{byte:03o}");
    }
    Some(format!("printf '{octal}' > {file}"))
}

/// Render the advisory that accompanies a reproduction bundle.
#[must_use]
pub fn render_advisory(
    crash: &Crash,
    target: Option<&TargetCandidate>,
    manifest: &ReproManifest,
    harness_source: &str,
    input: &[u8],
    preview: Option<&InputPreview>,
) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "# {}: {}\n",
        escape_markdown_text(&manifest.target),
        escape_markdown_text(&public_text(&title(crash), crash, target))
    );
    let _ = writeln!(md, "| | |\n| --- | --- |");
    let mut row = |label: &str, value: String| {
        let _ = writeln!(md, "| {label} | {} |", value.replace('|', "\\|"));
    };
    row("Project", inline_code(&manifest.project));
    row("Function", inline_code(&manifest.target));
    if let Some(target) = target {
        let file = public_text(
            &target.location.file.display().to_string(),
            crash,
            Some(target),
        );
        row(
            "Declared at",
            inline_code(&format!("{file}:{}", target.location.line)),
        );
    }
    row(
        "Weakness",
        escape_markdown_text(&crate::report::weakness_label(crash)),
    );
    row(
        "Found with",
        format!(
            "{} and the {} sanitizer",
            escape_markdown_text(&manifest.engine),
            escape_markdown_text(&manifest.sanitizer)
        ),
    );
    let _ = writeln!(md);
    md.push_str(&finding_sections(crash, target, preview));

    md.push_str("## Reproduce\n\n");
    md.push_str(
        "Run these commands in a throwaway container: the program is built to crash. They use \
         the files that came with this document.\n\n",
    );
    let commands = format!(
        "{}\n{}",
        manifest.build_command.trim_end(),
        manifest.run_command()
    );
    let _ = writeln!(md, "{}\n", fenced_code_block("sh", &commands).trim_end());
    if let Some(command) = input_command(input, &manifest.input_filename) {
        let _ = writeln!(
            md,
            "If you have only this document, this recreates the input:\n\n{}\n",
            fenced_code_block("sh", &command).trim_end()
        );
    }
    if let Some(output) = expected_output(crash, target) {
        let _ = writeln!(
            md,
            "The sanitizer reports this, without the fuzzer's own frames; addresses and process \
             ids differ from run to run:\n\n{}\n",
            fenced_code_block("text", &output).trim_end()
        );
    }
    let shown: String = harness_source.chars().take(MAX_HARNESS_CHARS).collect();
    let _ = writeln!(
        md,
        "## Harness\n\nThe program that called {}, saved as {}{}:\n\n{}",
        inline_code(&manifest.target),
        inline_code(&manifest.harness_filename),
        if shown.len() < harness_source.len() {
            " (its beginning)"
        } else {
            ""
        },
        fenced_code_block(
            match manifest.language.as_str() {
                "Cpp" => "cpp",
                "C" => "c",
                _ => "",
            },
            &public_text(&shown, crash, target)
        )
    );
    md
}

fn title(crash: &Crash) -> String {
    crash
        .bug_report
        .as_ref()
        .map(|report| report.title.trim().to_owned())
        .filter(|title| !title.is_empty() && !hf_crash::report::is_fallback_title(crash, title))
        .unwrap_or_else(|| crash.summary.clone())
}

#[cfg(test)]
#[path = "advisory_tests.rs"]
mod tests;
