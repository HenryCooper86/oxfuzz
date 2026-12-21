//! Markdown campaign report.
//!
//! After a discover -> harness -> run -> triage cycle, [`render_markdown`]
//! composes a detailed, self-contained Markdown document summarizing the
//! campaign: the target, run configuration, coverage, corpus, and every triaged
//! crash (CASR severity + LLM bug report). The output is plain `CommonMark`
//! with `GitHub`-flavored tables, so it pastes into any Markdown tool unchanged.
//!
//! [`ReportData`] is an owned snapshot with no store/runtime references, so the
//! renderer is a pure function and fully unit-testable;
//! [`crate::ServiceContainer::generate_report`] gathers it from the store,
//! coverage, and workspace.

use std::fmt::Write as _;

mod guidance;
pub(crate) use guidance::weakness_label;

use hf_core::crash::{Crash, CrashOrigin, CrashSeverity};
use hf_core::error::ClassifiedError;
use hf_core::target::TargetCandidate;
use hf_coverage::CoverageSummary;
use hf_storage::RunRecord;

/// The language a report is composed in.
///
/// Serializes as the identifiers the desktop app's `Locale` already uses, so the
/// GUI passes its current selection through unchanged. Two variants because two
/// languages exist; a third later is a compile error at every match site, which
/// is the intended behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReportLanguage {
    /// English. The default when a caller specifies nothing.
    #[default]
    En,
    /// Simplified Chinese.
    Zh,
}

impl std::str::FromStr for ReportLanguage {
    type Err = ClassifiedError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "en" => Ok(Self::En),
            "zh" => Ok(Self::Zh),
            other => Err(ClassifiedError::Validation(format!(
                "unknown report language '{other}'; accepted values are 'en' and 'zh'"
            ))),
        }
    }
}

/// The title of the native save dialog a desktop shell opens when exporting a
/// composed report.
///
/// Lives here rather than in the shell because the shell is a thin presentation
/// layer with no localization table of its own, and this string names the same
/// artifact `Labels::report_noun` does. It is chrome, not report body content,
/// so it is not part of [`Labels`] -- the renderer never writes it.
///
/// The default export filename stays the ASCII `oxfuzz_report_{target}.{ext}`:
/// that is a technical artifact name, not prose.
#[must_use]
pub const fn export_dialog_title(language: ReportLanguage) -> &'static str {
    match language {
        ReportLanguage::En => "Export fuzzing report",
        ReportLanguage::Zh => "导出模糊测试报告",
    }
}

/// The title of the same dialog when the document's type is not known.
///
/// [`export_dialog_title`] names the fuzzing report, the artifact
/// [`Labels::report_noun`] names, and is correct only where the caller composed
/// one. `ServiceContainer::export_markdown` is handed content composed
/// elsewhere: a fuzzing report, an automotive campaign report rendered from
/// `AutomotiveLabels`, or a saved draft of either. A draft records no document
/// type any more than it records a language, so naming one would mean guessing,
/// and the two label structs exist separately precisely because the documents
/// share almost no vocabulary.
///
/// So this names none. It is document-neutral in both languages, and the
/// English value is the string that dialog has always shown.
#[must_use]
pub const fn document_export_dialog_title(language: ReportLanguage) -> &'static str {
    match language {
        ReportLanguage::En => "Export report",
        ReportLanguage::Zh => "导出报告",
    }
}

/// Corpus composition for the report.
#[derive(Debug, Clone, Copy, Default)]
pub struct CorpusStats {
    pub count: usize,
    pub total_bytes: u64,
    pub seeds: usize,
    pub from_fuzzer: usize,
    pub minimized: usize,
}

/// An owned snapshot of everything a campaign report renders. Gathered by
/// [`crate::ServiceContainer::generate_report`]; rendered by [`render_markdown`].
#[derive(Debug, Clone)]
pub struct ReportData {
    /// RFC3339 timestamp the report was generated.
    pub generated_at: String,
    /// Project root path (as configured).
    pub project: String,
    /// Target symbol the campaign fuzzed.
    pub target: String,
    /// `oxfuzz` version that produced the report.
    pub tool_version: String,
    /// The discovered target, if it could be resolved.
    pub candidate: Option<TargetCandidate>,
    /// The most recent run for the project, if any.
    pub run: Option<RunRecord>,
    /// Triaged, deduplicated crashes for the run.
    pub crashes: Vec<Crash>,
    /// Findings earlier runs of the target confirmed that the reported run did
    /// not re-observe (deduplicated by stack signature, newest run first).
    /// Absent from a run is not fixed, so they stay in the report.
    pub earlier_findings: Vec<Crash>,
    /// The crash inputs of `crashes` and `earlier_findings` that could be
    /// read, by crash id.
    pub inputs: std::collections::HashMap<uuid::Uuid, crate::finding_evidence::InputPreview>,
    /// The newest model verdict on each crash that has one. Advisory.
    pub verdicts: std::collections::HashMap<uuid::Uuid, crate::verification::CrashVerdict>,
    /// Line/function/region coverage, if it could be computed.
    pub coverage: Option<CoverageSummary>,
    /// Number of project functions covered by the corpus.
    pub covered_functions: usize,
    /// Corpus composition.
    pub corpus: CorpusStats,
}

/// Every piece of report scaffolding the renderer writes itself.
///
/// A struct rather than a key-to-string map: a map's failure mode is a missing
/// or misspelled key rendering silently as the key, which no gate catches. Here
/// a missing translation does not compile.
///
/// Data flowing through the report -- paths, signatures, stack frames, engine
/// names, figures -- is never routed through this struct and is never
/// translated.
pub struct Labels {
    /// The language these labels are written in; selects the weakness
    /// guidance text, which lives with the weakness classes.
    pub language: ReportLanguage,
    // Document header
    pub title_prefix: &'static str,
    pub project: &'static str,
    pub target: &'static str,
    pub generated: &'static str,
    pub tool: &'static str,
    // Section headings
    pub executive_summary: &'static str,
    pub visual_summary: &'static str,
    pub target_section: &'static str,
    pub run_section: &'static str,
    pub coverage_section: &'static str,
    pub corpus_section: &'static str,
    pub findings_section: &'static str,
    pub finding_prefix: &'static str,
    /// Heading for the deterministic CASR exploitability classifications.
    pub casr_verdicts_section: &'static str,
    /// Explanation that CASR exploitability is evidence, not proof that the
    /// target contains a vulnerability.
    pub casr_verdicts_note: &'static str,
    /// Empty state when there are no findings for CASR to classify.
    pub no_casr_verdicts: &'static str,
    /// Heading for faults that lie in the generated harness rather than the
    /// project under test.
    pub harness_defects_section: &'static str,
    /// One line explaining why those are listed apart from the findings.
    pub harness_defects_note: &'static str,
    /// Heading for input-independent faults held until a person reviews the
    /// harness's API usage.
    pub held_section: &'static str,
    /// One line explaining the hold and how to resolve it.
    pub held_note: &'static str,
    // Executive summary narrative
    pub status_unknown: &'static str,
    pub engine_unknown: &'static str,
    pub coverage_unknown: &'static str,
    pub no_crashes_summary: &'static str,
    pub crashes_summary_lead: &'static str,
    pub crashes_summary_unit: &'static str,
    pub crashes_summary_of_which: &'static str,
    pub crashes_summary_rank: &'static str,
    pub inline_engine: &'static str,
    pub inline_status: &'static str,
    // Punctuation the renderer joins around label/value slots wherever the
    // same mark serves the same purpose -- reused rather than duplicated
    // per-callsite (e.g. `narrative_comma` also separates the corpus
    // bullet's two values; the parens here also wrap the bug-report
    // severity guess). Not markdown (`**` stays literal in templates -- it
    // is formatting, not punctuation); these are the comma/parentheses/full
    // stop a language's own convention supplies (e.g. Chinese "，（）。").
    pub narrative_comma: &'static str,
    pub narrative_open_paren: &'static str,
    pub narrative_close_paren: &'static str,
    pub narrative_full_stop: &'static str,
    // Executive summary bullets
    pub unique_crashes: &'static str,
    pub exploitable_line: &'static str,
    pub corpus_line: &'static str,
    pub corpus_input_unit: &'static str,
    pub line_coverage: &'static str,
    pub line_coverage_unit: &'static str,
    // Visual summary
    pub coverage_bold: &'static str,
    pub bar_lines: &'static str,
    pub bar_functions: &'static str,
    pub bar_regions: &'static str,
    pub chart_coverage_title: &'static str,
    pub chart_percent_covered: &'static str,
    pub chart_crash_severity: &'static str,
    pub chart_crash_kinds: &'static str,
    pub no_visual_data: &'static str,
    // Shared table headers
    pub col_property: &'static str,
    pub col_value: &'static str,
    // Target table
    pub no_target_metadata: &'static str,
    pub row_symbol: &'static str,
    pub row_kind: &'static str,
    pub row_language: &'static str,
    pub row_signature: &'static str,
    pub row_input_surface: &'static str,
    pub row_complexity: &'static str,
    pub row_accumulated_complexity: &'static str,
    pub row_reachable_functions: &'static str,
    pub row_fit_score: &'static str,
    // Run table
    pub no_run_recorded: &'static str,
    pub row_engine: &'static str,
    pub row_status: &'static str,
    pub row_started: &'static str,
    pub row_ended: &'static str,
    pub row_duration: &'static str,
    pub row_sanitizer: &'static str,
    pub row_budget: &'static str,
    // Coverage table
    pub no_coverage_data: &'static str,
    /// The same where the run's engine has no source-coverage measurement.
    pub no_coverage_for_engine: &'static str,
    pub col_metric: &'static str,
    pub col_covered: &'static str,
    pub col_total: &'static str,
    pub col_percent: &'static str,
    pub functions_exercised: &'static str,
    // Corpus table
    pub row_entries: &'static str,
    pub row_total_size: &'static str,
    pub row_seeds: &'static str,
    pub row_from_fuzzer: &'static str,
    pub row_minimized: &'static str,
    // Findings table
    pub col_index: &'static str,
    pub col_severity: &'static str,
    pub col_location: &'static str,
    pub no_crashes_found: &'static str,
    // Finding detail
    // bullet_colon is the ": " joiner every "- Label: value" line in the
    // document uses (also the H1 title, the "## Finding N:" heading, and the
    // executive-summary bullets) -- one field, reused everywhere the mark is
    // the same, rather than a colon field per call site.
    pub bullet_colon: &'static str,
    pub bullet_kind: &'static str,
    pub bullet_stack_signature: &'static str,
    pub bullet_input: &'static str,
    pub bullet_casr_verdict: &'static str,
    pub bullet_crash_line: &'static str,
    pub bullet_cluster: &'static str,
    pub bullet_minimized: &'static str,
    pub reproduction_observed: &'static str,
    pub reproduction_original: &'static str,
    pub reproduction_candidate: &'static str,
    pub reproduction_confirmation: &'static str,
    /// Stated instead of counts when no replay could start.
    pub reproduction_not_tested: &'static str,
    /// Appended to the counts; `{n}` replays could not start.
    pub reproduction_some_failed: &'static str,
    pub bool_yes: &'static str,
    pub bool_no: &'static str,
    pub stack_trace: &'static str,
    pub bug_report_heading: &'static str,
    pub severity_guess_label: &'static str,
    pub reproduction: &'static str,
    /// Introduces the command that exports a finding's reproduction bundle.
    pub replay_bundle: &'static str,
    /// Heading of the evidence re-appended to a model-composed report.
    pub finding_evidence_section: &'static str,
    /// What sets that section apart from the composed text.
    pub finding_evidence_note: &'static str,
    pub root_cause: &'static str,
    pub suggested_fix: &'static str,
    // CASR exploitability terms. Scaffolding, not data: these are literals the
    // renderer writes. See the design's section 6.
    pub casr_exploitable: &'static str,
    pub casr_probably_exploitable: &'static str,
    pub casr_not_exploitable: &'static str,
    pub casr_undefined: &'static str,
    /// Value used when CASR produced no report for a finding.
    pub casr_unavailable: &'static str,
    // Footer
    pub generated_by: &'static str,
    pub footer_on: &'static str,
    pub composed_by: &'static str,
    // Exported-document metadata, not report body content: the noun in the
    // title an export builds, which reaches the reader as the HTML document's
    // <title>. The renderer never writes it, but it is still prose that follows
    // the report's language, so it belongs with the labels rather than being a
    // literal at the export call site.
    pub report_noun: &'static str,
    // Measured run figures
    pub row_total_execs: &'static str,
    pub row_peak_execs: &'static str,
    pub row_edges: &'static str,
    pub row_crashing_inputs: &'static str,
    pub row_unique_findings: &'static str,
    /// Value for a figure the engine did not report; never rendered as 0.
    pub not_measured: &'static str,
    // Run status, in place of the storage enum's identifiers
    pub status_pending: &'static str,
    pub status_running: &'static str,
    pub status_completed: &'static str,
    pub status_failed: &'static str,
    pub status_cancelled: &'static str,
    // Severity rating bands of the 0-10 security-severity score
    pub severity_critical: &'static str,
    pub severity_high: &'static str,
    pub severity_medium: &'static str,
    pub severity_low: &'static str,
    /// Executive-summary bullet naming the most severe finding's rating.
    pub highest_severity: &'static str,
    /// Value of that bullet when there is no finding.
    pub severity_none: &'static str,
    // Per-finding guidance
    pub col_weakness: &'static str,
    pub bullet_weakness: &'static str,
    pub bullet_severity: &'static str,
    pub impact_heading: &'static str,
    pub remediation_heading: &'static str,
    pub verification_heading: &'static str,
    pub verification_text: &'static str,
    /// The verification step where no sanitizer build exists to rebuild.
    pub verification_text_managed: &'static str,
    // Recommendations. `{name}` slots are filled by the renderer with data.
    pub recommendations_section: &'static str,
    /// `{n}` finding number, `{severity}`, `{cwe}`, `{name}`, `{location}`, `{step}`.
    pub rec_fix_finding: &'static str,
    /// `{n}` count of further findings not itemized.
    pub rec_more_findings: &'static str,
    pub rec_verify_fixes: &'static str,
    /// `{n}` harness defect count.
    pub rec_harness_defects: &'static str,
    pub rec_first_crash: &'static str,
    /// `{percent}`, `{missing}`, `{total}`.
    pub rec_coverage: &'static str,
    /// `{duration}`.
    pub rec_duration: &'static str,
    pub rec_sanitizer_address_only: &'static str,
    pub rec_sanitizer_none: &'static str,
    /// `{rate}`.
    pub rec_throughput: &'static str,
    pub rec_seeds: &'static str,
    /// `{coverage}`.
    pub rec_clean: &'static str,
    // Findings confirmed by earlier runs and not re-observed by this one
    pub earlier_findings_section: &'static str,
    pub earlier_findings_note: &'static str,
    pub earlier_findings_line: &'static str,
    /// Earlier-findings note when the reported run retained crashing inputs
    /// that have not been triaged; `{n}` is their count.
    pub earlier_findings_note_untriaged: &'static str,
    /// First recommendation when the reported run has untriaged crashing
    /// inputs; `{n}` is their count.
    pub rec_triage_pending: &'static str,
}

impl Labels {
    /// The English label set. These strings reproduce the renderer's original
    /// hardcoded literals exactly.
    #[must_use]
    pub const fn english() -> Self {
        Self {
            language: ReportLanguage::En,
            title_prefix: "Fuzzing Report",
            project: "Project",
            target: "Target",
            generated: "Generated",
            tool: "Tool",
            executive_summary: "Executive Summary",
            visual_summary: "Visual Summary",
            target_section: "Target",
            run_section: "Run",
            coverage_section: "Coverage",
            corpus_section: "Corpus",
            findings_section: "Findings",
            finding_prefix: "Finding",
            casr_verdicts_section: "CASR Vulnerability Verdicts",
            casr_verdicts_note: "CASR classifies crash exploitability. This verdict does not \
                                 independently establish that the crash is a vulnerability in \
                                 the target.",
            no_casr_verdicts: "No target crashes were available for a CASR vulnerability verdict.",
            harness_defects_section: "Harness defects",
            harness_defects_note: "These crashes fault inside the generated harness, not the \
                                   target. They are harness bugs to fix, not findings about \
                                   the project, and are excluded from the counts above.",
            held_section: "Held for usage review",
            held_note: "These faults reproduced on every benign control input, which points \
                        at how the harness calls the target rather than at the input. They \
                        are not confirmed findings: they stay out of the counts above and \
                        out of SARIF and DefectDojo exports until the harness is repaired or \
                        a person records that its API usage is valid (`oxfuzz triage \
                        --accept-usage <id>`).",
            status_unknown: "no run recorded",
            engine_unknown: "n/a",
            coverage_unknown: "not available",
            no_crashes_summary: "No crashes were found in the most recent campaign",
            crashes_summary_lead: "The campaign surfaced",
            crashes_summary_unit: "unique crash(es)",
            crashes_summary_of_which: "of which",
            crashes_summary_rank: "rank as exploitable or probably exploitable",
            inline_engine: "engine",
            inline_status: "status",
            narrative_comma: ", ",
            narrative_open_paren: " (",
            narrative_close_paren: ")",
            narrative_full_stop: ".",
            unique_crashes: "Unique crashes",
            exploitable_line: "Exploitable / probably exploitable",
            corpus_line: "Corpus",
            corpus_input_unit: "input(s)",
            line_coverage: "Line coverage",
            line_coverage_unit: "lines",
            coverage_bold: "Coverage",
            bar_lines: "Lines",
            bar_functions: "Functions",
            bar_regions: "Regions",
            chart_coverage_title: "Coverage (%)",
            chart_percent_covered: "Percent covered",
            chart_crash_severity: "Crash severity",
            chart_crash_kinds: "Crash kinds",
            no_visual_data: "No coverage or crash data yet to visualize.",
            col_property: "Property",
            col_value: "Value",
            no_target_metadata: "Target metadata was not available (not discovered).",
            row_symbol: "Symbol",
            row_kind: "Kind",
            row_language: "Language",
            row_signature: "Signature",
            row_input_surface: "Input surface",
            row_complexity: "Complexity",
            row_accumulated_complexity: "Accumulated complexity",
            row_reachable_functions: "Reachable functions",
            row_fit_score: "Fit score",
            no_run_recorded: "No run has been recorded for this project.",
            row_engine: "Engine",
            row_status: "Status",
            row_started: "Started",
            row_ended: "Ended",
            row_duration: "Duration",
            row_sanitizer: "Sanitizer",
            row_budget: "Budget",
            no_coverage_data: "Source coverage was not measured: no C or C++ harness is \
                               built, the harness owns its input loop and has no coverage \
                               build, the measurement was not approved, or it did not \
                               complete.",
            no_coverage_for_engine: "Source coverage is measured for C and C++ harnesses \
                                     only. For this engine, the coverage figure is the \
                                     engine's own counter in the run summary.",
            col_metric: "Metric",
            col_covered: "Covered",
            col_total: "Total",
            col_percent: "Percent",
            functions_exercised: "project function(s) are exercised by the corpus.",
            row_entries: "Entries",
            row_total_size: "Total size",
            row_seeds: "Seeds",
            row_from_fuzzer: "From fuzzer",
            row_minimized: "Minimized",
            col_index: "#",
            col_severity: "Severity",
            col_location: "Location",
            no_crashes_found: "No crashes were found. There is nothing to triage.",
            bullet_colon: ": ",
            bullet_kind: "Kind",
            bullet_stack_signature: "Stack signature",
            bullet_input: "Input",
            bullet_casr_verdict: "CASR vulnerability verdict",
            bullet_crash_line: "Crash line",
            bullet_cluster: "Cluster",
            bullet_minimized: "Minimized",
            reproduction_observed: "Observed reproduction",
            reproduction_original: "original",
            reproduction_candidate: "candidate",
            reproduction_confirmation: "Confirmation",
            reproduction_not_tested: "not tested, because no replay could run in the sandbox",
            reproduction_some_failed: "; {n} more could not run",
            bool_yes: "yes",
            bool_no: "no",
            stack_trace: "Stack trace:",
            bug_report_heading: "Bug report",
            severity_guess_label: "severity guess: ",
            reproduction: "Reproduction:",
            replay_bundle: "Export a bundle with the harness, this input and the build command:",
            finding_evidence_section: "Finding Evidence",
            finding_evidence_note: "Measured by the sanitizer or copied from the run. No model \
                                    wrote this section; where the text above disagrees with it, \
                                    this section is right.",
            root_cause: "Root cause:",
            suggested_fix: "Suggested fix:",
            casr_exploitable: "Exploitable",
            casr_probably_exploitable: "Probably exploitable",
            casr_not_exploitable: "Not exploitable",
            casr_undefined: "Undefined",
            casr_unavailable: "Unavailable",
            generated_by: "Generated by oxfuzz",
            footer_on: "on",
            composed_by: "Composed by oxfuzz",
            report_noun: "report",
            row_total_execs: "Total executions",
            row_peak_execs: "Executions per second (peak)",
            row_edges: "Edges covered",
            row_crashing_inputs: "Crashing inputs retained",
            row_unique_findings: "Unique findings",
            not_measured: "not measured",
            status_pending: "Pending",
            status_running: "Running",
            status_completed: "Completed",
            status_failed: "Failed",
            status_cancelled: "Cancelled",
            severity_critical: "Critical",
            severity_high: "High",
            severity_medium: "Medium",
            severity_low: "Low",
            highest_severity: "Highest severity",
            severity_none: "none",
            col_weakness: "Weakness",
            bullet_weakness: "Weakness",
            bullet_severity: "Severity",
            impact_heading: "Impact.",
            remediation_heading: "Remediation.",
            verification_heading: "Verification.",
            verification_text: "Rebuild with the same sanitizer and replay this finding's \
                                reproducer in the sandbox: the fixed build must no longer \
                                crash. Keep the reproducer in the regression corpus so the \
                                bug cannot return unnoticed.",
            verification_text_managed: "Replay this finding's reproducer in the sandbox \
                                        against the fixed code: it must no longer fail. \
                                        Keep the reproducer in the regression corpus so \
                                        the bug cannot return unnoticed.",
            recommendations_section: "Recommendations",
            rec_fix_finding: "Fix Finding {n} ({severity}, {cwe} {name}) at {location}: {step}",
            rec_more_findings: "Fix the remaining {n} finding(s) in the order of the findings \
                                table, following each finding's remediation.",
            rec_verify_fixes: "After each fix, replay every reproducer against the patched \
                               build and rerun the campaign from the same corpus to confirm \
                               the fix and catch regressions.",
            rec_harness_defects: "Fix the {n} harness defect(s) listed below first: a crash \
                                  in the harness ends each execution before the target code \
                                  under test runs.",
            rec_first_crash: "The run stopped at its first crash, so code behind it went \
                              untested. After fixing that crash, rerun the campaign for its \
                              full budget.",
            rec_coverage: "Line coverage is {percent}% and {missing} of {total} functions \
                           were never reached. Extend the harness to call them, add seed \
                           inputs that exercise them, or supply a dictionary of the input \
                           format's tokens.",
            rec_duration: "The campaign ran for {duration}. Short campaigns find shallow \
                           bugs; run for hours to days, or continuously in CI, to reach \
                           deeper program states.",
            rec_sanitizer_address_only: "This campaign used AddressSanitizer only. Also \
                                         fuzz an UndefinedBehaviorSanitizer build (and \
                                         MemorySanitizer for C and C++ targets): those bug \
                                         classes are invisible to AddressSanitizer.",
            rec_sanitizer_none: "This campaign ran without a sanitizer, so memory errors \
                                 that do not crash went unreported. Fuzz AddressSanitizer \
                                 and UndefinedBehaviorSanitizer builds.",
            rec_throughput: "Throughput peaked at {rate} executions per second. Below about \
                             1,000 per second, profile the harness: per-input file I/O, \
                             process start-up, logging, and large allocations are the \
                             usual causes.",
            rec_seeds: "The corpus started without seed inputs. Add a few small, valid \
                        samples of the input format so the fuzzer starts from realistic \
                        structure instead of random bytes.",
            rec_clean: "No crash was found. This does not show the target is free of bugs; \
                        it bounds the risk to the inputs this campaign reached, at {coverage} \
                        coverage.",
            earlier_findings_section: "Findings from earlier runs",
            earlier_findings_note: "Earlier runs of this target confirmed these findings, and \
                                    the latest run did not re-observe them. That does not show \
                                    they are fixed: replay each reproducer against the current \
                                    build to confirm before closing it.",
            earlier_findings_line: "Findings from earlier runs (not re-observed in this run)",
            earlier_findings_note_untriaged: "Earlier runs of this target confirmed these \
                                              findings. The latest run retained {n} crashing \
                                              input(s) that have not been triaged yet, so \
                                              whether it hit them again is not known: triage \
                                              that run, or replay each reproducer against the \
                                              current build, before closing them.",
            rec_triage_pending: "Triage the latest run first: it retained {n} crashing \
                                 input(s) that no finding accounts for yet.",
        }
    }

    /// Resolve the label set for `language`.
    #[must_use]
    pub const fn for_language(language: ReportLanguage) -> Self {
        match language {
            ReportLanguage::En => Self::english(),
            ReportLanguage::Zh => Self::chinese(),
        }
    }
}

impl Labels {
    /// The Simplified Chinese label set.
    ///
    /// CASR exploitability terms carry the original in parentheses: translated
    /// for the reader, greppable and matchable against CASR output.
    #[must_use]
    pub const fn chinese() -> Self {
        Self {
            language: ReportLanguage::Zh,
            title_prefix: "模糊测试报告",
            project: "项目",
            target: "目标",
            generated: "生成时间",
            tool: "工具",
            executive_summary: "摘要",
            visual_summary: "图表概览",
            target_section: "目标",
            run_section: "运行",
            coverage_section: "覆盖率",
            corpus_section: "语料库",
            findings_section: "发现项",
            finding_prefix: "发现项",
            casr_verdicts_section: "CASR 漏洞判定 (CASR Vulnerability Verdicts)",
            casr_verdicts_note:
                "CASR 对崩溃的可利用性进行分类。该判定本身不能独立证明目标中存在漏洞。",
            no_casr_verdicts: "没有可供 CASR 进行漏洞判定的目标崩溃。",
            harness_defects_section: "测试桩缺陷 (Harness defects)",
            harness_defects_note: "这些崩溃发生在生成的测试桩内部，而非目标项目。\
                                   它们是需要修复的测试桩缺陷，不属于对项目的发现项，\
                                   因此不计入上述统计。",
            held_section: "待复核的使用方式 (Held for usage review)",
            held_note: "这些故障在每个良性对照输入上都能复现，说明问题在于测试桩调用目标的方式，\
                        而非输入本身。它们不是已确认的发现项：在修复测试桩或有人记录其 API \
                        用法有效（`oxfuzz triage --accept-usage <id>`）之前，不计入上述统计，\
                        也不会进入 SARIF 和 DefectDojo 导出。",
            unique_crashes: "去重后的崩溃数",
            exploitable_line: "可利用 / 可能可利用",
            corpus_line: "语料库",
            line_coverage: "行覆盖率",
            coverage_bold: "覆盖率",
            bar_lines: "行",
            bar_functions: "函数",
            bar_regions: "区域",
            chart_coverage_title: "覆盖率 (%)",
            chart_percent_covered: "覆盖百分比",
            chart_crash_severity: "崩溃严重程度",
            chart_crash_kinds: "崩溃类型",
            no_visual_data: "暂无可视化所需的覆盖率或崩溃数据。",
            col_property: "属性",
            col_value: "值",
            no_target_metadata: "目标元数据不可用（尚未发现）。",
            row_symbol: "符号",
            row_kind: "类型",
            row_language: "语言",
            row_signature: "签名",
            row_input_surface: "输入面",
            row_complexity: "复杂度",
            row_accumulated_complexity: "累计复杂度",
            row_fit_score: "适配评分",
            no_run_recorded: "该项目尚无运行记录。",
            row_engine: "引擎",
            row_status: "状态",
            row_started: "开始时间",
            row_ended: "结束时间",
            row_duration: "时长",
            row_sanitizer: "消毒器",
            row_budget: "预算",
            col_metric: "指标",
            col_covered: "已覆盖",
            col_total: "总计",
            col_percent: "百分比",
            row_entries: "条目数",
            row_total_size: "总大小",
            row_seeds: "种子",
            row_from_fuzzer: "来自模糊测试",
            row_minimized: "已最小化",
            col_index: "序号",
            col_severity: "严重程度",
            col_location: "位置",
            bullet_kind: "类型",
            bullet_stack_signature: "堆栈签名",
            bullet_input: "输入",
            bullet_casr_verdict: "CASR 漏洞判定",
            bullet_crash_line: "崩溃位置",
            bullet_cluster: "簇",
            bullet_minimized: "已最小化",
            reproduction_observed: "实测复现",
            reproduction_original: "原始输入",
            reproduction_candidate: "候选输入",
            reproduction_confirmation: "确认",
            reproduction_not_tested: "未测试，沙箱中未能执行任何复现",
            reproduction_some_failed: "；另有 {n} 次未能执行",
            stack_trace: "堆栈：",
            no_crashes_found: "未发现崩溃，无需分类定级。",
            bug_report_heading: "缺陷报告",
            reproduction: "复现步骤：",
            replay_bundle: "导出包含测试驱动、该输入与构建命令的复现包：",
            finding_evidence_section: "发现项证据",
            finding_evidence_note: "以下内容由检测器测得或直接取自本次运行，并非模型撰写；\
                                    如与上文不一致，以本节为准。",
            root_cause: "根本原因：",
            suggested_fix: "修复建议：",
            casr_exploitable: "可利用 (Exploitable)",
            casr_probably_exploitable: "可能可利用 (Probably exploitable)",
            casr_not_exploitable: "不可利用 (Not exploitable)",
            casr_undefined: "未确定 (Undefined)",
            casr_unavailable: "不可用 (Unavailable)",
            generated_by: "由 oxfuzz 生成",
            status_unknown: "无运行记录",
            engine_unknown: "不适用",
            coverage_unknown: "不可用",
            no_crashes_summary: "最近一次测试活动未发现崩溃",
            crashes_summary_lead: "本次测试活动发现",
            crashes_summary_unit: "个去重崩溃",
            crashes_summary_of_which: "其中",
            crashes_summary_rank: "个被判定为可利用或可能可利用",
            narrative_comma: "，",
            narrative_open_paren: "（",
            narrative_close_paren: "）",
            narrative_full_stop: "。",
            bullet_colon: "：",
            inline_engine: "引擎",
            inline_status: "状态",
            corpus_input_unit: "个输入",
            line_coverage_unit: "行",
            row_reachable_functions: "可达函数",
            no_coverage_data: "未测量源码覆盖率：尚未构建 C 或 C++ 测试桩，测试桩自行管理输入循环\
                               而没有覆盖率构建，测量未获批准，或测量未能完成。",
            no_coverage_for_engine: "源码覆盖率仅针对 C 和 C++ 测试桩测量。对于该引擎，\
                                     覆盖率数值为运行摘要中引擎自身的计数器。",
            functions_exercised: "个项目函数被语料库覆盖。",
            bool_yes: "是",
            bool_no: "否",
            severity_guess_label: "严重程度推测：",
            footer_on: "于",
            composed_by: "由 oxfuzz 撰写",
            report_noun: "报告",
            row_total_execs: "总执行次数",
            row_peak_execs: "每秒执行次数（峰值）",
            row_edges: "已覆盖边数",
            row_crashing_inputs: "保留的崩溃输入",
            row_unique_findings: "去重后的发现项",
            not_measured: "未测得",
            status_pending: "等待中",
            status_running: "运行中",
            status_completed: "已完成",
            status_failed: "失败",
            status_cancelled: "已取消",
            severity_critical: "严重",
            severity_high: "高",
            severity_medium: "中",
            severity_low: "低",
            highest_severity: "最高严重程度",
            severity_none: "无",
            col_weakness: "缺陷类型",
            bullet_weakness: "缺陷类型",
            bullet_severity: "严重程度",
            impact_heading: "影响。",
            remediation_heading: "修复方法。",
            verification_heading: "验证。",
            verification_text: "使用相同的消毒器重新构建，并在沙箱中回放该发现项的复现输入：\
                                修复后的构建不应再崩溃。将复现输入保留在回归语料库中，\
                                以免该缺陷再次出现而不被察觉。",
            verification_text_managed: "在沙箱中针对修复后的代码回放该发现项的复现输入：\
                                        不应再失败。将复现输入保留在回归语料库中，\
                                        以免该缺陷再次出现而不被察觉。",
            recommendations_section: "修复建议与后续工作",
            rec_fix_finding: "修复发现项 {n}（{severity}，{cwe} {name}，位置 {location}）：{step}",
            rec_more_findings: "按发现项表格的顺序修复其余 {n} 个发现项，并遵循各自的修复方法。",
            rec_verify_fixes: "每次修复后，用打过补丁的构建回放所有复现输入，并从相同的语料库\
                               重新运行测试活动，以确认修复并发现回归。",
            rec_harness_defects: "请先修复下文列出的 {n} 个测试桩缺陷：测试桩中的崩溃会在\
                                  被测目标代码运行之前结束每次执行。",
            rec_first_crash: "本次运行在第一个崩溃处停止，其后的代码未被测试。修复该崩溃后，\
                              请按完整预算重新运行测试活动。",
            rec_coverage: "行覆盖率为 {percent}%，{total} 个函数中有 {missing} 个从未被执行到。\
                           请扩展测试桩以调用这些函数、添加能触达它们的种子输入，\
                           或提供输入格式的词典。",
            rec_duration: "本次测试活动运行了 {duration}。短时间的测试只能发现浅层缺陷；\
                           请运行数小时到数天，或在 CI 中持续运行，以到达更深的程序状态。",
            rec_sanitizer_address_only: "本次测试活动只使用了 AddressSanitizer。请同时对 \
                                         UndefinedBehaviorSanitizer 构建（C 目标还应包括 \
                                         MemorySanitizer）进行模糊测试：这些缺陷类型 \
                                         AddressSanitizer 无法发现。",
            rec_sanitizer_none: "本次测试活动未使用消毒器，未导致崩溃的内存错误不会被报告。\
                                 请对 AddressSanitizer 和 UndefinedBehaviorSanitizer \
                                 构建进行模糊测试。",
            rec_throughput: "吞吐量峰值为每秒 {rate} 次执行。低于每秒约 1,000 次时，请分析\
                             测试桩的性能：逐输入的文件 I/O、进程启动、日志和大块内存分配\
                             是常见原因。",
            rec_seeds: "语料库在开始时没有种子输入。请添加几个小而合法的输入格式样本，\
                        使模糊器从真实的结构出发，而不是从随机字节出发。",
            rec_clean: "未发现崩溃。这并不能证明目标没有缺陷；它只说明在本次测试活动\
                        到达的输入范围内（覆盖率 {coverage}）风险有限。",
            earlier_findings_section: "早期运行的发现项",
            earlier_findings_note: "这些发现项由该目标的早期运行确认，最近一次运行未再次观察到。\
                                    这并不能说明它们已被修复：关闭之前，请用当前构建回放每个\
                                    复现输入进行确认。",
            earlier_findings_line: "早期运行的发现项（本次运行未再次观察到）",
            earlier_findings_note_untriaged: "这些发现项由该目标的早期运行确认。最近一次运行\
                                              保留了 {n} 个尚未分类定级的崩溃输入，因此无法\
                                              确定它是否再次触发了这些发现项：关闭之前，请先对\
                                              该运行进行分类定级，或用当前构建回放每个复现输入。",
            rec_triage_pending: "请先对最近一次运行进行分类定级：它保留了 {n} 个尚无发现项\
                                 对应的崩溃输入。",
        }
    }
}

/// Partition a report's crashes into harness defects and the target-only view.
///
/// A fault inside the generated harness is a harness bug, not a finding about
/// the project under test. Both the deterministic rendering and the AI-report
/// guard (`ensure_required_evidence`) partition through this one home so no
/// count, chart, or re-injected section can present a harness defect as a
/// project finding while another part of the same report excludes it.
fn partition_harness_defects(data: &ReportData) -> Partition<'_> {
    let harness_defects: Vec<Crash> = data
        .crashes
        .iter()
        .filter(|crash| crash.origin == CrashOrigin::Harness)
        .cloned()
        .collect();
    let held: Vec<Crash> = data
        .crashes
        .iter()
        .filter(|crash| crate::finding_proof::held_for_usage_review(crash))
        .cloned()
        .collect();
    if harness_defects.is_empty() && held.is_empty() {
        return Partition {
            harness_defects,
            held,
            target: std::borrow::Cow::Borrowed(data),
        };
    }
    let target_only = ReportData {
        crashes: data
            .crashes
            .iter()
            .filter(|crash| {
                crash.origin != CrashOrigin::Harness
                    && !crate::finding_proof::held_for_usage_review(crash)
            })
            .cloned()
            .collect(),
        ..data.clone()
    };
    Partition {
        harness_defects,
        held,
        target: std::borrow::Cow::Owned(target_only),
    }
}

/// A report's crashes split into the confirmed target view and the two groups
/// kept apart from it.
struct Partition<'a> {
    harness_defects: Vec<Crash>,
    /// Input-independent faults awaiting a usage review; SARIF and `DefectDojo`
    /// hold the same set back.
    held: Vec<Crash>,
    target: std::borrow::Cow<'a, ReportData>,
}

/// Render a campaign report as GitHub-flavored Markdown.
#[must_use]
pub fn render_markdown(data: &ReportData, labels: &Labels) -> String {
    let Partition {
        harness_defects,
        held,
        target: data,
    } = partition_harness_defects(data);
    let data = data.as_ref();

    let mut md = String::with_capacity(4096);

    let _ = writeln!(
        md,
        "# {}{}{}",
        labels.title_prefix,
        labels.bullet_colon,
        inline_code(&data.target)
    );
    let _ = writeln!(md);
    let _ = writeln!(md, "| | |");
    let _ = writeln!(md, "|---|---|");
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.project,
        table_inline_code(&data.project)
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.target,
        table_inline_code(&data.target)
    );
    let _ = writeln!(md, "| {} | {} |", labels.generated, data.generated_at);
    let _ = writeln!(md, "| {} | oxfuzz {} |", labels.tool, data.tool_version);
    let _ = writeln!(md);

    render_executive_summary(&mut md, data, labels);
    render_visual_summary(&mut md, data, labels);
    render_target(&mut md, data, labels);
    render_run(&mut md, data, labels);
    render_coverage(&mut md, data, labels);
    render_corpus(&mut md, data, labels);
    render_findings(&mut md, data, labels);
    render_earlier_findings(&mut md, data, harness_defects.len() + held.len(), labels);
    guidance::render_recommendations(&mut md, data, harness_defects.len(), held.len(), labels);
    render_casr_verdicts(&mut md, data, labels);
    render_harness_defects(&mut md, &harness_defects, labels);
    render_held_faults(&mut md, &held, labels);

    let _ = writeln!(md, "---");
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "_{} {} {} {}{}_",
        labels.generated_by,
        data.tool_version,
        labels.footer_on,
        data.generated_at,
        labels.narrative_full_stop
    );
    md
}

/// List faults that lie in the generated harness, apart from the findings.
///
/// Nothing is hidden: a harness defect is real and needs fixing, it is just not
/// a statement about the project under test. Renders nothing when there are
/// none, so an ordinary report is unchanged.
fn render_harness_defects(md: &mut String, defects: &[Crash], labels: &Labels) {
    render_excluded_faults(
        md,
        defects,
        labels.harness_defects_section,
        labels.harness_defects_note,
        labels,
    );
}

/// List input-independent faults that wait for a usage review.
fn render_held_faults(md: &mut String, held: &[Crash], labels: &Labels) {
    render_excluded_faults(md, held, labels.held_section, labels.held_note, labels);
}

fn render_excluded_faults(
    md: &mut String,
    defects: &[Crash],
    section: &str,
    note: &str,
    labels: &Labels,
) {
    if defects.is_empty() {
        return;
    }
    let _ = writeln!(md, "## {section}");
    let _ = writeln!(md);
    let _ = writeln!(md, "{note}");
    let _ = writeln!(md);
    for (index, crash) in defects.iter().enumerate() {
        let _ = writeln!(
            md,
            "- {}{}{} {}",
            labels.finding_prefix,
            labels.bullet_colon,
            index + 1,
            escape_markdown_text(&crash.summary)
        );
        let _ = writeln!(
            md,
            "  - {}{}{}",
            labels.unique_crashes,
            labels.bullet_colon,
            inline_code(&crash.stack_signature)
        );
    }
    let _ = writeln!(md);
}

fn render_executive_summary(md: &mut String, data: &ReportData, labels: &Labels) {
    let _ = writeln!(md, "## {}", labels.executive_summary);
    let _ = writeln!(md);

    let total = data.crashes.len();
    let exploitable = data
        .crashes
        .iter()
        .filter(|c| {
            matches!(
                c.casr.as_ref().map(|r| r.severity),
                Some(CrashSeverity::Exploitable | CrashSeverity::ProbablyExploitable)
            )
        })
        .count();
    let status = data.run.as_ref().map_or(labels.status_unknown, |r| {
        guidance::status_label(r.status, labels)
    });
    let engine = data
        .run
        .as_ref()
        .map_or(labels.engine_unknown, |r| guidance::engine_name(r.engine));
    let cov = data.coverage.map_or_else(
        || labels.coverage_unknown.to_owned(),
        |c| format!("{:.1}% {}", c.line_percent(), labels.line_coverage_unit),
    );

    if total == 0 {
        let _ = writeln!(
            md,
            "{summary}{op}{engine_word} {engine}{comma}{status_word} {status}{cp}{stop}",
            summary = labels.no_crashes_summary,
            op = labels.narrative_open_paren,
            engine_word = labels.inline_engine,
            comma = labels.narrative_comma,
            status_word = labels.inline_status,
            cp = labels.narrative_close_paren,
            stop = labels.narrative_full_stop,
        );
    } else {
        let _ = writeln!(
            md,
            "{lead} **{total} {unit}**{comma}{of_which} **{exploitable}** {rank}{op}{engine_word} {engine}{comma}{status_word} {status}{cp}{stop}",
            lead = labels.crashes_summary_lead,
            unit = labels.crashes_summary_unit,
            comma = labels.narrative_comma,
            of_which = labels.crashes_summary_of_which,
            rank = labels.crashes_summary_rank,
            op = labels.narrative_open_paren,
            engine_word = labels.inline_engine,
            status_word = labels.inline_status,
            cp = labels.narrative_close_paren,
            stop = labels.narrative_full_stop,
        );
    }
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- {}{}**{total}**",
        labels.unique_crashes, labels.bullet_colon
    );
    let _ = writeln!(
        md,
        "- {}{}**{exploitable}**",
        labels.exploitable_line, labels.bullet_colon
    );
    if !data.earlier_findings.is_empty() {
        let _ = writeln!(
            md,
            "- {}{}**{}**",
            labels.earlier_findings_line,
            labels.bullet_colon,
            data.earlier_findings.len()
        );
    }
    let highest = data
        .crashes
        .iter()
        .chain(&data.earlier_findings)
        .map(crate::sarif::security_severity)
        .max_by(f64::total_cmp)
        .map_or(labels.severity_none, |score| {
            guidance::severity_band(score, labels)
        });
    let _ = writeln!(
        md,
        "- {}{}**{highest}**",
        labels.highest_severity, labels.bullet_colon
    );
    let _ = writeln!(
        md,
        "- {}{}**{cov}**",
        labels.line_coverage, labels.bullet_colon
    );
    let _ = writeln!(
        md,
        "- {}{}**{} {}**{}{}",
        labels.corpus_line,
        labels.bullet_colon,
        data.corpus.count,
        labels.corpus_input_unit,
        labels.narrative_comma,
        human_bytes(data.corpus.total_bytes)
    );
    let _ = writeln!(md);
}

/// Visual summary: graphs that render in any Markdown tool (Mermaid charts for
/// rich viewers, plus Unicode bars that render literally everywhere).
fn render_visual_summary(md: &mut String, data: &ReportData, labels: &Labels) {
    let _ = writeln!(md, "## {}", labels.visual_summary);
    let _ = writeln!(md);

    // Coverage bars (universal) first, then Mermaid charts (rich viewers).
    if let Some(c) = data.coverage {
        let _ = writeln!(md, "**{}**", labels.coverage_bold);
        let _ = writeln!(md);
        let _ = writeln!(md, "```text");
        let _ = writeln!(
            md,
            "{:<9} {}",
            labels.bar_lines,
            coverage_bar(c.line_percent())
        );
        let _ = writeln!(
            md,
            "{:<9} {}",
            labels.bar_functions,
            coverage_bar(c.function_percent())
        );
        let _ = writeln!(
            md,
            "{:<9} {}",
            labels.bar_regions,
            coverage_bar(c.region_percent())
        );
        let _ = writeln!(md, "```");
        let _ = writeln!(md);
        let _ = writeln!(md, "{}", coverage_mermaid(c, labels));
        let _ = writeln!(md);
    }

    // Severity distribution pie (only meaningful with crashes).
    if !data.crashes.is_empty() {
        let _ = writeln!(md, "{}", severity_pie_mermaid(&data.crashes, labels));
        let _ = writeln!(md);
        let _ = writeln!(md, "{}", kind_pie_mermaid(&data.crashes, labels));
        let _ = writeln!(md);
    }

    if data.coverage.is_none() && data.crashes.is_empty() {
        let _ = writeln!(md, "_{}_", labels.no_visual_data);
        let _ = writeln!(md);
    }
}

/// A 20-cell Unicode block bar with a trailing percentage, e.g.
/// `████████████░░░░░░░░  60.0%`.
fn coverage_bar(percent: f64) -> String {
    const CELLS: usize = 20;
    let filled = ((percent / 100.0) * CELLS as f64).round() as usize;
    let filled = filled.min(CELLS);
    let bar: String = "█".repeat(filled) + &"░".repeat(CELLS - filled);
    format!("{bar}  {percent:.1}%")
}

/// A Mermaid bar chart of coverage percentages.
///
/// Every interpolated label is quoted. `xychart-beta`'s lexer accepts bare
/// ASCII words but rejects bare CJK ("Lexical error ... Unrecognized text."),
/// so an unquoted `x-axis` category list turns the whole Chinese chart into a
/// syntax error. Quoting is also valid for English and renders identically.
fn coverage_mermaid(c: CoverageSummary, labels: &Labels) -> String {
    format!(
        "```mermaid\n\
         xychart-beta\n\
         \x20   title \"{}\"\n\
         \x20   x-axis [\"{}\", \"{}\", \"{}\"]\n\
         \x20   y-axis \"{}\" 0 --> 100\n\
         \x20   bar [{:.1}, {:.1}, {:.1}]\n\
         ```",
        labels.chart_coverage_title,
        labels.bar_lines,
        labels.bar_functions,
        labels.bar_regions,
        labels.chart_percent_covered,
        c.line_percent(),
        c.function_percent(),
        c.region_percent()
    )
}

/// Resolve a CASR severity to its label. `Debug` output is the raw enum
/// identifier, not the human-readable phrase; it matches the label for two
/// of four variants by coincidence (`Exploitable`, `Undefined`) and differs
/// in spacing and case for the other two (`ProbablyExploitable` /
/// "Probably exploitable", `NotExploitable` / "Not exploitable").
const fn casr_severity_label(severity: CrashSeverity, labels: &Labels) -> &'static str {
    match severity {
        CrashSeverity::Exploitable => labels.casr_exploitable,
        CrashSeverity::ProbablyExploitable => labels.casr_probably_exploitable,
        CrashSeverity::NotExploitable => labels.casr_not_exploitable,
        CrashSeverity::Undefined => labels.casr_undefined,
    }
}

/// A Mermaid pie chart of crash exploitability (CASR severity).
///
/// Unlike `xychart-beta`, the `pie` grammar reads the title as the rest of the
/// line, so a bare CJK title parses; the slice labels are quoted regardless.
fn severity_pie_mermaid(crashes: &[Crash], labels: &Labels) -> String {
    let mut exploitable = 0;
    let mut probably = 0;
    let mut not_exploitable = 0;
    let mut undefined = 0;
    for c in crashes {
        match c.casr.as_ref().map(|r| r.severity) {
            Some(CrashSeverity::Exploitable) => exploitable += 1,
            Some(CrashSeverity::ProbablyExploitable) => probably += 1,
            Some(CrashSeverity::NotExploitable) => not_exploitable += 1,
            _ => undefined += 1,
        }
    }
    let mut out = format!(
        "```mermaid\npie showData\n    title {}\n",
        labels.chart_crash_severity
    );
    for (label, n) in [
        (labels.casr_exploitable, exploitable),
        (labels.casr_probably_exploitable, probably),
        (labels.casr_not_exploitable, not_exploitable),
        (labels.casr_undefined, undefined),
    ] {
        if n > 0 {
            let _ = writeln!(out, "    \"{label}\" : {n}");
        }
    }
    out.push_str("```");
    out
}

/// A Mermaid pie chart of crash kinds (ASan/UBSan/SEGV/...).
///
/// Same quoting rules as [`severity_pie_mermaid`]: bare CJK title is accepted,
/// slice labels are quoted.
fn kind_pie_mermaid(crashes: &[Crash], labels: &Labels) -> String {
    let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for c in crashes {
        *counts.entry(format!("{:?}", c.kind)).or_default() += 1;
    }
    let mut out = format!(
        "```mermaid\npie showData\n    title {}\n",
        labels.chart_crash_kinds
    );
    for (label, n) in counts {
        let _ = writeln!(out, "    \"{label}\" : {n}");
    }
    out.push_str("```");
    out
}

fn render_target(md: &mut String, data: &ReportData, labels: &Labels) {
    let _ = writeln!(md, "## {}", labels.target_section);
    let _ = writeln!(md);
    let Some(c) = &data.candidate else {
        let _ = writeln!(md, "_{}_", labels.no_target_metadata);
        let _ = writeln!(md);
        return;
    };
    let _ = writeln!(md, "| {} | {} |", labels.col_property, labels.col_value);
    let _ = writeln!(md, "|---|---|");
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_symbol,
        table_inline_code(&c.symbol)
    );
    let _ = writeln!(md, "| {} | {:?} |", labels.row_kind, c.kind);
    let _ = writeln!(md, "| {} | {:?} |", labels.row_language, c.language);
    let location = format!(
        "{}:{}:{}",
        c.location.file.display(),
        c.location.line,
        c.location.col
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.col_location,
        table_inline_code(&location)
    );
    if let Some(sig) = &c.signature {
        let _ = writeln!(
            md,
            "| {} | {} |",
            labels.row_signature,
            table_inline_code(sig)
        );
    }
    let _ = writeln!(
        md,
        "| {} | {:?} |",
        labels.row_input_surface, c.input_surface
    );
    let _ = writeln!(md, "| {} | {} |", labels.row_complexity, c.complexity);
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_accumulated_complexity, c.accumulated_complexity
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_reachable_functions,
        c.reachable_functions.len()
    );
    let _ = writeln!(md, "| {} | {:.2} |", labels.row_fit_score, c.fit_score);
    let _ = writeln!(md);
    if !c.rationale.trim().is_empty() {
        let _ = writeln!(md, "> {}", escape_markdown_text(c.rationale.trim()));
        let _ = writeln!(md);
    }
}

fn render_run(md: &mut String, data: &ReportData, labels: &Labels) {
    let _ = writeln!(md, "## {}", labels.run_section);
    let _ = writeln!(md);
    let Some(r) = &data.run else {
        let _ = writeln!(md, "_{}_", labels.no_run_recorded);
        let _ = writeln!(md);
        return;
    };
    let _ = writeln!(md, "| {} | {} |", labels.col_property, labels.col_value);
    let _ = writeln!(md, "|---|---|");
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_engine,
        guidance::engine_name(r.engine)
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_status,
        guidance::status_label(r.status, labels)
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_started,
        r.started_at.to_rfc3339()
    );
    if let Some(ended) = r.ended_at {
        let _ = writeln!(md, "| {} | {} |", labels.row_ended, ended.to_rfc3339());
        let secs = (ended - r.started_at).num_seconds().max(0);
        let _ = writeln!(md, "| {} | {} |", labels.row_duration, human_duration(secs));
    }
    if let Some(cfg) = &r.config {
        if guidance::builds_with_sanitizer(r.engine) {
            let _ = writeln!(
                md,
                "| {} | {} |",
                labels.row_sanitizer,
                cfg.sanitizer.as_str()
            );
        }
        if let Some(d) = cfg.duration {
            let budget = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
            let _ = writeln!(md, "| {} | {} |", labels.row_budget, human_duration(budget));
        }
    }
    // Measured figures. An absent figure was not reported by the engine and
    // is said so; it is never printed as zero.
    let measured = |value: Option<String>| value.unwrap_or_else(|| labels.not_measured.to_owned());
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_total_execs,
        measured(r.execs_total.map(guidance::grouped))
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_peak_execs,
        measured(
            r.execs
                .filter(|rate| *rate > 0.0)
                .map(guidance::grouped_rate)
        )
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_edges,
        measured(r.edges.map(guidance::grouped))
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_crashing_inputs,
        measured(r.crash_count.map(guidance::grouped))
    );
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_unique_findings,
        data.crashes.len()
    );
    let _ = writeln!(md);
}

fn render_coverage(md: &mut String, data: &ReportData, labels: &Labels) {
    let _ = writeln!(md, "## {}", labels.coverage_section);
    let _ = writeln!(md);
    let Some(c) = data.coverage else {
        let reason = if guidance::reports_sanitizer_build(data) {
            labels.no_coverage_data
        } else {
            labels.no_coverage_for_engine
        };
        let _ = writeln!(md, "_{reason}_");
        let _ = writeln!(md);
        return;
    };
    let _ = writeln!(
        md,
        "| {} | {} | {} | {} |",
        labels.col_metric, labels.col_covered, labels.col_total, labels.col_percent
    );
    let _ = writeln!(md, "|---|---:|---:|---:|");
    let _ = writeln!(
        md,
        "| {} | {} | {} | {:.1}% |",
        labels.bar_lines,
        c.lines_covered,
        c.lines_total,
        c.line_percent()
    );
    let _ = writeln!(
        md,
        "| {} | {} | {} | {:.1}% |",
        labels.bar_functions,
        c.functions_covered,
        c.functions_total,
        c.function_percent()
    );
    let _ = writeln!(
        md,
        "| {} | {} | {} | {:.1}% |",
        labels.bar_regions,
        c.regions_covered,
        c.regions_total,
        c.region_percent()
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "{} {}",
        data.covered_functions, labels.functions_exercised
    );
    let _ = writeln!(md);
}

fn render_corpus(md: &mut String, data: &ReportData, labels: &Labels) {
    let s = &data.corpus;
    let _ = writeln!(md, "## {}", labels.corpus_section);
    let _ = writeln!(md);
    let _ = writeln!(md, "| {} | {} |", labels.col_property, labels.col_value);
    let _ = writeln!(md, "|---|---|");
    let _ = writeln!(md, "| {} | {} |", labels.row_entries, s.count);
    let _ = writeln!(
        md,
        "| {} | {} |",
        labels.row_total_size,
        human_bytes(s.total_bytes)
    );
    let _ = writeln!(md, "| {} | {} |", labels.row_seeds, s.seeds);
    let _ = writeln!(md, "| {} | {} |", labels.row_from_fuzzer, s.from_fuzzer);
    let _ = writeln!(md, "| {} | {} |", labels.row_minimized, s.minimized);
    let _ = writeln!(md);
}

fn normalize_inline(value: &str) -> String {
    value.replace(['\n', '\r'], " ")
}

fn longest_run(value: &str, needle: char) -> usize {
    value
        .chars()
        .fold((0_usize, 0_usize), |(longest, current), character| {
            let current = if character == needle { current + 1 } else { 0 };
            (longest.max(current), current)
        })
        .0
}

pub(crate) fn escape_markdown_text(value: &str) -> String {
    let normalized = normalize_inline(value);
    let mut escaped = String::with_capacity(normalized.len());
    for (index, character) in normalized.chars().enumerate() {
        let structural_at_start = index == 0 && matches!(character, '#' | '>' | '-' | '+' | '!');
        if structural_at_start
            || matches!(character, '\\' | '`' | '*' | '[' | ']' | '<' | '>' | '|')
        {
            escaped.push('\\');
        }
        escaped.push(character);
    }
    escaped
}

pub(crate) fn inline_code(value: &str) -> String {
    let normalized = normalize_inline(value);
    let delimiter = "`".repeat(longest_run(&normalized, '`') + 1);
    let needs_padding = normalized.starts_with('`') || normalized.ends_with('`');
    let padding = if needs_padding { " " } else { "" };
    format!("{delimiter}{padding}{normalized}{padding}{delimiter}")
}

fn table_inline_code(value: &str) -> String {
    inline_code(&normalize_inline(value).replace('|', "\\|"))
}

pub(crate) fn fenced_code_block(info: &str, value: &str) -> String {
    let delimiter = "`".repeat(longest_run(value, '`').max(2) + 1);
    let mut block = format!("{delimiter}{info}\n{value}");
    if !value.ends_with('\n') {
        block.push('\n');
    }
    block.push_str(&delimiter);
    block
}

fn render_findings(md: &mut String, data: &ReportData, labels: &Labels) {
    let _ = writeln!(md, "## {}", labels.findings_section);
    let _ = writeln!(md);
    if data.crashes.is_empty() {
        let _ = writeln!(md, "{}", labels.no_crashes_found);
        let _ = writeln!(md);
        return;
    }

    render_finding_list(md, data, &data.crashes, 1, labels);
}

/// Findings earlier runs confirmed and the reported run did not re-observe,
/// numbered after the run's own findings so every "Finding N" is unique.
fn render_earlier_findings(
    md: &mut String,
    data: &ReportData,
    harness_defects: usize,
    labels: &Labels,
) {
    if data.earlier_findings.is_empty() {
        return;
    }
    let _ = writeln!(md, "## {}", labels.earlier_findings_section);
    let _ = writeln!(md);
    match untriaged_crashing_inputs(data, harness_defects) {
        0 => {
            let _ = writeln!(md, "{}", labels.earlier_findings_note);
        }
        n => {
            let _ = writeln!(
                md,
                "{}",
                labels
                    .earlier_findings_note_untriaged
                    .replace("{n}", &n.to_string())
            );
        }
    }
    let _ = writeln!(md);
    render_finding_list(
        md,
        data,
        &data.earlier_findings,
        data.crashes.len() + 1,
        labels,
    );
}

/// Crashing inputs the reported run retained beyond its triaged findings: a
/// run with retained crashes and no findings has not been triaged. `data` is
/// the target-only view, so a run whose crashes were all classified as harness
/// defects (`harness_defects`) has been triaged.
pub(crate) fn untriaged_crashing_inputs(data: &ReportData, harness_defects: usize) -> u64 {
    match &data.run {
        Some(run) if data.crashes.is_empty() && harness_defects == 0 => {
            run.crash_count.unwrap_or(0)
        }
        _ => 0,
    }
}

/// A findings table and each finding's detail, numbered from `first`.
fn render_finding_list(
    md: &mut String,
    data: &ReportData,
    crashes: &[Crash],
    first: usize,
    labels: &Labels,
) {
    let _ = writeln!(
        md,
        "| {} | {} | {} | {} | {} |",
        labels.col_index,
        labels.col_weakness,
        labels.col_severity,
        labels.col_location,
        labels.row_signature
    );
    let _ = writeln!(md, "|---:|---|---|---|---|");
    for (i, c) in crashes.iter().enumerate() {
        let _ = writeln!(
            md,
            "| {} | {} | {} | {} | {} |",
            first + i,
            escape_markdown_text(&guidance::weakness_label(c)),
            escape_markdown_text(&guidance::severity_rating(c, labels)),
            table_inline_code(&guidance::location(c)),
            table_inline_code(&truncate(&c.stack_signature, 60))
        );
    }
    let _ = writeln!(md);
    for (i, c) in crashes.iter().enumerate() {
        render_crash_detail(md, data, first + i, c, labels);
    }
}

/// Render the deterministic CASR evidence block included in every campaign
/// report and restored after provider composition when necessary.
fn render_casr_verdicts(md: &mut String, data: &ReportData, labels: &Labels) {
    let _ = writeln!(md, "## {}", labels.casr_verdicts_section);
    let _ = writeln!(md);
    let _ = writeln!(md, "{}", labels.casr_verdicts_note);
    let _ = writeln!(md);
    if data.crashes.is_empty() {
        let _ = writeln!(md, "{}", labels.no_casr_verdicts);
        let _ = writeln!(md);
        return;
    }

    for (index, crash) in data.crashes.iter().enumerate() {
        let _ = writeln!(
            md,
            "- {} {}{}{}",
            labels.finding_prefix,
            index + 1,
            labels.bullet_colon,
            inline_code(&crash.stack_signature)
        );
        match &crash.casr {
            Some(casr) => {
                let _ = writeln!(
                    md,
                    "  - {}{}**{}**{}{}{}",
                    labels.bullet_casr_verdict,
                    labels.bullet_colon,
                    casr_severity_label(casr.severity, labels),
                    labels.narrative_open_paren,
                    escape_markdown_text(&casr.severity_short),
                    labels.narrative_close_paren
                );
            }
            None => {
                let _ = writeln!(
                    md,
                    "  - {}{}**{}**",
                    labels.bullet_casr_verdict, labels.bullet_colon, labels.casr_unavailable
                );
            }
        }
    }
    let _ = writeln!(md);
}

fn render_reproduction(md: &mut String, crash: &Crash, labels: &Labels) {
    let Some(evidence) = &crash.reproduction else {
        return;
    };
    let assessment = crate::container::crash_confirmation::assess_reproduction(crash, evidence);
    // A replay that could not start is not a replay that did not crash.
    let failed = |observations: &[hf_core::crash::CrashReplayObservation]| {
        observations
            .iter()
            .filter(|observation| observation.error.is_some())
            .count()
    };
    let (original_failed, candidate_failed) =
        (failed(&evidence.original), failed(&evidence.candidate));
    if original_failed + candidate_failed > 0 && !evidence.any_replay_ran() {
        let _ = writeln!(
            md,
            "- {} `{}`: {}",
            labels.reproduction_observed, crash.id, labels.reproduction_not_tested
        );
        return;
    }
    let could_not_run = match original_failed + candidate_failed {
        0 => String::new(),
        n => labels
            .reproduction_some_failed
            .replace("{n}", &n.to_string()),
    };
    // The bullet carries the crash id so two crashes that assess identically
    // still render distinct bullets; without it, `ensure_required_evidence`
    // would treat the second crash's bullet as already present and skip its
    // re-injection. Formatting into a String cannot fail; no I/O happens.
    let _ = writeln!(
        md,
        "- {} `{}`: {} {}/{}; {} {}/{}; {}: {}{could_not_run}",
        labels.reproduction_observed,
        crash.id,
        labels.reproduction_original,
        assessment.original_matches,
        evidence.original.len() - original_failed,
        labels.reproduction_candidate,
        assessment.candidate_matches,
        evidence.candidate.len() - candidate_failed,
        labels.reproduction_confirmation,
        if assessment.confirmed {
            labels.bool_yes
        } else {
            labels.bool_no
        }
    );
}

/// The checkable evidence of one finding: what the sanitizer measured, the
/// source lines involved, the input bytes, and how to replay it.
fn finding_evidence_block(data: &ReportData, crash: &Crash, labels: &Labels) -> String {
    let mut block = crate::finding_evidence::render_evidence(
        crash,
        data.inputs.get(&crash.id),
        labels.language,
    );
    if let Some(verdict) = data.verdicts.get(&crash.id) {
        render_verdict(&mut block, verdict, labels.language);
    }
    if let Some(command) = replay_command(data, crash) {
        let _ = writeln!(block, "{}\n", labels.replay_bundle);
        let _ = writeln!(block, "{}", fenced_code_block("sh", &command));
    }
    block.trim_end().to_owned()
}

/// The model's verdict on a finding, marked as the opinion it is.
fn render_verdict(
    md: &mut String,
    verdict: &crate::verification::CrashVerdict,
    language: ReportLanguage,
) {
    use crate::verification::Confidence;

    let reasons = verdict
        .reasons
        .iter()
        .map(|reason| escape_markdown_text(reason.trim().trim_end_matches(['.', '。'])))
        .filter(|reason| !reason.is_empty())
        .collect::<Vec<_>>();
    let precondition = verdict
        .broken_precondition
        .as_deref()
        .map(escape_markdown_text);
    match language {
        ReportLanguage::En => {
            let judged = if verdict.likely_target_bug {
                "a genuine defect of the target"
            } else {
                "an artifact of the harness or its setup"
            };
            let confidence = match verdict.confidence {
                Confidence::High => "high",
                Confidence::Medium => "medium",
                Confidence::Low => "low",
            };
            let _ = write!(
                md,
                "**Model review (advisory).** Judged {judged}, with {confidence} confidence."
            );
            if let Some(precondition) = precondition {
                let _ = write!(
                    md,
                    " Precondition the harness breaks: {}.",
                    precondition.trim_end_matches('.')
                );
            }
            if !reasons.is_empty() {
                let _ = write!(md, " {}.", reasons.join(". "));
            }
        }
        ReportLanguage::Zh => {
            let judged = if verdict.likely_target_bug {
                "目标中的真实缺陷"
            } else {
                "由测试驱动或其设置造成的假象"
            };
            let confidence = match verdict.confidence {
                Confidence::High => "高",
                Confidence::Medium => "中",
                Confidence::Low => "低",
            };
            let _ = write!(
                md,
                "**模型评审（仅供参考）。** 判断为{judged}，置信度{confidence}。"
            );
            if let Some(precondition) = precondition {
                let _ = write!(
                    md,
                    "测试驱动违反的前置条件：{}。",
                    precondition.trim_end_matches(['.', '。'])
                );
            }
            if !reasons.is_empty() {
                let _ = write!(md, "{}。", reasons.join("。"));
            }
        }
    }
    md.push_str("\n\n");
}

/// The command that exports this finding's reproduction bundle. `None` for a
/// finding of an earlier run, whose bundle the command does not select, and
/// for a kernel run, which has none.
fn replay_command(data: &ReportData, crash: &Crash) -> Option<String> {
    let run = data.run.as_ref().filter(|run| run.id == crash.run_id)?;
    if run.engine == hf_core::engine::EngineKind::Syzkaller {
        return None;
    }
    let candidate = data.candidate.as_ref()?;
    Some(repro_command(
        &shell_word(&data.project),
        &data.target,
        run.engine,
        candidate.language,
        crash.id,
    ))
}

/// The `oxfuzz repro` command line that exports one finding's bundle. The
/// project is passed already written as a shell word so a caller that must not
/// name a host path can put a placeholder there. The engine and language are
/// always spelled out: the command's defaults are libFuzzer and C.
pub(crate) fn repro_command(
    project_word: &str,
    target: &str,
    engine: hf_core::engine::EngineKind,
    language: hf_core::target::TargetLanguage,
    crash_id: uuid::Uuid,
) -> String {
    format!(
        "oxfuzz repro {project_word} --target {} --engine {} --lang {} --crash {crash_id}",
        shell_word(target),
        engine.as_str(),
        language.as_str(),
    )
}

/// `value` as one POSIX shell word, quoted only when it needs to be.
pub(crate) fn shell_word(value: &str) -> String {
    let plain = !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-:=+,@%".contains(c));
    if plain {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn render_crash_detail(md: &mut String, data: &ReportData, n: usize, c: &Crash, labels: &Labels) {
    let title = c
        .bug_report
        .as_ref()
        .map(|b| b.title.clone())
        .filter(|t| !t.trim().is_empty() && !hf_crash::report::is_fallback_title(c, t))
        .unwrap_or_else(|| c.summary.clone());
    let _ = writeln!(
        md,
        "### {} {n}{}{}",
        labels.finding_prefix,
        labels.bullet_colon,
        escape_markdown_text(&title)
    );
    let _ = writeln!(md);
    let _ = writeln!(
        md,
        "- {}{}**{}**",
        labels.bullet_weakness,
        labels.bullet_colon,
        escape_markdown_text(&guidance::weakness_label(c))
    );
    let _ = writeln!(
        md,
        "- {}{}**{}**",
        labels.bullet_severity,
        labels.bullet_colon,
        escape_markdown_text(&guidance::severity_rating(c, labels))
    );
    let _ = writeln!(
        md,
        "- {}{}`{:?}`",
        labels.bullet_kind, labels.bullet_colon, c.kind
    );
    let _ = writeln!(
        md,
        "- {}{}{}",
        labels.bullet_stack_signature,
        labels.bullet_colon,
        inline_code(&c.stack_signature)
    );
    let _ = writeln!(
        md,
        "- {}{}{}",
        labels.bullet_input,
        labels.bullet_colon,
        inline_code(&c.input_path.display().to_string())
    );
    let _ = writeln!(
        md,
        "- {}{}{}",
        labels.bullet_minimized,
        labels.bullet_colon,
        if c.minimized {
            labels.bool_yes
        } else {
            labels.bool_no
        }
    );

    render_reproduction(md, c, labels);

    if let Some(casr) = &c.casr {
        let _ = writeln!(
            md,
            "- {}{}**{}**{}{}{}",
            labels.bullet_casr_verdict,
            labels.bullet_colon,
            casr_severity_label(casr.severity, labels),
            labels.narrative_open_paren,
            escape_markdown_text(&casr.severity_short),
            labels.narrative_close_paren
        );
        if !casr.crashline.is_empty() {
            let _ = writeln!(
                md,
                "- {}{}{}",
                labels.bullet_crash_line,
                labels.bullet_colon,
                inline_code(&casr.crashline)
            );
        }
        if let Some(cluster) = casr.cluster {
            let _ = writeln!(
                md,
                "- {}{}{cluster}",
                labels.bullet_cluster, labels.bullet_colon
            );
        }
    }
    let evidence = finding_evidence_block(data, c, labels);
    if !evidence.is_empty() {
        let _ = writeln!(md, "\n{evidence}");
    }
    if let Some(casr) = &c.casr {
        if !casr.stack.is_empty() {
            let _ = writeln!(md);
            let _ = writeln!(md, "{}", labels.stack_trace);
            let _ = writeln!(md);
            let stack = casr.stack.join("\n");
            let _ = writeln!(md, "{}", fenced_code_block("", &stack));
        }
    }

    if let Some(report) = &c.bug_report {
        let _ = writeln!(md);
        let _ = writeln!(
            md,
            "**{}**{}{}{}{}",
            labels.bug_report_heading,
            labels.narrative_open_paren,
            labels.severity_guess_label,
            escape_markdown_text(&report.severity_guess),
            labels.narrative_close_paren
        );
        let _ = writeln!(md);
        if !report.summary.trim().is_empty() {
            let _ = writeln!(md, "{}", escape_markdown_text(report.summary.trim()));
            let _ = writeln!(md);
        }
        if !report.repro_steps.trim().is_empty() {
            let _ = writeln!(
                md,
                "_{}_ {}",
                labels.reproduction,
                escape_markdown_text(report.repro_steps.trim())
            );
            let _ = writeln!(md);
        }
        if let Some(root_cause) = report
            .root_cause
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let _ = writeln!(
                md,
                "_{}_ {}",
                labels.root_cause,
                escape_markdown_text(root_cause.trim())
            );
            let _ = writeln!(md);
        }
        if let Some(fix) = report
            .suggested_fix
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            let _ = writeln!(md, "_{}_", labels.suggested_fix);
            let _ = writeln!(md, "{}", fenced_code_block("diff", fix.trim()));
            let _ = writeln!(md);
        }
    }
    guidance::render_finding_guidance(md, c, guidance::reports_sanitizer_build(data), labels);
    let _ = writeln!(md);
}

// -- AI composition ----------------------------------------------------------

/// System prompt for the LLM that composes the professional narrative report.
#[must_use]
pub fn report_system_prompt(language: ReportLanguage) -> String {
    let base = "You are a senior security engineer writing a professional fuzzing campaign \
                report for an engineering and security audience. You write clearly and \
                authoritatively, with concrete, actionable analysis. You NEVER invent facts: \
                every number, severity, file path, and stack frame must come verbatim from \
                the data you are given. If a figure is absent, say it was not measured \
                rather than guessing.";
    match language {
        ReportLanguage::En => base.to_owned(),
        ReportLanguage::Zh => format!(
            "{base} You write the report in Simplified Chinese for a Chinese-reading \
             engineering audience."
        ),
    }
}

/// Build the user prompt: the grounded fact-sheet plus composition rules.
///
/// The fact-sheet (`facts`) is the deterministic [`render_markdown`] output --
/// every real number and the pre-rendered Mermaid graphs -- so the model has no
/// reason to fabricate. The rules pin structure and require the graphs be kept.
#[must_use]
pub fn report_user_prompt(facts: &str, data: &ReportData, language: ReportLanguage) -> String {
    let language_rules = match language {
        ReportLanguage::En => String::new(),
        ReportLanguage::Zh => "Write the entire report in Simplified Chinese, including \
             all section headings and prose.\n\n\
             Keep the following verbatim in their original form, never translated or \
             transliterated: file paths, stack frames, symbol and function names, crash \
             signatures, engine names, sanitizer names, CWE identifiers, and all figures. \
             A translated stack frame no longer matches the crash it came from.\n\n"
            .to_owned(),
    };
    format!(
        "Compose a comprehensive, professional fuzzing report in GitHub-flavored \
         Markdown for target `{target}` in project `{project}`.\n\n\
         Use ONLY the facts and figures in the data sheet below. Do not invent \
         crash counts, severities, coverage numbers, file paths, or stack frames. \
         Preserve every ```mermaid``` code block, Markdown table, and the complete \
         deterministic CASR vulnerability-verdict section from the data sheet \
         verbatim, placing them in the most relevant section.\n\n\
         Structure the report with these sections (use `##` headings):\n\
         1. Executive Summary - audience-appropriate overview of risk and outcome.\n\
         2. Methodology - engine, sanitizer, duration, corpus, coverage approach.\n\
         3. Coverage Analysis - interpret the coverage figures and what they imply \
         about untested code; include the coverage graphs.\n\
         4. Findings - for EACH crash: a clear title, impact, root cause, \
         exploitability rationale (from the CASR severity), and concrete \
         remediation guidance. Keep each finding's Weakness (CWE), Severity, \
         Impact, Remediation, and Verification from the data sheet; expand on \
         them but never contradict or drop them. Derive the root cause from that \
         finding's own evidence: the measured sizes, the marked source lines, and \
         the input bytes. Trace how those bytes reach the faulting line and name the \
         one cause they show. If the evidence does not establish a cause, say what is \
         missing instead of listing possible ones. Copy each finding's evidence \
         blocks (source excerpts and hexdumps) verbatim. Keep findings from earlier runs \
         in their own subsection and say they were not re-observed. Include \
         the severity graphs.\n\
         5. Risk Assessment - prioritize the findings and state residual risk.\n\
         6. Recommendations - prioritized, actionable next steps (fixes, more \
         fuzzing, harness/corpus improvements).\n\
         7. Conclusion.\n\n\
         Write in prose, not just bullet lists. Be specific and technical. If \
         there are no crashes, focus on coverage achieved, residual risk, and how \
         to drive deeper.\n\n\
         Output ONLY the Markdown report, starting with a single `#` title. Do not \
         wrap the whole thing in a code fence, and do not copy the data sheet's \
         generator footer: one is appended for you.\n\n\
         {language_rules}---\n\
         # DATA SHEET (ground truth)\n\n\
         {facts}",
        target = data.target,
        project = data.project,
    )
}

/// Guarantee the report carries the deterministic campaign evidence.
///
/// If the model drops the Mermaid blocks or changes the CASR verdict section,
/// append the corresponding deterministic rendering. Also stamps the generator
/// footer.
///
/// Takes `labels` rather than deciding a language itself: the caller already
/// knows the report's language (it built the fact-sheet the model was
/// grounded in), so the re-injected graphs and the footer this function
/// stamps match the language of the report they are appended to.
#[must_use]
pub fn ensure_required_evidence(ai_markdown: &str, data: &ReportData, labels: &Labels) -> String {
    // The same harness-defect partition the deterministic rendering applies:
    // re-injected fallback sections must not count a harness fault as a
    // project finding, or the appended evidence would contradict the counts
    // the preserved fact sheet already states.
    let data = partition_harness_defects(data).target;
    let data = data.as_ref();
    let mut out = without_generated_footer(ai_markdown, labels).to_owned();
    for crash in &data.crashes {
        if crash.reproduction.is_some() {
            // The fact sheet renders exactly this deterministic bullet, so
            // detect that bullet -- a composite string the fact sheet never
            // contains would never match and would duplicate every block.
            let mut bullet = String::new();
            render_reproduction(&mut bullet, crash, labels);
            if !out.contains(bullet.trim()) {
                out.push_str("\n\n");
                let _ = writeln!(out, "{} `{}`", labels.reproduction_observed, crash.id);
                out.push_str(bullet.trim_end());
            }
        }
    }
    if !out.contains("```mermaid") {
        let mut visual = String::new();
        render_visual_summary(&mut visual, data, labels);
        if visual.contains("```mermaid") || visual.contains('█') {
            out.push_str("\n\n");
            out.push_str(&visual);
        }
    }
    let dropped: Vec<(usize, String)> = data
        .crashes
        .iter()
        .enumerate()
        .map(|(index, crash)| (index + 1, finding_evidence_block(data, crash, labels)))
        .filter(|(_, block)| !block.is_empty() && !out.contains(block.as_str()))
        .collect();
    if !dropped.is_empty() {
        // Writing to a String is infallible.
        let _ = write!(
            out,
            "\n\n## {}\n\n{}\n",
            labels.finding_evidence_section, labels.finding_evidence_note
        );
        for (number, block) in dropped {
            let _ = write!(out, "\n### {} {number}\n\n{block}\n", labels.finding_prefix);
        }
    }
    let mut casr_verdicts = String::new();
    render_casr_verdicts(&mut casr_verdicts, data, labels);
    if !out.contains(casr_verdicts.trim()) {
        out.push_str("\n\n");
        out.push_str(casr_verdicts.trim_end());
        out.push('\n');
    }
    let _ = write!(
        out,
        "\n---\n\n_{} {} {} {}{}_\n",
        labels.composed_by,
        data.tool_version,
        labels.footer_on,
        data.generated_at,
        labels.narrative_full_stop
    );
    out
}

/// `markdown` without a trailing fact-sheet footer (`---` then the italic
/// "Generated by" line) that a model copied from the data sheet, so the
/// composed report ends with exactly one footer.
fn without_generated_footer<'a>(markdown: &'a str, labels: &Labels) -> &'a str {
    let trimmed = markdown.trim_end();
    let marker = format!("_{} ", labels.generated_by);
    let Some(start) = trimmed.rfind(&marker) else {
        return trimmed;
    };
    let footer = &trimmed[start..];
    if footer.lines().count() != 1 {
        return trimmed; // Not the last line: the model used the words in prose.
    }
    let before = trimmed[..start].trim_end();
    before.strip_suffix("---").unwrap_or(before).trim_end()
}

// -- formatting helpers ------------------------------------------------------

fn human_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let kb = bytes as f64 / 1024.0;
    if kb < 1024.0 {
        return format!("{kb:.1} KiB");
    }
    format!("{:.1} MiB", kb / 1024.0)
}

fn human_duration(secs: i64) -> String {
    if secs < 60 {
        return format!("{secs}s");
    }
    let m = secs / 60;
    let s = secs % 60;
    if m < 60 {
        return format!("{m}m {s}s");
    }
    let h = m / 60;
    let m = m % 60;
    format!("{h}h {m}m")
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let kept: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{kept}…")
}

#[cfg(test)]
mod ensure_required_evidence_tests {
    use super::{ensure_required_evidence, render_markdown, Labels, ReportData};
    use hf_core::crash::{
        Crash, CrashKind, CrashOrigin, CrashReplayObservation, CrashReproduction,
    };
    use std::path::PathBuf;

    fn observation(matches: bool) -> CrashReplayObservation {
        CrashReplayObservation {
            exit_code: Some(1),
            termination: Some(hf_core::runtime::CommandTermination::Completed),
            log: "AddressSanitizer: heap-buffer-overflow".to_owned(),
            matches_reference: matches,
            error: None,
        }
    }

    fn crash(origin: CrashOrigin, with_reproduction: bool) -> Crash {
        let id = uuid::Uuid::new_v4();
        Crash {
            id,
            run_id: uuid::Uuid::new_v4(),
            target_id: uuid::Uuid::new_v4(),
            input_path: PathBuf::from("out/crash-1"),
            stack_signature: "shared-signature".to_owned(),
            kind: CrashKind::Asan,
            summary: "heap-buffer-overflow".to_owned(),
            minimized: true,
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: with_reproduction.then(|| CrashReproduction {
                version: 2,
                run_id: uuid::Uuid::new_v4(),
                crash_id: id,
                requested_runs: 2,
                reference_log: Some("AddressSanitizer: heap-buffer-overflow".to_owned()),
                original_input: PathBuf::from("original"),
                original_sha256: "a".repeat(64),
                candidate_input: PathBuf::from("candidate"),
                candidate_sha256: "b".repeat(64),
                binary_sha256: "c".repeat(64),
                image: format!("docker-image-id-sha256:{}", "d".repeat(64)),
                original: vec![observation(true), observation(true)],
                candidate: vec![observation(true), observation(true)],
                confirmed: true,
            }),
            bug_report: None,
            casr: None,
            origin,
        }
    }

    fn data(crashes: Vec<Crash>) -> ReportData {
        ReportData {
            generated_at: "2026-10-24T00:00:00Z".to_owned(),
            project: "libfoo".to_owned(),
            target: "parse".to_owned(),
            tool_version: "test".to_owned(),
            candidate: None,
            run: None,
            crashes,
            earlier_findings: vec![],
            inputs: std::collections::HashMap::new(),
            verdicts: std::collections::HashMap::new(),
            coverage: None,
            covered_functions: 0,
            corpus: super::CorpusStats::default(),
        }
    }

    fn run_with_crashes(count: u64) -> hf_storage::RunRecord {
        let mut run = hf_storage::RunRecord::new(
            "libfoo".to_owned(),
            hf_core::engine::EngineKind::AflPlusPlus,
            None,
            chrono::Utc::now(),
        );
        run.crash_count = Some(count);
        run
    }

    /// A finished one-minute run of `engine`, recorded with the sanitizer
    /// every run configuration defaults to.
    fn finished_run(engine: hf_core::engine::EngineKind) -> hf_storage::RunRecord {
        let mut run =
            hf_storage::RunRecord::new("libfoo".to_owned(), engine, None, chrono::Utc::now());
        run.status = hf_storage::RunStatus::Done;
        run.ended_at = Some(run.started_at + chrono::Duration::seconds(60));
        run.crash_count = Some(1);
        run.config = Some(
            serde_json::from_value(serde_json::json!({
                "harness_id": uuid::Uuid::new_v4(),
                "engine": engine,
                "duration": { "secs": 60, "nanos": 0 },
                "max_mem_mb": 2048,
                "max_cpus": 1,
                "seed_corpus": null,
                "sanitizer": hf_core::target::Sanitizer::Address,
                "env": [],
                "extra_args": [],
            }))
            .unwrap(),
        );
        run
    }

    /// The report of a Python target (the Atheris example library) said the
    /// campaign "used `AddressSanitizer` only", advised an
    /// `UndefinedBehaviorSanitizer` build, and told the reader to rebuild with
    /// the same sanitizer. Nothing in a Python, Go, JVM or JavaScript run is
    /// built with one.
    #[test]
    fn a_managed_language_report_does_not_speak_of_sanitizer_builds() {
        use hf_core::engine::EngineKind;
        for engine in [
            EngineKind::Atheris,
            EngineKind::GoNative,
            EngineKind::Jazzer,
            EngineKind::JazzerJs,
        ] {
            for labels in [Labels::english(), Labels::chinese()] {
                let mut report = data(vec![crash(CrashOrigin::Target, true)]);
                report.run = Some(finished_run(engine));
                let markdown = render_markdown(&report, &labels);
                for wrong in [
                    "UndefinedBehaviorSanitizer",
                    labels.verification_text,
                    labels.row_sanitizer,
                ] {
                    assert!(
                        !markdown.contains(wrong),
                        "{engine:?} report says {wrong:?}:\n{markdown}"
                    );
                }
                assert!(
                    markdown.contains(labels.verification_text_managed),
                    "{markdown}"
                );
            }
        }
    }

    /// A Python report said coverage was unavailable because "no harness
    /// built, or coverage tooling absent"; the harness was built and no
    /// tooling measures source coverage for it.
    #[test]
    fn a_report_without_coverage_says_why_for_the_engine_that_ran() {
        use hf_core::engine::EngineKind;
        for labels in [Labels::english(), Labels::chinese()] {
            let mut report = data(Vec::new());
            report.run = Some(finished_run(EngineKind::Atheris));
            let markdown = render_markdown(&report, &labels);
            assert!(
                markdown.contains(labels.no_coverage_for_engine),
                "{markdown}"
            );
            assert!(!markdown.contains(labels.no_coverage_data), "{markdown}");

            report.run = Some(finished_run(EngineKind::AflPlusPlus));
            let markdown = render_markdown(&report, &labels);
            assert!(markdown.contains(labels.no_coverage_data), "{markdown}");
            assert!(
                !markdown.contains(labels.no_coverage_for_engine),
                "{markdown}"
            );
        }
        let native = Labels::english().no_coverage_data;
        for cause in ["owns its input loop", "not approved"] {
            assert!(native.contains(cause), "{native}");
        }
    }

    #[test]
    fn a_sanitizer_built_report_keeps_its_sanitizer_row_and_advice() {
        let labels = Labels::english();
        let mut report = data(vec![crash(CrashOrigin::Target, true)]);
        report.run = Some(finished_run(hf_core::engine::EngineKind::LibFuzzer));
        let markdown = render_markdown(&report, &labels);
        assert!(markdown.contains("| Sanitizer | address |"), "{markdown}");
        assert!(
            markdown.contains(labels.rec_sanitizer_address_only),
            "{markdown}"
        );
        assert!(markdown.contains(labels.verification_text), "{markdown}");
        assert!(
            !markdown.contains(labels.verification_text_managed),
            "{markdown}"
        );
    }

    /// A run whose every crash was triaged as a harness defect has been
    /// triaged; telling the operator to run triage again is wrong.
    #[test]
    fn a_run_with_only_harness_defects_is_not_reported_as_untriaged() {
        let labels = Labels::english();
        let mut report_data = data(vec![crash(CrashOrigin::Harness, false)]);
        report_data.run = Some(run_with_crashes(1));

        let markdown = render_markdown(&report_data, &labels);

        let untriaged_note = labels.rec_triage_pending.replace("{n}", "1");
        assert!(
            !markdown.contains(&untriaged_note),
            "a triaged run must not be told to run triage:\n{markdown}"
        );
        assert!(markdown.contains(&labels.rec_harness_defects.replace("{n}", "1")));

        let mut untriaged = data(vec![]);
        untriaged.run = Some(run_with_crashes(1));
        assert!(render_markdown(&untriaged, &labels).contains(&untriaged_note));
    }

    /// An input-independent fault whose control replay shows it reproducing on
    /// every benign control: held until a person reviews the harness's usage.
    fn held_crash() -> Crash {
        use hf_core::crash::{CrashControlKind, CrashControlObservation, CrashControlReplay};
        use sha2::{Digest, Sha256};

        let log = "==9==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x502000000033\n\
                   READ of size 1\n    #0 0xaaaa in decode_utf8 /work/utf8.c:31:27\n";
        let failing = || CrashReplayObservation {
            exit_code: Some(1),
            termination: Some(hf_core::runtime::CommandTermination::Completed),
            log: log.to_owned(),
            matches_reference: true,
            error: None,
        };
        let mut held = crash(CrashOrigin::Target, false);
        held.control_replay = Some(CrashControlReplay {
            version: 1,
            input_path: held.input_path.clone(),
            input_sha256: "e".repeat(64),
            input_len: 8,
            binary_sha256: "c".repeat(64),
            image: format!("sha256:{}", "d".repeat(64)),
            baseline: vec![failing(), failing()],
            observations: CrashControlKind::ALL
                .iter()
                .map(|kind| CrashControlObservation {
                    kind: *kind,
                    input_sha256: format!("{:x}", Sha256::digest(kind.input(8))),
                    observation: failing(),
                })
                .collect(),
            usage_review: None,
        });
        assert!(crate::finding_proof::held_for_usage_review(&held));
        held
    }

    /// SARIF and `DefectDojo` hold an input-independent fault back; the report
    /// must not present it as a confirmed finding either.
    #[test]
    fn a_held_fault_is_listed_apart_from_the_findings() {
        let labels = Labels::english();
        let report_data = data(vec![crash(CrashOrigin::Target, false), held_crash()]);

        let markdown = render_markdown(&report_data, &labels);

        assert!(markdown.contains(&format!("## {}", labels.held_section)));
        assert!(
            markdown.contains("\"Undefined\" : 1") && !markdown.contains("\"Undefined\" : 2"),
            "the held fault is not counted as a finding:\n{markdown}"
        );
    }

    /// A summary is sanitizer output from untrusted code; it must not break the
    /// list or inject markup.
    #[test]
    fn a_harness_defect_summary_is_escaped() {
        let labels = Labels::english();
        let mut harness = crash(CrashOrigin::Harness, false);
        harness.summary = "x | `y` <script>alert(1)</script>\n## injected".to_owned();
        let markdown = render_markdown(&data(vec![harness]), &labels);

        assert!(!markdown.contains("<script>"), "{markdown}");
        assert!(!markdown.contains("\n## injected"), "{markdown}");
        assert!(markdown.contains("x \\| \\`y\\`"), "{markdown}");
    }

    /// The fact sheet renders only the deterministic reproduction bullet, so
    /// the guard must detect that bullet -- not a composite string the fact
    /// sheet never contains -- or every faithful AI report gains a duplicate
    /// reproduction block.
    #[test]
    fn a_faithful_report_is_not_given_a_second_reproduction_block() {
        let labels = Labels::english();
        let report_data = data(vec![crash(CrashOrigin::Target, true)]);
        let faithful = render_markdown(&report_data, &labels);
        let bullet = format!("- {} `", labels.reproduction_observed);
        assert!(
            faithful.contains(&bullet),
            "the fact sheet carries the deterministic bullet"
        );

        let guarded = ensure_required_evidence(&faithful, &report_data, &labels);

        assert_eq!(
            guarded.matches(&bullet).count(),
            faithful.matches(&bullet).count(),
            "a preserved fact sheet must not gain a duplicate reproduction block"
        );
    }

    /// Re-injected fallback sections must see the same target-only view the
    /// deterministic rendering sees; otherwise a harness defect is presented
    /// as a project finding with a count the same report contradicts.
    #[test]
    fn fallback_sections_exclude_harness_defects_like_the_deterministic_rendering() {
        let labels = Labels::english();
        let report_data = data(vec![
            crash(CrashOrigin::Target, false),
            crash(CrashOrigin::Harness, false),
        ]);
        // The model dropped every deterministic section.
        let stripped = "# Fuzzing report\n\nnarrative only\n";

        let guarded = ensure_required_evidence(stripped, &report_data, &labels);

        assert_eq!(
            guarded
                .matches(&format!(
                    "- {}{}**{}**",
                    labels.bullet_casr_verdict, labels.bullet_colon, labels.casr_unavailable
                ))
                .count(),
            1,
            "the restored CASR verdicts list counts only the target finding"
        );
        assert!(
            !guarded.contains("\"Undefined\" : 2"),
            "the restored severity pie must not count the harness defect"
        );
        assert!(guarded.contains("\"Undefined\" : 1"));
    }

    /// Two crashes that assess identically must not suppress each other's
    /// re-injection: the deterministic bullet carries the crash id, so the
    /// guard detects each crash's own bullet and restores the one the model
    /// dropped.
    #[test]
    fn identical_assessments_from_distinct_crashes_are_both_reinjected() {
        let labels = Labels::english();
        let report_data = data(vec![
            crash(CrashOrigin::Target, true),
            crash(CrashOrigin::Target, true),
        ]);
        let mut first_bullet = String::new();
        super::render_reproduction(&mut first_bullet, &report_data.crashes[0], &labels);
        let mut second_bullet = String::new();
        super::render_reproduction(&mut second_bullet, &report_data.crashes[1], &labels);
        assert_ne!(
            first_bullet, second_bullet,
            "identical assessments must still render distinct bullets"
        );

        // The model kept the first crash's bullet and dropped the second's.
        let ai_markdown = format!(
            "# Fuzzing report\n\nnarrative only\n\n{}\n",
            first_bullet.trim_end()
        );
        let guarded = ensure_required_evidence(&ai_markdown, &report_data, &labels);
        assert!(
            guarded.contains(second_bullet.trim_end()),
            "the dropped crash's reproduction block is restored"
        );
        // And the one the model kept is not duplicated.
        assert_eq!(
            guarded.matches(first_bullet.trim_end()).count(),
            1,
            "the retained bullet is not re-injected a second time"
        );
    }
}
