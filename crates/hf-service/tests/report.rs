//! Tests for the Markdown campaign report renderer.

use std::path::PathBuf;

use hf_core::crash::{BugReport, CasrReport, Crash, CrashKind, CrashSeverity};
use hf_core::engine::EngineKind;
use hf_core::target::{InputSurface, SourceLocation, TargetCandidate, TargetKind, TargetLanguage};
use hf_coverage::CoverageSummary;
use hf_service::report::{
    ensure_required_evidence, render_markdown, report_system_prompt, report_user_prompt,
    CorpusStats, Labels, ReportData, ReportLanguage,
};
use hf_service::report_export::markdown_to_html;
use hf_storage::{RunRecord, RunStatus};
use uuid::Uuid;

fn sample_target() -> TargetCandidate {
    TargetCandidate {
        id: Uuid::nil(),
        project_root: PathBuf::from("/proj"),
        language: TargetLanguage::C,
        symbol: "parse_header".to_owned(),
        kind: TargetKind::Parser,
        location: SourceLocation {
            file: PathBuf::from("src/parse.c"),
            line: 42,
            col: 1,
            end_line: None,
            end_col: None,
        },
        signature: Some("int parse_header(const uint8_t*, size_t)".to_owned()),
        input_surface: InputSurface::Bytes,
        complexity: 12,
        fit_score: 0.87,
        sanitizers: vec![],
        rationale: "Hot parser on attacker-controlled bytes.".to_owned(),
        reachable_functions: vec!["validate".to_owned(), "decode".to_owned()],
        accumulated_complexity: 30,
    }
}

fn sample_crash() -> Crash {
    Crash {
        control_replay: None,
        fault: None,
        source_excerpts: Vec::new(),
        reproduction: None,
        id: Uuid::nil(),
        run_id: Uuid::nil(),
        target_id: Uuid::nil(),
        input_path: PathBuf::from("/work/out/crash-001"),
        stack_signature: "parse_header+0x20".to_owned(),
        kind: CrashKind::Asan,
        summary: "heap-buffer-overflow in parse_header".to_owned(),
        minimized: true,
        bug_report: Some(BugReport {
            title: "Heap overflow in parse_header".to_owned(),
            summary: "An oversized length field overflows the heap buffer.".to_owned(),
            repro_steps: "Run the harness on crash-001.".to_owned(),
            stack: "parse_header\nmain".to_owned(),
            severity_guess: "High".to_owned(),
            root_cause: Some("Length field is used unchecked as a memcpy size.".to_owned()),
            suggested_fix: Some("Bound the length against the buffer size.".to_owned()),
        }),
        casr: Some(CasrReport {
            severity: CrashSeverity::Exploitable,
            severity_short: "heap-buffer-overflow(write)".to_owned(),
            crashline: "src/parse.c:48:5".to_owned(),
            stack: vec!["parse_header".to_owned(), "main".to_owned()],
            cluster: Some(1),
        }),
        origin: hf_core::crash::CrashOrigin::Unknown,
    }
}

fn populated() -> ReportData {
    ReportData {
        generated_at: "2026-06-28T00:00:00Z".to_owned(),
        project: "/proj".to_owned(),
        target: "parse_header".to_owned(),
        tool_version: "0.1.0".to_owned(),
        candidate: Some(sample_target()),
        run: Some(RunRecord {
            id: Uuid::nil(),
            project_root: "/proj".to_owned(),
            engine: EngineKind::LibFuzzer,
            status: RunStatus::Done,
            kind: hf_storage::RunKind::Campaign,
            started_at: "2026-06-28T00:00:00Z".parse().unwrap(),
            ended_at: Some("2026-06-28T00:10:00Z".parse().unwrap()),
            config: None,
            edges: None,
            execs: None,
            execs_total: None,
            crash_count: None,
            harness_rev: None,
            binary_rev: None,
            evidence_dir: None,
            context_rev: None,
            source_rev: None,
            corpus_rev: None,
            sandbox_rev: None,
        }),
        crashes: vec![sample_crash()],
        earlier_findings: vec![],
        inputs: std::collections::HashMap::new(),
        verdicts: std::collections::HashMap::new(),
        coverage: Some(CoverageSummary {
            lines_covered: 120,
            lines_total: 200,
            functions_covered: 7,
            functions_total: 10,
            regions_covered: 40,
            regions_total: 80,
        }),
        covered_functions: 7,
        corpus: CorpusStats {
            count: 25,
            total_bytes: 4096,
            seeds: 2,
            from_fuzzer: 20,
            minimized: 3,
        },
    }
}

#[test]
fn report_has_title_and_core_sections() {
    let md = render_markdown(&populated(), &Labels::english());
    assert!(md.starts_with("# "), "starts with an H1 title");
    assert!(md.contains("parse_header"), "names the target");
    assert!(md.contains("## Executive Summary"));
    assert!(md.contains("## Target"));
    assert!(md.contains("## Coverage"));
    assert!(md.contains("## Corpus"));
    assert!(md.contains("## Findings"));
}

#[test]
fn report_distinguishes_observed_reproduction_counts_from_advisory_determinism() {
    use hf_core::crash::{CrashReplayObservation, CrashReproduction};
    let mut data = populated();
    let reference = "ERROR: AddressSanitizer: heap-buffer-overflow\n    #0 0x4f2a80 in parse_header /work/parse.c:1:2";
    let (kind, signature, summary) = hf_crash::classify(reference);
    let crash = &mut data.crashes[0];
    crash.kind = kind;
    crash.stack_signature = signature;
    crash.summary = summary;
    crash.casr = None;
    crash.origin = hf_crash::crash_origin(reference);
    crash.minimized = false;
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path().join("runs").join(crash.run_id.to_string());
    assert!(root.is_absolute());
    let original = root.join("out/crash-original");
    let candidate = root
        .join("triage/minimized")
        .join(format!("{}.min", crash.id));
    crash.input_path = original.clone();
    let observation = |matches_reference| CrashReplayObservation {
        exit_code: Some(i32::from(matches_reference)),
        termination: Some(hf_core::runtime::CommandTermination::Completed),
        log: if matches_reference {
            reference.to_owned()
        } else {
            String::new()
        },
        matches_reference,
        error: None,
    };
    crash.reproduction = Some(CrashReproduction {
        version: 1,
        run_id: crash.run_id,
        crash_id: crash.id,
        requested_runs: 3,
        reference_log: Some(reference.to_owned()),
        original_input: original,
        original_sha256: "a".repeat(64),
        candidate_input: candidate,
        candidate_sha256: "b".repeat(64),
        binary_sha256: "c".repeat(64),
        image: format!("sha256:{}", "d".repeat(64)),
        original: vec![observation(true), observation(true), observation(true)],
        candidate: vec![observation(true), observation(false), observation(true)],
        confirmed: false,
    });
    let report = render_markdown(&data, &Labels::english());
    assert!(report.contains("Observed reproduction"));
    assert!(report.contains("original 3/3; candidate 2/3"));
    assert!(report.contains("Confirmation: no"));
    let enriched = ensure_required_evidence("Model report", &data, &Labels::english());
    assert!(enriched.contains("original 3/3; candidate 2/3"));
    let proof = hf_service::finding_proof::finding_proof_card(&data.crashes[0]);
    assert!(proof.deterministic_reproduction.detail.contains("2/3"));
    data.crashes[0].reproduction.as_mut().unwrap().candidate[1].matches_reference = true;
    data.crashes[0].reproduction.as_mut().unwrap().confirmed = true;
    let proof = hf_service::finding_proof::finding_proof_card(&data.crashes[0]);
    assert_eq!(
        proof.deterministic_reproduction.status,
        hf_service::finding_proof::FindingProofStatus::NotVerified,
        "a saved matching flag cannot turn a clean observation into reproduction"
    );
    let report = render_markdown(&data, &Labels::english());
    assert!(report.contains("Confirmation: no"));
    data.crashes[0].reproduction.as_mut().unwrap().candidate[1] = observation(true);
    let proof = hf_service::finding_proof::finding_proof_card(&data.crashes[0]);
    assert_eq!(
        proof.deterministic_reproduction.status,
        hf_service::finding_proof::FindingProofStatus::Supported
    );
    let verified = data.crashes[0].clone();
    for mutation in 0..13 {
        let mut invalid = verified.clone();
        let record = invalid.reproduction.as_mut().unwrap();
        match mutation {
            0 => {
                record.candidate[0].termination =
                    Some(hf_core::runtime::CommandTermination::TimedOut);
            }
            1 => record.candidate[0].error = Some("runtime unavailable".to_owned()),
            2 => record.reference_log = None,
            3 => record.candidate_input = PathBuf::from("/other/candidate"),
            4 => record.run_id = Uuid::new_v4(),
            5 => record.requested_runs = 4,
            6 => {
                record.original.clear();
                record.candidate.clear();
            }
            7 => record.original[0].exit_code = None,
            8 => record.binary_sha256 = "not-a-digest".to_owned(),
            9 => record.image = "mutable:image".to_owned(),
            10 => record.crash_id = Uuid::new_v4(),
            11 => invalid.summary = "ERROR: AddressSanitizer: heap-use-after-free".to_owned(),
            _ => {
                let relative_run = PathBuf::from("workspace")
                    .join("runs")
                    .join(invalid.run_id.to_string());
                record.original_input = relative_run.join("out/crash-original");
                record.candidate_input = relative_run
                    .join("triage/minimized")
                    .join(format!("{}.min", invalid.id));
                invalid.input_path.clone_from(&record.original_input);
            }
        }
        let proof = hf_service::finding_proof::finding_proof_card(&invalid);
        assert_eq!(
            proof.deterministic_reproduction.status,
            hf_service::finding_proof::FindingProofStatus::NotVerified
        );
        data.crashes[0] = invalid;
        assert!(render_markdown(&data, &Labels::english()).contains("Confirmation: no"));
    }
    let mut casr_only = verified;
    casr_only.casr = sample_crash().casr;
    casr_only.reproduction.as_mut().unwrap().reference_log = None;
    let proof = hf_service::finding_proof::finding_proof_card(&casr_only);
    assert_eq!(
        proof.deterministic_reproduction.status,
        hf_service::finding_proof::FindingProofStatus::NotVerified
    );
    assert!(proof
        .deterministic_reproduction
        .detail
        .contains("No comparable retained classification log"));
}

#[test]
fn retained_metadata_cannot_change_report_structure() {
    let mut data = populated();
    data.project = "/proj|team`one\n## injected-project".to_owned();
    data.target = "parse`target|x\n## injected-target".to_owned();
    let candidate = data.candidate.as_mut().unwrap();
    candidate.symbol = "parse`symbol|x\n## injected-symbol".to_owned();
    candidate.location.file = PathBuf::from("src/parse|odd`name.c");
    candidate.signature = Some("int parse`signature|x(void)".to_owned());
    candidate.rationale = "# injected-rationale\nReason with `ticks` and | pipes.".to_owned();

    let markdown = render_markdown(&data, &Labels::english());
    let html = markdown_to_html(&markdown, "Report", ReportLanguage::En);

    for heading in [
        "injected-project",
        "injected-target",
        "injected-symbol",
        "injected-rationale",
    ] {
        assert!(
            !html.contains(&format!(">{heading}</h")),
            "retained metadata injected a heading: {heading}\n{markdown}"
        );
    }
    assert!(
        html.contains("/proj|team`one ## injected-project"),
        "the project value must remain visible as data: {html}"
    );
    assert!(
        html.contains("parse`target|x ## injected-target"),
        "the target value must remain visible as data: {html}"
    );
    assert!(
        html.contains("src/parse|odd`name.c:42:1"),
        "the source location must remain visible as data: {html}"
    );
}

#[test]
fn crash_evidence_cannot_close_report_containers() {
    let mut data = populated();
    let crash = data.crashes.first_mut().unwrap();
    crash.stack_signature = "parse`signature|x\n## injected-signature".to_owned();
    crash.input_path = PathBuf::from("/work/out/crash|odd`name");
    let casr = crash.casr.as_mut().unwrap();
    casr.severity_short = "heap`write|critical".to_owned();
    casr.crashline = "src/parse|odd`name.c:48:5".to_owned();
    casr.stack = vec![
        "parse_header /work/source".to_owned(),
        "```".to_owned(),
        "## injected-stack".to_owned(),
    ];
    let report = crash.bug_report.as_mut().unwrap();
    report.title = "Crash `title` | retained\n## injected-title".to_owned();
    report.severity_guess = "High` | forged".to_owned();
    report.summary = "# injected-summary\nSummary with `ticks` and | pipes.".to_owned();
    report.repro_steps = "# injected-repro\nRun /work/out/crash".to_owned();
    report.root_cause = Some("# injected-cause\nUnchecked length".to_owned());
    report.suggested_fix =
        Some("--- a/src/parse.c\n+++ b/src/parse.c\n```\n## injected-fix".to_owned());

    let markdown = render_markdown(&data, &Labels::english());
    let html = markdown_to_html(&markdown, "Report", ReportLanguage::En);

    for heading in [
        "injected-signature",
        "injected-stack",
        "injected-title",
        "injected-summary",
        "injected-repro",
        "injected-cause",
        "injected-fix",
    ] {
        assert!(
            !html.contains(&format!(">{heading}</h")),
            "crash evidence injected a heading: {heading}\n{markdown}"
        );
    }
    for retained in [
        "parse`signature|x ## injected-signature",
        "/work/out/crash|odd`name",
        "## injected-stack",
        "## injected-fix",
    ] {
        assert!(
            html.contains(retained),
            "escaped evidence must remain visible: {retained}\n{html}"
        );
    }
}

#[test]
fn report_renders_crash_detail_and_severity() {
    let md = render_markdown(&populated(), &Labels::english());
    assert!(
        md.contains("Heap overflow in parse_header"),
        "bug report title"
    );
    assert!(md.contains("Exploitable"), "CASR severity");
    assert!(md.contains("heap-buffer-overflow(write)"));
    assert!(md.contains("src/parse.c:48:5"), "crash line");
    assert!(
        md.contains("## CASR Vulnerability Verdicts"),
        "the verdict must be explicit rather than implied by a severity table: {md}"
    );
    assert!(
        md.contains("CASR vulnerability verdict: **Exploitable**"),
        "the finding must carry CASR's verdict: {md}"
    );
    // Coverage percentages appear.
    assert!(
        md.contains("60.0%") || md.contains("60%"),
        "line coverage percent"
    );
}

#[test]
fn report_includes_graphs_for_severity_and_coverage() {
    let md = render_markdown(&populated(), &Labels::english());
    assert!(md.contains("## Visual Summary"), "has a visual summary");
    // Mermaid graphs render in any modern Markdown viewer.
    assert!(md.contains("```mermaid"), "embeds a mermaid graph");
    assert!(md.contains("pie showData"), "severity/kind pie chart");
    assert!(md.contains("xychart-beta"), "coverage bar chart");
    assert!(md.contains("Exploitable"), "severity slice present");
    // Unicode coverage bars render literally everywhere.
    assert!(md.contains('█'), "unicode coverage bar");
}

/// The `x-axis` line of the coverage `xychart-beta` block, verbatim.
fn x_axis_line(labels: &Labels) -> String {
    let md = render_markdown(&populated(), labels);
    md.lines()
        .find(|l| l.trim_start().starts_with("x-axis"))
        .expect("coverage chart x-axis line")
        .to_owned()
}

#[test]
fn coverage_chart_quotes_its_axis_categories_in_both_languages() {
    // Mermaid's `xychart-beta` lexer accepts a bare ASCII word but rejects bare
    // CJK ("Lexical error on line 2. Unrecognized text."), verified against the
    // parser this app bundles (mermaid 11.16.0,
    // node_modules/mermaid/dist/chunks/mermaid.core/xychartDiagram-*.mjs).
    // Unquoted categories therefore make the whole Chinese coverage chart fail
    // to render: the desktop preview falls back to a <pre> of raw source and
    // GitHub shows a syntax error. Assert the assembled line byte-for-byte in
    // both languages -- a `contains("行")` would still pass unquoted.
    assert_eq!(
        x_axis_line(&Labels::chinese()),
        "    x-axis [\"行\", \"函数\", \"区域\"]"
    );
    assert_eq!(
        x_axis_line(&Labels::english()),
        "    x-axis [\"Lines\", \"Functions\", \"Regions\"]"
    );
}

#[test]
fn coverage_bar_is_proportional() {
    // A full report at 60% line coverage should show ~12/20 filled cells.
    let md = render_markdown(&populated(), &Labels::english());
    let line = md
        .lines()
        .find(|l| l.starts_with("Lines "))
        .expect("coverage bar line");
    let filled = line.chars().filter(|&c| c == '█').count();
    assert_eq!(filled, 12, "60% -> 12/20 cells");
}

#[test]
fn ai_prompt_is_grounded_in_the_fact_sheet() {
    let data = populated();
    let facts = render_markdown(&data, &Labels::english());
    let prompt = report_user_prompt(&facts, &data, ReportLanguage::En);
    // The whole fact-sheet is embedded so the model has the real numbers.
    assert!(prompt.contains(&facts), "embeds the fact-sheet verbatim");
    assert!(prompt.contains("parse_header"), "names the target");
    // Anti-hallucination + structure instructions are present.
    assert!(prompt.contains("Do not invent"), "forbids fabrication");
    assert!(prompt.contains("mermaid"), "requires keeping graphs");
    assert!(prompt.contains("Executive Summary"));
    assert!(prompt.contains("Remediation") || prompt.contains("remediation"));
    // The system prompt sets the persona and the no-fabrication rule.
    assert!(report_system_prompt(ReportLanguage::En).contains("security engineer"));
    assert!(report_system_prompt(ReportLanguage::En).contains("NEVER invent"));
}

#[test]
fn chinese_prompt_asks_for_chinese_and_pins_the_untranslatable_tokens() {
    let data = populated();
    let facts = render_markdown(&data, &Labels::chinese());
    let prompt = report_user_prompt(&facts, &data, ReportLanguage::Zh);

    assert!(
        prompt.contains("Simplified Chinese"),
        "prompt must name the output language"
    );
    // Assert the Zh-only verbatim-preservation clause as one contiguous
    // substring, not per-token `contains()` checks. The base (language-
    // independent) sentence already reads "Do not invent crash counts,
    // severities, coverage numbers, file paths, or stack frames," so a
    // per-token check for "file paths" or "stack frames" alone is satisfied
    // by that shared sentence regardless of what the Zh-only block says --
    // it would pass even if the Zh block were deleted entirely. This exact
    // phrase (from "never translated" through the trailing period) exists
    // only in the Zh-only block and names all eight token categories the
    // rule requires survive untranslated in one match, so dropping any one
    // category, or the clause itself, breaks it.
    assert!(
        prompt.contains(
            "never translated or transliterated: file paths, stack frames, symbol and \
             function names, crash signatures, engine names, sanitizer names, CWE \
             identifiers, and all figures."
        ),
        "Zh verbatim-preservation rule missing or altered"
    );
}

#[test]
fn english_prompt_carries_no_translation_instruction() {
    let data = populated();
    let facts = render_markdown(&data, &Labels::english());
    let prompt = report_user_prompt(&facts, &data, ReportLanguage::En);

    assert!(!prompt.contains("Simplified Chinese"));
    assert!(!prompt.contains("transliterated"));
    assert!(!prompt.contains("A translated stack frame no longer matches the crash it came from"));
}

#[test]
fn both_prompts_still_ground_the_model_in_the_data_sheet() {
    let data = populated();
    for (language, labels) in [
        (ReportLanguage::En, Labels::english()),
        (ReportLanguage::Zh, Labels::chinese()),
    ] {
        let facts = render_markdown(&data, &labels);
        let prompt = report_user_prompt(&facts, &data, language);
        // The anti-fabrication rules must survive localization.
        assert!(prompt.contains("Do not invent"));
        assert!(prompt.contains("mermaid"));
        assert!(prompt.contains(&facts));
    }
}

#[test]
fn required_evidence_is_restored_when_the_model_drops_it() {
    let data = populated();
    let without = "# Report\n\nSome AI prose without campaign evidence.";
    let fixed = ensure_required_evidence(without, &data, &Labels::english());
    assert!(fixed.contains("```mermaid"), "graphs guaranteed");
    assert!(
        fixed.contains("## CASR Vulnerability Verdicts"),
        "the canonical CASR verdict section is guaranteed: {fixed}"
    );
    assert!(
        fixed.contains("CASR vulnerability verdict: **Exploitable**"),
        "the canonical section carries the finding verdict: {fixed}"
    );
    assert!(fixed.contains("Composed by oxfuzz"), "footer stamped");

    // Evidence already preserved verbatim is not duplicated.
    let with = render_markdown(&data, &Labels::english());
    let graph_count = with.matches("```mermaid").count();
    let kept = ensure_required_evidence(&with, &data, &Labels::english());
    assert_eq!(
        kept.matches("## CASR Vulnerability Verdicts").count(),
        1,
        "no duplicate CASR section"
    );
    assert_eq!(
        kept.matches("```mermaid").count(),
        graph_count,
        "no duplicate graphs"
    );
}

#[test]
fn a_missing_casr_result_has_an_explicit_unavailable_verdict() {
    let mut data = populated();
    data.crashes[0].casr = None;

    let md = render_markdown(&data, &Labels::english());

    assert!(
        md.contains("CASR vulnerability verdict: **Unavailable**"),
        "absence of CASR evidence must not omit the verdict field: {md}"
    );
}

#[test]
fn empty_report_is_honest_not_fabricated() {
    let data = ReportData {
        generated_at: "2026-06-28T00:00:00Z".to_owned(),
        project: "/proj".to_owned(),
        target: "lonely".to_owned(),
        tool_version: "0.1.0".to_owned(),
        candidate: None,
        run: None,
        crashes: vec![],
        earlier_findings: vec![],
        inputs: std::collections::HashMap::new(),
        verdicts: std::collections::HashMap::new(),
        coverage: None,
        covered_functions: 0,
        corpus: CorpusStats::default(),
    };
    let md = render_markdown(&data, &Labels::english());
    assert!(md.contains("# "), "still has a title");
    assert!(
        md.contains("No crashes") || md.contains("0 crashes"),
        "honest empty findings"
    );
    assert!(
        !md.contains("### Finding"),
        "must not emit a crash detail block when there are no findings"
    );
    assert!(
        md.contains("## CASR Vulnerability Verdicts"),
        "even an empty report carries the required verdict section: {md}"
    );
    assert!(
        md.contains("No target crashes were available for a CASR vulnerability verdict."),
        "the empty verdict state must be explicit: {md}"
    );
    assert!(
        md.contains("not available")
            || md.contains("not been recorded")
            || md.contains("not discovered"),
        "honest 'not available' states for missing run/coverage/target"
    );
}

#[test]
fn report_language_serializes_as_the_desktop_locale_identifiers() {
    // The desktop app stores "en" / "zh" in localStorage under hf_locale and
    // passes that value straight through. These identifiers are the contract.
    assert_eq!(
        serde_json::to_string(&ReportLanguage::En).unwrap(),
        "\"en\""
    );
    assert_eq!(
        serde_json::to_string(&ReportLanguage::Zh).unwrap(),
        "\"zh\""
    );
    assert_eq!(
        serde_json::from_str::<ReportLanguage>("\"zh\"").unwrap(),
        ReportLanguage::Zh
    );
}

#[test]
fn report_language_defaults_to_english() {
    assert_eq!(ReportLanguage::default(), ReportLanguage::En);
}

#[test]
fn report_language_parses_the_two_accepted_identifiers() {
    assert_eq!("en".parse::<ReportLanguage>().unwrap(), ReportLanguage::En);
    assert_eq!("zh".parse::<ReportLanguage>().unwrap(), ReportLanguage::Zh);
}

#[test]
fn report_language_rejects_an_unknown_identifier_by_naming_the_accepted_ones() {
    let err = "fr".parse::<ReportLanguage>().unwrap_err();
    let message = err.to_string();
    // The message must tell the caller what IS accepted, not just that "fr"
    // was wrong -- this reaches a CLI user and a REST client.
    assert!(message.contains("en"), "message should name en: {message}");
    assert!(message.contains("zh"), "message should name zh: {message}");
}

#[test]
fn english_labels_render_the_same_report_as_before() {
    // Task 2 is a pure refactor: the English rendering must be byte-identical
    // to what the hardcoded literals produced. These headings are exactly the
    // ones the pre-refactor renderer emitted.
    let md = render_markdown(&populated(), &Labels::english());
    for heading in [
        "## Executive Summary",
        "## Visual Summary",
        "## Target",
        "## Run",
        "## Coverage",
        "## Corpus",
        "## Findings",
    ] {
        assert!(md.contains(heading), "missing {heading}");
    }
    assert!(md.contains("# Fuzzing Report:"));
    assert!(md.contains("| Property | Value |"));
    assert!(md.contains("| Metric | Covered | Total | Percent |"));
    // The findings table leads with the weakness (CWE) rather than the
    // sanitizer kind since 2026-11-19; the kind stays in each finding's detail.
    assert!(md.contains("| # | Weakness | Severity | Location | Signature |"));
}

#[test]
fn nonzero_crash_narrative_sentence_is_assembled_correctly() {
    // The densest concatenation in the file: prose fragments, data
    // placeholders, markdown emphasis, and punctuation all interleave in one
    // sentence. Assert the exact assembled text so a punctuation or spacing
    // regression (a stray/missing/duplicated comma, a wrong bracket, an extra
    // space) fails here instead of hiding behind a `contains()` on a
    // substring.
    let md = render_markdown(&populated(), &Labels::english());
    assert!(
        md.contains(
            "The campaign surfaced **1 unique crash(es)**, of which **1** rank as exploitable \
             or probably exploitable (engine libFuzzer, status Completed)."
        ),
        "nonzero-crash narrative sentence mismatch:\n{md}"
    );
}

#[test]
fn zero_crash_narrative_sentence_is_assembled_correctly() {
    let data = ReportData {
        generated_at: "2026-06-28T00:00:00Z".to_owned(),
        project: "/proj".to_owned(),
        target: "lonely".to_owned(),
        tool_version: "0.1.0".to_owned(),
        candidate: None,
        run: None,
        crashes: vec![],
        earlier_findings: vec![],
        inputs: std::collections::HashMap::new(),
        verdicts: std::collections::HashMap::new(),
        coverage: None,
        covered_functions: 0,
        corpus: CorpusStats::default(),
    };
    let md = render_markdown(&data, &Labels::english());
    assert!(
        md.contains(
            "No crashes were found in the most recent campaign (engine n/a, status no run recorded)."
        ),
        "zero-crash narrative sentence mismatch:\n{md}"
    );
}

#[test]
fn corpus_bullet_is_assembled_correctly() {
    // Shares `narrative_comma` with the narrative sentences above. Assert the
    // exact text so a spacing change made for the narrative sentences (e.g.
    // folding a separator space into the field itself) cannot silently
    // duplicate or drop a space here, where the template still supplies its
    // own literal space around the same field.
    let md = render_markdown(&populated(), &Labels::english());
    assert!(
        md.contains("- Corpus: **25 input(s)**, 4.0 KiB"),
        "corpus bullet mismatch:\n{md}"
    );
}

#[test]
fn bug_report_heading_is_assembled_correctly() {
    // Shares `narrative_open_paren` / `narrative_close_paren` with the
    // narrative sentences above, for the same reason as the corpus bullet
    // test: this call site has its own literal space next to the field and
    // must be pinned independently.
    let md = render_markdown(&populated(), &Labels::english());
    assert!(
        md.contains("**Bug report** (severity guess: High)"),
        "bug report heading mismatch:\n{md}"
    );
}

#[test]
fn corpus_bullet_is_assembled_correctly_in_chinese() {
    // The Chinese counterpart of `corpus_bullet_is_assembled_correctly`. Round
    // 2 pinned only the English rendering of this line and left the Chinese
    // rendering checked by a probe test that was then deleted -- exactly the
    // hole a future change to `narrative_comma` or `bullet_colon` could walk
    // through with the suite staying green. No ASCII space belongs next to
    // the full-width colon or comma here.
    let md = render_markdown(&populated(), &Labels::chinese());
    assert!(
        md.contains("- 语料库：**25 个输入**，4.0 KiB"),
        "Chinese corpus bullet mismatch:\n{md}"
    );
}

#[test]
fn bug_report_heading_is_assembled_correctly_in_chinese() {
    // The Chinese counterpart of `bug_report_heading_is_assembled_correctly`,
    // for the same reason as the corpus-bullet Chinese test above.
    let md = render_markdown(&populated(), &Labels::chinese());
    assert!(
        md.contains("**缺陷报告**（严重程度推测：High）"),
        "Chinese bug report heading mismatch:\n{md}"
    );
}

#[test]
fn chinese_labels_translate_the_scaffolding_in_both_directions() {
    let md = render_markdown(&populated(), &Labels::chinese());

    // Present: the Chinese headings.
    for heading in [
        "## 摘要",
        "## 图表概览",
        "## 目标",
        "## 运行",
        "## 覆盖率",
        "## 语料库",
        "## 发现项",
    ] {
        assert!(md.contains(heading), "missing Chinese heading {heading}");
    }

    // Absent: the English ones. Asserting only presence would pass against a
    // chinese() that returned the English set, which is exactly the stub Task 2
    // left behind.
    for heading in [
        "## Executive Summary",
        "## Visual Summary",
        "## Target",
        "## Run",
        "## Coverage",
        "## Corpus",
        "## Findings",
    ] {
        assert!(!md.contains(heading), "English heading leaked: {heading}");
    }
}

#[test]
fn technical_tokens_are_byte_identical_across_languages() {
    let data = populated();
    let en = render_markdown(&data, &Labels::english());
    let zh = render_markdown(&data, &Labels::chinese());

    // A translated stack frame no longer matches the crash it came from and
    // cannot be grepped. These must survive untouched.
    for token in [data.target.as_str(), data.project.as_str()] {
        assert!(en.contains(token), "English lost {token}");
        assert!(zh.contains(token), "Chinese lost {token}");
    }
    for crash in &data.crashes {
        let signature = crash.stack_signature.as_str();
        assert!(zh.contains(signature), "Chinese lost signature {signature}");
        let input = crash.input_path.display().to_string();
        assert!(zh.contains(&input), "Chinese lost input path {input}");
    }
}

#[test]
fn casr_terms_keep_the_original_alongside_the_translation() {
    // Translated for the reader, original preserved so the term stays greppable
    // and matchable against CASR output.
    let zh = Labels::chinese();
    assert!(zh.casr_exploitable.contains("Exploitable"));
    assert!(zh.casr_exploitable.contains("可利用"));
    assert!(zh.casr_not_exploitable.contains("Not exploitable"));
    assert!(zh.casr_undefined.contains("Undefined"));
}

#[test]
fn casr_severities_are_translated_wherever_they_render() {
    let data = populated();
    let zh = render_markdown(&data, &Labels::chinese());

    // The pie chart already used the labels. These two sites did not.
    assert!(
        zh.contains("可利用 (Exploitable)"),
        "findings table or CASR bullet still renders raw Debug output"
    );
    // Raw Debug output must not appear anywhere in a Chinese report.
    assert!(
        !zh.contains("| Exploitable |"),
        "findings table leaked an untranslated severity"
    );
    // The bullet bolds the label directly (`**{label}**`), which the table's
    // pipe-delimited cell never does. Without this, a bullet regression back
    // to `format!("{:?}", casr.severity)` renders "**Exploitable**" in
    // otherwise-Chinese prose and trips neither assertion above: the first
    // is already satisfied by the pie chart alone, and the second only
    // matches the table's `| ... |` shape.
    assert!(
        zh.contains("**可利用 (Exploitable)**"),
        "CASR bullet still renders raw Debug output"
    );
}

#[test]
fn export_dialog_title_is_translated() {
    // The desktop save dialog's title is prose the user reads, so it follows
    // the report's language. Pinned here because the Tauri shell that shows it
    // cannot assert the rendered string itself.
    assert_eq!(
        hf_service::report::export_dialog_title(ReportLanguage::En),
        "Export fuzzing report"
    );
    assert_eq!(
        hf_service::report::export_dialog_title(ReportLanguage::Zh),
        "导出模糊测试报告"
    );
}

#[test]
fn the_document_neutral_dialog_title_names_no_document_type() {
    // `export_markdown` exports whatever it is handed: a fuzzing report, an
    // automotive campaign report, or a draft of either whose type was never
    // recorded. Its dialog cannot name a document type without guessing, and a
    // draft records no more type than it records language -- so it uses this
    // one, which names none.
    assert_eq!(
        hf_service::report::document_export_dialog_title(ReportLanguage::En),
        "Export report"
    );
    assert_eq!(
        hf_service::report::document_export_dialog_title(ReportLanguage::Zh),
        "导出报告"
    );

    // The two are deliberately distinct. `export_dialog_title` names the
    // fuzzing report specifically because its caller composed one; collapsing
    // them would put "Export fuzzing report" over an automotive document again.
    for language in [ReportLanguage::En, ReportLanguage::Zh] {
        assert_ne!(
            hf_service::report::document_export_dialog_title(language),
            hf_service::report::export_dialog_title(language)
        );
    }
}

#[test]
fn language_selects_the_label_set() {
    // The wiring test: for_language must route to the matching constructor.
    let data = populated();
    let en = render_markdown(&data, &Labels::for_language(ReportLanguage::En));
    let zh = render_markdown(&data, &Labels::for_language(ReportLanguage::Zh));

    assert!(en.contains("## Findings"));
    assert!(zh.contains("## 发现项"));
    assert_ne!(en, zh);
}

#[test]
fn a_harness_origin_crash_is_reported_separately_from_findings() {
    // A fault inside the generated harness is a harness defect, not a finding
    // about the project under test.
    let mut target_crash = sample_crash();
    target_crash.origin = hf_core::crash::CrashOrigin::Target;
    // The findings section renders the drafted bug report title.
    if let Some(report) = target_crash.bug_report.as_mut() {
        report.title = "Heap overflow in dns_parse_name".to_owned();
    }

    let mut harness_crash = sample_crash();
    harness_crash.id = Uuid::new_v4();
    harness_crash.origin = hf_core::crash::CrashOrigin::Harness;
    harness_crash.summary = "stack-buffer-overflow in LLVMFuzzerTestOneInput".to_owned();
    if let Some(report) = harness_crash.bug_report.as_mut() {
        report.title = "Overflow in LLVMFuzzerTestOneInput".to_owned();
    }

    let mut data = populated();
    data.crashes = vec![target_crash, harness_crash];
    let md = render_markdown(&data, &Labels::english());

    let (findings, defects) = md
        .split_once("## Harness defects")
        .expect("no harness defects section");
    assert!(findings.contains("dns_parse_name"), "{findings}");
    assert!(
        !findings.contains("LLVMFuzzerTestOneInput"),
        "harness defect leaked into findings: {findings}"
    );
    assert!(defects.contains("LLVMFuzzerTestOneInput"), "{defects}");
}

#[test]
fn a_report_without_harness_defects_has_no_such_section() {
    let mut data = populated();
    for crash in &mut data.crashes {
        crash.origin = hf_core::crash::CrashOrigin::Target;
    }
    let md = render_markdown(&data, &Labels::english());
    assert!(!md.contains("Harness defects"), "{md}");
}

#[test]
fn harness_defects_do_not_count_toward_the_crash_total() {
    let mut target_crash = sample_crash();
    target_crash.origin = hf_core::crash::CrashOrigin::Target;
    let mut harness_crash = sample_crash();
    harness_crash.id = Uuid::new_v4();
    harness_crash.origin = hf_core::crash::CrashOrigin::Harness;

    let mut only_target = populated();
    only_target.crashes = vec![target_crash.clone()];
    let mut with_defect = populated();
    with_defect.crashes = vec![target_crash, harness_crash];

    let baseline = render_markdown(&only_target, &Labels::english());
    let widened = render_markdown(&with_defect, &Labels::english());
    let (widened_findings, _) = widened
        .split_once("## Harness defects")
        .expect("no harness defects section");
    let (baseline_findings, _) = baseline
        .split_once("---\n\n_")
        .unwrap_or((baseline.as_str(), ""));

    // The executive summary counts findings about the target, so a harness
    // defect must not change it.
    let count_line = |text: &str| {
        text.lines()
            .find(|line| line.contains("unique crash(es)"))
            .unwrap_or_default()
            .to_owned()
    };
    assert_eq!(
        count_line(baseline_findings),
        count_line(widened_findings),
        "a harness defect changed the target crash count"
    );
}

// -- Professional report content (2026-11-19) --------------------------------

/// The AFL++ `utf8_decoder` campaign's terminal figures, as `fuzzer_stats`
/// reported them.
fn measured() -> ReportData {
    let mut data = populated();
    let run = data.run.as_mut().unwrap();
    run.engine = EngineKind::AflPlusPlus;
    run.edges = Some(11);
    run.execs = Some(16_637.22);
    run.execs_total = Some(998_483);
    run.crash_count = Some(3);
    run.config = Some(hf_core::engine::FuzzRunConfig {
        harness_id: Uuid::nil(),
        engine: EngineKind::AflPlusPlus,
        duration: Some(std::time::Duration::from_secs(60)),
        max_mem_mb: 2048,
        max_cpus: 1,
        seed_corpus: None,
        sanitizer: hf_core::target::Sanitizer::Address,
        env: vec![],
        extra_args: vec![],
        seed: None,
        replay_of: None,
        input_manifest_sha256: None,
        input_timeout: None,
        resume: false,
        cmplog: false,
        stdin_input: false,
        fuzz_test: None,
    });
    // The fixture's run ended one minute after it started.
    run.ended_at = Some(run.started_at + chrono::Duration::seconds(60));
    data
}

#[test]
fn run_section_states_the_measured_performance_figures() {
    let md = render_markdown(&measured(), &Labels::english());
    for row in [
        "| Engine | AFL++ |",
        "| Status | Completed |",
        "| Total executions | 998,483 |",
        "| Executions per second (peak) | 16,637 |",
        "| Edges covered | 11 |",
        "| Crashing inputs retained | 3 |",
        "| Unique findings | 1 |",
    ] {
        assert!(md.contains(row), "missing {row}:\n{md}");
    }
}

#[test]
fn an_unmeasured_rate_is_reported_as_not_measured_rather_than_zero() {
    let mut data = measured();
    data.run.as_mut().unwrap().execs = None;
    let md = render_markdown(&data, &Labels::english());
    assert!(
        md.contains("| Executions per second (peak) | not measured |"),
        "{md}"
    );
    assert!(!md.contains("| Executions per second (peak) | 0 |"));
}

#[test]
fn each_finding_carries_its_weakness_severity_and_remediation() {
    let md = render_markdown(&measured(), &Labels::english());
    assert!(
        md.contains("| # | Weakness | Severity | Location | Signature |"),
        "{md}"
    );
    assert!(md.contains("CWE-787"), "{md}");
    assert!(md.contains("Out-of-bounds Write"));
    assert!(md.contains("Critical (9.0)"), "{md}");
    assert!(md.contains("**Impact.**"), "{md}");
    assert!(md.contains("**Remediation.**"));
    assert!(md.contains("bounded forms that take the destination size"));
    assert!(md.contains("**Verification.**"));
}

/// Guidance must not depend on a provider having drafted a bug report.
#[test]
fn remediation_is_present_without_a_model_written_bug_report() {
    let mut data = measured();
    data.crashes[0].bug_report = None;
    data.crashes[0].casr.as_mut().unwrap().severity = CrashSeverity::NotExploitable;
    data.crashes[0].casr.as_mut().unwrap().severity_short = "heap-buffer-overflow(read)".to_owned();
    let md = render_markdown(&data, &Labels::english());
    assert!(md.contains("CWE-125"), "{md}");
    assert!(md.contains("Medium (5.0)"), "{md}");
    assert!(md.contains("**Remediation.**"));
    assert!(md.contains("against the buffer length before every read"));
}

#[test]
fn recommendations_put_the_most_severe_finding_first_and_name_gaps() {
    let md = render_markdown(&measured(), &Labels::english());
    let section = md
        .split("## Recommendations")
        .nth(1)
        .expect("a Recommendations section")
        .split("\n## ")
        .next()
        .unwrap();
    let first = section
        .lines()
        .find(|line| line.starts_with("1. "))
        .expect("a numbered first recommendation");
    assert!(first.contains("Finding 1"), "{first}");
    assert!(first.contains("CWE-787"), "{first}");
    // Coverage is 60% of lines, 7 of 10 functions.
    assert!(section.contains("3 of 10 functions"), "{section}");
    // A one-minute campaign is short.
    assert!(section.contains("1m 0s"), "{section}");
    // AddressSanitizer alone misses undefined behavior.
    assert!(section.contains("UndefinedBehaviorSanitizer"), "{section}");
}

#[test]
fn a_clean_campaign_still_states_residual_risk_and_next_steps() {
    let mut data = measured();
    data.crashes.clear();
    // Clean means no crashing input at all; retained crashes without a
    // finding are untriaged, not clean.
    data.run.as_mut().unwrap().crash_count = Some(0);
    let md = render_markdown(&data, &Labels::english());
    let section = md.split("## Recommendations").nth(1).expect("section");
    assert!(
        section.contains("does not show the target is free of bugs"),
        "{section}"
    );
}

#[test]
fn chinese_report_carries_chinese_remediation_and_recommendations() {
    let md = render_markdown(&measured(), &Labels::chinese());
    assert!(md.contains("## 修复建议与后续工作"), "{md}");
    assert!(md.contains("**修复方法。**"), "{md}");
    assert!(md.contains("CWE-787"));
    assert!(md.contains("| 总执行次数 | 998,483 |"), "{md}");
}

/// A composed report copied the fact sheet's "Generated by" footer and then
/// gained the "Composed by" one: two rules and two footers.
#[test]
fn a_composed_report_carries_exactly_one_footer() {
    let data = populated();
    let facts = render_markdown(&data, &Labels::english());
    let composed = ensure_required_evidence(&facts, &data, &Labels::english());
    assert_eq!(
        composed.matches("_Generated by oxfuzz").count(),
        0,
        "{composed}"
    );
    assert_eq!(
        composed.matches("_Composed by oxfuzz").count(),
        1,
        "{composed}"
    );
    assert!(!composed.contains("---\n\n---"), "{composed}");
}

#[test]
fn the_composition_prompt_keeps_the_deterministic_guidance() {
    let data = populated();
    let facts = render_markdown(&data, &Labels::english());
    let prompt = report_user_prompt(&facts, &data, ReportLanguage::En);
    assert!(prompt.contains("Remediation"), "{prompt}");
    assert!(prompt.contains("CWE"), "{prompt}");
    assert!(prompt.contains("earlier runs"), "{prompt}");
    assert!(prompt.contains("footer"), "{prompt}");
}

/// The latest run kept a crashing input nobody has triaged yet: the report
/// cannot say the earlier finding was not re-observed, and the first thing to
/// do is triage that run.
#[test]
fn untriaged_crashing_inputs_are_named_rather_than_reported_as_clean() {
    let mut data = measured();
    let earlier = data.crashes.remove(0);
    data.earlier_findings = vec![earlier];
    data.run.as_mut().unwrap().crash_count = Some(1);
    let md = render_markdown(&data, &Labels::english());
    let earlier_section = md
        .split("## Findings from earlier runs")
        .nth(1)
        .expect("section");
    assert!(
        earlier_section.contains("not been triaged"),
        "{earlier_section}"
    );
    assert!(
        !earlier_section.contains("did not re-observe"),
        "{earlier_section}"
    );
    let recommendations = md.split("## Recommendations").nth(1).unwrap();
    let first = recommendations
        .lines()
        .find(|l| l.starts_with("1. "))
        .unwrap();
    assert!(first.contains("Triage"), "{first}");
    assert!(first.contains("1 crashing input"), "{first}");
}

/// A report whose one finding carries the retained c-ares evidence.
fn with_evidence() -> ReportData {
    use hf_core::crash::{FaultSite, SourceExcerpt};
    let mut data = populated();
    let crash = &mut data.crashes[0];
    crash.run_id = data.run.as_ref().unwrap().id;
    crash.fault = hf_crash::fault_facts(include_str!(
        "../../hf-crash/tests/fixtures/sanitizer/c_ares_heap_write.txt"
    ));
    crash.source_excerpts = vec![SourceExcerpt {
        site: FaultSite::Access,
        function: Some("ares_create_query".to_owned()),
        file: "ares_create_query.c".to_owned(),
        first_line: 200,
        line: 201,
        text: "      q += QFIXEDSZ;\n      memset(q, 0, EDNSFIXEDSZ);".to_owned(),
    }];
    data.inputs.insert(
        crash.id,
        hf_service::finding_evidence::InputPreview {
            name: "crash-1.min".to_owned(),
            size: 2,
            sha256: Some("ab".repeat(32)),
            head: b"\\.".to_vec(),
        },
    );
    data
}

const MARKED_LINE: &str = ">   201 |       memset(q, 0, EDNSFIXEDSZ);";

#[test]
fn a_finding_shows_the_fault_the_source_the_input_and_a_command() {
    let md = render_markdown(&with_evidence(), &Labels::english());
    for expected in [
        "a write of 11 bytes in `ares_create_query`",
        "directly after the end of a heap block of 29 bytes",
        MARKED_LINE,
        "00000000  5c 2e",
        "oxfuzz repro /proj --target parse_header --engine libfuzzer --lang c --crash ",
    ] {
        assert!(md.contains(expected), "missing {expected:?}: {md}");
    }
}

#[test]
fn a_chinese_report_states_the_same_evidence() {
    let md = render_markdown(&with_evidence(), &Labels::for_language(ReportLanguage::Zh));
    for expected in ["29 字节的堆内存块", MARKED_LINE, "00000000  5c 2e"] {
        assert!(md.contains(expected), "missing {expected:?}: {md}");
    }
    assert!(!md.contains("What happened."), "{md}");
}

#[test]
fn evidence_a_model_drops_is_restored_once() {
    let data = with_evidence();
    let labels = Labels::english();
    let fixed = ensure_required_evidence("# Report\n\nAll good.", &data, &labels);
    assert_eq!(fixed.matches(MARKED_LINE).count(), 1, "{fixed}");
    assert!(fixed.contains("## Finding Evidence"), "{fixed}");

    let facts = render_markdown(&data, &labels);
    let kept = ensure_required_evidence(&facts, &data, &labels);
    assert_eq!(kept.matches(MARKED_LINE).count(), 1, "{kept}");
    assert!(!kept.contains("## Finding Evidence"), "{kept}");
}

#[test]
fn a_replay_command_quotes_a_path_with_spaces() {
    let mut data = with_evidence();
    data.project = "/Users/a b/it's".to_owned();
    let md = render_markdown(&data, &Labels::english());
    assert!(
        md.contains(r"oxfuzz repro '/Users/a b/it'\''s' --target"),
        "{md}"
    );
}

/// The composer once answered a missing root cause with three candidates.
#[test]
fn the_composer_is_told_to_derive_one_cause_from_the_evidence() {
    let data = with_evidence();
    let facts = render_markdown(&data, &Labels::english());
    let prompt = report_user_prompt(&facts, &data, ReportLanguage::En);
    assert!(prompt.contains("instead of listing possible ones"));
    assert!(prompt.contains(MARKED_LINE));
}

/// "original 0/3" claims three replays that did not crash. None had started.
#[test]
fn replays_that_never_started_are_not_counted_as_clean() {
    use hf_core::crash::{CrashReplayObservation, CrashReproduction};
    let observation = |error: Option<&str>| CrashReplayObservation {
        exit_code: error.is_none().then_some(0),
        termination: None,
        log: String::new(),
        matches_reference: false,
        error: error.map(str::to_owned),
    };
    let render = |original: Vec<CrashReplayObservation>| {
        let mut data = populated();
        data.crashes[0].reproduction = Some(CrashReproduction {
            version: 1,
            run_id: data.crashes[0].run_id,
            crash_id: data.crashes[0].id,
            requested_runs: 2,
            reference_log: None,
            original_input: PathBuf::new(),
            original_sha256: String::new(),
            candidate_input: PathBuf::new(),
            candidate_sha256: String::new(),
            binary_sha256: String::new(),
            image: String::new(),
            original,
            candidate: vec![],
            confirmed: false,
        });
        render_markdown(&data, &Labels::english())
    };
    let none = render(vec![observation(Some("No such image")); 2]);
    assert!(
        none.contains("not tested, because no replay could run"),
        "{none}"
    );
    assert!(!none.contains("0/2"), "{none}");
    let some = render(vec![observation(None), observation(Some("No such image"))]);
    assert!(some.contains("original 0/1"), "{some}");
    assert!(some.contains("1 more could not run"), "{some}");
}

#[test]
fn a_model_verdict_is_shown_as_an_opinion() {
    let mut data = with_evidence();
    let id = data.crashes[0].id;
    data.verdicts.insert(
        id,
        hf_service::CrashVerdict {
            reproduces_deterministically: true,
            likely_target_bug: false,
            broken_precondition: Some("text must end in NUL".to_owned()),
            confidence: hf_service::Confidence::Medium,
            reasons: vec!["No caller passes an unterminated buffer.".to_owned()],
        },
    );
    let md = render_markdown(&data, &Labels::english());
    assert!(
        md.contains(
            "**Model review (advisory).** Judged an artifact of the harness or its setup, with \
             medium confidence. Precondition the harness breaks: text must end in NUL. No caller \
             passes an unterminated buffer."
        ),
        "{md}"
    );
    let zh = render_markdown(&data, &Labels::chinese());
    assert!(zh.contains("模型评审（仅供参考）"), "{zh}");
    assert!(zh.contains("测试驱动违反的前置条件：text must end in NUL。"));
}

/// Atheris, Jazzer and Jazzer.js findings carry no CASR report. The trace the
/// runtime printed names the line, and the 2026-12-15 walk showed `-` for it.
#[test]
fn a_finding_without_a_casr_crash_line_is_located_by_its_stack() {
    let log = include_str!("../../hf-crash/tests/fixtures/managed/atheris_fuzzing_example.txt");
    let mut data = populated();
    let crash = &mut data.crashes[0];
    (crash.kind, crash.stack_signature, crash.summary) = hf_crash::classify(log);
    crash.casr = None;
    crash.bug_report = None;
    crash.origin = hf_crash::crash_origin(log);
    crash.fault = hf_crash::fault_facts(log);
    let md = render_markdown(&data, &Labels::english());
    assert!(md.contains("| `example_library.py:19` |"), "{md}");
    assert!(md.contains(") at `example_library.py:19`: "), "{md}");

    data.crashes[0].fault = None;
    let md = render_markdown(&data, &Labels::english());
    assert!(md.contains("| `-` |"), "{md}");
}
