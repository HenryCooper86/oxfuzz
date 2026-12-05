//! Change-Aware Pull-Request Fuzzing domain contract.
//!
//! Covers the pure half of the subsystem: unified-diff parsing, affected-target
//! mapping, base/head comparability, finding classification, and coverage
//! regression. Every case here runs on retained fixtures; nothing executes.

#![cfg(feature = "change-aware")]

use std::path::PathBuf;

use hf_core::target::{InputSurface, SourceLocation, TargetCandidate, TargetKind, TargetLanguage};
use hf_service::change_impact::{
    check_comparability, classify_findings, compare_coverage, map_affected_targets,
    parse_unified_diff, ComparabilityRefusal, CoverageComparison, DiffRejection, FindingChange,
    RunComparisonInput, TargetImpact, MAX_DIFF_BYTES,
};
use uuid::Uuid;

fn target(symbol: &str, file: &str, line: u32, end_line: Option<u32>) -> TargetCandidate {
    TargetCandidate {
        id: Uuid::new_v4(),
        project_root: PathBuf::from("/project"),
        language: TargetLanguage::C,
        symbol: symbol.to_owned(),
        kind: TargetKind::Parser,
        location: SourceLocation {
            file: PathBuf::from(file),
            line,
            col: 1,
            end_line,
            end_col: None,
        },
        signature: None,
        input_surface: InputSurface::Bytes,
        complexity: 1,
        fit_score: 0.5,
        sanitizers: Vec::new(),
        rationale: String::new(),
        reachable_functions: Vec::new(),
        accumulated_complexity: 1,
    }
}

const PARSER_DIFF: &str = "\
diff --git a/src/parser.c b/src/parser.c
--- a/src/parser.c
+++ b/src/parser.c
@@ -10,0 +11,2 @@
+    int extra = 1;
+    use(extra);
";

#[test]
fn a_unified_diff_yields_changed_files_and_new_side_line_ranges() {
    let parsed = parse_unified_diff(PARSER_DIFF).expect("well-formed unified diff");
    assert_eq!(parsed.files.len(), 1);
    let file = &parsed.files[0];
    assert_eq!(file.new_path.as_deref(), Some("src/parser.c"));
    assert_eq!(file.old_path.as_deref(), Some("src/parser.c"));
    assert!(!file.binary);
    assert_eq!(file.ranges.len(), 1);
    assert_eq!(file.ranges[0].start, 11);
    assert_eq!(file.ranges[0].end, 12);
}

#[test]
fn renames_deletions_new_files_and_binaries_keep_both_paths_and_no_invented_ranges() {
    let diff = "\
diff --git a/old/name.c b/new/name.c
--- a/old/name.c
+++ b/new/name.c
@@ -1 +1 @@
-int a;
+int b;
diff --git a/gone.c b/gone.c
deleted file mode 100644
--- a/gone.c
+++ /dev/null
@@ -1,2 +0,0 @@
-int gone;
-int also;
diff --git a/fresh.c b/fresh.c
new file mode 100644
--- /dev/null
+++ b/fresh.c
@@ -0,0 +1 @@
+int fresh;
diff --git a/image.png b/image.png
Binary files a/image.png and b/image.png differ
";
    let parsed = parse_unified_diff(diff).expect("well-formed unified diff");
    assert_eq!(parsed.files.len(), 4);

    let renamed = &parsed.files[0];
    assert_eq!(renamed.old_path.as_deref(), Some("old/name.c"));
    assert_eq!(renamed.new_path.as_deref(), Some("new/name.c"));

    // A deleted file has no new side, so it can carry no new-side range.
    let deleted = &parsed.files[1];
    assert_eq!(deleted.old_path.as_deref(), Some("gone.c"));
    assert_eq!(deleted.new_path, None);
    assert!(deleted.ranges.is_empty());

    let fresh = &parsed.files[2];
    assert_eq!(fresh.old_path, None);
    assert_eq!(fresh.new_path.as_deref(), Some("fresh.c"));
    assert_eq!(fresh.ranges.len(), 1);

    let binary = &parsed.files[3];
    assert!(binary.binary);
    assert!(binary.ranges.is_empty());
}

#[test]
fn malformed_oversized_and_non_unified_input_is_rejected_with_a_named_reason() {
    assert_eq!(
        parse_unified_diff("just some prose, not a diff at all\n"),
        Err(DiffRejection::NotUnified),
    );
    assert_eq!(
        parse_unified_diff(
            "--- a/src/parser.c\n+++ b/src/parser.c\n@@ this is not a hunk header @@\n+x\n"
        ),
        Err(DiffRejection::MalformedHunkHeader),
    );
    // The header promises two added lines; the body supplies one.
    assert_eq!(
        parse_unified_diff("--- a/src/parser.c\n+++ b/src/parser.c\n@@ -1,0 +1,2 @@\n+only one\n"),
        Err(DiffRejection::HunkLengthMismatch),
    );
    let oversized = format!(
        "--- a/src/parser.c\n+++ b/src/parser.c\n@@ -1,0 +1,1 @@\n+{}\n",
        "x".repeat(MAX_DIFF_BYTES)
    );
    assert_eq!(parse_unified_diff(&oversized), Err(DiffRejection::TooLarge));
}

#[test]
fn targets_are_changed_reaching_or_unknown_but_never_unaffected() {
    // parse_packet's definition covers the changed lines 11..12.
    let changed = target("parse_packet", "src/parser.c", 5, Some(20));
    // read_header only reaches the change through the retained call graph.
    let mut reaching = target("read_header", "src/reader.c", 1, Some(9));
    reaching.reachable_functions = vec!["parse_packet".to_owned()];
    // unrelated neither overlaps nor retains a path to the change.
    let unrelated = target("unrelated", "src/other.c", 1, Some(9));
    // no_range has no definition end, so overlap cannot be decided.
    let no_range = target("no_range", "src/parser.c", 11, None);

    let parsed = parse_unified_diff(PARSER_DIFF).unwrap();
    let affected = map_affected_targets(
        &parsed,
        &[
            changed.clone(),
            reaching.clone(),
            unrelated.clone(),
            no_range.clone(),
        ],
    );
    let impact = |id: Uuid| {
        affected
            .iter()
            .find(|entry| entry.target_id == id)
            .map(|entry| entry.impact)
            .expect("every target is classified")
    };

    assert_eq!(impact(changed.id), TargetImpact::Changed);
    assert_eq!(impact(reaching.id), TargetImpact::ReachesChange);
    assert_eq!(impact(unrelated.id), TargetImpact::Unknown);
    assert_eq!(impact(no_range.id), TargetImpact::Unknown);

    // The exact overlap is not approximate; everything else is.
    let entry = |id: Uuid| {
        affected
            .iter()
            .find(|entry| entry.target_id == id)
            .expect("classified")
    };
    assert!(!entry(changed.id).approximate);
    assert!(entry(reaching.id).approximate);
    assert!(entry(unrelated.id).approximate);

    // There is deliberately no "unaffected" determination to report.
    assert!(affected.iter().all(|entry| {
        matches!(
            entry.impact,
            TargetImpact::Changed | TargetImpact::ReachesChange | TargetImpact::Unknown
        )
    }));
}

fn run_input(source: &str, corpus: &str, sandbox: &str) -> RunComparisonInput {
    RunComparisonInput {
        target_id: Some(Uuid::nil()),
        engine: "libfuzzer".to_owned(),
        terminal: true,
        source_rev: Some(source.to_owned()),
        corpus_rev: Some(corpus.to_owned()),
        sandbox_rev: Some(format!("docker-image-id-sha256:{sandbox}")),
        harness_source_rev: Some("harness-source".to_owned()),
        sanitizer: Some(hf_core::target::Sanitizer::Address),
        duration: Some(std::time::Duration::from_secs(60)),
        max_mem_mb: Some(2048),
        max_cpus: Some(1),
        engine_env: Some(Vec::new()),
        engine_args: Some(Vec::new()),
        random_seed: Some(7),
        edges: Some(100),
    }
}

#[test]
fn comparability_requires_a_differing_source_over_an_otherwise_identical_context() {
    let base = run_input("base-source", "corpus", "image");
    let head = run_input("head-source", "corpus", "image");
    assert_eq!(check_comparability(&base, &head), Ok(()));

    // The whole-context rule used for coverage baselines would refuse this pair,
    // because a pull request changes the source by definition.
    let same_source = run_input("base-source", "corpus", "image");
    assert_eq!(
        check_comparability(&base, &same_source),
        Err(ComparabilityRefusal::SameSourceRevision),
    );

    let other_corpus = run_input("head-source", "other-corpus", "image");
    assert_eq!(
        check_comparability(&base, &other_corpus),
        Err(ComparabilityRefusal::DifferentCorpus),
    );

    let other_image = run_input("head-source", "corpus", "other-image");
    assert_eq!(
        check_comparability(&base, &other_image),
        Err(ComparabilityRefusal::DifferentSandbox),
    );

    let mut other_engine = run_input("head-source", "corpus", "image");
    other_engine.engine = "afl++".to_owned();
    assert_eq!(
        check_comparability(&base, &other_engine),
        Err(ComparabilityRefusal::DifferentEngine),
    );

    let mut other_target = run_input("head-source", "corpus", "image");
    other_target.target_id = Some(Uuid::new_v4());
    assert_eq!(
        check_comparability(&base, &other_target),
        Err(ComparabilityRefusal::DifferentTarget),
    );

    let mut unfinished = run_input("head-source", "corpus", "image");
    unfinished.terminal = false;
    assert_eq!(
        check_comparability(&base, &unfinished),
        Err(ComparabilityRefusal::HeadNotTerminal),
    );

    let mut untyped_image = run_input("head-source", "corpus", "image");
    untyped_image.sandbox_rev = Some("some-mutable-tag".to_owned());
    assert_eq!(
        check_comparability(&base, &untyped_image),
        Err(ComparabilityRefusal::SandboxNotExact),
    );

    let mut missing = run_input("head-source", "corpus", "image");
    missing.source_rev = None;
    assert_eq!(
        check_comparability(&base, &missing),
        Err(ComparabilityRefusal::MissingRevision),
    );
}

#[test]
fn findings_are_classified_as_observations_by_stack_signature() {
    let classified = classify_findings(
        &["shared".to_owned(), "gone".to_owned()],
        &["shared".to_owned(), "fresh".to_owned()],
    );
    let change = |signature: &str| {
        classified
            .iter()
            .find(|entry| entry.stack_signature == signature)
            .map(|entry| entry.change)
            .expect("signature is classified")
    };
    assert_eq!(change("fresh"), FindingChange::ObservedOnlyInHead);
    assert_eq!(change("shared"), FindingChange::ObservedInBoth);
    assert_eq!(change("gone"), FindingChange::ObservedOnlyInBase);
    assert_eq!(
        serde_json::to_value(change("gone")).unwrap(),
        "observed_only_in_base"
    );

    // The result records retained observations without making a causal claim.
    let no_base = classify_findings(&[], &["fresh".to_owned()]);
    assert_eq!(no_base.len(), 1);
    assert_eq!(no_base[0].change, FindingChange::ObservedOnlyInHead);
    assert_eq!(
        serde_json::to_value(no_base[0].change).unwrap(),
        "observed_only_in_head"
    );
}

#[test]
fn comparability_requires_matching_harness_source_and_run_settings() {
    let base = run_input("base-source", "corpus", "image");

    let cases = [
        ("missing harness source", {
            let mut value = run_input("head-source", "corpus", "image");
            value.harness_source_rev = None;
            (value, ComparabilityRefusal::MissingHarnessSource)
        }),
        ("different harness source", {
            let mut value = run_input("head-source", "corpus", "image");
            value.harness_source_rev = Some("different".to_owned());
            (value, ComparabilityRefusal::DifferentHarnessSource)
        }),
        ("different sanitizer", {
            let mut value = run_input("head-source", "corpus", "image");
            value.sanitizer = Some(hf_core::target::Sanitizer::Memory);
            (value, ComparabilityRefusal::DifferentSanitizer)
        }),
        ("different duration", {
            let mut value = run_input("head-source", "corpus", "image");
            value.duration = Some(std::time::Duration::from_secs(120));
            (value, ComparabilityRefusal::DifferentDuration)
        }),
        ("different memory", {
            let mut value = run_input("head-source", "corpus", "image");
            value.max_mem_mb = Some(4096);
            (value, ComparabilityRefusal::DifferentMemoryLimit)
        }),
        ("different cpu", {
            let mut value = run_input("head-source", "corpus", "image");
            value.max_cpus = Some(2);
            (value, ComparabilityRefusal::DifferentCpuLimit)
        }),
        ("different engine environment", {
            let mut value = run_input("head-source", "corpus", "image");
            value.engine_env = Some(vec![("MODE".to_owned(), "strict".to_owned())]);
            (value, ComparabilityRefusal::DifferentEngineEnvironment)
        }),
        ("different engine arguments", {
            let mut value = run_input("head-source", "corpus", "image");
            value.engine_args = Some(vec!["-runs=1".to_owned()]);
            (value, ComparabilityRefusal::DifferentEngineArguments)
        }),
        ("different random seed", {
            let mut value = run_input("head-source", "corpus", "image");
            value.random_seed = Some(8);
            (value, ComparabilityRefusal::DifferentRandomSeed)
        }),
    ];

    for (name, (head, expected)) in cases {
        assert_eq!(check_comparability(&base, &head), Err(expected), "{name}");
    }

    let mut missing_settings = run_input("head-source", "corpus", "image");
    missing_settings.duration = None;
    assert_eq!(
        check_comparability(&base, &missing_settings),
        Err(ComparabilityRefusal::MissingRunSettings)
    );
}

/// A change that only removes lines adds nothing to the new side. The lines
/// around the removal are where it happened.
#[test]
fn a_hunk_that_only_removes_lines_changes_the_definition_it_was_removed_from() {
    // `git diff --unified=0`: two lines removed after new-side line 11.
    let zero_context = "\
diff --git a/src/parse.c b/src/parse.c
--- a/src/parse.c
+++ b/src/parse.c
@@ -12,2 +11,0 @@
-    if (len > MAX) return -1;
-    check(len);
";
    // The same removal with three lines of context.
    let with_context = "\
diff --git a/src/parse.c b/src/parse.c
--- a/src/parse.c
+++ b/src/parse.c
@@ -9,8 +9,6 @@
 int parse(const char *data, int len)
 {
     int total = 0;
-    if (len > MAX) return -1;
-    check(len);
     total += len;
     return total;
 }
";
    for diff in [zero_context, with_context] {
        let parsed = parse_unified_diff(diff).unwrap();
        let targets = [
            target("parse", "/project/src/parse.c", 9, Some(14)),
            target("before", "/project/src/parse.c", 1, Some(7)),
            target("after", "/project/src/parse.c", 16, Some(30)),
        ];
        let impact = |symbol: &str| {
            map_affected_targets(&parsed, &targets)
                .into_iter()
                .find(|entry| entry.symbol == symbol)
                .unwrap()
                .impact
        };
        assert_eq!(impact("parse"), TargetImpact::Changed, "{diff}");
        assert_eq!(impact("before"), TargetImpact::Unknown, "{diff}");
        assert_eq!(impact("after"), TargetImpact::Unknown, "{diff}");
    }
}

/// Lines removed between two definitions belong to neither.
#[test]
fn a_removal_between_two_definitions_changes_neither() {
    let diff = "\
diff --git a/src/parse.c b/src/parse.c
--- a/src/parse.c
+++ b/src/parse.c
@@ -8,3 +7,0 @@
-
-static int unused(void) { return 0; }
-
";
    let parsed = parse_unified_diff(diff).unwrap();
    let targets = [
        target("before", "/project/src/parse.c", 1, Some(7)),
        target("after", "/project/src/parse.c", 8, Some(20)),
    ];
    for entry in map_affected_targets(&parsed, &targets) {
        assert_eq!(entry.impact, TargetImpact::Unknown, "{}", entry.symbol);
    }
}

#[test]
fn unchanged_coverage_is_never_a_regression_whatever_the_threshold() {
    // With a zero threshold any drop regresses, and no drop does not.
    assert_eq!(
        compare_coverage(Some(1000), Some(1000), 0.0),
        CoverageComparison::Stable { delta_pct: 0.0 },
    );
    assert_eq!(
        compare_coverage(Some(1000), Some(1010), 0.0),
        CoverageComparison::Stable { delta_pct: 1.0 },
    );
    assert_eq!(
        compare_coverage(Some(1000), Some(999), 0.0),
        CoverageComparison::Regressed { delta_pct: -0.1 },
    );
}

#[test]
fn coverage_regression_needs_retained_peak_edges_from_both_runs() {
    assert_eq!(
        compare_coverage(Some(1000), Some(1000), 5.0),
        CoverageComparison::Stable { delta_pct: 0.0 },
    );
    assert_eq!(
        compare_coverage(Some(1000), Some(900), 5.0),
        CoverageComparison::Regressed { delta_pct: -10.0 },
    );
    // A 1% drop is below the configured threshold.
    assert_eq!(
        compare_coverage(Some(1000), Some(990), 5.0),
        CoverageComparison::Stable { delta_pct: -1.0 },
    );
    // Missing evidence is unavailable, never a zero delta.
    assert_eq!(
        compare_coverage(None, Some(900), 5.0),
        CoverageComparison::Unavailable,
    );
    assert_eq!(
        compare_coverage(Some(1000), None, 5.0),
        CoverageComparison::Unavailable,
    );
}
