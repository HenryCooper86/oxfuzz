//! Service-owned Change-Aware Pull-Request Fuzzing.
//!
//! Resolves a source diff (from a validated revision range or supplied text),
//! maps it to the discovered targets it affects, and compares retained base and
//! head run evidence. It starts no campaign, checks out no revision, and never
//! converts missing evidence or observational differences into a causal claim.
//!
//! See `docs/design/change-aware-pr-fuzzing-design.md`.

use hf_core::error::ClassifiedError;
use hf_storage::{RunKind, RunRecord, RunStatus, Store};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;
use uuid::Uuid;

use crate::change_impact::{
    check_comparability, classify_findings, compare_coverage, map_affected_targets,
    parse_unified_diff, AffectedTarget, ChangedFile, ClassifiedFinding, ComparabilityRefusal,
    CoverageComparison, FindingChange, TargetImpact, MAX_DIFF_BYTES,
};
use crate::container::ServiceContainer;

/// Schema version of the change-aware views.
pub const CHANGE_AWARE_SCHEMA_VERSION: u32 = 2;

/// Longest accepted git revision argument.
const MAX_REVISION_LEN: usize = 256;

/// A base and head revision to diff in the project.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionRange {
    pub base: String,
    pub head: String,
}

/// Request to map a change onto the project's discovered targets. Exactly one
/// of `revisions` or `diff` must be supplied.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangeImpactRequest {
    pub project: String,
    #[serde(default)]
    pub revisions: Option<RevisionRange>,
    #[serde(default)]
    pub diff: Option<String>,
}

/// One affected target and the retained run that would baseline it.
#[derive(Debug, Clone, Serialize)]
pub struct ChangeAwarePlanEntry {
    pub target_id: Uuid,
    pub symbol: String,
    pub impact: TargetImpact,
    pub reason_code: String,
    /// Latest comparable retained run for this target, if one exists. The plan
    /// is advisory: it starts nothing.
    pub baseline_run_id: Option<Uuid>,
}

/// Service-owned view of a change and the targets it affects.
#[derive(Debug, Clone, Serialize)]
pub struct ChangeImpactView {
    pub schema_version: u32,
    pub files: Vec<ChangedFile>,
    pub affected: Vec<AffectedTarget>,
    pub plan: Vec<ChangeAwarePlanEntry>,
}

/// Request to compare two retained runs across a source change.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevisionComparisonRequest {
    pub base_run_id: Uuid,
    pub head_run_id: Uuid,
    pub regression_threshold_pct: f64,
}

/// Service-owned comparison of two retained runs.
#[derive(Debug, Clone, Serialize)]
pub struct RevisionComparisonView {
    pub schema_version: u32,
    pub base_run_id: Uuid,
    pub head_run_id: Uuid,
    pub comparable: bool,
    /// The first condition that made the pair incomparable, if any.
    pub refusal: Option<ComparabilityRefusal>,
    /// Empty whenever the pair is incomparable.
    pub findings: Vec<ClassifiedFinding>,
    pub coverage: CoverageComparison,
}

/// Where a completed comparison may be published. Both destinations are
/// existing, separately configured integrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PublishDestination {
    IssueTracker,
    DefectDojo,
}

impl PublishDestination {
    /// Stable identifier recorded in the guardrail decision.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IssueTracker => "issue-tracker",
            Self::DefectDojo => "defectdojo",
        }
    }
}

/// Request to publish a completed comparison outward.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishComparisonRequest {
    pub base_run_id: Uuid,
    pub head_run_id: Uuid,
    pub regression_threshold_pct: f64,
    pub destination: PublishDestination,
}

/// What was published, and where.
#[derive(Debug, Clone, Serialize)]
pub struct PublishedComparison {
    pub destination: String,
    pub observed_only_in_head: usize,
    pub coverage_regressed: bool,
    /// Browser URL of the created record, when the integration returns one.
    pub url: Option<String>,
}

impl ServiceContainer {
    /// Map a source change onto the project's discovered targets and emit an
    /// advisory change-aware campaign plan.
    ///
    /// # Errors
    /// Returns a classified error when persistent storage is unavailable,
    /// neither a diff nor a revision range was supplied, a revision argument is
    /// unsafe, git could not produce the diff, or the diff is not trustworthy.
    pub async fn change_impact(
        &self,
        req: ChangeImpactRequest,
    ) -> Result<ChangeImpactView, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("change comparison requires persistent storage".to_owned())
        })?;
        let diff_text = match (req.diff, req.revisions) {
            (Some(_), Some(_)) => {
                return Err(ClassifiedError::Validation(
                    "a change is either a unified diff or a revision range, not both".to_owned(),
                ))
            }
            (Some(diff), None) => diff,
            (None, Some(range)) => git_diff(&req.project, &range).await?,
            (None, None) => {
                return Err(ClassifiedError::Validation(
                    "a change requires either a unified diff or a revision range".to_owned(),
                ))
            }
        };
        let parsed = parse_unified_diff(&diff_text).map_err(|rejection| {
            ClassifiedError::Validation(format!(
                "the supplied diff was not trustworthy: {}",
                serde_json::to_value(rejection)
                    .ok()
                    .and_then(|value| value.as_str().map(str::to_owned))
                    .unwrap_or_else(|| "rejected".to_owned())
            ))
        })?;

        let targets = store
            .list_targets(&req.project)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        let affected = map_affected_targets(&parsed, &targets);

        let runs = store
            .list_runs(Some(&req.project))
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        let mut plan = Vec::new();
        for entry in &affected {
            // Unknown targets are not planned: there is no evidence that the
            // change reaches them, and inventing work would misrepresent that.
            if entry.impact == TargetImpact::Unknown {
                continue;
            }
            plan.push(ChangeAwarePlanEntry {
                target_id: entry.target_id,
                symbol: entry.symbol.clone(),
                impact: entry.impact,
                reason_code: entry.reason_code.clone(),
                baseline_run_id: self
                    .latest_baseline_run(store, &runs, entry.target_id)
                    .await?,
            });
        }

        Ok(ChangeImpactView {
            schema_version: CHANGE_AWARE_SCHEMA_VERSION,
            files: parsed.files,
            affected,
            plan,
        })
    }

    /// Compare two retained runs across a source change.
    ///
    /// An incomparable pair is a result, not an error: the view names the first
    /// failed condition and carries no findings or coverage verdict.
    ///
    /// # Errors
    /// Returns a classified error when the regression threshold is negative
    /// or not finite, persistent storage is unavailable, or either run is
    /// missing.
    pub async fn compare_revisions(
        &self,
        req: RevisionComparisonRequest,
    ) -> Result<RevisionComparisonView, ClassifiedError> {
        if !req.regression_threshold_pct.is_finite() || req.regression_threshold_pct < 0.0 {
            return Err(ClassifiedError::Validation(
                "the regression threshold must be a percentage of zero or more".to_owned(),
            ));
        }
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("change comparison requires persistent storage".to_owned())
        })?;
        let base = self.load_run(store, req.base_run_id).await?;
        let head = self.load_run(store, req.head_run_id).await?;
        let base_input = self.comparison_input(store, &base).await?;
        let head_input = self.comparison_input(store, &head).await?;

        if let Err(refusal) = check_comparability(&base_input, &head_input) {
            return Ok(RevisionComparisonView {
                schema_version: CHANGE_AWARE_SCHEMA_VERSION,
                base_run_id: req.base_run_id,
                head_run_id: req.head_run_id,
                comparable: false,
                refusal: Some(refusal),
                findings: Vec::new(),
                coverage: CoverageComparison::Unavailable,
            });
        }

        let signatures = |crashes: Vec<hf_core::crash::Crash>| {
            // The rule SARIF and `DefectDojo` apply: a fault of the generated
            // harness or a held crash is not a finding of the project.
            let mut list: Vec<String> = crashes
                .into_iter()
                .filter(crate::advisory::is_reportable)
                .map(|crash| crash.stack_signature)
                .collect();
            list.sort();
            list.dedup();
            list
        };
        let base_signatures = signatures(
            store
                .list_crashes_by_run(req.base_run_id)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?,
        );
        let head_signatures = signatures(
            store
                .list_crashes_by_run(req.head_run_id)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?,
        );

        Ok(RevisionComparisonView {
            schema_version: CHANGE_AWARE_SCHEMA_VERSION,
            base_run_id: req.base_run_id,
            head_run_id: req.head_run_id,
            comparable: true,
            refusal: None,
            findings: classify_findings(&base_signatures, &head_signatures),
            coverage: compare_coverage(
                base_input.edges,
                head_input.edges,
                req.regression_threshold_pct,
            ),
        })
    }

    /// Publish a completed comparison through an existing integration.
    ///
    /// The comparison must be comparable and must actually report something.
    /// Publication is outward-facing, so it is refused unless a guardrail
    /// authorizes it; the comparison itself never publishes.
    ///
    /// # Errors
    /// Returns a classified error when the pair is incomparable, there is
    /// nothing to report, the guardrail denies the action, or the destination
    /// integration is unconfigured or rejects the request.
    pub async fn publish_change_comparison(
        &self,
        req: PublishComparisonRequest,
    ) -> Result<PublishedComparison, ClassifiedError> {
        let comparison = self
            .compare_revisions(RevisionComparisonRequest {
                base_run_id: req.base_run_id,
                head_run_id: req.head_run_id,
                regression_threshold_pct: req.regression_threshold_pct,
            })
            .await?;
        if !comparison.comparable {
            return Err(ClassifiedError::Validation(format!(
                "the base and head runs are incomparable ({}), so there is no verdict to publish",
                refusal_code(comparison.refusal)
            )));
        }
        let observed_only_in_head: Vec<&ClassifiedFinding> = comparison
            .findings
            .iter()
            .filter(|entry| entry.change == FindingChange::ObservedOnlyInHead)
            .collect();
        let regressed = matches!(comparison.coverage, CoverageComparison::Regressed { .. });
        if observed_only_in_head.is_empty() && !regressed {
            return Err(ClassifiedError::Validation(
                "the comparison reports no head-only observation and no measured coverage drop, so there is nothing to publish".to_owned(),
            ));
        }

        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("change comparison requires persistent storage".to_owned())
        })?;
        let head = self.load_run(store, req.head_run_id).await?;
        self.authorize_recorded(
            hf_guardrails::Action::PublishChangeComparison {
                destination: req.destination.as_str().to_owned(),
            },
            "publish_change_comparison",
            Some(std::path::Path::new(&head.project_root)),
        )
        .await
        .map_err(|error| ClassifiedError::Validation(error.to_string()))?;

        let signatures: Vec<&str> = observed_only_in_head
            .iter()
            .map(|entry| entry.stack_signature.as_str())
            .collect();
        let url = match req.destination {
            PublishDestination::IssueTracker => {
                self.publish_to_issue_tracker(store, &comparison, &signatures)
                    .await?
            }
            PublishDestination::DefectDojo => {
                self.publish_to_defectdojo(store, &comparison, &signatures)
                    .await?
            }
        };
        Ok(PublishedComparison {
            destination: req.destination.as_str().to_owned(),
            observed_only_in_head: observed_only_in_head.len(),
            coverage_regressed: regressed,
            url,
        })
    }

    /// File the comparison as one issue, reusing the established dedup marker so
    /// a re-published comparison does not open a duplicate.
    async fn publish_to_issue_tracker(
        &self,
        store: &Store,
        comparison: &RevisionComparisonView,
        signatures: &[&str],
    ) -> Result<Option<String>, ClassifiedError> {
        let cfg = crate::issue_tracker::load_config()?;
        let token = crate::issue_tracker::resolve_token(&cfg)?;
        let client = crate::issue_tracker::IssueTrackerClient::from_config(&cfg, &token)?;
        // Dedup on the first head-only signature, matching how a single crash
        // is deduped when filed on its own. The durable claim keyed by that
        // marker closes the search->create race (VULN-001b).
        let first = signatures.first().ok_or_else(|| {
            ClassifiedError::Validation(
                "publishing a comparison requires at least one head-only observation".to_owned(),
            )
        })?;
        let dedup_key = format!("comparison:{first}");
        let title = format!(
            "oxfuzz: {} finding observation(s) retained only in the head run",
            signatures.len()
        );
        let body = comparison_issue_body(comparison, signatures);
        let created = crate::workbench::file_issue_exactly_once(
            store,
            &dedup_key,
            || async { client.find_existing_issue(first).await },
            || async { client.create_issue(&title, &body, &cfg.labels).await },
        )
        .await?;
        Ok(Some(created.url))
    }

    /// Import only the head-only observations, so a comparison never re-reports
    /// crashes the base revision already had.
    async fn publish_to_defectdojo(
        &self,
        store: &Store,
        comparison: &RevisionComparisonView,
        signatures: &[&str],
    ) -> Result<Option<String>, ClassifiedError> {
        let cfg = crate::defectdojo::load_config()?;
        let token = crate::defectdojo::resolve_token(&cfg)?;
        let crashes: Vec<hf_core::crash::Crash> = store
            .list_crashes_by_run(comparison.head_run_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .into_iter()
            .filter(|crash| signatures.contains(&crash.stack_signature.as_str()))
            .collect();
        if crashes.is_empty() {
            return Err(ClassifiedError::Validation(
                "no retained crash matches the head-only observations".to_owned(),
            ));
        }
        crate::defectdojo::findings_held(&crashes)?;
        let findings = change_comparison_defectdojo_document(comparison, &crashes);
        let client = crate::defectdojo::DefectDojoClient::from_config(&cfg, &token)?;
        let import = crate::defectdojo::ImportTarget {
            product_name: cfg
                .product_name
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| "oxfuzz".to_owned()),
            product_type_name: cfg.resolved_product_type(),
            engagement_name: cfg
                .engagement_name
                .clone()
                .filter(|value| !value.trim().is_empty())
                .unwrap_or_else(|| "Fuzzing".to_owned()),
            test_title: Some(format!(
                "oxfuzz: findings observed only in head run {} compared with base {}",
                comparison.head_run_id, comparison.base_run_id
            )),
            reimport: cfg.reimport,
            auto_create: cfg.auto_create,
            // This upload carries only the head-only observations, never the
            // target's complete set, so it must not close anything.
            close_old_findings: false,
        };
        client.import(&import, &findings).await?;
        Ok(None)
    }

    async fn load_run(&self, store: &Store, run_id: Uuid) -> Result<RunRecord, ClassifiedError> {
        store
            .get_run(run_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .ok_or_else(|| ClassifiedError::Validation(format!("run {run_id} was not found")))
    }

    /// Reduce a retained run to the facts a comparison may rest on.
    async fn comparison_input(
        &self,
        store: &Store,
        run: &RunRecord,
    ) -> Result<crate::change_impact::RunComparisonInput, ClassifiedError> {
        Ok(crate::change_impact::RunComparisonInput {
            target_id: self.comparison_target(store, run).await?,
            engine: run.engine.as_str().to_owned(),
            terminal: run.status == RunStatus::Done && run.kind == RunKind::Campaign,
            source_rev: run.source_rev.clone(),
            corpus_rev: run.corpus_rev.clone(),
            sandbox_rev: run.sandbox_rev.clone(),
            harness_source_rev: run.harness_rev.clone(),
            sanitizer: run.config.as_ref().map(|config| config.sanitizer),
            duration: run.config.as_ref().and_then(|config| config.duration),
            max_mem_mb: run.config.as_ref().map(|config| config.max_mem_mb),
            max_cpus: run.config.as_ref().map(|config| config.max_cpus),
            engine_env: run.config.as_ref().map(|config| config.env.clone()),
            engine_args: run.config.as_ref().map(|config| config.extra_args.clone()),
            random_seed: run.config.as_ref().and_then(|config| config.seed),
            edges: run.edges,
        })
    }

    /// Resolve the retained harness target without hiding storage failures or a
    /// deleted harness record.
    async fn comparison_target(
        &self,
        store: &Store,
        run: &RunRecord,
    ) -> Result<Option<Uuid>, ClassifiedError> {
        let Some(config) = run.config.as_ref() else {
            return Ok(None);
        };
        store
            .get_harness(config.harness_id)
            .await
            .map(|harness| harness.map(|value| value.target_id))
            .map_err(|error| ClassifiedError::Storage(error.to_string()))
    }

    /// Latest terminal campaign run for this target, as an advisory baseline.
    ///
    /// A storage failure is an error rather than "no baseline", which would
    /// read as a target that was never fuzzed.
    async fn latest_baseline_run(
        &self,
        store: &Store,
        runs: &[RunRecord],
        target_id: Uuid,
    ) -> Result<Option<Uuid>, ClassifiedError> {
        let mut best: Option<&RunRecord> = None;
        for run in runs {
            if run.status != RunStatus::Done || run.kind != RunKind::Campaign {
                continue;
            }
            if self.comparison_target(store, run).await? != Some(target_id) {
                continue;
            }
            if best.is_none_or(|current| run.started_at > current.started_at) {
                best = Some(run);
            }
        }
        Ok(best.map(|run| run.id))
    }
}

/// Produce a diff for a validated revision range through the read-only git
/// path. Revisions are validated before they reach the command line, and the
/// command is never composed through a shell.
async fn git_diff(project: &str, range: &RevisionRange) -> Result<String, ClassifiedError> {
    validate_revision(&range.base)?;
    validate_revision(&range.head)?;
    let timeout = crate::config::resolve_git_diff_timeout().map_err(ClassifiedError::Validation)?;
    let mut command = hf_runtime::scrubbed_tokio_command("git");
    command.args([
        "-C",
        project,
        "diff",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        &format!("{}...{}", range.base, range.head),
        "--",
    ]);
    capture_git_diff(&mut command, timeout).await
}

async fn capture_git_diff(
    command: &mut tokio::process::Command,
    timeout: std::time::Duration,
) -> Result<String, ClassifiedError> {
    use std::process::Stdio;

    let process_error =
        |error| ClassifiedError::Validation(format!("could not run git diff: {error}"));
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(process_error)?;
    let result = tokio::time::timeout(timeout, async {
        let stdout = child.stdout.take().ok_or_else(|| {
            ClassifiedError::Internal("git diff stdout pipe is unavailable".to_owned())
        })?;
        let mut bytes = Vec::new();
        stdout
            .take(MAX_DIFF_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(process_error)?;
        if bytes.len() > MAX_DIFF_BYTES {
            return Err(ClassifiedError::Validation(
                "the revision range produced a diff above the reviewable size limit".to_owned(),
            ));
        }
        let status = child.wait().await.map_err(process_error)?;
        if !status.success() {
            return Err(ClassifiedError::Validation(
                "git could not diff the requested revision range".to_owned(),
            ));
        }
        Ok(bytes)
    })
    .await
    .unwrap_or_else(|_| Err(ClassifiedError::Validation("git diff timed out".to_owned())));
    if result.is_err() {
        child.kill().await.map_err(|error| {
            ClassifiedError::Internal(format!("failed to terminate git diff: {error}"))
        })?;
    }
    String::from_utf8(result?).map_err(|_| {
        ClassifiedError::Validation("git produced a diff that is not valid UTF-8".to_owned())
    })
}

/// Accept only conservative revision names. Anything that could be read as an
/// option, a range, or a second argument is refused before reaching git.
fn validate_revision(revision: &str) -> Result<(), ClassifiedError> {
    let refuse = |reason: &str| {
        Err(ClassifiedError::Validation(format!(
            "unsafe git revision argument: {reason}"
        )))
    };
    if revision.is_empty() || revision.len() > MAX_REVISION_LEN {
        return refuse("a revision must be non-empty and bounded");
    }
    if revision.starts_with('-') {
        return refuse("a revision must not start with a dash");
    }
    if revision.contains("..") {
        return refuse("a revision must name one commit, not a range");
    }
    if !revision
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | '-'))
    {
        return refuse("a revision may contain only letters, digits, '.', '_', '/', and '-'");
    }
    Ok(())
}

/// Stable code for a refusal, for operator-facing messages.
fn refusal_code(refusal: Option<ComparabilityRefusal>) -> String {
    refusal
        .and_then(|value| serde_json::to_value(value).ok())
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned())
}

/// Render the comparison as an issue body that a reader can reconstruct.
fn comparison_issue_body(comparison: &RevisionComparisonView, signatures: &[&str]) -> String {
    use std::fmt::Write as _;
    let mut body = String::new();
    let _ = writeln!(
        body,
        "oxfuzz compared two retained fuzzing runs across a source change.\n"
    );
    let _ = writeln!(body, "- base run: `{}`", comparison.base_run_id);
    let _ = writeln!(body, "- head run: `{}`", comparison.head_run_id);
    let _ = writeln!(
        body,
        "- coverage: {}",
        coverage_publication_text(comparison.coverage)
    );
    let _ = writeln!(body, "\n## Findings observed only in the head run\n");
    for signature in signatures {
        // String formatting cannot fail for this owned buffer.
        let _ = writeln!(body, "- `{signature}`");
        // Match the marker used by tracker reconciliation after a lost response.
        // String formatting cannot fail for this owned buffer.
        let _ = writeln!(
            body,
            "<!-- {} -->",
            crate::issue_tracker::dedup_marker(signature)
        );
    }
    let _ = writeln!(
        body,
        "\nFindings are identified by retained stack signature. These are retained\nobservations, not evidence that the source change introduced them. Findings\nobserved in the base run are excluded. The coverage delta is descriptive under\nmatched settings and does not identify a lost source path."
    );
    body
}

/// Render head-only crash observations as a `DefectDojo` Generic Findings
/// Import document with the retained comparison evidence attached.
#[must_use]
pub fn change_comparison_defectdojo_document(
    comparison: &RevisionComparisonView,
    crashes: &[hf_core::crash::Crash],
) -> serde_json::Value {
    use std::fmt::Write as _;

    let mut document = crate::defectdojo::crashes_to_generic(crashes);
    let coverage = coverage_publication_text(comparison.coverage);
    if let Some(findings) = document["findings"].as_array_mut() {
        for finding in findings {
            if let Some(title) = finding["title"].as_str() {
                finding["title"] = serde_json::json!(format!("{title} — observed only in head"));
            }
            let mut description = finding["description"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            // Formatting into a String is infallible, so no error can reach
            // this call.
            let _ = write!(
                description,
                "\n\n## Change comparison observation\n\
                 This finding was observed only in the retained head run. This does not establish that the source change introduced it.\n\
                 - base run: `{}`\n\
                 - head run: `{}`\n\
                 - coverage: {coverage}\n\
                 The coverage measurement is descriptive under matched settings and does not identify a lost source path.",
                comparison.base_run_id,
                comparison.head_run_id
            );
            finding["description"] = serde_json::json!(description);
        }
    }
    document
}

fn coverage_publication_text(coverage: CoverageComparison) -> String {
    match coverage {
        CoverageComparison::Regressed { delta_pct } => {
            format!("measured coverage drop of {:.2}%", delta_pct.abs())
        }
        CoverageComparison::Stable { delta_pct } => {
            format!("measured coverage change of {delta_pct:+.2}%")
        }
        CoverageComparison::Unavailable => "measured coverage unavailable".to_owned(),
    }
}

#[cfg(test)]
mod issue_recovery_tests {
    use super::*;

    #[tokio::test]
    async fn comparison_lost_create_response_is_reconciled_from_its_body() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::connect(directory.path().join("comparison.db"))
            .await
            .unwrap();
        let comparison = RevisionComparisonView {
            schema_version: CHANGE_AWARE_SCHEMA_VERSION,
            base_run_id: Uuid::new_v4(),
            head_run_id: Uuid::new_v4(),
            comparable: true,
            refusal: None,
            findings: Vec::new(),
            coverage: CoverageComparison::Unavailable,
        };
        let signature = "retained-signature";
        let key = format!("comparison:{signature}");
        let body = comparison_issue_body(&comparison, &[signature]);
        let existing = crate::issue_tracker::CreatedIssue {
            url: "https://tracker/issues/1".to_owned(),
            number: Some(1),
        };
        let first = crate::workbench::file_issue_exactly_once(
            &store,
            &key,
            || async { Ok(None) },
            || async {
                Err(crate::issue_tracker::CreateIssueError::MaybeCreated(
                    ClassifiedError::Provider(
                        "response lost after accepting issue body".to_owned(),
                    ),
                ))
            },
        )
        .await;
        assert!(first.is_err());
        sqlx::query("UPDATE filed_issues SET created_at = ? WHERE dedup_key = ?")
            .bind((chrono::Utc::now() - chrono::Duration::minutes(11)).to_rfc3339())
            .bind(&key)
            .execute(store.pool())
            .await
            .unwrap();
        let recovered = crate::workbench::file_issue_exactly_once(
            &store,
            &key,
            || async {
                Ok(body
                    .contains(&crate::issue_tracker::dedup_marker(signature))
                    .then(|| existing.clone()))
            },
            || async { panic!("a remotely accepted comparison must not be created again") },
        )
        .await
        .unwrap();
        assert_eq!(recovered.url, existing.url);
    }
}

#[cfg(all(test, unix))]
mod git_capture_tests {
    use super::*;
    use std::process::Stdio;
    use std::time::Duration;

    fn fixture_command(script: &str) -> tokio::process::Command {
        let mut command = hf_runtime::scrubbed_tokio_command("sh");
        command.args(["-c", script, "git-capture-fixture"]);
        command
    }

    async fn wait_for_pid(path: &std::path::Path) -> String {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(pid) = tokio::fs::read_to_string(path).await {
                    if !pid.trim().is_empty() {
                        return pid.trim().to_owned();
                    }
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("fixture process must start")
    }

    async fn assert_process_exited(pid: &str) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let status = hf_runtime::scrubbed_tokio_command("kill")
                    .args(["-0", pid])
                    .stderr(Stdio::null())
                    .status()
                    .await
                    .unwrap();
                if !status.success() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("fixture process must be terminated and reaped");
    }

    #[tokio::test]
    async fn git_capture_preserves_stdout_and_rejects_failed_or_non_utf8_output() {
        assert_eq!(
            capture_git_diff(
                &mut fixture_command("printf diff; printf diagnostic >&2"),
                Duration::from_secs(5)
            )
            .await
            .unwrap(),
            "diff"
        );
        for script in ["printf diff; exit 7", "printf '\\377'"] {
            assert!(
                capture_git_diff(&mut fixture_command(script), Duration::from_secs(5))
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn git_capture_rejects_oversized_output_without_waiting_for_eof() {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        std::fs::write(&output, vec![b'x'; MAX_DIFF_BYTES + 1]).unwrap();
        let pid_file = directory.path().join("pid");
        let mut command = fixture_command("printf '%s' $$ > \"$2\"; cat \"$1\"; exec sleep 30");
        command.arg(output).arg(&pid_file);
        let error = capture_git_diff(&mut command, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("size limit"), "{error}");
        assert_process_exited(&wait_for_pid(&pid_file).await).await;
    }

    #[tokio::test]
    async fn git_capture_deadline_covers_wait_after_stdout_closes() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("pid");
        let mut command = fixture_command("printf '%s' $$ > \"$1\"; exec 1>&-; exec sleep 30");
        command.arg(&pid_file);
        let error = capture_git_diff(&mut command, Duration::from_millis(250))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("timed out"), "{error}");
        assert_process_exited(&wait_for_pid(&pid_file).await).await;
    }

    #[tokio::test]
    async fn git_capture_yields_and_cancellation_terminates_child() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("pid");
        let mut command = fixture_command("printf '%s' $$ > \"$1\"; exec sleep 30");
        command.arg(&pid_file);
        let task =
            tokio::spawn(
                async move { capture_git_diff(&mut command, Duration::from_secs(30)).await },
            );
        // This current-thread runtime cannot observe the PID if capture blocks it.
        let pid = wait_for_pid(&pid_file).await;
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_process_exited(&pid).await;
    }
}
