//! Internal-team workbench summaries and export intents.
//!
//! This module is read-only over fuzz artifacts: it aggregates persisted
//! targets, harnesses, runs, crashes, and corpus metadata into dashboard-ready
//! DTOs, and files findings through the configured issue tracker.

use chrono::{DateTime, Utc};
use hf_core::crash::Crash;
use hf_core::error::ClassifiedError;
use hf_core::harness::{Harness, HarnessStatus, SmokeRunSummary};
use hf_core::target::TargetCandidate;
use hf_storage::{
    FiledIssueClaim, FiledIssueComplete, RemediationOperationRecord, RunRecord, RunStatus, Store,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::future::Future;
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex, Weak};
use uuid::Uuid;

#[cfg(feature = "patch-to-proof")]
use crate::finding_proof::enrich_fix_verification;
use crate::finding_proof::{finding_proof_card, FindingProofCard};

/// Aggregate counts for the internal dashboard.
#[derive(Debug, Clone, Default, Serialize)]
pub struct WorkbenchTotals {
    pub projects: usize,
    pub targets: usize,
    pub harnesses: usize,
    pub harnesses_needing_review: usize,
    pub runs: usize,
    pub active_runs: usize,
    pub crashes: usize,
    /// Crashes that have not yet been triaged (no drafted bug report). Readiness
    /// and next-actions key on this, not `crashes`, so a fully-triaged project
    /// stops reporting "triage required" -- matching the Fuzzing Workflow.
    pub crashes_needing_triage: usize,
    /// Crash artifacts recorded by runs none of whose crashes are findings
    /// yet. They become findings through a Triage scan, so until then
    /// `crashes` does not count them.
    pub crashes_unscanned: usize,
    pub corpus_entries: usize,
}

/// A structured readiness / next-action note: a stable `code` (for localizing
/// in presentation layers) plus an optional `count`. The English prose in
/// `WorkbenchReadiness.blockers` and `WorkbenchDashboard.next_actions` stays
/// authoritative for non-localized consumers (CLI, REST); the notes let the GUI
/// translate the same message without string-matching English.
#[derive(Debug, Clone, Serialize)]
pub struct ReadinessNote {
    pub code: String,
    pub count: usize,
}

/// Service-owned readiness summary for the current workbench scope.
#[derive(Debug, Clone, Serialize)]
pub struct WorkbenchReadiness {
    pub state: String,
    pub score: u8,
    pub headline: String,
    pub detail: String,
    pub blockers: Vec<String>,
    /// Localizable form of `blockers`, parallel to it (same order and length):
    /// each entry pairs a stable `code` with an optional `count`.
    pub blocker_items: Vec<ReadinessNote>,
}

/// One recent fuzz run row for the dashboard.
#[derive(Debug, Clone, Serialize)]
pub struct WorkbenchRun {
    pub id: String,
    pub project_root: String,
    pub engine: String,
    pub status: String,
    pub started_at: String,
    pub ended_at: Option<String>,
    pub crash_count: usize,
}

/// One high-priority fuzzing target row.
#[derive(Debug, Clone, Serialize)]
pub struct WorkbenchTarget {
    pub id: String,
    pub project_root: String,
    pub symbol: String,
    pub language: String,
    pub fit_score: f64,
    pub rationale: String,
}

/// A generated harness awaiting review or promotion.
#[derive(Debug, Clone, Serialize)]
pub struct HarnessReviewItem {
    pub harness_id: String,
    pub target_id: String,
    pub project_root: String,
    pub target_symbol: String,
    /// Complete file-qualified identity when the retained target exists.
    pub target_selector: Option<String>,
    pub engine: String,
    pub language: String,
    pub status: String,
    pub build_output: String,
    /// Retained qualification run, absent for legacy or unqualified revisions.
    pub smoke_run_id: Option<Uuid>,
    pub smoke_passed: bool,
    /// Crashes the retained smoke run found (0 when there is none). A
    /// crash-bearing revision can only be approved with known findings, so
    /// the approval surface needs this even when the smoke ran elsewhere.
    pub smoke_crashes: u32,
    pub smoke_execs_per_sec: f64,
    pub needs_review: bool,
    pub next_action: String,
    pub source_preview: String,
    /// The complete source, for the one revision a person is asked to approve;
    /// absent in lists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// The project's own harness file that `source` starts, when it does;
    /// absent in lists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project_harness: Option<hf_prompt::ProjectHarness>,
    /// The independent LLM review bound to this exact source and binary,
    /// when one is persisted. `None` states its absence; the approval
    /// surface must show that, not imply approval.
    pub ai_review: Option<HarnessAiReviewSummary>,
    /// SHA-256 of the reviewed harness source (the review record's binding,
    /// falling back to the smoke evidence's).
    pub source_sha256: Option<String>,
    /// SHA-256 of the reviewed harness binary, same binding rule.
    pub binary_sha256: Option<String>,
    /// Lexical lint findings for this exact source, recomputed by the same
    /// rules the pre-compile gate applied -- deterministic, free, and shown
    /// so the approver sees what the gate saw.
    pub lint: Vec<hf_harness::LintFinding>,
}

/// The verdict half of a persisted harness pre-execution review, parsed from
/// the durable `review_json` for display beside the approve action.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct HarnessAiReviewSummary {
    pub exercises_target: bool,
    pub safe_to_execute: bool,
    #[serde(default)]
    pub reasons: Vec<String>,
    /// When the accepted review was persisted (RFC 3339). Not part of the
    /// stored verdict JSON -- joined from the record's column.
    #[serde(default)]
    pub reviewed_at: String,
    /// The opt-in surface when the operator bypassed the independent LLM
    /// review for this exact revision (`--no-llm-review` or the deployment
    /// config); `None` when a model reviewed it. The approval surface must
    /// show the bypass, never collapse it into "reviewed".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_source: Option<crate::harness_review::HarnessReviewBypassSource>,
}

/// One crash that may need a human-created issue.
#[derive(Debug, Clone, Serialize)]
pub struct CrashReviewItem {
    pub crash_id: String,
    pub run_id: String,
    pub target_id: String,
    pub target_symbol: String,
    pub kind: String,
    pub summary: String,
    pub severity: String,
    pub minimized: bool,
    pub has_bug_report: bool,
    pub proof: FindingProofCard,
    /// What this crash needs next and what may be claimed about it, derived
    /// from `proof`. The list this item belongs to is ordered by the same
    /// derivation, so the first entry is the one to open first.
    #[cfg(feature = "triage-disposition")]
    pub disposition: crate::triage_disposition::TriageDisposition,
}

/// Dashboard data for the active project or whole database.
#[derive(Debug, Clone, Serialize)]
pub struct WorkbenchDashboard {
    pub active_project: Option<String>,
    pub active_target: Option<String>,
    pub totals: WorkbenchTotals,
    pub recent_runs: Vec<WorkbenchRun>,
    pub top_targets: Vec<WorkbenchTarget>,
    pub harness_reviews: Vec<HarnessReviewItem>,
    pub crash_reviews: Vec<CrashReviewItem>,
    pub readiness: WorkbenchReadiness,
    pub next_actions: Vec<String>,
    /// Localizable form of `next_actions`, parallel to it (same order and
    /// length): each entry pairs a stable `code` with an optional `count`.
    pub next_action_items: Vec<ReadinessNote>,
}

/// A human-reviewable issue draft for one crash, targeting the configured
/// GitHub/GitLab repository of the fuzzed software.
#[derive(Debug, Clone, Serialize)]
pub struct IssueExport {
    pub crash_id: String,
    pub title: String,
    pub description: String,
    pub labels: Vec<String>,
    /// `github` | `gitlab` -- which forge the URLs and API target.
    pub provider: String,
    /// Web URL of the target repository, when resolvable.
    pub project_web_url: Option<String>,
    /// Prefilled "new issue" URL for opening in a browser, when resolvable.
    pub issue_url: Option<String>,
    /// True when the issue can be filed directly via the API (configured repo
    /// plus a token). Otherwise only the prefilled browser page is available.
    pub can_file: bool,
}

/// Build dashboard data from persisted store state.
pub async fn dashboard<S: std::hash::BuildHasher>(
    store: Option<&Store>,
    active_project: Option<&Path>,
    active_target: Option<&str>,
    effective_score_by_target: HashMap<Uuid, f64, S>,
) -> Result<WorkbenchDashboard, ClassifiedError> {
    let project_filter = active_project.map(path_key);
    let project_filter_ref = project_filter.as_deref();

    let Some(store) = store else {
        return Ok(empty_dashboard(
            project_filter,
            active_target,
            "Initialize persistence to start tracking team fuzzing work.",
            "init_persistence",
        ));
    };

    // With a store but no project selected, the workbench has no scope: return
    // an empty, project-prompt dashboard rather than a whole-database aggregate.
    // Showing global counts here is what made the header read "No active project
    // selected" while tabs still listed unrelated targets/harnesses/crashes. The
    // intentional cross-project view lives in the Artifacts screen.
    if project_filter_ref.is_none() {
        return Ok(empty_dashboard(
            None,
            active_target,
            "Select a project to view its fuzzing workbench.",
            "select_project",
        ));
    }

    let targets = store
        .list_all_targets()
        .await
        .map_err(ClassifiedError::from)?;
    let runs = store
        .list_runs(project_filter_ref)
        .await
        .map_err(ClassifiedError::from)?;
    let harnesses = store
        .list_all_harnesses()
        .await
        .map_err(ClassifiedError::from)?;
    let harness_to_target: HashMap<Uuid, Uuid> =
        harnesses.iter().map(|h| (h.id, h.target_id)).collect();
    let crashes = store
        .list_all_crashes()
        .await
        .map_err(ClassifiedError::from)?;

    let project_scoped_targets: Vec<TargetCandidate> = targets
        .iter()
        .filter(|t| project_matches(t.project_root.as_path(), project_filter_ref))
        .cloned()
        .collect();
    let target_ids_for_project: HashSet<Uuid> =
        project_scoped_targets.iter().map(|t| t.id).collect();

    let mut filtered_targets: Vec<TargetCandidate> = targets
        .iter()
        .filter(|t| {
            project_matches(t.project_root.as_path(), project_filter_ref)
                && active_target.is_none_or(|selector| {
                    t.symbol == selector
                        || crate::container::qualified_target_selector(t) == selector
                })
        })
        .cloned()
        .collect();
    filtered_targets.sort_by(|left, right| {
        let left_effective = effective_score_by_target
            .get(&left.id)
            .copied()
            .unwrap_or(left.fit_score);
        let right_effective = effective_score_by_target
            .get(&right.id)
            .copied()
            .unwrap_or(right.fit_score);
        right_effective
            .total_cmp(&left_effective)
            .then_with(|| right.fit_score.total_cmp(&left.fit_score))
            .then_with(|| left.relative_file().cmp(&right.relative_file()))
            .then_with(|| left.symbol.cmp(&right.symbol))
            .then_with(|| left.id.cmp(&right.id))
    });
    let target_ids_for_active_target: HashSet<Uuid> =
        filtered_targets.iter().map(|t| t.id).collect();

    let filtered_runs: Vec<RunRecord> = runs
        .into_iter()
        .filter(|r| {
            active_target.is_none_or(|_| {
                r.config
                    .as_ref()
                    .and_then(|config| harness_to_target.get(&config.harness_id))
                    .is_some_and(|target_id| target_ids_for_active_target.contains(target_id))
            })
        })
        .collect();

    let filtered_harnesses: Vec<Harness> = harnesses
        .into_iter()
        .filter(|h| target_ids_for_project.contains(&h.target_id))
        .filter(|h| {
            active_target.is_none_or(|_| target_ids_for_active_target.contains(&h.target_id))
        })
        .collect();

    let filtered_crashes: Vec<Crash> = crashes
        .into_iter()
        .filter(|c| target_ids_for_project.contains(&c.target_id))
        .filter(|c| {
            active_target.is_none_or(|_| target_ids_for_active_target.contains(&c.target_id))
        })
        .collect();

    let target_by_id: HashMap<Uuid, TargetCandidate> =
        targets.iter().map(|t| (t.id, t.clone())).collect();
    // Pre-fetch the persisted AI review per harness so the review items can
    // join it synchronously. A read failure leaves that item without review
    // evidence -- stated, not hidden -- rather than dropping the harness from
    // its own approval queue.
    let mut review_by_harness: HashMap<Uuid, hf_storage::HarnessAiReviewRecord> = HashMap::new();
    for harness in &filtered_harnesses {
        if let Ok(Some(record)) = store.harness_ai_review(harness.id).await {
            review_by_harness.insert(harness.id, record);
        }
    }
    let crash_count_by_run = crash_count_by_run(&filtered_crashes);
    // A project is always selected past the early return above, so the count is
    // 0 or 1 depending on whether this project has any persisted work.
    let project_count =
        usize::from(!project_scoped_targets.is_empty() || !filtered_runs.is_empty());

    let harness_reviews =
        harness_review_items(filtered_harnesses, &target_by_id, &review_by_harness);
    // Patch-to-Proof: pre-fetch the latest terminal remediation per finding so the
    // proof card's fix-verification claim can reflect sandbox evidence. No-op
    // (empty map) when the feature is off; the base card stays `not_verified`.
    let remediation_by_crash: HashMap<Uuid, RemediationOperationRecord> = {
        #[cfg(feature = "patch-to-proof")]
        {
            let mut map = HashMap::new();
            for crash in &filtered_crashes {
                if let Ok(Some(record)) = store.latest_remediation_for_finding(crash.id).await {
                    map.insert(crash.id, record);
                }
            }
            map
        }
        #[cfg(not(feature = "patch-to-proof"))]
        {
            HashMap::new()
        }
    };
    // One finding per bug of a target: each run that hits a bug persists its
    // own finding, so without this the Dashboard listed one overflow once
    // per run. The newest run's report represents the bug.
    let run_started: HashMap<Uuid, chrono::DateTime<chrono::Utc>> = filtered_runs
        .iter()
        .map(|run| (run.id, run.started_at))
        .collect();
    let mut newest_first = filtered_crashes;
    newest_first.sort_by_key(|crash| std::cmp::Reverse(run_started.get(&crash.run_id).copied()));
    let crash_reviews = crash_review_items(
        one_finding_per_bug(newest_first),
        &target_by_id,
        &remediation_by_crash,
        &engine_by_run(&filtered_runs),
    );
    // A project is always selected past the early return above, so scope the
    // corpus count to this project's targets rather than loading every row.
    let mut corpus_entry_count = 0;
    for target in &filtered_targets {
        corpus_entry_count += store
            .list_corpus_entries(target.id)
            .await
            .map_err(ClassifiedError::from)?
            .len();
    }
    let active_runs = filtered_runs
        .iter()
        .filter(|r| matches!(r.status, RunStatus::Pending | RunStatus::Running))
        .count();
    let crashes_unscanned =
        scannable_unscanned_crashes(&filtered_runs, &harness_to_target, &crash_count_by_run);

    let totals = WorkbenchTotals {
        projects: project_count,
        targets: filtered_targets.len(),
        harnesses: harness_reviews.len(),
        harnesses_needing_review: harness_reviews.iter().filter(|h| h.needs_review).count(),
        runs: filtered_runs.len(),
        active_runs,
        crashes: crash_reviews.len(),
        crashes_needing_triage: crash_reviews.iter().filter(|c| !c.has_bug_report).count(),
        crashes_unscanned,
        corpus_entries: corpus_entry_count,
    };
    let readiness = readiness_summary(&totals, true);

    let recent_runs = filtered_runs
        .into_iter()
        .take(8)
        .map(|r| run_view(r, &crash_count_by_run))
        .collect();
    let top_targets = filtered_targets
        .into_iter()
        .take(8)
        .map(target_view)
        .collect();
    let next_actions = next_actions(&totals);
    let next_action_items = next_action_notes(&totals);

    Ok(WorkbenchDashboard {
        active_project: project_filter,
        active_target: active_target.map(str::to_owned),
        totals,
        recent_runs,
        top_targets,
        harness_reviews,
        crash_reviews,
        readiness,
        next_actions,
        next_action_items,
    })
}

/// List reviewable harnesses only.
pub async fn harness_review_queue(
    store: Option<&Store>,
    active_project: Option<&Path>,
    active_target: Option<&str>,
) -> Result<Vec<HarnessReviewItem>, ClassifiedError> {
    Ok(
        dashboard(store, active_project, active_target, HashMap::new())
            .await?
            .harness_reviews,
    )
}

/// Build an issue draft for a persisted crash, targeting the configured issue
/// tracker (GitHub/GitLab) of the fuzzed software.
///
/// When the issue tracker is configured, the target repo, provider, labels, and
/// URLs come from that config -- so issues go to the fuzzed project's repo. When
/// it is not, this falls back to deriving a GitLab-style URL from the project's
/// git remote (the legacy behaviour), which is best-effort only.
pub(crate) async fn issue_export(
    store: Option<&Store>,
    project: &Path,
    crash_id: &str,
    repro_command: Option<&str>,
) -> Result<IssueExport, ClassifiedError> {
    let store =
        store.ok_or_else(|| ClassifiedError::Storage("no database configured".to_owned()))?;
    let crashes = store
        .list_all_crashes()
        .await
        .map_err(ClassifiedError::from)?;
    let crash = crashes
        .into_iter()
        .find(|c| c.id.to_string() == crash_id)
        .ok_or_else(|| ClassifiedError::Validation(format!("crash not found: {crash_id}")))?;
    let targets = store
        .list_all_targets()
        .await
        .map_err(ClassifiedError::from)?;
    let target = targets.iter().find(|t| t.id == crash.target_id);
    refuse_unreportable(&crash)?;
    let title = issue_title(&crash, target);
    let description = issue_description(&crash, target, repro_command);
    Ok(tracker_export(
        project,
        crash.id.to_string(),
        title,
        description,
    ))
}

/// Address a drafted issue to the configured tracker: provider, labels, the
/// repository's web URL, and a prefilled new-issue URL.
///
/// Without a tracker configuration this falls back to a GitLab-style URL
/// derived from the project's git remote, which is best-effort only.
pub(crate) fn tracker_export(
    project: &Path,
    crash_id: String,
    title: String,
    description: String,
) -> IssueExport {
    let (provider, project_web_url, new_issue_url, labels, can_file) =
        if let Ok(cfg) = crate::issue_tracker::load_config() {
            // Configured: file into the explicit target repo of the fuzzed software.
            let provider = cfg
                .resolved_provider()
                .unwrap_or(crate::issue_tracker::Provider::GitLab);
            let labels = cfg.labels.clone();
            let (web, issue_url) = if let Some(base) = cfg.web_base() {
                let repo = cfg.repo.trim();
                (
                    Some(crate::issue_tracker::tracker_web_url(provider, &base, repo)),
                    Some(crate::issue_tracker::new_issue_url(
                        provider,
                        &base,
                        repo,
                        &title,
                        &description,
                        &labels,
                    )),
                )
            } else {
                (None, None)
            };
            let can_file = crate::issue_tracker::resolve_token(&cfg).is_ok();
            (
                provider.as_str().to_owned(),
                web,
                issue_url,
                labels,
                can_file,
            )
        } else {
            // Not configured: best-effort GitLab URL from the git remote.
            let labels = vec![
                "oxfuzz".to_owned(),
                "fuzzing".to_owned(),
                "crash".to_owned(),
            ];
            let web = gitlab_project_url(project);
            let issue_url = web
                .as_ref()
                .map(|base| issue_url(base, &title, &description, &labels));
            ("gitlab".to_owned(), web, issue_url, labels, false)
        };

    IssueExport {
        crash_id,
        title,
        description,
        labels,
        provider,
        project_web_url,
        issue_url: new_issue_url,
        can_file,
    }
}

/// File a crash as an issue in the configured repository via the provider API,
/// returning the created issue's URL.
///
/// # Errors
/// Returns [`ClassifiedError`] when the issue tracker is not configured, has no
/// token, the crash is unknown, or the API rejects the request.
pub(crate) async fn file_issue(
    store: Option<&Store>,
    crash_id: &str,
    repro_command: Option<&str>,
) -> Result<crate::issue_tracker::CreatedIssue, ClassifiedError> {
    let store =
        store.ok_or_else(|| ClassifiedError::Storage("no database configured".to_owned()))?;
    let crashes = store
        .list_all_crashes()
        .await
        .map_err(ClassifiedError::from)?;
    let crash = crashes
        .into_iter()
        .find(|c| c.id.to_string() == crash_id)
        .ok_or_else(|| ClassifiedError::Validation(format!("crash not found: {crash_id}")))?;
    // Checked before the tracker is touched: a refused crash needs neither a
    // token nor a connection.
    refuse_unreportable(&crash)?;
    let cfg = crate::issue_tracker::load_config()?;
    let token = crate::issue_tracker::resolve_token(&cfg)?;
    let client = crate::issue_tracker::IssueTrackerClient::from_config(&cfg, &token)?;
    let targets = store
        .list_all_targets()
        .await
        .map_err(ClassifiedError::from)?;
    let target = targets.iter().find(|t| t.id == crash.target_id);
    let title = issue_title(&crash, target);
    let description = issue_description(&crash, target, repro_command);

    // Durable dedup keyed by the crash UUID (VULN-001): the atomic claim
    // closes the search->create race, retries return the recorded issue, and
    // a stale claim is reconciled (searched) before any re-create.
    let finding_key = issue_filing_key(&crash);
    file_issue_exactly_once(
        store,
        &crash.id.to_string(),
        // Best-effort search: the same stack signature means the crash was
        // already filed, so return the existing issue.
        || async { client.find_existing_issue(&finding_key).await },
        || async { client.create_issue(&title, &description, &cfg.labels).await },
    )
    .await
}

/// In-process per-key locks serializing issue filings (VULN-001). Defense in
/// depth on top of the durable `filed_issues` claim: same-process retries wait
/// for the in-flight filing and then observe its recorded issue, instead of
/// racing to the remote create.
static FILE_ISSUE_LOCKS: LazyLock<Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn file_issue_lock(dedup_key: &str) -> Arc<tokio::sync::Mutex<()>> {
    let mut locks = FILE_ISSUE_LOCKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    locks.retain(|_, lock| lock.strong_count() > 0);
    locks
        .get(dedup_key)
        .and_then(Weak::upgrade)
        .unwrap_or_else(|| {
            let lock = Arc::new(tokio::sync::Mutex::new(()));
            locks.insert(dedup_key.to_owned(), Arc::downgrade(&lock));
            lock
        })
}

/// File at most one tracker issue per durable dedup key, subject to tracker
/// reconciliation limits (VULN-001).
///
/// The `filed_issues` claim is the race-free constraint: exactly one caller
/// reaches `create`, retries receive the recorded issue, and a concurrent
/// in-process caller waits on the per-key lock first. Each claim carries an
/// attempt token so completion and release are ownership-fenced.
///
/// Recovery of a stale claim (the holder died between its remote create and
/// completion) is reconciliation-gated: the caller's `search` must succeed and
/// find nothing before a reclaimed claim may `create`. If `search` finds the
/// dead holder's issue, it is adopted as the recorded issue instead. If
/// `search` itself fails, no create is attempted and the filing errors, so a
/// tracker outage cannot be mistaken for "not filed" and produce a duplicate.
///
/// This is single-flight filing with reconciled recovery, not an absolute
/// at-most-once guarantee: a tracker without idempotency keys, where a stale
/// holder's create lands after a reconciler's empty search, can still
/// duplicate in that narrow overlap.
///
/// # Errors
/// Returns [`ClassifiedError`] when the claim cannot be persisted, another
/// non-stale filing holds the claim, `create` fails, or reconciliation
/// against the remote tracker fails. A create the tracker did not perform
/// releases the claim; one that may have created the issue retains it.
pub(crate) async fn file_issue_exactly_once<Search, Create, SFut, CFut>(
    store: &Store,
    dedup_key: &str,
    search: Search,
    create: Create,
) -> Result<crate::issue_tracker::CreatedIssue, ClassifiedError>
where
    Search: FnMut() -> SFut,
    SFut: Future<Output = Result<Option<crate::issue_tracker::CreatedIssue>, ClassifiedError>>,
    Create: FnMut() -> CFut,
    CFut: Future<
        Output = Result<crate::issue_tracker::CreatedIssue, crate::issue_tracker::CreateIssueError>,
    >,
{
    let lock = file_issue_lock(dedup_key);
    let _guard = lock.lock().await;
    let attempt_id = uuid::Uuid::new_v4().to_string();
    let mut search = search;
    let mut create = create;
    match store
        .claim_filed_issue(dedup_key, &attempt_id, Utc::now())
        .await
        .map_err(ClassifiedError::from)?
    {
        FiledIssueClaim::Completed(recorded) => decode_filed_issue(dedup_key, &recorded),
        FiledIssueClaim::Claimed => {
            // Fresh claim: best-effort pre-claim search, then create. The
            // durable claim already closed the search->create race, so a
            // search error or miss here falls through to a single create.
            let issue = match search().await {
                Ok(Some(existing)) => existing,
                // Search miss or search failure are both safe to fall through
                // on a fresh claim: the claim serializes creates for this key.
                _ => match create().await {
                    Ok(issue) => issue,
                    Err(error) => {
                        return Err(failed_create(store, dedup_key, &attempt_id, error).await)
                    }
                },
            };
            record_filed_issue(store, dedup_key, &attempt_id, issue).await
        }
        FiledIssueClaim::Pending {
            attempt_id: holder,
            stale,
        } => {
            // A fresh in-flight filing is a live holder's work: report busy
            // and do not touch it. Only a stale claim (holder likely died
            // mid-create) is reconciled against the remote tracker, so
            // recovery cannot re-create an issue a dead holder already opened.
            if !stale {
                return Err(ClassifiedError::Validation(format!(
                    "an issue filing for {dedup_key} is already in progress"
                )));
            }
            let existing = search().await.map_err(|error| {
                ClassifiedError::Internal(format!(
                    "cannot reconcile a held filing for {dedup_key} against the tracker: {error}; refusing to create a possible duplicate"
                ))
            })?;
            match existing {
                Some(found) => record_filed_issue(store, dedup_key, &holder, found).await,
                None => match store
                    .reclaim_filed_issue(dedup_key, &attempt_id, Utc::now())
                    .await
                    .map_err(ClassifiedError::from)?
                {
                    FiledIssueClaim::Claimed => match create().await {
                        Ok(issue) => record_filed_issue(store, dedup_key, &attempt_id, issue).await,
                        Err(error) => {
                            Err(failed_create(store, dedup_key, &attempt_id, error).await)
                        }
                    },
                    FiledIssueClaim::Completed(recorded) => {
                        decode_filed_issue(dedup_key, &recorded)
                    }
                    FiledIssueClaim::Pending { .. } => Err(ClassifiedError::Validation(format!(
                        "an issue filing for {dedup_key} is already in progress"
                    ))),
                },
            }
        }
    }
}

/// The error of a failed create, after releasing the claim when the tracker
/// did not create the issue. A create that may have reached the tracker
/// keeps the claim, so a later filing must reconcile before it creates.
async fn failed_create(
    store: &Store,
    dedup_key: &str,
    attempt_id: &str,
    error: crate::issue_tracker::CreateIssueError,
) -> ClassifiedError {
    if matches!(error, crate::issue_tracker::CreateIssueError::NotCreated(_)) {
        // A claim that cannot be released stays held until it goes stale and
        // is reconciled: a retry waits, but no issue is filed twice. The
        // create's error is the one the caller needs.
        if let Err(release) = store.release_filed_issue(dedup_key, attempt_id).await {
            tracing::warn!(%release, dedup_key, "could not release a refused issue filing");
        }
    }
    error.into()
}

async fn record_filed_issue(
    store: &Store,
    dedup_key: &str,
    attempt_id: &str,
    issue: crate::issue_tracker::CreatedIssue,
) -> Result<crate::issue_tracker::CreatedIssue, ClassifiedError> {
    let recorded = serde_json::to_string(&issue)
        .map_err(|error| ClassifiedError::Internal(format!("serialize filed issue: {error}")))?;
    match store
        .complete_filed_issue(dedup_key, attempt_id, &recorded)
        .await?
    {
        FiledIssueComplete::Recorded => Ok(issue),
        FiledIssueComplete::AlreadyCompleted(recorded) => decode_filed_issue(dedup_key, &recorded),
    }
}

fn decode_filed_issue(
    dedup_key: &str,
    recorded: &str,
) -> Result<crate::issue_tracker::CreatedIssue, ClassifiedError> {
    serde_json::from_str(recorded).map_err(|error| {
        ClassifiedError::Storage(format!("decode filed issue for {dedup_key}: {error}"))
    })
}
fn empty_dashboard(
    active_project: Option<String>,
    active_target: Option<&str>,
    next_action: &str,
    next_action_code: &str,
) -> WorkbenchDashboard {
    WorkbenchDashboard {
        active_project,
        active_target: active_target.map(str::to_owned),
        totals: WorkbenchTotals::default(),
        recent_runs: Vec::new(),
        top_targets: Vec::new(),
        harness_reviews: Vec::new(),
        crash_reviews: Vec::new(),
        readiness: readiness_summary(&WorkbenchTotals::default(), false),
        next_actions: vec![next_action.to_owned()],
        next_action_items: vec![ReadinessNote {
            code: next_action_code.to_owned(),
            count: 0,
        }],
    }
}

fn path_key(path: &Path) -> String {
    path.to_string_lossy().to_string()
}

fn project_matches(project: &Path, filter: Option<&str>) -> bool {
    filter.is_none_or(|f| project.to_string_lossy() == f)
}

/// Crash artifacts a Triage scan would classify now.
///
/// A scan covers the newest finished run of a target. Artifacts of an older
/// run stay retained but no scan reaches them, so counting them left "Scan 4
/// retained crash artifacts" on the Dashboard after every scan. A run with no
/// harness (a kernel campaign) is its own unit and always counts.
///
/// The smoke qualification of a rebuild that kept no crash is not that run,
/// here as for the scan itself ([`crate::container::is_clean_qualification`]):
/// read as the newest, it hid the campaign whose crashes still wait.
fn scannable_unscanned_crashes(
    runs: &[RunRecord],
    harness_to_target: &HashMap<Uuid, Uuid>,
    stored: &BTreeMap<Uuid, usize>,
) -> usize {
    let finished = |run: &&RunRecord| {
        matches!(
            run.status,
            RunStatus::Done | RunStatus::Failed | RunStatus::Cancelled
        )
    };
    let target_of = |run: &RunRecord| {
        run.config
            .as_ref()
            .and_then(|config| harness_to_target.get(&config.harness_id))
            .copied()
    };
    let mut newest: HashMap<Uuid, &RunRecord> = HashMap::new();
    let mut total = 0;
    for run in runs
        .iter()
        .filter(finished)
        .filter(|run| !crate::container::is_clean_qualification(run))
    {
        match target_of(run) {
            Some(target) => {
                let current = newest.entry(target).or_insert(run);
                if run.started_at > current.started_at {
                    *current = run;
                }
            }
            None if !stored.contains_key(&run.id) => {
                total += crate::container::run_crash_count(run, None);
            }
            None => {}
        }
    }
    total
        + newest
            .values()
            .filter(|run| !stored.contains_key(&run.id))
            .map(|run| crate::container::run_crash_count(run, None))
            .sum::<usize>()
}

fn crash_count_by_run(crashes: &[Crash]) -> BTreeMap<Uuid, usize> {
    let mut out = BTreeMap::new();
    for crash in crashes {
        *out.entry(crash.run_id).or_insert(0) += 1;
    }
    out
}

fn run_view(run: RunRecord, crash_count_by_run: &BTreeMap<Uuid, usize>) -> WorkbenchRun {
    let crash_count =
        crate::container::run_crash_count(&run, crash_count_by_run.get(&run.id).copied());
    WorkbenchRun {
        id: run.id.to_string(),
        project_root: run.project_root,
        engine: format!("{:?}", run.engine),
        status: format!("{:?}", run.status),
        started_at: format_ts(run.started_at),
        ended_at: run.ended_at.map(format_ts),
        crash_count,
    }
}

fn target_view(target: TargetCandidate) -> WorkbenchTarget {
    WorkbenchTarget {
        id: target.id.to_string(),
        project_root: target.project_root.to_string_lossy().to_string(),
        symbol: target.symbol,
        language: format!("{:?}", target.language),
        fit_score: target.fit_score,
        rationale: target.rationale,
    }
}

fn harness_review_items(
    harnesses: Vec<Harness>,
    target_by_id: &HashMap<Uuid, TargetCandidate>,
    review_by_harness: &HashMap<Uuid, hf_storage::HarnessAiReviewRecord>,
) -> Vec<HarnessReviewItem> {
    let mut items: Vec<HarnessReviewItem> = harnesses
        .into_iter()
        .map(|h| {
            let target = target_by_id.get(&h.target_id);
            let smoke = h.smoke_run.as_ref();
            // A workspace holds one harness binary. A built revision that is
            // no longer that binary was replaced by a later build: whether it
            // was approved or still awaiting review, nothing can run it.
            let replaced = !matches!(h.status, HarnessStatus::Draft)
                && target.is_some_and(|t| {
                    crate::container::approval_superseded(&t.project_root, t, h.id)
                });
            let needs_review = !replaced
                && matches!(
                    h.status,
                    HarnessStatus::Draft | HarnessStatus::Compiled | HarnessStatus::SmokePassed
                );
            let record = review_by_harness.get(&h.id);
            // The review record is the binding evidence an approval attests
            // to, so its digests lead; the smoke evidence's are the fallback
            // for a harness whose review predates the record format.
            let (source_sha256, binary_sha256) = match record {
                Some(record) => (
                    Some(record.source_sha256.clone()),
                    Some(record.binary_sha256.clone()),
                ),
                None => (
                    smoke.and_then(|s| s.source_sha256.clone()),
                    smoke.and_then(|s| s.binary_sha256.clone()),
                ),
            };
            HarnessReviewItem {
                harness_id: h.id.to_string(),
                target_id: h.target_id.to_string(),
                project_root: target
                    .map(|t| t.project_root.to_string_lossy().to_string())
                    .unwrap_or_default(),
                target_symbol: target.map_or_else(|| "unknown".to_owned(), |t| t.symbol.clone()),
                target_selector: target.map(crate::container::qualified_target_selector),
                engine: format!("{:?}", h.engine),
                language: format!("{:?}", h.language),
                status: format!("{:?}", h.status),
                build_output: h.build_cmd.output.to_string_lossy().to_string(),
                smoke_run_id: smoke.and_then(|s| s.run_id),
                smoke_passed: smoke.is_some_and(|s| s.passed),
                smoke_crashes: smoke.map_or(0, |s| s.crashes),
                smoke_execs_per_sec: smoke.map_or(0.0, |s| s.execs_per_sec),
                needs_review,
                next_action: if replaced && h.status == HarnessStatus::Promoted {
                    // Still approved, but a later approval replaced it as the
                    // target's active harness, so it is not what a run uses.
                    "Superseded by a later approval".to_owned()
                } else if replaced {
                    "Replaced by a later build".to_owned()
                } else {
                    next_harness_action(h.status, smoke)
                },
                source_preview: source_preview(&h.source),
                source: None,
                project_harness: None,
                ai_review: record.and_then(ai_review_summary),
                source_sha256,
                binary_sha256,
                lint: review_lint(&h, target),
            }
        })
        .collect();
    items.sort_by_key(|h| (!h.needs_review, h.target_symbol.clone()));
    items
}

/// The lint findings of a revision, by the rules its build was held to.
fn review_lint(
    harness: &Harness,
    target: Option<&TargetCandidate>,
) -> Vec<hf_harness::LintFinding> {
    let findings = hf_harness::lint_harness_source(&harness.source, harness.language);
    if hf_harness::has_blocking_finding(&findings)
        && target
            .is_some_and(|t| crate::container::is_unchanged_shipped_harness(t, &harness.source))
    {
        return hf_harness::shipped_harness_findings(findings);
    }
    findings
}

/// Parse a persisted review record for display. A `review_json` that matches
/// neither the model-review envelope nor the bypass marker is `None`: the
/// durable-format boundary admits foreign shapes, and an unparseable record
/// must read as absent, never as approval.
fn ai_review_summary(record: &hf_storage::HarnessAiReviewRecord) -> Option<HarnessAiReviewSummary> {
    let reviewed_at = record
        .reviewed_at
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    match crate::harness_review::parse_review_evidence(&record.review_json).ok()? {
        crate::harness_review::HarnessReviewEvidence::Llm(evidence) => {
            Some(HarnessAiReviewSummary {
                exercises_target: evidence.opinion.exercises_target,
                safe_to_execute: evidence.opinion.safe_to_execute,
                reasons: evidence.opinion.reasons,
                reviewed_at,
                bypass_source: None,
            })
        }
        crate::harness_review::HarnessReviewEvidence::Bypassed(evidence) => {
            Some(HarnessAiReviewSummary {
                // No model affirmed anything: both booleans stay false, and
                // the rationale carries the operator's opt-in.
                exercises_target: false,
                safe_to_execute: false,
                reasons: vec![evidence.rationale],
                reviewed_at,
                bypass_source: Some(evidence.bypass_source),
            })
        }
    }
}

/// Collapse findings of the same bug of a target to one, keeping the first
/// (callers order newest first). Identity is [`hf_crash::identity_keys`], the
/// same matching triage and reports apply.
fn one_finding_per_bug(crashes: Vec<Crash>) -> Vec<Crash> {
    let mut targets: Vec<Uuid> = Vec::new();
    let mut by_target: HashMap<Uuid, Vec<Crash>> = HashMap::new();
    for crash in crashes {
        if !by_target.contains_key(&crash.target_id) {
            targets.push(crash.target_id);
        }
        by_target.entry(crash.target_id).or_default().push(crash);
    }
    targets
        .into_iter()
        .filter_map(|target| by_target.remove(&target))
        .flat_map(hf_crash::dedup)
        .collect()
}

/// The engine of each run, which says whether a finding of that run can be
/// minimized.
pub(crate) fn engine_by_run(runs: &[RunRecord]) -> HashMap<Uuid, hf_core::engine::EngineKind> {
    runs.iter().map(|run| (run.id, run.engine)).collect()
}

pub(crate) fn crash_review_items(
    crashes: Vec<Crash>,
    target_by_id: &HashMap<Uuid, TargetCandidate>,
    remediation_by_crash: &HashMap<Uuid, RemediationOperationRecord>,
    engine_by_run: &HashMap<Uuid, hf_core::engine::EngineKind>,
) -> Vec<CrashReviewItem> {
    #[cfg(not(feature = "patch-to-proof"))]
    let _ = remediation_by_crash;
    #[cfg(not(feature = "triage-disposition"))]
    let _ = engine_by_run;
    let items: Vec<_> = crashes
        .into_iter()
        .map(|c| {
            let proof = finding_proof_card(&c);
            #[cfg(feature = "patch-to-proof")]
            let proof = if let Some(record) = remediation_by_crash.get(&c.id) {
                enrich_fix_verification(proof, Some(record))
            } else {
                proof
            };
            let target_symbol = target_by_id
                .get(&c.target_id)
                .map_or_else(|| "unknown".to_owned(), |t| t.symbol.clone());
            let severity = c.casr.as_ref().map_or_else(
                || "Unclassified".to_owned(),
                |r| format!("{:?}", r.severity),
            );
            #[cfg(feature = "triage-disposition")]
            let engine = engine_by_run.get(&c.run_id).copied();
            #[cfg(feature = "triage-disposition")]
            let disposition = crate::triage_disposition::triage_disposition(&c, &proof, engine);
            #[cfg(feature = "triage-disposition")]
            let order = crate::triage_disposition::triage_order_key(&c, &proof, engine);

            let item = CrashReviewItem {
                crash_id: c.id.to_string(),
                run_id: c.run_id.to_string(),
                target_id: c.target_id.to_string(),
                target_symbol,
                kind: format!("{:?}", c.kind),
                summary: c.summary,
                severity,
                minimized: c.minimized,
                has_bug_report: c.bug_report.is_some(),
                proof,
                #[cfg(feature = "triage-disposition")]
                disposition,
            };
            #[cfg(feature = "triage-disposition")]
            return (order, item);
            #[cfg(not(feature = "triage-disposition"))]
            item
        })
        .collect();

    // Attention order, so the first entry is the crash to open first. Without
    // the feature the store's order is preserved rather than invented.
    #[cfg(feature = "triage-disposition")]
    {
        let mut items: Vec<(crate::triage_disposition::TriageOrderKey, CrashReviewItem)> = items;
        items.sort_by_key(|(order, _)| *order);
        items.into_iter().map(|(_, item)| item).collect()
    }
    #[cfg(not(feature = "triage-disposition"))]
    items
}

fn next_harness_action(status: HarnessStatus, smoke: Option<&SmokeRunSummary>) -> String {
    let smoke_crashed = smoke.is_some_and(|s| s.crashes > 0);
    let smoke_passed = smoke.is_some_and(|s| s.passed);
    match (status, smoke_passed) {
        (HarnessStatus::Draft, _) => "Compile in sandbox".to_owned(),
        (HarnessStatus::Compiled | HarnessStatus::SmokePassed, _) if smoke_crashed => {
            "Triage the smoke crash, or approve with known findings".to_owned()
        }
        (HarnessStatus::Compiled, false) => "Run smoke fuzz".to_owned(),
        (HarnessStatus::Compiled, true) | (HarnessStatus::SmokePassed, _) => {
            "Review and approve for campaign".to_owned()
        }
        // Only the explicit known-findings approval promotes a revision
        // whose smoke test crashed, so this state is a recorded decision.
        (HarnessStatus::Promoted, _) if smoke_crashed => {
            let crashes = smoke.map_or(0, |s| s.crashes);
            let noun = if crashes == 1 { "crash" } else { "crashes" };
            format!("Approved with known findings; triage the {crashes} smoke {noun}")
        }
        (HarnessStatus::Promoted, _) => "Ready for scheduled runs".to_owned(),
        (HarnessStatus::Failed, _) => "Fix build or regenerate".to_owned(),
    }
}

fn source_preview(source: &str) -> String {
    source.lines().take(10).collect::<Vec<_>>().join("\n")
}

fn next_actions(totals: &WorkbenchTotals) -> Vec<String> {
    let mut actions = Vec::new();
    if totals.targets == 0 {
        actions.push("Run target discovery on this project.".to_owned());
    }
    if totals.harnesses_needing_review > 0 {
        actions.push(format!(
            "Review {} generated harness{} before full fuzzing.",
            totals.harnesses_needing_review,
            plural_es_suffix(totals.harnesses_needing_review)
        ));
    }
    if totals.crashes_needing_triage > 0 {
        actions.push(format!(
            "Triage {} pending crash{} in this project.",
            totals.crashes_needing_triage,
            plural_es_suffix(totals.crashes_needing_triage)
        ));
    }
    if totals.crashes_unscanned > 0 {
        actions.push(format!(
            "Scan {} retained crash artifact{} in Triage.",
            totals.crashes_unscanned,
            if totals.crashes_unscanned == 1 {
                ""
            } else {
                "s"
            }
        ));
    }
    // A campaign needs a harness, so targets without one point at generation.
    if totals.targets > 0 && totals.harnesses == 0 {
        actions.push("Generate a harness for the highest-ranked target.".to_owned());
    } else if totals.runs == 0 && totals.targets > 0 {
        actions.push("Schedule a short smoke campaign for the highest-ranked target.".to_owned());
    }
    if actions.is_empty() {
        actions.push("No urgent work queued; schedule deeper nightly campaigns.".to_owned());
    }
    actions
}

/// Localizable form of [`next_actions`], kept parallel to it (same conditions,
/// order, and length) so presentation layers can translate each line.
fn next_action_notes(totals: &WorkbenchTotals) -> Vec<ReadinessNote> {
    let mut items = Vec::new();
    if totals.targets == 0 {
        items.push(ReadinessNote {
            code: "run_discovery".to_owned(),
            count: 0,
        });
    }
    if totals.harnesses_needing_review > 0 {
        items.push(ReadinessNote {
            code: "review_harnesses".to_owned(),
            count: totals.harnesses_needing_review,
        });
    }
    if totals.crashes_needing_triage > 0 {
        items.push(ReadinessNote {
            code: "triage_crashes".to_owned(),
            count: totals.crashes_needing_triage,
        });
    }
    if totals.crashes_unscanned > 0 {
        items.push(ReadinessNote {
            code: "scan_crashes".to_owned(),
            count: totals.crashes_unscanned,
        });
    }
    if totals.targets > 0 && totals.harnesses == 0 {
        items.push(ReadinessNote {
            code: "generate_harness".to_owned(),
            count: 0,
        });
    } else if totals.runs == 0 && totals.targets > 0 {
        items.push(ReadinessNote {
            code: "smoke_campaign".to_owned(),
            count: 0,
        });
    }
    if items.is_empty() {
        items.push(ReadinessNote {
            code: "none".to_owned(),
            count: 0,
        });
    }
    items
}

fn readiness_summary(totals: &WorkbenchTotals, store_configured: bool) -> WorkbenchReadiness {
    if !store_configured {
        return WorkbenchReadiness {
            state: "persistence_required".to_owned(),
            score: 0,
            headline: "Persistence setup required".to_owned(),
            detail: "Initialize persistence before tracking targets, harnesses, runs, and crashes."
                .to_owned(),
            blockers: vec!["Persistence is not initialized.".to_owned()],
            blocker_items: vec![ReadinessNote {
                code: "persistence".to_owned(),
                count: 0,
            }],
        };
    }

    // `blockers` (English prose) and `blocker_items` (localizable codes) are
    // built together so they stay parallel: same conditions, order, and length.
    let mut blockers = Vec::new();
    let mut blocker_items = Vec::new();
    if totals.targets == 0 {
        blockers.push("No fuzzing targets discovered.".to_owned());
        blocker_items.push(ReadinessNote {
            code: "no_targets".to_owned(),
            count: 0,
        });
    }
    if totals.targets > 0 && totals.harnesses == 0 {
        blockers.push("No generated harnesses exist for discovered targets.".to_owned());
        blocker_items.push(ReadinessNote {
            code: "no_harnesses".to_owned(),
            count: 0,
        });
    }
    if totals.harnesses_needing_review > 0 {
        blockers.push(format!(
            "{} generated harness{} need human approval.",
            totals.harnesses_needing_review,
            plural_es_suffix(totals.harnesses_needing_review),
        ));
        blocker_items.push(ReadinessNote {
            code: "harnesses_need_review".to_owned(),
            count: totals.harnesses_needing_review,
        });
    }
    if totals.harnesses > 0 && totals.harnesses_needing_review == 0 && totals.runs == 0 {
        blockers.push("No fuzzing campaign history exists yet.".to_owned());
        blocker_items.push(ReadinessNote {
            code: "no_runs".to_owned(),
            count: 0,
        });
    }
    if totals.crashes_needing_triage > 0 {
        blockers.push(format!(
            "{} crash{} still need triage.",
            totals.crashes_needing_triage,
            plural_es_suffix(totals.crashes_needing_triage),
        ));
        blocker_items.push(ReadinessNote {
            code: "crashes_need_triage".to_owned(),
            count: totals.crashes_needing_triage,
        });
    }

    let mut score = 10_u16;
    if totals.targets > 0 {
        score += 25;
    }
    if totals.harnesses > 0 {
        score += 20;
    }
    if totals.harnesses > 0 && totals.harnesses_needing_review == 0 {
        score += 15;
    }
    if totals.runs > 0 {
        score += 15;
    }
    if totals.runs > 0 && totals.crashes == 0 {
        score += 15;
    }
    if totals.active_runs > 0 {
        score = (score + 5).min(100);
    }

    let (state, headline, detail) = if totals.targets == 0 {
        (
            "setup_required",
            "Discovery needed",
            "Run target discovery before creating harnesses or campaigns.",
        )
    } else if totals.harnesses == 0 {
        (
            "harness_required",
            "Harness generation needed",
            "Generate a sandbox-built harness for the highest-ranked target.",
        )
    } else if totals.harnesses_needing_review > 0 {
        (
            "review_required",
            "Harness review required",
            "Approve generated harnesses before full fuzzing campaigns.",
        )
    } else if totals.crashes_needing_triage > 0 {
        (
            "triage_required",
            "Crash triage required",
            "Triage the new crashes before expanding campaign scope.",
        )
    } else if totals.active_runs > 0 {
        (
            "active",
            "Campaign running",
            "Monitor the active fuzzing campaign and review new findings as they land.",
        )
    } else if totals.runs == 0 {
        (
            "campaign_ready",
            "Ready for smoke campaign",
            "Start a short sandboxed fuzz run to establish baseline stability.",
        )
    } else {
        (
            "ready",
            "Ready for deeper campaigns",
            "The selected scope has targets, reviewed harnesses, and campaign history.",
        )
    };

    WorkbenchReadiness {
        state: state.to_owned(),
        score: u8::try_from(score.min(100)).unwrap_or(100),
        headline: headline.to_owned(),
        detail: detail.to_owned(),
        blockers,
        blocker_items,
    }
}

fn plural_es_suffix(count: usize) -> &'static str {
    if count == 1 {
        ""
    } else {
        "es"
    }
}

/// Refuse to draft or file an issue for a crash that is not a defect of the
/// fuzzed project: a fault of the generated harness, or one held for review.
fn refuse_unreportable(crash: &Crash) -> Result<(), ClassifiedError> {
    if crate::advisory::is_reportable(crash) {
        return Ok(());
    }
    let why = if crash.origin == hf_core::crash::CrashOrigin::Harness {
        "it is a defect of the generated harness, not of the project"
    } else {
        "it is held for usage review because it does not depend on the input"
    };
    Err(ClassifiedError::Validation(format!(
        "crash {} is not reportable to the project's tracker: {why}",
        crash.id
    )))
}

fn issue_title(crash: &Crash, target: Option<&TargetCandidate>) -> String {
    // The title is posted to a tracker other people read, like the body.
    let public = |text: &str| crate::advisory::public_text(text, crash, target);
    if let Some(report) = &crash.bug_report {
        return public(&report.title);
    }
    let target_name = target.map_or("unknown", |t| t.symbol.as_str());
    let summary = if crash.summary.is_empty() {
        format!("{:?}", crash.kind)
    } else {
        public(&crash.summary)
    };
    format!("[oxfuzz] {target_name}: {summary}")
}

fn issue_filing_key(crash: &Crash) -> String {
    if crash.stack_signature.trim().is_empty() {
        format!("crash:{}", crash.id)
    } else {
        crash.stack_signature.clone()
    }
}

fn issue_description(
    crash: &Crash,
    target: Option<&TargetCandidate>,
    repro_command: Option<&str>,
) -> String {
    let target_name = target.map_or("unknown".to_owned(), |t| t.symbol.clone());
    // The body is posted to a tracker other people read: name the project
    // and the input by their last path component, never by a host path.
    let project_root = target
        .and_then(|t| t.project_root.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let input_name = crash.input_path.file_name().map_or_else(
        || crash.input_path.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    // Python, Java and JavaScript findings have no CASR record, so they get the
    // estimate SARIF and DefectDojo publish for the same crash.
    let severity = match crash.casr.as_ref().map(|c| c.severity) {
        Some(severity) if severity != hf_core::crash::CrashSeverity::Undefined => {
            format!("{severity:?}")
        }
        _ => format!(
            "{} (estimated)",
            crate::defectdojo::severity_bucket(crate::sarif::security_severity(crash))
        ),
    };
    let mut body = String::new();
    body.push_str("## Summary\n\n");
    if crash.summary.is_empty() {
        body.push_str("Crash found by oxfuzz.\n\n");
    } else {
        body.push_str(&crate::advisory::public_text(&crash.summary, crash, target));
        body.push_str("\n\n");
    }
    body.push_str("## Fuzzing Context\n\n");
    let _ = writeln!(body, "- Target: `{target_name}`");
    if !project_root.is_empty() {
        let _ = writeln!(body, "- Project: `{project_root}`");
    }
    let _ = writeln!(body, "- Weakness: {}", crate::report::weakness_label(crash));
    let _ = writeln!(body, "- Crash kind: `{:?}`", crash.kind);
    let _ = writeln!(body, "- Severity: `{severity}`");
    let _ = writeln!(body, "- Crash id: `{}`", crash.id);
    let _ = writeln!(body, "- Run id: `{}`", crash.run_id);
    let _ = writeln!(body, "- Input: `{input_name}`");
    let _ = writeln!(body, "- Minimized: `{}`", crash.minimized);
    if !crash.stack_signature.is_empty() {
        let _ = writeln!(body, "- Stack signature: `{}`", crash.stack_signature);
    }
    let public = |text: &str| crate::advisory::public_text(text, crash, target);
    let input = crate::finding_evidence::InputPreview::read(&crash.input_path);
    let sections = crate::advisory::finding_sections(crash, target, input.as_ref());
    if !sections.is_empty() {
        let _ = write!(body, "\n{}\n", sections.trim_end());
    }
    if let Some(report) = &crash.bug_report {
        body.push_str("\n## Draft Bug Report\n\n");
        body.push_str(&public(&report.summary));
        body.push_str("\n\n### Reproduction\n\n");
        body.push_str(&public(&report.repro_steps));
        body.push('\n');
        if !report.stack.trim().is_empty() {
            body.push_str("\n### Stack\n\n```text\n");
            body.push_str(&public(report.stack.trim_end()));
            body.push_str("\n```\n");
        }
    }
    // Left out when the command cannot select this crash, rather than naming
    // one that fails.
    if let Some(command) = repro_command {
        let _ = writeln!(
            body,
            "\n## Reproduce\n\n`{command}` exports a self-contained bundle: the harness, the \
             input, the build, and an advisory that needs no oxfuzz to follow."
        );
    }
    if let Some(casr) = &crash.casr {
        body.push_str("\n## CASR Stack\n\n```text\n");
        body.push_str(&public(&casr.stack.join("\n")));
        body.push_str("\n```\n");
    }
    // Hidden dedup marker (HTML comment, invisible in rendered markdown) so a
    // later filing of the same crash can find this issue instead of opening a
    // duplicate. Frameless findings retain their distinct crash identities.
    // String formatting cannot fail for this owned buffer.
    let _ = writeln!(
        body,
        "\n<!-- {} -->",
        crate::issue_tracker::dedup_marker(&issue_filing_key(crash))
    );
    body
}

fn gitlab_project_url(project: &Path) -> Option<String> {
    if let (Ok(base), Ok(path)) = (
        std::env::var("HF_GITLAB_URL"),
        std::env::var("HF_GITLAB_PROJECT"),
    ) {
        return Some(format!(
            "{}/{}",
            base.trim_end_matches('/'),
            path.trim_matches('/')
        ));
    }

    let project_arg = project.to_string_lossy().to_string();
    let output = hf_runtime::scrubbed_command("git")
        .args(["-C", project_arg.as_str(), "remote", "get-url", "origin"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let remote = String::from_utf8_lossy(&output.stdout);
    remote_to_web_url(remote.trim())
}

fn remote_to_web_url(remote: &str) -> Option<String> {
    if remote.is_empty() {
        return None;
    }
    if let Some(rest) = remote.strip_prefix("git@") {
        let (host, path) = rest.split_once(':')?;
        return Some(format!("https://{host}/{}", trim_git(path)));
    }
    if let Some(rest) = remote.strip_prefix("ssh://git@") {
        let (host, path) = rest.split_once('/')?;
        return Some(format!("https://{host}/{}", trim_git(path)));
    }
    if remote.starts_with("http://") || remote.starts_with("https://") {
        return Some(trim_git(remote).to_owned());
    }
    None
}

fn trim_git(path: &str) -> &str {
    path.trim_end_matches(".git").trim_matches('/')
}

fn issue_url(base: &str, title: &str, description: &str, labels: &[String]) -> String {
    let mut url = format!(
        "{}/-/issues/new?issue%5Btitle%5D={}&issue%5Bdescription%5D={}",
        base.trim_end_matches('/'),
        percent_encode(title),
        percent_encode(description)
    );
    for label in labels {
        url.push_str("&issue%5Blabel_names%5D%5B%5D=");
        url.push_str(&percent_encode(label));
    }
    url
}

fn percent_encode(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(byte));
            }
            _ => {
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    out
}

fn format_ts(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hf_core::target::{
        InputSurface, SourceLocation, TargetInventory, TargetKind, TargetLanguage,
    };

    fn assert_f64_eq(left: f64, right: f64) {
        assert_eq!(left.to_bits(), right.to_bits());
    }

    #[test]
    fn parses_gitlab_ssh_remote() {
        assert_eq!(
            remote_to_web_url("git@gitlab.example.com:acme/app.git"),
            Some("https://gitlab.example.com/acme/app".to_owned())
        );
    }

    #[test]
    fn percent_encoding_handles_markdown() {
        assert_eq!(percent_encode("a b/#"), "a%20b%2F%23");
    }

    #[tokio::test]
    async fn dashboard_orders_by_effective_score_but_keeps_base_score() {
        let root = tempfile::tempdir().unwrap();
        let project = std::fs::canonicalize(root.path()).unwrap();
        let store = Store::connect(root.path().join("workbench.db"))
            .await
            .unwrap();
        let make = |symbol: &str, fit_score: f64| TargetCandidate {
            id: Uuid::new_v4(),
            project_root: project.clone(),
            language: TargetLanguage::C,
            symbol: symbol.to_owned(),
            kind: TargetKind::Parser,
            location: SourceLocation {
                file: project.join(format!("{symbol}.c")),
                line: 1,
                col: 1,
                end_line: Some(1),
                end_col: Some(10),
            },
            signature: None,
            input_surface: InputSurface::Bytes,
            complexity: 1,
            fit_score,
            sanitizers: Vec::new(),
            rationale: symbol.to_owned(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 1,
        };
        let high_base = make("high_base", 0.9);
        let boosted = make("boosted", 0.4);
        store
            .save_inventory(
                &TargetInventory {
                    project_root: project.clone(),
                    candidates: vec![high_base.clone(), boosted.clone()],
                    call_graph: HashMap::new(),
                },
                Utc::now(),
            )
            .await
            .unwrap();
        let scores = HashMap::from([(high_base.id, 0.9), (boosted.id, 1.0)]);

        let view = dashboard(Some(&store), Some(&project), None, scores)
            .await
            .unwrap();

        assert_eq!(view.top_targets[0].id, boosted.id.to_string());
        assert_f64_eq(view.top_targets[0].fit_score, 0.4);
        assert_eq!(view.top_targets[1].id, high_base.id.to_string());
        assert_f64_eq(view.top_targets[1].fit_score, 0.9);
    }

    /// A claimant whose process died before completing its claim leaves a
    /// Pending row. Recovery is reconciliation-gated: a later filing first
    /// searches the tracker; with nothing found it reclaims and creates, and
    /// with the dead holder's issue found it adopts that instead of creating.
    #[tokio::test]
    async fn a_stale_pending_claim_is_reclaimed_only_after_reconciliation() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::connect(root.path().join("workbench.db"))
            .await
            .unwrap();
        let key = "stale-dedup-key";
        assert_eq!(
            store
                .claim_filed_issue(key, "dead", Utc::now() - chrono::Duration::minutes(11))
                .await
                .unwrap(),
            FiledIssueClaim::Claimed
        );

        let issue = crate::issue_tracker::CreatedIssue {
            url: "https://github.com/acme/app/issues/7".to_owned(),
            number: Some(7),
        };
        // Reconcile finds nothing: the reclaim is taken and the create runs.
        let filed = file_issue_exactly_once(
            &store,
            key,
            || async { Ok(None) },
            || async { Ok(issue.clone()) },
        )
        .await
        .expect("the stale claim is reclaimed and the filing completes");
        assert_eq!(filed.url, issue.url);

        let recorded = serde_json::to_string(&issue).unwrap();
        assert_eq!(
            store
                .claim_filed_issue(key, "later", Utc::now())
                .await
                .unwrap(),
            FiledIssueClaim::Completed(recorded)
        );
    }

    /// Crash-after-create: the dead holder had already opened a remote issue
    /// before it died. Reconciliation finds it, so the filing adopts it and
    /// the create path is never reached.
    #[tokio::test]
    async fn a_stale_claim_adopts_a_found_issue_instead_of_recreating() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::connect(root.path().join("workbench.db"))
            .await
            .unwrap();
        let key = "stale-crash-after-create";
        store
            .claim_filed_issue(key, "dead", Utc::now() - chrono::Duration::minutes(11))
            .await
            .unwrap();

        let existing = crate::issue_tracker::CreatedIssue {
            url: "https://github.com/acme/app/issues/9".to_owned(),
            number: Some(9),
        };
        // Reconciliation finds the dead holder's issue; `create` must not run.
        let filed = file_issue_exactly_once(
            &store,
            key,
            || async { Ok(Some(existing.clone())) },
            || async { panic!("a stale claim must not create when reconciliation finds an issue") },
        )
        .await
        .expect("the found issue is adopted");
        assert_eq!(filed.url, existing.url);

        let recorded = serde_json::to_string(&existing).unwrap();
        assert_eq!(
            store
                .claim_filed_issue(key, "later", Utc::now())
                .await
                .unwrap(),
            FiledIssueClaim::Completed(recorded)
        );
    }

    /// A stale claim whose reconciliation cannot reach the tracker must not
    /// fall through to creating: a tracker outage must not be mistaken for
    /// "not filed".
    #[tokio::test]
    async fn a_stale_claim_refuses_to_create_when_reconciliation_fails() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::connect(root.path().join("workbench.db"))
            .await
            .unwrap();
        let key = "stale-reconcile-fails";
        store
            .claim_filed_issue(key, "dead", Utc::now() - chrono::Duration::minutes(11))
            .await
            .unwrap();

        let result = file_issue_exactly_once(
            &store,
            key,
            || async { Err(ClassifiedError::Internal("tracker down".to_owned())) },
            || async { panic!("a stale claim must not create when reconciliation fails") },
        )
        .await;
        assert!(result.is_err());
        // The claim is still pending and uncompleted: nothing was created.
        assert_eq!(
            store
                .claim_filed_issue(key, "later", Utc::now())
                .await
                .unwrap(),
            FiledIssueClaim::Pending {
                attempt_id: "dead".to_owned(),
                stale: true
            }
        );
    }

    #[tokio::test]
    async fn ambiguous_create_failures_keep_fresh_and_reclaimed_claims() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::connect(root.path().join("claims.db")).await.unwrap();
        for stale in [false, true] {
            let key = format!("ambiguous-{stale}");
            if stale {
                store
                    .claim_filed_issue(&key, "dead", Utc::now() - chrono::Duration::minutes(11))
                    .await
                    .unwrap();
            }
            let result = file_issue_exactly_once(
                &store,
                &key,
                || async { Ok(None) },
                || async {
                    Err(crate::issue_tracker::CreateIssueError::MaybeCreated(
                        ClassifiedError::Provider(
                            "response lost after remote acceptance".to_owned(),
                        ),
                    ))
                },
            )
            .await;
            assert!(result.is_err());
            assert!(
                matches!(
                    store
                        .claim_filed_issue(&key, "retry", Utc::now())
                        .await
                        .unwrap(),
                    FiledIssueClaim::Pending { stale: false, .. }
                ),
                "an ambiguous create must remain reconciliation-gated"
            );
            let retry = file_issue_exactly_once(
                &store,
                &key,
                || async { Err(ClassifiedError::Provider("tracker unavailable".to_owned())) },
                || async { panic!("an ambiguous create cannot be retried as a fresh filing") },
            )
            .await;
            assert!(retry.is_err());
        }
    }

    /// A create the tracker refused left no issue behind. The claim it held
    /// stayed for ten minutes, so the operator could not file again after
    /// fixing the cause (a missing label, a token scope).
    #[tokio::test]
    async fn a_refused_create_releases_the_claim_for_an_immediate_retry() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::connect(root.path().join("claims.db")).await.unwrap();
        let issue = crate::issue_tracker::CreatedIssue {
            url: "https://tracker/issues/3".to_owned(),
            number: Some(3),
        };
        for stale in [false, true] {
            let key = format!("refused-{stale}");
            if stale {
                store
                    .claim_filed_issue(&key, "dead", Utc::now() - chrono::Duration::minutes(11))
                    .await
                    .unwrap();
            }
            let refused = file_issue_exactly_once(
                &store,
                &key,
                || async { Ok(None) },
                || async {
                    Err(crate::issue_tracker::CreateIssueError::NotCreated(
                        ClassifiedError::Provider("issue tracker error: 422".to_owned()),
                    ))
                },
            )
            .await;
            assert!(
                matches!(&refused, Err(ClassifiedError::Provider(message)) if message.contains("422")),
                "{refused:?}"
            );
            let retry = file_issue_exactly_once(
                &store,
                &key,
                || async { Ok(None) },
                || async { Ok(issue.clone()) },
            )
            .await
            .expect("a refused filing can be retried at once");
            assert_eq!(retry.url, issue.url, "stale {stale}");
        }
    }

    #[test]
    fn an_issue_body_names_the_project_and_input_without_host_paths() {
        // The body is posted to a tracker other people read; an absolute
        // path would publish the operator's home directory layout.
        let target = TargetCandidate {
            id: Uuid::new_v4(),
            project_root: "/Users/someone/code/libwidget".into(),
            language: hf_core::target::TargetLanguage::C,
            symbol: "parse_widget".to_owned(),
            kind: hf_core::target::TargetKind::Parser,
            location: hf_core::target::SourceLocation {
                file: "widget.c".into(),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: None,
            input_surface: hf_core::target::InputSurface::Bytes,
            complexity: 1,
            fit_score: 1.0,
            sanitizers: Vec::new(),
            rationale: String::new(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 1,
        };
        let crash = Crash {
            id: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            target_id: target.id,
            input_path: "/Users/someone/Library/oxfuzz/workspaces/libwidget/runs/r/out/crash-abc"
                .into(),
            stack_signature: String::new(),
            kind: hf_core::crash::CrashKind::Asan,
            summary: "heap-buffer-overflow".to_owned(),
            minimized: false,
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            bug_report: None,
            casr: None,
            origin: hf_core::crash::CrashOrigin::Unknown,
        };

        let mut summarized = crash.clone();
        summarized.summary = format!("overflow at {}/src/a.c:3", target.project_root.display());
        let title = issue_title(&summarized, Some(&target));
        assert!(!title.contains("/Users/someone"), "{title}");
        assert!(title.contains("src/a.c"), "{title}");

        let body = issue_description(&crash, Some(&target), None);

        assert!(body.contains("- Project: `libwidget`"), "{body}");
        assert!(body.contains("- Input: `crash-abc`"), "{body}");
        // No CASR record: the severity is the estimate SARIF scores, not a gap.
        assert!(body.contains("- Severity: `Medium (estimated)`"), "{body}");
        assert!(!body.contains("/Users/someone"), "{body}");
        assert!(
            !body.contains("## Reproduce"),
            "a crash no command can select gets no command: {body}"
        );

        // libpng: the drafted report's reproduction carried the host path of
        // the input, and its stack was never shown.
        let mut drafted = crash.clone();
        drafted.bug_report = Some(hf_core::crash::BugReport {
            title: "heap-buffer-overflow".to_owned(),
            summary: "heap-buffer-overflow".to_owned(),
            repro_steps: format!(
                "Run fuzzer with crash input: {}",
                crash.input_path.display()
            ),
            stack: "#0 parse_widget /work/widget.c:12".to_owned(),
            severity_guess: "high".to_owned(),
            root_cause: None,
            suggested_fix: None,
        });
        let command = crate::report::repro_command(
            "<project>",
            "parse_widget",
            hf_core::engine::EngineKind::AflPlusPlus,
            hf_core::target::TargetLanguage::Rust,
            crash.id,
        );
        let body = issue_description(&drafted, Some(&target), Some(&command));
        assert!(!body.contains("/Users/someone"), "{body}");
        assert!(body.contains("crash-abc"), "{body}");
        assert!(
            body.contains("### Stack\n\n```text\n#0 parse_widget widget.c:12\n```"),
            "{body}"
        );
        assert!(
            body.contains(&format!(
                "## Reproduce\n\n`oxfuzz repro <project> --target parse_widget --engine {} --lang rust --crash {}`",
                hf_core::engine::EngineKind::AflPlusPlus.as_str(),
                crash.id
            )),
            "{body}"
        );
    }

    #[tokio::test]
    async fn frameless_issue_lost_response_can_be_reconciled_by_crash_identity() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::connect(root.path().join("claims.db")).await.unwrap();
        let crash = Crash {
            id: Uuid::new_v4(),
            run_id: Uuid::new_v4(),
            target_id: Uuid::new_v4(),
            input_path: "crashes/frameless".into(),
            stack_signature: String::new(),
            kind: hf_core::crash::CrashKind::Segv,
            summary: "frameless fault".to_owned(),
            minimized: false,
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            bug_report: None,
            casr: None,
            origin: hf_core::crash::CrashOrigin::Unknown,
        };
        let body = issue_description(&crash, None, None);
        let key = crash.id.to_string();
        let marker = crate::issue_tracker::dedup_marker(&format!("crash:{}", crash.id));
        let existing = crate::issue_tracker::CreatedIssue {
            url: "https://tracker/issues/1".to_owned(),
            number: Some(1),
        };
        assert!(file_issue_exactly_once(
            &store,
            &key,
            || async { Ok(None) },
            || async {
                Err(crate::issue_tracker::CreateIssueError::MaybeCreated(
                    ClassifiedError::Provider("lost create response".to_owned()),
                ))
            },
        )
        .await
        .is_err());
        sqlx::query("UPDATE filed_issues SET created_at = ? WHERE dedup_key = ?")
            .bind((Utc::now() - chrono::Duration::minutes(11)).to_rfc3339())
            .bind(&key)
            .execute(store.pool())
            .await
            .unwrap();
        let recovered = file_issue_exactly_once(
            &store,
            &key,
            || async { Ok(body.contains(&marker).then(|| existing.clone())) },
            || async { panic!("a remotely accepted frameless finding must not be created again") },
        )
        .await
        .unwrap();
        assert_eq!(recovered.url, existing.url);
    }

    #[tokio::test]
    async fn adopting_a_stale_issue_propagates_persistence_failure() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::connect(root.path().join("claims.db")).await.unwrap();
        store
            .claim_filed_issue("key", "dead", Utc::now() - chrono::Duration::minutes(11))
            .await
            .unwrap();
        let result = file_issue_exactly_once(
            &store,
            "key",
            || async {
                store.pool().close().await;
                Ok(Some(crate::issue_tracker::CreatedIssue {
                    url: "https://tracker/issues/1".to_owned(),
                    number: Some(1),
                }))
            },
            || async { panic!("found issues must not be recreated") },
        )
        .await;
        assert!(
            matches!(result, Err(ClassifiedError::Storage(_))),
            "{result:?}"
        );
    }

    #[tokio::test]
    async fn stale_issue_adoption_returns_a_competing_durable_completion() {
        let root = tempfile::tempdir().unwrap();
        let store = Store::connect(root.path().join("claims.db")).await.unwrap();
        store
            .claim_filed_issue("key", "dead", Utc::now() - chrono::Duration::minutes(11))
            .await
            .unwrap();
        let canonical = crate::issue_tracker::CreatedIssue {
            url: "https://tracker/issues/2".to_owned(),
            number: Some(2),
        };
        let result = file_issue_exactly_once(
            &store,
            "key",
            || async {
                assert_eq!(
                    store
                        .reclaim_filed_issue("key", "other", Utc::now())
                        .await
                        .unwrap(),
                    FiledIssueClaim::Claimed
                );
                store
                    .complete_filed_issue(
                        "key",
                        "other",
                        &serde_json::to_string(&canonical).unwrap(),
                    )
                    .await
                    .unwrap();
                Ok(Some(crate::issue_tracker::CreatedIssue {
                    url: "https://tracker/issues/1".to_owned(),
                    number: Some(1),
                }))
            },
            || async { panic!("found issues must not be recreated") },
        )
        .await
        .unwrap();
        assert_eq!(result.url, canonical.url);
    }
}

#[cfg(test)]
mod next_action_tests {
    use super::{next_action_notes, next_actions, readiness_summary, WorkbenchTotals};

    fn totals(targets: usize, harnesses: usize, runs: usize) -> WorkbenchTotals {
        WorkbenchTotals {
            projects: 1,
            targets,
            harnesses,
            harnesses_needing_review: 0,
            runs,
            active_runs: 0,
            crashes: 0,
            crashes_needing_triage: 0,
            crashes_unscanned: 0,
            corpus_entries: 0,
        }
    }

    fn codes(totals: &WorkbenchTotals) -> Vec<String> {
        next_action_notes(totals)
            .into_iter()
            .map(|note| note.code)
            .collect()
    }

    #[test]
    fn targets_without_a_harness_point_at_harness_generation_not_a_campaign() {
        let totals = totals(3, 0, 0);
        assert_eq!(codes(&totals), vec!["generate_harness"]);
        assert_eq!(
            next_actions(&totals),
            vec!["Generate a harness for the highest-ranked target.".to_owned()]
        );
    }

    #[test]
    fn a_harness_without_runs_points_at_a_smoke_campaign() {
        assert_eq!(codes(&totals(3, 1, 0)), vec!["smoke_campaign"]);
    }

    #[test]
    fn discovery_advice_names_this_project() {
        assert_eq!(
            next_actions(&totals(0, 0, 0)),
            vec!["Run target discovery on this project.".to_owned()]
        );
    }

    #[test]
    fn pending_crashes_describe_the_project_backlog_not_the_latest_run() {
        let mut totals = totals(1, 2, 3);
        totals.harnesses_needing_review = 2;
        totals.crashes_needing_triage = 84;
        assert!(next_actions(&totals)
            .contains(&"Triage 84 pending crashes in this project.".to_owned()));
        let readiness = readiness_summary(&totals, true);
        assert!(readiness
            .blockers
            .contains(&"2 generated harnesses need human approval.".to_owned()));
        assert!(readiness
            .blockers
            .contains(&"84 crashes still need triage.".to_owned()));
    }

    #[test]
    fn prose_and_codes_stay_parallel() {
        for totals in [
            totals(0, 0, 0),
            totals(3, 0, 0),
            totals(3, 1, 0),
            totals(3, 1, 2),
        ] {
            assert_eq!(
                next_actions(&totals).len(),
                next_action_notes(&totals).len()
            );
        }
    }
}

#[cfg(test)]
mod one_finding_per_bug_tests {
    use std::path::PathBuf;

    use hf_core::crash::{CasrReport, Crash, CrashKind, CrashOrigin, CrashSeverity};
    use uuid::Uuid;

    use super::one_finding_per_bug;

    fn crash(target: Uuid, run: u128, line: &str) -> Crash {
        Crash {
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            reproduction: None,
            id: Uuid::new_v4(),
            run_id: Uuid::from_u128(run),
            target_id: target,
            input_path: PathBuf::from("/work/out/crash"),
            stack_signature: line.to_owned(),
            kind: CrashKind::Asan,
            summary: format!("heap-buffer-overflow(read) at {line}"),
            minimized: false,
            bug_report: None,
            casr: Some(CasrReport {
                severity: CrashSeverity::NotExploitable,
                severity_short: "heap-buffer-overflow(read)".to_owned(),
                crashline: line.to_owned(),
                stack: vec![],
                cluster: None,
            }),
            origin: CrashOrigin::Target,
        }
    }

    /// The Dashboard listed one utf8.c:31 overflow five times, once per run
    /// that hit it (two of them unsymbolized).
    #[test]
    fn the_dashboard_lists_each_bug_of_a_target_once() {
        let target = Uuid::new_v4();
        let other = Uuid::new_v4();
        let crashes = vec![
            crash(target, 3, "/work/utf8.c:31:27"),
            crash(target, 2, "/work/runs/b/input/harness+0x111dfc"),
            crash(target, 1, "/work/utf8.c:31:27"),
            crash(target, 1, "/work/runs/a/input/harness+0x111dfc"),
            crash(other, 1, "/work/utf8.c:31:27"),
        ];
        let kept = one_finding_per_bug(crashes);
        let for_target: Vec<_> = kept.iter().filter(|c| c.target_id == target).collect();
        assert_eq!(
            for_target.len(),
            2,
            "one symbolized, one module+offset: {kept:#?}"
        );
        assert_eq!(
            for_target[0].run_id,
            Uuid::from_u128(3),
            "the newest report is kept"
        );
        assert_eq!(kept.iter().filter(|c| c.target_id == other).count(), 1);
    }
}
