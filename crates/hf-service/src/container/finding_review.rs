//! Service-owned finding queue and exact retained detail.

use std::collections::HashMap;
use std::path::Path;

use hf_core::error::ClassifiedError;
use hf_storage::RemediationOperationRecord;
use uuid::Uuid;

use crate::finding_review::{FindingDispositionFilter, FindingReviewFilter, FindingReviewItem};
use crate::triage_disposition::Disposition;
use crate::workbench::crash_review_items;

use super::project_identity::retained_run_target_selector;

/// [`hf_crash::bug_keys`] within each target, keyed by crash id.
fn bug_keys_by_target(crashes: &[hf_core::crash::Crash]) -> HashMap<Uuid, String> {
    let mut by_target: HashMap<Uuid, Vec<&hf_core::crash::Crash>> = HashMap::new();
    for crash in crashes {
        by_target.entry(crash.target_id).or_default().push(crash);
    }
    let mut keys = HashMap::new();
    for (target, group) in by_target {
        let owned: Vec<hf_core::crash::Crash> =
            group.iter().map(|crash| (*crash).clone()).collect();
        for (crash, key) in owned.iter().zip(hf_crash::bug_keys(&owned)) {
            keys.insert(crash.id, format!("{target}:{key}"));
        }
    }
    keys
}
use super::project_identity::{project_lookup_identity, stored_project_matches};
use super::ServiceContainer;

const HISTORICAL_ACTION_REASON: &str =
    "This finding belongs to a historical run. Report, reproduction, and DefectDojo actions currently operate on the latest target run.";

impl ServiceContainer {
    /// Return the retained finding queue for one project in service-owned order.
    pub async fn finding_review_queue(
        &self,
        project: &Path,
        filter: FindingReviewFilter,
    ) -> Result<Vec<FindingReviewItem>, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Validation("finding review requires persistent storage".to_owned())
        })?;
        let requested = project_lookup_identity(project);
        let all_targets = store
            .list_all_targets()
            .await?
            .into_iter()
            .map(|target| (target.id, target))
            .collect::<HashMap<_, _>>();
        let targets = all_targets
            .iter()
            .filter(|(_, target)| stored_project_matches(&target.project_root, &requested))
            .map(|(id, target)| (*id, target.clone()))
            .collect::<HashMap<_, _>>();
        let newest_first_runs = store.list_runs(None).await?;
        let all_runs = newest_first_runs
            .iter()
            .cloned()
            .map(|run| (run.id, run))
            .collect::<HashMap<_, _>>();
        let project_run_ids = all_runs
            .iter()
            .filter(|(_, run)| stored_project_matches(Path::new(&run.project_root), &requested))
            .map(|(id, _)| *id)
            .collect::<std::collections::HashSet<_>>();
        let crashes = store
            .list_all_crashes()
            .await?
            .into_iter()
            .filter(|crash| {
                targets.contains_key(&crash.target_id) || project_run_ids.contains(&crash.run_id)
            })
            .collect::<Vec<_>>();

        for crash in &crashes {
            let run = all_runs.get(&crash.run_id).ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "finding {} names missing run {}",
                    crash.id, crash.run_id
                ))
            })?;
            let target = all_targets.get(&crash.target_id).ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "finding {} names missing target {}",
                    crash.id, crash.target_id
                ))
            })?;
            if !stored_project_matches(Path::new(&run.project_root), &requested)
                || !stored_project_matches(&target.project_root, &requested)
                || !stored_project_matches(&target.project_root, Path::new(&run.project_root))
            {
                return Err(ClassifiedError::Validation(format!(
                    "finding {} has inconsistent run and target projects",
                    crash.id
                )));
            }
        }

        let latest_run_by_target = self
            .latest_run_records_for_targets(
                project,
                crashes.iter().map(|crash| crash.target_id).collect(),
                &newest_first_runs,
            )
            .await?;

        #[cfg(feature = "patch-to-proof")]
        let remediation_by_crash: HashMap<Uuid, RemediationOperationRecord> = {
            let mut records = HashMap::new();
            for crash in &crashes {
                if let Some(record) = store.latest_remediation_for_finding(crash.id).await? {
                    records.insert(crash.id, record);
                }
            }
            records
        };
        #[cfg(not(feature = "patch-to-proof"))]
        let remediation_by_crash: HashMap<Uuid, RemediationOperationRecord> = HashMap::new();

        let bug_key_by_crash = bug_keys_by_target(&crashes);
        let mut verdicts = self.crash_verdicts(&crashes).await;
        let reviews = crash_review_items(
            crashes.clone(),
            &targets,
            &remediation_by_crash,
            &crate::workbench::engine_by_run(&newest_first_runs),
        );
        let crash_by_id = crashes
            .into_iter()
            .map(|crash| (crash.id, crash))
            .collect::<HashMap<_, _>>();
        let mut items = Vec::with_capacity(reviews.len());
        for review in reviews {
            let crash_id = Uuid::parse_str(&review.crash_id).map_err(|error| {
                ClassifiedError::Storage(format!("decode retained crash id: {error}"))
            })?;
            let crash = crash_by_id.get(&crash_id).cloned().ok_or_else(|| {
                ClassifiedError::Storage(format!("review lost retained finding {crash_id}"))
            })?;
            let run = all_runs.get(&crash.run_id).ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "finding {} names missing run {}",
                    crash.id, crash.run_id
                ))
            })?;
            let target = targets.get(&crash.target_id).ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "finding {} names missing target {}",
                    crash.id, crash.target_id
                ))
            })?;
            let latest = latest_run_by_target.get(&target.id).map(|run| run.id) == Some(run.id);
            let target_selector = retained_run_target_selector(run, target)?;
            let crash_for_state = crash.clone();
            let item = FindingReviewItem {
                crash,
                project_root: run.project_root.clone(),
                target_id: target.id,
                target_symbol: target.symbol.clone(),
                target_selector,
                target_language: target.language,
                engine: run.engine,
                usage_review: crate::finding_proof::finding_usage_review_state(&crash_for_state),
                proof: review.proof,
                disposition: review.disposition,
                latest_scoped_actions_allowed: latest,
                latest_scoped_action_reason: (!latest).then(|| HISTORICAL_ACTION_REASON.to_owned()),
                bug_key: bug_key_by_crash
                    .get(&crash_id)
                    .cloned()
                    .unwrap_or_else(|| crash_id.to_string()),
                fault_statement: crate::finding_review::FaultStatement::of(&crash_for_state),
                verdict: verdicts.remove(&crash_id),
            };
            if matches_filter(&item, &filter) {
                items.push(item);
            }
        }
        Ok(items)
    }

    /// Resolve one finding by its persisted identity and require project ownership.
    pub async fn finding_review_for_project(
        &self,
        project: &Path,
        crash_id: Uuid,
    ) -> Result<FindingReviewItem, ClassifiedError> {
        let owner = self.crash_owner_for_project(project, crash_id).await?;
        let mut filter = FindingReviewFilter {
            run_id: Some(owner.run.id),
            disposition: FindingDispositionFilter::All,
            ..FindingReviewFilter::default()
        };
        filter.target_id = Some(owner.target.id);
        self.finding_review_queue(project, filter)
            .await?
            .into_iter()
            .find(|item| item.crash.id == owner.crash.id)
            .ok_or_else(|| ClassifiedError::Validation(format!("finding {crash_id} not found")))
    }

    /// Record or withdraw a person's decision that a held input-independent
    /// fault uses the target's API validly. Recording it releases the finding
    /// to SARIF and `DefectDojo`, so it takes the publication approval.
    ///
    /// # Errors
    /// Returns a validation error for a finding outside `project` or one that
    /// control replay does not show as input-independent.
    pub async fn finding_usage_review(
        &self,
        project: &Path,
        crash_id: Uuid,
        accepted: bool,
    ) -> Result<FindingReviewItem, ClassifiedError> {
        use crate::finding_proof::{finding_usage_review_state, FindingUsageReviewState};

        self.authorize_recorded(
            hf_guardrails::Action::PublishFindings {
                destination: "finding_usage_review".to_owned(),
            },
            "finding_usage_review",
            Some(project),
        )
        .await?;
        let owner = self.crash_owner_for_project(project, crash_id).await?;
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Validation("finding review requires persistent storage".to_owned())
        })?;
        {
            // Serialized with triage of this run, which rewrites the same row.
            let run_lock = self.triage_run_lock(owner.run.id);
            let _run_triage = run_lock.lock_owned().await;
            let mut crash = store.get_crash(crash_id).await?.ok_or_else(|| {
                ClassifiedError::Validation(format!("finding {crash_id} not found"))
            })?;
            let state = finding_usage_review_state(&crash);
            if state == FindingUsageReviewState::NotApplicable {
                return Err(ClassifiedError::Validation(format!(
                    "finding {crash_id} is not held for a usage review"
                )));
            }
            if accepted != (state == FindingUsageReviewState::Released) {
                let controls = crash.control_replay.as_mut().ok_or_else(|| {
                    ClassifiedError::Internal("held finding has no control evidence".to_owned())
                })?;
                controls.usage_review = accepted.then(|| hf_core::crash::CrashUsageReview {
                    version: 1,
                    input_sha256: controls.input_sha256.clone(),
                    binary_sha256: controls.binary_sha256.clone(),
                    reviewed_at: chrono::Utc::now(),
                });
                store.upsert_crash(&crash).await?;
            }
        }
        self.finding_review_for_project(project, crash_id).await
    }
}

fn matches_filter(item: &FindingReviewItem, filter: &FindingReviewFilter) -> bool {
    filter.target_id.is_none_or(|id| item.target_id == id)
        && filter.run_id.is_none_or(|id| item.crash.run_id == id)
        && match filter.disposition {
            FindingDispositionFilter::Open => item.disposition.disposition != Disposition::Resolved,
            FindingDispositionFilter::All => true,
            FindingDispositionFilter::Only(disposition) => {
                item.disposition.disposition == disposition
            }
        }
        && filter
            .origin
            .is_none_or(|origin| item.crash.origin == origin)
        && filter
            .severity
            .is_none_or(|severity| item.proof.casr_exploitability.determination == severity)
}
