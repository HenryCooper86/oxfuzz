//! Retained evidence: run history, artifacts, deletion, and export.

use std::path::{Path, PathBuf};

use chrono::Utc;
use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_core::harness::Harness;
use hf_storage::{RunKind, RunRecord, RunStatus, Store};
use uuid::Uuid;

use super::crash_inputs::collect_workspace_crash_inputs;
use super::guards::ensure_run_journal_durable;
use super::harness_workspace::{
    harness_binary_name, read_current_harness_id, read_current_harness_source,
};
use super::project_identity::retained_run_target_selector;
use super::project_identity::{
    canonical_project_root, project_lookup_identity, stored_project_matches,
};
use super::staging::quarantine_corpus_entry;
use super::workspace::{resolve_workspace_directory, run_output_relative, workspace_dir};
use super::{
    auto_revert_comparison_key, run_has_crash_evidence, ArtifactSummary, CoverageSample,
    RunDetailView, RunHistoryItem, RunTelemetryView, ServiceContainer,
};

/// One persisted corpus entry and the target that owns it.
#[derive(serde::Serialize)]
pub struct ProjectCorpusEntry {
    /// Target identity used for exact deletion.
    pub target_id: Uuid,
    /// Persisted corpus metadata.
    #[serde(flatten)]
    pub entry: hf_core::corpus::CorpusEntry,
}

impl ServiceContainer {
    /// Resolve durable metadata for routing one run's asynchronous output.
    ///
    /// # Errors
    /// Returns an error when the run or its retained ownership data is invalid.
    pub async fn run_owner(&self, run_id: Uuid) -> Result<super::RunOwnerView, ClassifiedError> {
        let run = self.run_record(run_id).await?;
        let target = if let Some(config) = &run.config {
            let store = self.store().ok_or_else(|| {
                ClassifiedError::Validation("run owner requires persistent storage".to_owned())
            })?;
            let Some(harness) = store
                .get_harness(config.harness_id)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            else {
                return Err(ClassifiedError::Validation(format!(
                    "run '{run_id}' references a missing harness"
                )));
            };
            let target = store
                .list_all_targets()
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?
                .into_iter()
                .find(|candidate| candidate.id == harness.target_id)
                .ok_or_else(|| {
                    ClassifiedError::Validation(format!(
                        "run '{run_id}' references a missing target"
                    ))
                })?;
            if !stored_project_matches(&target.project_root, Path::new(&run.project_root)) {
                return Err(ClassifiedError::Validation(format!(
                    "run '{run_id}' target belongs to another project"
                )));
            }
            Some(retained_run_target_selector(&run, &target)?)
        } else {
            None
        };
        Ok(super::RunOwnerView {
            run_id,
            project_root: run.project_root,
            target,
            engine: run.engine.as_str().to_owned(),
            kind: format!("{:?}", run.kind).to_ascii_lowercase(),
            status: format!("{:?}", run.status).to_ascii_lowercase(),
            started_at: run.started_at,
        })
    }

    /// Resolve the durable project owner of a run identifier.
    pub async fn run_project(&self, run_id: Uuid) -> Result<PathBuf, ClassifiedError> {
        Ok(PathBuf::from(self.run_record(run_id).await?.project_root))
    }

    pub(crate) async fn run_record(&self, run_id: Uuid) -> Result<RunRecord, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Validation("run history requires the persistent store".to_owned())
        })?;
        store
            .get_run(run_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .ok_or_else(|| ClassifiedError::Validation(format!("run '{run_id}' not found")))
    }

    async fn run_is_qualification_evidence(
        &self,
        store: &Store,
        run_id: Uuid,
    ) -> Result<bool, ClassifiedError> {
        Ok(store
            .list_all_harnesses()
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .into_iter()
            .any(|harness| {
                harness.smoke_run.as_ref().and_then(|smoke| smoke.run_id) == Some(run_id)
            }))
    }

    async fn ensure_run_is_not_qualification(
        &self,
        store: &Store,
        run_id: Uuid,
    ) -> Result<(), ClassifiedError> {
        if self.run_is_qualification_evidence(store, run_id).await? {
            return Err(ClassifiedError::Validation(format!(
                "run {run_id} is retained harness qualification evidence"
            )));
        }
        Ok(())
    }

    async fn run_evidence_root_locked(
        &self,
        store: &Store,
        run: &RunRecord,
    ) -> Result<Option<PathBuf>, ClassifiedError> {
        let Some(recorded) = run.evidence_dir.as_deref() else {
            return Ok(None);
        };
        let expected = run_output_relative(run.id);
        if Path::new(recorded) != expected {
            return Err(ClassifiedError::Validation(format!(
                "run {} has invalid evidence directory '{}'",
                run.id, recorded
            )));
        }
        let harness_id = run
            .config
            .as_ref()
            .map(|config| config.harness_id)
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "run {} has evidence but no harness attribution",
                    run.id
                ))
            })?;
        let harness = store.get_harness(harness_id).await?.ok_or_else(|| {
            ClassifiedError::Validation(format!("run {} evidence has no harness record", run.id))
        })?;
        let target = store
            .list_all_targets()
            .await?
            .into_iter()
            .find(|target| target.id == harness.target_id)
            .ok_or_else(|| {
                ClassifiedError::Validation(format!("run {} evidence has no target record", run.id))
            })?;
        let target_selector = retained_run_target_selector(run, &target)?;
        let workspace = workspace_dir(Path::new(&run.project_root), &target_selector);
        let relative_root = PathBuf::from("runs").join(run.id.to_string());
        let candidate = workspace.join(&relative_root);
        match std::fs::symlink_metadata(&candidate) {
            Ok(metadata) if metadata.file_type().is_dir() => {
                resolve_workspace_directory(&workspace, &relative_root).map(Some)
            }
            Ok(_) => Err(ClassifiedError::Validation(format!(
                "run {} evidence root is not a regular directory: {}",
                run.id,
                candidate.display()
            ))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(ClassifiedError::Validation(format!(
                "inspect run {} evidence root: {error}",
                run.id
            ))),
        }
    }

    /// Recover terminal figures a finished run stored before the engine's own
    /// statistics file was read in full: the execution total (AFL++
    /// `execs_done`, honggfuzz `total_exec`) and, for honggfuzz, the
    /// saved-crash counter where the stored count was the 1024-file ingest
    /// cap. The recovered figures are written back, so each run is repaired
    /// once. Runs without retained statistics are left as recorded.
    pub(crate) async fn recover_retained_figures(&self, store: &Store, run: &mut RunRecord) {
        if run.execs_total.is_some()
            || !run_has_crash_evidence(run.status)
            || !matches!(run.engine, EngineKind::AflPlusPlus | EngineKind::Honggfuzz)
            || self.active_run_ids().contains(&run.id)
        {
            return;
        }
        // An unresolvable or missing evidence root (deleted workspace, legacy
        // layout) leaves the run as recorded; history still lists it.
        let root = match self.run_evidence_root_locked(store, run).await {
            Ok(Some(root)) => root,
            Ok(None) => return,
            Err(error) => {
                tracing::debug!(run_id = %run.id, %error, "run figures not recoverable");
                return;
            }
        };
        let Some(figures) = super::engine_figures::read_async(run.engine, root.join("out")).await
        else {
            return;
        };
        let Some(total) = figures.execs_total else {
            return;
        };
        let crashes = run
            .crash_count
            .unwrap_or(0)
            .max(figures.saved_crashes.unwrap_or(0));
        let edges = match (run.edges, figures.edges) {
            (Some(recorded), Some(reported)) => Some(recorded.max(reported)),
            (recorded, reported) => recorded.or(reported),
        };
        let stats = hf_storage::RunStats {
            edges,
            execs_per_sec: run.execs,
            execs_total: Some(total),
            crashes,
        };
        if let Err(error) = store.set_run_stats(run.id, &stats).await {
            tracing::warn!(run_id = %run.id, %error, "recovered run figures were not stored");
            return;
        }
        run.edges = edges;
        run.execs_total = Some(total);
        run.crash_count = Some(crashes);
    }

    /// Run history for a project (or all projects when `None`), newest first,
    /// enriched with the crash count per run. Powers the Runs history view.
    pub async fn run_history(
        &self,
        project: Option<&Path>,
    ) -> Result<Vec<RunHistoryItem>, ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(Vec::new());
        };
        let canonical_project = project.map(project_lookup_identity);
        let mut runs = store
            .list_runs(None)
            .await?
            .into_iter()
            .filter(|run| {
                canonical_project.as_ref().is_none_or(|canonical| {
                    stored_project_matches(Path::new(&run.project_root), canonical)
                })
            })
            .collect::<Vec<_>>();
        for run in &mut runs {
            self.recover_retained_figures(store, run).await;
        }
        // The fallback must feed the same deduped view every other crash
        // surface (report, SARIF, DefectDojo) reports, or a legacy run's
        // history count silently exceeds its own triaged findings. Dedup is
        // scoped per run: the same stack signature surfacing in two different
        // runs is one finding in each, so the rows are grouped by run_id
        // before `hf_crash::dedup` collapses each group -- collapsing across
        // runs first would steal the second run's representative.
        let crashes = store.list_all_crashes().await?;
        let harnesses: std::collections::HashMap<Uuid, Harness> = store
            .list_all_harnesses()
            .await?
            .into_iter()
            .map(|h| (h.id, h))
            .collect();
        let targets: std::collections::HashMap<Uuid, hf_core::target::TargetCandidate> = store
            .list_all_targets()
            .await?
            .into_iter()
            .map(|t| (t.id, t))
            .collect();
        let mut by_run: std::collections::HashMap<Uuid, Vec<hf_core::crash::Crash>> =
            std::collections::HashMap::new();
        for crash in crashes {
            by_run.entry(crash.run_id).or_default().push(crash);
        }
        let mut crashes_by_run: std::collections::HashMap<Uuid, usize> =
            std::collections::HashMap::new();
        for (run_id, group) in by_run {
            crashes_by_run.insert(run_id, hf_crash::dedup(group).len());
        }
        let mut items: Vec<RunHistoryItem> = runs
            .into_iter()
            .map(|r| {
                let target_id = r
                    .config
                    .as_ref()
                    .and_then(|cfg| harnesses.get(&cfg.harness_id))
                    .map(|h| h.target_id);
                let candidate = target_id.and_then(|id| targets.get(&id));
                let target = candidate.map(|target| target.symbol.clone());
                let target_selector = candidate.map(super::qualified_target_selector);
                // Presentation layers use this opaque key to compare a run only
                // with an experiment that has the same target, engine, budget,
                // sanitizer, corpus, environment, and engine arguments.
                let comparison_key = match (
                    r.status,
                    r.kind,
                    target_id,
                    r.config.as_ref(),
                    r.context_rev.as_deref(),
                ) {
                    (RunStatus::Done, RunKind::Campaign, Some(id), Some(cfg), Some(context)) => {
                        Some(auto_revert_comparison_key(id, cfg, context))
                    }
                    _ => None,
                };
                let duration_secs = r
                    .ended_at
                    .map(|end| (end - r.started_at).num_seconds().max(0));
                let requested_duration_secs = r
                    .config
                    .as_ref()
                    .and_then(|config| config.duration)
                    .map(|duration| duration.as_secs());
                let crashes = run_crash_count(&r, crashes_by_run.get(&r.id).copied());
                // An unfinished run has no elapsed time to fall short with.
                let elapsed = r
                    .ended_at
                    .and_then(|end| (end - r.started_at).to_std().ok())
                    .unwrap_or(std::time::Duration::MAX);
                let stopped_at_first_crash = r.config.as_ref().is_some_and(|config| {
                    super::stopped_at_first_crash(
                        r.engine,
                        config.max_cpus,
                        config.duration,
                        crashes as u64,
                        r.status == hf_storage::RunStatus::Done,
                        elapsed,
                    )
                });
                RunHistoryItem {
                    target_id,
                    requested_duration_secs,
                    stopped_at_first_crash,
                    target_selector,
                    id: r.id.to_string(),
                    project_root: r.project_root,
                    target,
                    comparison_key,
                    kind: format!("{:?}", r.kind),
                    engine: format!("{:?}", r.engine),
                    status: format!("{:?}", r.status),
                    started_at: r.started_at.to_rfc3339(),
                    ended_at: r.ended_at.map(|t| t.to_rfc3339()),
                    duration_secs,
                    crashes,
                    edges: r.edges,
                    // A finished run with a zero rate never measured one
                    // (libFuzzer reports none for a run that ends inside its
                    // first second); unknown is not zero executions a second.
                    execs: r.execs.filter(|rate| *rate > 0.0),
                    execs_total: r.execs_total,
                    harness_rev: r.harness_rev,
                    binary_rev: r.binary_rev,
                    evidence_dir: r.evidence_dir,
                }
            })
            .collect();
        items.sort_by(|a, b| b.started_at.cmp(&a.started_at));
        Ok(items)
    }

    /// Resolve a user-supplied run identifier -- a full UUID, or an unambiguous
    /// prefix of one (the short form `runs list` prints) -- to the durable run
    /// id. Resolution is service-side so every entrypoint rejects an unknown or
    /// ambiguous id the same way.
    ///
    /// # Errors
    /// Returns a [`ClassifiedError`] validation error when no store is
    /// configured, the input is empty, no run matches, or a prefix matches
    /// more than one run; a storage error when the lookup itself fails.
    pub async fn resolve_run_id(&self, id_or_prefix: &str) -> Result<Uuid, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Validation(
                "run id resolution requires the persistent store".to_owned(),
            )
        })?;
        let candidate = id_or_prefix.trim();
        if candidate.is_empty() {
            return Err(ClassifiedError::Validation(
                "run id must not be empty".to_owned(),
            ));
        }
        if let Ok(id) = Uuid::parse_str(candidate) {
            return match store
                .get_run(id)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            {
                Some(_) => Ok(id),
                None => Err(ClassifiedError::Validation(format!("run '{id}' not found"))),
            };
        }
        let prefix = candidate.to_ascii_lowercase();
        let matches: Vec<Uuid> = store
            .list_runs(None)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .into_iter()
            .map(|run| run.id)
            .filter(|id| id.to_string().starts_with(&prefix))
            .collect();
        match matches.len() {
            0 => Err(ClassifiedError::Validation(format!(
                "no run id matches '{candidate}'"
            ))),
            1 => Ok(matches[0]),
            count => Err(ClassifiedError::Validation(format!(
                "run id prefix '{candidate}' is ambiguous: {count} runs match; use more characters"
            ))),
        }
    }

    /// One run's detail view: the enriched history row (target, engine,
    /// lifecycle, terminal metrics) plus whether this process owns the run's
    /// cancellation token and the latest retained live telemetry snapshot.
    ///
    /// The history row comes from [`Self::run_history`] so `runs status` and
    /// `runs list` can never disagree about a run.
    ///
    /// # Errors
    /// Returns a [`ClassifiedError`] when the id is unknown or ambiguous (see
    /// [`Self::resolve_run_id`]) or the underlying reads fail.
    pub async fn run_detail(&self, id_or_prefix: &str) -> Result<RunDetailView, ClassifiedError> {
        let id = self.resolve_run_id(id_or_prefix).await?;
        let item = self
            .run_history(None)
            .await?
            .into_iter()
            .find(|item| item.id == id.to_string())
            .ok_or_else(|| ClassifiedError::Validation(format!("run '{id}' not found")))?;
        // resolve_run_id proved the row exists; a `None` here means the row was
        // deleted between the two reads, which is indistinguishable from "never
        // existed" for the caller.
        let Some(control) = self.run_control_status(id).await? else {
            return Err(ClassifiedError::Validation(format!("run '{id}' not found")));
        };
        let telemetry = match self.store() {
            Some(store) => store
                .run_telemetry(id)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?
                .map(RunTelemetryView::from),
            None => None,
        };
        Ok(RunDetailView {
            run: item,
            active_in_this_process: control.active,
            telemetry,
        })
    }

    /// The intra-run coverage/throughput curve for a run (empty if none was
    /// recorded, e.g. runs from before this was captured).
    pub async fn run_coverage_series(
        &self,
        run_id: &str,
    ) -> Result<Vec<CoverageSample>, ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(Vec::new());
        };
        let id = Uuid::parse_str(run_id)
            .map_err(|error| ClassifiedError::Validation(format!("bad run id: {error}")))?;
        let Some(json) = store.run_samples(id).await? else {
            return Ok(Vec::new());
        };
        serde_json::from_str(&json)
            .map_err(|error| ClassifiedError::Storage(format!("decode run samples: {error}")))
    }

    /// The harness source a run used, for diffing revisions (empty if none was
    /// recorded).
    pub async fn run_harness_source(&self, run_id: &str) -> Result<String, ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(String::new());
        };
        let id = Uuid::parse_str(run_id)
            .map_err(|error| ClassifiedError::Validation(format!("bad run id: {error}")))?;
        Ok(store.run_harness_source(id).await?.unwrap_or_default())
    }

    /// Delete a single run and the crashes it produced.
    ///
    /// # Errors
    /// Returns a typed retention refusal or the existing classified failure.
    pub async fn delete_run(&self, run_id: &str) -> Result<(), crate::RunHistoryError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.delete_run_locked(run_id).await
    }

    async fn delete_run_locked(&self, run_id: &str) -> Result<(), crate::RunHistoryError> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| ClassifiedError::Validation("no database configured".to_owned()))?;
        let id = Uuid::parse_str(run_id)
            .map_err(|error| ClassifiedError::Validation(format!("bad run id: {error}")))?;
        let run = store
            .get_run(id)
            .await?
            .ok_or_else(|| ClassifiedError::Validation(format!("run not found: {id}")))?;
        if !run_has_crash_evidence(run.status) || self.active_run_ids().contains(&id) {
            return Err(ClassifiedError::Validation(format!(
                "run {id} is still active and cannot be deleted"
            ))
            .into());
        }
        self.ensure_run_is_not_qualification(store, id).await?;
        // The row is what locates the evidence directory, so the directory goes
        // first: a failure here leaves the row to retry from.
        let evidence_root = self.run_evidence_root_locked(store, &run).await?;
        remove_run_evidence_roots(evidence_root.into_iter().collect())?;
        store
            .delete_run(run_id)
            .await
            .map_err(|error| crate::RunHistoryError::deleting(&error))?;
        Ok(())
    }

    /// Clear every persisted run and the crashes it produced (Run History).
    ///
    /// A run that is active or is a harness's qualification evidence is kept,
    /// and the outcome names it and says why.
    ///
    /// # Errors
    /// Returns a typed retention refusal or the existing classified failure.
    pub async fn clear_all_runs(&self) -> Result<crate::RunClearOutcome, crate::RunHistoryError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.clear_all_runs_locked().await
    }

    /// Clear the runs of one project, keeping what [`Self::clear_all_runs`]
    /// keeps.
    ///
    /// # Errors
    /// Returns a typed retention refusal or the existing classified failure.
    pub async fn clear_project_runs(
        &self,
        project: &Path,
    ) -> Result<crate::RunClearOutcome, crate::RunHistoryError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| ClassifiedError::Validation("no database configured".to_owned()))?;
        let identity = project_lookup_identity(project);
        let runs: Vec<_> = store
            .list_runs(None)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .into_iter()
            .filter(|run| stored_project_matches(Path::new(&run.project_root), &identity))
            .collect();
        self.clear_runs_locked(store, runs, false).await
    }

    async fn clear_all_runs_locked(
        &self,
    ) -> Result<crate::RunClearOutcome, crate::RunHistoryError> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| ClassifiedError::Validation("no database configured".to_owned()))?;
        let runs = store
            .list_runs(None)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        self.clear_runs_locked(store, runs, true).await
    }

    async fn clear_runs_locked(
        &self,
        store: &Store,
        runs: Vec<RunRecord>,
        every_project: bool,
    ) -> Result<crate::RunClearOutcome, crate::RunHistoryError> {
        let (deletable, kept) = self.split_kept_runs(store, runs).await?;
        let evidence_roots = self.run_clear_evidence_roots(store, &deletable).await?;
        let run_ids: Vec<_> = deletable.iter().map(|run| run.id).collect();
        remove_run_evidence_roots(evidence_roots)?;
        // The whole-table clear also drops crash rows no run owns, so it
        // stays the path whenever nothing has to be kept.
        let cleared = if every_project && kept.is_empty() {
            store.clear_all_runs().await
        } else {
            store.clear_runs_by_id(&run_ids).await
        };
        cleared.map_err(|error| crate::RunHistoryError::clearing(&error))?;
        Ok(crate::RunClearOutcome {
            cleared: run_ids.len(),
            kept,
        })
    }

    /// Separate the runs a clear may delete from those it must leave.
    async fn split_kept_runs(
        &self,
        store: &Store,
        runs: Vec<RunRecord>,
    ) -> Result<(Vec<RunRecord>, Vec<crate::KeptRun>), crate::RunHistoryError> {
        let active = self.active_run_ids();
        let mut deletable = Vec::with_capacity(runs.len());
        let mut kept = Vec::new();
        for run in runs {
            let reason = if !run_has_crash_evidence(run.status) || active.contains(&run.id) {
                Some(crate::KeptRunReason::Active)
            } else if self.run_is_qualification_evidence(store, run.id).await? {
                Some(crate::KeptRunReason::QualificationEvidence)
            } else {
                None
            };
            match reason {
                Some(reason) => kept.push(crate::KeptRun {
                    run_id: run.id,
                    reason,
                }),
                None => deletable.push(run),
            }
        }
        Ok((deletable, kept))
    }

    async fn run_clear_evidence_roots(
        &self,
        store: &Store,
        runs: &[RunRecord],
    ) -> Result<Vec<PathBuf>, crate::RunHistoryError> {
        let mut evidence_roots = Vec::new();
        for run in runs {
            if let Some(root) = self.run_evidence_root_locked(store, run).await? {
                evidence_roots.push(root);
            }
        }
        Ok(evidence_roots)
    }

    /// Runs interrupted by an app crash/quit, awaiting recovery.
    #[must_use]
    pub fn interrupted_runs(&self) -> Vec<crate::recovery::InterruptedRun> {
        self.run_journal.interrupted()
    }

    /// Dismiss an interrupted run from the recovery list.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when the recovery journal cannot durably
    /// record the dismissal.
    pub fn dismiss_interrupted_run(&self, run_id: &str) -> Result<(), ClassifiedError> {
        ensure_run_journal_durable(&self.run_journal)?;
        self.run_journal.dismiss(run_id);
        ensure_run_journal_durable(&self.run_journal)
    }

    /// A cheap snapshot of a target's on-disk artifacts (compiled harness,
    /// corpus size, crash inputs) for the Info panel. Pure filesystem reads --
    /// no sandbox, no LLM. Fields are `None` when unobservable, never a
    /// fabricated zero.
    #[must_use]
    pub fn artifact_summary(&self, project: &Path, target: &str) -> ArtifactSummary {
        // A workspace cleanup holding the write lease makes every on-disk
        // observation unknown: reporting zeros here showed an empty target
        // in the Info panel during any concurrent scan/run/cleanup.
        let Ok(_workspace_operation) = Self::try_acquire_workspace_operation_now() else {
            return ArtifactSummary {
                harness_built: None,
                corpus_count: None,
                crash_count: None,
            };
        };
        let workspace = workspace_dir(project, target);
        let harness_built = workspace.join(harness_binary_name(target)).exists();
        let corpus_count = match hf_corpus::list(&workspace.join("corpus")) {
            Ok(corpus) => Some(corpus.entries.len()),
            // An unreadable corpus root leaves the count unknown; the harness
            // and crash observations beside it stay measured, and the warn
            // names the failure a `None` alone would hide.
            Err(error) => {
                tracing::warn!(
                    corpus = %workspace.join("corpus").display(),
                    %error,
                    "artifact summary could not list the corpus"
                );
                None
            }
        };
        let crash_count = collect_workspace_crash_inputs(&workspace).len();
        ArtifactSummary {
            harness_built: Some(harness_built),
            corpus_count,
            crash_count: Some(crash_count),
        }
    }

    /// Every crash persisted to the store, across all targets and runs.
    ///
    /// This is the correct source for a browse-all artifacts view: it returns
    /// crashes already ingested by triage regardless of which target's workspace
    /// they came from, rather than re-scanning a single (possibly wrong) target
    /// workspace. Returns an empty list when no database is configured.
    pub async fn all_crashes(&self) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        match self.store.as_ref() {
            Some(store) => Ok(store.list_all_crashes().await?),
            None => Ok(Vec::new()),
        }
    }

    /// Persisted crashes whose target belongs to one project.
    pub async fn project_crashes(
        &self,
        project: &Path,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(Vec::new());
        };
        let targets = self.project_target_ids(project).await?;
        Ok(store
            .list_all_crashes()
            .await?
            .into_iter()
            .filter(|crash| targets.contains(&crash.target_id))
            .collect())
    }

    /// Delete a single crash reproducer by id.
    ///
    /// # Errors
    /// Returns `ClassifiedError` on a storage failure.
    pub async fn delete_crash(&self, crash_id: &str) -> Result<(), ClassifiedError> {
        if let Some(store) = self.store.as_ref() {
            store
                .delete_crash(crash_id)
                .await
                .map_err(|e| ClassifiedError::Internal(format!("delete crash: {e}")))?;
        }
        Ok(())
    }

    /// Delete a crash only when its run and target belong to the project.
    ///
    /// # Errors
    /// Returns `ClassifiedError` for an invalid ID, ownership mismatch, or storage failure.
    pub async fn delete_project_crash(
        &self,
        project: &Path,
        crash_id: &str,
    ) -> Result<(), ClassifiedError> {
        let id = Uuid::parse_str(crash_id)
            .map_err(|error| ClassifiedError::Validation(format!("bad crash id: {error}")))?;
        self.ensure_crash_owned_by_project(project, id).await?;
        self.delete_crash(crash_id).await
    }

    /// Every corpus entry persisted to the store, across all targets.
    ///
    /// The browse-all counterpart to [`Self::corpus_list`] (which is scoped to a
    /// single target's on-disk corpus). Returns an empty list when no database
    /// is configured.
    pub async fn all_corpus_entries(
        &self,
    ) -> Result<Vec<hf_core::corpus::CorpusEntry>, ClassifiedError> {
        match self.store.as_ref() {
            Some(store) => Ok(store.list_all_corpus_entries().await?),
            None => Ok(Vec::new()),
        }
    }

    /// Persisted corpus entries whose target belongs to one project.
    pub async fn project_corpus_entries(
        &self,
        project: &Path,
    ) -> Result<Vec<hf_core::corpus::CorpusEntry>, ClassifiedError> {
        Ok(self
            .project_corpus_entries_with_targets(project)
            .await?
            .into_iter()
            .map(|item| item.entry)
            .collect())
    }

    /// Persisted corpus entries and target IDs for one project.
    pub async fn project_corpus_entries_with_targets(
        &self,
        project: &Path,
    ) -> Result<Vec<ProjectCorpusEntry>, ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(Vec::new());
        };
        let targets = self.project_target_ids(project).await?;
        Ok(store
            .list_all_corpus_entries_with_targets()
            .await?
            .into_iter()
            .filter(|(target_id, _)| targets.contains(target_id))
            .map(|(target_id, entry)| ProjectCorpusEntry { target_id, entry })
            .collect())
    }

    async fn project_target_ids(
        &self,
        project: &Path,
    ) -> Result<std::collections::HashSet<Uuid>, ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(std::collections::HashSet::new());
        };
        let identity = project_lookup_identity(project);
        Ok(store
            .list_all_targets()
            .await?
            .into_iter()
            .filter(|target| stored_project_matches(&target.project_root, &identity))
            .map(|target| target.id)
            .collect())
    }

    /// Delete one exact persisted corpus entry and its managed file.
    ///
    /// # Errors
    /// Returns `ClassifiedError` on a storage failure.
    pub async fn delete_corpus_entry(
        &self,
        sha256: &str,
        expected_path: &Path,
    ) -> Result<(), ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let Some(store) = self.store.as_ref() else {
            return Ok(());
        };
        let mut matches = store
            .list_all_corpus_entries_with_targets()
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .into_iter()
            .filter(|(_, entry)| entry.sha256 == sha256 && entry.path == expected_path);
        let (target_id, entry) = matches.next().ok_or_else(|| {
            ClassifiedError::Validation(format!("corpus entry not found: {sha256}"))
        })?;
        if matches.next().is_some() {
            return Err(ClassifiedError::Validation(format!(
                "corpus entry identity is ambiguous: {sha256} at {}",
                expected_path.display()
            )));
        }

        delete_corpus_entry_record(store, target_id, &entry).await
    }

    /// Delete one project's corpus entry using its persisted target and digest.
    ///
    /// # Errors
    /// Returns `ClassifiedError` for a missing target or entry, ownership
    /// mismatch, unsafe managed file, or storage failure.
    pub async fn delete_project_corpus_entry(
        &self,
        project: &Path,
        target_id: Uuid,
        sha256: &str,
    ) -> Result<(), ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| ClassifiedError::Validation("no database configured".to_owned()))?;
        if !self.project_target_ids(project).await?.contains(&target_id) {
            return Err(ClassifiedError::Validation(format!(
                "target {target_id} does not belong to the selected project"
            )));
        }
        let entry = store
            .list_corpus_entries(target_id)
            .await?
            .into_iter()
            .find(|entry| entry.sha256 == sha256)
            .ok_or_else(|| {
                ClassifiedError::Validation(format!("corpus entry not found: {sha256}"))
            })?;
        delete_corpus_entry_record(store, target_id, &entry).await
    }

    /// Clear every persisted crash and corpus entry (the Artifacts browser).
    ///
    /// # Errors
    /// Returns `ClassifiedError` on a storage failure.
    pub async fn clear_all_artifacts(&self) -> Result<(), ClassifiedError> {
        if let Some(store) = self.store.as_ref() {
            store
                .clear_all_artifacts()
                .await
                .map_err(|e| ClassifiedError::Internal(format!("clear artifacts: {e}")))?;
        }
        Ok(())
    }

    /// Clear persisted crash and corpus rows belonging to one project.
    ///
    /// # Errors
    /// Returns `ClassifiedError` on a storage failure.
    pub async fn clear_project_artifacts(&self, project: &Path) -> Result<(), ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let Some(store) = self.store.as_ref() else {
            return Ok(());
        };
        let targets = self.project_target_ids(project).await?;
        let target_ids: Vec<_> = targets.into_iter().collect();
        store.clear_artifacts_for_targets(&target_ids).await?;
        Ok(())
    }

    /// A JSON bundle of a project's persisted fuzzing data (targets, runs,
    /// harnesses, crashes, corpus) for hand-off to other tools. Scoped by
    /// project; pass `None` to export everything.
    pub async fn export_project_data(
        &self,
        project: Option<&Path>,
    ) -> Result<serde_json::Value, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let Some(store) = self.store.as_ref() else {
            return Ok(serde_json::json!({ "error": "no database configured" }));
        };
        let canonical_project = project.map(canonical_project_root).transpose()?;
        let key = canonical_project
            .as_ref()
            .map(|path| path.to_string_lossy().to_string());
        let targets = store.list_all_targets().await?;
        let scoped_targets: Vec<_> = match canonical_project.as_ref() {
            Some(canonical) => targets
                .into_iter()
                .filter(|target| stored_project_matches(&target.project_root, canonical))
                .collect(),
            None => targets,
        };
        let target_ids: std::collections::HashSet<Uuid> =
            scoped_targets.iter().map(|t| t.id).collect();
        let harnesses: Vec<_> = store
            .list_all_harnesses()
            .await?
            .into_iter()
            .filter(|h| key.is_none() || target_ids.contains(&h.target_id))
            .collect();
        let crashes: Vec<_> = store
            .list_all_crashes()
            .await?
            .into_iter()
            .filter(|c| key.is_none() || target_ids.contains(&c.target_id))
            .collect();
        let corpus: Vec<_> = store
            .list_all_corpus_entries_with_targets()
            .await?
            .into_iter()
            .filter(|(target_id, _)| key.is_none() || target_ids.contains(target_id))
            .map(|(_, entry)| entry)
            .collect();
        let runs = self.run_history(canonical_project.as_deref()).await?;
        let evidence: Vec<_> = scoped_targets
            .iter()
            .map(|target| {
                let workspace = exported_workspace(target);
                serde_json::json!({
                    "target_id": target.id,
                    "target": target.symbol,
                    "workspace": workspace,
                    "active_harness_id": read_current_harness_id(&workspace),
                    "active_harness_source": read_current_harness_source(&workspace),
                    "binary": workspace.join(harness_binary_name(&target.symbol)),
                    "binary_present": workspace.join(harness_binary_name(&target.symbol)).is_file(),
                    "corpus_dir": workspace.join("corpus"),
                    "run_evidence_root": workspace.join("runs"),
                    "legacy_crash_dir": workspace.join("out"),
                })
            })
            .collect();
        Ok(serde_json::json!({
            "schema": "oxfuzz.export.v2",
            "generated_at": Utc::now().to_rfc3339(),
            "tool_version": env!("CARGO_PKG_VERSION"),
            "project": key,
            "targets": scoped_targets,
            "harnesses": harnesses,
            "crashes": crashes,
            "corpus": corpus,
            "runs": runs,
            "evidence": evidence,
        }))
    }
}

/// The workspace of an exported target: under its file-qualified selector when
/// that workspace exists, otherwise under the bare symbol of workspaces made
/// before targets were file-qualified. Two targets sharing a symbol are told
/// apart only by the qualified spelling.
fn exported_workspace(target: &hf_core::target::TargetCandidate) -> PathBuf {
    let qualified = workspace_dir(
        &target.project_root,
        &super::project_identity::qualified_target_selector(target),
    );
    if qualified.is_dir() {
        qualified
    } else {
        workspace_dir(&target.project_root, &target.symbol)
    }
}

async fn delete_corpus_entry_record(
    store: &Store,
    target_id: Uuid,
    entry: &hf_core::corpus::CorpusEntry,
) -> Result<(), ClassifiedError> {
    let quarantined = quarantine_corpus_entry(&entry.path, &entry.sha256)?;
    if let Err(error) = store.delete_corpus_entry(target_id, &entry.sha256).await {
        if let Some(quarantined) = quarantined {
            std::fs::rename(&quarantined, &entry.path).map_err(|restore_error| {
                ClassifiedError::Internal(format!(
                    "delete corpus entry failed: {error}; restore failed: {restore_error}"
                ))
            })?;
        }
        return Err(ClassifiedError::Storage(error.to_string()));
    }
    if let Some(quarantined) = quarantined {
        if let Err(error) = std::fs::remove_file(&quarantined) {
            tracing::warn!(
                path = %quarantined.display(),
                "deleted corpus row but could not remove quarantined file: {error}"
            );
        }
    }
    Ok(())
}

fn remove_run_evidence_roots(roots: Vec<PathBuf>) -> Result<(), ClassifiedError> {
    for root in roots {
        match std::fs::remove_dir_all(&root) {
            Ok(()) => {}
            // A retry after a partial removal finds the directory already gone.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(ClassifiedError::Internal(format!(
                    "remove run evidence {}: {error}",
                    root.display()
                )));
            }
        }
    }
    Ok(())
}

/// How many crashes a run produced, for every surface that lists runs.
///
/// The engine's recorded count comes first: it exists as soon as the run ends,
/// before any triage. `triaged` is the deduplicated crash rows attributed to
/// the run, the only evidence for runs recorded before counts were persisted.
pub(crate) fn run_crash_count(run: &hf_storage::RunRecord, triaged: Option<usize>) -> usize {
    run.crash_count.map_or_else(
        || triaged.unwrap_or(0),
        // A count beyond usize cannot occur on a supported target; saturate.
        |count| usize::try_from(count).unwrap_or(usize::MAX),
    )
}

#[cfg(test)]
mod project_artifact_tests {
    use std::sync::Arc;

    use chrono::Utc;
    use hf_core::corpus::{CorpusEntry, CorpusSource};
    use hf_core::crash::{Crash, CrashKind, CrashOrigin};
    use hf_core::target::{
        InputSurface, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
    };
    use hf_storage::{RunRecord, RunStatus, Store};
    use uuid::Uuid;

    use super::ServiceContainer;

    #[tokio::test]
    async fn project_artifact_reads_exclude_other_projects() {
        let directory = tempfile::tempdir().unwrap();
        let approved = directory.path().join("approved");
        let outside = directory.path().join("outside");
        std::fs::create_dir(&approved).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let store = Arc::new(
            Store::connect(directory.path().join("records.db"))
                .await
                .unwrap(),
        );
        let mut expected_crash = None;
        let mut expected_corpus = None;
        let mut run_ids = Vec::new();
        let mut crash_records = Vec::new();

        for (index, project) in [&approved, &outside].into_iter().enumerate() {
            let target = TargetCandidate {
                id: Uuid::new_v4(),
                project_root: project.clone(),
                language: TargetLanguage::C,
                symbol: format!("parse_{index}"),
                kind: TargetKind::Parser,
                location: SourceLocation {
                    file: project.join("parser.c"),
                    line: 1,
                    col: 1,
                    end_line: None,
                    end_col: None,
                },
                signature: None,
                input_surface: InputSurface::Bytes,
                complexity: 1,
                fit_score: 1.0,
                sanitizers: Vec::new(),
                rationale: "fixture".to_owned(),
                reachable_functions: Vec::new(),
                accumulated_complexity: 1,
            };
            store.upsert_target(&target, Utc::now()).await.unwrap();
            let mut run = RunRecord::new(
                project.to_string_lossy(),
                hf_core::engine::EngineKind::LibFuzzer,
                None,
                Utc::now(),
            );
            run.status = if index == 0 {
                RunStatus::Done
            } else {
                RunStatus::Pending
            };
            store.insert_run(&run).await.unwrap();
            run_ids.push(run.id);
            let crash = Crash {
                control_replay: None,
                fault: None,
                source_excerpts: Vec::new(),
                reproduction: None,
                id: Uuid::new_v4(),
                run_id: run.id,
                target_id: target.id,
                input_path: project.join("crash"),
                stack_signature: format!("signature_{index}"),
                kind: CrashKind::Asan,
                summary: "fixture".to_owned(),
                minimized: false,
                bug_report: None,
                casr: None,
                origin: CrashOrigin::Unknown,
            };
            store.upsert_crash(&crash).await.unwrap();
            crash_records.push(crash.clone());
            let corpus = CorpusEntry {
                path: project.join("seed"),
                sha256: format!("sha_{index}"),
                size: 1,
                source: CorpusSource::Seed,
                coverage_hash: None,
            };
            store.upsert_corpus_entry(target.id, &corpus).await.unwrap();
            if index == 0 {
                expected_crash = Some(crash.id);
                expected_corpus = Some(corpus.sha256);
            }
        }

        let service = ServiceContainer::stubbed().with_store(Arc::clone(&store));
        let crashes = service.project_crashes(&approved).await.unwrap();
        let corpus = service.project_corpus_entries(&approved).await.unwrap();
        assert_eq!(crashes.len(), 1);
        assert_eq!(crashes[0].id, expected_crash.unwrap());
        assert_eq!(corpus.len(), 1);
        assert_eq!(corpus[0].sha256, expected_corpus.unwrap());

        assert!(service
            .delete_project_crash(&approved, &crash_records[1].id.to_string())
            .await
            .is_err());
        assert!(store
            .get_crash(crash_records[1].id)
            .await
            .unwrap()
            .is_some());
        service
            .delete_project_crash(&approved, &crash_records[0].id.to_string())
            .await
            .unwrap();
        assert!(store
            .get_crash(crash_records[0].id)
            .await
            .unwrap()
            .is_none());
        store.upsert_crash(&crash_records[0]).await.unwrap();

        service.clear_project_artifacts(&approved).await.unwrap();
        assert!(service.project_crashes(&approved).await.unwrap().is_empty());
        assert!(service
            .project_corpus_entries(&approved)
            .await
            .unwrap()
            .is_empty());
        assert_eq!(service.project_crashes(&outside).await.unwrap().len(), 1);
        assert_eq!(
            service
                .project_corpus_entries(&outside)
                .await
                .unwrap()
                .len(),
            1
        );

        service.clear_project_runs(&approved).await.unwrap();
        assert!(store.get_run(run_ids[0]).await.unwrap().is_none());
        assert!(store.get_run(run_ids[1]).await.unwrap().is_some());
    }
}

#[cfg(test)]
mod workspace_lease_tests {
    use std::path::PathBuf;
    use std::sync::{Arc, OnceLock};
    use std::time::Duration;

    use chrono::Utc;
    use hf_core::engine::{EngineKind, FuzzRunConfig};
    use hf_core::harness::{BuildCommand, Harness, HarnessStatus};
    use hf_core::target::{
        InputSurface, Sanitizer, SourceLocation, TargetCandidate, TargetKind, TargetLanguage,
    };
    use hf_storage::{RunRecord, RunStatus, Store};
    use uuid::Uuid;

    use super::super::workspace::{workspace_dir, workspace_operation_gate, workspace_root};
    use super::ServiceContainer;

    fn install_workspace() {
        static ROOT: OnceLock<PathBuf> = OnceLock::new();
        let root = ROOT.get_or_init(|| {
            let root = std::env::temp_dir().join(format!("oxfuzz-history-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let canonical = std::fs::canonicalize(&root).unwrap();
            std::fs::write(
                canonical.join(".oxfuzz-workspace.json"),
                serde_json::to_vec(&serde_json::json!({
                    "application": "oxfuzz",
                    "version": 1,
                    "canonical_root": canonical,
                }))
                .unwrap(),
            )
            .unwrap();
            canonical
        });
        std::env::set_var("HF_WORKSPACE_DIR", root);
    }

    async fn fixture() -> (ServiceContainer, Arc<Store>, RunRecord, PathBuf) {
        install_workspace();
        let directory = tempfile::tempdir().unwrap();
        let project = directory.keep().join(format!("project-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&project).unwrap();
        let store = Arc::new(Store::connect(project.join("history.db")).await.unwrap());
        let target = TargetCandidate {
            id: Uuid::new_v4(),
            project_root: project.clone(),
            symbol: "parse_history".to_owned(),
            language: TargetLanguage::C,
            kind: TargetKind::Parser,
            location: SourceLocation {
                file: project.join("parser.c"),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: None,
            input_surface: InputSurface::Bytes,
            complexity: 1,
            accumulated_complexity: 1,
            reachable_functions: Vec::new(),
            fit_score: 1.0,
            sanitizers: vec![Sanitizer::Address],
            rationale: "history lease fixture".to_owned(),
        };
        store.upsert_target(&target, Utc::now()).await.unwrap();
        let harness = Harness {
            id: Uuid::new_v4(),
            target_id: target.id,
            engine: EngineKind::LibFuzzer,
            source: "int LLVMFuzzerTestOneInput(const unsigned char*d,unsigned long n){return 0;}"
                .to_owned(),
            language: TargetLanguage::C,
            build_cmd: BuildCommand {
                compiler: "clang".to_owned(),
                args: Vec::new(),
                output: PathBuf::from("fuzz_parse_history"),
                extra_flags: Vec::new(),
            },
            sanitizer: Sanitizer::Address,
            status: HarnessStatus::Compiled,
            smoke_run: None,
            custom_mutator: None,
            cmplog: None,
        };
        store.upsert_harness(&harness).await.unwrap();
        let config = FuzzRunConfig {
            harness_id: harness.id,
            engine: harness.engine,
            duration: Some(Duration::from_secs(1)),
            max_mem_mb: 64,
            max_cpus: 1,
            seed_corpus: None,
            sanitizer: harness.sanitizer,
            env: Vec::new(),
            extra_args: Vec::new(),
            seed: None,
            replay_of: None,
            input_manifest_sha256: None,
            input_timeout: None,
            resume: false,
            cmplog: false,
            stdin_input: false,
            fuzz_test: None,
        };
        let mut run = RunRecord::new(
            project.to_string_lossy(),
            harness.engine,
            Some(config),
            Utc::now(),
        );
        run.status = RunStatus::Done;
        run.ended_at = Some(Utc::now());
        run.evidence_dir = Some(format!("runs/{}/out", run.id));
        store.insert_run(&run).await.unwrap();
        let evidence_root = workspace_dir(&project, &target.symbol)
            .join("runs")
            .join(run.id.to_string());
        std::fs::create_dir_all(evidence_root.join("out")).unwrap();
        (
            ServiceContainer::stubbed().with_store(Arc::clone(&store)),
            store,
            run,
            evidence_root,
        )
    }

    /// Hold the workspace cleanup lease until the returned task is aborted,
    /// signalling once the write guard is held.
    fn hold_cleanup_writer() -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (_, gate) = workspace_operation_gate(&workspace_root()).unwrap();
        let (acquired_tx, acquired_rx) = tokio::sync::oneshot::channel();
        let writer = tokio::spawn(async move {
            let _cleanup = gate.write_owned().await;
            acquired_tx
                .send(())
                .expect("cleanup-holder observer remains active");
            std::future::pending::<()>().await;
        });
        (writer, acquired_rx)
    }

    fn queue_cleanup_writer() -> (
        tokio::task::JoinHandle<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let (_, gate) = workspace_operation_gate(&workspace_root()).unwrap();
        let (waiting_tx, waiting_rx) = tokio::sync::oneshot::channel();
        let writer = tokio::spawn(async move {
            waiting_tx
                .send(())
                .expect("cleanup-writer observer remains active");
            let _cleanup = gate.write_owned().await;
        });
        (writer, waiting_rx)
    }

    /// A honggfuzz run stored before its statistics file was read in full
    /// kept the 1024-file ingest cap as its crash count and no execution
    /// total; history recovers both from the retained `honggfuzz.stats` and
    /// stores them, so every later reader sees the engine's own figures.
    #[tokio::test]
    async fn history_recovers_figures_an_older_run_stored_from_engine_statistics() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let (container, store, template, evidence_root) = fixture().await;
        let mut run = template.clone();
        run.id = Uuid::new_v4();
        run.engine = EngineKind::Honggfuzz;
        if let Some(config) = run.config.as_mut() {
            config.engine = EngineKind::Honggfuzz;
        }
        run.evidence_dir = Some(format!("runs/{}/out", run.id));
        // Smoke rows stored 0 edges for coverage they never read.
        run.edges = Some(0);
        run.execs = Some(2510.0);
        run.crash_count = Some(1024);
        store.insert_run(&run).await.unwrap();
        let out = evidence_root
            .parent()
            .unwrap()
            .join(run.id.to_string())
            .join("out");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(
            out.join(hf_core::engine::HONGGFUZZ_STATS_FILE),
            "1794462734, 1794462732, 153111, 2510, 3280, 2972, 0, 13, 0\n",
        )
        .unwrap();

        let history = container.run_history(None).await.unwrap();
        let item = history
            .iter()
            .find(|item| item.id == run.id.to_string())
            .unwrap();
        assert_eq!(item.crashes, 2972);
        assert_eq!(item.execs_total, Some(153_111));
        let stored = store.get_run(run.id).await.unwrap().unwrap();
        assert_eq!(stored.crash_count, Some(2972));
        assert_eq!(stored.execs_total, Some(153_111));
        assert_eq!(stored.execs, Some(2510.0), "the rate is left as measured");
        assert_eq!(
            stored.edges,
            Some(13),
            "coverage comes from the engine's file"
        );
    }

    #[tokio::test]
    async fn delete_run_locked_completes_with_a_queued_cleanup_writer() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let (container, store, run, evidence_root) = fixture().await;
        let lease = container.acquire_workspace_operation().await.unwrap();
        let (writer, waiting) = queue_cleanup_writer();
        waiting.await.unwrap();
        tokio::task::yield_now().await;

        tokio::time::timeout(
            Duration::from_secs(1),
            container.delete_run_locked(&run.id.to_string()),
        )
        .await
        .expect("already-locked run deletion must not reacquire the workspace lease")
        .unwrap();
        assert!(store.get_run(run.id).await.unwrap().is_none());
        assert!(!evidence_root.exists());

        drop(lease);
        writer.await.unwrap();
    }
    #[tokio::test]
    async fn artifact_summary_is_unknown_while_cleanup_holds_the_lease() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        install_workspace();
        let (writer, acquired) = hold_cleanup_writer();
        acquired.await.unwrap();
        tokio::task::yield_now().await;

        let container = ServiceContainer::stubbed();
        let summary =
            container.artifact_summary(std::path::Path::new("/summary-busy"), "busy_target");

        // Every observation is unknown -- not a fabricated empty target, which
        // the Info panel would render as "no harness built, empty corpus".
        assert_eq!(summary.harness_built, None);
        assert_eq!(summary.corpus_count, None);
        assert_eq!(summary.crash_count, None);

        writer.abort();
    }

    #[tokio::test]
    async fn clear_all_runs_locked_completes_with_a_queued_cleanup_writer() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let (container, store, run, evidence_root) = fixture().await;
        let lease = container.acquire_workspace_operation().await.unwrap();
        let (writer, waiting) = queue_cleanup_writer();
        waiting.await.unwrap();
        tokio::task::yield_now().await;

        tokio::time::timeout(Duration::from_secs(1), container.clear_all_runs_locked())
            .await
            .expect("already-locked history clearing must not reacquire the workspace lease")
            .unwrap();
        assert!(store.get_run(run.id).await.unwrap().is_none());
        assert!(!evidence_root.exists());

        drop(lease);
        writer.await.unwrap();
    }
}
