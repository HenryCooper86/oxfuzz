//! Crash triage, verification, and coverage queries.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_guardrails::Action;
use hf_storage::RunRecord;
use uuid::Uuid;

use super::coverage_cache::{
    coverage_signature, covered_function_count, export_cache, has_measurable_harness,
    parse_covered_functions, report_display_path, staged_report_source,
};
use super::crash_inputs::{
    bucket_by_cluster, casrep_input_path, collect_casreps, collect_crash_inputs,
    collect_legacy_crash_inputs, deterministic_crash_id, is_regular_file, stage_crash_inputs,
};
use super::crash_scan::ScanPhase;
use super::harness_workspace::{container_input_path, harness_binary_name};
use super::project_identity::{
    canonical_project_root, project_lookup_identity, stored_project_matches,
};
use super::staging::{run_binary_path, run_output_dir, run_source_path};
use super::workspace::workspace_dir;
use super::{
    run_has_crash_evidence, AiPolicy, LlmProviderBridge, RegressionResult, ServiceContainer,
};

/// A failing input saved by Go's fuzzer, as the replay needs it.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct GoFailingInput {
    /// `Fuzz<Symbol>`, the directory Go saved the input under.
    pub(super) fuzz_test: String,
    /// The input's file name (a content hash).
    pub(super) name: String,
    /// Container path of the directory holding `testdata/fuzz/...`.
    pub(super) working_directory: String,
}

/// Recognize `<dir>/testdata/fuzz/Fuzz<Symbol>/<name>` inside `workspace`
/// whose content starts with the Go corpus header. No other engine writes a
/// finding at a path of that shape, so the shape and the header together
/// select the Go replay without the caller naming the engine.
pub(super) fn go_failing_input(workspace: &Path, input: &Path) -> Option<GoFailingInput> {
    use std::io::Read as _;

    let name = input.file_name()?.to_str()?;
    let test_directory = input.parent()?;
    let fuzz_test = test_directory.file_name()?.to_str()?;
    let fuzz_directory = test_directory.parent()?;
    let testdata = fuzz_directory.parent()?;
    let plain = |text: &str| {
        !text.is_empty() && text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    };
    if fuzz_directory.file_name()? != "fuzz"
        || testdata.file_name()? != "testdata"
        || !hf_core::go_fuzz_test::is_fuzz_test_name(fuzz_test)
        || !plain(name)
    {
        return None;
    }
    let root = testdata.parent()?;
    let relative = super::workspace::strip_workspace_prefix(workspace, root)?;
    let mut header = [0_u8; hf_crash::go_corpus::HEADER.len()];
    std::fs::File::open(input)
        .ok()?
        .read_exact(&mut header)
        .ok()?;
    if header != hf_crash::go_corpus::HEADER.as_bytes() {
        return None;
    }
    let relative = hf_core::runtime::posix_relative(&relative);
    Some(GoFailingInput {
        fuzz_test: fuzz_test.to_owned(),
        name: name.to_owned(),
        working_directory: if relative.is_empty() {
            "/work".to_owned()
        } else {
            format!("/work/{relative}")
        },
    })
}

/// What a triage pass does when another oxfuzz process holds its target.
/// Within one process it always waits.
#[derive(Clone, Copy)]
pub(crate) enum TargetWait {
    /// Say so at once: someone asked for this pass and can ask again.
    RefuseWhenAnotherProcessHolds,
    /// Wait: the pass belongs to a campaign that has already run, and
    /// refusing it would report the campaign as failed.
    UntilFree,
}

/// What one triage pass holds; see `acquire_triage_leases`. Fields drop in
/// declaration order, the reverse of the order they were taken in.
struct TriageLeases {
    _run_triage: tokio::sync::OwnedMutexGuard<()>,
    _target_revision: super::TargetRevisionLease,
    _workspace_operation: super::WorkspaceOperationLease,
}

/// Put a crash back on the minimized input an earlier pass confirmed, when this
/// pass could not test it again.
///
/// A crash of this pass starts from its original input. It carries confirmed
/// evidence without being minimized only when that evidence came from an earlier
/// pass and no replay of this one replaced it. Evidence whose minimized file is
/// gone or changed is dropped: nothing is left for it to describe.
fn restore_confirmed_minimization(
    crash: &mut hf_core::crash::Crash,
    logs: &mut std::collections::HashMap<PathBuf, String>,
) {
    let Some(evidence) = &crash.reproduction else {
        return;
    };
    // Evidence of the original input has no minimized file to go back to.
    if crash.minimized || !evidence.confirmed || evidence.candidate_input == evidence.original_input
    {
        return;
    }
    let candidate = evidence.candidate_input.clone();
    let unchanged = crate::finding_evidence::InputPreview::read(&candidate)
        .and_then(|input| input.sha256)
        .is_some_and(|sha256| sha256 == evidence.candidate_sha256);
    if !unchanged {
        crash.reproduction = None;
        return;
    }
    let log = evidence
        .candidate
        .iter()
        .map(|replay| &replay.log)
        .find(|log| hf_crash::looks_like_crash(log))
        .or_else(|| logs.get(&crash.input_path))
        .cloned();
    if let Some(log) = log {
        logs.entry(candidate.clone()).or_insert(log);
    }
    crash.input_path = candidate;
    crash.minimized = true;
}

impl ServiceContainer {
    async fn assign_triaged_crash_ids(
        &self,
        run_id: Uuid,
        crashes: &mut [hf_core::crash::Crash],
    ) -> Result<(), ClassifiedError> {
        let mut retained_crashes = std::collections::HashMap::new();
        // The run's retained findings by stack signature, in stored order.
        // A finding is one bug; which input represents it can change between
        // scans (a different sample, a different CASR pick), and that must
        // neither add a second finding nor retire the one an operator has
        // open, drafted a report for, or minimized.
        let mut retained_by_signature: std::collections::HashMap<
            String,
            std::collections::VecDeque<Arc<hf_core::crash::Crash>>,
        > = std::collections::HashMap::new();
        // The run's retained findings by the input they were classified from.
        // One crash file is one crash: a scan that classifies it another way
        // (plain replay where an earlier scan had CASR) describes the same
        // finding under a different signature.
        let mut retained_by_input: std::collections::HashMap<
            std::path::PathBuf,
            Arc<hf_core::crash::Crash>,
        > = std::collections::HashMap::new();
        if let Some(store) = self.store() {
            for retained in store
                .list_crashes_by_run(run_id)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            {
                let mut retained = retained;
                if let Some(signature) = retained.casr.as_ref().and_then(casr_leak_signature) {
                    // An earlier release named every leak after the allocator.
                    retained.stack_signature = signature;
                }
                let retained = Arc::new(retained);
                retained_by_input
                    .entry(retained.input_path.clone())
                    .or_insert_with(|| Arc::clone(&retained));
                if !retained.stack_signature.is_empty() {
                    retained_by_signature
                        .entry(retained.stack_signature.clone())
                        .or_default()
                        .push_back(Arc::clone(&retained));
                }
                if let Some(evidence) = &retained.reproduction {
                    // A minimized finding is still the engine's crash file.
                    retained_by_input
                        .entry(evidence.original_input.clone())
                        .or_insert_with(|| Arc::clone(&retained));
                    retained_crashes.insert(
                        (
                            retained.stack_signature.clone(),
                            evidence.original_input.clone(),
                        ),
                        retained.clone(),
                    );
                }
                retained_crashes.insert(
                    (
                        retained.stack_signature.clone(),
                        retained.input_path.clone(),
                    ),
                    retained,
                );
            }
        }
        // Exact matches claim their retained finding first, so the signature
        // fallback below only hands out findings no crash of this pass names.
        let mut claimed = std::collections::HashSet::new();
        for crash in crashes.iter() {
            if let Some(retained) =
                retained_crashes.get(&(crash.stack_signature.clone(), crash.input_path.clone()))
            {
                claimed.insert(retained.id);
            }
        }
        for crash in crashes {
            let exact = retained_crashes
                .get(&(crash.stack_signature.clone(), crash.input_path.clone()))
                .cloned();
            let by_signature = exact.or_else(|| {
                let candidates = retained_by_signature.get_mut(&crash.stack_signature)?;
                while let Some(candidate) = candidates.pop_front() {
                    if claimed.insert(candidate.id) {
                        return Some(candidate);
                    }
                }
                None
            });
            let same_input = if by_signature.is_none() {
                retained_by_input
                    .get(&crash.input_path)
                    .filter(|candidate| claimed.insert(candidate.id))
                    .cloned()
            } else {
                None
            };
            let retained = by_signature.or(same_input);
            if let Some(retained) = &retained {
                // Keep a CASR classification over a later plain-replay one:
                // the fallback's signature is a digest of raw sanitizer text.
                // Not one where CASR observed no crash: that row was never a
                // classification, and keeping it would pin its "Undefined"
                // class over what the replay found.
                let keeps_casr = retained
                    .casr
                    .as_ref()
                    .is_some_and(|casr| !casr_report_is_unobserved(casr))
                    && crash.casr.is_none();
                // Nor is a pass that produced no report at all (its replay
                // could not run) evidence against the report an earlier one
                // classified the same input by.
                let lost_report = crash.casr.is_none()
                    && crash.stack_signature.is_empty()
                    && !retained.stack_signature.is_empty();
                if keeps_casr || lost_report {
                    crash.stack_signature.clone_from(&retained.stack_signature);
                    crash.kind = retained.kind;
                    crash.summary.clone_from(&retained.summary);
                    crash.casr.clone_from(&retained.casr);
                    crash.origin = retained.origin;
                }
            }
            if let Some(retained) = retained {
                crash.id = retained.id;
                // A held finding stays held, and its review stays recorded,
                // until a later control replay of the same crash replaces it.
                crash.control_replay.clone_from(&retained.control_replay);
                // A drafted report describes the finding, not the pass that
                // drafted it: every later pass keeps it, so the early
                // classification write does not erase it and the drafting
                // phase skips what is already there.
                crash.bug_report.clone_from(&retained.bug_report);
                // Nor does a pass whose replay described no fault, or whose
                // source is gone, unmeasure what an earlier one recorded.
                if crash.fault.is_none() {
                    crash.fault.clone_from(&retained.fault);
                }
                if crash.source_excerpts.is_empty() {
                    crash.source_excerpts.clone_from(&retained.source_excerpts);
                }
                // Confirmed replays stay until later ones replace them; the full
                // pass decides that after its own replays (see
                // `restore_confirmed_minimization`).
                if retained
                    .reproduction
                    .as_ref()
                    .is_some_and(|evidence| evidence.confirmed)
                {
                    crash.reproduction.clone_from(&retained.reproduction);
                }
                if self.scan_control.is_some() {
                    // A classification-only scan runs no minimizer, so it also
                    // keeps the earlier pass's minimization. A full pass
                    // derives that again from the original input.
                    crash.reproduction.clone_from(&retained.reproduction);
                    crash.minimized = retained.minimized;
                    crash.input_path.clone_from(&retained.input_path);
                }
            } else {
                crash.id =
                    deterministic_crash_id(run_id, &crash.stack_signature, &crash.input_path);
            }
        }
        Ok(())
    }

    async fn triage_run_record(
        &self,
        project: &Path,
        target: &str,
        run: RunRecord,
        policy: AiPolicy,
        wait: TargetWait,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        // The wait for the leases is not triage work: a pass queued behind
        // a campaign of the target has spent none of its budget.
        let _leases = self
            .acquire_triage_leases(project, target, run.id, wait)
            .await?;
        if self.scan_control.is_some() {
            return self
                .triage_run_record_locked(project, target, run, AiPolicy::Off, None)
                .await;
        }
        // The budget bounds the optional enrichment (minimization, bug
        // reports): past it, triage returns the classified crashes it has
        // instead of losing them. The hard limit is a backstop for the
        // sandbox phases, which one enrichment step can overrun by its own
        // limit.
        let deadline = tokio::time::Instant::now() + TRIAGE_BUDGET;
        tokio::time::timeout(
            TRIAGE_BUDGET + TRIAGE_HARD_LIMIT_GRACE,
            self.triage_run_record_locked(project, target, run, policy, Some(deadline)),
        )
        .await
        .map_err(|_| {
            ClassifiedError::Sandbox(format!(
                "triage exceeded its {} second end-to-end limit",
                (TRIAGE_BUDGET + TRIAGE_HARD_LIMIT_GRACE).as_secs()
            ))
        })?
    }

    /// The leases one triage pass works under, taken in the order every
    /// operation uses: the workspace, the target's revision, then the run.
    ///
    /// The target's revision is what a harness build holds while it has the
    /// workspace mounted writable. A triage resolves directories there and
    /// then writes into them, so it holds the same lease: a build cannot put
    /// a link in between the look and the write. A campaign of the target
    /// holds it too, so a pass asked for meanwhile waits for the campaign.
    ///
    /// A scan waiting on any of the three is still queued, and can be
    /// stopped without touching whoever holds them.
    async fn acquire_triage_leases(
        &self,
        project: &Path,
        target: &str,
        run_id: Uuid,
        wait: TargetWait,
    ) -> Result<TriageLeases, ClassifiedError> {
        let cancelled = async {
            match &self.scan_control {
                Some(control) => control.cancel.cancelled().await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(cancelled);
        let workspace_operation = tokio::select! {
            biased;
            () = &mut cancelled => return Err(ClassifiedError::Cancelled),
            lease = self.acquire_workspace_operation() => lease?,
        };
        let target_revision = tokio::select! {
            biased;
            () = &mut cancelled => return Err(ClassifiedError::Cancelled),
            lease = async {
                match wait {
                    TargetWait::RefuseWhenAnotherProcessHolds => {
                        self.acquire_target_revision(project, target).await
                    }
                    TargetWait::UntilFree => self.wait_for_target_revision(project, target).await,
                }
            } => lease?,
        };
        // The workspace lease is shared, so it does not keep two triages of
        // one run apart; this does. It is taken last: a pass waiting for the
        // target must not hold the run against a review of its findings.
        let run_lock = self.triage_run_lock(run_id);
        let run_triage = tokio::select! {
            biased;
            () = &mut cancelled => return Err(ClassifiedError::Cancelled),
            guard = run_lock.lock_owned() => guard,
        };
        if let Some(control) = &self.scan_control {
            control.left_the_queue();
        }
        Ok(TriageLeases {
            _run_triage: run_triage,
            _target_revision: target_revision,
            _workspace_operation: workspace_operation,
        })
    }

    /// Triage one run's evidence while the caller holds the leases of
    /// [`Self::acquire_triage_leases`]. `policy` governs the LLM bug-report
    /// phase: `Off` ingests and persists the crashes with no drafts and no
    /// dispatch, `Require` errors the triage operation when the pool or the
    /// store that retention needs is missing, and `Auto` drafts whenever
    /// both exist.
    async fn triage_run_record_locked(
        &self,
        project: &Path,
        target: &str,
        run: RunRecord,
        policy: AiPolicy,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        /// Cap on LLM bug-report drafts per triage pass: a run may surface many
        /// distinct bugs, and one report each would fan out into hundreds of LLM
        /// calls. Crashes beyond the cap are still ingested and persisted, just
        /// without a drafted report.
        const MAX_BUG_REPORT_DRAFTS: usize = 20;
        self.authorize_recorded(Action::Triage, "triage_run", Some(project))
            .await?;
        let workspace = workspace_dir(project, target);
        let run_id = run.id;
        self.scan_progress(|progress| {
            progress.run_id = Some(run_id);
            progress.phase = ScanPhase::Staging;
        });
        let engine = run.engine;
        // A kernel campaign has no discovered symbol, so running discovery to
        // resolve one would fail outright. Its crashes are attributed to a
        // target id derived from the project and the kernel label, stable across
        // campaigns so one kernel's findings group together.
        let target_id = if engine == EngineKind::Syzkaller {
            crate::container::syzkaller_target_id(project, target)
        } else {
            self.resolve_target_id_any_language(project, target).await?
        };
        let out_dir = run_output_dir(&workspace, &run)?;
        // A kernel campaign fuzzes an instrumented image, so there is no harness
        // binary to resolve or digest-check, and no userspace input to replay.
        // Its evidence is parsed where it lies.
        if engine == EngineKind::Syzkaller {
            return self
                .triage_kernel_run(project, target, &run, &out_dir, target_id)
                .await;
        }
        let run_binary = run_binary_path(&workspace, &run, target)?;
        let source_context = if run.harness_rev.is_some() {
            let source = run_source_path(&workspace, &run)?;
            std::fs::read_to_string(&source).ok()
        } else {
            None
        };
        // The run's binary is replayed the way the harness it was built from
        // reads input; the workspace's harness may have been edited since. A run
        // without retained source predates revisions and uses the workspace's.
        let run_replay = if run.harness_rev.is_some() {
            CrashReplay::of_source(source_context.as_deref())
        } else {
            CrashReplay::of_workspace(&workspace)
        }
        .built_under(engine)
        .fuzzed_with(run.config.as_ref());

        let run_image = self.present_run_image(&run).await;
        let scanned = ScannedRun {
            run_id,
            target_id,
            image: run_image.as_deref(),
        };

        // Prefer CASR: it reproduces each crash, classifies exploitability and
        // severity, and clusters/deduplicates -- all in the sandbox. Fall back to
        // the built-in reproduce/classify/dedup path when CASR is unavailable (no
        // harness binary, native runtime without casr, or the tool errored). The
        // captured sanitizer traces (`logs`) feed bug-report drafting and are
        // the reference a minimized input is confirmed against; a CASR-path
        // crash has the sanitizer output of its own report, when CASR kept any.
        let (mut deduped, mut logs): (
            Vec<hf_core::crash::Crash>,
            std::collections::HashMap<PathBuf, String>,
        ) = match self
            .run_casr_triage_locked(
                &workspace,
                &out_dir,
                &run_binary,
                engine,
                scanned,
                run_replay,
            )
            .await?
        {
            Some((mut crashes, mut logs)) if !crashes.is_empty() || self.scan_cancelled() => {
                // CASR starts the binary on each input with no flags of its
                // own. An out-of-memory input then exits 0 and gets no
                // report, so beside another crash its finding would be left
                // out. The service's own replay passes the limit and scans
                // the inputs that need it; one CASR did report stays CASR's.
                if !self.scan_cancelled() {
                    let (own, own_logs) = self
                        .legacy_triage_locked(
                            &out_dir,
                            &workspace,
                            &run_binary,
                            (engine, ScanScope::NeedingReplayFlags),
                            scanned,
                            run_replay,
                        )
                        .await?;
                    for crash in own {
                        if crashes
                            .iter()
                            .all(|reported| reported.input_path != crash.input_path)
                        {
                            if let Some(log) = own_logs.get(&crash.input_path) {
                                logs.insert(crash.input_path.clone(), log.clone());
                            }
                            crashes.push(crash);
                        }
                    }
                }
                (crashes, logs)
            }
            _ => {
                self.legacy_triage_locked(
                    &out_dir,
                    &workspace,
                    &run_binary,
                    (engine, ScanScope::Every),
                    scanned,
                    run_replay,
                )
                .await?
            }
        };

        super::fault_sources::attach_fault_evidence(&workspace, run_id, &logs, &mut deduped);

        self.attribute_shipped_harness(target_id, &mut deduped)
            .await?;

        // Give each crash a deterministic id so persisting is idempotent: a
        // second triage of the same run replaces these rows instead of adding
        // duplicates (the report lists every persisted crash for the run).
        self.assign_triaged_crash_ids(run_id, &mut deduped).await?;
        self.scan_progress(|progress| {
            progress.phase = ScanPhase::Persisting;
        });

        // Persist the completed classification NOW, before the optional (and
        // slower) minimization and LLM bug-report phases. Those phases run under
        // the same end-to-end triage budget; without this early write, a run
        // with many crashes or a slow provider would time out mid-enrichment and
        // discard all classification, and because ids are deterministic the
        // re-run would time out identically -- triage could never persist. The
        // final upsert below re-writes the same rows with the enriched fields.
        if let Some(store) = &self.store {
            store
                .upsert_crashes(&deduped)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        }

        if self.scan_control.is_some() {
            self.retire_unobserved_casr_rows(run_id, &deduped).await?;
            self.scan_progress(|progress| progress.findings = deduped.len());
            let _ = run_binary_path(&workspace, &run, target)?;
            if self.scan_cancelled() {
                return Err(ClassifiedError::Cancelled);
            }
            return Ok(deduped);
        }

        // Native minimizers execute against the immutable run-owned harness and
        // original crash input. Legacy records without binary digest evidence
        // remain triageable but cannot claim a verified minimized artifact.
        if run.binary_rev.is_some() && self.scan_control.is_none() {
            self.minimize_triaged_crashes_locked(
                &workspace,
                &run,
                engine,
                &run_binary,
                &mut deduped,
                &mut logs,
                deadline,
            )
            .await?;
        }
        for crash in &mut deduped {
            restore_confirmed_minimization(crash, &mut logs);
        }
        // A minimized input faults at its own sizes, not the original's.
        super::fault_sources::attach_fault_evidence(&workspace, run_id, &logs, &mut deduped);

        // Draft an LLM bug report for each unique crash when a provider is
        // configured. Each prompt is retained before dispatch, so without a
        // store no report is drafted (Engineering Protocol 2.13). `Require`
        // refuses the silent skip: a missing pool or store is an error for the
        // triage operation rather than crashes that quietly carry no report.
        // `Off` dispatches no draft even when both are present: the
        // classification is ingested and persisted exactly as auto persists
        // it, minus the optional reports.
        let (pool, bug_report_store) = (self.provider_pool(), self.store.as_deref());
        if policy == AiPolicy::Require {
            if pool.is_none() {
                return Err(ClassifiedError::Provider(
                    "bug-report drafting was required but no LLM provider is configured; \
                     configure one in providers.toml or set HF_PROVIDER_API_KEY"
                        .to_owned(),
                ));
            }
            if bug_report_store.is_none() {
                return Err(ClassifiedError::Storage(
                    "bug-report drafting was required but no persistent store is \
                     configured to retain the prompts"
                        .to_owned(),
                ));
            }
        }
        if policy != AiPolicy::Off {
            if let (Some(pool), Some(store)) = (pool, bug_report_store) {
                let root = canonical_project_root(project)?;
                let targets = store
                    .list_all_targets()
                    .await
                    .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
                let mut evidence_by_target = None;
                let unique = deduped.len();
                let mut skipped_for_budget = 0_usize;
                for index in 0..unique.min(MAX_BUG_REPORT_DRAFTS) {
                    // A report retained from an earlier pass is kept, so a
                    // rerun after a budget stop drafts only what is missing.
                    if deduped[index].bug_report.is_some() {
                        continue;
                    }
                    // Searched for the first report that needs it.
                    if evidence_by_target.is_none() {
                        evidence_by_target = Some(
                            super::target_usage::evidence_by_target(&root, &targets, &deduped)
                                .await,
                        );
                    }
                    let crash = &mut deduped[index];
                    let Some(window) = enrichment_window(deadline, tokio::time::Instant::now())
                    else {
                        skipped_for_budget += 1;
                        continue;
                    };
                    let log = logs
                        .get(&crash.input_path)
                        .filter(|l| !l.trim().is_empty())
                        .cloned()
                        .unwrap_or_else(|| crash.summary.clone());
                    let evidence = super::bug_report::BugReportInputs {
                        root: &root,
                        project,
                        target,
                        log: &log,
                        harness_source: source_context.as_deref(),
                        target_evidence: evidence_by_target
                            .as_ref()
                            .and_then(|evidence| evidence.get(&crash.target_id))
                            .map(String::as_str),
                    };
                    let drafted = tokio::time::timeout(
                        window,
                        self.draft_bug_report(store, Arc::clone(&pool), crash, &evidence),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        skipped_for_budget += 1;
                        None
                    });
                    match drafted {
                        Some(report) => crash.bug_report = Some(report),
                        None if policy == AiPolicy::Require => {
                            return Err(ClassifiedError::Provider(format!(
                                "bug-report drafting was required but failed for crash '{}'",
                                crash.id
                            )));
                        }
                        None => {}
                    }
                }
                if skipped_for_budget > 0 {
                    if policy == AiPolicy::Require {
                        return Err(ClassifiedError::Provider(format!(
                            "bug-report drafting was required but {skipped_for_budget} report(s) \
                             did not finish within the {} second triage budget; rerun triage \
                             to draft the rest",
                            TRIAGE_BUDGET.as_secs()
                        )));
                    }
                    tracing::warn!(
                        "triage budget reached: {skipped_for_budget} crash(es) kept without a \
                         drafted report; rerun triage to draft them"
                    );
                }
                if unique > MAX_BUG_REPORT_DRAFTS {
                    tracing::info!(
                    "capped bug-report drafting at {MAX_BUG_REPORT_DRAFTS} of {unique} unique crashes"
                );
                }
            }
        }

        // Re-check immutable evidence after untrusted triage execution before
        // persisting any derived classification.
        let _ = run_binary_path(&workspace, &run, target)?;
        if run.harness_rev.is_some() {
            let _ = run_source_path(&workspace, &run)?;
        }
        if let Some(store) = &self.store {
            store
                .upsert_crashes(&deduped)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        }
        self.retire_unobserved_casr_rows(run_id, &deduped).await?;
        // Triage completed with classified crashes: fire event-driven
        // schedules listening for `crash.found`.
        if !deduped.is_empty() {
            self.emit_scheduler_event(
                crate::scheduler::EVENT_CRASH_FOUND,
                serde_json::json!({
                    "project": project.display().to_string(),
                    "target": target,
                    "run_id": run_id.to_string(),
                    "crashes": deduped.len(),
                }),
            )
            .await;
        }
        Ok(deduped)
    }

    /// Minimize immutable run evidence while the caller owns the workspace lease.
    /// Remove the run's rows [`unobserved_casr_rows_to_retire`] selects,
    /// once this pass has persisted `kept`.
    async fn retire_unobserved_casr_rows(
        &self,
        run_id: Uuid,
        kept: &[hf_core::crash::Crash],
    ) -> Result<(), ClassifiedError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let kept: std::collections::HashSet<Uuid> = kept.iter().map(|crash| crash.id).collect();
        let retained = store
            .list_crashes_by_run(run_id)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        let retired = unobserved_casr_rows_to_retire(&retained, &kept);
        for id in &retired {
            store
                .delete_crash(&id.to_string())
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        }
        if !retired.is_empty() {
            tracing::info!(
                "retired {} finding(s) built from CASR reports that observed no crash",
                retired.len()
            );
        }
        Ok(())
    }

    async fn minimize_triaged_crashes_locked(
        &self,
        workspace: &Path,
        run: &RunRecord,
        engine: EngineKind,
        binary: &Path,
        crashes: &mut [hf_core::crash::Crash],
        logs: &mut std::collections::HashMap<PathBuf, String>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<(), ClassifiedError> {
        use crate::crash_minimization::{
            discard_unconfirmed, prepare, PreparedMinimization, MAX_CRASH_MINIMIZATIONS,
        };

        let policy =
            crate::config::effective_triage_settings().map_err(ClassifiedError::Validation)?;
        let Some(digest) = run
            .sandbox_rev
            .as_deref()
            .and_then(|rev| rev.strip_prefix(super::EXACT_DOCKER_IMAGE_REV_PREFIX))
        else {
            return Ok(());
        };
        let image =
            hf_core::runtime::ImmutableImageReference::from_sha256_id(format!("sha256:{digest}"))?;

        // The minimizer judges its candidates the way the finding is
        // replayed: under the run's leak setting, and for an out-of-memory
        // input under its allocation limit.
        let replay = CrashReplay::of_run(workspace, run)?;
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: 2048,
            max_cpus: 1,
            max_duration_secs: 120,
            env: replay.minimizer_env(),
            ptrace: false,
        };
        // The run's retained per-input budget is the one the crash reproduced
        // under; the minimizer must judge executions by the same clock.
        let input_timeout = run.config.as_ref().and_then(|config| config.input_timeout);
        let stdin_input = replay.afl_delivery() == hf_engine::afl::AflDelivery::StdinAndFile;
        for crash in crashes.iter_mut().take(MAX_CRASH_MINIMIZATIONS) {
            if enrichment_window(deadline, tokio::time::Instant::now()).is_none() {
                tracing::warn!(
                    "triage budget reached during minimization; the remaining crashes keep \
                     their original inputs"
                );
                break;
            }
            let original = crash.input_path.clone();
            // A minimized input on disk is finished work only when confirmed
            // replays name it. One no replay confirmed is made again: an
            // earlier pass, or an earlier release, may have minimized under
            // other settings than the finding is replayed under.
            let confirmed_minimization = crash.reproduction.as_ref().is_some_and(|evidence| {
                evidence.confirmed && evidence.candidate_input != evidence.original_input
            });
            let staged = if confirmed_minimization {
                Ok(())
            } else {
                discard_unconfirmed(workspace, run.id, crash.id)
            };
            let prepared = match staged.and_then(|()| {
                prepare(
                    workspace,
                    run.id,
                    engine,
                    binary,
                    &original,
                    crash.id,
                    input_timeout,
                    stdin_input,
                    &replay.reproducing_input(&original).minimizer_flags(),
                )
            }) {
                Ok(prepared) => prepared,
                Err(error) => {
                    tracing::warn!(
                        crash_id = %crash.id,
                        "crash minimization could not be staged: {error}"
                    );
                    continue;
                }
            };
            let minimized = match prepared {
                // No minimizer: the finding is still replayed on its own input.
                PreparedMinimization::Unsupported => None,
                PreparedMinimization::Complete(path) => Some(path),
                PreparedMinimization::Run(mut run) => {
                    run.sandbox.image = Some(image.reference().to_owned());
                    let result = self
                        .runtime
                        .run_command_opts(&run.command, workspace, &limits, &run.sandbox)
                        .await;
                    match result {
                        Ok(result)
                            if result.termination
                                == hf_core::runtime::CommandTermination::Completed
                                && result.exit_code == 0 =>
                        {
                            match run.publish() {
                                Ok(path) => Some(path),
                                Err(error) => {
                                    tracing::warn!(
                                        crash_id = %crash.id,
                                        "crash minimizer output was rejected: {error}"
                                    );
                                    None
                                }
                            }
                        }
                        Ok(result) => {
                            tracing::warn!(
                                crash_id = %crash.id,
                                termination = ?result.termination,
                                exit_code = result.exit_code,
                                "crash minimizer did not complete successfully"
                            );
                            None
                        }
                        Err(error) => {
                            tracing::warn!(
                                crash_id = %crash.id,
                                "crash minimizer failed: {error}"
                            );
                            None
                        }
                    }
                }
            };
            // Without a minimized input the finding's own input is replayed, so
            // its reproduction is recorded for every engine that can replay it.
            // Confirmed evidence of an earlier pass stays: it names a minimized
            // input this pass could not rebuild.
            if minimized.is_none()
                && crash
                    .reproduction
                    .as_ref()
                    .is_some_and(|evidence| evidence.confirmed)
            {
                continue;
            }
            let shrunk = minimized.is_some();
            let path = minimized.unwrap_or_else(|| original.clone());
            let evidence = self
                .confirm_minimized_crash(
                    workspace,
                    run,
                    binary,
                    (&original, &path),
                    &image,
                    &policy,
                    crash,
                    logs.get(&original).map(String::as_str),
                )
                .await?;
            if !evidence.any_replay_ran() && crash.reproduction.is_some() {
                tracing::warn!(
                    crash_id = %crash.id,
                    "no confirmation replay could run; keeping the earlier confirmation"
                );
                continue;
            }
            if evidence.confirmed && shrunk {
                if let Some(observation) = evidence.candidate.first() {
                    logs.insert(path.clone(), observation.log.clone());
                }
                crash.input_path = path;
                crash.minimized = true;
            }

            crash.reproduction = Some(evidence);
            if let Some(store) = &self.store {
                store
                    .upsert_crash(crash)
                    .await
                    .map_err(|e| ClassifiedError::Storage(e.to_string()))?;
            }
        }
        // Controls are judged against the input the finding ends up naming.
        #[cfg(feature = "control-replay")]
        for crash in crashes.iter_mut() {
            restore_confirmed_minimization(crash, logs);
        }
        #[cfg(feature = "control-replay")]
        self.replay_triaged_controls(workspace, run, engine, binary, &image, &policy, crashes)
            .await?;
        Ok(())
    }

    /// Fetch the raw `llvm-cov export` JSON for a target, cached per target by
    /// the corpus+harness signature. The covered-set, summary, and frontier
    /// accessors all parse from this one cached export, so the expensive (~180s)
    /// coverage pipeline runs at most once per signature rather than once per
    /// accessor. `None` when no C or C++ harness was built or the pipeline did not
    /// complete cleanly (a transient failure is not cached, so it retries).
    async fn coverage_export_json_cached(&self, project: &Path, target: &str) -> Option<String> {
        // A target without a harness has nothing to measure. Answer before
        // taking the target lease, which creates the workspace directory: a
        // view reading coverage for every discovered target otherwise leaves
        // one empty workspace per target. The locked path checks again.
        if !has_measurable_harness(&workspace_dir(project, target)) {
            return None;
        }
        let _workspace_operation = match self.acquire_workspace_operation().await {
            Ok(lease) => lease,
            Err(error) => {
                tracing::debug!(%error, "coverage export could not acquire the workspace lease");
                return None;
            }
        };
        let _target_revision = match self.acquire_target_revision(project, target).await {
            Ok(lease) => lease,
            Err(error) => {
                tracing::debug!(%error, "coverage export could not acquire the target lease");
                return None;
            }
        };
        self.coverage_export_json_cached_locked(project, target)
            .await
    }

    /// Read or build cached coverage while the caller owns workspace-operation
    /// followed by target-revision leases.
    async fn coverage_export_json_cached_locked(
        &self,
        project: &Path,
        target: &str,
    ) -> Option<String> {
        let workspace = workspace_dir(project, target);
        if !has_measurable_harness(&workspace) {
            return None;
        }
        // Before the signature is taken, so the measurement is cached under
        // the source it measured.
        if let Some(harness) = self.active_harness_record(&workspace).await {
            if let Err(error) = super::harness_workspace::restore_harness_file(&workspace, &harness)
            {
                tracing::warn!(%error, "the active harness source could not be restored; coverage is not measured");
                return None;
            }
        }
        let cache_key = format!("{}::{target}", project.display());
        let signature = coverage_signature(&workspace);
        if let Some((cached_sig, cached)) = export_cache()
            .lock()
            .ok()
            .and_then(|map| map.get(&cache_key).cloned())
        {
            if cached_sig == signature {
                return Some(cached);
            }
        }
        let json = self.run_coverage_export(project, &workspace).await?;
        if let Ok(mut map) = export_cache().lock() {
            map.insert(cache_key, (signature, json.clone()));
        }
        Some(json)
    }

    /// Run the C source-coverage measurement (build with instrumentation ->
    /// replay the corpus -> `llvm-cov export`) in the sandbox for an
    /// already-resolved `workspace`, returning the raw export JSON. `None`
    /// when it does not complete cleanly (so the caller does not cache a
    /// transient failure) or the active harness has no coverage build.
    /// The caller holds the workspace-operation guard and has verified a harness
    /// exists. Prefer [`Self::coverage_export_json_cached`], which adds the
    /// guard, harness check, and per-signature cache.
    ///
    /// Two sandbox commands: the build writes the coverage binary into the
    /// workspace, as every build does; the replay, which executes harness and
    /// project code, sees the workspace read-only and writes its profiles and
    /// the export into one service-owned directory.
    async fn run_coverage_export(&self, project: &Path, workspace: &Path) -> Option<String> {
        // Resolved before the approval gate is asked: a harness with no
        // coverage build has nothing to approve.
        let build = match self.coverage_build_for_active_revision(workspace).await {
            CoverageBuild::Recorded(script) => script,
            CoverageBuild::Unrecorded => {
                hf_harness::generator::standalone_coverage_build_script(COVERAGE_BINARY)
            }
            CoverageBuild::Unsupported => return None,
        };
        // The measurement compiles the staged sources and executes the result,
        // so it is an execution and needs the approval the smoke path requires
        // before it runs a harness. Enforced in this operation rather than in a
        // caller, so refinement, blocker exploration, and every transport reach
        // the same decision.
        //
        // A denial reaches the caller as an unavailable measurement, because the
        // coverage readers return `Option` and carry no denial reason. The
        // warning keeps the reason reachable instead of dropping it; refusing to
        // dispatch is the safety-relevant half.
        if let Err(error) = self
            .authorize_recorded(Action::RunHarness, "coverage_measurement", Some(project))
            .await
        {
            tracing::warn!(%error, "coverage measurement refused by the approval gate");
            return None;
        }
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: 4096,
            max_cpus: 2,
            max_duration_secs: 180,
            env: std::collections::HashMap::new(),
            ptrace: false,
        };
        let build = coverage_build_command(&build);
        tracing::debug!(%build, "source-coverage build");
        let build = vec!["sh".to_owned(), "-c".to_owned(), build];
        if !coverage_step_completed(
            "build",
            self.runtime.run_command(&build, workspace, &limits).await,
        ) {
            return None;
        }

        let output = match super::workspace::ensure_workspace_directory(
            workspace,
            Path::new(COVERAGE_OUTPUT_DIR),
        ) {
            Ok(output) => output,
            Err(error) => {
                tracing::warn!(%error, "coverage output directory is unavailable");
                return None;
            }
        };
        let image = match self
            .runtime
            .resolve_image_reference(hf_runtime::SANDBOX_IMAGE)
            .await
        {
            // A runtime with no image concept (a test double) runs unpinned.
            Ok(image) => image.map(|image| image.reference().to_owned()),
            Err(error) => {
                tracing::warn!(%error, "coverage replay has no resolvable sandbox image");
                return None;
            }
        };
        let options = hf_core::runtime::SandboxOptions {
            image,
            workspace_read_only: true,
            max_file_size_bytes: Some(MAX_COVERAGE_EXPORT_BYTES),
            extra_mounts: vec![hf_core::runtime::SandboxMount::writable(
                output.clone(),
                COVERAGE_OUTPUT_MOUNT,
            )],
            ..hf_core::runtime::SandboxOptions::default()
        };
        // The export goes to a file, not stdout: a real project's export runs
        // to megabytes, past the sandbox's captured-output cap, and a
        // truncated JSON parses as "no line data".
        let replay = coverage_replay_command(COVERAGE_OUTPUT_MOUNT);
        tracing::debug!(%replay, "source-coverage replay");
        let replay = vec!["sh".to_owned(), "-c".to_owned(), replay];
        let result = self
            .runtime
            .run_command_opts(&replay, workspace, &limits, &options)
            .await;
        let stdout = match &result {
            Ok(result) => result.stdout.clone(),
            Err(_) => String::new(),
        };
        if !coverage_step_completed("replay", result) {
            return None;
        }
        coverage_export_output(&output, stdout)
    }

    /// A harness the project ships is project code, so a fault in it is the
    /// project's: "harness defect" means a fault in code oxfuzz wrote, which
    /// reports and exports leave out.
    async fn attribute_shipped_harness(
        &self,
        target_id: Uuid,
        crashes: &mut [hf_core::crash::Crash],
    ) -> Result<(), ClassifiedError> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let shipped = store
            .list_all_targets()
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?
            .iter()
            .any(|candidate| {
                candidate.id == target_id && super::shipped_harness::is_native(candidate)
            });
        if shipped {
            reattribute_to_target(crashes);
        }
        Ok(())
    }

    /// The coverage build of the workspace's active harness revision. A
    /// workspace without a recorded revision keeps the self-contained
    /// single-directory build.
    async fn coverage_build_for_active_revision(&self, workspace: &Path) -> CoverageBuild {
        let Some(harness) = self.active_harness_record(workspace).await else {
            return CoverageBuild::Unrecorded;
        };
        // Build what the revision's fuzzing build compiled (its project flags
        // and linked project units), so a real project with a generated
        // config header and several `main`s builds for coverage.
        hf_harness::generator::coverage_build_script(&harness, workspace, COVERAGE_BINARY)
            .map_or(CoverageBuild::Unsupported, CoverageBuild::Recorded)
    }

    /// The sandbox image `run` was fuzzed in, when the run recorded one and
    /// it is still on this machine.
    ///
    /// A scan replays the run's own binary, which was built in that image
    /// against its libraries; the configured tag may name another image by
    /// now. An image that has been removed is not named: a sandbox command
    /// that cannot start is not a replay that found no fault, so the scan
    /// then runs on the configured image, as it does for a run from before
    /// the image was recorded.
    async fn present_run_image(&self, run: &RunRecord) -> Option<String> {
        let digest = run
            .sandbox_rev
            .as_deref()?
            .strip_prefix(super::EXACT_DOCKER_IMAGE_REV_PREFIX)?;
        let image =
            hf_core::runtime::ImmutableImageReference::from_sha256_id(format!("sha256:{digest}"))
                .ok()?;
        if self.runtime.image_present(image.reference()).await {
            return Some(image.reference().to_owned());
        }
        tracing::info!(
            run_id = %run.id,
            "the sandbox image the run was fuzzed in is no longer here; scanning on the configured image"
        );
        None
    }

    /// The stored record of the workspace's active harness revision.
    async fn active_harness_record(&self, workspace: &Path) -> Option<hf_core::harness::Harness> {
        let id = super::harness_workspace::read_current_harness_id(workspace)?;
        // A store that cannot answer leaves the revision unknown, which the
        // callers treat as "no recorded revision".
        self.store.as_ref()?.get_harness(id).await.ok()?
    }

    /// Replay a single crash input through the compiled harness in the sandbox
    /// and return the combined stdout+stderr (the sanitizer trace). A forced
    /// stop or runtime failure is inconclusive and returns `None`. The replay
    /// runs on `image`, a resolved sandbox image, or on the runtime's
    /// configured image when `None`. The caller owns the necessary workspace
    /// lease.
    async fn reproduce_crash_on_image_locked(
        &self,
        workspace: &Path,
        binary_host: &Path,
        input_host_path: &Path,
        replay: CrashReplay,
        image: Option<String>,
    ) -> Option<String> {
        if !binary_host.is_file() {
            return None;
        }
        let binary = container_input_path(workspace, binary_host);
        let go_replay = go_failing_input(workspace, input_host_path);
        // A Go failing input has its own command; `replay` builds every other.
        let fed_by_replay = go_replay.is_none();
        let (cmd, workdir) = match go_replay {
            // A Go failing input is replayed by name from the directory that
            // holds its `testdata/fuzz` tree, with no fuzzing.
            Some(go) => (
                hf_engine::go_native::build_replay_args(&binary, &go.fuzz_test, &go.name),
                Some(go.working_directory),
            ),
            None => (
                replay.command(
                    &binary,
                    &container_input_path(workspace, input_host_path),
                    replay_input_len(input_host_path),
                ),
                None,
            ),
        };
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: 2048,
            max_cpus: 1,
            max_duration_secs: 30,
            env: replay.env(),
            ptrace: false,
        };
        let sandbox = hf_core::runtime::SandboxOptions {
            image,
            workspace_read_only: true,
            workdir,
            ..hf_core::runtime::SandboxOptions::default()
        };
        match self.scan_command(&cmd, workspace, &limits, &sandbox).await {
            // A replay through honggfuzz that could not start, or that
            // honggfuzz stopped at the per-input timeout, observed nothing.
            Ok(result)
                if result.termination == hf_core::runtime::CommandTermination::Completed
                    && fed_by_replay
                    && replay.showed_nothing(result.exit_code) =>
            {
                tracing::warn!(
                    output = %result.stderr.chars().take(400).collect::<String>(),
                    "the replay through honggfuzz showed nothing about the input"
                );
                None
            }
            // A crashing input exits non-zero; the trace is the useful output.
            Ok(result) if result.termination == hf_core::runtime::CommandTermination::Completed => {
                Some(replay_log(&result.stdout, &result.stderr, result.exit_code))
            }
            Ok(result) => {
                tracing::warn!(termination = ?result.termination, "crash reproduction did not complete");
                None
            }
            Err(e) => {
                tracing::warn!("crash reproduction failed: {e}");
                None
            }
        }
    }

    /// Replay one input under honggfuzz, whose input buffer is what exposes a
    /// short over-read. Returns the fault report, an empty string when no
    /// fault was reported, or `None` when the replay did not complete, which
    /// includes an input honggfuzz stopped at the per-input timeout.
    async fn replay_through_honggfuzz_locked(
        &self,
        workspace: &Path,
        binary_host: &Path,
        input: &Path,
        run_id: Uuid,
        input_timeout: Option<std::time::Duration>,
        image: Option<&str>,
    ) -> Option<String> {
        let root = match regress_replay_root(workspace, run_id) {
            Ok(root) => root,
            Err(error) => {
                tracing::warn!("honggfuzz replay could not be staged: {error}");
                return None;
            }
        };
        let trace = self
            .run_honggfuzz_replay(workspace, binary_host, input, &root, input_timeout, image)
            .await;
        // Best effort: no later replay reads it. One left by an interrupted
        // replay stays in the run's triage directory.
        let _ = std::fs::remove_dir_all(&root);
        match trace {
            Ok(trace) => trace,
            Err(error) => {
                tracing::warn!("honggfuzz replay could not be staged: {error}");
                None
            }
        }
    }

    async fn run_honggfuzz_replay(
        &self,
        workspace: &Path,
        binary_host: &Path,
        input: &Path,
        root: &Path,
        input_timeout: Option<std::time::Duration>,
        image: Option<&str>,
    ) -> std::io::Result<Option<String>> {
        let input_dir = root.join("in");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&input_dir)?;
        std::fs::create_dir_all(&out_dir)?;
        let input_len = std::fs::copy(input, input_dir.join("input"))?;
        let out_container = container_input_path(workspace, &out_dir);
        let cmd = hf_engine::honggfuzz::build_replay_args(
            &container_input_path(workspace, binary_host),
            &container_input_path(workspace, &input_dir),
            &out_container,
            input_timeout,
            input_len,
        );
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: 2048,
            max_cpus: 1,
            max_duration_secs: 30,
            env: std::collections::HashMap::new(),
            ptrace: false,
        };
        let sandbox = hf_core::runtime::SandboxOptions {
            image: image.map(str::to_owned),
            workspace_read_only: true,
            extra_mounts: vec![hf_core::runtime::SandboxMount::writable(
                out_dir.clone(),
                out_container,
            )],
            ..hf_core::runtime::SandboxOptions::default()
        };
        let log = match self.scan_command(&cmd, workspace, &limits, &sandbox).await {
            Ok(result)
                if result.termination == hf_core::runtime::CommandTermination::Completed
                    && result.exit_code == 0 =>
            {
                result.stderr
            }
            Ok(result) => {
                tracing::warn!(
                    termination = ?result.termination,
                    exit_code = result.exit_code,
                    "honggfuzz replay did not complete"
                );
                return Ok(None);
            }
            Err(error) => {
                tracing::warn!("honggfuzz replay failed: {error}");
                return Ok(None);
            }
        };
        // The replay could write anything into its output directory, so the
        // report is opened there without following a link and only as a
        // regular file, then read up to the sanitizer report cap.
        let report = match super::workspace_file::open_workspace_file(
            &out_dir,
            Path::new("HONGGFUZZ.REPORT.TXT"),
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // honggfuzz stops an input at the per-input timeout, counts
                // it and writes no report, and exits 0 as for a clean
                // replay. Such an input was not run to its end.
                if hf_engine::honggfuzz::summary_timeouts(&log).is_some_and(|count| count > 0) {
                    tracing::warn!("honggfuzz stopped the input at the per-input timeout");
                    return Ok(None);
                }
                return Ok(Some(String::new()));
            }
            Err(error) => return Err(error),
        };
        let mut text = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(report, hf_crash::MAX_SANITIZER_REPORT_BYTES as u64),
            &mut text,
        )?;
        Ok(Some(honggfuzz_report_trace(
            String::from_utf8_lossy(&text).into_owned(),
        )))
    }

    /// Run CASR over the crash dir in the sandbox, returning one `Crash` per
    /// unique (clustered) report with its severity/analysis. Returns `None` when
    /// CASR is unavailable or produced nothing, so the caller can fall back.
    /// Run CASR while the caller owns the workspace lease.
    async fn run_casr_triage_locked(
        &self,
        workspace: &Path,
        out_dir: &Path,
        binary_host: &Path,
        engine: EngineKind,
        scanned: ScannedRun<'_>,
        replay: CrashReplay,
    ) -> Result<
        Option<(
            Vec<hf_core::crash::Crash>,
            std::collections::HashMap<PathBuf, String>,
        )>,
        ClassifiedError,
    > {
        let ScannedRun {
            run_id,
            target_id,
            image,
        } = scanned;
        if !casr_replays(engine, replay) {
            return Ok(None);
        }
        if !binary_host.is_file() {
            return Ok(None);
        }
        let binary = container_input_path(workspace, binary_host);
        if !out_dir.exists() {
            return Ok(None);
        }
        // CASR's input expectation differs by driver: `casr-afl` walks the AFL
        // output tree (out/<instance>/crashes/...), while `casr-libfuzzer` wants
        // a flat directory of crash inputs. For non-AFL engines we stage only
        // real crash inputs into a clean dir, since engines like honggfuzz mix
        // coverage maps and logs into `out` that CASR would otherwise replay.
        let mut held_back = 0;
        let triage_dir = run_triage_dir(workspace, run_id, None)?;
        let crash_dir = if engine == EngineKind::AflPlusPlus {
            container_input_path(workspace, out_dir)
        } else {
            let staging = triage_dir.join("casr_in");
            let _ = std::fs::remove_dir_all(&staging);
            let staged = stage_crash_inputs(engine, out_dir, &staging)?;
            if staged.staged == 0 && staged.skipped == 0 {
                return Ok(None);
            }
            if staged.skipped > 0 {
                // A crash input that could not be staged would silently be
                // absent from triage; fail the step so the loss is visible.
                return Err(ClassifiedError::Internal(format!(
                    "could not stage {} of {} crash input(s) for CASR triage",
                    staged.skipped,
                    staged.staged + staged.skipped
                )));
            }
            held_back = staged.held_back;
            if held_back > 0 {
                tracing::warn!(
                    run_id = %run_id,
                    replayed = staged.staged,
                    held_back,
                    "the run retained more crash inputs than one CASR pass replays; \
                     replaying an even sample"
                );
            }
            container_input_path(workspace, &staging)
        };
        // Fresh CASR output directory each pass.
        let casr_host = triage_dir.join("casr_out");
        let _ = std::fs::remove_dir_all(&casr_host);
        std::fs::create_dir_all(&casr_host).map_err(|error| {
            ClassifiedError::Internal(format!(
                "create CASR output directory {}: {error}",
                casr_host.display()
            ))
        })?;
        let casr_container = container_input_path(workspace, &casr_host);
        let inventory = hf_crash::ingest_for_engine(out_dir, engine, run_id, target_id)?;
        let total_inputs = inventory.crashes.len();
        if total_inputs == 0 {
            // Nothing to replay: `casr-afl` on an AFL++ tree with no crash
            // input exits 1 ("No crashes found"). The other engines returned
            // above, when no input was staged.
            return Ok(None);
        }
        let input_limit_reached = inventory.artifact_limit_reached || held_back > 0;
        self.scan_progress(|progress| {
            progress.phase = ScanPhase::Casr;
            progress.total_inputs = Some(total_inputs);
            progress.input_limit_reached = input_limit_reached;
            progress.processed_inputs = Some(0);
        });
        let cmd = hf_crash::casr_command(engine, &binary, &crash_dir, &casr_container, 30);
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: 4096,
            max_cpus: 2,
            max_duration_secs: 240,
            // The environment a plain replay of this harness gets, so CASR sees
            // the stack of an abort the harness's own driver does not handle.
            env: replay.env(),
            ptrace: true,
        };
        let sandbox = hf_core::runtime::SandboxOptions {
            image: image.map(str::to_owned),
            workspace_read_only: true,
            extra_mounts: vec![hf_core::runtime::SandboxMount::writable(
                casr_host.clone(),
                casr_container.clone(),
            )],
            ..hf_core::runtime::SandboxOptions::default()
        };
        match self.scan_command(&cmd, workspace, &limits, &sandbox).await {
            Ok(r)
                if self.scan_cancelled()
                    && r.termination == hf_core::runtime::CommandTermination::Cancelled =>
            {
                // Parse only completed bounded reports after the sandbox has been reaped.
            }
            Ok(r) if r.termination == hf_core::runtime::CommandTermination::TimedOut => {
                // CASR writes one report per input as it goes, so what it
                // finished before the budget ran out is real evidence. Every
                // caller keeps it: an interactive scan is told through its
                // control, and a campaign, which has none, through the log.
                // Failing the campaign instead discarded the findings of a
                // run whose only fault was having too many crashing inputs.
                let notice =
                    "CASR exceeded its 240 second budget; completed findings were retained";
                if let Some(control) = &self.scan_control {
                    control.fail(notice.to_owned());
                } else {
                    tracing::warn!(run_id = %run_id, "{notice}");
                }
            }
            Ok(r) if r.termination != hf_core::runtime::CommandTermination::Completed => {
                return Err(ClassifiedError::Sandbox(format!(
                    "CASR triage was force-stopped: {:?}",
                    r.termination
                )));
            }
            Ok(r) if r.exit_code != 0 => {
                tracing::warn!(
                    "casr exited {}: {}",
                    r.exit_code,
                    r.stderr.lines().last().unwrap_or_default()
                );
                // Reports it wrote before failing are kept, but inputs after the
                // failure were not analysed, so the scan is not a whole one.
                self.scan_progress(|progress| progress.input_limit_reached = true);
            }
            Ok(_) => {
                // Inputs held back from this pass were not replayed.
                self.scan_progress(|progress| {
                    progress.processed_inputs = progress
                        .total_inputs
                        .map(|total| total.saturating_sub(held_back));
                });
            }
            Err(e) => {
                tracing::warn!("casr run failed, falling back to built-in triage: {e}");
                return Ok(None);
            }
        }
        let reports = collect_casreps(&casr_host);
        if reports.is_empty() && !self.scan_cancelled() {
            tracing::info!("casr produced no reports; falling back to built-in triage");
            return Ok(None);
        }
        // A report with no stack, crash line, or class is CASR saying it never
        // saw the crash (an input killed at the memory limit leaves nothing to
        // parse). Ingesting it would invent a finding per input; the built-in
        // path replays each input and classifies what actually happens.
        let unobserved = reports
            .iter()
            .filter(|(_, casr, _)| casr_report_is_unobserved(casr))
            .count();
        if unobserved > 0 && !self.scan_cancelled() {
            tracing::info!(
                "casr observed no crash for {unobserved} of {} report(s); falling back to built-in triage",
                reports.len()
            );
            return Ok(None);
        }
        // The actual crash inputs, including AFL++'s nested
        // out/<instance>/crashes/ layout, so each casrep resolves to a real file.
        let crash_inputs = collect_crash_inputs(engine, out_dir);
        let mut logs = std::collections::HashMap::new();
        let mut crashes = reports
            .into_iter()
            .map(|(path, casr, sanitizer_log)| {
                let input_path = casrep_input_path(out_dir, &path, &crash_inputs);
                if let Some(log) = sanitizer_log {
                    logs.insert(input_path.clone(), log);
                }
                let (signature, summary) = casr_identity(&casr);
                hf_core::crash::Crash {
                    control_replay: None,
                    fault: None,
                    source_excerpts: Vec::new(),
                    reproduction: None,
                    id: Uuid::new_v4(),
                    run_id,
                    target_id,
                    input_path,
                    stack_signature: signature,
                    kind: hf_crash::kind_from_short(&casr.severity_short),
                    summary,
                    minimized: false,
                    bug_report: None,
                    origin: hf_crash::crash_origin(&casr.stack.join("\n")),
                    casr: Some(casr),
                }
            })
            .collect::<Vec<_>>();
        // Bucket by CASR cluster: keep one representative per cluster (clusters
        // are CASR's own "same bug" grouping, stronger than our stack signature).
        // Crashes CASR did not cluster (cluster=None) all pass through.
        crashes = bucket_by_cluster(crashes);
        tracing::info!("casr triaged {} unique crash(es)", crashes.len());
        Ok(Some((crashes, logs)))
    }

    /// Built-in triage fallback: replay crashes in the sandbox until the set of
    /// distinct stack signatures saturates, classify, and dedup. Returns the
    /// deduped crashes plus captured sanitizer traces for bug-report drafting.
    /// Replay immutable run evidence while the caller owns the workspace lease.
    async fn legacy_triage_locked(
        &self,
        out_dir: &Path,
        workspace: &Path,
        binary_host: &Path,
        (engine, scope): (EngineKind, ScanScope),
        scanned: ScannedRun<'_>,
        replay: CrashReplay,
    ) -> Result<
        (
            Vec<hf_core::crash::Crash>,
            std::collections::HashMap<PathBuf, String>,
        ),
        ClassifiedError,
    > {
        /// Hard cap on sandbox crash replays per triage pass.
        const MAX_REPRODUCE: usize = 300;
        /// Stop reproducing after this many consecutive crashes with no new
        /// stack signature (the distinct-bug set has saturated).
        const SIGNATURE_STAGNATION: usize = 40;

        let ScannedRun {
            run_id,
            target_id,
            image,
        } = scanned;

        let ingested = hf_crash::ingest_for_engine(out_dir, engine, run_id, target_id)?;
        if ingested.is_truncated() {
            tracing::warn!(
                run_id = %run_id,
                artifact_limit_reached = ingested.artifact_limit_reached,
                report_limit_reached = ingested.report_limit_reached,
                "triage crash ingestion reached a safety limit"
            );
        }
        let input_limit_reached = ingested.artifact_limit_reached;
        let needs_replay_flags = |crash: &hf_core::crash::Crash| {
            !replay
                .reproducing_input(&crash.input_path)
                .replay_flags()
                .is_empty()
        };
        let mut crashes = ingested.crashes;
        if scope == ScanScope::NeedingReplayFlags {
            crashes.retain(needs_replay_flags);
            if crashes.is_empty() {
                return Ok((Vec::new(), std::collections::HashMap::new()));
            }
        }
        // An input that shows only under replay flags is another kind of
        // finding than the crashes it is listed after. It goes first, so a
        // long row of inputs of one crash does not saturate the scan before
        // it is replayed. The order of the others is kept.
        crashes.sort_by_key(|crash| !needs_replay_flags(crash));
        let total_ingested = crashes.len();
        let mut logs: std::collections::HashMap<PathBuf, String> = std::collections::HashMap::new();
        let mut reproduced: Vec<hf_core::crash::Crash> = Vec::new();
        let mut seen_signatures: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        let mut since_new_signature = 0usize;
        // The scan that follows CASR's replays inputs CASR's progress has
        // already counted; only a scan of every input reports its own.
        let reports_progress = scope == ScanScope::Every;
        if reports_progress {
            self.scan_progress(|progress| {
                progress.phase = ScanPhase::Fallback;
                progress.replay_limit = MAX_REPRODUCE;
                progress.total_inputs = Some(total_ingested);
                progress.input_limit_reached = input_limit_reached;
                progress.processed_inputs = Some(0);
            });
        }
        let mut capped = false;
        for mut crash in crashes {
            if self.scan_cancelled() {
                break;
            }
            // Stopping on a saturated signature set is the strategy; stopping
            // on the cap leaves inputs unreplayed that might hold another bug.
            if reproduced.len() >= MAX_REPRODUCE {
                capped = true;
                break;
            }
            if since_new_signature >= SIGNATURE_STAGNATION {
                break;
            }
            let log = self
                .reproduce_crash_on_image_locked(
                    workspace,
                    binary_host,
                    &crash.input_path,
                    replay,
                    image.map(str::to_owned),
                )
                .await;
            if self.scan_cancelled() {
                break;
            }
            // A replay that reports no fault is not evidence against the
            // report the engine wrote when the input crashed: honggfuzz
            // poisons the bytes after the input only while fuzzing, so a
            // short over-read replays cleanly through the standalone driver.
            // Classifying that output would replace the engine's description
            // with whatever the clean exit happened to print.
            let replay_ran = log.is_some();
            let log = log.filter(|value| {
                crash.summary.is_empty() || replay_reports_a_fault(value, &crash.input_path)
            });
            if log.as_deref().is_none_or(|value| value.trim().is_empty()) {
                // A replay that did not run says nothing about the signature
                // set, so only one that ran and reported no fault counts.
                if replay_ran {
                    since_new_signature += 1;
                }
            } else if let Some(log) = log.as_deref() {
                let (kind, sig, summary) = hf_crash::classify(log);
                crash.kind = kind;
                // Only an unclassified log without a fault marker is the
                // program's ordinary output; its wording names no defect.
                crash.summary = if kind == hf_core::crash::CrashKind::Other
                    && !replay_reports_a_fault(log, &crash.input_path)
                {
                    NO_FAULT_ON_REPLAY.to_owned()
                } else {
                    summary
                };
                // The origin comes from the same log as the classification. A
                // replay without symbolized frames keeps the ingested origin.
                let replay_origin = hf_crash::crash_origin(log);
                if replay_origin != hf_core::crash::CrashOrigin::Unknown {
                    crash.origin = replay_origin;
                }
                if seen_signatures.insert(sig.clone()) {
                    since_new_signature = 0;
                } else {
                    since_new_signature += 1;
                }
                crash.stack_signature = sig;
            }
            if let Some(log) = log {
                logs.insert(crash.input_path.clone(), log);
            }
            reproduced.push(crash);
            if reports_progress {
                self.scan_progress(|progress| progress.processed_inputs = Some(reproduced.len()));
            }
        }
        if capped {
            self.scan_progress(|progress| progress.input_limit_reached = true);
        }
        if reproduced.len() < total_ingested {
            tracing::info!(
                "reproduced {} of {total_ingested} crash inputs ({} distinct signatures) before saturating",
                reproduced.len(),
                seen_signatures.len()
            );
        }
        Ok((hf_crash::dedup(reproduced), logs))
    }

    /// Ingest and deduplicate crash artifacts from the output directory.
    ///
    /// `policy` governs the LLM bug-report phase (see
    /// `triage_run_record`'s semantics).
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the output directory cannot be read.
    pub async fn triage(
        &self,
        project: &Path,
        target: &str,
        policy: AiPolicy,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        let run = match self.latest_run_record(project, Some(target)).await? {
            Some(run) => run,
            None if self.store.is_some() => {
                return Err(ClassifiedError::Validation(format!(
                    "no terminal run for target '{target}' has attributable crash evidence; run smoke qualification or a campaign before triage"
                )));
            }
            None => RunRecord::new(
                project.to_string_lossy(),
                EngineKind::LibFuzzer,
                None,
                Utc::now(),
            ),
        };
        self.triage_run_record(
            project,
            target,
            run,
            policy,
            TargetWait::RefuseWhenAnotherProcessHolds,
        )
        .await
    }

    /// Triage the evidence owned by one exact persisted run.
    ///
    /// `policy` governs the LLM bug-report phase (see
    /// `triage_run_record`'s semantics).
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the run is missing, belongs to another
    /// project/target, is nonterminal, or its evidence is invalid.
    pub async fn triage_run(
        &self,
        project: &Path,
        target: &str,
        run_id: Uuid,
        policy: AiPolicy,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        self.triage_run_waiting(
            project,
            target,
            run_id,
            policy,
            TargetWait::RefuseWhenAnotherProcessHolds,
        )
        .await
    }

    /// [`Self::triage_run`], with the caller's choice of what to do when
    /// another oxfuzz process holds the target.
    pub(crate) async fn triage_run_waiting(
        &self,
        project: &Path,
        target: &str,
        run_id: Uuid,
        policy: AiPolicy,
        wait: TargetWait,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| ClassifiedError::Validation("no database configured".to_owned()))?;
        let run = store
            .get_run(run_id)
            .await
            .map_err(|e| ClassifiedError::Storage(e.to_string()))?
            .ok_or_else(|| ClassifiedError::Validation(format!("run not found: {run_id}")))?;
        // Target ownership is proven differently for a kernel campaign. A
        // userspace run is tied to its target through the harness it ran, but
        // syzkaller fuzzes an instrumented image and has no harness, so its
        // target id is derived from the project and the kernel label instead.
        // The project and terminal-evidence checks apply to both.
        let owns_target = if run.engine == EngineKind::Syzkaller {
            // What binds a kernel run to a target is where its evidence lives:
            // the campaign retained `runs/<id>/out` under this project's
            // workspace for this kernel label. Naming a different target
            // resolves a directory the run never wrote, so this refuses rather
            // than triaging another kernel's crashes.
            run_output_dir(&workspace_dir(project, target), &run).is_ok()
        } else {
            self.run_target_id(store, &run).await?
                == Some(self.resolve_target_id_any_language(project, target).await?)
        };
        if !stored_project_matches(Path::new(&run.project_root), project)
            || !run_has_crash_evidence(run.status)
            || !owns_target
        {
            return Err(ClassifiedError::Validation(format!(
                "run {run_id} does not own terminal evidence for target '{target}'"
            )));
        }
        self.triage_run_record(project, target, run, policy, wait)
            .await
    }

    /// Triage a syzkaller campaign's retained kernel evidence.
    ///
    /// Deliberately short next to the userspace path, because most of that path
    /// does not apply: there is no binary to replay a crash against, so nothing
    /// is reproduced; CASR is a userspace replay tool and would return nothing;
    /// and syzkaller has no minimization (`syz-repro` is a separate workflow the
    /// engine capabilities already decline). What remains is parse, dedup,
    /// persist.
    async fn triage_kernel_run(
        &self,
        project: &Path,
        target: &str,
        run: &hf_storage::RunRecord,
        out_dir: &Path,
        target_id: Uuid,
    ) -> Result<Vec<hf_core::crash::Crash>, ClassifiedError> {
        let run_id = run.id;
        let ingested = hf_crash::ingest::ingest_syzkaller(out_dir, run_id, target_id)?;
        if ingested.is_truncated() {
            tracing::warn!(
                run_id = %run_id,
                artifact_limit_reached = ingested.artifact_limit_reached,
                report_limit_reached = ingested.report_limit_reached,
                "syzkaller crash ingestion reached a safety limit"
            );
        }
        // syz-manager counts every crash record, including VM failures with no
        // kernel report ("lost connection to test machine" under emulation).
        // Say which records were left out, so "no kernel bug" is not read as a
        // contradiction of the campaign's crash count.
        if !ingested.skipped_without_kernel_report.is_empty() {
            tracing::warn!(
                run_id = %run_id,
                "{} syzkaller crash record(s) hold no kernel report and are not kernel bugs: {}",
                ingested.skipped_without_kernel_report.len(),
                ingested.skipped_without_kernel_report.join("; ")
            );
        }
        self.scan_progress(|progress| {
            progress.phase = ScanPhase::Persisting;
            progress.total_inputs = Some(ingested.crashes.len());
            progress.processed_inputs = Some(ingested.crashes.len());
            progress.input_limit_reached = ingested.is_truncated();
        });
        let mut crashes = hf_crash::dedup(ingested.crashes);
        self.assign_triaged_crash_ids(run_id, &mut crashes).await?;
        if let Some(store) = self.store.as_ref() {
            store
                .upsert_crashes(&crashes)
                .await
                .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        }
        tracing::info!(
            run_id = %run_id,
            target = %target,
            crashes = crashes.len(),
            "triaged syzkaller kernel evidence"
        );
        if self.scan_control.is_some() {
            self.scan_progress(|progress| progress.findings = crashes.len());
            if self.scan_cancelled() {
                return Err(ClassifiedError::Cancelled);
            }
            return Ok(crashes);
        }
        if !crashes.is_empty() {
            self.emit_scheduler_event(
                crate::scheduler::EVENT_CRASH_FOUND,
                serde_json::json!({
                    "project": project.display().to_string(),
                    "target": target,
                    "run_id": run_id.to_string(),
                    "crashes": crashes.len(),
                }),
            )
            .await;
        }
        Ok(crashes)
    }

    /// LLM crash verifier (self-verification L2, increment 4): for each triaged
    /// crash, ask the model whether it looks like a deterministically-reproducing
    /// genuine target bug versus a harness/setup artifact, returning a verdict
    /// aligned with `crashes` (index for index).
    ///
    /// Best-effort and advisory: with no provider configured it returns `None`
    /// for every crash (no fabricated opinion), it is bounded to a fixed number
    /// of model calls per pass, and it never reclassifies, files, or closes a
    /// crash -- the verdict only informs a human reviewer (Engineering Protocol 2.12).
    /// Each prompt is retained in `crash_verify_drafts` before dispatch and its
    /// raw reply recorded once answered, so the model-visible input stays
    /// reconstructable from persisted state (Engineering Protocol 2.13). A
    /// crash the store does not know, or a prompt that cannot be retained,
    /// gets no verdict and no dispatch; without a store the whole pass yields
    /// `None` verdicts, like bug-report drafting.
    ///
    /// `policy`: `Off` returns all-`None` verdicts without a dispatch or a
    /// retained row; `Require` turns a missing provider, a missing store, or a
    /// failed model call into an `Err`; `Auto` keeps the advisory behavior.
    ///
    /// # Errors
    /// Returns a `ClassifiedError` only under [`AiPolicy::Require`].
    pub async fn verify_crashes(
        &self,
        target: &str,
        project_root: &Path,
        crashes: &[hf_core::crash::Crash],
        policy: AiPolicy,
    ) -> Result<Vec<Option<crate::verification::CrashVerdict>>, ClassifiedError> {
        // Bound the model calls per triage pass so a crash flood cannot fan out
        // into an unbounded LLM spend; extra crashes get no verdict.
        const MAX_CRASH_VERIFICATIONS: usize = 20;

        if policy == AiPolicy::Off {
            return Ok(vec![None; crashes.len()]);
        }
        let Some(pool) = self.provider_pool() else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Provider(
                    "crash verification was required but no LLM provider is configured; \
                     configure one in providers.toml or set HF_PROVIDER_API_KEY"
                        .to_owned(),
                ));
            }
            return Ok(vec![None; crashes.len()]);
        };
        // Without a store the model-visible prompt cannot be retained, so no
        // verification happens (Engineering Protocol 2.13).
        let Some(store) = self.store.as_deref() else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Storage(
                    "crash verification was required but no persistent store is \
                     configured to retain the prompts"
                        .to_owned(),
                ));
            }
            return Ok(vec![None; crashes.len()]);
        };
        // An uncanonicalizable root cannot key the durable drafts.
        let Ok(root) = canonical_project_root(project_root) else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Storage(
                    "crash verification was required but the project root could not be \
                     canonicalized to key the retained prompts"
                        .to_owned(),
                ));
            }
            return Ok(vec![None; crashes.len()]);
        };
        let provider = LlmProviderBridge::new(pool)
            .with_diagnostics(Arc::clone(&self.diagnostics), "crash_verify");

        // The target list only adds the definition and callers to the prompt;
        // a verdict without them is still worth having.
        let candidates = store.list_all_targets().await.unwrap_or_default();
        let evidence = super::target_usage::evidence_by_target(&root, &candidates, crashes).await;
        let mut verdicts = Vec::with_capacity(crashes.len());
        for (index, crash) in crashes.iter().enumerate() {
            if index >= MAX_CRASH_VERIFICATIONS {
                verdicts.push(None);
                continue;
            }
            let prompt = Self::crash_verify_prompt(
                store,
                project_root,
                target,
                crash,
                evidence.get(&crash.target_id).map(String::as_str),
            )
            .await;
            let record = hf_storage::CrashVerifyDraftRecord {
                id: Uuid::new_v4(),
                crash_id: crash.id,
                run_id: crash.run_id,
                project_root: root.to_string_lossy().into_owned(),
                prompt,
                response: None,
                created_at: Utc::now(),
                completed_at: None,
            };
            match verify_crash_with_retention(store, &provider, crash, record).await {
                Ok(verdict) => verdicts.push(verdict),
                Err(error) if policy == AiPolicy::Require => {
                    return Err(ClassifiedError::Provider(format!(
                        "crash verification was required but the model call failed: {error}"
                    )));
                }
                Err(error) => {
                    tracing::warn!("crash verification for a '{target}' crash failed: {error}");
                    verdicts.push(None);
                }
            }
        }
        Ok(verdicts)
    }

    /// Verify a single crash on demand (L2 increment 4c) by its persisted id:
    /// load the crash from the store -- never client-supplied JSON -- then run
    /// the same retained verification path as a triage pass. The crash must
    /// belong to `run_id` and that run to `project_root`, so a stale or
    /// foreign id gets no verdict instead of a verdict about another
    /// project's crash. `Ok(None)` when no provider is configured, the reply
    /// holds no verdict, or the exchange cannot be retained; `Off` returns
    /// `Ok(None)` without a dispatch.
    ///
    /// # Errors
    /// Returns a `ClassifiedError` under [`AiPolicy::Require`] for the same
    /// silent outcomes [`Self::verify_crashes`] refuses.
    pub async fn verify_crash_by_id(
        &self,
        project_root: &Path,
        crash_id: Uuid,
        run_id: Uuid,
        target: &str,
        policy: AiPolicy,
    ) -> Result<Option<crate::verification::CrashVerdict>, ClassifiedError> {
        if policy == AiPolicy::Off {
            return Ok(None);
        }
        // Without a store there is no persisted crash to load and nothing can
        // be retained, so there is no verdict (Engineering Protocol 2.13).
        let Some(store) = self.store.as_deref() else {
            if policy == AiPolicy::Require {
                return Err(ClassifiedError::Storage(
                    "crash verification was required but no persistent store is \
                     configured to retain the prompts"
                        .to_owned(),
                ));
            }
            return Ok(None);
        };
        let crash = match store.get_crash(crash_id).await {
            Ok(Some(crash)) => crash,
            // An unknown crash id means there is nothing to verify; advisory
            // absence, not an error to surface.
            Ok(None) => {
                tracing::warn!(crash = %crash_id, "verification requested for an unknown crash");
                return Ok(None);
            }
            // A storage failure leaves the persisted evidence unreadable; no
            // verdict is fabricated from the failure.
            Err(error) => {
                tracing::warn!(crash = %crash_id, %error, "crash lookup failed; no verdict");
                return Ok(None);
            }
        };
        let run = match store.get_run(run_id).await {
            Ok(Some(run)) => run,
            Ok(None) => {
                tracing::warn!(run = %run_id, "verification requested for an unknown run");
                return Ok(None);
            }
            Err(error) => {
                tracing::warn!(run = %run_id, %error, "run lookup failed; no verdict");
                return Ok(None);
            }
        };
        let requested = project_lookup_identity(project_root);
        if crash.run_id != run_id
            || !stored_project_matches(Path::new(&run.project_root), &requested)
        {
            tracing::warn!(
                crash = %crash_id,
                run = %run_id,
                "verification id mismatch; no verdict"
            );
            return Ok(None);
        }
        Ok(self
            .verify_crashes(target, project_root, std::slice::from_ref(&crash), policy)
            .await?
            .into_iter()
            .next()
            .flatten())
    }

    /// Regression check: replay stored crash inputs against the current harness
    /// and report which ones still crash.
    ///
    /// The workflow is: fix the bug, recompile the harness, smoke-qualify the
    /// new build (the approval every build needs before it first executes),
    /// then run this to confirm the fix (and catch re-introductions). The
    /// crashes are those of the newest run of the target that has any: its
    /// persisted ones, else the inputs staged under its output directory. The
    /// smoke qualification of the build under check is the newest run and
    /// saved none, so it is passed over. Requires a compiled harness binary,
    /// which must be the smoke-qualified build of the active revision when
    /// one is recorded; that revision's engine says how the binary is
    /// started. A crash whose input is gone is in the result as not checked.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the harness is missing or the action is
    /// denied by guardrails.
    pub async fn verify_regressions(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Vec<RegressionResult>, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        // Replaying crash inputs runs the (untrusted) harness in the sandbox --
        // gate it like triage.
        self.authorize_recorded(Action::Triage, "verify_regressions", Some(project))
            .await?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let workspace = workspace_dir(project, target);
        let binary_name = harness_binary_name(target);
        if !workspace.join(&binary_name).exists() {
            return Err(ClassifiedError::Validation(format!(
                "Compiled harness '{binary_name}' not found -- compile the harness first."
            )));
        }
        let build = self
            .verify_regression_build(project, target, &workspace)
            .await?;
        // Every replay runs the image the runtime resolves now; a runtime with
        // no image concept (a test double) runs unpinned.
        let image = self
            .runtime
            .resolve_image_reference(hf_runtime::SANDBOX_IMAGE)
            .await?
            .map(|image| image.reference().to_owned());

        // (crash_id, input_path) pairs: persisted crashes first, else staged.
        let mut inputs: Vec<(String, PathBuf)> = Vec::new();
        // The engine's own artifact of each minimized input.
        let mut artifacts: std::collections::HashMap<PathBuf, PathBuf> =
            std::collections::HashMap::new();
        let (latest_run, crashes) = self.run_with_findings(project, target, &workspace).await?;
        for crash in crashes {
            // A minimized input no longer has the name the engine gave the
            // finding, which says how it is replayed.
            artifacts.insert(
                crash.input_path.clone(),
                engine_artifact(&crash).to_path_buf(),
            );
            inputs.push((crash.id.to_string(), crash.input_path));
        }
        if inputs.is_empty() {
            let out_dir = match latest_run.as_ref() {
                Some(run) => run_output_dir(&workspace, run)?,
                None => workspace.join("out"),
            };
            inputs = latest_run
                .as_ref()
                .map_or_else(
                    || collect_legacy_crash_inputs(&out_dir),
                    |run| collect_crash_inputs(run.engine, &out_dir),
                )
                .into_iter()
                .map(|p| (String::new(), p))
                .collect();
        }

        // The build under check is started the way the engine it was built
        // under starts it, whatever engine found the crashes. A target from
        // before revisions were recorded has only the run to go by.
        let build_engine = build
            .as_ref()
            .map(|harness| harness.engine)
            .or(latest_run.as_ref().map(|run| run.engine));
        let honggfuzz_run = latest_run
            .as_ref()
            .filter(|_| build_engine == Some(EngineKind::Honggfuzz))
            .map(|run| {
                (
                    run.id,
                    run.config.as_ref().and_then(|config| config.input_timeout),
                )
            });
        let replay = {
            let of_build = CrashReplay::of_workspace(&workspace);
            let of_build = build_engine.map_or(of_build, |engine| of_build.built_under(engine));
            latest_run
                .as_ref()
                .map_or(of_build, |run| of_build.fuzzed_with(run.config.as_ref()))
        };
        let mut results = Vec::with_capacity(inputs.len());
        for (crash_id, input) in inputs {
            // Named in the result rather than skipped: a check that replayed
            // nothing must not read as one that found nothing still crashing.
            if !is_regular_file(&input) {
                results.push(RegressionResult {
                    crash_id,
                    input: input.display().to_string(),
                    still_crashes: false,
                    verified: false,
                    summary: "crash input is missing or not a regular file; not checked".to_owned(),
                });
                continue;
            }
            let binary = workspace.join(harness_binary_name(target));
            let trace = match honggfuzz_run {
                Some((run_id, input_timeout)) => {
                    self.replay_through_honggfuzz_locked(
                        &workspace,
                        &binary,
                        &input,
                        run_id,
                        input_timeout,
                        image.as_deref(),
                    )
                    .await
                }
                None => {
                    self.reproduce_crash_on_image_locked(
                        &workspace,
                        &binary,
                        &input,
                        replay.reproducing_input(artifacts.get(&input).unwrap_or(&input)),
                        image.clone(),
                    )
                    .await
                }
            };
            let verified = trace.is_some();
            let still_crashes = trace
                .as_deref()
                .is_some_and(|trace| replay_reports_a_fault(trace, &input));
            let summary = match trace.as_deref() {
                Some(trace) if still_crashes => regression_summary(trace),
                Some(_) => "no crash observed on replay; fix not verified".to_owned(),
                None => "replay did not complete; result is inconclusive".to_owned(),
            };
            results.push(RegressionResult {
                crash_id,
                input: input.display().to_string(),
                still_crashes,
                verified,
                summary,
            });
        }
        Ok(results)
    }

    /// Refuse a regression replay of a build no human approved.
    ///
    /// A regression check asks whether the current build still crashes, so
    /// it replays the workspace binary rather than a run's retained one. That
    /// binary runs only when it is the smoke-qualified build of the active
    /// revision, the one a human approved to execute: a later compile, of a
    /// new draft or of the same source, is a build nobody reviewed. The
    /// workspace names the active revision in a file any build can remove, so
    /// its absence is trusted only for a target with no recorded revision,
    /// from before revisions were recorded: that one has nothing to check
    /// against and replays as before.
    ///
    /// Returns the active revision, or `None` for a target without one.
    async fn verify_regression_build(
        &self,
        project: &Path,
        target: &str,
        workspace: &Path,
    ) -> Result<Option<hf_core::harness::Harness>, ClassifiedError> {
        let refused = |reason: String| {
            ClassifiedError::Validation(format!(
                "regression replay runs only the smoke-qualified build of the active harness: \
                 {reason}"
            ))
        };
        let Some(id) = super::harness_workspace::read_current_harness_id(workspace) else {
            return if self.target_has_recorded_harness(project, target).await? {
                Err(refused(
                    "the workspace no longer names its active harness revision; compile and \
                     smoke the harness again"
                        .to_owned(),
                ))
            } else {
                Ok(None)
            };
        };
        let store = self.store.as_ref().ok_or_else(|| {
            refused("the persistent service store is needed to confirm it".to_owned())
        })?;
        let harness = store
            .get_harness(id)
            .await?
            .ok_or_else(|| refused(format!("active harness revision {id} is not recorded")))?;
        self.verify_harness_qualification_files_locked(project, target, &harness)
            .await
            .map_err(|error| refused(error.to_string()))?;
        Ok(Some(harness))
    }

    /// The run whose crashes a regression check of `target` replays, with
    /// its persisted crashes: the newest terminal campaign of the target that
    /// has any crash, persisted or staged under its output directory, and
    /// without one the newest smoke run that has. A newer run that saved
    /// none is passed over; the smoke qualification of the build under check
    /// is one. Without any, the newest run and no crash.
    async fn run_with_findings(
        &self,
        project: &Path,
        target: &str,
        workspace: &Path,
    ) -> Result<(Option<RunRecord>, Vec<hf_core::crash::Crash>), ClassifiedError> {
        let latest = self.latest_run_record(project, Some(target)).await?;
        let (Some(store), Some(newest)) = (self.store.as_ref(), latest.as_ref()) else {
            return Ok((latest, Vec::new()));
        };
        let Some(target_id) = self.run_target_id(store, newest).await? else {
            let crashes = store.list_crashes_by_run(newest.id).await?;
            return Ok((latest, crashes));
        };
        let project = canonical_project_root(project)?;
        // A smoke run that crashed qualified nothing, and what it saved is
        // as likely a fault of its draft as one of the target. Its crashes
        // are replayed only when no campaign has any.
        let mut of_smoke_run = None;
        for run in store.list_runs(None).await? {
            if !stored_project_matches(Path::new(&run.project_root), &project)
                || !super::run_has_crash_evidence(run.status)
                || self.run_target_id(store, &run).await? != Some(target_id)
            {
                continue;
            }
            let smoke = run.kind == hf_storage::RunKind::Smoke;
            if smoke && of_smoke_run.is_some() {
                continue;
            }
            let crashes = store.list_crashes_by_run(run.id).await?;
            let staged = || {
                run_output_dir(workspace, &run)
                    .is_ok_and(|out_dir| !collect_crash_inputs(run.engine, &out_dir).is_empty())
            };
            if crashes.is_empty() && !staged() {
                continue;
            }
            if !smoke {
                return Ok((Some(run), crashes));
            }
            of_smoke_run = Some((Some(run), crashes));
        }
        Ok(of_smoke_run.unwrap_or((latest, Vec::new())))
    }

    /// Whether the store holds a harness revision of `target`, a bare symbol
    /// or a file-qualified selector as the workspace is named by. Reads
    /// stored discovery only: a target the store does not know has no
    /// revision.
    ///
    /// A symbol several files define counts when any of them has a revision:
    /// the answer decides whether a missing marker is trusted, and an
    /// ambiguous name must not be the way around that.
    async fn target_has_recorded_harness(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<bool, ClassifiedError> {
        let Some(store) = self.store.as_ref() else {
            return Ok(false);
        };
        let project = canonical_project_root(project)?;
        for candidate in store.list_all_targets().await? {
            if (candidate.symbol == target
                || super::qualified_target_selector(&candidate) == target)
                && stored_project_matches(&candidate.project_root, &project)
                && !store.list_harnesses(candidate.id).await?.is_empty()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Functions covered by a fuzz run, for the call-tree coverage overlay.
    ///
    /// Parses the shared cached `llvm-cov export` for per-function execution
    /// counts -- engine-agnostic, since the export comes from a purpose-built
    /// coverage binary rather than the run's. Empty when no harness was built or
    /// coverage tooling is unavailable.
    pub async fn coverage_functions(&self, project: &Path, target: &str) -> Vec<String> {
        self.coverage_export_json_cached(project, target)
            .await
            .map_or_else(Vec::new, |json| parse_covered_functions(&json))
    }

    /// The uncovered frontier for a target: the `file:line` locations the
    /// current corpus has not reached, extracted from the same `llvm-cov export`
    /// the covered-set overlay uses. Drives targeted harness refinement
    /// ([`Self::harness_refine`]). Empty when no C or C++ harness was built or the
    /// coverage tooling is unavailable. Cached per target by the corpus+harness
    /// signature, like [`Self::coverage_functions`].
    pub async fn coverage_uncovered(
        &self,
        project: &Path,
        target: &str,
    ) -> Vec<hf_coverage::UncoveredRegion> {
        self.coverage_export_json_cached(project, target)
            .await
            .map_or_else(Vec::new, |json| {
                hf_coverage::parse_llvm_cov_uncovered(&json)
            })
    }

    pub(crate) async fn coverage_uncovered_locked(
        &self,
        project: &Path,
        target: &str,
    ) -> Vec<hf_coverage::UncoveredRegion> {
        self.coverage_export_json_cached_locked(project, target)
            .await
            .map_or_else(Vec::new, |json| {
                hf_coverage::parse_llvm_cov_uncovered(&json)
            })
    }

    pub(crate) async fn coverage_functions_locked(
        &self,
        project: &Path,
        target: &str,
    ) -> Vec<String> {
        self.coverage_export_json_cached_locked(project, target)
            .await
            .map_or_else(Vec::new, |json| parse_covered_functions(&json))
    }

    /// Line/region/function coverage totals for a fuzz run.
    ///
    /// Complements [`Self::coverage_functions`] (which names covered functions
    /// for the call-tree overlay) with the structural percentages reviewers
    /// actually report: lines, functions, and regions covered out of the total.
    /// Builds the same source-based-coverage binary in the sandbox, replays the
    /// corpus, and parses the `llvm-cov export` totals. Returns `None` when no
    /// harness was built or the coverage tooling is unavailable. Cached per
    /// target by the corpus+harness signature, like the covered-function set.
    ///
    /// # Errors
    /// Returns [`ClassifiedError::Validation`] naming the reason when the
    /// active harness is in a language source coverage does not measure.
    pub async fn coverage_summary(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Option<hf_coverage::CoverageSummary>, ClassifiedError> {
        if let Some(reason) = self.coverage_unmeasured_reason(project, target).await {
            return Err(ClassifiedError::Validation(reason));
        }
        Ok(self
            .coverage_export_json_cached(project, target)
            .await
            .and_then(|json| hf_coverage::parse_llvm_cov_summary(&json)))
    }

    /// The coverage summary of `target` when a measurement of its current
    /// corpus and harness is already held, and `None` otherwise. It never
    /// measures: a view reads this when it opens, where nobody asked for the
    /// harness to be executed, so no approval is requested and no refusal is
    /// recorded. [`Self::coverage_summary`] is the measuring twin.
    ///
    /// # Errors
    /// Returns [`ClassifiedError::Validation`] naming the reason when the
    /// active harness is in a language source coverage does not measure.
    pub async fn coverage_summary_cached(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<Option<hf_coverage::CoverageSummary>, ClassifiedError> {
        if let Some(reason) = self.coverage_unmeasured_reason(project, target).await {
            return Err(ClassifiedError::Validation(reason));
        }
        Ok(cached_coverage_export(project, target)
            .and_then(|json| hf_coverage::parse_llvm_cov_summary(&json)))
    }

    /// The functions covered by a measurement of `target`'s current corpus and
    /// harness that is already held, and none otherwise. It never measures, so
    /// no approval is requested; [`Self::coverage_functions`] is the measuring
    /// twin.
    #[must_use]
    pub fn coverage_functions_cached(&self, project: &Path, target: &str) -> Vec<String> {
        cached_coverage_export(project, target)
            .map_or_else(Vec::new, |json| parse_covered_functions(&json))
    }

    /// Why the active harness of `target` has no source coverage: `Some` for
    /// a language whose engine is not an LLVM build ([`coverage_unmeasured`]).
    async fn coverage_unmeasured_reason(&self, project: &Path, target: &str) -> Option<String> {
        let workspace = workspace_dir(project, target);
        let harness = self.active_harness_record(&workspace).await?;
        coverage_unmeasured(&harness)
    }

    /// The line-by-line coverage of `target` as an lcov tracefile and one
    /// self-contained HTML page, from the same cached measurement
    /// [`Self::coverage_summary`] reads. Paths are relative to the project
    /// layout; source text is the staged copy the measurement compiled.
    ///
    /// # Errors
    /// Returns [`ClassifiedError::Validation`] when no measurement is
    /// available (no C or C++ harness, no corpus, a refused approval, or missing
    /// coverage tooling) or the export holds no line data.
    pub async fn coverage_line_report(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<super::CoverageLineReport, ClassifiedError> {
        if let Some(reason) = self.coverage_unmeasured_reason(project, target).await {
            return Err(ClassifiedError::Validation(reason));
        }
        let json = self
            .coverage_export_json_cached(project, target)
            .await
            .ok_or_else(|| {
                ClassifiedError::Validation(
                    "no coverage measurement is available: compile a C or C++ harness and build a \
                     corpus first, and approve the coverage run"
                        .to_owned(),
                )
            })?;
        let report = hf_coverage::parse_llvm_cov_lines(&json).ok_or_else(|| {
            ClassifiedError::Validation(
                "the coverage measurement holds no line data to report".to_owned(),
            )
        })?;
        let workspace = workspace_dir(project, target);
        let title = format!("Coverage: {target}");
        Ok(super::CoverageLineReport {
            lcov: report.to_lcov(&report_display_path),
            html: report.to_html(&title, &report_display_path, &|recorded| {
                staged_report_source(&workspace, recorded)
            }),
            files: report.files.len(),
            skipped_files: report.skipped_files,
            lines_hit: report.lines_hit(),
            lines_total: report.lines_total(),
        })
    }

    /// The coverage totals and covered-function count a report shows, from one
    /// measurement.
    ///
    /// [`Self::coverage_summary`] and [`Self::coverage_functions`] each request
    /// the measurement, and a refused or failed measurement is not cached, so
    /// reading them in turn asks the approval gate twice for one report. This
    /// reads the export once and derives both figures from it.
    pub(crate) async fn coverage_report_figures(
        &self,
        project: &Path,
        target: &str,
    ) -> (Option<hf_coverage::CoverageSummary>, usize) {
        match self.coverage_export_json_cached(project, target).await {
            Some(json) => (
                hf_coverage::parse_llvm_cov_summary(&json),
                covered_function_count(&json),
            ),
            None => (None, 0),
        }
    }
}

/// Retain one crash-verification prompt, dispatch it, and record the raw
/// reply. `Ok(None)` when the exchange cannot be retained or the reply holds
/// no verdict: advisory only, never fabricated. `Err` carries a provider call
/// failure so the caller's policy can decide between a warned skip (`Auto`)
/// and an error (`Require`).
///
/// # Errors
/// Returns the provider error from the dispatch, and nothing else.
async fn verify_crash_with_retention(
    store: &hf_storage::Store,
    provider: &LlmProviderBridge,
    crash: &hf_core::crash::Crash,
    record: hf_storage::CrashVerifyDraftRecord,
) -> Result<Option<crate::verification::CrashVerdict>, ClassifiedError> {
    use hf_core::provider::{ChatRequest, LlmProvider as _};
    use hf_core::types::Message;

    if record.prompt.len() > hf_storage::MAX_CRASH_VERIFY_DRAFT_BYTES {
        tracing::warn!(
            crash = %record.crash_id,
            bytes = record.prompt.len(),
            "crash-verify prompt exceeds the retained size; no verdict"
        );
        return Ok(None);
    }
    if let Err(error) = store.begin_crash_verify_draft(&record).await {
        // A crash the store does not know fails the cascading foreign key,
        // and any other failure is a storage fault. Either way the prompt is
        // not reconstructable from persisted state, so the provider is never
        // called and the crash gets no verdict (Engineering Protocol 2.13).
        tracing::warn!(
            crash = %record.crash_id,
            %error,
            "crash-verify prompt not retained; no verdict"
        );
        return Ok(None);
    }
    let request = ChatRequest::from_messages(vec![Message::user(record.prompt)]);
    match provider.chat_completion(&request).await {
        Ok(response) => {
            let text = response.text();
            if let Err(error) = store
                .complete_crash_verify_draft(record.id, text, Utc::now())
                .await
            {
                // The prompt is retained; only the raw response failed to
                // record. The parsed verdict is still advisory output.
                tracing::warn!(
                    crash = %record.crash_id,
                    %error,
                    "crash-verify response not retained"
                );
            }
            Ok(super::crash_verify::verdict_on(crash, text))
        }
        Err(error) => Err(ClassifiedError::Provider(error.to_string())),
    }
}

#[cfg(feature = "coverage-blockers")]
impl ServiceContainer {
    /// Explore a target's coverage blockers and propose one next experiment.
    ///
    /// Reads the cached `llvm-cov` export and the discovery call graph. Starts
    /// no campaign, refines no harness, and grows no corpus. An absent
    /// measurement is a result naming why it is absent, with no blocker list.
    ///
    /// # Errors
    /// Returns `ClassifiedError::Validation` when the target is unknown, or a
    /// discovery error.
    pub async fn explore_coverage_blockers(
        &self,
        req: crate::coverage_blockers::CoverageBlockerRequest,
    ) -> Result<crate::coverage_blockers::CoverageBlockerView, ClassifiedError> {
        use crate::coverage_blockers::{
            explore_blockers, propose_experiment, CoverageBlockerView, MeasurementStatus,
            NextExperiment, NextExperimentKind, COVERAGE_BLOCKER_SCHEMA_VERSION,
        };

        let project = std::path::Path::new(&req.project);
        let inventory = self.discover(project, req.lang).await?;
        // An unknown target is a mistake to surface, not an empty exploration.
        if super::project_identity::select_target_candidate(&inventory.candidates, &req.target)?
            .is_none()
        {
            return Err(ClassifiedError::Validation(format!(
                "target '{}' not found",
                req.target
            )));
        }

        let Some(json) = self.coverage_export_json_cached(project, &req.target).await else {
            return Ok(CoverageBlockerView {
                schema_version: COVERAGE_BLOCKER_SCHEMA_VERSION,
                measurement: MeasurementStatus::Unavailable {
                    reason_code: "no_coverage_measurement".to_owned(),
                },
                blockers: Vec::new(),
                experiment: NextExperiment {
                    kind: NextExperimentKind::NoExperimentAvailable,
                    target_function: None,
                    reason_code: "no_coverage_measurement".to_owned(),
                },
            });
        };

        let covered = parse_covered_functions(&json);
        let uncovered = hf_coverage::parse_llvm_cov_uncovered(&json);
        let blockers = explore_blockers(&covered, &uncovered, &inventory.call_graph);
        let experiment = propose_experiment(&blockers);
        let signature = coverage_signature(&workspace_dir(project, &req.target));
        Ok(CoverageBlockerView {
            schema_version: COVERAGE_BLOCKER_SCHEMA_VERSION,
            measurement: MeasurementStatus::Available {
                signature: format!("{signature:016x}"),
            },
            blockers,
            experiment,
        })
    }
}

/// The held export for `target`'s current corpus and harness, if any. The key
/// and signature mirror `coverage_export_json_cached_locked`; this peek
/// deliberately skips its compute-on-miss half.
fn cached_coverage_export(project: &Path, target: &str) -> Option<String> {
    let workspace = workspace_dir(project, target);
    if !has_measurable_harness(&workspace) {
        return None;
    }
    let cache_key = format!("{}::{target}", project.display());
    let signature = coverage_signature(&workspace);
    // A poisoned cache lock reads as "not measured": the measuring path
    // reports the failure, and a reader has nothing better to show.
    export_cache().lock().ok().and_then(|map| {
        map.get(&cache_key)
            .filter(|(cached, _)| *cached == signature)
            .map(|(_, json)| json.clone())
    })
}

/// Whether a replay's output reports a fault. The input's own file name is
/// left out of the check: honggfuzz names a crash file after the signal that
/// ended the run (`SIGABRT.PC...`), and its standalone driver echoes the path
/// of the input it was given.
/// The log of one sandbox replay: its output, plus the memory-limit marker
/// when the kernel killed it (exit 137) before any sanitizer reported, since a
/// cgroup kill prints nothing of its own.
pub(super) fn replay_log(stdout: &str, stderr: &str, exit_code: i32) -> String {
    let mut log = format!("{stdout}\n{stderr}");
    if exit_code == 137 && !hf_crash::looks_like_crash(&log) {
        log.push('\n');
        log.push_str(hf_crash::OOM_KILL_MARKER);
    }
    log
}

/// Title of a saved crash input whose engine left no report and whose replay
/// ended without a fault. The input stays listed: the fault may depend on state
/// an earlier input left behind.
const NO_FAULT_ON_REPLAY: &str =
    "saved by the engine as a crash, but replaying it alone did not fault";

/// Whether CASR wrote a report without observing a crash.
fn casr_report_is_unobserved(casr: &hf_core::crash::CasrReport) -> bool {
    casr.stack.is_empty()
        && casr.crashline.trim().is_empty()
        && matches!(casr.severity_short.trim(), "" | "Undefined")
}

/// The signature and title a CASR report gives a finding. A crash line CASR
/// could not symbolize names a module in the run's own directory, which must
/// not set one run's report of a bug apart from another's.
fn casr_identity(casr: &hf_core::crash::CasrReport) -> (String, String) {
    let line = hf_crash::run_independent_signature(&casr.crashline);
    let signature = if let Some(leak) = casr_leak_signature(casr) {
        leak
    } else if line.is_empty() {
        casr.stack.first().cloned().unwrap_or_default()
    } else {
        line.to_owned()
    };
    let summary = if casr.severity_short.is_empty() {
        line.to_owned()
    } else {
        format!("{} at {line}", casr.severity_short)
    };
    (signature, summary)
}

/// The signature of a leak CASR reported. Its crash line is where memory is
/// allocated, which can be the one allocator of a whole project.
fn casr_leak_signature(casr: &hf_core::crash::CasrReport) -> Option<String> {
    if hf_crash::kind_from_short(&casr.severity_short) != hf_core::crash::CrashKind::Leak {
        return None;
    }
    hf_crash::leak_signature(&casr.stack.join("\n"))
}

/// The run's retained rows a full triage pass should retire: built from a
/// CASR report that observed no crash (never a classification), not produced
/// again by this pass, and carrying no operator work -- no control replay, no
/// minimized input. A model report drafted for such a row describes nothing
/// that happened, so it does not keep the row. Earlier releases ingested such
/// reports as one bogus "Undefined" finding per input.
fn unobserved_casr_rows_to_retire(
    retained: &[hf_core::crash::Crash],
    kept: &std::collections::HashSet<Uuid>,
) -> Vec<Uuid> {
    retained
        .iter()
        .filter(|row| !kept.contains(&row.id))
        .filter(|row| row.casr.as_ref().is_some_and(casr_report_is_unobserved))
        .filter(|row| row.control_replay.is_none() && !row.minimized)
        .map(|row| row.id)
        .collect()
}

#[cfg(test)]
mod unobserved_casr_retirement_tests {
    fn row(casr_short: Option<&str>) -> hf_core::crash::Crash {
        hf_core::crash::Crash {
            id: uuid::Uuid::new_v4(),
            run_id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            input_path: std::path::PathBuf::from("/w/out/default/crashes/id:000001"),
            stack_signature: String::new(),
            kind: hf_core::crash::CrashKind::Ubsan,
            summary: "Undefined at ".to_owned(),
            minimized: false,
            reproduction: None,
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            bug_report: None,
            casr: casr_short.map(|short| hf_core::crash::CasrReport {
                severity: hf_core::crash::CrashSeverity::default(),
                severity_short: short.to_owned(),
                crashline: String::new(),
                stack: Vec::new(),
                cluster: None,
            }),
            origin: hf_core::crash::CrashOrigin::default(),
        }
    }

    #[test]
    fn only_unreviewed_rows_casr_never_observed_are_retired() {
        let bogus = row(Some("Undefined"));
        let mut drafted = row(Some("Undefined"));
        drafted.bug_report = Some(hf_core::crash::BugReport {
            title: "Undefined at ".to_owned(),
            summary: "Undefined at ".to_owned(),
            repro_steps: String::new(),
            stack: String::new(),
            severity_guess: "uncertain".to_owned(),
            root_cause: None,
            suggested_fix: None,
        });
        let kept_row = row(Some("Undefined"));
        let mut minimized = row(Some("Undefined"));
        minimized.minimized = true;
        let real = row(Some("heap-buffer-overflow(write)"));
        let plain = row(None);
        let kept: std::collections::HashSet<_> = [kept_row.id].into_iter().collect();

        let retired = super::unobserved_casr_rows_to_retire(
            &[
                bogus.clone(),
                drafted.clone(),
                kept_row,
                minimized,
                real,
                plain,
            ],
            &kept,
        );

        assert_eq!(retired, vec![bogus.id, drafted.id]);
    }
}

#[cfg(test)]
mod replay_classification_tests {
    #[test]
    fn a_memory_limit_kill_is_marked_and_a_sanitizer_report_is_not() {
        let killed = super::replay_log("", "", 137);
        assert!(killed.contains(hf_crash::OOM_KILL_MARKER));
        let (_, signature, _) = hf_crash::classify(&killed);
        assert_eq!(signature, "out-of-memory-kill");

        let asan = "==1==ERROR: AddressSanitizer: heap-buffer-overflow\nSUMMARY: AddressSanitizer";
        assert!(!super::replay_log(asan, "", 137).contains(hf_crash::OOM_KILL_MARKER));
        assert!(!super::replay_log("", "", 1).contains(hf_crash::OOM_KILL_MARKER));
    }
}

/// Largest single allocation, in MiB, an out-of-memory input may make on
/// replay: half the replay's memory. libFuzzer names an input `oom-` when its
/// RSS limit was crossed; a plain replay of an allocation under that limit
/// finishes cleanly and shows nothing. Below the allocation, libFuzzer
/// reports it with the stack that made it. A run whose own limit was lower
/// is replayed under that one ([`CrashReplay::replay_flags`]).
const OOM_REPLAY_MALLOC_LIMIT_MB: u64 = 1_024;

/// The input of `crash` as its engine saved it: the original input of a
/// minimized finding, the input itself otherwise. Its name says what kind of
/// finding it is, which the name of a minimized input does not.
pub(crate) fn engine_artifact(crash: &hf_core::crash::Crash) -> &Path {
    crash
        .reproduction
        .as_ref()
        .map_or(crash.input_path.as_path(), |evidence| {
            evidence.original_input.as_path()
        })
}

/// Which inputs of a run the service's own scan replays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanScope {
    /// Every crash input the run saved.
    Every,
    /// Only the inputs whose replay needs flags a tool that starts the
    /// binary by itself does not pass: the scan that follows CASR's.
    NeedingReplayFlags,
}

/// Whether `path` is an out-of-memory input as libFuzzer saves one
/// (`oom-<sha1>`). No other engine uses the name.
fn is_out_of_memory_artifact(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("oom-"))
}

/// The replay command of a harness that owns its AFL++ loop. Outside AFL++ such
/// a harness reads its input from standard input, or from the file it is given
/// (oxfuzz's own template), so it gets both.
fn persistent_replay_command(binary: &str, input: &str) -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        "exec \"$0\" \"$1\" < \"$1\"".to_owned(),
        binary.to_owned(),
        input.to_owned(),
    ]
}

/// Without a libFuzzer driver nothing handles `SIGABRT`, so a target that calls
/// `abort` would end without a stack to classify. Leak detection is off, as
/// it is while AFL++ fuzzes the harness.
fn persistent_replay_env() -> std::collections::HashMap<String, String> {
    crate::repro::STDIN_REPLAY_ENV
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

/// How a harness takes one input outside a fuzzing run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReplayFeed {
    /// The input file is the binary's argument: a harness built around
    /// `LLVMFuzzerTestOneInput`, whichever engine's driver runs it.
    Argument,
    /// The harness owns its AFL++ loop and reads standard input by itself.
    StandardInput,
    /// The harness owns its honggfuzz loop (`HF_ITER`). It gets its input
    /// from honggfuzz alone: run by itself it stops in `HonggfuzzFetchData`
    /// with exit 1 before it reads anything (measured 2026-12-22,
    /// fuzz-sandbox 0.2.4).
    Honggfuzz,
}

/// How the crash inputs of one harness are replayed. Every replay of a crash
/// goes through it, so a harness is fed the same way by all of them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CrashReplay {
    /// The source owns an AFL++ loop (`__AFL_LOOP`, `__AFL_FUZZ_INIT`).
    afl_loop: bool,
    /// The source owns a honggfuzz loop (`HF_ITER`).
    honggfuzz_loop: bool,
    /// The engine the binary was built under, when the caller knows it.
    engine: Option<EngineKind>,
    /// The per-input timeout the run was fuzzed under, for a replay through
    /// honggfuzz. `None` away from a run, and for a run that recorded none.
    input_timeout: Option<std::time::Duration>,
    /// Whether the run whose crashes are replayed looked for leaks while it
    /// fuzzed ([`Self::fuzzed_with`]). `None` away from a run: the engine the
    /// binary was built under then says.
    run_looked_for_leaks: Option<bool>,
    /// The largest allocation, in MiB, the replayed input may make. Set for
    /// an out-of-memory finding of libFuzzer ([`Self::reproducing`]), which
    /// shows only under such a limit, whatever the replayed file is called.
    allocation_limit_mb: Option<u64>,
    /// The largest allocation the run let its target make
    /// (`hf_engine::libfuzzer::allocation_limit_mb`). `None` away from a
    /// run, and for a run without a memory limit.
    run_allocation_limit_mb: Option<u64>,
}

impl CrashReplay {
    pub(crate) fn of_source(source: Option<&str>) -> Self {
        Self {
            afl_loop: source.is_some_and(hf_harness::persistent::is_persistent_source),
            honggfuzz_loop: source.is_some_and(|source| {
                hf_core::c_unit::persistent_engine(source) == Some(EngineKind::Honggfuzz)
            }),
            engine: None,
            input_timeout: None,
            run_looked_for_leaks: None,
            allocation_limit_mb: None,
            run_allocation_limit_mb: None,
        }
    }

    /// The same harness, built under `engine`. A project's harness may carry
    /// both loops behind the preprocessor; the engine it was built under
    /// decides which of them the binary runs.
    #[must_use]
    pub(crate) fn built_under(self, engine: EngineKind) -> Self {
        Self {
            engine: Some(engine),
            ..self
        }
    }

    /// The same replay under the per-input timeout a run was fuzzed with.
    #[must_use]
    fn with_input_timeout(self, input_timeout: Option<std::time::Duration>) -> Self {
        Self {
            input_timeout,
            ..self
        }
    }

    /// The same replay for crashes that the run configured as `config`
    /// found: under that run's per-input timeout, and without leak detection
    /// when the run did not look for leaks. AFL++ and honggfuzz never do; a
    /// libFuzzer run does unless it ran in fork mode, was given the caller's
    /// own `-detect_leaks=0`, or the sanitizer was told not to in the run's
    /// environment. The run decides, and not the engine the replayed binary
    /// was built under: a regression check replays a later build, which can
    /// be one for another engine. `None` is a binary with no recorded run.
    #[must_use]
    pub(crate) fn fuzzed_with(self, config: Option<&hf_core::engine::FuzzRunConfig>) -> Self {
        Self {
            run_looked_for_leaks: config.map(|config| match config.engine {
                EngineKind::AflPlusPlus | EngineKind::Honggfuzz => false,
                EngineKind::LibFuzzer => hf_engine::libfuzzer::detects_leaks(config),
                _ => true,
            }),
            run_allocation_limit_mb: config.and_then(hf_engine::libfuzzer::allocation_limit_mb),
            ..self.with_input_timeout(config.and_then(|config| config.input_timeout))
        }
    }

    /// For the harness that is current in `workspace`.
    pub(super) fn of_workspace(workspace: &Path) -> Self {
        Self::of_source(super::harness_workspace::read_current_harness_source(workspace).as_deref())
    }

    /// For the binary `run` owns: it reads input the way the harness it was
    /// built from does, whatever the workspace's harness has become since. A
    /// run from before sources were retained uses the workspace's.
    ///
    /// # Errors
    /// Returns an error when the run's retained source is missing or does not
    /// match the digest recorded with the run.
    pub(super) fn of_run(
        workspace: &Path,
        run: &hf_storage::RunRecord,
    ) -> Result<Self, ClassifiedError> {
        let of_source = if run.harness_rev.is_none() {
            Self::of_workspace(workspace)
        } else {
            let source = run_source_path(workspace, run)?;
            // An unreadable source leaves the argument delivery every harness
            // accepts unless it was built to read standard input.
            Self::of_source(std::fs::read_to_string(source).ok().as_deref())
        };
        Ok(of_source
            .built_under(run.engine)
            .fuzzed_with(run.config.as_ref()))
    }

    /// How the binary takes an input. A source with both loops runs its
    /// honggfuzz loop only in a honggfuzz build; without a known engine it is
    /// taken for the AFL++ build.
    fn feed(self) -> ReplayFeed {
        if self.honggfuzz_loop && (self.engine == Some(EngineKind::Honggfuzz) || !self.afl_loop) {
            ReplayFeed::Honggfuzz
        } else if self.afl_loop {
            ReplayFeed::StandardInput
        } else {
            ReplayFeed::Argument
        }
    }

    /// Whether the harness reads its input from standard input outside its
    /// fuzzer, so a replay gives it the file there as well as by name.
    pub(crate) fn reads_standard_input(self) -> bool {
        self.feed() == ReplayFeed::StandardInput
    }

    /// Whether the binary takes an input when it is started by itself. A tool
    /// that runs the binary on its own (CASR, a bundle's `./binary input`)
    /// reaches nothing in one that does not.
    pub(crate) fn runs_by_itself(self) -> bool {
        self.feed() != ReplayFeed::Honggfuzz
    }

    /// Whether a replay that ended with `exit_code` did not run at all: the
    /// replay through honggfuzz could not stage its input, or honggfuzz
    /// itself failed. Its output then says nothing about the input.
    pub(crate) fn did_not_run(self, exit_code: i32) -> bool {
        self.feed() == ReplayFeed::Honggfuzz
            && exit_code == hf_engine::honggfuzz::LOOP_REPLAY_NOT_RUN_EXIT
    }

    /// The same replay for the finding of `crash`. An out-of-memory input of
    /// libFuzzer shows only under a per-allocation limit
    /// ([`OOM_REPLAY_MALLOC_LIMIT_MB`]), and the finding stays one when its
    /// input is minimized, staged for a bisection or copied into a bundle
    /// under another name. The engine's own artifact says what it is: the
    /// original input of a minimized finding, the input itself otherwise.
    #[must_use]
    pub(crate) fn reproducing(self, crash: &hf_core::crash::Crash) -> Self {
        self.reproducing_input(engine_artifact(crash))
    }

    /// [`Self::reproducing`] for a finding whose engine artifact is
    /// `artifact`.
    #[must_use]
    pub(crate) fn reproducing_input(self, artifact: &Path) -> Self {
        Self {
            allocation_limit_mb: is_out_of_memory_artifact(artifact)
                .then_some(OOM_REPLAY_MALLOC_LIMIT_MB),
            ..self
        }
    }

    /// Whether the binary takes libFuzzer flags before its input: it is
    /// started with the input as its argument, and it was not built under
    /// AFL++ or honggfuzz, whose drivers read every argument as an input file.
    fn takes_libfuzzer_flags(self) -> bool {
        self.feed() == ReplayFeed::Argument
            && !matches!(
                self.engine,
                Some(EngineKind::AflPlusPlus | EngineKind::Honggfuzz)
            )
    }

    /// The flags a replay of the finding passes before the input: the
    /// per-allocation limit of an out-of-memory finding. A run line printed
    /// for a reader carries them too.
    pub(crate) fn replay_flags(self) -> Vec<String> {
        self.allocation_limit_mb
            .filter(|_| self.takes_libfuzzer_flags())
            // The run saved the input for an allocation above its own limit,
            // which can be far below the replay's.
            .map(|limit| self.run_allocation_limit_mb.map_or(limit, |run| run.min(limit)))
            .map(|limit| format!("-malloc_limit_mb={limit}"))
            .into_iter()
            .collect()
    }

    /// The libFuzzer flags the minimizer of the finding runs under. libFuzzer
    /// judges each candidate by starting the binary with the flags it was
    /// given itself, so it needs the ones the replay passes. afl-tmin takes
    /// none of them.
    ///
    /// The leak setting of the run is not among them
    /// ([`Self::minimizer_env`] carries it). libFuzzer installs its
    /// allocation hook only while its own leak detection is on, so
    /// `-detect_leaks=0` takes the allocation limit away with it.
    pub(crate) fn minimizer_flags(self) -> Vec<String> {
        if self.engine == Some(EngineKind::LibFuzzer) {
            self.replay_flags()
        } else {
            Vec::new()
        }
    }

    /// The environment of the minimizer: the replay's for libFuzzer, which
    /// turns the sanitizer's leak detection off for a run that fuzzed without
    /// it. With it on, a crash of a target that leaks shrinks to an input
    /// that only leaks. afl-tmin sets the sanitizer options of the target
    /// itself.
    pub(crate) fn minimizer_env(self) -> std::collections::HashMap<String, String> {
        if self.engine == Some(EngineKind::LibFuzzer) {
            self.env()
        } else {
            std::collections::HashMap::new()
        }
    }

    /// Whether a replay that ended with `exit_code` ran past the per-input
    /// timeout: honggfuzz stopped the input and recorded no crash, which is
    /// neither a crash nor an input that no longer crashes.
    pub(crate) fn timed_out(self, exit_code: i32) -> bool {
        self.feed() == ReplayFeed::Honggfuzz
            && exit_code == hf_engine::honggfuzz::LOOP_REPLAY_TIMED_OUT_EXIT
    }

    /// Whether a replay that ended with `exit_code` showed nothing about the
    /// input: it [did not run](Self::did_not_run) or it
    /// [timed out](Self::timed_out).
    pub(crate) fn showed_nothing(self, exit_code: i32) -> bool {
        self.did_not_run(exit_code) || self.timed_out(exit_code)
    }

    /// The command that replays `input`, a file of `input_len` bytes (see
    /// [`replay_input_len`]), on `binary`.
    pub(crate) fn command(self, binary: &str, input: &str, input_len: u64) -> Vec<String> {
        match self.feed() {
            ReplayFeed::Argument => {
                // An engine's own `oom-` artifact names its finding itself.
                let replay = if is_out_of_memory_artifact(Path::new(input)) {
                    self.reproducing_input(Path::new(input))
                } else {
                    self
                };
                let mut command = vec![binary.to_owned()];
                command.extend(replay.replay_flags());
                command.push(input.to_owned());
                command
            }
            ReplayFeed::StandardInput => persistent_replay_command(binary, input),
            ReplayFeed::Honggfuzz => hf_engine::honggfuzz::build_loop_replay_command(
                binary,
                input,
                self.input_timeout,
                input_len,
            ),
        }
    }

    /// How the AFL++ tools feed the same harness: a run, a distillation and a
    /// coverage map must give it its input the way a replay does.
    pub(super) fn afl_delivery(self) -> hf_engine::afl::AflDelivery {
        if self.reads_standard_input() {
            hf_engine::afl::AflDelivery::StdinAndFile
        } else {
            hf_engine::afl::AflDelivery::File
        }
    }

    /// Whether an AFL++ run of the harness records standard-input delivery
    /// (`FuzzRunConfig.stdin_input`). Other engines have one delivery.
    pub(super) fn stdin_input(self, engine: hf_core::engine::EngineKind) -> bool {
        engine == hf_core::engine::EngineKind::AflPlusPlus && self.reads_standard_input()
    }

    /// The environment of the replay. honggfuzz sets the sanitizer options of
    /// the process it runs, so a replay through it adds none.
    ///
    /// AFL++ and honggfuzz fuzz with `ASan`'s leak detection off, so a binary
    /// built under either is replayed without it: a leak the run never looked
    /// for would otherwise be reported for an input that no longer crashes,
    /// and read as its crash. libFuzzer looks for leaks while it fuzzes and a
    /// leak is one of its findings, so its replay keeps the default, unless
    /// the run it comes from fuzzed without it ([`Self::fuzzed_with`]).
    pub(crate) fn env(self) -> std::collections::HashMap<String, String> {
        match self.feed() {
            ReplayFeed::StandardInput => persistent_replay_env(),
            ReplayFeed::Argument if self.fuzzed_without_leak_detection() => std::iter::once((
                "ASAN_OPTIONS".to_owned(),
                crate::repro::LEAK_DETECTION_OFF.to_owned(),
            ))
            .collect(),
            ReplayFeed::Argument | ReplayFeed::Honggfuzz => std::collections::HashMap::new(),
        }
    }

    /// Whether the crashes were found without leak detection: by the run
    /// that found them where the caller named it, and otherwise by the engine
    /// the binary was built under, since AFL++ and honggfuzz fuzz without it.
    fn fuzzed_without_leak_detection(self) -> bool {
        self.run_looked_for_leaks.map_or(
            matches!(
                self.engine,
                Some(EngineKind::AflPlusPlus | EngineKind::Honggfuzz)
            ),
            |looked| !looked,
        )
    }
}

/// The size of a crash input, for [`CrashReplay::command`]. An input whose
/// size cannot be read counts as the largest there is: a replay through
/// honggfuzz then runs every dry-run step instead of too few to reach the
/// whole input.
pub(crate) fn replay_input_len(input: &Path) -> u64 {
    std::fs::metadata(input).map_or(u64::MAX, |metadata| metadata.len())
}

/// Whether CASR can triage the crashes of `engine` for a harness replayed as
/// `replay`.
///
/// CASR replays a binary that takes an input the way a libFuzzer or AFL++
/// target does, under a sanitizer and a debugger. A Go test binary is neither; its failures are replayed by name
/// and classified from the Go runtime's own report. An Atheris, Jazzer or
/// Jazzer.js harness is a launcher whose findings are exception reports,
/// classified from the replay output. A harness that owns its honggfuzz loop
/// takes no input from CASR, which starts the binary itself.
fn casr_replays(engine: EngineKind, replay: CrashReplay) -> bool {
    replay.runs_by_itself()
        && !matches!(
            engine,
            EngineKind::GoNative | EngineKind::Atheris | EngineKind::Jazzer | EngineKind::JazzerJs
        )
}

/// Move faults blamed on the harness to the code under test.
fn reattribute_to_target(crashes: &mut [hf_core::crash::Crash]) {
    for crash in crashes {
        if crash.origin == hf_core::crash::CrashOrigin::Harness {
            crash.origin = hf_core::crash::CrashOrigin::Target;
        }
    }
}

/// A directory no earlier replay of `run_id` staged under. File sharing on
/// Docker Desktop and `OrbStack` can serve a deleted directory for a few seconds
/// after a new one takes its path; reusing one path, the replay of the next
/// crash read the previous crash's input.
///
/// # Errors
/// As [`run_triage_dir`]: a link stands where a directory above it belongs.
fn regress_replay_root(workspace: &Path, run_id: Uuid) -> Result<PathBuf, ClassifiedError> {
    Ok(run_triage_dir(workspace, run_id, Some("regress_replay"))?.join(Uuid::new_v4().to_string()))
}

/// The triage directory of `run_id` in `workspace`, or its child `below`,
/// made where it is missing.
///
/// The workspace is writable by every later sandbox build of the target, so
/// a link can stand where `runs`, the run, `triage` or `below` belongs. The
/// scan deletes, recreates and fills directories under there: through a
/// link it did that in whatever directory the link named. Each of those
/// components must be a directory.
///
/// The path returned is spelled from `workspace` as given, so paths derived
/// from it still map onto the sandbox mount.
///
/// # Errors
/// Returns `ClassifiedError::Validation` when a component is a link or a
/// file, or cannot be made.
fn run_triage_dir(
    workspace: &Path,
    run_id: Uuid,
    below: Option<&str>,
) -> Result<PathBuf, ClassifiedError> {
    let mut relative = Path::new("runs").join(run_id.to_string()).join("triage");
    if let Some(below) = below {
        relative.push(below);
    }
    super::workspace::ensure_workspace_directory(workspace, &relative)?;
    Ok(workspace.join(relative))
}

/// The line a still-crashing replay is summarized by, at most 200 characters.
///
/// A honggfuzz report's `DESCRIPTION:` carries the sanitizer's verdict, but is
/// empty for a plain signal; its `SIGNAL:` line then names the fault. Lines
/// honggfuzz starts with `!` are its own notes (an unwinder warning), not the
/// fault, though they say `ERROR`.
fn regression_summary(trace: &str) -> String {
    let lines = || trace.lines().map(str::trim);
    let description = lines().find_map(|line| {
        line.strip_prefix("DESCRIPTION:")
            .map(str::trim)
            .filter(|text| !text.is_empty())
    });
    let marked = || {
        lines().find(|line| {
            let lower = line.to_ascii_lowercase();
            !line.starts_with('!')
                && !lower.starts_with("description:")
                && (lower.contains("error") || lower.contains("summary"))
        })
    };
    let signal = || lines().find(|line| line.starts_with("SIGNAL:"));
    description
        .or_else(marked)
        .or_else(signal)
        .unwrap_or("still crashes")
        .chars()
        .take(200)
        .collect()
}

/// The trace of a replay through honggfuzz, from the report it wrote.
///
/// honggfuzz writes the report only for a crash. For a plain signal its one
/// sign of the fault is the `SIGNAL:` line, and the fault check knows only
/// `SIGSEGV` and `SIGABRT` by name: a `SIGFPE`, `SIGILL`, `SIGBUS` or
/// `SIGTRAP` report read as an input that no longer crashes. Such a report
/// gets the line the loop replay prints for the same case
/// (`hf_engine::honggfuzz::LOOP_REPLAY_SIGNAL_NOTE`). A report the fault check
/// reads, and the absence of one, are passed on unchanged.
fn honggfuzz_report_trace(report: String) -> String {
    if report.trim().is_empty() || hf_crash::looks_like_crash(&report) {
        return report;
    }
    format!(
        "{}\n{report}",
        hf_engine::honggfuzz::LOOP_REPLAY_SIGNAL_NOTE
    )
}

fn replay_reports_a_fault(log: &str, input: &Path) -> bool {
    hf_crash::replay_reports_fault(log, input.file_name().and_then(|name| name.to_str()))
}

/// The file the source-coverage replay writes its export to, in
/// [`COVERAGE_OUTPUT_DIR`].
const COVERAGE_EXPORT_FILE: &str = "cov.json";

/// The coverage binary the build leaves in the workspace.
const COVERAGE_BINARY: &str = "fuzz_cov";

/// Workspace directory holding what a coverage replay writes: its raw
/// profiles, the merged profile and the export. It is the replay's only
/// writable path.
const COVERAGE_OUTPUT_DIR: &str = "coverage";

/// Where the replay container sees [`COVERAGE_OUTPUT_DIR`].
const COVERAGE_OUTPUT_MOUNT: &str = "/cov";

/// The run a crash scan replays the evidence of.
#[derive(Clone, Copy)]
struct ScannedRun<'a> {
    run_id: Uuid,
    target_id: Uuid,
    /// The image its replays run in ([`ServiceContainer::present_run_image`]),
    /// or `None` for the configured one.
    image: Option<&'a str>,
}

/// How the active harness revision of a workspace is built for coverage.
enum CoverageBuild {
    /// The build script of the recorded revision.
    Recorded(String),
    /// No revision is recorded for the workspace.
    Unrecorded,
    /// The recorded revision has no coverage build (a language without one,
    /// or a harness that owns its input loop).
    Unsupported,
}

/// Whether a sandbox step of the coverage measurement ran to a clean end. A
/// step that did not is logged and not cached, so the next read retries.
fn coverage_step_completed(
    step: &str,
    result: Result<hf_core::runtime::CommandResult, ClassifiedError>,
) -> bool {
    match result {
        Ok(result)
            if result.termination == hf_core::runtime::CommandTermination::Completed
                && result.exit_code == 0 =>
        {
            true
        }
        Ok(result) => {
            tracing::warn!(
                step,
                termination = ?result.termination,
                exit_code = result.exit_code,
                "coverage collection did not complete cleanly; not caching so it retries"
            );
            false
        }
        Err(error) => {
            tracing::warn!(step, %error, "coverage collection failed");
            false
        }
    }
}

/// The sandbox shell line that builds the coverage binary in the workspace.
///
/// The binary of an earlier measurement is removed first: left in place, a
/// failed build would be followed by a replay of the old binary, which reads
/// as a fresh measurement. The profile files an earlier version of the
/// measurement left in the workspace root go with it.
fn coverage_build_command(build: &str) -> String {
    format!(
        "rm -f {COVERAGE_BINARY} {COVERAGE_EXPORT_FILE} cov.profraw cov.profdata; \
         ( {build} ) >/dev/null 2>&1"
    )
}

/// The sandbox shell line that replays the corpus through the coverage binary
/// and exports the result to [`COVERAGE_EXPORT_FILE`] in `output`, the
/// directory the replay may write to.
///
/// It fails when no replay process left profile data. `llvm-profdata` merges
/// empty profiles without complaint, and the export of that merge reads as a
/// measurement of 0%: a honggfuzz corpus whose inputs all overflowed a buffer
/// was reported as "0 of 3 functions reached" beside two findings inside one
/// of them.
fn coverage_replay_command(output: &str) -> String {
    let replay = hf_harness::generator::coverage_replay_script(
        &format!("./{COVERAGE_BINARY}"),
        "corpus",
        output,
    );
    format!(
        "rm -f {output}/*.profraw {output}/cov.profdata {output}/{COVERAGE_EXPORT_FILE}; \
         test -x ./{COVERAGE_BINARY} && {{ {replay}; }} \
         && find {output} -maxdepth 1 -name '*.profraw' -size +0 | grep -q . \
         && llvm-profdata merge -sparse {output}/*.profraw -o {output}/cov.profdata 2>/dev/null \
         && llvm-cov export ./{COVERAGE_BINARY} -instr-profile={output}/cov.profdata \
            > {output}/{COVERAGE_EXPORT_FILE} 2>/dev/null"
    )
}

/// Largest coverage export read back from the workspace. A large C project's
/// full export is tens of megabytes; past this the measurement is refused
/// rather than read without bound.
const MAX_COVERAGE_EXPORT_BYTES: u64 = 256 * 1024 * 1024;

/// The export a finished replay produced: the file in `output` when the
/// sandbox wrote one (read with a size cap, then removed), else the captured
/// stdout (a runtime that writes no files, as in tests).
fn coverage_export_output(output: &Path, stdout: String) -> Option<String> {
    let path = output.join(COVERAGE_EXPORT_FILE);
    let Ok(metadata) = std::fs::symlink_metadata(&path) else {
        return Some(stdout);
    };
    let read = if !metadata.is_file() {
        tracing::warn!(path = %path.display(), "coverage export is not a regular file");
        None
    } else if metadata.len() > MAX_COVERAGE_EXPORT_BYTES {
        tracing::warn!(
            bytes = metadata.len(),
            "coverage export exceeds its size cap"
        );
        None
    } else {
        std::fs::read_to_string(&path).ok()
    };
    // The next replay removes the file itself before it writes a new one, so
    // a failed removal here leaves nothing a later read could mistake.
    let _ = std::fs::remove_file(&path);
    read
}

#[cfg(all(test, unix))]
mod coverage_pipeline_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::{coverage_build_command, coverage_replay_command, COVERAGE_EXPORT_FILE};

    const OUTPUT: &str = "cov-out";

    fn executable(path: &Path, body: &str) {
        std::fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn sh(workspace: &Path, line: &str) -> bool {
        let tools = workspace.join("tools");
        let path = format!(
            "{}:{}",
            tools.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        std::process::Command::new("sh")
            .arg("-c")
            .arg(line)
            .current_dir(workspace)
            .env("PATH", path)
            .status()
            .unwrap()
            .success()
    }

    /// Build, then replay when the build succeeded, as the service does, with
    /// stand-ins for the tools that behave like the real ones as far as the
    /// lines can tell: the merge keeps whatever the profiles hold (empty
    /// profiles included), the export needs the binary and the merged
    /// profile and prints what the profile holds.
    fn run(workspace: &Path, build: &str) -> bool {
        let tools = workspace.join("tools");
        std::fs::create_dir_all(&tools).unwrap();
        std::fs::create_dir_all(workspace.join(OUTPUT)).unwrap();
        executable(
            &tools.join("llvm-profdata"),
            "out=; prev=; for a in \"$@\"; do [ \"$prev\" = -o ] && out=$a; prev=$a; done\n\
             : > \"$out\"\n\
             for a in \"$@\"; do case \"$a\" in *.profraw) cat \"$a\" >> \"$out\" ;; esac; done",
        );
        executable(
            &tools.join("llvm-cov"),
            "test -x ./fuzz_cov || exit 1\n\
             for a in \"$@\"; do case \"$a\" in -instr-profile=*) cat \"${a#-instr-profile=}\" ;; esac; done",
        );
        // macOS has no `timeout`; the sandbox image does.
        executable(&tools.join("timeout"), "shift\nexec \"$@\"");
        sh(workspace, &coverage_build_command(build))
            && sh(workspace, &coverage_replay_command(OUTPUT))
    }

    fn export(workspace: &Path) -> Option<String> {
        std::fs::read_to_string(workspace.join(OUTPUT).join(COVERAGE_EXPORT_FILE)).ok()
    }

    fn corpus(workspace: &Path, inputs: &[(&str, &str)]) {
        std::fs::create_dir_all(workspace.join("corpus")).unwrap();
        for (name, content) in inputs {
            std::fs::write(workspace.join("corpus").join(name), content).unwrap();
        }
    }

    /// A coverage binary stand-in: the profile starts empty, as the LLVM
    /// runtime leaves it, and names the inputs that ran once the process
    /// exits. An input holding `die` ends the process with nothing written.
    const BUILD_OK: &str = r#"cat > fuzz_cov <<'BIN'
#!/bin/sh
out=$(printf '%s' "$LLVM_PROFILE_FILE" | sed "s/%p/$$/")
: > "$out"
seen="start "
for a in "$@"; do
  case "$a" in -*) continue ;; esac
  [ "$(cat "$a")" = die ] && exit 9
  seen="$seen$(basename "$a") "
done
printf '%s' "$seen" > "$out"
BIN
chmod +x fuzz_cov"#;

    #[test]
    fn a_clean_build_and_replay_exports() {
        let workspace = tempfile::tempdir().unwrap();
        corpus(workspace.path(), &[("a", "x"), ("b", "y")]);
        assert!(run(workspace.path(), BUILD_OK));
        let export = export(workspace.path()).unwrap();
        assert!(export.contains("a ") && export.contains("b "), "{export}");
    }

    #[test]
    fn a_failed_build_does_not_export_the_previous_measurement() {
        let workspace = tempfile::tempdir().unwrap();
        assert!(run(workspace.path(), BUILD_OK));
        // The harness changed and no longer builds; the earlier binary and
        // export are still on disk.
        assert!(!run(workspace.path(), "false"));
        assert!(!workspace.path().join("fuzz_cov").exists());
        // The service does not replay after a failed build, and a replay run
        // anyway finds no binary and removes the old export.
        assert!(!sh(workspace.path(), &coverage_replay_command(OUTPUT)));
        assert!(export(workspace.path()).is_none());
    }

    #[test]
    fn an_input_that_ends_the_replay_process_does_not_empty_the_measurement() {
        let workspace = tempfile::tempdir().unwrap();
        corpus(
            workspace.path(),
            &[("a_ok", "x"), ("b_die", "die"), ("c_ok", "y")],
        );
        assert!(run(workspace.path(), BUILD_OK));
        let export = export(workspace.path()).unwrap();
        assert!(
            export.contains("a_ok") && export.contains("c_ok"),
            "the inputs before and after the fatal one are measured: {export}"
        );
    }

    #[test]
    fn a_replay_that_leaves_no_profile_data_is_not_a_measurement() {
        let workspace = tempfile::tempdir().unwrap();
        corpus(workspace.path(), &[("only", "die")]);
        // Every replay process died with an empty profile. The merge of empty
        // profiles succeeds and its export would read as 0% covered.
        assert!(!run(workspace.path(), BUILD_OK));
        assert!(export(workspace.path()).is_none());
    }

    #[test]
    fn an_empty_corpus_measures_the_start_up() {
        let workspace = tempfile::tempdir().unwrap();
        assert!(run(workspace.path(), BUILD_OK));
        assert_eq!(export(workspace.path()).as_deref(), Some("start "));
    }
}

#[cfg(test)]
mod coverage_export_output_tests {
    use super::{coverage_export_output, COVERAGE_EXPORT_FILE};

    #[test]
    fn the_workspace_file_wins_over_captured_stdout_and_is_removed() {
        let workspace = tempfile::tempdir().unwrap();
        let big = format!("{{\"data\":[{}]}}", "0,".repeat(700_000) + "0");
        std::fs::write(workspace.path().join(COVERAGE_EXPORT_FILE), &big).unwrap();
        let read = coverage_export_output(workspace.path(), "{\"trunc".to_owned());
        assert_eq!(
            read.as_deref(),
            Some(big.as_str()),
            "the full export, past 1 MiB"
        );
        assert!(!workspace.path().join(COVERAGE_EXPORT_FILE).exists());
    }

    #[test]
    fn without_a_file_the_captured_stdout_is_the_export() {
        let workspace = tempfile::tempdir().unwrap();
        assert_eq!(
            coverage_export_output(workspace.path(), "{}".to_owned()).as_deref(),
            Some("{}")
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_export_is_refused() {
        let workspace = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        std::os::unix::fs::symlink(outside.path(), workspace.path().join(COVERAGE_EXPORT_FILE))
            .unwrap();
        assert!(coverage_export_output(workspace.path(), "{}".to_owned()).is_none());
    }
}

/// The enrichment budget of one triage pass (minimization and bug reports).
const TRIAGE_BUDGET: std::time::Duration = std::time::Duration::from_mins(5);

/// How far past [`TRIAGE_BUDGET`] a pass may run before it is cut off: one
/// minimization (two minutes in the sandbox) plus its confirmation replays.
const TRIAGE_HARD_LIMIT_GRACE: std::time::Duration = std::time::Duration::from_mins(3);

/// Time left for the next enrichment step, or `None` once the deadline has
/// passed. No deadline means no limit.
fn enrichment_window(
    deadline: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
) -> Option<std::time::Duration> {
    match deadline {
        None => Some(std::time::Duration::MAX),
        Some(deadline) => {
            let left = deadline.saturating_duration_since(now);
            (!left.is_zero()).then_some(left)
        }
    }
}

#[cfg(test)]
mod enrichment_window_tests {
    use super::enrichment_window;
    use std::time::Duration;

    #[test]
    fn enrichment_stops_at_the_deadline_and_never_without_one() {
        let now = tokio::time::Instant::now();
        assert_eq!(
            enrichment_window(Some(now + Duration::from_secs(30)), now),
            Some(Duration::from_secs(30))
        );
        assert_eq!(enrichment_window(Some(now), now), None);
        assert_eq!(
            enrichment_window(Some(now), now + Duration::from_secs(1)),
            None
        );
        assert_eq!(enrichment_window(None, now), Some(Duration::MAX));
    }
}

#[cfg(test)]
mod replay_command_tests {
    use std::path::Path;

    #[test]
    fn a_persistent_harness_is_fed_on_standard_input_and_by_file() {
        assert_eq!(
            super::persistent_replay_command("/work/fuzz p", "/work/out/id:0,sig:06"),
            [
                "sh",
                "-c",
                "exec \"$0\" \"$1\" < \"$1\"",
                "/work/fuzz p",
                "/work/out/id:0,sig:06"
            ]
        );
        assert_eq!(
            super::persistent_replay_env()["ASAN_OPTIONS"],
            "handle_abort=1:detect_leaks=0"
        );
    }

    /// A run's binary keeps reading input the way it was built to after the
    /// workspace's harness is rewritten to read it another way.
    #[test]
    fn a_run_is_replayed_by_its_own_retained_source() {
        use sha2::{Digest as _, Sha256};
        const RUN_SOURCE: &str =
            "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }";
        const EDITED_SOURCE: &str = "int main(void) { while (__AFL_LOOP(1000)) {} return 0; }";
        let workspace = tempfile::tempdir().unwrap();
        std::fs::write(workspace.path().join("harness.source"), EDITED_SOURCE).unwrap();
        let mut run = hf_storage::RunRecord::new(
            "/project",
            hf_core::engine::EngineKind::AflPlusPlus,
            None,
            chrono::Utc::now(),
        );
        let retained = workspace
            .path()
            .join("runs")
            .join(run.id.to_string())
            .join("input");
        std::fs::create_dir_all(&retained).unwrap();
        std::fs::write(retained.join("harness.source"), RUN_SOURCE).unwrap();

        // A run from before sources were retained falls back to the workspace.
        assert_eq!(
            super::CrashReplay::of_run(workspace.path(), &run)
                .unwrap()
                .afl_delivery(),
            hf_engine::afl::AflDelivery::StdinAndFile
        );
        run.harness_rev = Some(format!("{:x}", Sha256::digest(RUN_SOURCE.as_bytes())));
        assert_eq!(
            super::CrashReplay::of_run(workspace.path(), &run)
                .unwrap()
                .afl_delivery(),
            hf_engine::afl::AflDelivery::File
        );
    }

    /// Every replay of a crash, the scan's, the confirmation's, the controls'
    /// and the bisection's, must feed the harness the same way: one that reads
    /// standard input exits cleanly when it is only given a file name.
    #[test]
    fn the_harness_source_decides_how_its_crashes_are_replayed() {
        let persistent = super::CrashReplay::of_source(Some(
            "#include <unistd.h>\nint main(void) { while (__AFL_LOOP(1000)) {} return 0; }\n",
        ));
        assert_eq!(
            persistent.command("/work/fuzz_p", "/work/in", 71),
            super::persistent_replay_command("/work/fuzz_p", "/work/in")
        );
        assert_eq!(persistent.env(), super::persistent_replay_env());
        for source in [
            Some("int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n);"),
            None,
        ] {
            let driver = super::CrashReplay::of_source(source);
            assert_eq!(
                driver.command("/work/fuzz_p", "/work/in", 71),
                ["/work/fuzz_p", "/work/in"]
            );
            assert!(driver.env().is_empty());
            assert!(driver.runs_by_itself());
        }
    }

    /// AFL++ and honggfuzz fuzz with `ASan`'s leak detection off, so no
    /// finding of theirs is a leak. A replay with it on reports a leak the
    /// run never saw: a patched binary that no longer overflows but leaks 64
    /// bytes per input exits 1 with a `LeakSanitizer` report, which reads as
    /// the crash still being there, and exits 0 with `detect_leaks=0`
    /// (measured 2026-12-23, fuzz-sandbox 0.2.4, for a harness that owns its
    /// AFL++ loop and for entry-point builds of both engines). libFuzzer
    /// detects leaks while it fuzzes and names such an input `leak-`.
    #[test]
    fn a_replay_detects_leaks_only_where_the_engine_fuzzed_with_them() {
        use hf_core::engine::EngineKind;
        const ENTRY: &str = "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n);";
        let owns_afl_loop = super::CrashReplay::of_source(Some(
            "int main(void) { while (__AFL_LOOP(1000)) {} return 0; }\n",
        ));
        for replay in [
            owns_afl_loop,
            owns_afl_loop.built_under(EngineKind::AflPlusPlus),
        ] {
            let env = replay.env();
            assert_eq!(env["ASAN_OPTIONS"], "handle_abort=1:detect_leaks=0");
            assert_eq!(env["UBSAN_OPTIONS"], "handle_abort=1");
            assert_eq!(env["MSAN_OPTIONS"], "handle_abort=1");
        }
        for engine in [EngineKind::AflPlusPlus, EngineKind::Honggfuzz] {
            let env = super::CrashReplay::of_source(Some(ENTRY))
                .built_under(engine)
                .env();
            assert_eq!(env.len(), 1, "{engine:?}: {env:?}");
            assert_eq!(env["ASAN_OPTIONS"], "detect_leaks=0", "{engine:?}");
        }
        let libfuzzer =
            super::CrashReplay::of_source(Some(ENTRY)).built_under(EngineKind::LibFuzzer);
        assert!(libfuzzer.env().is_empty());
        // A libFuzzer run in fork mode fuzzes without leak detection, and a
        // replay of its binary follows it.
        let mut run: hf_core::engine::FuzzRunConfig = serde_json::from_value(serde_json::json!({
            "harness_id": uuid::Uuid::nil(), "engine": "libfuzzer",
            "duration": {"secs": 1, "nanos": 0}, "max_mem_mb": 512, "max_cpus": 1,
            "seed_corpus": null, "sanitizer": "Address", "env": [], "extra_args": []
        }))
        .unwrap();
        assert!(libfuzzer.fuzzed_with(Some(&run)).env().is_empty());
        run.max_cpus = 4;
        assert_eq!(
            libfuzzer.fuzzed_with(Some(&run)).env()["ASAN_OPTIONS"],
            "detect_leaks=0"
        );
        // honggfuzz sets the options of the process it runs, leak detection
        // off among them.
        assert!(super::CrashReplay::of_source(Some(HF_ITER_SOURCE))
            .built_under(EngineKind::Honggfuzz)
            .env()
            .is_empty());
    }

    const HF_ITER_SOURCE: &str = "#include <stdint.h>\n#include <stddef.h>\n\
        extern void HF_ITER(const uint8_t **buf, size_t *len);\n\
        int main(void) { for (;;) { const uint8_t *b; size_t n; HF_ITER(&b, &n); } }\n";

    /// A harness that owns its honggfuzz loop reads nothing when it is run by
    /// itself: it stops in `HonggfuzzFetchData` with exit 1 (measured
    /// 2026-12-22, fuzz-sandbox 0.2.4). Its replays go through honggfuzz.
    #[test]
    fn a_harness_that_owns_its_honggfuzz_loop_is_replayed_through_honggfuzz() {
        let replay = super::CrashReplay::of_source(Some(HF_ITER_SOURCE));
        assert_eq!(
            replay.command("/work/fuzz_p", "/work/in", 71),
            hf_engine::honggfuzz::build_loop_replay_command("/work/fuzz_p", "/work/in", None, 71)
        );
        // honggfuzz sets the sanitizer options of the process it runs.
        assert!(replay.env().is_empty());
        assert!(!replay.runs_by_itself());
        assert!(!replay.reads_standard_input());
        // Such a harness builds under honggfuzz alone, so no AFL++ tool feeds it.
        assert_eq!(replay.afl_delivery(), hf_engine::afl::AflDelivery::File);
        assert!(!replay.stdin_input(hf_core::engine::EngineKind::AflPlusPlus));
    }

    /// A comment or a string that names the macro does not make the harness
    /// one that owns its loop, and neither does a libFuzzer entry beside it.
    #[test]
    fn only_a_call_in_a_loop_owning_harness_selects_the_honggfuzz_replay() {
        for source in [
            "// HF_ITER(&buf, &len);\nint LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n",
            "const char *doc = \"HF_ITER\";\nint main(void) { return 0; }\n",
            "extern void HF_ITER(const unsigned char **b, unsigned long *n);\n\
             int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n",
        ] {
            assert!(
                super::CrashReplay::of_source(Some(source)).runs_by_itself(),
                "{source}"
            );
        }
    }

    /// A project's harness may carry both loops behind the preprocessor. The
    /// shipped-harness check admits it under honggfuzz alone
    /// (`c_unit::persistent_engine`), and that build runs the `HF_ITER` loop.
    #[test]
    fn a_harness_with_both_loops_is_replayed_the_way_its_engine_built_it() {
        use hf_core::engine::EngineKind;
        const BOTH: &str = "#ifdef __AFL_FUZZ_TESTCASE_LEN\n\
            int main(void) { while (__AFL_LOOP(1000)) {} return 0; }\n\
            #else\n\
            int main(void) { for (;;) { const unsigned char *b; unsigned long n; HF_ITER(&b, &n); } }\n\
            #endif\n";
        assert_eq!(
            hf_core::c_unit::persistent_engine(BOTH),
            Some(EngineKind::Honggfuzz)
        );
        let replay = super::CrashReplay::of_source(Some(BOTH));
        assert!(!replay.built_under(EngineKind::Honggfuzz).runs_by_itself());
        assert_eq!(
            replay
                .built_under(EngineKind::Honggfuzz)
                .command("/work/fuzz_p", "/work/in", 4),
            hf_engine::honggfuzz::build_loop_replay_command("/work/fuzz_p", "/work/in", None, 4)
        );
        let afl = replay.built_under(EngineKind::AflPlusPlus);
        assert!(afl.reads_standard_input());
        assert_eq!(
            afl.afl_delivery(),
            hf_engine::afl::AflDelivery::StdinAndFile
        );
        // The AFL++ tools that build a replay without naming the engine keep
        // feeding such a harness on standard input.
        assert!(replay.reads_standard_input());
        // A source with the honggfuzz loop alone has one way to run.
        let honggfuzz_only = super::CrashReplay::of_source(Some(HF_ITER_SOURCE));
        assert!(!honggfuzz_only
            .built_under(EngineKind::AflPlusPlus)
            .runs_by_itself());
    }

    /// Exit 125 of the replay through honggfuzz means it could not stage the
    /// input or honggfuzz failed: nothing was observed about the input. The
    /// same status from a binary that was started by itself is its own.
    #[test]
    fn only_a_replay_through_honggfuzz_can_end_without_having_run() {
        let through = super::CrashReplay::of_source(Some(HF_ITER_SOURCE));
        assert!(through.did_not_run(hf_engine::honggfuzz::LOOP_REPLAY_NOT_RUN_EXIT));
        assert!(!through.did_not_run(1));
        assert!(!through.did_not_run(0));
        let alone = super::CrashReplay::of_source(None);
        assert!(!alone.did_not_run(hf_engine::honggfuzz::LOOP_REPLAY_NOT_RUN_EXIT));
    }

    /// honggfuzz kills an input at the per-input timeout and reports neither
    /// a crash nor a clean run. Such a replay showed nothing about the input,
    /// like one that did not run; it is not an input that no longer crashes.
    #[test]
    fn a_replay_through_honggfuzz_that_timed_out_showed_nothing() {
        let timed_out = hf_engine::honggfuzz::LOOP_REPLAY_TIMED_OUT_EXIT;
        let through = super::CrashReplay::of_source(Some(HF_ITER_SOURCE));
        assert!(through.timed_out(timed_out));
        assert!(!through.did_not_run(timed_out));
        assert!(through.showed_nothing(timed_out));
        assert!(through.showed_nothing(hf_engine::honggfuzz::LOOP_REPLAY_NOT_RUN_EXIT));
        assert!(!through.showed_nothing(0));
        assert!(!through.showed_nothing(1));
        // The same status from a binary started by itself is its own.
        let alone = super::CrashReplay::of_source(None);
        assert!(!alone.timed_out(timed_out));
        assert!(!alone.showed_nothing(timed_out));
    }

    #[test]
    fn a_replay_takes_the_input_timeout_it_is_given() {
        let timeout = Some(std::time::Duration::from_secs(12));
        assert_eq!(
            super::CrashReplay::of_source(Some(HF_ITER_SOURCE))
                .with_input_timeout(timeout)
                .command("/work/fuzz_p", "/work/in", 4),
            hf_engine::honggfuzz::build_loop_replay_command("/work/fuzz_p", "/work/in", timeout, 4)
        );
    }

    /// The replay judges an input by the clock its run was fuzzed under.
    #[test]
    fn a_run_replays_its_honggfuzz_loop_under_its_own_input_timeout() {
        use sha2::{Digest as _, Sha256};
        let workspace = tempfile::tempdir().unwrap();
        let mut run = hf_storage::RunRecord::new(
            "/project",
            hf_core::engine::EngineKind::Honggfuzz,
            None,
            chrono::Utc::now(),
        );
        let retained = workspace
            .path()
            .join("runs")
            .join(run.id.to_string())
            .join("input");
        std::fs::create_dir_all(&retained).unwrap();
        std::fs::write(retained.join("harness.source"), HF_ITER_SOURCE).unwrap();
        run.harness_rev = Some(format!("{:x}", Sha256::digest(HF_ITER_SOURCE.as_bytes())));
        let timeout = std::time::Duration::from_secs(9);
        let mut config: hf_core::engine::FuzzRunConfig =
            serde_json::from_value(serde_json::json!({
                "harness_id": uuid::Uuid::nil(), "engine": "honggfuzz",
                "duration": {"secs": 1, "nanos": 0}, "max_mem_mb": 512, "max_cpus": 1,
                "seed_corpus": null, "sanitizer": "Address", "env": [], "extra_args": []
            }))
            .unwrap();
        config.input_timeout = Some(timeout);
        run.config = Some(config);

        let replay = super::CrashReplay::of_run(workspace.path(), &run).unwrap();
        assert_eq!(
            replay.command("/work/fuzz_p", "/work/in", 4),
            hf_engine::honggfuzz::build_loop_replay_command(
                "/work/fuzz_p",
                "/work/in",
                Some(timeout),
                4
            )
        );
    }

    /// CASR runs the binary itself, which such a harness cannot do.
    #[test]
    fn casr_is_not_asked_to_replay_a_harness_that_runs_only_under_honggfuzz() {
        use hf_core::engine::EngineKind;
        let alone = super::CrashReplay::of_source(None);
        let under_honggfuzz = super::CrashReplay::of_source(Some(HF_ITER_SOURCE));
        assert!(super::casr_replays(EngineKind::Honggfuzz, alone));
        assert!(super::casr_replays(EngineKind::LibFuzzer, alone));
        assert!(!super::casr_replays(EngineKind::Honggfuzz, under_honggfuzz));
        for engine in [
            EngineKind::GoNative,
            EngineKind::Atheris,
            EngineKind::Jazzer,
            EngineKind::JazzerJs,
        ] {
            assert!(!super::casr_replays(engine, alone), "{engine:?}");
        }
    }

    /// An input whose size cannot be read is replayed with every dry-run step
    /// honggfuzz has, never with too few to reach the whole input.
    #[test]
    fn an_unreadable_input_length_asks_for_every_replay_step() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("input");
        std::fs::write(&input, [0_u8; 71]).unwrap();
        assert_eq!(super::replay_input_len(&input), 71);
        assert_eq!(
            super::replay_input_len(&directory.path().join("absent")),
            u64::MAX
        );
    }

    /// honggfuzz' own `badcode1.c`: the fault is in an interceptor without
    /// debug info, so CASR's crash line is a module offset below the run
    /// directory. Two runs of it must agree on what they found.
    #[test]
    fn a_casr_crash_line_in_a_run_directory_is_the_same_finding_in_every_run() {
        let report = |run: &str| hf_core::crash::CasrReport {
            severity: hf_core::crash::CrashSeverity::Exploitable,
            severity_short: "stack-buffer-overflow(write)".to_owned(),
            crashline: format!("/work/runs/{run}/input/harness+0x89318"),
            stack: Vec::new(),
            cluster: None,
        };
        let first = super::casr_identity(&report("4ea202a7"));
        assert_eq!(first, super::casr_identity(&report("0b03cda3")));
        assert_eq!(
            first,
            (
                "harness+0x89318".to_owned(),
                "stack-buffer-overflow(write) at harness+0x89318".to_owned()
            )
        );
    }

    #[test]
    fn only_harness_faults_move_to_the_target() {
        use hf_core::crash::CrashOrigin;
        let base = |origin| hf_core::crash::Crash {
            id: uuid::Uuid::nil(),
            run_id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            input_path: "out/crash-1".into(),
            stack_signature: String::new(),
            kind: hf_core::crash::CrashKind::Asan,
            summary: String::new(),
            minimized: false,
            reproduction: None,
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            bug_report: None,
            casr: None,
            origin,
        };
        let mut crashes = vec![
            base(CrashOrigin::Harness),
            base(CrashOrigin::Runtime),
            base(CrashOrigin::Unknown),
        ];
        super::reattribute_to_target(&mut crashes);
        let origins: Vec<_> = crashes.iter().map(|crash| crash.origin).collect();
        assert_eq!(
            origins,
            [
                CrashOrigin::Target,
                CrashOrigin::Runtime,
                CrashOrigin::Unknown
            ]
        );
    }

    #[test]
    fn an_out_of_memory_input_replays_under_a_per_allocation_limit() {
        // libpng 1.6.44: a `tEXt` chunk declaring 1.87 GB is allocated whole.
        // Under the 2 GB fuzzing limit that only showed as RSS growth, and a
        // plain replay finished cleanly, so the finding had no stack. Below
        // the allocation, libFuzzer reports it with its allocation site.
        let replay = super::CrashReplay::of_source(None);
        assert_eq!(
            replay.command("/work/fuzz_p", "/work/out/oom-1a2b", 4),
            vec![
                "/work/fuzz_p",
                "-malloc_limit_mb=1024",
                "/work/out/oom-1a2b"
            ]
        );
        assert_eq!(
            replay.command("/work/fuzz_p", "/work/out/crash-1a2b", 4),
            vec!["/work/fuzz_p", "/work/out/crash-1a2b"]
        );
    }

    const ENTRY_POINT: &str =
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n);";

    /// The limit belongs to the finding. Its minimized input is named after
    /// the crash id, and a bisection or a bundle renames the input again: a
    /// limit decided by the name of the replayed file was lost there, the
    /// replay finished cleanly, and the minimized input was never confirmed
    /// (measured 2026-12-23, fuzz-sandbox 0.2.4: exit 0 without the limit,
    /// exit 71 with `libFuzzer: out-of-memory (malloc(N))` under it).
    #[test]
    fn an_out_of_memory_finding_keeps_its_limit_on_an_input_of_any_name() {
        use hf_core::engine::EngineKind;
        let minimized = "/work/runs/r/triage/minimized/5b1e.min";
        let artifact = Path::new("/host/ws/runs/r/out/oom-1a2b");
        let libfuzzer =
            super::CrashReplay::of_source(Some(ENTRY_POINT)).built_under(EngineKind::LibFuzzer);
        assert_eq!(
            libfuzzer.command("/work/fuzz", minimized, 3),
            ["/work/fuzz", minimized]
        );
        let finding = libfuzzer.reproducing_input(artifact);
        assert_eq!(
            finding.command("/work/fuzz", minimized, 3),
            ["/work/fuzz", "-malloc_limit_mb=1024", minimized]
        );
        assert_eq!(finding.replay_flags(), ["-malloc_limit_mb=1024"]);
        // Any other finding of the same binary has no limit to keep.
        let other = libfuzzer.reproducing_input(Path::new("/host/ws/runs/r/out/crash-1a2b"));
        assert!(other.replay_flags().is_empty());
        assert_eq!(
            other.command("/work/fuzz", minimized, 3),
            ["/work/fuzz", minimized]
        );
    }

    /// `-malloc_limit_mb` is libFuzzer's flag. A binary built under AFL++ or
    /// honggfuzz reads its arguments as input files, so it gets none, whatever
    /// the file is called.
    #[test]
    fn only_a_binary_that_takes_libfuzzer_flags_gets_the_limit() {
        use hf_core::engine::EngineKind;
        let artifact = Path::new("/host/ws/runs/r/out/oom-1a2b");
        for engine in [EngineKind::AflPlusPlus, EngineKind::Honggfuzz] {
            let replay = super::CrashReplay::of_source(Some(ENTRY_POINT)).built_under(engine);
            assert_eq!(
                replay.command("/work/fuzz", "/work/out/oom-1a2b", 3),
                ["/work/fuzz", "/work/out/oom-1a2b"],
                "{engine:?}"
            );
            assert!(
                replay.reproducing_input(artifact).replay_flags().is_empty(),
                "{engine:?}"
            );
        }
        // A harness that owns its loop is fed another way and takes no flags.
        let owns_loop = super::CrashReplay::of_source(Some(
            "int main(void) { while (__AFL_LOOP(1000)) {} return 0; }\n",
        ));
        assert!(owns_loop
            .reproducing_input(artifact)
            .replay_flags()
            .is_empty());
    }

    /// libFuzzer saves an input as `oom-` when one allocation is above the
    /// limit of the run, which in fork mode is a fraction of the sandbox
    /// memory. Replayed under a fixed 1024 MiB, a 500 MiB allocation a run
    /// under 384 MiB had saved exited 0, and its minimizer answered that the
    /// input did not crash (measured 2026-12-23, fuzz-sandbox 0.2.4: exit 71
    /// and a 3-byte input under 384). The limit of a replay is the run's
    /// where that is lower.
    #[test]
    fn an_out_of_memory_finding_is_replayed_under_the_limit_of_its_run() {
        use hf_core::engine::EngineKind;
        let artifact = Path::new("/host/ws/runs/r/out/oom-1a2b");
        let mut run: hf_core::engine::FuzzRunConfig = serde_json::from_value(serde_json::json!({
            "harness_id": uuid::Uuid::nil(), "engine": "libfuzzer",
            "duration": {"secs": 1, "nanos": 0}, "max_mem_mb": 2048, "max_cpus": 4,
            "seed_corpus": null, "sanitizer": "Address", "env": [], "extra_args": []
        }))
        .unwrap();
        let libfuzzer =
            super::CrashReplay::of_source(Some(ENTRY_POINT)).built_under(EngineKind::LibFuzzer);
        let forked = libfuzzer
            .fuzzed_with(Some(&run))
            .reproducing_input(artifact);
        assert_eq!(forked.replay_flags(), ["-malloc_limit_mb=384"]);
        assert_eq!(forked.minimizer_flags(), ["-malloc_limit_mb=384"]);
        // The order the replay learns the two facts in does not matter.
        assert_eq!(
            libfuzzer
                .reproducing_input(artifact)
                .fuzzed_with(Some(&run))
                .replay_flags(),
            ["-malloc_limit_mb=384"]
        );
        // The engine's own file name carries the same limit.
        assert_eq!(
            libfuzzer
                .fuzzed_with(Some(&run))
                .command("/work/fuzz", "/work/out/oom-1a2b", 3),
            ["/work/fuzz", "-malloc_limit_mb=384", "/work/out/oom-1a2b"]
        );
        // A run that allows more than the replay's own memory keeps 1024.
        run.max_cpus = 1;
        assert_eq!(
            libfuzzer
                .fuzzed_with(Some(&run))
                .reproducing_input(artifact)
                .replay_flags(),
            ["-malloc_limit_mb=1024"]
        );
        // A finding of another kind gets no limit from its run.
        run.max_cpus = 4;
        assert!(libfuzzer.fuzzed_with(Some(&run)).replay_flags().is_empty());
    }

    /// libFuzzer's minimizer judges every candidate by starting the binary
    /// the way it was started itself. Without the allocation limit it answers
    /// that an out-of-memory input did not crash. With the sanitizer looking
    /// for leaks, for a run that fuzzed without it, it shrinks a crash of a
    /// target that leaks to a one-byte input that only leaks (both measured
    /// 2026-12-23, fuzz-sandbox 0.2.4). afl-tmin takes no libFuzzer flags and
    /// sets the sanitizer options of the target itself.
    #[test]
    fn the_minimizer_runs_under_the_flags_and_environment_of_the_replay() {
        use hf_core::engine::EngineKind;
        let artifact = Path::new("/host/ws/runs/r/out/oom-1a2b");
        // Enough memory that four processes are each allowed more than the
        // replay's own limit.
        let mut run: hf_core::engine::FuzzRunConfig = serde_json::from_value(serde_json::json!({
            "harness_id": uuid::Uuid::nil(), "engine": "libfuzzer",
            "duration": {"secs": 1, "nanos": 0}, "max_mem_mb": 8192, "max_cpus": 1,
            "seed_corpus": null, "sanitizer": "Address", "env": [], "extra_args": []
        }))
        .unwrap();
        let libfuzzer =
            super::CrashReplay::of_source(Some(ENTRY_POINT)).built_under(EngineKind::LibFuzzer);
        let single = libfuzzer.fuzzed_with(Some(&run));
        assert!(single.minimizer_flags().is_empty());
        assert!(single.minimizer_env().is_empty());
        assert_eq!(
            single.reproducing_input(artifact).minimizer_flags(),
            ["-malloc_limit_mb=1024"]
        );
        // The leak setting goes through the environment alone. libFuzzer
        // installs its allocation hook only while its own leak detection is
        // on, so `-detect_leaks=0` takes the allocation limit away with it:
        // the minimizer of an out-of-memory input then answers "did not
        // crash" (measured 2026-12-23, fuzz-sandbox 0.2.4).
        run.max_cpus = 4;
        let forked = libfuzzer.fuzzed_with(Some(&run));
        assert!(forked.minimizer_flags().is_empty());
        assert_eq!(forked.minimizer_env()["ASAN_OPTIONS"], "detect_leaks=0");
        assert_eq!(
            forked.reproducing_input(artifact).minimizer_flags(),
            ["-malloc_limit_mb=1024"]
        );
        let afl = super::CrashReplay::of_source(Some(ENTRY_POINT))
            .built_under(EngineKind::AflPlusPlus)
            .reproducing_input(artifact);
        assert!(afl.minimizer_flags().is_empty());
        assert!(afl.minimizer_env().is_empty());
    }
}

/// Why `harness` has no source coverage report, or `None` when one is
/// measured (C and C++ harnesses with a libFuzzer entry point build with
/// LLVM's source-based coverage). The run summary still reports the engine's
/// own coverage counter.
fn coverage_unmeasured(harness: &hf_core::harness::Harness) -> Option<String> {
    use hf_core::target::TargetLanguage;
    let engine = harness.engine.as_str();
    let name = match harness.language {
        TargetLanguage::Go => "Go",
        TargetLanguage::Python => "Python",
        TargetLanguage::Java => "Java",
        TargetLanguage::JavaScript => "JavaScript",
        TargetLanguage::Rust => "Rust",
        TargetLanguage::C | TargetLanguage::Cpp => {
            // The coverage build links the libFuzzer driver, which a harness
            // with its own `main` and input loop cannot take.
            let owned_loop = if harness.engine == EngineKind::Honggfuzz {
                "honggfuzz's `HF_ITER`"
            } else {
                "AFL++ persistent mode"
            };
            return hf_harness::persistent::owns_input_loop(&harness.source).then(|| {
                format!(
                    "source coverage is measured through a libFuzzer entry point; this harness \
                     owns its input loop ({owned_loop}) and has no coverage build, so \
                     its coverage is the edge count {engine} reports in each run summary"
                )
            });
        }
    };
    Some(format!(
        "source coverage is measured for C and C++ harnesses, built with LLVM; this {name} \
         harness runs under {engine}, whose own coverage counter is the edge count in each run \
         summary"
    ))
}

#[cfg(test)]
mod coverage_unmeasured_tests {
    use hf_core::engine::EngineKind;
    use hf_core::harness::{BuildCommand, Harness, HarnessStatus};
    use hf_core::target::{Sanitizer, TargetLanguage};

    fn harness(language: TargetLanguage, engine: EngineKind, source: &str) -> Harness {
        Harness {
            id: uuid::Uuid::new_v4(),
            target_id: uuid::Uuid::new_v4(),
            engine,
            source: source.to_owned(),
            language,
            build_cmd: BuildCommand {
                compiler: "clang".to_owned(),
                args: Vec::new(),
                output: "harness".into(),
                extra_flags: Vec::new(),
            },
            sanitizer: Sanitizer::Address,
            status: HarnessStatus::Compiled,
            smoke_run: None,
            cmplog: None,
            custom_mutator: None,
        }
    }

    const ENTRY_POINT: &str =
        "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }\n";

    fn reason(language: TargetLanguage, engine: EngineKind) -> Option<String> {
        super::coverage_unmeasured(&harness(language, engine, ENTRY_POINT))
    }

    #[test]
    fn managed_language_harnesses_say_why_they_have_no_source_coverage() {
        // BurntSushi/toml under go-native: `oxfuzz coverage` said to "ensure
        // the sandbox has clang/llvm-cov", which no Go harness can use.
        let go = reason(TargetLanguage::Go, EngineKind::GoNative).unwrap();
        assert!(go.contains("C and C++"), "{go}");
        assert!(go.contains("Go harness runs under go-native"), "{go}");
        for (language, engine) in [
            (TargetLanguage::Python, EngineKind::Atheris),
            (TargetLanguage::Java, EngineKind::Jazzer),
            (TargetLanguage::JavaScript, EngineKind::JazzerJs),
        ] {
            assert!(reason(language, engine).is_some());
        }
        assert!(reason(TargetLanguage::C, EngineKind::LibFuzzer).is_none());
        assert!(reason(TargetLanguage::Cpp, EngineKind::LibFuzzer).is_none());
        // No coverage build exists for a cargo-fuzz harness, so "compile a
        // harness" was advice a Rust project could not follow.
        assert!(reason(TargetLanguage::Rust, EngineKind::LibFuzzer).is_some());
    }

    #[test]
    fn a_harness_that_owns_its_input_loop_says_why_it_has_no_source_coverage() {
        // AFLplusplus utils/persistent_mode: the report said "no harness
        // built, or coverage tooling absent" after the operator had approved
        // a run of the harness for the measurement.
        let source = "int main(void) {\n  while (__AFL_LOOP(1000)) { }\n  return 0;\n}\n";
        let persistent = harness(TargetLanguage::C, EngineKind::AflPlusPlus, source);
        let why = super::coverage_unmeasured(&persistent).unwrap();
        assert!(why.contains("owns its input loop"), "{why}");
        assert!(why.contains("afl++"), "{why}");
        assert!(
            hf_harness::generator::coverage_build_script(
                &persistent,
                std::path::Path::new("/nonexistent"),
                "fuzz_cov"
            )
            .is_none(),
            "the reason is given exactly where no coverage build exists"
        );
    }

    /// A project's own honggfuzz harness that calls `HF_ITER` has no coverage
    /// build either. Without a reason the report advised compiling a harness
    /// and approving a run, which cannot help.
    #[test]
    fn a_harness_that_owns_its_honggfuzz_loop_says_why_it_has_no_source_coverage() {
        let source = "extern void HF_ITER(const unsigned char **b, unsigned long *n);\n\
            int main(void) { for (;;) { const unsigned char *b; unsigned long n; HF_ITER(&b, &n); } }\n";
        let owns_loop = harness(TargetLanguage::C, EngineKind::Honggfuzz, source);
        let why = super::coverage_unmeasured(&owns_loop).unwrap();
        assert!(why.contains("owns its input loop"), "{why}");
        assert!(why.contains("`HF_ITER`"), "{why}");
        assert!(!why.contains("AFL++"), "{why}");
        assert!(why.contains("honggfuzz reports"), "{why}");
        assert!(
            hf_harness::generator::coverage_build_script(
                &owns_loop,
                std::path::Path::new("/nonexistent"),
                "fuzz_cov"
            )
            .is_none(),
            "the reason is given exactly where no coverage build exists"
        );
        // A harness the libFuzzer driver runs is measured under honggfuzz.
        let driven = harness(
            TargetLanguage::C,
            EngineKind::Honggfuzz,
            "int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { return 0; }",
        );
        assert!(super::coverage_unmeasured(&driven).is_none());
    }
}

#[cfg(test)]
mod regression_summary_tests {
    /// The part of a honggfuzz `HONGGFUZZ.REPORT.TXT` that follows `CRASH:`.
    fn honggfuzz_report(description: &str, signal: &str, stack: &str) -> String {
        format!(
            "FUZZER ARGS:\n fuzzTarget      : /work/harness \nCRASH:\n\
             DESCRIPTION: {description}\nORIG_FNAME: input\nPID: 8\n\
             SIGNAL: {signal}\nSTACK HASH: 0000000000000000\nSTACK:\n{stack}\n"
        )
    }

    #[test]
    fn a_sanitizer_description_is_the_summary_without_its_label() {
        let report = honggfuzz_report(
            "AddressSanitizer: stack-buffer-overflow on address 0xffff8e2004e0",
            "SIGABRT (6)",
            " <0x0000aaaabb4924f0> [func:output file:/work/targets/badcode1.c line:15 module:]",
        );
        assert_eq!(
            super::regression_summary(&report),
            "AddressSanitizer: stack-buffer-overflow on address 0xffff8e2004e0"
        );
    }

    /// A plain SIGSEGV leaves the description empty, and honggfuzz notes that
    /// it could not unwind the stack.
    #[test]
    fn a_fault_without_a_description_is_summarized_by_its_signal() {
        let report = honggfuzz_report(
            "",
            "SIGSEGV (11)",
            " !ERROR: If 32bit fuzz target in aarch64 system, try ARM 32bit build",
        );
        assert_eq!(super::regression_summary(&report), "SIGNAL: SIGSEGV (11)");
    }

    /// honggfuzz writes its report only for a crash, and for a plain signal
    /// the report's one sign of it is the `SIGNAL:` line (measured
    /// 2026-12-22, fuzz-sandbox 0.2.4, `raise(SIGFPE)` in a build without a
    /// sanitizer). The fault check knows `SIGSEGV` and `SIGABRT` by name and
    /// read every other one as an input that no longer crashes.
    #[test]
    fn a_report_for_a_plain_signal_reads_as_a_fault() {
        let input = std::path::Path::new("/work/runs/r/out/SIGFPE.PC.0.STACK.0.fuzz");
        for signal in ["SIGFPE (8)", "SIGILL (4)", "SIGBUS (7)", "SIGTRAP (5)"] {
            let report = honggfuzz_report(
                "",
                signal,
                " !ERROR: If 32bit fuzz target in aarch64 system, try ARM 32bit build",
            );
            assert!(
                !super::replay_reports_a_fault(&report, input),
                "the report by itself names no marker for {signal}"
            );
            let trace = super::honggfuzz_report_trace(report);
            assert!(super::replay_reports_a_fault(&trace, input), "{signal}");
            assert_eq!(
                super::regression_summary(&trace),
                format!("SIGNAL: {signal}"),
                "the summary still names the signal"
            );
        }
    }

    /// A report the fault check already reads is passed on as it is, and no
    /// report stays the empty trace of an input that did not crash.
    #[test]
    fn a_report_with_a_sanitizer_verdict_and_an_absent_report_are_unchanged() {
        let report = honggfuzz_report(
            "AddressSanitizer: stack-buffer-overflow on address 0xffff8e2004e0",
            "SIGABRT (6)",
            " <0x0000aaaabb4924f0> [func:output file:/work/targets/badcode1.c line:15 module:]",
        );
        assert_eq!(super::honggfuzz_report_trace(report.clone()), report);
        assert_eq!(super::honggfuzz_report_trace(String::new()), "");
        assert_eq!(super::honggfuzz_report_trace(" \n".to_owned()), " \n");
    }

    #[test]
    fn a_sanitizer_log_is_summarized_by_its_error_line() {
        let log =
            "INFO: Seed: 1\n==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6\n\
                   READ of size 1\nSUMMARY: AddressSanitizer: heap-buffer-overflow p.c:3:1";
        assert_eq!(
            super::regression_summary(log),
            "==12==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x6"
        );
    }

    #[test]
    fn a_trace_without_any_marker_still_reports_the_crash() {
        assert_eq!(
            super::regression_summary("Segmentation fault\n"),
            "still crashes"
        );
    }

    #[test]
    fn a_long_line_is_cut_to_two_hundred_characters() {
        let log = format!("ERROR: {}", "x".repeat(400));
        assert_eq!(super::regression_summary(&log).chars().count(), 200);
    }
}

#[cfg(test)]
mod regress_replay_root_tests {
    /// Docker Desktop and `OrbStack` file sharing can serve a deleted directory
    /// for a few seconds after a new one takes its path, so a container
    /// replaying the next crash read the previous crash's input. Every replay
    /// stages under a path no earlier replay used.
    #[test]
    fn every_replay_stages_under_its_own_directory() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = directory.path();
        let run = uuid::Uuid::nil();
        let first = super::regress_replay_root(workspace, run).unwrap();
        let second = super::regress_replay_root(workspace, run).unwrap();
        assert_ne!(first, second);
        let parent = workspace
            .join("runs")
            .join(run.to_string())
            .join("triage")
            .join("regress_replay");
        assert_eq!(first.parent(), Some(parent.as_path()));
        assert_eq!(second.parent(), Some(parent.as_path()));
    }

    /// The replay stages an input under this directory and removes it after.
    #[cfg(unix)]
    #[test]
    fn a_replay_is_not_staged_under_a_link() {
        let directory = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let run = uuid::Uuid::nil();
        let triage = directory
            .path()
            .join("runs")
            .join(run.to_string())
            .join("triage");
        std::fs::create_dir_all(&triage).unwrap();
        std::os::unix::fs::symlink(outside.path(), triage.join("regress_replay")).unwrap();

        assert!(super::regress_replay_root(directory.path(), run).is_err());
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    }
}
