//! Corpus seeding, growth, pruning, minimization, and crash absorption.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hf_core::engine::EngineKind;
use hf_core::error::ClassifiedError;
use hf_core::harness::HarnessStatus;
use hf_guardrails::Action;
use hf_storage::RunRecord;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use super::crash_inputs::{collect_crash_inputs, collect_legacy_crash_inputs, is_regular_file};
use super::guards::StagingDirectoryGuard;
use super::harness_workspace::harness_binary_name;
use super::output_budget::{monitor_run_output, run_artifacts_within_budget};
use super::project_identity::{
    canonical_project_root, select_target_candidate, stored_project_matches,
};
use super::showmap_batch::{InputMap, ShowmapBatch};
use super::staging::{
    cmin_sandbox_options, minimization_failure_with_rollback, minimization_sandbox_options,
    run_output_dir, stage_run_artifacts, verify_run_artifacts, verify_staged_qualification,
};
use super::workspace::workspace_dir;
use super::{
    ensure_workspace_directory, prepare_configured_workspace_root, resolve_internal_run,
    run_has_crash_evidence, CorpusCapabilities, CorpusCapability, CorpusChange,
    CorpusImportOutcome, CorpusInventory, MinimizeOutcome, SeedSurvivalReport, ServiceContainer,
    CORPUS_CMIN_SECS, CORPUS_MINIMIZE_SECS, COVERAGE_PRUNE_COMMAND_SECS,
    COVERAGE_PRUNE_OPERATION_SECS, SEED_SURVIVAL_COMMAND_SECS, SEED_SURVIVAL_OPERATION_SECS,
};

/// The files a corpus directory lists now, so a later listing can be told
/// apart from it.
fn corpus_paths(corpus_dir: &Path) -> Result<std::collections::HashSet<PathBuf>, ClassifiedError> {
    Ok(hf_corpus::list(corpus_dir)?
        .entries
        .into_iter()
        .map(|entry| entry.path)
        .collect())
}

fn corpus_change(
    before: &std::collections::HashSet<PathBuf>,
    after: &hf_core::corpus::Corpus,
) -> CorpusChange {
    CorpusChange {
        added: after
            .entries
            .iter()
            .filter(|entry| !before.contains(&entry.path))
            .count(),
        total: after.entries.len(),
    }
}

fn corpus_inventory(corpus: &hf_core::corpus::Corpus) -> Result<CorpusInventory, ClassifiedError> {
    let bytes = corpus.entries.iter().try_fold(0_u64, |total, entry| {
        total.checked_add(entry.size).ok_or_else(|| {
            ClassifiedError::Internal("corpus inventory byte count overflow".to_owned())
        })
    })?;
    Ok(CorpusInventory {
        inputs: corpus.entries.len(),
        bytes,
    })
}

fn unavailable_capability(code: &str, reason: impl Into<String>) -> CorpusCapability {
    CorpusCapability {
        available: false,
        reason_code: Some(code.to_owned()),
        reason: Some(reason.into()),
    }
}

fn qualification_reason_code(message: &str) -> &'static str {
    if message.contains("build_diagnosis_unavailable") {
        "build_diagnosis_unavailable"
    } else if message.contains("Stale build inputs") {
        "build_inputs_stale"
    } else if message.contains("another target") {
        "active_harness_target_mismatch"
    } else if message.contains("but the active harness for") && message.contains("is built for") {
        "active_harness_engine_mismatch"
    } else if message.contains("no active harness")
        || message.contains("active harness record")
        || message.contains("no persisted qualification record")
    {
        "active_harness_missing"
    } else if message.contains("explicitly promoted") {
        "harness_not_promoted"
    } else if message.contains("artifacts are missing") {
        "artifact_missing"
    } else if message.contains("digest") {
        "artifact_digest_mismatch"
    } else if message.contains("qualification") {
        "qualification_missing"
    } else if message.contains("persistent service store") {
        "persistent_store_required"
    } else {
        "qualification_unavailable"
    }
}

impl ServiceContainer {
    /// Inspect advanced corpus-operation readiness for the selected target's
    /// exact active harness without invoking a provider, runtime, or engine.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when configuration, target discovery, or
    /// retained storage cannot be read reliably.
    pub async fn corpus_capabilities(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<CorpusCapabilities, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();
        let settings = crate::config::effective_fuzzing_settings().map_err(|error| {
            ClassifiedError::Validation(format!("invalid fuzzing settings: {error}"))
        })?;
        let Some(store) = &self.store else {
            let unavailable = unavailable_capability(
                "persistent_store_required",
                "corpus readiness requires the persistent service store",
            );
            return Ok(CorpusCapabilities {
                seed_survival: unavailable.clone(),
                coverage_prune: unavailable.clone(),
                minimize: unavailable,
            });
        };
        let project_text = project.to_str().ok_or_else(|| {
            ClassifiedError::Validation("project path is not valid UTF-8".to_owned())
        })?;
        let retained = store
            .list_targets(project_text)
            .await
            .map_err(|error| ClassifiedError::Storage(error.to_string()))?;
        let target_id = select_target_candidate(&retained, target)?
            .map(|candidate| candidate.id)
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "retained target '{target}' was not found; run discovery first"
                ))
            })?;
        // A target never prepared has no harness, so no corpus operation is
        // available. Answer without the target lease, which creates the
        // workspace directory: opening the Corpus view must not write one.
        if !workspace_dir(project, target).exists() {
            let missing = |engine: EngineKind| match settings.require_engine(engine) {
                Err(reason) => unavailable_capability("engine_disabled", reason),
                Ok(()) => unavailable_capability(
                    "active_harness_missing",
                    format!("no active harness for '{target}' yet; build one first"),
                ),
            };
            let afl = missing(EngineKind::AflPlusPlus);
            return Ok(CorpusCapabilities {
                seed_survival: afl.clone(),
                coverage_prune: afl,
                minimize: missing(EngineKind::LibFuzzer),
            });
        }
        let _target_revision = self.acquire_target_revision(project, target).await?;

        let afl = self
            .corpus_engine_capability_locked(
                project,
                target,
                target_id,
                EngineKind::AflPlusPlus,
                &settings,
            )
            .await?;
        let minimize = self
            .corpus_engine_capability_locked(
                project,
                target,
                target_id,
                EngineKind::LibFuzzer,
                &settings,
            )
            .await?;
        Ok(CorpusCapabilities {
            seed_survival: afl.clone(),
            coverage_prune: afl,
            minimize,
        })
    }

    async fn corpus_engine_capability_locked(
        &self,
        project: &Path,
        target: &str,
        target_id: Uuid,
        engine: EngineKind,
        settings: &crate::config::FuzzingSettings,
    ) -> Result<CorpusCapability, ClassifiedError> {
        if let Err(reason) = settings.require_engine(engine) {
            return Ok(unavailable_capability("engine_disabled", reason));
        }
        let qualified = match self
            .active_harness_for_target_locked(project, target, target_id, engine)
            .await
        {
            Ok(harness) => harness,
            Err(ClassifiedError::Validation(message)) => {
                return Ok(unavailable_capability(
                    qualification_reason_code(&message),
                    message,
                ));
            }
            Err(error) => return Err(error),
        };
        if qualified.status != HarnessStatus::Promoted {
            return Ok(unavailable_capability(
                "harness_not_promoted",
                format!(
                    "{} corpus operations require an explicitly promoted harness",
                    engine.as_str()
                ),
            ));
        }
        let verification = async {
            self.verify_harness_build_inputs(project, &qualified, false)
                .await?;
            self.verify_harness_qualification_files_locked(project, target, &qualified)
                .await
        }
        .await;
        match verification {
            Ok(()) => Ok(CorpusCapability {
                available: true,
                reason_code: None,
                reason: None,
            }),
            Err(ClassifiedError::Validation(message)) => Ok(unavailable_capability(
                qualification_reason_code(&message),
                message,
            )),
            Err(error) => Err(error),
        }
    }

    async fn corpus_absorb_run_record(
        &self,
        project: &Path,
        target: &str,
        run: Option<RunRecord>,
    ) -> Result<usize, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CorpusOp, "corpus_absorb_crashes", Some(project))
            .await?;
        prepare_configured_workspace_root()?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");

        // Prefer the deduplicated crash set triage persisted for the latest run;
        // fall back to whatever crash inputs are staged under the run output.
        let mut inputs: Vec<PathBuf> = Vec::new();
        let mut triaged = false;
        if let Some(store) = &self.store {
            if let Some(run) = &run {
                let crashes = store.list_crashes_by_run(run.id).await?;
                triaged = !crashes.is_empty();
                inputs.extend(
                    crashes
                        .into_iter()
                        .filter(|crash| !is_resource_exhaustion(crash))
                        .map(|c| c.input_path),
                );
            }
        }
        if inputs.is_empty() && !triaged {
            let out_dir = match run.as_ref() {
                Some(run) => run_output_dir(&workspace, run)?,
                None => workspace.join("out"),
            };
            inputs = run.as_ref().map_or_else(
                || collect_legacy_crash_inputs(&out_dir),
                |run| collect_crash_inputs(run.engine, &out_dir),
            );
            inputs.retain(|path| !is_resource_exhaustion_artifact(path));
        }

        let (mut corpus, added) = hf_corpus::absorb(&corpus_dir, &inputs)?;
        if self.store.is_some() {
            let target_id = self.resolve_target_id_any_language(project, target).await?;
            corpus.target_id = target_id;
            self.persist_corpus(target_id, &corpus).await?;
        }
        Ok(added)
    }

    /// List corpus entries for a project/target.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the corpus directory cannot be read.
    pub fn corpus_list(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<hf_core::corpus::Corpus, ClassifiedError> {
        let _workspace_operation = Self::try_acquire_workspace_operation_now()?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        hf_corpus::list(&corpus_dir)
    }

    /// The target's corpus as it is on disk, with each entry's recorded source.
    ///
    /// A directory listing cannot say where an input came from, so
    /// [`Self::corpus_list`] tags every entry `Manual`. The persisted inventory
    /// knows which entries were seeded, found by a fuzzer or minimized; an
    /// entry is matched to its record by file name and content digest. An
    /// entry with no record keeps the listing's `Manual`.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the directory cannot be read or the stored
    /// inventory cannot be loaded.
    pub async fn corpus_inventory(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<hf_core::corpus::Corpus, ClassifiedError> {
        let mut corpus = self.corpus_list(project, target)?;
        let Some(store) = self.store.as_ref() else {
            return Ok(corpus);
        };
        // A target that was never discovered has no persisted inventory.
        let Some(candidate) = self
            .resolve_target_candidate_any_language(project, target)
            .await?
        else {
            return Ok(corpus);
        };
        let recorded: std::collections::HashMap<_, _> = store
            .list_corpus_entries(candidate.id)
            .await?
            .into_iter()
            .filter_map(|entry| {
                let name = entry.path.file_name()?.to_owned();
                Some(((name, entry.sha256), entry.source))
            })
            .collect();
        for entry in &mut corpus.entries {
            let Some(name) = entry.path.file_name() else {
                continue;
            };
            if let Some(source) = recorded.get(&(name.to_owned(), entry.sha256.clone())) {
                entry.source = *source;
            }
        }
        Ok(corpus)
    }

    /// Seed the corpus with default inputs.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if files cannot be written.
    pub async fn corpus_seed(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<CorpusChange, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CorpusOp, "corpus_seed", Some(project))
            .await?;
        prepare_configured_workspace_root()?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        let seeds = vec![
            (b"{}".to_vec(), "seed_empty".to_owned()),
            (b"[1,2,3]".to_vec(), "seed_array".to_owned()),
        ];
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        let before = corpus_paths(&corpus_dir)?;
        let corpus = hf_corpus::seed(target_id, &corpus_dir, seeds).await?;
        self.persist_corpus(target_id, &corpus).await?;
        Ok(corpus_change(&before, &corpus))
    }

    /// Grow the corpus from engine output.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the directories cannot be read.
    pub async fn corpus_grow(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<CorpusChange, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CorpusOp, "corpus_grow", Some(project))
            .await?;
        prepare_configured_workspace_root()?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        let latest_run = self.latest_run_record(project, Some(target)).await?;
        let out_dir = match latest_run.as_ref() {
            Some(run) => run_output_dir(&workspace, run)?,
            None => workspace.join("out"),
        };
        let before = corpus_paths(&corpus_dir)?;
        let mut corpus = hf_corpus::grow(&corpus_dir, &out_dir)?;
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        corpus.target_id = target_id;
        self.persist_corpus(target_id, &corpus).await?;
        Ok(corpus_change(&before, &corpus))
    }

    /// Remove byte-identical entries from the corpus.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if files cannot be removed.
    pub async fn corpus_prune(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<MinimizeOutcome, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();
        self.authorize_recorded(Action::CorpusOp, "corpus_prune", Some(project))
            .await?;
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        prepare_configured_workspace_root()?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        let corpus = hf_corpus::list(&corpus_dir)?;
        let before = corpus_inventory(&corpus)?;
        let pruned = hf_corpus::prune(corpus)?;
        let after = corpus_inventory(&pruned)?;
        self.persist_corpus(target_id, &pruned).await?;
        Ok(MinimizeOutcome {
            before: before.inputs,
            after: after.inputs,
            before_bytes: before.bytes,
            after_bytes: after.bytes,
        })
    }

    /// Coverage-based corpus minimization: run each input through `afl-showmap`
    /// in the sandbox to fingerprint the edges it covers, then drop inputs whose
    /// coverage is already represented by another. This is a true distillation
    /// (keep one input per distinct coverage set), unlike `corpus_prune` which,
    /// absent coverage data, can only collapse byte-identical files.
    ///
    /// Inputs for which a successful `afl-showmap` command yields no coverage
    /// keep a `None` coverage hash and fall back to content-dedup, so this never
    /// collapses two genuinely distinct inputs under an empty key; so do inputs
    /// that crash the target or run into its time limit. Qualification
    /// and sandbox failures abort without pruning.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the corpus cannot be read.
    pub async fn corpus_prune_coverage(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<MinimizeOutcome, ClassifiedError> {
        let resolved =
            resolve_internal_run(EngineKind::AflPlusPlus, COVERAGE_PRUNE_OPERATION_SECS)?;
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CorpusOp, "corpus_prune_coverage", Some(project))
            .await?;
        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        let mut corpus = hf_corpus::list(&corpus_dir)?;
        let before = corpus_inventory(&corpus)?;
        if before.inputs == 0 {
            return Ok(MinimizeOutcome {
                before: 0,
                after: 0,
                before_bytes: 0,
                after_bytes: 0,
            });
        }
        if before.inputs > 10_000 {
            return Err(ClassifiedError::Validation(
                "coverage pruning is limited to 10000 corpus inputs per operation".to_owned(),
            ));
        }

        let _target_revision = self.acquire_target_revision(project, target).await?;
        let qualified = self
            .active_harness_locked(project, target, EngineKind::AflPlusPlus)
            .await?;
        if qualified.status != HarnessStatus::Promoted {
            return Err(ClassifiedError::Validation(
                "coverage pruning requires an explicitly promoted AFL++ harness".to_owned(),
            ));
        }
        self.verify_harness_qualification_locked(project, target, &qualified)
            .await?;
        self.authorize_recorded(
            Action::RunFuzzer {
                engine: "AFL++ showmap".to_owned(),
                duration_secs: resolved.duration_secs,
            },
            "corpus_prune_coverage",
            Some(project),
        )
        .await?;

        let bin = harness_binary_name(target);
        let binary = workspace.join(&bin);
        if !is_regular_file(&binary) {
            return Err(ClassifiedError::Validation(format!(
                "promoted AFL++ harness binary is missing: {}",
                binary.display()
            )));
        }
        let binary_container = format!("/work/{bin}");
        let image = self.configured_harness_image(project, &qualified).await?;
        self.verify_harness_dispatch_image(project, &qualified, image.as_deref())
            .await?;
        let batch = ShowmapBatch {
            workspace: &workspace,
            binary: &binary_container,
            image,
            max_mem_mb: resolved.max_mem_mb,
            max_cpus: resolved.max_cpus,
            seconds_per_input: COVERAGE_PRUNE_COMMAND_SECS.min(resolved.duration_secs),
            deadline: tokio::time::Instant::now()
                + std::time::Duration::from_secs(resolved.duration_secs),
            operation: "AFL++ coverage pruning",
        };
        let inputs: Vec<_> = corpus
            .entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        let replays = self.replay_showmaps(&batch, &inputs).await?;
        // The replay is long: what it measured must still be what was checked.
        self.verify_harness_dispatch_image(project, &qualified, batch.image.as_deref())
            .await?;
        for (entry, replay) in corpus.entries.iter_mut().zip(replays) {
            if replay.target_failed() {
                // What it covered up to the failure is no reason to drop it, or
                // another input: it keeps no hash and is compared by content.
                continue;
            }
            if replay.exit_code != 0 {
                return Err(ClassifiedError::Sandbox(format!(
                    "AFL++ coverage pruning exited with status {} on {}",
                    replay.exit_code,
                    entry.path.file_name().unwrap_or_default().to_string_lossy()
                )));
            }
            if let Some(hash) = hf_engine::showmap::coverage_hash(&replay.map) {
                entry.coverage_hash = Some(hash);
            }
        }

        self.verify_harness_build_inputs(project, &qualified, true)
            .await
            .map_err(|error| {
                super::harness_inputs::corpus_input_error("corpus_prune_coverage", error)
            })?;
        let pruned = hf_corpus::prune(corpus)?;
        let after = corpus_inventory(&pruned)?;
        self.persist_corpus(qualified.target_id, &pruned).await?;
        Ok(MinimizeOutcome {
            before: before.inputs,
            after: after.inputs,
            before_bytes: before.bytes,
            after_bytes: after.bytes,
        })
    }

    /// Batch corpus distillation: a single sandboxed `afl-cmin` run reduces
    /// the whole corpus to a minimum covering set -- the smallest input
    /// covering each observed coverage tuple is kept, the rest dropped. This
    /// is the scale tier next to [`Self::corpus_prune_coverage`]: one
    /// container invocation for the whole corpus instead of one `afl-showmap`
    /// spawn per input, so a large AFL++ queue (tens of thousands of entries,
    /// past the per-input tier's 10 000-input ceiling) can be distilled at
    /// all.
    ///
    /// The reduction is a set cover, not the per-input tier's
    /// one-per-fingerprint dedup: two inputs with distinct coverage may both
    /// survive there while only the smaller survives here. Inputs that crash
    /// or time out produce no trace and are dropped from the distilled set
    /// (afl-cmin's default; crash reproducers are triage-owned and re-enter
    /// through [`Self::corpus_absorb_crashes`]). Deliberately explicit: the
    /// operator picks the batch tier via `corpus --op afl-cmin`, because the
    /// two reductions are semantically different answers and corpus size must
    /// not silently select between them.
    ///
    /// Staging, budgets, and adoption mirror [`Self::corpus_minimize`]: the
    /// exact promoted, smoke-qualified AFL++ harness and a run-scoped corpus
    /// snapshot are digest-verified before launch; the sandbox sees an
    /// immutable workspace, a writable run-scoped snapshot (afl-cmin writes a
    /// hardlink probe into its input directory), and a bounded writable
    /// output; the distilled tree is validated on the host before adoption
    /// (non-empty, every survivor byte-identical to a pre-run corpus entry,
    /// `hf_corpus::minimize` re-validates the flat regular tree), and any
    /// failure keeps the retained corpus -- an empty or garbage run can never
    /// empty it.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the corpus cannot be read, no promoted
    /// AFL++ harness qualifies, the sandbox run fails or exceeds its budget,
    /// or the distilled output fails validation.
    pub async fn corpus_afl_cmin(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<MinimizeOutcome, ClassifiedError> {
        let resolved = resolve_internal_run(EngineKind::AflPlusPlus, CORPUS_CMIN_SECS)?;
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CorpusOp, "corpus_afl_cmin", Some(project))
            .await?;
        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = ensure_workspace_directory(&workspace, Path::new("corpus"))?;
        let starting = hf_corpus::list(&corpus_dir)?;
        let before = corpus_inventory(&starting)?;
        if before.inputs == 0 {
            return Ok(MinimizeOutcome {
                before: 0,
                after: 0,
                before_bytes: 0,
                after_bytes: 0,
            });
        }

        let _target_revision = self.acquire_target_revision(project, target).await?;
        let qualified = self
            .active_harness_locked(project, target, EngineKind::AflPlusPlus)
            .await?;
        if qualified.status != HarnessStatus::Promoted {
            return Err(ClassifiedError::Validation(
                "batch corpus distillation requires an explicitly promoted AFL++ harness"
                    .to_owned(),
            ));
        }
        self.verify_harness_qualification_locked(project, target, &qualified)
            .await?;
        self.authorize_recorded(
            Action::RunFuzzer {
                engine: "AFL++ afl-cmin".to_owned(),
                duration_secs: resolved.duration_secs,
            },
            "corpus_afl_cmin",
            Some(project),
        )
        .await?;

        let binary = workspace.join(harness_binary_name(target));
        if !is_regular_file(&binary) {
            return Err(ClassifiedError::Validation(format!(
                "promoted AFL++ harness binary is missing: {}",
                binary.display()
            )));
        }
        // Batch distillation replays the main binary only; a CmpLog companion
        // is never part of it (mirrors corpus_minimize).
        let artifacts =
            stage_run_artifacts(&workspace, Uuid::new_v4(), &qualified.source, &binary, None)?;
        let run_root = artifacts.output_host.parent().ok_or_else(|| {
            ClassifiedError::Internal("distillation output has no run directory".to_owned())
        })?;
        let _staging_guard = StagingDirectoryGuard(run_root.to_path_buf());
        verify_staged_qualification(&qualified, &artifacts)?;
        verify_run_artifacts(&artifacts)?;

        let cmd = hf_engine::cmin::build_cmin_args(
            &artifacts.corpus_container,
            &artifacts.output_container,
            std::time::Duration::from_millis(resolved.timeout_ms),
            resolved.max_cpus,
            &artifacts.binary_container,
            super::triage::CrashReplay::of_source(Some(&qualified.source)).afl_delivery(),
        );
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: resolved.max_mem_mb,
            max_cpus: resolved.max_cpus,
            max_duration_secs: resolved.duration_secs,
            env: std::collections::HashMap::new(),
            ptrace: false,
        };
        let mut sandbox = cmin_sandbox_options(&artifacts);
        sandbox.image = self.configured_harness_image(project, &qualified).await?;
        let cancel = CancellationToken::new();
        let monitor_stop = CancellationToken::new();
        let budget_exceeded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let monitor = tokio::spawn(monitor_run_output(
            artifacts.output_host.clone(),
            artifacts.corpus_host.clone(),
            hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes,
            cancel.clone(),
            monitor_stop.clone(),
            Arc::clone(&budget_exceeded),
        ));
        let result = self
            .runtime
            .run_command_streaming_opts(&cmd, &workspace, &limits, &sandbox, &cancel, &|_| {})
            .await;
        monitor_stop.cancel();
        // Swallowed: the monitor's only output is the `budget_exceeded` flag;
        // its join result carries nothing the flag does not.
        let _ = monitor.await;
        if !run_artifacts_within_budget(
            &artifacts,
            hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes,
        )
        .await
        {
            budget_exceeded.store(true, std::sync::atomic::Ordering::Release);
        }
        if budget_exceeded.load(std::sync::atomic::Ordering::Acquire) {
            return Err(ClassifiedError::Sandbox(
                "batch corpus distillation exceeded its corpus/output budget".to_owned(),
            ));
        }
        let result = result?.require_completed("batch corpus distillation")?;
        if result.exit_code != 0 {
            return Err(ClassifiedError::Sandbox(format!(
                "batch corpus distillation exited with status {}: {}",
                result.exit_code,
                result.stderr.trim()
            )));
        }

        let distilled = hf_corpus::list(&artifacts.output_host)?;
        if distilled.entries.is_empty() {
            return Err(ClassifiedError::Sandbox(
                "batch corpus distillation produced an empty survivor set".to_owned(),
            ));
        }
        // afl-cmin copies or hardlinks its survivors from the input corpus
        // verbatim, so an output entry whose content was never in the corpus
        // is a garbage run: fail loud and keep the retained corpus.
        let retained_hashes: std::collections::HashSet<&str> = starting
            .entries
            .iter()
            .map(|entry| entry.sha256.as_str())
            .collect();
        if let Some(foreign) = distilled
            .entries
            .iter()
            .find(|entry| !retained_hashes.contains(entry.sha256.as_str()))
        {
            return Err(ClassifiedError::Sandbox(format!(
                "batch corpus distillation produced an input that was never in the corpus: {}",
                foreign.path.display()
            )));
        }
        self.verify_harness_build_inputs(project, &qualified, true)
            .await
            .map_err(|error| super::harness_inputs::corpus_input_error("corpus_afl_cmin", error))?;
        let mut minimized = match hf_corpus::minimize(&corpus_dir, &artifacts.output_host) {
            Ok(corpus) => corpus,
            Err(error) => {
                return Err(minimization_failure_with_rollback(
                    &corpus_dir,
                    &artifacts.corpus_host,
                    error,
                ));
            }
        };
        minimized.target_id = qualified.target_id;
        if let Err(error) = self.persist_corpus(qualified.target_id, &minimized).await {
            return Err(minimization_failure_with_rollback(
                &corpus_dir,
                &artifacts.corpus_host,
                error,
            ));
        }
        let after = corpus_inventory(&minimized)?;
        Ok(MinimizeOutcome {
            before: before.inputs,
            after: after.inputs,
            before_bytes: before.bytes,
            after_bytes: after.bytes,
        })
    }

    /// Measure seed survival for one target's corpus: how many seeds reach
    /// past the harness's entry validation instead of dying at it, judged by
    /// each seed's `afl-showmap` edge tuples against the empty input's.
    ///
    /// Read-only: no corpus entry is added, dropped, or rewritten. A seed
    /// whose showmap run fails (non-zero exit, no map) is reported as
    /// `not_measured` rather than aborting -- unlike
    /// [`Self::corpus_prune_coverage`], which must abort because it deletes,
    /// this only tallies, and one unmeasurable seed must not cost the
    /// verdicts of the rest. Infrastructure failures (sandbox, timeouts)
    /// still fail the whole measurement.
    ///
    /// Requires an explicitly promoted AFL++ harness for the same reason
    /// coverage pruning does: only an AFL-instrumented binary produces a
    /// showmap, and only a promoted one may be executed against corpus input.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when the corpus cannot be read, no promoted
    /// AFL++ harness qualifies, or the sandbox infrastructure fails.
    pub async fn seed_survival(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<SeedSurvivalReport, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let (_corpus, report, _verdicts) = self
            .measure_corpus_survival(project, target, "seed_survival")
            .await?;
        Ok(report)
    }

    /// The shared survival measurement behind [`Self::seed_survival`] and
    /// [`Self::regenerate_dead_seeds`]: gates (an explicitly promoted AFL++
    /// harness, its qualification evidence, guardrail authorizations recorded
    /// under `operation`), one `afl-showmap` per corpus entry against the
    /// empty input's baseline, and both the folded report and the per-entry
    /// verdicts regeneration filters on.
    ///
    /// The caller owns the workspace-operation lock, so a multi-step flow
    /// (measure, mutate, re-measure) holds one operation across all of it.
    ///
    /// # Errors
    /// Returns `ClassifiedError` when the corpus cannot be read, no promoted
    /// AFL++ harness qualifies, or the sandbox infrastructure fails.
    pub(super) async fn measure_corpus_survival(
        &self,
        project: &Path,
        target: &str,
        operation: &'static str,
    ) -> Result<
        (
            hf_core::corpus::Corpus,
            SeedSurvivalReport,
            Vec<(String, hf_engine::showmap::SeedSurvival)>,
        ),
        ClassifiedError,
    > {
        let resolved = resolve_internal_run(EngineKind::AflPlusPlus, SEED_SURVIVAL_OPERATION_SECS)?;
        self.authorize_recorded(Action::CorpusOp, operation, Some(project))
            .await?;
        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        let corpus = hf_corpus::list(&corpus_dir)?;
        let total = corpus.entries.len();
        if total > 10_000 {
            return Err(ClassifiedError::Validation(
                "seed survival measurement is limited to 10000 corpus inputs per operation"
                    .to_owned(),
            ));
        }
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let qualified = self
            .active_harness_locked(project, target, EngineKind::AflPlusPlus)
            .await?;
        if qualified.status != HarnessStatus::Promoted {
            return Err(ClassifiedError::Validation(
                "seed survival measurement requires an explicitly promoted AFL++ harness"
                    .to_owned(),
            ));
        }
        self.verify_harness_qualification_locked(project, target, &qualified)
            .await?;
        self.authorize_recorded(
            Action::RunFuzzer {
                engine: "AFL++ showmap".to_owned(),
                duration_secs: resolved.duration_secs,
            },
            operation,
            Some(project),
        )
        .await?;

        let bin = harness_binary_name(target);
        let binary = workspace.join(&bin);
        if !is_regular_file(&binary) {
            return Err(ClassifiedError::Validation(format!(
                "promoted AFL++ harness binary is missing: {}",
                binary.display()
            )));
        }
        // An empty corpus is a valid zero measurement, but only once every
        // gate above has confirmed the harness is qualified to measure with:
        // reporting a measurement for a harness that would not qualify would
        // put an unqualified verdict into the audit trail.
        if total == 0 {
            return Ok((
                corpus,
                SeedSurvivalReport {
                    total,
                    survives: 0,
                    dies_at_entry: 0,
                    not_measured: 0,
                    survival_ratio: None,
                },
                Vec::new(),
            ));
        }
        let binary_container = format!("/work/{bin}");
        let image = self.configured_harness_image(project, &qualified).await?;
        self.verify_harness_dispatch_image(project, &qualified, image.as_deref())
            .await?;
        // The empty input is the baseline a seed must beat: a hidden file in
        // the workspace, never a corpus entry, removed after the measurement.
        // Every sandbox build can write the workspace, so the file replaces
        // what holds its name: written in place, a link left there was
        // followed and the file it named was emptied.
        let baseline_path = super::workspace_file::replace_workspace_file(
            &workspace,
            Path::new(".seed-survival-baseline"),
            std::io::empty(),
            None,
        )
        .map_err(|error| {
            ClassifiedError::Internal(format!("cannot write the seed-survival baseline: {error}"))
        })?;
        let batch = ShowmapBatch {
            workspace: &workspace,
            binary: &binary_container,
            image,
            max_mem_mb: resolved.max_mem_mb,
            max_cpus: resolved.max_cpus,
            seconds_per_input: SEED_SURVIVAL_COMMAND_SECS.min(resolved.duration_secs),
            deadline: tokio::time::Instant::now()
                + std::time::Duration::from_secs(resolved.duration_secs),
            operation: "AFL++ seed-survival measurement",
        };
        let inputs: Vec<_> = std::iter::once(baseline_path.clone())
            .chain(corpus.entries.iter().map(|entry| entry.path.clone()))
            .collect();
        let replays = self.replay_showmaps(&batch, &inputs).await;
        // Swallowed: the baseline file is bookkeeping inside oxfuzz's own
        // workspace; a failed cleanup cannot affect any verdict.
        let _ = std::fs::remove_file(&baseline_path);
        let mut replays = replays?.into_iter();
        // The replay is long: what it measured must still be what was checked.
        self.verify_harness_dispatch_image(project, &qualified, batch.image.as_deref())
            .await?;
        // An input the binary refuses to run has no map: as the baseline every
        // covering seed then counts as surviving, and as a seed it is
        // `not_measured`, never silently a survival or a death.
        let measured = |replay: Option<InputMap>| match replay {
            Some(replay) if replay.timed_out() => Err(ClassifiedError::Sandbox(
                "AFL++ seed-survival measurement timed out on an input".to_owned(),
            )),
            Some(replay) if replay.exit_code == 0 => Ok(replay.map),
            _ => Ok(String::new()),
        };
        let baseline = measured(replays.next())?;
        let mut report = SeedSurvivalReport {
            total,
            survives: 0,
            dies_at_entry: 0,
            not_measured: 0,
            survival_ratio: None,
        };
        let mut verdicts = Vec::with_capacity(corpus.entries.len());
        for entry in &corpus.entries {
            let measured_map = measured(replays.next())?;
            let verdict = hf_engine::showmap::classify_seed_survival(&measured_map, &baseline);
            match verdict {
                hf_engine::showmap::SeedSurvival::Survives => report.survives += 1,
                hf_engine::showmap::SeedSurvival::DiesAtEntry => report.dies_at_entry += 1,
                hf_engine::showmap::SeedSurvival::NotMeasured => report.not_measured += 1,
            }
            verdicts.push((
                entry
                    .path
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
                verdict,
            ));
        }
        let classified = report.survives + report.dies_at_entry;
        if classified > 0 {
            report.survival_ratio = Some(report.survives as f64 / classified as f64);
        }
        Ok((corpus, report, verdicts))
    }

    /// Import an external corpus directory (for example an OSS-Fuzz corpus
    /// checkout) into the target's corpus: bounded, hash-deduplicated against
    /// what the corpus already retains, and collision-safe, so re-importing the
    /// same directory adds nothing. Returns exact import and inventory counts.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the source is not a regular directory,
    /// the corpus cannot be read or written, or the target cannot be resolved.
    pub async fn corpus_import(
        &self,
        project: &Path,
        target: &str,
        source: &Path,
    ) -> Result<CorpusImportOutcome, ClassifiedError> {
        let _workspace_operation = self.acquire_workspace_operation().await?;
        let project_root = canonical_project_root(project)?;
        let project = project_root.as_path();
        self.authorize_recorded(Action::CorpusOp, "corpus_import", Some(project))
            .await?;
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        prepare_configured_workspace_root()?;
        let _target_revision = self.acquire_target_revision(project, target).await?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = workspace.join("corpus");
        let outcome = hf_corpus::import(&corpus_dir, source)?;
        let mut corpus = outcome.corpus;
        corpus.target_id = target_id;
        let after = corpus_inventory(&corpus)?;
        let before = CorpusInventory {
            inputs: after.inputs.checked_sub(outcome.added).ok_or_else(|| {
                ClassifiedError::Internal("import input accounting underflow".to_owned())
            })?,
            bytes: after
                .bytes
                .checked_sub(outcome.added_bytes)
                .ok_or_else(|| {
                    ClassifiedError::Internal("import byte accounting underflow".to_owned())
                })?,
        };
        self.persist_corpus(target_id, &corpus).await?;
        Ok(CorpusImportOutcome {
            inspected: outcome.inspected,
            eligible: outcome.eligible,
            duplicates: outcome.duplicates,
            skipped: outcome.skipped,
            added: outcome.added,
            added_bytes: outcome.added_bytes,
            before,
            after,
        })
    }

    /// Feed triaged crash reproducers back into the corpus.
    ///
    /// Closes the run -> triage -> corpus loop: every crash-triggering input
    /// surfaced by the most recent triage (persisted crashes for the target's
    /// latest run, falling back to scanning the run output directory) is copied
    /// into the corpus, deduplicated by content, so the harness keeps exercising
    /// the paths that already broke it. Returns the number of inputs newly
    /// added.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the corpus cannot be read or written.
    pub async fn corpus_absorb_crashes(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<usize, ClassifiedError> {
        let latest_run = self.latest_run_record(project, Some(target)).await?;
        self.corpus_absorb_run_record(project, target, latest_run)
            .await
    }

    /// Feed crash reproducers from one exact run back into the target corpus.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the run does not own terminal evidence for
    /// this target or the corpus cannot be read or written.
    pub async fn corpus_absorb_crashes_for_run(
        &self,
        project: &Path,
        target: &str,
        run_id: Uuid,
    ) -> Result<usize, ClassifiedError> {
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
        let target_id = self.resolve_target_id_any_language(project, target).await?;
        if target_id.is_nil()
            || !stored_project_matches(Path::new(&run.project_root), project)
            || !run_has_crash_evidence(run.status)
            || self.run_target_id(store, &run).await? != Some(target_id)
        {
            return Err(ClassifiedError::Validation(format!(
                "run {run_id} does not own terminal evidence for target '{target}'"
            )));
        }
        self.corpus_absorb_run_record(project, target, Some(run))
            .await
    }

    /// Why the active harness in `workspace` cannot be minimized: `Some`
    /// for a Go, Python, Java or JavaScript harness, whose engine has no
    /// libFuzzer merge pass to run ([`minimize_unsupported`]).
    async fn minimize_unsupported_reason(&self, workspace: &Path) -> Option<String> {
        let id = super::harness_workspace::read_current_harness_id(workspace)?;
        let harness = self.store.as_deref()?.get_harness(id).await.ok()??;
        minimize_unsupported(harness.engine)
    }

    /// Coverage-guided corpus minimization.
    ///
    /// Runs libFuzzer's canonical `-merge=1` pass with the exact promoted and
    /// smoke-qualified harness. The service exposes only an immutable run-owned
    /// corpus snapshot and a bounded writable output directory to the sandbox;
    /// a successful merge is then reconciled into the retained corpus and its
    /// database inventory. Returns the entry counts before and after.
    ///
    /// # Errors
    /// Returns `ClassifiedError` if the corpus directory cannot be read or
    /// rewritten.
    pub async fn corpus_minimize(
        &self,
        project: &Path,
        target: &str,
    ) -> Result<MinimizeOutcome, ClassifiedError> {
        let resolved = resolve_internal_run(EngineKind::LibFuzzer, CORPUS_MINIMIZE_SECS)?;
        let _workspace_operation = self.acquire_workspace_operation().await?;
        self.authorize_recorded(Action::CorpusOp, "corpus_minimize", Some(project))
            .await?;
        prepare_configured_workspace_root()?;
        let workspace = workspace_dir(project, target);
        let corpus_dir = ensure_workspace_directory(&workspace, Path::new("corpus"))?;
        let before = corpus_inventory(&hf_corpus::list(&corpus_dir)?)?;
        if before.inputs == 0 {
            return Ok(MinimizeOutcome {
                before: 0,
                after: 0,
                before_bytes: 0,
                after_bytes: 0,
            });
        }

        let _target_revision = self.acquire_target_revision(project, target).await?;
        if let Some(reason) = self.minimize_unsupported_reason(&workspace).await {
            return Err(ClassifiedError::Validation(reason));
        }
        let qualified = self
            .active_harness_locked(project, target, EngineKind::LibFuzzer)
            .await?;
        if qualified.status != HarnessStatus::Promoted {
            return Err(ClassifiedError::Validation(
                "corpus minimization requires an explicitly promoted libFuzzer harness".to_owned(),
            ));
        }
        self.verify_harness_qualification_locked(project, target, &qualified)
            .await?;
        self.authorize_recorded(
            Action::RunFuzzer {
                engine: "libFuzzer corpus minimization".to_owned(),
                duration_secs: resolved.duration_secs,
            },
            "corpus_minimize",
            Some(project),
        )
        .await?;

        let binary = workspace.join(harness_binary_name(target));
        if !is_regular_file(&binary) {
            return Err(ClassifiedError::Validation(format!(
                "promoted libFuzzer harness binary is missing: {}",
                binary.display()
            )));
        }
        // Corpus minimization replays the main binary only (`-merge=1`); a
        // CmpLog companion is never part of it.
        let artifacts =
            stage_run_artifacts(&workspace, Uuid::new_v4(), &qualified.source, &binary, None)?;
        let run_root = artifacts.output_host.parent().ok_or_else(|| {
            ClassifiedError::Internal("minimization output has no run directory".to_owned())
        })?;
        let _staging_guard = StagingDirectoryGuard(run_root.to_path_buf());
        verify_staged_qualification(&qualified, &artifacts)?;
        verify_run_artifacts(&artifacts)?;

        let cmd = vec![
            artifacts.binary_container.clone(),
            "-merge=1".to_owned(),
            artifacts.output_container.clone(),
            artifacts.corpus_container.clone(),
        ];
        let limits = hf_core::runtime::ResourceLimits {
            max_mem_mb: resolved.max_mem_mb,
            max_cpus: resolved.max_cpus,
            max_duration_secs: resolved.duration_secs,
            env: std::collections::HashMap::new(),
            ptrace: false,
        };
        let mut sandbox = minimization_sandbox_options(&artifacts);
        sandbox.image = self.configured_harness_image(project, &qualified).await?;
        let cancel = CancellationToken::new();
        let monitor_stop = CancellationToken::new();
        let budget_exceeded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let monitor = tokio::spawn(monitor_run_output(
            artifacts.output_host.clone(),
            artifacts.corpus_host.clone(),
            hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes,
            cancel.clone(),
            monitor_stop.clone(),
            Arc::clone(&budget_exceeded),
        ));
        let result = self
            .runtime
            .run_command_streaming_opts(&cmd, &workspace, &limits, &sandbox, &cancel, &|_| {})
            .await;
        monitor_stop.cancel();
        let _ = monitor.await;
        if !run_artifacts_within_budget(
            &artifacts,
            hf_corpus::DEFAULT_CORPUS_LIMITS.max_input_bytes,
        )
        .await
        {
            budget_exceeded.store(true, std::sync::atomic::Ordering::Release);
        }
        if budget_exceeded.load(std::sync::atomic::Ordering::Acquire) {
            return Err(ClassifiedError::Sandbox(
                "corpus minimization exceeded its corpus/output budget".to_owned(),
            ));
        }
        let result = result?.require_completed("corpus minimization")?;
        if result.exit_code != 0 {
            return Err(ClassifiedError::Sandbox(format!(
                "corpus minimization exited with status {}: {}",
                result.exit_code,
                result.stderr.trim()
            )));
        }

        let merged = hf_corpus::list(&artifacts.output_host)?;
        if merged.entries.is_empty() {
            return Err(ClassifiedError::Sandbox(
                "corpus minimization produced an empty survivor set".to_owned(),
            ));
        }
        self.verify_harness_build_inputs(project, &qualified, true)
            .await
            .map_err(|error| super::harness_inputs::corpus_input_error("corpus_minimize", error))?;
        let mut minimized = match hf_corpus::minimize(&corpus_dir, &artifacts.output_host) {
            Ok(corpus) => corpus,
            Err(error) => {
                return Err(minimization_failure_with_rollback(
                    &corpus_dir,
                    &artifacts.corpus_host,
                    error,
                ));
            }
        };
        minimized.target_id = qualified.target_id;
        if let Err(error) = self.persist_corpus(qualified.target_id, &minimized).await {
            return Err(minimization_failure_with_rollback(
                &corpus_dir,
                &artifacts.corpus_host,
                error,
            ));
        }
        let after = corpus_inventory(&minimized)?;
        Ok(MinimizeOutcome {
            before: before.inputs,
            after: after.inputs,
            before_bytes: before.bytes,
            after_bytes: after.bytes,
        })
    }
}

/// Whether a triaged finding is resource exhaustion (out of memory, or a
/// per-input timeout) rather than a memory-safety crash. Absorbing such an
/// input into the corpus makes every later run and smoke test hit the same
/// kill or stall at its first execution, and a clean smoke run (which
/// promotion requires) becomes impossible; the finding itself stays.
fn is_resource_exhaustion(crash: &hf_core::crash::Crash) -> bool {
    crash.kind == hf_core::crash::CrashKind::Timeout || crash.summary.starts_with("out of memory")
}

/// The untriaged counterpart: libFuzzer names its resource artifacts.
fn is_resource_exhaustion_artifact(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("oom-") || name.starts_with("timeout-"))
}

#[cfg(test)]
mod resource_exhaustion_tests {
    fn crash(kind: hf_core::crash::CrashKind, summary: &str) -> hf_core::crash::Crash {
        hf_core::crash::Crash {
            id: uuid::Uuid::nil(),
            run_id: uuid::Uuid::nil(),
            target_id: uuid::Uuid::nil(),
            input_path: std::path::PathBuf::from("/w/out/x"),
            stack_signature: String::new(),
            kind,
            summary: summary.to_owned(),
            minimized: false,
            reproduction: None,
            control_replay: None,
            fault: None,
            source_excerpts: Vec::new(),
            bug_report: None,
            casr: None,
            origin: hf_core::crash::CrashOrigin::default(),
        }
    }

    #[test]
    fn out_of_memory_and_timeouts_are_kept_out_of_the_corpus() {
        // LibTIFF: closeout absorbed an out-of-memory input, and the next
        // smoke run of the same harness crashed on it and could not pass.
        use hf_core::crash::CrashKind;
        assert!(super::is_resource_exhaustion(&crash(
            CrashKind::Other,
            "out of memory: the input drove the target past the sandbox memory limit"
        )));
        assert!(super::is_resource_exhaustion(&crash(
            CrashKind::Other,
            "out of memory: malloc(4294967296)"
        )));
        assert!(super::is_resource_exhaustion(&crash(
            CrashKind::Timeout,
            "timeout"
        )));
        assert!(!super::is_resource_exhaustion(&crash(
            CrashKind::Asan,
            "heap-buffer-overflow at ares_create_query.c:201"
        )));
        // A summary is cleaned and capped on its way into a finding; its
        // leading words are what this check reads.
        let detail = "malloc(4294967296)\u{1b}[0m ".repeat(20);
        let log = format!("==1== ERROR: libFuzzer: out-of-memory ({detail})\n");
        let (_, _, summary) = hf_crash::classify(&log);
        assert!(summary.chars().count() <= 200, "{summary}");
        assert!(super::is_resource_exhaustion(&crash(
            CrashKind::Other,
            &summary
        )));
        for (name, expected) in [
            ("oom-7c1f", true),
            ("timeout-ab", true),
            ("crash-12", false),
        ] {
            assert_eq!(
                super::is_resource_exhaustion_artifact(std::path::Path::new(name)),
                expected,
                "{name}"
            );
        }
    }
}

#[cfg(test)]
mod revision_lease_tests {
    use std::future::Future;
    use std::path::Path;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::time::Duration;

    use crate::ServiceContainer;

    type Writer =
        for<'a> fn(&'a ServiceContainer, &'a Path) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

    fn install_workspace() {
        static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        let root = ROOT.get_or_init(|| {
            let root =
                std::env::temp_dir().join(format!("oxfuzz-corpus-lease-{}", uuid::Uuid::new_v4()));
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

    /// A corpus write must wait while a harness rebuild holds the target's
    /// revision lease, so the workspace is not swapped under it.
    #[tokio::test]
    async fn corpus_writers_wait_for_the_target_revision_lease() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        install_workspace();
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("proj");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::write(
            project.join("parse.c"),
            "#include <stddef.h>\nint lease_target(const unsigned char *data, size_t size) { return size && data[0]; }\n",
        )
        .unwrap();
        let store = hf_storage::Store::connect(dir.path().join("lease.db"))
            .await
            .unwrap();
        let container = Arc::new(
            ServiceContainer::new(Arc::new(hf_runtime::StubRuntime), None)
                .with_store(Arc::new(store)),
        );
        let writers: [(&str, Writer); 3] = [
            ("corpus_seed", |c, p| {
                Box::pin(async move {
                    // Only whether the call finishes matters here, not how.
                    let _ = c.corpus_seed(p, "lease_target").await;
                })
            }),
            ("corpus_grow", |c, p| {
                Box::pin(async move {
                    let _ = c.corpus_grow(p, "lease_target").await;
                })
            }),
            ("corpus_absorb_crashes", |c, p| {
                Box::pin(async move {
                    let _ = c.corpus_absorb_crashes(p, "lease_target").await;
                })
            }),
        ];
        for (name, writer) in writers {
            let lease = container
                .acquire_target_revision(&project, "lease_target")
                .await
                .unwrap();
            let mut write = Box::pin(writer(&container, &project));
            assert!(
                tokio::time::timeout(Duration::from_millis(300), &mut write)
                    .await
                    .is_err(),
                "{name} finished while a rebuild held the target revision lease"
            );
            drop(lease);
            tokio::time::timeout(Duration::from_secs(10), write)
                .await
                .unwrap_or_else(|_| panic!("{name} did not resume after the lease was released"));
        }
    }
}

/// Why corpus minimization cannot run for a harness of `engine`, or `None`
/// when it can. Minimization is libFuzzer's `-merge=1` pass, which re-runs
/// the harness binary it was started as: a Go test binary has no such pass,
/// and the Atheris, Jazzer and Jazzer.js launchers are not that binary.
fn minimize_unsupported(engine: EngineKind) -> Option<String> {
    if engine == EngineKind::AflPlusPlus {
        return Some(
            "`--op minimize` is libFuzzer's merge pass; the active harness is built for afl++, \
             whose corpus `--op afl-cmin` minimizes (or `--op cprune` for one input per \
             coverage map)"
                .to_owned(),
        );
    }
    matches!(
        engine,
        EngineKind::GoNative | EngineKind::Atheris | EngineKind::Jazzer | EngineKind::JazzerJs
    )
    .then(|| {
        format!(
            "corpus minimization is libFuzzer's merge pass over a C, C++ or Rust harness; this \
             harness runs under {engine}, which has no merge pass. Use `--op prune` to drop \
             byte-identical inputs",
            engine = engine.as_str()
        )
    })
}

#[cfg(test)]
mod minimize_unsupported_tests {
    use hf_core::engine::EngineKind;

    #[test]
    fn a_managed_engine_harness_is_told_minimization_does_not_apply() {
        // BurntSushi/toml under go-native: `corpus --op minimize` said to
        // "build a libfuzzer harness", which a Go target cannot have.
        let reason = super::minimize_unsupported(EngineKind::GoNative).unwrap();
        assert!(
            reason.contains("runs under go-native, which has no merge pass"),
            "{reason}"
        );
        assert!(reason.contains("--op prune"), "{reason}");
        for engine in [
            EngineKind::Atheris,
            EngineKind::Jazzer,
            EngineKind::JazzerJs,
        ] {
            assert!(super::minimize_unsupported(engine).is_some());
        }
        assert!(super::minimize_unsupported(EngineKind::LibFuzzer).is_none());
        // lz4 under AFL++: the refusal said to build a libFuzzer harness and
        // never named `--op afl-cmin`, the AFL++ way to minimize.
        let afl = super::minimize_unsupported(EngineKind::AflPlusPlus).unwrap();
        assert!(afl.contains("--op afl-cmin"), "{afl}");
    }
}
