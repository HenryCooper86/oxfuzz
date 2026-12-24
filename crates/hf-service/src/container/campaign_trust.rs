//! Gathering for the Campaign Trust Report.
//!
//! The audit itself is pure (`crate::campaign_trust`); this reads the retained
//! records it rules on. Absence of a record becomes `Unavailable` evidence, so
//! a missing measurement never arrives as a negative determination.

use std::path::{Path, PathBuf};

use hf_core::engine::FuzzRunConfig;
use hf_core::target::TargetLanguage;
use hf_crash::frames::{frame_origin, FrameOrigin, StackFrame};
use uuid::Uuid;

use super::coverage_cache::{source_function_name, SANDBOX_WORKSPACE_PREFIX};
#[cfg(feature = "proof-carrying")]
use super::function_coverage::requested;
use super::function_coverage::{counter_is_positive, FunctionMeasurement, RunFunctionCoverage};
use super::project_identity::stored_project_matches;
use super::retained_inputs;
use super::workspace::{resolve_workspace_directory, workspace_dir};
use crate::campaign_trust::{
    assess_campaign_trust, CampaignTrustInput, CampaignTrustReport, CorpusEvidence,
    CoverageEvidence, HarnessEvidence, RunEvidence, TriageEvidence,
};
use crate::container::ServiceContainer;
use crate::finding_review::{FindingDispositionFilter, FindingReviewFilter, FindingReviewItem};
use crate::run_closeout::{decode_outcome, decode_step, CloseoutStep, StepOutcome};
use crate::ClassifiedError;

impl ServiceContainer {
    /// Audit one run's evidence and report which claims it licenses.
    ///
    /// Reads only retained records. Starts no build, no run, and no coverage
    /// measurement: a measurement that has not happened is reported as absent
    /// rather than produced on demand, because producing one here would make an
    /// audit a side-effecting operation.
    ///
    /// # Errors
    /// Returns `ClassifiedError::Validation` when the run is unknown or the
    /// persistent store is not configured.
    pub async fn campaign_trust_report(
        &self,
        run_id: Uuid,
    ) -> Result<CampaignTrustReport, ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Validation("campaign trust requires the persistent store".to_owned())
        })?;

        let run = store
            .get_run(run_id)
            .await
            .map_err(|e| ClassifiedError::Validation(e.to_string()))?
            .ok_or_else(|| ClassifiedError::Validation(format!("run '{run_id}' not found")))?;

        let harness = match run.config.as_ref().map(|config| config.harness_id) {
            Some(id) => store
                .get_harness(id)
                .await
                .map_err(|e| ClassifiedError::Validation(e.to_string()))?,
            None => None,
        };

        let target = if let Some(harness) = &harness {
            let target = store
                .list_all_targets()
                .await
                .map_err(|e| ClassifiedError::Storage(e.to_string()))?
                .into_iter()
                .find(|target| target.id == harness.target_id)
                .ok_or_else(|| {
                    ClassifiedError::Validation(format!("run '{run_id}' names an unknown target"))
                })?;
            if !stored_project_matches(&target.project_root, Path::new(&run.project_root)) {
                return Err(ClassifiedError::Validation(format!(
                    "run '{run_id}' target project does not match its retained project"
                )));
            }
            Some(target)
        } else {
            None
        };

        let target_id = harness.as_ref().map_or_else(Uuid::nil, |h| h.target_id);

        let harness_evidence = match (
            harness.as_ref(),
            run.harness_rev.as_deref(),
            run.binary_rev.as_deref(),
        ) {
            (Some(harness), Some(source), Some(binary)) => store
                .harness_approval(harness.id, source, binary)
                .await
                .map_err(|e| ClassifiedError::Storage(e.to_string()))?
                .map_or(HarnessEvidence::Unavailable, |approval| {
                    HarnessEvidence::Retained {
                        record_id: harness.id,
                        compiled: true,
                        smoke_passed: true,
                        blocking_lint_findings: 0,
                        approval_kind: approval.approval_kind,
                    }
                }),
            _ => HarnessEvidence::Unavailable,
        };

        let corpus_evidence = match &target {
            Some(target) => match run_workspace(&run, target) {
                Some(workspace) => {
                    starting_corpus_evidence(workspace, run_id, run.config.clone()).await?
                }
                None => CorpusEvidence::Unavailable {
                    reason: "The run's workspace could not be identified from what it retained."
                        .to_owned(),
                },
            },
            None => CorpusEvidence::Unavailable {
                reason: NO_INPUT_MANIFEST.to_owned(),
            },
        };

        // Aggregate run edges do not identify covered project functions, and
        // the current workspace cache is not evidence for this exact run. Only
        // the export retained with the run is read; nothing is built or
        // replayed to produce one.
        let coverage_evidence = coverage_evidence(
            &self.run_function_coverage(run_id).await?,
            harness.as_ref().map(|harness| harness.language),
            run.config.as_ref(),
        );

        let closeout = store
            .closeout_steps(run_id)
            .await
            .map_err(|e| ClassifiedError::Storage(e.to_string()))?
            .into_iter()
            .map(|(step_name, outcome, detail)| {
                let step = decode_step(&step_name).ok_or_else(|| {
                    ClassifiedError::Storage(format!(
                        "decode retained closeout step '{step_name}' for run '{run_id}'"
                    ))
                })?;
                let outcome = decode_outcome(step, &outcome, detail).ok_or_else(|| {
                    ClassifiedError::Storage(format!(
                        "decode retained closeout outcome '{outcome}' for step '{step_name}' and run '{run_id}'"
                    ))
                })?;
                Ok((step, outcome))
            })
            .collect::<Result<Vec<_>, ClassifiedError>>()?;
        let reviews = self
            .finding_review_queue(
                Path::new(&run.project_root),
                FindingReviewFilter {
                    run_id: Some(run_id),
                    disposition: FindingDispositionFilter::All,
                    ..FindingReviewFilter::default()
                },
            )
            .await?;
        let triage = triage_evidence(&closeout, run.crash_count, &reviews);

        Ok(assess_campaign_trust(&CampaignTrustInput {
            run_id,
            target_id: target.as_ref().map_or(target_id, |value| value.id),
            harness: harness_evidence,
            corpus: corpus_evidence,
            run: RunEvidence::Retained {
                record_id: run.id,
                status: run.status,
                execs_per_sec: run.execs,
            },
            coverage: coverage_evidence,
            triage,
        }))
    }
}

/// The workspace the run lives in: named after the target's symbol, or after
/// its file and symbol for a target that was selected with its file. Found
/// from what the run retained; `None` when that names neither.
fn run_workspace(
    run: &hf_storage::RunRecord,
    target: &hf_core::target::TargetCandidate,
) -> Option<PathBuf> {
    let selector = super::project_identity::retained_run_target_selector(run, target).ok()?;
    Some(workspace_dir(Path::new(&run.project_root), &selector))
}

/// Whether the run asked for function profiles. Collecting them is part of
/// `proof-carrying`; a build without it never asks.
#[cfg(not(feature = "proof-carrying"))]
fn requested(_: &FuzzRunConfig) -> bool {
    false
}

const NO_INPUT_MANIFEST: &str =
    "The run retained no sealed input manifest, so its starting corpus is unknown.";

/// Count the inputs the run started from, read from its sealed manifest.
///
/// The current corpus and the run's writable copy both change after the run
/// starts, so neither is read. Inputs that are missing or no longer match the
/// manifest establish nothing, which is `Unavailable` and not a failed audit.
async fn starting_corpus_evidence(
    workspace: PathBuf,
    run_id: Uuid,
    config: Option<FuzzRunConfig>,
) -> Result<CorpusEvidence, ClassifiedError> {
    let Some((config, manifest_sha256)) = config.and_then(|config| {
        let digest = config.input_manifest_sha256.clone()?;
        Some((config, digest))
    }) else {
        return Ok(CorpusEvidence::Unavailable {
            reason: NO_INPUT_MANIFEST.to_owned(),
        });
    };
    // Verification hashes every retained input, which can be gigabytes.
    tokio::task::spawn_blocking(move || {
        let relative = Path::new("runs").join(run_id.to_string()).join("input");
        let input = match resolve_workspace_directory(&workspace, &relative) {
            Ok(input) => input,
            Err(error) => {
                // The error names a host path, so it is logged and not reported.
                tracing::warn!(%run_id, %error, "sealed run inputs are unavailable to the trust audit");
                return CorpusEvidence::Unavailable {
                    reason: "The run's sealed inputs were not found in its workspace.".to_owned(),
                };
            }
        };
        match retained_inputs::verified_starting_inputs(&input, &config) {
            Ok(entries) => CorpusEvidence::Retained {
                manifest_sha256,
                entries,
            },
            Err(error) => CorpusEvidence::Unavailable {
                reason: format!("The run's sealed inputs did not verify: {error}"),
            },
        }
    })
    .await
    .map_err(|error| ClassifiedError::Internal(format!("verify sealed run inputs: {error}")))
}

/// Read the run's retained function measurement as gate evidence.
fn coverage_evidence(
    measurement: &RunFunctionCoverage,
    language: Option<TargetLanguage>,
    config: Option<&FuzzRunConfig>,
) -> CoverageEvidence {
    let reason = match measurement {
        RunFunctionCoverage::Available {
            run_id,
            functions,
            observed_functions,
            ..
        } => {
            return CoverageEvidence::Retained {
                record_id: *run_id,
                covered_functions: *observed_functions,
                target_attributed_functions: functions
                    .iter()
                    .filter(|function| counter_is_positive(&function.count))
                    .filter(|function| is_project_function(function))
                    .count(),
            };
        }
        RunFunctionCoverage::Unavailable { .. } => {
            if language.is_some_and(|language| {
                !matches!(language, TargetLanguage::C | TargetLanguage::Cpp)
            }) {
                "Function coverage is measured only for C and C++ harnesses, and this run used another language."
            } else if config.is_some_and(requested) {
                "The run's harness was instrumented for function coverage, but no measurement was retained."
            } else {
                "The run was not instrumented for function coverage."
            }
        }
    };
    CoverageEvidence::Unavailable {
        reason: reason.to_owned(),
    }
}

/// Whether a measured function is defined in a project source.
///
/// Project sources are compiled from the sandbox workspace, next to the
/// generated harness, which crash triage already knows how to tell apart. LLVM
/// lists the defining file first and the headers of expanded macros after it,
/// so a harness function that uses a project macro stays a harness function.
fn is_project_function(function: &FunctionMeasurement) -> bool {
    let Some(file) = function.files.first() else {
        return false;
    };
    file.starts_with(SANDBOX_WORKSPACE_PREFIX)
        && frame_origin(&StackFrame {
            index: 0,
            function: source_function_name(&function.name).to_owned(),
            file: Some(file.clone()),
            line: None,
        }) == FrameOrigin::Target
}

fn triage_evidence(
    closeout: &[(CloseoutStep, StepOutcome)],
    run_crash_count: Option<u64>,
    items: &[FindingReviewItem],
) -> TriageEvidence {
    use crate::triage_disposition::Disposition;
    use hf_core::crash::CrashOrigin;

    let attributed = items
        .iter()
        .filter(|item| item.crash.origin != CrashOrigin::Unknown)
        .count();
    let reportable = items
        .iter()
        .filter(|item| {
            matches!(
                item.disposition.disposition,
                Disposition::ReportReady | Disposition::ReachabilityUnproven
            )
        })
        .count();
    let counts = TriageEvidence::Retained {
        crashes: items.len(),
        attributed,
        reportable,
    };
    match closeout
        .iter()
        .rev()
        .find(|(step, _)| *step == CloseoutStep::Triage)
        .map(|(_, outcome)| outcome)
    {
        Some(StepOutcome::Completed { .. }) => counts,
        Some(StepOutcome::Failed { .. } | StepOutcome::Blocked { .. }) => {
            TriageEvidence::Unavailable {
                reason: "Crash ingestion did not complete for this run.".to_owned(),
            }
        }
        Some(StepOutcome::Skipped { .. }) => TriageEvidence::Unavailable {
            reason: "Crash ingestion has no successful retained outcome for this run.".to_owned(),
        },
        None if run_crash_count == Some(0) => counts,
        None if run_crash_count.is_some() && !items.is_empty() => counts,
        None => TriageEvidence::Unavailable {
            reason: "Crash ingestion completion is not retained for this run.".to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> FuzzRunConfig {
        serde_json::from_value(serde_json::json!({
            "harness_id": Uuid::nil(), "engine": "libfuzzer",
            "duration": {"secs": 1, "nanos": 0}, "max_mem_mb": 512, "max_cpus": 1,
            "seed_corpus": null, "sanitizer": "Address", "env": [], "extra_args": [], "seed": 1
        }))
        .unwrap()
    }

    /// A target workspace holding one run whose inputs were sealed.
    fn sealed_run(inputs: &[(&str, &str)]) -> (tempfile::TempDir, Uuid, FuzzRunConfig) {
        let workspace = tempfile::tempdir().unwrap();
        let run_id = Uuid::new_v4();
        let input = input_root(workspace.path(), run_id);
        std::fs::create_dir_all(input.join("corpus")).unwrap();
        std::fs::write(input.join("harness"), "binary").unwrap();
        for (name, content) in inputs {
            std::fs::write(input.join("corpus").join(name), content).unwrap();
        }
        let mut config = config();
        retained_inputs::seal(&input, "image", &mut config).unwrap();
        (workspace, run_id, config)
    }

    fn input_root(workspace: &Path, run_id: Uuid) -> PathBuf {
        workspace
            .join("runs")
            .join(run_id.to_string())
            .join("input")
    }

    async fn corpus(workspace: &Path, run_id: Uuid, config: &FuzzRunConfig) -> CorpusEvidence {
        starting_corpus_evidence(workspace.to_path_buf(), run_id, Some(config.clone()))
            .await
            .unwrap()
    }

    fn unavailable_reason(evidence: CorpusEvidence) -> String {
        match evidence {
            CorpusEvidence::Unavailable { reason } => reason,
            CorpusEvidence::Retained { .. } => panic!("must not be retained: {evidence:?}"),
        }
    }

    /// A target selected with its file keeps its runs in the workspace named
    /// after the file and the symbol. The audit looked under the symbol
    /// alone, found no sealed inputs there and called the corpus unknown.
    #[tokio::test]
    async fn the_inputs_of_a_file_qualified_run_are_found_in_its_own_workspace() {
        let _environment = ServiceContainer::workspace_environment_test_gate()
            .lock()
            .await;
        let target = hf_core::target::TargetCandidate {
            id: Uuid::new_v4(),
            project_root: PathBuf::from("/proj"),
            language: TargetLanguage::C,
            symbol: "parse".to_owned(),
            kind: hf_core::target::TargetKind::Parser,
            location: hf_core::target::SourceLocation {
                file: PathBuf::from("/proj/src/parser.c"),
                line: 1,
                col: 1,
                end_line: None,
                end_col: None,
            },
            signature: None,
            input_surface: hf_core::target::InputSurface::Bytes,
            complexity: 1,
            fit_score: 1.0,
            sanitizers: vec![hf_core::target::Sanitizer::Address],
            rationale: "fixture".to_owned(),
            reachable_functions: Vec::new(),
            accumulated_complexity: 1,
        };
        let qualified = workspace_dir(Path::new("/proj"), "src/parser.c::parse");
        let mut config = config();
        config.seed_corpus = Some(qualified.join("corpus"));
        let run = hf_storage::RunRecord::new(
            "/proj",
            hf_core::engine::EngineKind::LibFuzzer,
            Some(config),
            chrono::Utc::now(),
        );

        assert_eq!(run_workspace(&run, &target), Some(qualified));
    }

    #[tokio::test]
    async fn the_starting_corpus_is_counted_from_the_sealed_manifest() {
        let (workspace, run_id, config) = sealed_run(&[("a", "A"), ("b", "BB"), ("empty", "")]);
        // Neither the live corpus nor the run's writable copy is evidence.
        for mutable in [
            workspace.path().join("corpus"),
            workspace.path().join(format!("runs/{run_id}/corpus")),
        ] {
            std::fs::create_dir_all(&mutable).unwrap();
            std::fs::write(mutable.join("added-after-run"), "later").unwrap();
        }

        assert_eq!(
            corpus(workspace.path(), run_id, &config).await,
            CorpusEvidence::Retained {
                manifest_sha256: config.input_manifest_sha256.clone().unwrap(),
                entries: 2,
            }
        );
    }

    #[tokio::test]
    async fn a_sealed_corpus_of_empty_files_counts_no_inputs() {
        let (workspace, run_id, config) = sealed_run(&[("empty", "")]);

        assert!(matches!(
            corpus(workspace.path(), run_id, &config).await,
            CorpusEvidence::Retained { entries: 0, .. }
        ));
    }

    #[tokio::test]
    async fn inputs_that_do_not_verify_are_unavailable() {
        let (workspace, run_id, config) = sealed_run(&[("a", "A")]);
        let input = input_root(workspace.path(), run_id);

        std::fs::write(input.join("corpus/added"), "later").unwrap();
        let reason = unavailable_reason(corpus(workspace.path(), run_id, &config).await);
        assert!(reason.contains("did not verify"), "{reason}");
        std::fs::remove_file(input.join("corpus/added")).unwrap();

        std::fs::remove_file(input.join("execution-inputs.json")).unwrap();
        let reason = unavailable_reason(corpus(workspace.path(), run_id, &config).await);
        assert!(reason.contains("did not verify"), "{reason}");
    }

    #[tokio::test]
    async fn a_run_without_a_manifest_or_its_inputs_says_so() {
        let (workspace, run_id, config) = sealed_run(&[("a", "A")]);

        let mut unsealed = config.clone();
        unsealed.input_manifest_sha256 = None;
        let reason = unavailable_reason(corpus(workspace.path(), run_id, &unsealed).await);
        assert_eq!(reason, NO_INPUT_MANIFEST);

        let reason = unavailable_reason(corpus(workspace.path(), Uuid::new_v4(), &config).await);
        assert!(reason.contains("not found"), "{reason}");
        assert!(
            !reason.contains(workspace.path().to_str().unwrap()),
            "the reason must not carry a host path: {reason}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_linked_input_directory_is_never_followed() {
        let (elsewhere, run_id, config) = sealed_run(&[("a", "A")]);
        let workspace = tempfile::tempdir().unwrap();
        let run = workspace.path().join("runs").join(run_id.to_string());
        std::fs::create_dir_all(&run).unwrap();
        std::os::unix::fs::symlink(input_root(elsewhere.path(), run_id), run.join("input"))
            .unwrap();

        let reason = unavailable_reason(corpus(workspace.path(), run_id, &config).await);
        assert!(reason.contains("not found"), "{reason}");
    }

    fn measured(functions: &[(&str, u64, &[&str])]) -> RunFunctionCoverage {
        RunFunctionCoverage::Available {
            run_id: Uuid::from_u128(7),
            binary_sha256: "b".repeat(64),
            export_sha256: "e".repeat(64),
            functions: functions
                .iter()
                .map(|(name, count, files)| FunctionMeasurement {
                    name: (*name).to_owned(),
                    count: count.to_string(),
                    files: files.iter().map(|file| (*file).to_owned()).collect(),
                })
                .collect(),
            observed_functions: functions.iter().filter(|(_, count, _)| *count > 0).count(),
            limitation: "",
        }
    }

    #[test]
    fn covered_functions_are_attributed_to_the_file_that_defines_them() {
        let evidence = coverage_evidence(
            &measured(&[
                ("parse", 9, &["/work/src/parse.c"]),
                ("inline_helper", 2, &["/work/include/parse.h"]),
                ("never_entered", 0, &["/work/src/parse.c"]),
                // A harness function that expands a project macro lists the
                // project header after its own file.
                (
                    "LLVMFuzzerTestOneInput",
                    9,
                    &["/work/harness.c", "/work/include/parse.h"],
                ),
                ("harness.c:build_input", 9, &["/work/harness.c"]),
                ("_ZNSt6vectorE", 4, &["/usr/include/c++/13/vector"]),
                ("elsewhere", 4, &["/opt/lib/other.c"]),
            ]),
            Some(TargetLanguage::C),
            Some(&config()),
        );

        assert_eq!(
            evidence,
            CoverageEvidence::Retained {
                record_id: Uuid::from_u128(7),
                covered_functions: 6,
                target_attributed_functions: 2,
            }
        );
    }

    #[test]
    fn a_profile_of_the_harness_alone_attributes_nothing_to_the_project() {
        let evidence = coverage_evidence(
            &measured(&[
                ("LLVMFuzzerTestOneInput", 9, &["/work/harness.cc"]),
                ("parse", 0, &["/work/parse.cc"]),
            ]),
            Some(TargetLanguage::Cpp),
            Some(&config()),
        );

        assert_eq!(
            evidence,
            CoverageEvidence::Retained {
                record_id: Uuid::from_u128(7),
                covered_functions: 1,
                target_attributed_functions: 0,
            }
        );
    }

    #[test]
    fn an_absent_measurement_says_which_condition_was_missing() {
        let absent = RunFunctionCoverage::Unavailable {
            run_id: Uuid::from_u128(7),
            reason: "",
        };
        let reason = |language, config: &FuzzRunConfig| match coverage_evidence(
            &absent,
            Some(language),
            Some(config),
        ) {
            CoverageEvidence::Unavailable { reason } => reason,
            CoverageEvidence::Retained { .. } => panic!("nothing was measured"),
        };
        let plain = config();
        let mut instrumented = config();
        instrumented.env.push((
            "LLVM_PROFILE_FILE".to_owned(),
            "/work/function-coverage/%m.profraw".to_owned(),
        ));

        assert!(reason(TargetLanguage::Go, &plain).contains("only for C and C++"));
        assert!(reason(TargetLanguage::C, &plain).contains("not instrumented"));
        assert!(reason(TargetLanguage::C, &instrumented).contains("no measurement was retained"));
    }
}
