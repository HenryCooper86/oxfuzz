//! What the crash verifier is shown, and the verdicts it has given.
//!
//! A verdict lives in `crash_verify_drafts` as the model's raw reply. Every
//! reader parses the newest reply from there, so the Triage view, the report
//! and the CLI cannot disagree about what the verifier said.

use std::collections::HashMap;
use std::path::Path;

use hf_core::crash::Crash;
use hf_storage::Store;
use uuid::Uuid;

use super::crash_confirmation::{control_finding, measured_reproduction, tally_replays};
use super::staging::run_source_path;
use super::workspace::workspace_dir;
use super::ServiceContainer;
use crate::finding_evidence::{render_evidence, InputPreview};
use crate::report::ReportLanguage;
use crate::verification::{parse_crash_verdict, CrashVerdict};

/// The measured evidence of a crash as a prompt section body, or `None` when
/// the sanitizer described nothing and the input is gone.
pub(super) fn fault_evidence(crash: &Crash) -> Option<String> {
    let input = InputPreview::read(&crash.input_path);
    let text = render_evidence(crash, input.as_ref(), ReportLanguage::En);
    (!text.trim().is_empty()).then(|| text.trim_end().to_owned())
}

/// What replaying this crash showed, one fact per line.
fn replay_facts(crash: &Crash) -> Vec<String> {
    let mut facts = Vec::new();
    if let Some(reproduction) = &crash.reproduction {
        for (label, observations) in [
            ("original input", &reproduction.original),
            ("minimized input", &reproduction.candidate),
        ] {
            let tally = tally_replays(crash, reproduction, observations);
            facts.extend(tally.describe().map(|text| format!("{label}: {text}")));
        }
    }
    if let Some(finding) = control_finding(crash) {
        facts.push(format!("unrelated control inputs: {finding}"));
    }
    facts
}

/// Parse a retained reply into the verdict on `crash`. Reproduction is a
/// measurement, so a replay result overrides the model's opinion of it.
pub(super) fn verdict_on(crash: &Crash, reply: &str) -> Option<CrashVerdict> {
    let mut verdict = parse_crash_verdict(reply)?;
    if let Some(reproduced) = measured_reproduction(crash) {
        verdict.reproduces_deterministically = reproduced;
    }
    Some(verdict)
}

impl ServiceContainer {
    /// Render the verification prompt of one crash from what is stored about
    /// it and the project at `root`.
    ///
    /// Each source of evidence is optional: a run that retained no harness
    /// source, or a target no longer in the project, leaves its section out.
    pub(super) async fn crash_verify_prompt(
        store: &Store,
        project: &Path,
        target: &str,
        crash: &Crash,
        target_evidence: Option<&str>,
    ) -> String {
        // A failed run lookup hides only the harness section.
        let harness_source = match store.get_run(crash.run_id).await {
            Ok(Some(run)) => run_source_path(&workspace_dir(project, target), &run)
                .ok()
                .and_then(|path| std::fs::read_to_string(path).ok()),
            Ok(None) | Err(_) => None,
        };
        let fault = fault_evidence(crash);
        hf_prompt::render_crash_verify_prompt(
            target,
            crash,
            &hf_prompt::CrashVerifyEvidence {
                fault: fault.as_deref(),
                replays: &replay_facts(crash),
                harness_source: harness_source.as_deref(),
                target_evidence,
            },
        )
    }

    /// The newest retained verdict of each crash that has one.
    ///
    /// Advisory: an unreadable or unparsable reply is no verdict.
    pub(crate) async fn crash_verdicts(&self, crashes: &[Crash]) -> HashMap<Uuid, CrashVerdict> {
        let mut verdicts = HashMap::new();
        let Some(store) = self.store.as_deref() else {
            return verdicts;
        };
        for crash in crashes {
            match store.latest_crash_verify_response(crash.id).await {
                Ok(Some(reply)) => {
                    if let Some(verdict) = verdict_on(crash, &reply) {
                        verdicts.insert(crash.id, verdict);
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    tracing::warn!(crash = %crash.id, %error, "crash verdict not readable");
                }
            }
        }
        verdicts
    }
}
