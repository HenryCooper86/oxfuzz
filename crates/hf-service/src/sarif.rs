//! SARIF + CWE/CVSS export of triaged crashes.
//!
//! Emits [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
//! so findings flow into `GitHub` code scanning, `DefectDojo`, and other
//! security dashboards. Each crash maps to a result with a CWE-tagged rule and a
//! `security-severity` score (the 0-10 value `GitHub` uses to rank findings),
//! derived from the crash kind and CASR's exploitability classification.

use std::path::Path;

use hf_core::crash::{Crash, CrashKind, CrashOrigin, CrashSeverity};
use hf_core::engine::{EngineKind, FuzzProgress};
use hf_core::error::ClassifiedError;
use hf_guardrails::Guardrails;

use crate::container::ServiceContainer;
use crate::AiPolicy;

/// Input for the service-owned CI fuzzing gate.
#[derive(Debug, Clone)]
pub struct CiGateRequest<'a> {
    /// Project whose promoted harness is executed.
    pub project: &'a Path,
    /// Promoted target symbol.
    pub target: &'a str,
    /// Fuzzing engine selected for this gate.
    pub engine: EngineKind,
    /// Bounded fuzz duration in seconds.
    pub duration_secs: u64,
}

/// Presentation-safe crash summary emitted by a CI gate.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CiGateFinding {
    /// Crash category rendered without exposing domain-crate types.
    pub kind: String,
    /// Human-readable triage summary.
    pub summary: String,
}

/// Complete CI-gate result. SARIF is returned even when no crash is present so
/// scanners can clear stale alerts.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CiGateOutcome {
    /// Triaged findings that decide the gate.
    pub findings: Vec<CiGateFinding>,
    /// Serialized SARIF 2.1.0 document.
    pub sarif: String,
    /// Non-fatal seed-generation warning, if seed enrichment failed.
    pub seed_warning: Option<String>,
}

impl CiGateOutcome {
    /// Whether the gate found no crashing inputs.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.findings.is_empty()
    }
}

impl ServiceContainer {
    /// Run the non-interactive CI fuzzing gate under an operation-local
    /// permissive guardrail policy.
    ///
    /// The normal promoted-harness and sandbox requirements remain enforced by
    /// [`ServiceContainer::run_fuzzer`]. Only interactive approval is waived;
    /// no process-global environment is changed.
    ///
    /// # Errors
    /// Returns a classified service error if the fuzz run, triage, or SARIF
    /// export fails.
    pub async fn run_ci_gate(
        &self,
        request: CiGateRequest<'_>,
        on_progress: &(dyn Fn(FuzzProgress) + Send + Sync),
    ) -> Result<CiGateOutcome, ClassifiedError> {
        let ci = self.clone().with_guardrails(Guardrails::from_env());
        let seed_warning = ci
            .generate_seeds(request.project, request.target)
            .await
            .err()
            .map(|error| error.to_string());

        ci.run_fuzzer(
            request.project,
            request.target,
            request.engine,
            request.duration_secs,
            None,
            // The CI gate carries no per-run timeout override; the configured
            // `fuzzing.default_timeout_ms` applies.
            None,
            // A CI gate measures the current tree exactly: a resumed AFL++
            // session would carry prior crashes into this verdict, so resume
            // is pinned off here even when a deployment defaults it on.
            Some(false),
            // The gate runs the promoted harness as built; the run records
            // the harness's own sanitizer.
            None,
            // The gate verdict measures the plain build; CmpLog is pinned off
            // so a gate run stays comparable with prior gate runs.
            None,
            // No seed pin either, for the same comparability reason: each
            // gate run derives its own seed.
            None,
            // The gate's own --ai handling (provider detach / preflight)
            // happens in the CLI; the service call stays auto.
            on_progress,
            AiPolicy::Auto,
        )
        .await?;
        let crashes = ci
            .triage(request.project, request.target, AiPolicy::Auto)
            .await?;
        let sarif = ci.export_sarif(request.project, request.target).await?;
        let findings = crashes
            .into_iter()
            .map(|crash| CiGateFinding {
                kind: format!("{:?}", crash.kind),
                summary: crash.summary,
            })
            .collect();
        Ok(CiGateOutcome {
            findings,
            sarif,
            seed_warning,
        })
    }
}

/// A CWE classification for a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cwe {
    pub id: &'static str,
    pub name: &'static str,
}

/// Map a crash to its most specific CWE, preferring the CASR short description
/// (e.g. `heap-buffer-overflow(write)`) and falling back to the crash kind.
/// The classification lives in [`crate::weakness`], shared with the report.
#[must_use]
pub fn cwe_for(crash: &Crash) -> Cwe {
    let (id, name) = crate::weakness::classify(crash).cwe();
    Cwe { id, name }
}

/// The GitHub `security-severity` score (0.0-10.0) for a crash, from CASR
/// exploitability when available, else the crash kind.
#[must_use]
pub fn security_severity(crash: &Crash) -> f64 {
    if let Some(casr) = &crash.casr {
        match casr.severity {
            CrashSeverity::Exploitable => return 9.0,
            CrashSeverity::ProbablyExploitable => return 7.0,
            // CASR rates code-execution exploitability. A memory-safety class
            // it calls not exploitable still discloses or corrupts memory.
            CrashSeverity::NotExploitable => {
                return if crate::weakness::classify(crash).is_memory_safety() {
                    5.0
                } else {
                    3.5
                };
            }
            CrashSeverity::Undefined => {}
        }
    }
    if let Some(score) = crate::weakness::detector_severity(crash) {
        return score;
    }
    // A signal `ASan` only handled: the abort scores as any other abort.
    if crash.kind == CrashKind::Asan
        && crate::weakness::classify(crash) == crate::weakness::WeaknessClass::ReachableAssertion
    {
        return ABORT_SEVERITY;
    }
    match crash.kind {
        // A kernel fault is reached from unprivileged syscalls, so it is at
        // least as serious as the userspace memory-safety classes.
        CrashKind::Asan | CrashKind::Segv | CrashKind::KernelBug => 6.0,
        // An uninitialized read can disclose memory and a race can corrupt
        // it, but neither report shows an attacker-steered write.
        CrashKind::Ubsan
        | CrashKind::Msan
        | CrashKind::Tsan
        | CrashKind::Other
        | CrashKind::Panic => 5.0,
        CrashKind::Abort => ABORT_SEVERITY,
        // A leak costs availability, not integrity: it is not a memory-safety
        // violation an attacker can steer, so it scores below the classes that
        // are.
        CrashKind::Leak | CrashKind::Timeout => 3.0,
    }
}

/// The score of an abort or failed assertion reachable from input: it costs
/// availability and often marks an unhandled invalid state.
const ABORT_SEVERITY: f64 = 4.0;

/// SARIF result level from the security-severity score.
#[must_use]
fn sarif_level(score: f64) -> &'static str {
    if score >= 7.0 {
        "error"
    } else if score >= 4.0 {
        "warning"
    } else {
        "note"
    }
}

/// Parse a CASR crashline (`file:line:col` or `file:line`) into a (file, line).
/// A line of 0 means the line is unknown and is returned as `None`: SARIF and
/// `DefectDojo` number lines from 1.
pub(crate) fn parse_location(crashline: &str) -> Option<(String, Option<u32>)> {
    if crashline.is_empty() {
        return None;
    }
    let mut parts = crashline.splitn(3, ':');
    let file = parts.next()?.trim();
    let line = parts.next().and_then(|l| l.trim().parse::<u32>().ok())?;
    if file.is_empty() {
        return None;
    }
    Some((file.to_owned(), (line > 0).then_some(line)))
}

/// The innermost project frame of the stack kept with a finding, in the form
/// [`parse_location`] gives: where a finding without a CASR crash line lies.
pub(crate) fn stack_location(crash: &Crash) -> Option<(String, Option<u32>)> {
    crate::finding_evidence::frame_location(crash).map(|(file, line)| (file, Some(line)))
}

/// Map an absolute host path to a SARIF `artifactLocation.uri`.
///
/// GitHub code scanning anchors alerts using repo-relative URIs, and an absolute
/// build path (e.g. `/home/builder/src/parse.c`) both fails to anchor and leaks
/// the operator's host layout into a shared dashboard. So a path under
/// `project_root` (when known) or under the sandbox's project mount is made
/// project-relative, and any other absolute path is redacted. Relative paths
/// (already repo-relative) keep their components.
/// Every emitted uri is `/`-separated: a Windows-host `out\crash-1` is not a
/// valid SARIF uri and would not anchor.
pub(crate) fn sarif_uri(raw: &str, project_root: Option<&std::path::Path>) -> String {
    let path = std::path::Path::new(raw);
    // Crash input paths and CASR crashlines originate in the Linux sandbox,
    // so absoluteness is judged by POSIX rules on every host first: std::path
    // alone would answer for the host and let `/home/builder/...` through the
    // relative branch on Windows. Host-absolute paths still count as absolute.
    if !raw.starts_with('/') && !path.is_absolute() {
        return hf_core::runtime::posix_relative(path);
    }
    // A sanitizer names the file as the sandbox saw it: the project is mounted
    // at `SANDBOX_PROJECT_ROOT` there, so that prefix maps onto the project and
    // discloses nothing about the host.
    let host_relative = project_root.and_then(|root| path.strip_prefix(root).ok());
    match host_relative.or_else(|| path.strip_prefix(SANDBOX_PROJECT_ROOT).ok()) {
        Some(relative) => hf_core::runtime::posix_relative(relative),
        None => REDACTED_PATH.to_owned(),
    }
}

/// Stands in for an absolute path outside the project. A relative reference,
/// so it is a valid URI wherever a path is emitted.
const REDACTED_PATH: &str = "redacted-host-path";

/// Where the sandbox mounts the project; crash lines recorded there carry it.
const SANDBOX_PROJECT_ROOT: &str = "/work";

/// Render triaged crashes as a SARIF 2.1.0 document.
///
/// `project_root` is used to make absolute source/crash paths repo-relative (and
/// to redact absolute paths outside the project) so the export anchors in GitHub
/// code scanning without disclosing host build paths.
#[must_use]
pub fn crashes_to_sarif(
    crashes: &[Crash],
    tool_version: &str,
    project_root: &std::path::Path,
) -> serde_json::Value {
    use serde_json::json;

    // A SARIF result asserts a finding about the scanned project. A fault whose
    // root frame is the generated harness is a harness defect, so it is dropped
    // here -- before the per-CWE maximum below, which would otherwise let a
    // harness defect raise a rule's severity even with no result of its own.
    // An input-independent fault is held until a person reviews the harness's
    // API usage. The run records how many were held, so an empty report cannot
    // be read as a clean one.
    let held = crashes
        .iter()
        .filter(|crash| crate::finding_proof::held_for_usage_review(crash))
        .count();
    let crashes: Vec<&Crash> = crashes
        .iter()
        .filter(|crash| {
            crash.origin != CrashOrigin::Harness
                && !crate::finding_proof::held_for_usage_review(crash)
        })
        .collect();

    // Rule-level `security-severity` must reflect the MOST severe finding for a
    // CWE, not whichever crash was processed first: GitHub code scanning (and
    // most SARIF dashboards) read the numeric severity from the rule, so an
    // Exploitable crash sharing a CWE with an earlier NotExploitable one would
    // otherwise be surfaced at the lower score. Compute the max per CWE up front.
    let mut max_score: std::collections::BTreeMap<&str, f64> = std::collections::BTreeMap::new();
    for crash in &crashes {
        let score = security_severity(crash);
        max_score
            .entry(cwe_for(crash).id)
            .and_modify(|current| *current = current.max(score))
            .or_insert(score);
    }

    // One rule per distinct CWE, carrying the max security-severity of its findings.
    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut rule_ids: Vec<&str> = Vec::new();
    let mut results: Vec<serde_json::Value> = Vec::new();

    for crash in &crashes {
        let cwe = cwe_for(crash);
        let score = security_severity(crash);
        if !rule_ids.contains(&cwe.id) {
            rule_ids.push(cwe.id);
            let rule_score = max_score.get(cwe.id).copied().unwrap_or(score);
            let mut rule = json!({
                "id": cwe.id,
                "name": cwe.name,
                "shortDescription": { "text": cwe.name },
                "properties": {
                    "tags": ["security", "fuzzing", cwe.id],
                    "security-severity": format!("{rule_score:.1}"),
                },
            });
            // `CWE-noinfo` is a sentinel, not a real CWE entry: pointing helpUri
            // at cwe.mitre.org/.../noinfo.html would 404, so omit it there.
            if cwe.id != "CWE-noinfo" {
                rule["helpUri"] = json!(format!(
                    "https://cwe.mitre.org/data/definitions/{}.html",
                    cwe.id.trim_start_matches("CWE-")
                ));
            }
            rules.push(rule);
        }

        let message = if crash.summary.is_empty() {
            format!("{:?} crash", crash.kind)
        } else {
            crash.summary.clone()
        };
        let mut result = json!({
            "ruleId": cwe.id,
            "level": sarif_level(score),
            "message": { "text": message },
            "partialFingerprints": { "crashSignature/v1": crash.stack_signature },
            "properties": {
                "security-severity": format!("{score:.1}"),
                "cwe": cwe.id,
                "crashKind": format!("{:?}", crash.kind),
                "exploitability": crash.casr.as_ref()
                    .map_or_else(|| "Undefined".to_owned(), |c| format!("{:?}", c.severity)),
            },
        });

        // Physical location from the CASR crash line when present, else from
        // the finding's own stack; otherwise the crash input file, so the
        // result always anchors somewhere.
        let location = crash
            .casr
            .as_ref()
            .and_then(|c| parse_location(&c.crashline))
            .or_else(|| stack_location(crash));
        let phys = if let Some((uri, line)) = location {
            let mut physical = json!({
                "artifactLocation": { "uri": sarif_uri(&uri, Some(project_root)) },
            });
            if let Some(line) = line {
                physical["region"] = json!({ "startLine": line });
            }
            physical
        } else {
            json!({
                "artifactLocation": {
                    "uri": sarif_uri(&crash.input_path.to_string_lossy(), Some(project_root))
                }
            })
        };
        result["locations"] = json!([{ "physicalLocation": phys }]);
        results.push(result);
    }

    let mut run = json!({
        "tool": {
            "driver": {
                "name": "oxfuzz",
                "version": tool_version,
                "informationUri": "https://github.com/HenryCooper86/oxfuzz",
                "rules": rules,
            },
        },
        "results": results,
    });
    if held > 0 {
        run["properties"] = json!({ "heldForUsageReview": held });
    }
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    })
}
