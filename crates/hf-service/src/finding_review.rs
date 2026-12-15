//! Durable, read-only finding review views.

use hf_core::crash::{Crash, CrashOrigin};
use hf_core::engine::EngineKind;
use hf_core::target::TargetLanguage;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::finding_proof::{
    CasrExploitabilityDetermination, FindingProofCard, FindingUsageReviewState,
};
use crate::triage_disposition::{Disposition, TriageDisposition};

/// Which dispositions a review queue includes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case", tag = "mode", content = "value")]
pub enum FindingDispositionFilter {
    /// Every unfinished finding. This is the safe operator default.
    #[default]
    Open,
    /// All retained findings, including resolved history.
    All,
    /// One exact disposition.
    Only(Disposition),
}

/// Typed filters owned and applied by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct FindingReviewFilter {
    pub target_id: Option<Uuid>,
    pub run_id: Option<Uuid>,
    #[serde(default)]
    pub disposition: FindingDispositionFilter,
    pub origin: Option<CrashOrigin>,
    pub severity: Option<CasrExploitabilityDetermination>,
}

/// The fault statement in each language the presentations offer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultStatement {
    pub en: String,
    pub zh: String,
}

impl FaultStatement {
    /// The statement for `crash`, when a sanitizer or a managed runtime
    /// described its fault.
    #[must_use]
    pub fn of(crash: &Crash) -> Option<Self> {
        use crate::finding_evidence::{fault_of, fault_statement};
        use crate::report::ReportLanguage;

        // The report marks names as inline code; a view shows plain text.
        let plain = |language, fault: &hf_core::crash::FaultFacts| {
            fault_statement(fault, language).replace('`', "")
        };
        fault_of(crash).map(|fault| Self {
            en: plain(ReportLanguage::En, &fault),
            zh: plain(ReportLanguage::Zh, &fault),
        })
    }
}

/// Exact retained evidence and service-derived review state for one finding.
#[derive(Debug, Clone, Serialize)]
pub struct FindingReviewItem {
    pub crash: Crash,
    pub project_root: String,
    pub target_id: Uuid,
    pub target_symbol: String,
    /// Workspace selector recovered from this finding's exact retained run.
    pub target_selector: String,
    pub target_language: TargetLanguage,
    pub engine: EngineKind,
    pub proof: FindingProofCard,
    pub disposition: TriageDisposition,
    /// Whether this finding is held out of SARIF and `DefectDojo`.
    pub usage_review: FindingUsageReviewState,
    /// Current report, reproduction, and `DefectDojo` operations all select the
    /// latest target run. Presentations must disable them for older evidence.
    pub latest_scoped_actions_allowed: bool,
    pub latest_scoped_action_reason: Option<String>,
    /// Equal for findings of this target that are the same bug, across runs
    /// ([`hf_crash::bug_keys`]): presentations group by it rather than by
    /// the raw stack signature, which names each run's directory when a
    /// replay was not symbolized.
    pub bug_key: String,
    /// What the sanitizer measured or the managed runtime printed, in words.
    /// Absent when neither described the fault.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_statement: Option<FaultStatement>,
    /// The newest retained model verdict on this finding. Advisory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<crate::verification::CrashVerdict>,
}
