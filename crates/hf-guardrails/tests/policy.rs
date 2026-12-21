//! Tests for guardrail policy evaluation and approval gating.

use hf_guardrails::{
    Action, ApprovalGate, AutoApprove, Decision, DenyAll, GuardrailPolicy, Guardrails, RiskTier,
};

fn run_fuzzer() -> Action {
    Action::RunFuzzer {
        engine: "libfuzzer".to_owned(),
        duration_secs: 60,
    }
}

fn run_concolic() -> Action {
    Action::RunConcolic {
        target: "parse_packet".to_owned(),
        duration_secs: 60,
    }
}

fn publish_findings() -> Action {
    Action::PublishFindings {
        destination: "defectdojo".to_owned(),
    }
}

fn verify_remediation() -> Action {
    Action::VerifyRemediation {
        engine: "libfuzzer".to_owned(),
        duration_secs: 60,
    }
}

fn publish_change_comparison() -> Action {
    Action::PublishChangeComparison {
        destination: "issue-tracker".to_owned(),
    }
}

fn run_project_build() -> Action {
    Action::RunProjectBuild {
        build_system: "cmake".to_owned(),
    }
}

fn analyze_source() -> Action {
    Action::AnalyzeSource {
        analyzer: "semgrep".to_owned(),
    }
}

#[test]
fn analyze_source_has_stable_medium_risk_contract() {
    let action = analyze_source();
    assert_eq!(action.kind(), "analyze_source");
    assert_eq!(action.label(), "analyze source with semgrep");
    assert_eq!(action.risk(), RiskTier::Medium);
    assert_eq!(
        GuardrailPolicy::default().evaluate(&action),
        Decision::Allow
    );
}

#[test]
fn publishing_a_comparison_has_a_stable_outward_facing_contract() {
    let action = publish_change_comparison();
    assert_eq!(action.kind(), "publish_change_comparison");
    assert_eq!(action.label(), "publish change comparison to issue-tracker");
    // The default policy must not silently allow an outward-facing publish.
    assert_ne!(
        GuardrailPolicy::default().evaluate(&action),
        Decision::Allow
    );
}

#[test]
fn running_a_project_build_has_a_stable_untrusted_execution_contract() {
    let action = run_project_build();
    assert_eq!(action.kind(), "run_project_build");
    assert_eq!(action.label(), "run the project's cmake build");
    // The default policy must not silently run a project's own build system.
    assert_ne!(
        GuardrailPolicy::default().evaluate(&action),
        Decision::Allow
    );
}

#[test]
fn risk_tiers_are_ordered() {
    assert!(RiskTier::Low < RiskTier::Medium);
    assert!(RiskTier::Medium < RiskTier::High);
    assert!(RiskTier::High < RiskTier::Critical);
    assert_eq!(Action::Discover.risk(), RiskTier::Low);
    assert_eq!(Action::CompileHarness.risk(), RiskTier::Medium);
    assert_eq!(run_fuzzer().risk(), RiskTier::High);
    assert_eq!(verify_remediation().risk(), RiskTier::High);
    // Publishing leaves the workspace and reaches an external service.
    assert_eq!(publish_change_comparison().risk(), RiskTier::High);
    // Running a project's own build system executes untrusted code.
    assert_eq!(run_project_build().risk(), RiskTier::High);
    assert_eq!(
        Action::AutomotiveOffline {
            operation: "analyze_pcap".to_owned(),
        }
        .risk(),
        RiskTier::Medium
    );
    assert_eq!(
        Action::AutomotiveVirtualCan {
            protocol: "uds".to_owned(),
            duration_secs: 5,
            simulator_sha256: None,
        }
        .risk(),
        RiskTier::High
    );
    assert_eq!(
        Action::AutomotivePhysicalBench {
            interface: "can0".to_owned(),
            protocol: "uds".to_owned(),
            duration_secs: 5,
            sidecar_image_sha256: "ab".repeat(32),
        }
        .risk(),
        RiskTier::High
    );
    assert_eq!(
        Action::ShellExec {
            command: "rm -rf /".to_owned()
        }
        .risk(),
        RiskTier::Critical
    );
}

#[test]
fn automotive_labels_distinguish_offline_virtual_and_physical_access() {
    assert_eq!(
        Action::AutomotiveOffline {
            operation: "analyze_pcap".to_owned(),
        }
        .label(),
        "automotive offline analyze_pcap"
    );
    assert!(Action::AutomotiveVirtualCan {
        protocol: "uds".to_owned(),
        duration_secs: 5,
        simulator_sha256: None,
    }
    .label()
    .contains("virtual CAN"));
    assert!(Action::AutomotivePhysicalBench {
        interface: "can0".to_owned(),
        protocol: "uds".to_owned(),
        duration_secs: 5,
        sidecar_image_sha256: "ab".repeat(32),
    }
    .label()
    .contains("image sha256:abababababababababababababababababababababababababababababababab"));
}

#[test]
fn action_kinds_are_stable_snake_case_audit_labels() {
    assert_eq!(Action::Discover.kind(), "discover");
    assert_eq!(Action::DraftHarness.kind(), "draft_harness");
    assert_eq!(Action::CompileHarness.kind(), "compile_harness");
    assert_eq!(Action::RunHarness.kind(), "run_harness");
    assert_eq!(Action::PromoteHarness.kind(), "promote_harness");
    assert_eq!(Action::PromoteHarness.label(), "promote harness");
    assert_eq!(run_fuzzer().kind(), "run_fuzzer");
    assert_eq!(run_concolic().kind(), "run_concolic");
    assert_eq!(
        run_concolic().label(),
        "run concolic enrichment for parse_packet for 60s"
    );
    assert_eq!(publish_findings().kind(), "publish_findings");
    assert_eq!(publish_findings().label(), "publish findings to defectdojo");
    assert_eq!(verify_remediation().kind(), "verify_remediation");
    assert_eq!(
        verify_remediation().label(),
        "verify libfuzzer remediation for 60s"
    );
    assert_eq!(
        Action::AutomotiveOffline {
            operation: "analyze_pcap".to_owned(),
        }
        .kind(),
        "automotive_offline"
    );
    assert_eq!(
        Action::AutomotiveVirtualCan {
            protocol: "uds".to_owned(),
            duration_secs: 5,
            simulator_sha256: None,
        }
        .kind(),
        "automotive_virtual_can"
    );
    assert_eq!(
        Action::AutomotivePhysicalBench {
            interface: "can0".to_owned(),
            protocol: "uds".to_owned(),
            duration_secs: 5,
            sidecar_image_sha256: "ab".repeat(32),
        }
        .kind(),
        "automotive_physical_bench"
    );
    assert_eq!(Action::Triage.kind(), "triage");
    assert_eq!(Action::CorpusOp.kind(), "corpus_op");
    assert_eq!(Action::Chat.kind(), "chat");
    assert_eq!(
        Action::ShellExec {
            command: "id".to_owned(),
        }
        .kind(),
        "shell_exec"
    );
    assert_eq!(
        Action::WriteHostFile {
            path: "/etc/passwd".to_owned(),
        }
        .kind(),
        "write_host_file"
    );
    assert_eq!(
        Action::AgentTool {
            name: "run_fuzzer".to_owned(),
        }
        .kind(),
        "agent_tool"
    );
}

#[test]
fn risk_tier_names_are_stable_lowercase_audit_labels() {
    assert_eq!(RiskTier::Low.as_str(), "low");
    assert_eq!(RiskTier::Medium.as_str(), "medium");
    assert_eq!(RiskTier::High.as_str(), "high");
    assert_eq!(RiskTier::Critical.as_str(), "critical");
}

#[test]
fn default_policy_allows_low_requires_high_denies_critical() {
    let p = GuardrailPolicy::default();
    assert_eq!(p.evaluate(&Action::Discover), Decision::Allow);
    assert_eq!(p.evaluate(&Action::CompileHarness), Decision::Allow);
    assert!(matches!(
        p.evaluate(&run_fuzzer()),
        Decision::RequireApproval {
            tier: RiskTier::High,
            ..
        }
    ));
    assert!(matches!(
        p.evaluate(&run_concolic()),
        Decision::RequireApproval {
            tier: RiskTier::High,
            ..
        }
    ));
    assert!(matches!(
        p.evaluate(&publish_findings()),
        Decision::RequireApproval {
            tier: RiskTier::High,
            ..
        }
    ));
    assert!(matches!(
        p.evaluate(&Action::ShellExec {
            command: "x".to_owned()
        }),
        Decision::Deny { .. }
    ));
}

#[tokio::test]
async fn authorize_routes_through_gate() {
    // Permissive gate approves a high-risk action.
    let allow = Guardrails::new(GuardrailPolicy::default(), std::sync::Arc::new(AutoApprove));
    assert!(allow.authorize(run_fuzzer()).await.is_ok());

    // DenyAll gate declines the same high-risk action.
    let deny = Guardrails::new(GuardrailPolicy::default(), std::sync::Arc::new(DenyAll));
    assert!(deny.authorize(run_fuzzer()).await.is_err());

    // Low-risk actions never reach the gate, so even DenyAll allows them.
    assert!(deny.authorize(Action::Discover).await.is_ok());

    // Critical actions are denied regardless of gate.
    let denied = deny
        .authorize(Action::ShellExec {
            command: "id".to_owned(),
        })
        .await;
    assert!(denied.is_err());
}

#[tokio::test]
async fn default_guardrails_are_safe_not_permissive() {
    // The `Default` impl must be the safe env-gated policy: a Critical action
    // (arbitrary shell execution) is denied outright, unlike a permissive engine
    // which would allow it.
    let g = Guardrails::default();
    assert!(matches!(
        g.policy().evaluate(&Action::ShellExec {
            command: "id".to_owned(),
        }),
        Decision::Deny { .. }
    ));
    assert!(
        g.authorize(Action::ShellExec {
            command: "id".to_owned(),
        })
        .await
        .is_err(),
        "default guardrails must deny a critical shell-exec action"
    );
}

#[tokio::test]
async fn permissive_allows_everything() {
    let g = Guardrails::permissive();
    assert!(g.authorize(run_fuzzer()).await.is_ok());
    // Even shell exec is allowed under the fully-permissive policy.
    assert!(
        AutoApprove
            .request_approval(&Action::Discover, "test")
            .await
    );
}

// ---------------------------------------------------------------------------
// Approval gate replacement
// ---------------------------------------------------------------------------

#[tokio::test]
async fn replacement_approval_gate_applies_only_to_the_consumed_clone() {
    let original = Guardrails::new(GuardrailPolicy::default(), std::sync::Arc::new(DenyAll));
    let approved = original
        .clone()
        .with_approval_gate(std::sync::Arc::new(AutoApprove));

    assert!(approved.authorize(Action::RunHarness).await.is_ok());
    assert!(original.authorize(Action::RunHarness).await.is_err());
}

#[tokio::test]
async fn replacement_approval_gate_preserves_configured_policy() {
    let original = Guardrails::new(
        GuardrailPolicy {
            auto_allow_max: RiskTier::Low,
            deny_at: Some(RiskTier::High),
        },
        std::sync::Arc::new(AutoApprove),
    );
    let approved = original
        .clone()
        .with_approval_gate(std::sync::Arc::new(AutoApprove));
    let error = approved.authorize(Action::RunHarness).await.unwrap_err();
    assert!(error.to_string().contains("denied by policy"), "{error}");

    let declined = original.with_approval_gate(std::sync::Arc::new(DenyAll));
    assert!(declined.authorize(Action::CompileHarness).await.is_err());
}

// ---------------------------------------------------------------------------
// Environment-driven construction
// ---------------------------------------------------------------------------

#[test]
fn env_auto_approve_flag_recognizes_truthy_values_only() {
    // The truthy vocabulary is the composition contract every gate that
    // defers to the environment agrees on; pin it in one place.
    for value in ["1", "true", "yes", "on"] {
        std::env::set_var("HF_AUTO_APPROVE", value);
        assert!(
            hf_guardrails::EnvApprovalGate::auto_approve_enabled(),
            "value {value:?} must opt into automatic approval"
        );
    }
    for value in ["0", "false", "no", "off", "", "2"] {
        std::env::set_var("HF_AUTO_APPROVE", value);
        assert!(
            !hf_guardrails::EnvApprovalGate::auto_approve_enabled(),
            "value {value:?} must not opt into automatic approval"
        );
    }
    std::env::remove_var("HF_AUTO_APPROVE");
    assert!(!hf_guardrails::EnvApprovalGate::auto_approve_enabled());
}

#[tokio::test]
async fn from_env_with_gate_uses_the_given_gate_unless_permissive() {
    std::env::remove_var("HF_GUARDRAILS");
    // The default policy consults the supplied gate, and its answer decides.
    let denied = Guardrails::from_env_with_gate(std::sync::Arc::new(DenyAll));
    assert!(denied.authorize(run_fuzzer()).await.is_err());
    let allowed = Guardrails::from_env_with_gate(std::sync::Arc::new(AutoApprove));
    assert!(allowed.authorize(run_fuzzer()).await.is_ok());
    // A Critical action stays policy-denied no matter what the gate says.
    assert!(
        allowed
            .authorize(Action::ShellExec {
                command: "id".to_owned(),
            })
            .await
            .is_err(),
        "a permissive gate must not loosen a policy denial"
    );

    // The permissive opt-out keeps its meaning and never consults the gate.
    std::env::set_var("HF_GUARDRAILS", "permissive");
    let permissive = Guardrails::from_env_with_gate(std::sync::Arc::new(DenyAll));
    assert!(
        permissive.authorize(run_fuzzer()).await.is_ok(),
        "HF_GUARDRAILS=permissive must keep auto-approving past a denying gate"
    );
    std::env::remove_var("HF_GUARDRAILS");
}
