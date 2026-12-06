//! `check_run_harness` refuses before the work only a run would use.
#![cfg(feature = "test-support")]

use hf_core::engine::EngineKind;
use hf_service::test_support::desktop_approval::{
    in_isolated_test_process, DesktopApprovalFixture,
};

#[tokio::test(flavor = "multi_thread")]
async fn a_run_is_refused_when_the_harness_is_for_another_engine() {
    if in_isolated_test_process("a_run_is_refused_when_the_harness_is_for_another_engine") {
        return;
    }
    let fixture = DesktopApprovalFixture::new(false).await;
    let check = |engine| {
        fixture
            .service
            .check_run_harness(&fixture.project, &fixture.target, engine)
    };
    let missing = check(EngineKind::LibFuzzer).await.unwrap_err().to_string();
    assert!(missing.contains("no active harness source"), "{missing}");

    fixture
        .prepare_promoted_harness(EngineKind::LibFuzzer)
        .await;
    assert_eq!(
        check(EngineKind::LibFuzzer).await.unwrap(),
        hf_core::target::TargetLanguage::C
    );
    let other = check(EngineKind::Honggfuzz).await.unwrap_err().to_string();
    assert!(other.contains("built for libfuzzer"), "{other}");
}
