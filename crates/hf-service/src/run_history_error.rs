//! Typed run-history failures shared by run-history consumers.
use hf_core::error::ClassifiedError;
use hf_storage::StorageError;

/// Run-history errors preserve the original failure classification.
#[derive(Debug, Clone, thiserror::Error)]
pub enum RunHistoryError {
    /// A failure with its original classification and message.
    #[error(transparent)]
    Classified(#[from] ClassifiedError),
}
impl From<StorageError> for RunHistoryError {
    fn from(error: StorageError) -> Self {
        Self::Classified(error.into())
    }
}
impl RunHistoryError {
    pub(crate) fn deleting(error: &StorageError) -> Self {
        Self::Classified(ClassifiedError::Internal(format!("delete run: {error}")))
    }
    pub(crate) fn clearing(error: &StorageError) -> Self {
        Self::Classified(ClassifiedError::Internal(format!("clear runs: {error}")))
    }
}

/// Why a run survived a clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum KeptRunReason {
    /// The run is pending or running, or still registered as active.
    Active,
    /// A harness's smoke run points at it as qualification evidence.
    QualificationEvidence,
}

/// One run a clear left in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct KeptRun {
    /// The run that was kept.
    pub run_id: uuid::Uuid,
    /// Why it was kept.
    pub reason: KeptRunReason,
}

/// What a clear of run history deleted and what it had to leave.
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize)]
pub struct RunClearOutcome {
    /// Runs deleted.
    pub cleared: usize,
    /// Runs left in place, with the reason for each.
    pub kept: Vec<KeptRun>,
}
