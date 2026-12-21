//! Durable crash ownership and referenced-record resolution.

use std::path::Path;

use hf_core::crash::Crash;
use hf_core::error::ClassifiedError;
use hf_core::target::TargetCandidate;
use hf_storage::RunRecord;
use uuid::Uuid;

use super::project_identity::{project_lookup_identity, stored_project_matches};
use super::ServiceContainer;

#[cfg(any(feature = "triage-disposition", feature = "patch-to-proof"))]
pub(crate) struct CrashOwner {
    pub crash: Crash,
    #[cfg(feature = "triage-disposition")]
    pub run: RunRecord,
    #[cfg(feature = "triage-disposition")]
    pub target: TargetCandidate,
}

impl ServiceContainer {
    async fn resolve_crash_owner_for_project(
        &self,
        project: &Path,
        crash_id: Uuid,
    ) -> Result<(Crash, RunRecord, TargetCandidate), ClassifiedError> {
        let store = self.store().ok_or_else(|| {
            ClassifiedError::Storage("finding review requires persistent storage".to_owned())
        })?;
        let crash = store
            .get_crash(crash_id)
            .await?
            .ok_or_else(|| ClassifiedError::Validation(format!("finding {crash_id} not found")))?;
        let run = store.get_run(crash.run_id).await?.ok_or_else(|| {
            ClassifiedError::Validation(format!(
                "finding {crash_id} names missing run {}",
                crash.run_id
            ))
        })?;
        let target = store
            .list_all_targets()
            .await?
            .into_iter()
            .find(|candidate| candidate.id == crash.target_id)
            .ok_or_else(|| {
                ClassifiedError::Validation(format!(
                    "finding {crash_id} names missing target {}",
                    crash.target_id
                ))
            })?;
        let requested = project_lookup_identity(project);
        if !stored_project_matches(Path::new(&run.project_root), &requested)
            || !stored_project_matches(&target.project_root, &requested)
        {
            return Err(ClassifiedError::Validation(format!(
                "finding {crash_id} belongs to project outside requested scope"
            )));
        }
        if !stored_project_matches(&target.project_root, Path::new(&run.project_root)) {
            return Err(ClassifiedError::Validation(format!(
                "finding {crash_id} has inconsistent run and target projects"
            )));
        }
        Ok((crash, run, target))
    }

    pub(crate) async fn ensure_crash_owned_by_project(
        &self,
        project: &Path,
        crash_id: Uuid,
    ) -> Result<(), ClassifiedError> {
        self.resolve_crash_owner_for_project(project, crash_id)
            .await
            .map(|_| ())
    }

    /// The command that exports this crash's reproduction bundle, for a
    /// tracker issue. `None` when the command cannot select it: `oxfuzz repro`
    /// reads only the target's latest run, and a kernel run has no bundle.
    ///
    /// # Errors
    /// Returns an error when the crash is unknown or owned by another project.
    pub(crate) async fn issue_repro_command(
        &self,
        project: &Path,
        crash_id: Uuid,
    ) -> Result<Option<String>, ClassifiedError> {
        let (crash, run, target) = self
            .resolve_crash_owner_for_project(project, crash_id)
            .await?;
        if run.engine == hf_core::engine::EngineKind::Syzkaller {
            return Ok(None);
        }
        let latest = self
            .latest_run_record_for_target_id(project, target.id)
            .await?;
        if latest.map(|latest| latest.id) != Some(run.id) {
            return Ok(None);
        }
        Ok(Some(crate::report::repro_command(
            "<project>",
            &target.symbol,
            run.engine,
            target.language,
            crash.id,
        )))
    }

    #[cfg(any(feature = "triage-disposition", feature = "patch-to-proof"))]
    pub(crate) async fn crash_owner_for_project(
        &self,
        project: &Path,
        crash_id: Uuid,
    ) -> Result<CrashOwner, ClassifiedError> {
        let resolved = self
            .resolve_crash_owner_for_project(project, crash_id)
            .await?;
        #[cfg(feature = "triage-disposition")]
        let (crash, run, target) = resolved;
        #[cfg(not(feature = "triage-disposition"))]
        let (crash, _, _) = resolved;
        Ok(CrashOwner {
            crash,
            #[cfg(feature = "triage-disposition")]
            run,
            #[cfg(feature = "triage-disposition")]
            target,
        })
    }
}
