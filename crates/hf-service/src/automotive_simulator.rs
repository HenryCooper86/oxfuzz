//! The operator's CAN simulator for a virtual CAN operation.
//!
//! Each virtual operation gets its own private bus, so without a peer nothing
//! can answer on it: a monitor sees no frame, a scan finds no ECU, and a replay
//! step that expects a frame never gets one. Those operations therefore require
//! a simulator, and say so, rather than returning an answer about an empty bus.
//!
//! The program is untrusted. It is staged alone, run by
//! [`hf_core::runtime::RuntimeAdapter::run_command_with_bus_peer`] in the
//! pinned sidecar image, and its digest is part of what the operator approves.

use std::path::Path;

use hf_automotive::{ModeConfig, ReplayAction};
use hf_core::error::ClassifiedError;
use hf_core::runtime::{BusPeer, BusPeerReport, ImmutableImageReference, BUS_PEER_READY};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::automotive::AutomotiveCommand;

/// Operation subdirectory holding only the staged program.
const SIMULATOR_DIRECTORY: &str = "simulator";
/// Retained record of what ran and how it ended.
const SIMULATOR_EVIDENCE_FILE: &str = "simulator.json";
const SIMULATOR_MEM_MB: u64 = 256;
/// Output returned to the caller; the retained record keeps all of it.
const OUTPUT_TAIL_CHARS: usize = 4_000;

/// How an operation's simulator ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutomotiveSimulatorOutcome {
    /// Digest of the program that ran.
    pub program_sha256: String,
    /// Exit code when the program ended during the operation, which for a
    /// simulator is a failure or a crash; `None` when it ran to the end.
    pub exit_code: Option<i32>,
    /// End of the program's output.
    pub output_tail: String,
}

/// A simulator program read from the project and not yet staged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedSimulator {
    sha256: String,
    bytes: Vec<u8>,
    python: bool,
    interface: String,
}

/// Refuse a virtual operation that nothing could answer, and a simulator no
/// operation would use.
pub(crate) fn require_usable(
    command: &AutomotiveCommand,
    simulator: bool,
) -> Result<(), ClassifiedError> {
    let (mode, needs_peer) = match command {
        AutomotiveCommand::LiveMonitor { mode, .. } | AutomotiveCommand::ScanUds { mode, .. } => {
            (Some(mode), true)
        }
        AutomotiveCommand::ExecuteReplay { mode, plan } => (
            Some(mode),
            plan.steps
                .iter()
                .any(|step| step.action == ReplayAction::ExpectResponse),
        ),
        _ => (None, false),
    };
    let virtual_bus = matches!(mode, Some(ModeConfig::VirtualCan { .. }));
    if simulator && !virtual_bus {
        return Err(ClassifiedError::Validation(
            "a CAN simulator can be attached only to a virtual CAN operation".to_owned(),
        ));
    }
    if virtual_bus && needs_peer && !simulator {
        return Err(ClassifiedError::Validation(format!(
            "the virtual CAN bus is private to each operation and starts empty, so nothing \
             could answer; attach a simulator (a program in the project that prints \
             {BUS_PEER_READY} once it is listening)"
        )));
    }
    Ok(())
}

impl PreparedSimulator {
    /// Read `path`, which must be a regular file inside `project_root`.
    pub(crate) fn read(
        project_root: &Path,
        path: &Path,
        command: &AutomotiveCommand,
        maximum: u64,
    ) -> Result<Self, ClassifiedError> {
        let (AutomotiveCommand::LiveMonitor { mode, .. }
        | AutomotiveCommand::ScanUds { mode, .. }
        | AutomotiveCommand::ExecuteReplay { mode, .. }) = command
        else {
            return Err(ClassifiedError::Internal(
                "simulator prepared for an operation without a bus".to_owned(),
            ));
        };
        let ModeConfig::VirtualCan { interface } = mode else {
            return Err(ClassifiedError::Internal(
                "simulator prepared for a bus that is not virtual".to_owned(),
            ));
        };
        let invalid = |reason: String| ClassifiedError::Validation(reason);
        let named = project_root.join(path);
        let metadata = std::fs::symlink_metadata(&named)
            .map_err(|error| invalid(format!("inspect simulator {}: {error}", named.display())))?;
        if !metadata.file_type().is_file() || metadata.len() > maximum {
            return Err(invalid(format!(
                "a simulator must be a regular file no larger than {maximum} bytes"
            )));
        }
        // A symlinked parent could still lead outside the project.
        let resolved = std::fs::canonicalize(&named)
            .map_err(|error| invalid(format!("resolve simulator {}: {error}", named.display())))?;
        if !resolved.starts_with(project_root) {
            return Err(invalid(
                "a simulator must be a file inside the project".to_owned(),
            ));
        }
        let bytes = std::fs::read(&resolved)
            .map_err(|error| invalid(format!("read simulator {}: {error}", named.display())))?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > maximum {
            return Err(invalid(
                "the simulator changed while it was read".to_owned(),
            ));
        }
        Ok(Self {
            sha256: format!("{:x}", Sha256::digest(&bytes)),
            bytes,
            python: resolved
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("py")),
            interface: interface.clone(),
        })
    }

    /// Digest shown to the approver and recorded with the result.
    pub(crate) fn sha256(&self) -> &str {
        &self.sha256
    }

    fn file_name(&self) -> &'static str {
        if self.python {
            "simulator.py"
        } else {
            "simulator"
        }
    }

    /// Stage the program alone under `operation_dir` and describe how to run it.
    pub(crate) fn stage(
        &self,
        operation_dir: &Path,
        image: &ImmutableImageReference,
        container_workspace: &str,
    ) -> Result<BusPeer, ClassifiedError> {
        let directory = operation_dir.join(SIMULATOR_DIRECTORY);
        let program = directory.join(self.file_name());
        let failed = |action: &str, error: std::io::Error| {
            ClassifiedError::Internal(format!("{action} staged simulator: {error}"))
        };
        std::fs::create_dir(&directory).map_err(|error| failed("create", error))?;
        std::fs::write(&program, &self.bytes).map_err(|error| failed("write", error))?;
        make_world_executable(&directory).map_err(|error| failed("open", error))?;
        make_world_executable(&program).map_err(|error| failed("open", error))?;
        let target = format!("{container_workspace}/{}", self.file_name());
        let mut command = if self.python {
            // Isolated mode: the staged directory is not an import path.
            vec!["python3".to_owned(), "-I".to_owned(), "-u".to_owned()]
        } else {
            Vec::new()
        };
        command.extend([target, self.interface.clone()]);
        Ok(BusPeer {
            interface: self.interface.clone(),
            image: image.clone(),
            command,
            directory,
            max_mem_mb: SIMULATOR_MEM_MB,
        })
    }

    /// Record how the program ended beside the operation's other evidence.
    pub(crate) fn retain(
        &self,
        operation_dir: &Path,
        report: &BusPeerReport,
    ) -> Result<AutomotiveSimulatorOutcome, ClassifiedError> {
        let record = AutomotiveSimulatorOutcome {
            program_sha256: self.sha256.clone(),
            exit_code: report.exit_code,
            output_tail: report.output.clone(),
        };
        let encoded = serde_json::to_vec_pretty(&record).map_err(|error| {
            ClassifiedError::Internal(format!("serialize simulator evidence: {error}"))
        })?;
        std::fs::write(operation_dir.join(SIMULATOR_EVIDENCE_FILE), encoded).map_err(|error| {
            ClassifiedError::Internal(format!("retain simulator evidence: {error}"))
        })?;
        let kept = record
            .output_tail
            .char_indices()
            .rev()
            .nth(OUTPUT_TAIL_CHARS - 1)
            .map_or(0, |(index, _)| index);
        Ok(AutomotiveSimulatorOutcome {
            output_tail: record.output_tail[kept..].to_owned(),
            ..record
        })
    }
}

/// The simulator runs as an unprivileged user that owns nothing here, so the
/// staged copy must be readable and, for a native program, executable by all.
#[cfg(unix)]
fn make_world_executable(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
}

#[cfg(not(unix))]
fn make_world_executable(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hf_automotive::AutomotiveProtocol;
    use std::path::PathBuf;

    fn monitor() -> AutomotiveCommand {
        AutomotiveCommand::LiveMonitor {
            mode: ModeConfig::VirtualCan {
                interface: "vcan0".to_owned(),
            },
            protocol: AutomotiveProtocol::Can,
            window_secs: None,
        }
    }

    fn image() -> ImmutableImageReference {
        ImmutableImageReference::from_sha256_id(format!("sha256:{}", "ab".repeat(32))).unwrap()
    }

    fn project() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(temp.path()).unwrap();
        (temp, root)
    }

    #[test]
    fn a_monitor_without_a_simulator_is_refused_with_the_reason() {
        let error = require_usable(&monitor(), false).unwrap_err().to_string();
        assert!(error.contains("starts empty"), "{error}");
        assert!(error.contains("READY"), "{error}");
        assert!(require_usable(&monitor(), true).is_ok());
    }

    #[test]
    fn a_simulator_is_refused_where_no_virtual_bus_exists() {
        assert!(require_usable(&AutomotiveCommand::Capabilities, true).is_err());
        assert!(require_usable(&AutomotiveCommand::Capabilities, false).is_ok());
        let physical = AutomotiveCommand::LiveMonitor {
            mode: ModeConfig::PhysicalBench {
                interface: "can0".to_owned(),
                approval_id: "a".to_owned(),
            },
            protocol: AutomotiveProtocol::Can,
            window_secs: None,
        };
        assert!(require_usable(&physical, true).is_err());
    }

    #[test]
    fn python_programs_run_isolated_and_others_directly() {
        let (_temp, root) = project();
        for (name, command) in [
            (
                "ecu.py",
                vec!["python3", "-I", "-u", "/work/simulator.py", "vcan0"],
            ),
            ("ecu", vec!["/work/simulator", "vcan0"]),
        ] {
            std::fs::write(root.join(name), b"program").unwrap();
            let prepared =
                PreparedSimulator::read(&root, Path::new(name), &monitor(), 1024).unwrap();
            let operation = tempfile::tempdir().unwrap();
            let peer = prepared.stage(operation.path(), &image(), "/work").unwrap();
            assert_eq!(peer.command, command);
            assert_eq!(peer.interface, "vcan0");
            // Nothing else of the operation is in the directory it can see.
            let staged: Vec<_> = std::fs::read_dir(&peer.directory).unwrap().collect();
            assert_eq!(staged.len(), 1);
        }
    }

    #[cfg(unix)]
    #[test]
    fn the_staged_program_is_readable_by_the_unprivileged_user() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_temp, root) = project();
        std::fs::write(root.join("ecu"), b"program").unwrap();
        let operation = tempfile::tempdir().unwrap();
        let peer = PreparedSimulator::read(&root, Path::new("ecu"), &monitor(), 1024)
            .unwrap()
            .stage(operation.path(), &image(), "/work")
            .unwrap();
        for path in [peer.directory.clone(), peer.directory.join("simulator")] {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o755);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_program_outside_the_project_is_refused() {
        let (_temp, root) = project();
        let outside = tempfile::tempdir().unwrap();
        let program = outside.path().join("ecu.py");
        std::fs::write(&program, b"program").unwrap();
        std::os::unix::fs::symlink(outside.path(), root.join("linked")).unwrap();
        std::os::unix::fs::symlink(&program, root.join("link.py")).unwrap();
        for path in [
            program.as_path(),
            Path::new("linked/ecu.py"),
            Path::new("link.py"),
            Path::new("missing.py"),
        ] {
            let read = PreparedSimulator::read(&root, path, &monitor(), 1024);
            assert!(read.is_err(), "{}", path.display());
        }
    }

    #[test]
    fn an_oversized_program_is_refused() {
        let (_temp, root) = project();
        std::fs::write(root.join("ecu.py"), vec![b'a'; 2048]).unwrap();
        assert!(PreparedSimulator::read(&root, Path::new("ecu.py"), &monitor(), 1024).is_err());
    }

    #[test]
    fn the_record_keeps_all_output_and_the_outcome_its_end() {
        let (_temp, root) = project();
        std::fs::write(root.join("ecu.py"), b"program").unwrap();
        let prepared =
            PreparedSimulator::read(&root, Path::new("ecu.py"), &monitor(), 1024).unwrap();
        let operation = tempfile::tempdir().unwrap();
        let report = BusPeerReport {
            exit_code: Some(139),
            output: format!("{}end", "\u{e9}".repeat(OUTPUT_TAIL_CHARS)),
        };
        let outcome = prepared.retain(operation.path(), &report).unwrap();
        assert_eq!(outcome.exit_code, Some(139));
        assert_eq!(outcome.program_sha256, prepared.sha256());
        assert_eq!(outcome.output_tail.chars().count(), OUTPUT_TAIL_CHARS);
        assert!(outcome.output_tail.ends_with("end"));
        let retained: AutomotiveSimulatorOutcome = serde_json::from_slice(
            &std::fs::read(operation.path().join(SIMULATOR_EVIDENCE_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(retained.output_tail, report.output);
    }
}
