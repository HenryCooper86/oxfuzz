//! One sandboxed command and one untrusted simulator on a private CAN bus.
//!
//! Three containers share one network namespace that Docker creates with
//! `--network=none`, so it holds loopback and the bus and reaches nothing else:
//!
//! - the bus holder creates the `vcan` interface; it alone keeps the namespace
//!   alive, has `NET_ADMIN`, and runs no operator-supplied code;
//! - the simulator runs as an unprivileged user with every capability dropped,
//!   and sees only the directory holding its own program, read-only;
//! - the command keeps the profile its caller chose.
//!
//! All three go through [`DockerRuntime`]'s owned-container path, so a timeout,
//! an error or a dropped future removes them.

use std::path::Path;
use std::time::Duration;

use hf_core::error::ClassifiedError;
use hf_core::runtime::{
    BusPeer, BusPeerReport, CommandResult, CommandTermination, ResourceLimits, SandboxCapability,
    SandboxNetworkMode, SandboxOptions, SandboxUser, BUS_PEER_READY,
};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::docker::DockerRuntime;

/// How long the bus and then the simulator may each take to report ready.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(20);
/// Extra lifetime of the bus and simulator over the command they serve.
const PEER_GRACE_SECS: u64 = 60;
/// Output kept in a [`BusPeerReport`].
const MAX_REPORT_BYTES: usize = 64 * 1024;
const HOLDER_MEM_MB: u64 = 64;
const HOLDER_PIDS: u32 = 16;
const SIMULATOR_PIDS: u32 = 64;
const SIMULATOR_FILE_BYTES: u64 = 16 * 1024 * 1024;
/// `nobody`: neither the image's user nor root.
const SIMULATOR_USER: SandboxUser = SandboxUser {
    uid: 65_534,
    gid: 65_534,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Startup {
    Pending,
    Ready,
    Ended,
}

/// Whether `name` is a bounded `vcan<N>` interface name.
fn is_virtual_interface(name: &str) -> bool {
    name.strip_prefix("vcan").is_some_and(|digits| {
        (1..=3).contains(&digits.len()) && digits.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Make a `docker run` argument list join the namespace of `container`.
///
/// Only an isolated profile may join: one that asked for a real network keeps
/// its own namespace and would not be on the bus.
fn join_namespace(args: &mut [String], container: &str) -> Result<(), ClassifiedError> {
    // Flags precede the image and command, so the first match is the flag.
    let network = args
        .iter_mut()
        .find(|argument| argument.starts_with("--network="))
        .filter(|argument| argument.as_str() == "--network=none")
        .ok_or_else(|| {
            ClassifiedError::Sandbox(
                "only a command without a network can join a private CAN bus".to_owned(),
            )
        })?;
    *network = format!("--network=container:{container}");
    Ok(())
}

fn holder_command(interface: &str, lifetime_secs: u64) -> Vec<String> {
    vec![
        "sh".to_owned(),
        "-c".to_owned(),
        // `interface` is checked by `is_virtual_interface` before this is built.
        format!(
            "ip link add dev {interface} type vcan && ip link set dev {interface} up \
             && echo {BUS_PEER_READY} && exec sleep {lifetime_secs}"
        ),
    ]
}

fn holder_options(peer: &BusPeer) -> SandboxOptions {
    SandboxOptions {
        image: Some(peer.image.reference().to_owned()),
        // Docker's added capabilities reach only the container's root.
        user: Some(SandboxUser { uid: 0, gid: 0 }),
        network_mode: SandboxNetworkMode::None,
        capabilities: vec![SandboxCapability::NetAdmin],
        workspace_read_only: true,
        max_pids: Some(HOLDER_PIDS),
        ..SandboxOptions::default()
    }
}

fn simulator_options(peer: &BusPeer, max_pids: u32) -> SandboxOptions {
    SandboxOptions {
        image: Some(peer.image.reference().to_owned()),
        user: Some(SIMULATOR_USER),
        network_mode: SandboxNetworkMode::None,
        workspace_read_only: true,
        max_pids: Some(SIMULATOR_PIDS.min(max_pids)),
        max_file_size_bytes: Some(SIMULATOR_FILE_BYTES),
        ..SandboxOptions::default()
    }
}

fn peer_limits(max_mem_mb: u64, lifetime_secs: u64) -> ResourceLimits {
    ResourceLimits {
        max_mem_mb,
        max_cpus: 1,
        max_duration_secs: lifetime_secs,
        env: std::collections::HashMap::new(),
        ptrace: false,
    }
}

/// Wait until a container reported ready or ended.
async fn wait_for_startup(mut state: watch::Receiver<Startup>) -> Result<bool, ClassifiedError> {
    let settled = tokio::time::timeout(
        STARTUP_TIMEOUT,
        state.wait_for(|current| *current != Startup::Pending),
    )
    .await;
    match settled {
        Ok(Ok(current)) => Ok(*current == Startup::Ready),
        Ok(Err(_)) => Ok(false),
        Err(_) => Err(ClassifiedError::Sandbox(format!(
            "no {BUS_PEER_READY} line within {} seconds",
            STARTUP_TIMEOUT.as_secs()
        ))),
    }
}

/// Keep the end of `text`, which is where a failure is, within the report size.
fn tail(text: &str) -> &str {
    let mut start = text.len().saturating_sub(MAX_REPORT_BYTES);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    &text[start..]
}

fn report(result: &CommandResult) -> BusPeerReport {
    BusPeerReport {
        exit_code: (result.termination == CommandTermination::Completed)
            .then_some(result.exit_code),
        output: tail(&format!("{}{}", result.stdout, result.stderr)).to_owned(),
    }
}

fn startup_error(what: &str, reason: &str, output: &str) -> ClassifiedError {
    let output = output.trim();
    ClassifiedError::Sandbox(if output.is_empty() {
        format!("{what}: {reason}")
    } else {
        format!("{what}: {reason}: {output}")
    })
}

impl DockerRuntime {
    /// See [`hf_core::runtime::RuntimeAdapter::run_command_with_bus_peer`].
    pub(crate) async fn run_on_private_bus(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
        opts: &SandboxOptions,
        peer: &BusPeer,
    ) -> Result<(CommandResult, BusPeerReport), ClassifiedError> {
        if !is_virtual_interface(&peer.interface) {
            return Err(ClassifiedError::Sandbox(format!(
                "'{}' is not a virtual CAN interface name",
                peer.interface
            )));
        }
        let cwd = self.confined_existing_path(cwd)?;
        let directory = self.confined_existing_path(&peer.directory)?;
        let lifetime = limits.max_duration_secs.saturating_add(PEER_GRACE_SECS);

        let holder_options = self.validate_sandbox_options(&holder_options(peer))?;
        let holder_limits = peer_limits(HOLDER_MEM_MB, lifetime);
        let (holder_args, holder_name) = self.prepare_stream_args(
            &holder_command(&peer.interface, lifetime),
            &directory,
            &holder_limits,
            &holder_options,
        )?;
        let simulator_options =
            self.validate_sandbox_options(&simulator_options(peer, self.max_pids()))?;
        let (mut simulator_args, simulator_name) = self.prepare_stream_args(
            &peer.command,
            &directory,
            &peer_limits(peer.max_mem_mb, lifetime),
            &simulator_options,
        )?;
        join_namespace(&mut simulator_args, &holder_name)?;
        let options = self.validate_sandbox_options(opts)?;
        let (mut args, name) = self.prepare_stream_args(cmd, &cwd, limits, &options)?;
        join_namespace(&mut args, &holder_name)?;

        let (holder_state, holder_started) = watch::channel(Startup::Pending);
        let (simulator_state, simulator_started) = watch::channel(Startup::Pending);
        let stop_holder = CancellationToken::new();
        let stop_simulator = CancellationToken::new();

        let holder = async {
            let result = Box::pin(self.stream_docker_run(
                &holder_args,
                &holder_name,
                Duration::from_secs(lifetime),
                &directory,
                &stop_holder,
                &|line| mark_ready(&holder_state, line),
                None,
            ))
            .await;
            holder_state.send_replace(Startup::Ended);
            result
        };
        let simulator = async {
            let started = wait_for_startup(holder_started).await;
            if !matches!(started, Ok(true)) {
                simulator_state.send_replace(Startup::Ended);
                return (started, None);
            }
            let result = Box::pin(self.stream_docker_run(
                &simulator_args,
                &simulator_name,
                Duration::from_secs(lifetime),
                &directory,
                &stop_simulator,
                &|line| mark_ready(&simulator_state, line),
                None,
            ))
            .await;
            simulator_state.send_replace(Startup::Ended);
            (started, Some(result))
        };
        let command = async {
            let started = wait_for_startup(simulator_started).await;
            let result = if matches!(started, Ok(true)) {
                Some(
                    Box::pin(self.stream_docker_run(
                        &args,
                        &name,
                        Duration::from_secs(limits.max_duration_secs),
                        &cwd,
                        &CancellationToken::new(),
                        &|_| {},
                        options.stdin.as_deref(),
                    ))
                    .await,
                )
            } else {
                None
            };
            // The namespace outlives everything that joined it.
            stop_simulator.cancel();
            (started, result)
        };
        let peers = async {
            let outcome = tokio::join!(simulator, command);
            stop_holder.cancel();
            outcome
        };
        let (holder, ((bus_started, simulator), (simulator_started, command))) =
            tokio::join!(holder, peers);

        let holder_output = match &holder {
            Ok(result) => format!("{}{}", result.stdout, result.stderr),
            Err(error) => error.to_string(),
        };
        let bus_failed =
            |reason: &str| startup_error("create the virtual CAN bus", reason, &holder_output);
        match bus_started {
            Ok(true) => {}
            Ok(false) => return Err(bus_failed("the bus container ended")),
            Err(error) => return Err(bus_failed(&error.to_string())),
        }
        let simulator = report(&simulator.ok_or_else(|| bus_failed("no simulator result"))??);
        let simulator_failed =
            |reason: &str| startup_error("start the CAN simulator", reason, &simulator.output);
        match simulator_started {
            Ok(true) => {}
            Ok(false) => {
                return Err(simulator_failed(
                    "it ended before printing READY, which it must do once it is listening",
                ))
            }
            Err(error) => return Err(simulator_failed(&error.to_string())),
        }
        let command = command.ok_or_else(|| simulator_failed("the command never started"))??;
        // A leaked bus container is a failed run, not a detail.
        holder?;
        Ok((command, simulator))
    }
}

fn mark_ready(state: &watch::Sender<Startup>, line: &str) {
    if line.trim() == BUS_PEER_READY {
        state.send_if_modified(|current| {
            let first = *current == Startup::Pending;
            if first {
                *current = Startup::Ready;
            }
            first
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hf_core::runtime::ImmutableImageReference;

    fn peer() -> BusPeer {
        BusPeer {
            interface: "vcan0".to_owned(),
            image: ImmutableImageReference::from_sha256_id(format!("sha256:{}", "ab".repeat(32)))
                .unwrap(),
            command: vec!["python3".to_owned(), "/work/ecu.py".to_owned()],
            directory: "/workspace/simulator".into(),
            max_mem_mb: 256,
        }
    }

    #[test]
    fn only_bounded_virtual_interface_names_reach_a_shell() {
        for name in ["vcan0", "vcan12", "vcan999"] {
            assert!(is_virtual_interface(name), "{name}");
        }
        for name in [
            "", "vcan", "can0", "vcan1234", "vcan0;id", "vcan0 x", "vcan-1",
        ] {
            assert!(!is_virtual_interface(name), "{name}");
        }
    }

    #[test]
    fn the_simulator_has_no_capability_and_no_privileged_user() {
        let options = simulator_options(&peer(), 512);
        assert!(options.capabilities.is_empty());
        assert_eq!(options.user, Some(SIMULATOR_USER));
        assert_eq!(options.network_mode, SandboxNetworkMode::None);
        assert!(options.workspace_read_only);
        assert!(options.extra_mounts.is_empty());
        assert!(options.devices.is_empty());
        assert!(!options.relax_hardening);
        assert_eq!(options.max_pids, Some(SIMULATOR_PIDS));
        // Never above what the sandbox allows any container.
        assert_eq!(simulator_options(&peer(), 8).max_pids, Some(8));
    }

    #[test]
    fn only_the_bus_holder_may_configure_the_network() {
        let options = holder_options(&peer());
        assert_eq!(options.capabilities, vec![SandboxCapability::NetAdmin]);
        assert_eq!(options.network_mode, SandboxNetworkMode::None);
        let command = holder_command("vcan0", 30);
        assert!(!command.iter().any(|part| part.contains("ecu.py")));
    }

    #[test]
    fn joining_replaces_the_flag_and_never_the_command() {
        let mut args = ["run", "--network=none", "image", "--network=none"]
            .map(str::to_owned)
            .to_vec();
        join_namespace(&mut args, "holder").unwrap();
        assert_eq!(
            args,
            [
                "run",
                "--network=container:holder",
                "image",
                "--network=none"
            ]
        );
    }

    #[test]
    fn a_profile_with_a_network_cannot_join() {
        for network in ["--network=host", "--network=bridge"] {
            let mut args = vec!["run".to_owned(), network.to_owned()];
            assert!(join_namespace(&mut args, "holder").is_err());
        }
    }

    #[test]
    fn ready_is_reported_once_and_not_after_the_end() {
        let (state, _receiver) = watch::channel(Startup::Pending);
        mark_ready(&state, "not READY yet");
        assert_eq!(*state.borrow(), Startup::Pending);
        mark_ready(&state, " READY \r");
        assert_eq!(*state.borrow(), Startup::Ready);
        state.send_replace(Startup::Ended);
        mark_ready(&state, "READY");
        assert_eq!(*state.borrow(), Startup::Ended);
    }

    #[test]
    fn a_report_keeps_the_end_of_long_output() {
        let long = format!("{}end", "\u{e9}".repeat(MAX_REPORT_BYTES));
        assert!(tail(&long).len() <= MAX_REPORT_BYTES);
        assert!(tail(&long).ends_with("end"));
    }
}
