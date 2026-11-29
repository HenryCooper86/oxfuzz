//! Explicit live checks of the private CAN bus an untrusted simulator shares
//! with one sandboxed command. They need a kernel with `vcan` and the sidecar
//! image, so they run only when asked for.

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;

use hf_core::error::ClassifiedError;
use hf_core::runtime::{
    BusPeer, BusPeerReport, CommandResult, ResourceLimits, RuntimeAdapter, SandboxCapability,
    SandboxOptions, SandboxUser,
};
use hf_runtime::config::RuntimeConfig;
use hf_runtime::docker::DockerRuntime;
use hf_runtime::owned_containers::OwnedContainerRegistry;

const SIDECAR: &str = "oxfuzz/scapy-automotive:2.7.0";

/// Answers every frame on 0x7e0 with one on 0x7e8.
const ECHO_ECU: &str = r#"
import socket, struct, sys
bus = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
bus.bind((sys.argv[1],))
print("READY", flush=True)
while True:
    frame = bus.recv(16)
    if struct.unpack("=I", frame[:4])[0] == 0x7e0:
        bus.send(struct.pack("=IB3x8s", 0x7e8, 8, b"\x02\x7e\x00"))
"#;

/// Reports what it can reach, then listens.
const PROBE: &str = r#"
import os, socket, subprocess, sys
bus = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
bus.bind((sys.argv[1],))
def attempt(name, action):
    try:
        print(name, "ALLOWED", action(), flush=True)
    except BaseException as error:
        print(name, "denied", type(error).__name__, flush=True)
attempt("uid", lambda: (_ for _ in ()).throw(PermissionError()) if os.getuid() else os.getuid())
attempt("network", lambda: socket.create_connection(("1.1.1.1", 53), 1))
attempt("link-down", lambda: subprocess.run(["ip", "link", "set", "dev", sys.argv[1], "down"], check=True, capture_output=True))
attempt("new-link", lambda: subprocess.run(["ip", "link", "add", "dev", "vcan9", "type", "vcan"], check=True, capture_output=True))
attempt("write-program", lambda: open("/work/planted", "w").write("x"))
attempt("sibling", lambda: open("/work/../sibling.txt").read())
print("interfaces", sorted(os.listdir("/sys/class/net")), flush=True)
print("files", sorted(os.listdir("/work")), flush=True)
print("READY", flush=True)
bus.recv(16)
import time; time.sleep(60)
"#;

const SEND_AND_RECEIVE: &str = r#"
import can
bus = can.Bus("vcan0", interface="socketcan")
bus.send(can.Message(arbitration_id=0x7e0, data=b"\x02\x3e\x00", is_extended_id=False))
reply = bus.recv(2)
print("reply", hex(reply.arbitration_id) if reply else None)
"#;

struct Fixture {
    root: tempfile::TempDir,
    runtime: DockerRuntime,
}

impl Fixture {
    fn new(program: &str) -> Self {
        assert!(hf_runtime::docker_daemon_ready());
        let root = tempfile::tempdir().unwrap();
        let simulator = root.path().join("simulator");
        std::fs::create_dir(&simulator).unwrap();
        std::fs::create_dir(root.path().join("operation")).unwrap();
        std::fs::write(simulator.join("ecu.py"), program).unwrap();
        std::fs::write(root.path().join("sibling.txt"), "private evidence").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open = std::fs::Permissions::from_mode(0o755);
            std::fs::set_permissions(&simulator, open.clone()).unwrap();
            std::fs::set_permissions(simulator.join("ecu.py"), open).unwrap();
        }
        let runtime = DockerRuntime::new(RuntimeConfig::default(), root.path());
        Self { root, runtime }
    }

    fn path(&self) -> &Path {
        self.root.path()
    }

    async fn run(&self, script: &str) -> Result<(CommandResult, BusPeerReport), ClassifiedError> {
        let image = self
            .runtime
            .resolve_image_reference(SIDECAR)
            .await
            .unwrap()
            .unwrap();
        let options = SandboxOptions {
            image: Some(image.reference().to_owned()),
            user: Some(SandboxUser { uid: 0, gid: 0 }),
            capabilities: vec![SandboxCapability::NetAdmin, SandboxCapability::NetRaw],
            workspace_read_only: true,
            ..SandboxOptions::default()
        };
        let peer = BusPeer {
            interface: "vcan0".to_owned(),
            image,
            command: ["python3", "-I", "-u", "/work/ecu.py", "vcan0"]
                .map(str::to_owned)
                .to_vec(),
            directory: self.path().join("simulator"),
            max_mem_mb: 128,
        };
        let command = ["python3", "-c", script].map(str::to_owned).to_vec();
        let result = self
            .runtime
            .run_command_with_bus_peer(
                &command,
                &self.path().join("operation"),
                &ResourceLimits {
                    max_mem_mb: 256,
                    max_cpus: 1,
                    max_duration_secs: 30,
                    env: HashMap::new(),
                    ptrace: false,
                },
                &options,
                &peer,
            )
            .await;
        self.assert_no_container_left();
        result
    }

    fn assert_no_container_left(&self) {
        let registry = OwnedContainerRegistry::new(self.path()).unwrap();
        assert!(registry.pending_names().unwrap().is_empty());
        let output = Command::new(hf_runtime::docker_bin())
            .args([
                "ps",
                "-aq",
                "--filter",
                &format!(
                    "label=org.oxfuzz.workspace-sha256={}",
                    registry.workspace_digest()
                ),
            ])
            .output()
            .unwrap();
        assert!(output.stdout.is_empty(), "a container outlived the run");
        let directory = self
            .path()
            .parent()
            .unwrap()
            .join(format!(".oxfuzz-runtime-{}", registry.workspace_digest()));
        // Best effort: an inventory that was never created needs no removal.
        let _ = std::fs::remove_dir(directory);
    }
}

#[tokio::test]
#[ignore = "requires Docker with vcan and the sidecar image"]
async fn live_a_command_and_a_simulator_exchange_frames() {
    let fixture = Fixture::new(ECHO_ECU);
    let (result, report) = fixture.run(SEND_AND_RECEIVE).await.unwrap();
    assert_eq!(result.exit_code, 0, "{}", result.stderr);
    assert!(result.stdout.contains("reply 0x7e8"), "{}", result.stdout);
    assert_eq!(report.exit_code, None, "the simulator was still running");
    assert!(report.output.contains("READY"));
}

#[tokio::test]
#[ignore = "requires Docker with vcan and the sidecar image"]
async fn live_the_simulator_reaches_only_the_bus_and_its_own_program() {
    let fixture = Fixture::new(PROBE);
    let (_, report) = fixture.run(SEND_AND_RECEIVE).await.unwrap();
    assert!(!report.output.contains("ALLOWED"), "{}", report.output);
    for denied in [
        "uid",
        "network",
        "link-down",
        "new-link",
        "write-program",
        "sibling",
    ] {
        assert!(
            report.output.contains(&format!("{denied} denied")),
            "{denied}: {}",
            report.output
        );
    }
    assert!(report.output.contains("'lo', 'vcan0'"), "{}", report.output);
    assert!(
        report.output.contains("files ['ecu.py']"),
        "{}",
        report.output
    );
}

#[tokio::test]
#[ignore = "requires Docker with vcan and the sidecar image"]
async fn live_a_simulator_that_ends_early_fails_with_its_own_output() {
    let fixture = Fixture::new("raise SystemExit('no such ECU')");
    let error = fixture.run(SEND_AND_RECEIVE).await.unwrap_err().to_string();
    assert!(error.contains("start the CAN simulator"), "{error}");
    assert!(error.contains("no such ECU"), "{error}");
}

#[tokio::test]
#[ignore = "requires Docker with vcan and the sidecar image"]
async fn live_a_simulator_that_never_reports_ready_is_stopped() {
    let fixture = Fixture::new("import time; time.sleep(300)");
    let error = fixture.run(SEND_AND_RECEIVE).await.unwrap_err().to_string();
    assert!(error.contains("no READY line"), "{error}");
}

#[tokio::test]
#[ignore = "requires Docker with vcan and the sidecar image"]
async fn live_a_simulator_that_crashes_mid_run_reports_its_exit_code() {
    let fixture = Fixture::new(
        "import socket, sys\n\
         bus = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)\n\
         bus.bind((sys.argv[1],))\n\
         print('READY', flush=True)\n\
         bus.recv(16)\n\
         sys.exit(7)\n",
    );
    let (_, report) = fixture.run(SEND_AND_RECEIVE).await.unwrap();
    assert_eq!(report.exit_code, Some(7));
}
