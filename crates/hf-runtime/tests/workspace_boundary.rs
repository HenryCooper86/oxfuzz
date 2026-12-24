//! Filesystem-boundary tests for the Docker runtime.
//!
//! These never start Docker. They exercise host reads/writes and prove a
//! caller cannot escape the root that a `DockerRuntime` was approved to mount.

use std::sync::Arc;

use hf_core::{
    error::ClassifiedError,
    runtime::{RuntimeAdapter, SandboxMount, SandboxOptions},
};
use hf_runtime::config::RuntimeConfig;
use hf_runtime::docker::DockerRuntime;

#[tokio::test]
async fn host_io_rejects_paths_outside_the_approved_workspace() {
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let outside = temp.path().join("outside.txt");
    std::fs::write(&outside, "secret").expect("outside fixture");
    let runtime: Arc<dyn RuntimeAdapter> =
        Arc::new(DockerRuntime::new(RuntimeConfig::default(), &workspace));

    assert!(
        runtime.read_file(&outside).await.is_err(),
        "the runtime read a host file outside its approved workspace"
    );
    let escaped_write = temp.path().join("escaped.txt");
    assert!(
        runtime.write_file(&escaped_write, "bad").await.is_err(),
        "the runtime wrote a host file outside its approved workspace"
    );
    assert!(!escaped_write.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn host_io_rejects_symlink_escape_from_the_workspace() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&workspace).expect("workspace");
    std::fs::create_dir_all(&outside).expect("outside");
    symlink(&outside, workspace.join("escape")).expect("symlink fixture");
    let runtime: Arc<dyn RuntimeAdapter> =
        Arc::new(DockerRuntime::new(RuntimeConfig::default(), &workspace));

    let escaped_write = workspace.join("escape").join("owned.txt");
    assert!(runtime.write_file(&escaped_write, "bad").await.is_err());
    assert!(!outside.join("owned.txt").exists());

    let dangling_target = outside.join("created-through-link.txt");
    let dangling_link = workspace.join("dangling-file");
    symlink(&dangling_target, &dangling_link).expect("dangling symlink fixture");
    assert!(runtime.write_file(&dangling_link, "bad").await.is_err());
    assert!(!dangling_target.exists());
}

/// The approved root holds the workspaces of every target. A build in one of
/// them can leave a link that stays inside the root, so "resolves inside the
/// root" does not make a write safe: followed, the next harness source or
/// manifest landed on another target's files.
#[cfg(unix)]
#[tokio::test]
async fn host_writes_do_not_follow_a_link_that_stays_inside_the_workspace() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    let (mine, theirs) = (workspace.join("mine"), workspace.join("theirs"));
    std::fs::create_dir_all(&mine).expect("mine");
    std::fs::create_dir_all(&theirs).expect("theirs");
    std::fs::write(theirs.join("harness.c"), "kept").expect("their file");
    let runtime: Arc<dyn RuntimeAdapter> =
        Arc::new(DockerRuntime::new(RuntimeConfig::default(), &workspace));

    // A link at the file's own name is replaced by the file.
    symlink(theirs.join("harness.c"), mine.join("harness.c")).expect("file link");
    runtime
        .write_file(&mine.join("harness.c"), "mine")
        .await
        .expect("the file replaces the link");
    assert_eq!(
        std::fs::read_to_string(theirs.join("harness.c")).unwrap(),
        "kept"
    );
    assert!(std::fs::symlink_metadata(mine.join("harness.c"))
        .unwrap()
        .is_file());
    assert_eq!(
        std::fs::read_to_string(mine.join("harness.c")).unwrap(),
        "mine"
    );

    // A link in place of a directory on the way is refused.
    symlink(&theirs, mine.join("fuzz")).expect("directory link");
    assert!(runtime
        .write_file(&mine.join("fuzz").join("Cargo.toml"), "bad")
        .await
        .is_err());
    assert!(!theirs.join("Cargo.toml").exists());

    // Directories that do not exist yet are still made.
    runtime
        .write_file(&mine.join("new").join("deep").join("file.rs"), "made")
        .await
        .expect("missing directories are created");
    assert_eq!(
        std::fs::read_to_string(mine.join("new/deep/file.rs")).unwrap(),
        "made"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&mine)
        .unwrap()
        .flatten()
        .map(|entry| entry.file_name())
        .filter(|name| name.to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[cfg(unix)]
#[test]
fn sandbox_mounts_reject_symlink_escape_from_the_workspace() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    symlink(&outside, workspace.join("corpus")).unwrap();
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);
    let options = SandboxOptions {
        extra_mounts: vec![SandboxMount::writable(
            workspace.join("corpus"),
            "/work/corpus",
        )],
        ..SandboxOptions::default()
    };

    assert!(runtime.validate_sandbox_options(&options).is_err());
}

#[cfg(unix)]
#[test]
fn sandbox_mounts_reject_symlinks_resolving_to_mount_delimiters() {
    use std::os::unix::fs::symlink;

    // A benign-looking mount source (`link`, no comma) that canonicalizes to a
    // directory whose name embeds a comma. Because the RESOLVED path is emitted
    // verbatim into the comma-delimited `--mount type=bind,source=...` value,
    // failing to re-check it after symlink resolution would let the source
    // inject arbitrary mount options (e.g. `bind-propagation=rshared`).
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);
    for (index, name) in ["x,bind-propagation=rshared", "x\n", "x\r"]
        .into_iter()
        .enumerate()
    {
        let malicious = workspace.join(name);
        std::fs::create_dir_all(&malicious).unwrap();
        let link = workspace.join(format!("link-{index}"));
        symlink(&malicious, &link).unwrap();
        for source in [malicious, link] {
            let options = SandboxOptions {
                extra_mounts: vec![SandboxMount::writable(source, "/work/corpus")],
                ..SandboxOptions::default()
            };
            let result = runtime.validate_sandbox_options(&options);
            assert!(
                result.is_err(),
                "a mount resolving to {name:?} must be rejected, got {result:?}"
            );
        }
    }
}

#[test]
fn sandbox_mounts_are_canonicalized_inside_the_workspace() {
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    let output = workspace.join("output");
    std::fs::create_dir_all(&output).unwrap();
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);
    let options = SandboxOptions {
        extra_mounts: vec![SandboxMount::writable(output.clone(), "/work/output")],
        ..SandboxOptions::default()
    };

    let validated = runtime.validate_sandbox_options(&options).unwrap();
    assert_eq!(
        validated.extra_mounts[0].host_path,
        output.canonicalize().unwrap()
    );
}

#[test]
fn sandbox_mount_targets_use_container_not_host_path_rules() {
    // The target names a path inside the Linux container, so it must validate
    // on every host: Windows path semantics would reject /work/... outright,
    // and `..` must stay rejected everywhere.
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    let source = workspace.join("source");
    std::fs::create_dir_all(&source).unwrap();
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);

    for target in [
        "/work/output",
        "/work/source",
        "/work//nested/",
        "/work/./x",
    ] {
        let options = SandboxOptions {
            extra_mounts: vec![SandboxMount::writable(source.clone(), target)],
            ..SandboxOptions::default()
        };
        assert!(
            runtime.validate_sandbox_options(&options).is_ok(),
            "container target {target} must validate on any host"
        );
    }

    for target in [
        "/work/../etc",
        "work/output",
        "/work,out",
        "/work\n",
        "/work\r",
    ] {
        let options = SandboxOptions {
            extra_mounts: vec![SandboxMount::writable(source.clone(), target)],
            ..SandboxOptions::default()
        };
        assert!(
            runtime.validate_sandbox_options(&options).is_err(),
            "container target {target} must be rejected"
        );
    }
}

#[test]
fn sandbox_rejects_oversized_stdin_before_launch() {
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);
    let options = SandboxOptions {
        stdin: Some(vec![b'x'; 4 * 1024 * 1024 + 1]),
        ..SandboxOptions::default()
    };

    assert!(runtime.validate_sandbox_options(&options).is_err());
}

#[test]
fn sandbox_rejects_an_unsafe_image_override_before_launch() {
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).unwrap();
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);
    let options = SandboxOptions {
        image: Some("sidecar:2.7.0\n--privileged".to_owned()),
        ..SandboxOptions::default()
    };

    assert!(runtime.validate_sandbox_options(&options).is_err());
}

#[test]
fn physical_host_network_profile_requires_a_direct_immutable_image_id() {
    use hf_core::runtime::{SandboxCapability, SandboxNetworkMode};

    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);
    let physical_options = |image: &str| SandboxOptions {
        image: Some(image.to_owned()),
        network_mode: SandboxNetworkMode::Host,
        capabilities: vec![SandboxCapability::NetRaw],
        ..SandboxOptions::default()
    };

    for mutable_image in [
        "oxfuzz/scapy-automotive:2.7.0",
        "oxfuzz/scapy-automotive@sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert!(
            runtime
                .validate_sandbox_options(&physical_options(mutable_image))
                .is_err(),
            "dangerous physical profile accepted non-local image identity {mutable_image}"
        );
    }

    let immutable_image = format!("sha256:{}", "a".repeat(64));
    assert!(
        runtime
            .validate_sandbox_options(&physical_options(&immutable_image))
            .is_ok(),
        "resolved local image identity must remain executable"
    );
}

#[test]
fn specialized_profile_rejects_pid_limit_outside_configured_ceiling() {
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let runtime = DockerRuntime::new(
        RuntimeConfig {
            max_pids: 512,
            ..RuntimeConfig::default()
        },
        &workspace,
    );

    for max_pids in [0, 513] {
        let options = SandboxOptions {
            max_pids: Some(max_pids),
            ..SandboxOptions::default()
        };

        assert!(matches!(
            runtime.validate_sandbox_options(&options),
            Err(ClassifiedError::Sandbox(message))
                if message == "sandbox PID limit must be between 1 and 512"
        ));
    }
}

#[test]
fn sandbox_passes_through_no_host_device_but_kvm() {
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);

    for device in [
        "/dev/sda",
        "/dev/mem",
        "/dev/null",
        "/dev/kvm:/dev/kvm:rwm",
        "/dev/kvm:/dev/sda",
        "/dev/../dev/kvm",
        "/dev/kvm/",
        "",
    ] {
        let options = SandboxOptions {
            devices: vec![device.to_owned()],
            ..SandboxOptions::default()
        };

        assert!(
            matches!(
                runtime.validate_sandbox_options(&options),
                Err(ClassifiedError::Sandbox(message)) if message.contains("device")
            ),
            "the runtime accepted host device {device:?}"
        );
    }
}

#[test]
fn sandbox_passes_kvm_only_when_the_host_has_the_device_node() {
    let temp = tempfile::tempdir().expect("temp root");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let runtime = DockerRuntime::new(RuntimeConfig::default(), &workspace);
    let options = SandboxOptions {
        devices: vec![hf_runtime::KVM_DEVICE.to_owned()],
        ..SandboxOptions::default()
    };

    let result = runtime.validate_sandbox_options(&options);

    if hf_runtime::host_kvm_available() {
        assert_eq!(result.unwrap().devices, [hf_runtime::KVM_DEVICE]);
    } else {
        assert!(
            matches!(&result, Err(ClassifiedError::Sandbox(message)) if message.contains("/dev/kvm")),
            "{result:?}"
        );
    }
}
