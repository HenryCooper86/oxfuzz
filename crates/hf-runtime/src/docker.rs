//! Docker runtime: builds and runs commands inside a Docker container.
//!
//! The `DockerRuntime` adapter implements `RuntimeAdapter` by creating a
//! container from the configured image, mounting a host workspace directory,
//! exec'ing the command, and capturing stdout/stderr.
//!
//! `build_exec_args` is a pure function that constructs the `docker run`
//! argument list from a `RuntimeConfig`; it is unit-tested without a daemon.

use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use crate::config::RuntimeConfig;
use crate::owned_containers::{
    ActiveContainer, ContainerControl, Creation, OwnedContainerRegistry,
};

/// Maximum bytes retained independently for stdout and stderr.
const MAX_CAPTURED_OUTPUT_BYTES: usize = 1024 * 1024;
/// Maximum bytes retained for one streamed line before discarding until `\n`.
const MAX_STREAM_LINE_BYTES: usize = 64 * 1024;
const OUTPUT_TRUNCATION_MARKER: &str = "\n[output truncated]\n";
const LINE_TRUNCATION_MARKER: &str = " [line truncated]";
const PIPE_CHUNK_BYTES: usize = 8 * 1024;
const MAX_STDIN_BYTES: usize = 4 * 1024 * 1024;
const CONTAINER_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(10);

const WORKSPACE_LABEL: &str = "org.oxfuzz.workspace-sha256";

struct DockerContainerControl;

#[async_trait::async_trait]
impl ContainerControl for DockerContainerControl {
    async fn inspect_workspace_label(
        &self,
        name: &str,
    ) -> Result<Option<String>, hf_core::error::ClassifiedError> {
        let mut command = crate::process_env::scrubbed_tokio_command(crate::docker_bin());
        command
            .args([
                "ps",
                "-a",
                "--filter",
                &format!("name=^/{name}$"),
                "--format",
                "{{.Names}}",
            ])
            .kill_on_drop(true);
        let output = command.output().await.map_err(|error| {
            hf_core::error::ClassifiedError::Sandbox(format!("list owned container: {error}"))
        })?;
        if !output.status.success() {
            return Err(hf_core::error::ClassifiedError::Sandbox(format!(
                "list owned container {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        if !String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|found| found == name)
        {
            return Ok(None);
        }
        let mut command = crate::process_env::scrubbed_tokio_command(crate::docker_bin());
        command
            .args([
                "inspect",
                "--format",
                "{{index .Config.Labels \"org.oxfuzz.workspace-sha256\"}}",
                name,
            ])
            .kill_on_drop(true);
        let output = command.output().await.map_err(|error| {
            hf_core::error::ClassifiedError::Sandbox(format!("inspect owned container: {error}"))
        })?;
        if !output.status.success() {
            return Err(hf_core::error::ClassifiedError::Sandbox(format!(
                "inspect owned container {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(Some(
            String::from_utf8_lossy(&output.stdout).trim().to_owned(),
        ))
    }

    async fn remove(&self, name: &str) -> Result<(), hf_core::error::ClassifiedError> {
        let mut command = crate::process_env::scrubbed_tokio_command(crate::docker_bin());
        command.args(["rm", "-f", name]).kill_on_drop(true);
        let output = tokio::time::timeout(CONTAINER_TEARDOWN_TIMEOUT, command.output())
            .await
            .map_err(|_| {
                hf_core::error::ClassifiedError::Sandbox(format!(
                    "owned container {name} removal timed out"
                ))
            })?
            .map_err(|error| {
                hf_core::error::ClassifiedError::Sandbox(format!(
                    "remove owned container {name}: {error}"
                ))
            })?;
        if !output.status.success() {
            return Err(hf_core::error::ClassifiedError::Sandbox(format!(
                "remove owned container {name}: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(())
    }
}

fn valid_pinned_image_reference(image: &str) -> bool {
    if image.is_empty()
        || image.len() > 256
        // The reference is emitted verbatim into the `docker run` argv; a
        // leading `-` would be parsed as a docker CLI flag instead of an
        // image, voiding the pinned-image guarantee.
        || image.starts_with('-')
        || !image.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b':' | b'.' | b'-' | b'_' | b'@')
        })
    {
        return false;
    }
    if let Some((name, digest)) = image.rsplit_once("@sha256:") {
        return !name.is_empty()
            && digest.len() == 64
            && digest.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    image.rsplit_once(':').is_some_and(|(name, tag)| {
        !name.is_empty() && !tag.is_empty() && tag != "latest" && !tag.contains('/')
    })
}

fn valid_local_image_id(image: &str) -> bool {
    image.strip_prefix("sha256:").is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

/// How a `docker run` client ended, for the ownership cleanup that follows.
#[derive(Clone, Copy)]
enum Teardown {
    /// The runtime stopped the client; a create may still be in flight.
    Forced,
    /// The client exited by itself, saying this about its create request.
    Exited(Creation),
}

/// Daemon answers that refuse `docker run` before any create can succeed: the
/// image is absent and, for a named image, cannot be pulled either.
const REFUSED_BEFORE_CREATE: [&str; 2] = ["No such image: ", "pull access denied for "];

/// Docker's CLI exits 125 when `docker run` fails before the container starts
/// and ends with its error as `docker: Error response from daemon: ...`. The
/// client sends its requests one at a time, so after it exits by itself with
/// one of [`REFUSED_BEFORE_CREATE`] as its final error, no create of its own
/// can still complete. Other answers are not trusted: a socket proxy that gives
/// up writes the same prefix while the daemon may still create the container.
/// Any other ending says nothing and keeps the ownership record.
fn daemon_refused_create(exit_code: i32, stderr: &str) -> bool {
    exit_code == 125
        && stderr
            .lines()
            .rfind(|line| line.starts_with("docker: "))
            .and_then(|line| line.strip_prefix("docker: Error response from daemon: "))
            .is_some_and(|answer| {
                REFUSED_BEFORE_CREATE
                    .iter()
                    .any(|refusal| answer.starts_with(refusal))
            })
}

/// Keep ownership locked through both explicit teardown and dropped-future
/// cleanup. The fallback uses the same verified protocol, never name-only rm.
struct ContainerCleanupGuard {
    owned: Option<(OwnedContainerRegistry, ActiveContainer)>,
    child: Option<tokio::process::Child>,
    fallback: bool,
}

impl ContainerCleanupGuard {
    fn new(registry: OwnedContainerRegistry, active: ActiveContainer) -> Self {
        Self {
            owned: Some((registry, active)),
            child: None,
            fallback: true,
        }
    }

    fn finish_unlaunched(&mut self) -> Result<(), ClassifiedError> {
        let (_, active) = self.owned.as_ref().expect("active ownership");
        let result = OwnedContainerRegistry::finish_unlaunched(active);
        self.fallback = false;
        if result.is_ok() {
            self.owned = None;
        }
        result
    }

    async fn finish(&mut self, teardown: Teardown) -> Result<(), ClassifiedError> {
        let (registry, active) = self.owned.as_mut().expect("active ownership");
        let result = match teardown {
            Teardown::Forced => {
                registry
                    .finish_stopped(active, &DockerContainerControl)
                    .await
            }
            Teardown::Exited(creation) => {
                registry
                    .finish_completed(active, &DockerContainerControl, creation)
                    .await
            }
        };
        // A completed explicit attempt must not be retried in Drop: in
        // particular, ownership refusal and genuine Docker errors stay final.
        // If this await is itself dropped, fallback remains armed.
        self.fallback = false;
        if result.is_ok() {
            self.owned = None;
        }
        result
    }
}

impl Drop for ContainerCleanupGuard {
    fn drop(&mut self) {
        if !self.fallback {
            return;
        }
        let Some((registry, mut active)) = self.owned.take() else {
            return;
        };
        let mut child = self.child.take();
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Some(child) = child.as_mut() {
                    if !matches!(
                        tokio::time::timeout(CONTAINER_TEARDOWN_TIMEOUT, child.kill()).await,
                        Ok(Ok(()))
                    ) {
                        return;
                    }
                }
                // Drop cannot return cleanup errors; durable ownership remains
                // for the next verified reconciliation if this attempt fails.
                let _ = registry
                    .finish_stopped(&mut active, &DockerContainerControl)
                    .await;
            });
        }
        // Without a live async runtime, kill_on_drop still stops the client;
        // the durable record remains for the next verified reconciliation.
    }
}

/// A byte buffer that retains a fixed prefix and records discarded output.
struct BoundedOutput {
    head: Vec<u8>,
    tail: Vec<u8>,
    limit: usize,
    received: usize,
    truncated: bool,
}

impl BoundedOutput {
    fn new(limit: usize) -> Self {
        Self {
            head: Vec::with_capacity(limit.min(PIPE_CHUNK_BYTES)),
            tail: Vec::with_capacity(limit.min(PIPE_CHUNK_BYTES)),
            limit,
            received: 0,
            truncated: false,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.received = self.received.saturating_add(bytes.len());
        let data_limit = self.limit.saturating_sub(OUTPUT_TRUNCATION_MARKER.len());
        let head_limit = data_limit / 2;
        let tail_limit = data_limit.saturating_sub(head_limit);
        let head_keep = head_limit.saturating_sub(self.head.len()).min(bytes.len());
        self.head.extend_from_slice(&bytes[..head_keep]);
        let remaining = &bytes[head_keep..];

        if !remaining.is_empty() && tail_limit > 0 {
            if remaining.len() >= tail_limit {
                self.tail.clear();
                self.tail
                    .extend_from_slice(&remaining[remaining.len() - tail_limit..]);
            } else {
                let overflow = self
                    .tail
                    .len()
                    .saturating_add(remaining.len())
                    .saturating_sub(tail_limit);
                if overflow > 0 {
                    self.tail.drain(..overflow.min(self.tail.len()));
                }
                self.tail.extend_from_slice(remaining);
            }
        }
        self.truncated = self.received > data_limit;
    }

    fn finish(self) -> String {
        let mut bytes = self.head;
        if self.truncated {
            bytes.extend_from_slice(OUTPUT_TRUNCATION_MARKER.as_bytes());
        }
        bytes.extend_from_slice(&self.tail);
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Bounded output capture plus chunk-to-line framing for live callbacks.
struct StreamOutput {
    captured: BoundedOutput,
    pending_line: Vec<u8>,
    max_line_bytes: usize,
    line_truncated: bool,
}

impl StreamOutput {
    fn new(capture_limit: usize, max_line_bytes: usize) -> Self {
        Self {
            captured: BoundedOutput::new(capture_limit),
            pending_line: Vec::with_capacity(max_line_bytes.min(PIPE_CHUNK_BYTES)),
            max_line_bytes,
            line_truncated: false,
        }
    }

    fn push(&mut self, bytes: &[u8], on_line: &mut dyn FnMut(&str)) {
        self.captured.push(bytes);
        let mut remaining = bytes;
        while let Some(newline) = remaining.iter().position(|byte| *byte == b'\n') {
            self.push_line_part(&remaining[..newline]);
            self.emit_line(on_line);
            remaining = &remaining[newline + 1..];
        }
        self.push_line_part(remaining);
    }

    fn push_line_part(&mut self, bytes: &[u8]) {
        let available = self.max_line_bytes.saturating_sub(self.pending_line.len());
        let keep = available.min(bytes.len());
        self.pending_line.extend_from_slice(&bytes[..keep]);
        self.line_truncated |= keep < bytes.len();
    }

    fn emit_line(&mut self, on_line: &mut dyn FnMut(&str)) {
        if self.pending_line.last() == Some(&b'\r') {
            self.pending_line.pop();
        }
        let mut line = String::from_utf8_lossy(&self.pending_line).into_owned();
        if self.line_truncated {
            line.push_str(LINE_TRUNCATION_MARKER);
        }
        on_line(&line);
        self.pending_line.clear();
        self.line_truncated = false;
    }

    fn finish(mut self, on_line: &mut dyn FnMut(&str)) -> String {
        if !self.pending_line.is_empty() || self.line_truncated {
            self.emit_line(on_line);
        }
        self.captured.finish()
    }
}

/// Whether a mount target inside the container is well formed.
///
/// The target always names a path in the Linux container, never on the host,
/// so it is checked with POSIX rules rather than `std::path`: on Windows a
/// host-semantics `is_absolute()` rejects every legitimate target like
/// `/work/output`, which would make the sandbox unusable there. Repeated and
/// trailing separators and `.` segments are accepted (Docker collapses them,
/// as `Path::components` does on unix); `..` is rejected so a target cannot
/// escape upward.
fn is_valid_container_target(target: &str) -> bool {
    target.starts_with('/')
        && !mount_path_has_delimiter(target)
        && target.split('/').all(|segment| segment != "..")
}

fn mount_path_has_delimiter(path: &str) -> bool {
    path.contains([',', '\0', '\r', '\n'])
}

fn mount_csv_field(key: &str, value: &str) -> String {
    let field = format!("{key}={value}");
    if field.contains('"') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field
    }
}

fn bind_mount_argument(source: &Path, target: &str, read_only: bool) -> String {
    format!(
        "type=bind,{},{}{}",
        mount_csv_field("source", &source.to_string_lossy()),
        mount_csv_field("target", target),
        if read_only { ",readonly" } else { "" }
    )
}

/// Build the `docker run` argument list for a command.
///
/// This is a pure function with no side effects, making it testable without
/// a Docker daemon. Memory, CPU, duration, ptrace, and environment all come
/// from the per-call [`ResourceLimits`] so a caller can tighten the sandbox for
/// an individual run; `cfg` supplies the image, workspace, pids cap, and any
/// config-wide default environment.
#[must_use]
pub fn build_exec_args(
    cfg: &RuntimeConfig,
    limits: &hf_core::runtime::ResourceLimits,
    command: &[String],
) -> Vec<String> {
    build_exec_args_with(
        cfg,
        limits,
        command,
        &hf_core::runtime::SandboxOptions::default(),
    )
}

/// Build the `docker run` argument list, applying
/// [`SandboxOptions`](hf_core::runtime::SandboxOptions).
///
/// With its default this is identical to the hardened
/// harness/fuzz profile. Options relax or extend it for specialized runs
/// (syzkaller): extra bind mounts, a target platform, an optional device, and a
/// custom working directory. The syzkaller service profile keeps network and
/// capability hardening enabled.
#[must_use]
pub fn build_exec_args_with(
    cfg: &RuntimeConfig,
    limits: &hf_core::runtime::ResourceLimits,
    command: &[String],
    opts: &hf_core::runtime::SandboxOptions,
) -> Vec<String> {
    build_exec_args_for_workspace(
        cfg,
        limits,
        command,
        opts,
        Path::new("/tmp/oxfuzz_workspace"),
    )
}

fn build_exec_args_for_workspace(
    cfg: &RuntimeConfig,
    limits: &hf_core::runtime::ResourceLimits,
    command: &[String],
    opts: &hf_core::runtime::SandboxOptions,
    host_workspace: &Path,
) -> Vec<String> {
    let mut args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        format!("--memory={}m", limits.max_mem_mb),
        // Pin swap to the memory ceiling so Docker does not default `--memory-swap`
        // to 2x memory (which would silently grant a malicious harness extra
        // swap-backed memory beyond the intended cap).
        format!("--memory-swap={}m", limits.max_mem_mb),
        format!("--cpus={}", limits.max_cpus),
    ];

    if let Some(user) = opts.user {
        args.push(format!("--user={}:{}", user.uid, user.gid));
    }

    if opts.stdin.is_some() {
        args.push("-i".to_owned());
    }

    if let Some(bytes) = opts.max_file_size_bytes {
        args.push(format!("--ulimit=fsize={bytes}:{bytes}"));
    }
    if let Some(megabytes) = opts.shm_size_mb {
        args.push(format!("--shm-size={megabytes}m"));
    }

    // Target platform for the image (e.g. an arm64 host running a linux/amd64
    // syzkaller image under emulation).
    if let Some(platform) = &opts.platform {
        args.push("--platform".to_owned());
        args.push(platform.clone());
    }

    // Timeout: pass as a label for tooling. The actual kill is done by
    // tokio::time::timeout / the streaming deadline in `DockerRuntime`.
    args.push(format!(
        "--label=hf_timeout_secs={}",
        limits.max_duration_secs
    ));

    // Effective container environment: config-wide defaults overlaid with this
    // call's overrides. These must be `--env` flags so they reach the container;
    // setting them on the host docker CLI process (`Command::env`) would not.
    // BTreeMap keeps the flag order deterministic for tests/reproducibility.
    let mut env: std::collections::BTreeMap<&str, &str> = std::collections::BTreeMap::new();
    for (k, v) in &cfg.default_env {
        env.insert(k.as_str(), v.as_str());
    }
    for (k, v) in &limits.env {
        env.insert(k.as_str(), v.as_str());
    }
    for (k, v) in env {
        args.push(format!("--env={k}={v}"));
    }

    args.push("--mount".to_owned());
    args.push(bind_mount_argument(
        host_workspace,
        &cfg.container_workspace,
        opts.workspace_read_only,
    ));

    // Additional structured bind mounts. Runtime execution canonicalizes every
    // source under the approved workspace before this argument list is used.
    for mount in &opts.extra_mounts {
        args.push("--mount".to_owned());
        args.push(bind_mount_argument(
            &mount.host_path,
            &mount.container_path,
            mount.read_only,
        ));
    }

    // Host device passthrough (e.g. `/dev/kvm` for hardware-accelerated qemu).
    for device in &opts.devices {
        args.push(format!("--device={device}"));
    }

    // Working directory inside the container.
    args.push("-w".to_owned());
    args.push(
        opts.workdir
            .clone()
            .unwrap_or_else(|| cfg.container_workspace.clone()),
    );

    // Network access is explicit. qemu user networking for syzkaller operates
    // inside the default `none` boundary and does not require a Docker network.
    match opts.network_mode {
        hf_core::runtime::SandboxNetworkMode::None => {
            args.push("--network=none".to_owned());
        }
        hf_core::runtime::SandboxNetworkMode::Bridge => {
            args.push("--network=bridge".to_owned());
        }
        hf_core::runtime::SandboxNetworkMode::Host => {
            args.push("--network=host".to_owned());
        }
    }

    // Hardening: drop all Linux capabilities by default (re-added per-run only
    // when needed), forbid privilege escalation, and cap process count to blunt
    // fork bombs from a malicious harness. The container is also network-
    // isolated, resource-limited, and ephemeral. No option removes this
    // baseline; a profile that needs a capability names it in `capabilities`.
    args.push("--cap-drop=ALL".to_owned());
    args.push("--security-opt".to_owned());
    args.push("no-new-privileges".to_owned());
    let capabilities = opts
        .capabilities
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    for capability in capabilities {
        args.push(format!("--cap-add={}", capability.as_docker_name()));
    }
    args.push(format!(
        "--pids-limit={}",
        opts.max_pids.unwrap_or(cfg.max_pids)
    ));

    // CASR's crash analysis needs SYS_PTRACE, and before it runs an input it
    // calls personality(ADDR_NO_RANDOMIZE), which Docker's default seccomp
    // profile refuses: it admits only a few personality values, and this is
    // not one. Under the default profile casr-libfuzzer logs "Cannot set
    // personality" for every input and writes no report (measured 2026-12-21,
    // Docker 29.8.2, fuzz-sandbox 0.2.4), so the profile is unconfined.
    // Granted per call (triage only); the baseline cap-drop=ALL still means
    // only SYS_PTRACE is added back. The narrower grant would be a profile
    // that is Docker's default plus that one personality value.
    if limits.ptrace {
        args.push("--cap-add=SYS_PTRACE".to_owned());
        args.push("--security-opt".to_owned());
        args.push("seccomp=unconfined".to_owned());
    }

    // Image.
    args.push(opts.image.clone().unwrap_or_else(|| cfg.image.clone()));

    // The command itself.
    args.extend_from_slice(command);
    args
}

impl DockerRuntime {
    /// The configured per-container process ceiling.
    pub(crate) const fn max_pids(&self) -> u32 {
        self.cfg.max_pids
    }
}

/// A Docker-based sandbox runtime.
///
/// Shells out to the `docker` CLI (see [`crate::docker_bin`]) to run each
/// command inside a `--rm` container created from `RuntimeConfig::image`.
pub struct DockerRuntime {
    cfg: RuntimeConfig,
    host_workspace: PathBuf,
}

impl DockerRuntime {
    /// Create a new `DockerRuntime`.
    ///
    /// `host_workspace` is the host directory mounted into the container at
    /// `cfg.container_workspace`.
    #[must_use]
    pub fn new(cfg: RuntimeConfig, host_workspace: &Path) -> Self {
        let host_workspace = if host_workspace.is_absolute() {
            host_workspace.to_path_buf()
        } else {
            std::env::current_dir().map_or_else(
                |_| host_workspace.to_path_buf(),
                |current| current.join(host_workspace),
            )
        };
        Self {
            cfg,
            host_workspace,
        }
    }

    /// Resolve the configured workspace root through the host filesystem.
    fn canonical_workspace_root(&self) -> Result<PathBuf, ClassifiedError> {
        std::fs::canonicalize(&self.host_workspace).map_err(|e| {
            ClassifiedError::Sandbox(format!(
                "approved workspace {} is unavailable: {e}",
                self.host_workspace.display()
            ))
        })
    }

    /// Convert a caller path to an absolute path without resolving symlinks.
    fn absolute_path(path: &Path) -> Result<PathBuf, ClassifiedError> {
        if path.components().any(|part| part == Component::ParentDir) {
            return Err(ClassifiedError::Sandbox(format!(
                "workspace path contains parent traversal: {}",
                path.display()
            )));
        }
        if path.is_absolute() {
            return Ok(path.to_path_buf());
        }
        std::env::current_dir()
            .map(|current| current.join(path))
            .map_err(|e| ClassifiedError::Sandbox(format!("resolve current directory: {e}")))
    }

    /// Prove that an existing host path resolves inside the approved workspace.
    pub(crate) fn confined_existing_path(&self, path: &Path) -> Result<PathBuf, ClassifiedError> {
        let absolute = Self::absolute_path(path)?;
        let root = self.canonical_workspace_root()?;
        let resolved = std::fs::canonicalize(&absolute).map_err(|e| {
            ClassifiedError::Sandbox(format!(
                "workspace path {} is unavailable: {e}",
                absolute.display()
            ))
        })?;
        if resolved == root || resolved.starts_with(&root) {
            Ok(resolved)
        } else {
            Err(ClassifiedError::Sandbox(format!(
                "workspace path {} resolves outside approved root {}",
                absolute.display(),
                root.display()
            )))
        }
    }

    /// Prove that a possibly-missing write path is inside the approved root.
    ///
    /// The nearest existing ancestor is canonicalized so a symlinked directory
    /// cannot redirect a later `create_dir_all` or file write outside the root.
    fn confined_write_path(&self, path: &Path) -> Result<PathBuf, ClassifiedError> {
        let absolute = Self::absolute_path(path)?;
        let root = self.canonical_workspace_root()?;
        let mut ancestor = absolute.as_path();
        loop {
            match std::fs::symlink_metadata(ancestor) {
                Ok(_) => break,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ancestor = ancestor.parent().ok_or_else(|| {
                        ClassifiedError::Sandbox(format!(
                            "workspace path has no existing ancestor: {}",
                            absolute.display()
                        ))
                    })?;
                }
                Err(error) => {
                    return Err(ClassifiedError::Sandbox(format!(
                        "inspect workspace ancestor {}: {error}",
                        ancestor.display()
                    )));
                }
            }
        }
        let resolved_ancestor = std::fs::canonicalize(ancestor).map_err(|e| {
            ClassifiedError::Sandbox(format!(
                "workspace ancestor {} is unavailable: {e}",
                ancestor.display()
            ))
        })?;
        if resolved_ancestor == root || resolved_ancestor.starts_with(&root) {
            Ok(absolute)
        } else {
            Err(ClassifiedError::Sandbox(format!(
                "workspace path {} resolves outside approved root {}",
                absolute.display(),
                root.display()
            )))
        }
    }

    /// The directory a confined write path's file goes in, made where it is
    /// missing, reached without following a link below the approved root.
    ///
    /// The root holds the workspace of every target, and a sandbox command
    /// can leave a link in the one it had writable. A link that stays inside
    /// the root passes [`Self::confined_write_path`], and followed it sent
    /// the next harness source or manifest onto another target's files. So
    /// every directory between the root and the file must be a directory.
    ///
    /// The result is spelled from the canonical root, so links above the
    /// root (a temporary directory behind one, say) do not count.
    fn linkless_parent(&self, absolute: &Path) -> Result<PathBuf, ClassifiedError> {
        let root = self.canonical_workspace_root()?;
        let refused = |what: &str| {
            ClassifiedError::Sandbox(format!(
                "workspace path {} {what} below approved root {}",
                absolute.display(),
                root.display()
            ))
        };
        // The outermost ancestor that is the root: what follows it is the
        // path below the root as the caller spelled it.
        let mut ancestors: Vec<&Path> = absolute.ancestors().collect();
        ancestors.reverse();
        let below = ancestors
            .into_iter()
            .find(|ancestor| std::fs::canonicalize(ancestor).is_ok_and(|resolved| resolved == root))
            .and_then(|ancestor| absolute.strip_prefix(ancestor).ok())
            .ok_or_else(|| refused("is reached only through a link"))?;
        let mut directory = root.clone();
        let Some(parents) = below.parent() else {
            return Err(refused("names no file"));
        };
        for part in parents.components() {
            let Component::Normal(name) = part else {
                return Err(refused("is not a plain path"));
            };
            directory.push(name);
            match std::fs::symlink_metadata(&directory) {
                Ok(metadata) if metadata.file_type().is_dir() => {}
                Ok(_) => return Err(refused("crosses a link or a file")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    match std::fs::create_dir(&directory) {
                        Ok(()) => {}
                        // Another write made it since the look above. It is
                        // accepted only as what this would have made: a
                        // directory, not a link to one.
                        Err(e)
                            if e.kind() == std::io::ErrorKind::AlreadyExists
                                && std::fs::symlink_metadata(&directory)
                                    .is_ok_and(|metadata| metadata.file_type().is_dir()) => {}
                        Err(e) => return Err(ClassifiedError::Sandbox(format!("mkdir: {e}"))),
                    }
                }
                Err(error) => {
                    return Err(ClassifiedError::Sandbox(format!(
                        "inspect workspace directory {}: {error}",
                        directory.display()
                    )));
                }
            }
        }
        Ok(directory)
    }

    /// Canonicalize and validate every extra bind mount before Docker sees it.
    ///
    /// # Errors
    /// Returns a sandbox error when a source escapes the approved workspace,
    /// is not a regular file/directory, or the container target is unsafe, or
    /// when a device other than the host's own `/dev/kvm` node is requested.
    pub fn validate_sandbox_options(
        &self,
        opts: &hf_core::runtime::SandboxOptions,
    ) -> Result<hf_core::runtime::SandboxOptions, ClassifiedError> {
        if let Some(max_pids) = opts.max_pids {
            if max_pids == 0 || max_pids > self.cfg.max_pids {
                return Err(ClassifiedError::Sandbox(format!(
                    "sandbox PID limit must be between 1 and {}",
                    self.cfg.max_pids
                )));
            }
        }
        if opts
            .image
            .as_deref()
            .is_some_and(|image| !valid_pinned_image_reference(image))
        {
            return Err(ClassifiedError::Sandbox(
                "sandbox image override must be a pinned, safe image reference".to_owned(),
            ));
        }
        if opts.network_mode == hf_core::runtime::SandboxNetworkMode::Host
            && opts
                .capabilities
                .contains(&hf_core::runtime::SandboxCapability::NetRaw)
            && !opts.image.as_deref().is_some_and(valid_local_image_id)
        {
            return Err(ClassifiedError::Sandbox(
                "host-network raw-socket execution requires a direct immutable image id".to_owned(),
            ));
        }
        // A passed device is host access the container keeps for its whole
        // life, so the runtime admits exactly one, KVM, and only when this
        // host has the node. The value goes to `--device` unchanged, which is
        // why a mapping or permission suffix is not accepted either.
        for device in &opts.devices {
            if device != crate::config::KVM_DEVICE {
                return Err(ClassifiedError::Sandbox(format!(
                    "sandbox device '{device}' is not permitted; only {} may be passed",
                    crate::config::KVM_DEVICE
                )));
            }
            if !crate::config::host_kvm_available() {
                return Err(ClassifiedError::Sandbox(format!(
                    "sandbox device {device} is not a character device on this host"
                )));
            }
        }
        if opts
            .stdin
            .as_ref()
            .is_some_and(|stdin| stdin.len() > MAX_STDIN_BYTES)
        {
            return Err(ClassifiedError::Sandbox(format!(
                "sandbox stdin exceeds the {MAX_STDIN_BYTES}-byte limit"
            )));
        }
        let mut validated = opts.clone();
        for mount in &mut validated.extra_mounts {
            if !is_valid_container_target(&mount.container_path) {
                return Err(ClassifiedError::Sandbox(format!(
                    "invalid container mount target: {}",
                    mount.container_path
                )));
            }
            if mount_path_has_delimiter(&mount.host_path.to_string_lossy()) {
                return Err(ClassifiedError::Sandbox(format!(
                    "host mount path contains an unsupported delimiter: {}",
                    mount.host_path.display()
                )));
            }
            let resolved = self.confined_existing_path(&mount.host_path)?;
            let metadata = std::fs::metadata(&resolved).map_err(|e| {
                ClassifiedError::Sandbox(format!(
                    "inspect mount source {}: {e}",
                    resolved.display()
                ))
            })?;
            if !(metadata.is_file() || metadata.is_dir())
                || (!mount.read_only && !metadata.is_dir())
            {
                return Err(ClassifiedError::Sandbox(format!(
                    "mount source must be a regular {}: {}",
                    if mount.read_only {
                        "file or directory"
                    } else {
                        "directory"
                    },
                    resolved.display()
                )));
            }
            // Re-check the RESOLVED path: `confined_existing_path` follows
            // symlinks, so a benign-looking source may canonicalize to a path
            // whose name embeds a delimiter. Docker reads one CSV record;
            // a newline can discard later options, including `readonly`.
            let resolved_str = resolved.to_string_lossy();
            if mount_path_has_delimiter(&resolved_str) {
                return Err(ClassifiedError::Sandbox(format!(
                    "resolved host mount path contains an unsupported delimiter: {}",
                    resolved.display()
                )));
            }
            mount.host_path = resolved;
        }
        Ok(validated)
    }

    /// Build the final `docker run` args for a streaming run: mount the
    /// real `cwd` and give the container a unique name
    /// (so a deadline/cancel can remove it reliably). Returns the args and name.
    pub(crate) fn prepare_stream_args(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
    ) -> Result<(Vec<String>, String), ClassifiedError> {
        // Structured mounts use commas, leaving Windows drive colons intact.
        // Validate the resolved source so symlinks cannot introduce options.
        let source = cwd.to_string_lossy();
        if mount_path_has_delimiter(&source) {
            return Err(ClassifiedError::Sandbox(format!(
                "workspace path contains an unsupported mount delimiter: {}",
                cwd.display()
            )));
        }
        if !is_valid_container_target(&self.cfg.container_workspace) {
            return Err(ClassifiedError::Sandbox(format!(
                "invalid workspace mount target: {}",
                self.cfg.container_workspace
            )));
        }
        let mut args = build_exec_args_for_workspace(&self.cfg, limits, cmd, opts, cwd);
        // `args[0]` is "run"; the name must precede the image/command.
        let container_name = format!("hf-run-{}", uuid::Uuid::new_v4());
        args.insert(1, format!("--name={container_name}"));
        Ok((args, container_name))
    }

    /// Spawn `docker run` with `args` and stream stdout/stderr line-by-line to
    /// `on_line`, honoring the wall-clock `timeout` and `cancel`. On either a
    /// deadline or a cancel, stop/reap the client and then force-remove only
    /// the label-verified owned container, including one still being created.
    /// Shared by the plain and options-bearing streaming entry points.
    pub(crate) async fn stream_docker_run(
        &self,
        args: &[String],
        container_name: &str,
        timeout: Duration,
        cwd: &Path,
        cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
        stdin: Option<&[u8]>,
    ) -> Result<CommandResult, ClassifiedError> {
        use std::process::Stdio;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        enum Stop {
            Completed,
            TimedOut,
            Cancelled,
            Failed(String),
        }

        let registry = OwnedContainerRegistry::new(&self.host_workspace)?;
        registry.reconcile(&DockerContainerControl).await?;
        let active = registry.register(container_name)?;
        let mut owned_args = args.to_vec();
        owned_args.insert(
            2,
            format!("--label={WORKSPACE_LABEL}={}", registry.workspace_digest()),
        );
        owned_args.insert(2, format!("--cidfile={}", active.cid_path().display()));
        let mut cleanup = ContainerCleanupGuard::new(registry, active);
        let mut docker = crate::process_env::scrubbed_tokio_command(crate::docker_bin());
        docker
            .args(&owned_args)
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        cleanup.child = Some(match docker.spawn() {
            Ok(child) => child,
            Err(error) => {
                // The spawn failure is the root cause: log a failed ownership
                // cleanup instead of masking it with the bookkeeping error.
                if let Err(cleanup_error) = cleanup.finish_unlaunched() {
                    tracing::warn!(
                        error = %cleanup_error,
                        "removing the fresh container ownership record after a \
                        failed docker spawn also failed; the record is dropped \
                        and reconciled on the next run"
                    );
                }
                return Err(ClassifiedError::Sandbox(format!("docker spawn: {error}")));
            }
        });
        let child = cleanup.child.as_mut().expect("spawned docker client");
        let child_stdin = if stdin.is_some() {
            Some(
                child
                    .stdin
                    .take()
                    .ok_or_else(|| ClassifiedError::Sandbox("no stdin pipe".to_owned()))?,
            )
        } else {
            None
        };
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| ClassifiedError::Sandbox("no stdout pipe".to_owned()))?;
        let mut stderr = child
            .stderr
            .take()
            .ok_or_else(|| ClassifiedError::Sandbox("no stderr pipe".to_owned()))?;

        let mut out_chunk = [0_u8; PIPE_CHUNK_BYTES];
        let mut err_chunk = [0_u8; PIPE_CHUNK_BYTES];
        let mut stdout_buf = StreamOutput::new(MAX_CAPTURED_OUTPUT_BYTES, MAX_STREAM_LINE_BYTES);
        let mut stderr_buf = StreamOutput::new(MAX_CAPTURED_OUTPUT_BYTES, MAX_STREAM_LINE_BYTES);
        let mut out_done = false;
        let mut err_done = false;
        let mut stdin_done = false;
        let stdin_payload = stdin.map(<[u8]>::to_vec);
        let stdin_writer = async move {
            if let (Some(mut child_stdin), Some(input)) = (child_stdin, stdin_payload) {
                child_stdin.write_all(&input).await?;
                child_stdin.shutdown().await?;
            }
            Ok::<(), std::io::Error>(())
        };
        tokio::pin!(stdin_writer);

        let deadline = tokio::time::sleep(timeout);
        tokio::pin!(deadline);

        // Read both pipes line-by-line as the command runs. libFuzzer writes its
        // progress to stderr (unbuffered in C), so this surfaces live activity.
        let stop = loop {
            if out_done && err_done && stdin_done {
                break Stop::Completed;
            }
            tokio::select! {
                () = cancel.cancelled() => break Stop::Cancelled,
                () = &mut deadline => break Stop::TimedOut,
                written = &mut stdin_writer, if !stdin_done => match written {
                    Ok(()) => stdin_done = true,
                    // EPIPE means the container exited (crash, bad image)
                    // before consuming stdin. That is not a pipe failure: the
                    // container's exit closes stdout/stderr, so the real error
                    // output (e.g. "pull access denied") and the exit code
                    // surface through the normal Completed path. Failing here
                    // would discard the captured output that explains why.
                    Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {
                        stdin_done = true;
                    }
                    Err(error) => break Stop::Failed(format!("write docker stdin: {error}")),
                },
                read = stdout.read(&mut out_chunk), if !out_done => match read {
                    Ok(0) => out_done = true,
                    Ok(read) => stdout_buf.push(&out_chunk[..read], &mut |line| on_line(line)),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => break Stop::Failed(format!("read docker stdout: {error}")),
                },
                read = stderr.read(&mut err_chunk), if !err_done => match read {
                    Ok(0) => err_done = true,
                    Ok(read) => stderr_buf.push(&err_chunk[..read], &mut |line| on_line(line)),
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => break Stop::Failed(format!("read docker stderr: {error}")),
                },
            }
        };

        let outcome = match stop {
            Stop::Completed => {
                let status = tokio::time::timeout(CONTAINER_TEARDOWN_TIMEOUT, child.wait())
                    .await
                    .map_err(|_| {
                        ClassifiedError::Sandbox(format!(
                            "docker client did not exit after output closed for {container_name}"
                        ))
                    })?
                    .map_err(|e| ClassifiedError::Sandbox(format!("wait for docker: {e}")))?;
                Ok((
                    // §2.17: a signal-killed docker client has no exit code;
                    // the -1 sentinel is deliberately shared with the
                    // TimedOut/Cancelled arms because termination is reported
                    // through CommandTermination::Completed only when a code
                    // exists, and callers treat -1 as "no usable exit code".
                    status.code().unwrap_or(-1),
                    hf_core::runtime::CommandTermination::Completed,
                ))
            }
            stopped => {
                // Reap the request producer before inspecting/removing. Killing
                // a CREATED container is invalid, and an absent name can still
                // belong to an in-flight daemon-side create request.
                tokio::time::timeout(CONTAINER_TEARDOWN_TIMEOUT, child.kill())
                    .await
                    .map_err(|_| {
                        ClassifiedError::Sandbox(format!(
                            "docker client did not stop for container {container_name}"
                        ))
                    })?
                    .map_err(|e| ClassifiedError::Sandbox(format!("stop docker client: {e}")))?;
                match stopped {
                    Stop::TimedOut => Ok((-1, hf_core::runtime::CommandTermination::TimedOut)),
                    Stop::Cancelled => Ok((-1, hf_core::runtime::CommandTermination::Cancelled)),
                    Stop::Failed(error) => Err(ClassifiedError::Sandbox(error)),
                    Stop::Completed => unreachable!("completed client handled above"),
                }
            }
        };
        let mut forward = |line: &str| on_line(line);
        let stdout = stdout_buf.finish(&mut forward);
        let stderr = stderr_buf.finish(&mut forward);
        let teardown = match &outcome {
            Ok((exit_code, hf_core::runtime::CommandTermination::Completed)) => {
                Teardown::Exited(if daemon_refused_create(*exit_code, &stderr) {
                    Creation::Refused
                } else {
                    Creation::Unknown
                })
            }
            _ => Teardown::Forced,
        };

        if let Err(error) = cleanup.finish(teardown).await {
            let prior = outcome.as_ref().err();
            return Err(ClassifiedError::Sandbox(match (prior, stderr.is_empty()) {
                (Some(prior), false) => format!("{error}; {prior}; docker stderr: {stderr}"),
                (Some(prior), true) => format!("{error}; {prior}"),
                (None, false) => format!("{error}; docker stderr: {stderr}"),
                (None, true) => error.to_string(),
            }));
        }
        let (exit_code, termination) = outcome?;
        Ok(CommandResult {
            exit_code,
            stdout,
            stderr,
            workspace: cwd.to_path_buf(),
            termination,
        })
    }
}

use async_trait::async_trait;
use hf_core::error::ClassifiedError;
use hf_core::runtime::{CommandResult, ImmutableImageReference, ResourceLimits, RuntimeAdapter};

#[async_trait]
impl RuntimeAdapter for DockerRuntime {
    async fn image_present(&self, image: &str) -> bool {
        // The presence probe is a blocking, bounded `docker image inspect`; run
        // it off the async runtime so it never stalls a worker thread.
        let image = image.to_owned();
        tokio::task::spawn_blocking(move || crate::config::image_present(&image))
            .await
            // §2.17: a JoinError here means the probe task panicked (or the
            // runtime shut down); reporting the image as absent is the safe
            // direction — callers refuse to launch against a missing image.
            .unwrap_or(false)
    }

    async fn resolve_image_reference(
        &self,
        image: &str,
    ) -> Result<Option<ImmutableImageReference>, ClassifiedError> {
        let image = image.to_owned();
        let display = image.clone();
        tokio::task::spawn_blocking(move || crate::config::image_id(&image))
            .await
            .map_err(|error| {
                ClassifiedError::Sandbox(format!("resolve sandbox image identity: {error}"))
            })?
            .ok_or_else(|| {
                ClassifiedError::Sandbox(format!(
                    "sandbox image {display} is unavailable or has no immutable image ID"
                ))
            })
            .and_then(ImmutableImageReference::from_sha256_id)
            .map(Some)
    }

    async fn run_command(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_opts(
            cmd,
            cwd,
            limits,
            &hf_core::runtime::SandboxOptions::default(),
        )
        .await
    }

    async fn run_command_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
    ) -> Result<CommandResult, ClassifiedError> {
        let cancel = tokio_util::sync::CancellationToken::new();
        self.run_command_streaming_opts(cmd, cwd, limits, opts, &cancel, &|_| {})
            .await
    }

    async fn run_command_with_bus_peer(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
        peer: &hf_core::runtime::BusPeer,
    ) -> Result<(CommandResult, hf_core::runtime::BusPeerReport), ClassifiedError> {
        Box::pin(self.run_on_private_bus(cmd, cwd, limits, opts, peer)).await
    }

    async fn run_command_streaming(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
        cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<CommandResult, ClassifiedError> {
        self.run_command_streaming_opts(
            cmd,
            cwd,
            limits,
            &hf_core::runtime::SandboxOptions::default(),
            cancel,
            on_line,
        )
        .await
    }

    async fn run_command_streaming_opts(
        &self,
        cmd: &[String],
        cwd: &Path,
        limits: &ResourceLimits,
        opts: &hf_core::runtime::SandboxOptions,
        cancel: &tokio_util::sync::CancellationToken,
        on_line: &hf_core::runtime::LineSink<'_>,
    ) -> Result<CommandResult, ClassifiedError> {
        let cwd = self.confined_existing_path(cwd)?;
        // A run cancelled before it starts launches no container.
        if cancel.is_cancelled() {
            return Ok(CommandResult {
                exit_code: 0,
                stdout: String::new(),
                stderr: String::new(),
                workspace: cwd,
                termination: hf_core::runtime::CommandTermination::Cancelled,
            });
        }

        let opts = self.validate_sandbox_options(opts)?;
        let timeout = Duration::from_secs(limits.max_duration_secs);
        let (args, container_name) = self.prepare_stream_args(cmd, &cwd, limits, &opts)?;
        Box::pin(self.stream_docker_run(
            &args,
            &container_name,
            timeout,
            &cwd,
            cancel,
            on_line,
            opts.stdin.as_deref(),
        ))
        .await
    }

    async fn write_file(&self, path: &Path, content: &str) -> Result<(), ClassifiedError> {
        // Write on the host within the workspace; the container mounts it.
        let path = self.confined_write_path(path)?;
        let directory = self.linkless_parent(&path)?;
        let name = path.file_name().ok_or_else(|| {
            ClassifiedError::Sandbox(format!("workspace path names no file: {}", path.display()))
        })?;
        // The file replaces what holds its name: a link a sandbox command
        // left there is not written through.
        let temporary = directory.join(format!(".oxfuzz-write-{}.tmp", uuid::Uuid::new_v4()));
        let written = async {
            // `create_new` refuses a name that exists, a link included.
            let mut file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .await?;
            tokio::io::AsyncWriteExt::write_all(&mut file, content.as_bytes()).await?;
            tokio::io::AsyncWriteExt::flush(&mut file).await?;
            drop(file);
            tokio::fs::rename(&temporary, directory.join(name)).await
        }
        .await;
        if let Err(error) = written {
            // The new file is disposable once the write or rename failed; the
            // error returned is that failure's.
            let _cleanup_failed = tokio::fs::remove_file(&temporary).await;
            return Err(ClassifiedError::Sandbox(format!("write: {error}")));
        }
        Ok(())
    }

    async fn read_file(&self, path: &Path) -> Result<String, ClassifiedError> {
        let path = self.confined_existing_path(path)?;
        tokio::fs::read_to_string(path)
            .await
            .map_err(|e| ClassifiedError::Sandbox(format!("read: {e}")))
    }
}

#[cfg(test)]
mod prepare_args_tests {
    use super::DockerRuntime;
    use crate::config::RuntimeConfig;
    use hf_core::runtime::{ResourceLimits, SandboxOptions};
    use std::path::Path;

    fn limits() -> ResourceLimits {
        ResourceLimits {
            max_mem_mb: 512,
            max_cpus: 1,
            max_duration_secs: 60,
            env: std::collections::HashMap::new(),
            ptrace: false,
        }
    }

    #[test]
    fn prepare_stream_args_preserves_drive_paths_and_colons_in_workspace_mounts() {
        let runtime = DockerRuntime::new(RuntimeConfig::default(), Path::new("/tmp/ws"));
        let cmd = vec!["echo".to_owned()];
        for (workspace, mount) in [
            (
                r"C:\Users\operator\fuzz workspace",
                r"type=bind,source=C:\Users\operator\fuzz workspace,target=/work",
            ),
            (
                r"\\?\C:\Users\operator\fuzz workspace",
                r"type=bind,source=\\?\C:\Users\operator\fuzz workspace,target=/work",
            ),
            ("/work/a:b", "type=bind,source=/work/a:b,target=/work"),
            (
                "/work/a\"b",
                "type=bind,\"source=/work/a\"\"b\",target=/work",
            ),
        ] {
            for read_only in [false, true] {
                let opts = SandboxOptions {
                    workspace_read_only: read_only,
                    ..SandboxOptions::default()
                };
                let (args, _name) = runtime
                    .prepare_stream_args(&cmd, Path::new(workspace), &limits(), &opts)
                    .expect("workspace colons must remain part of the mount source");
                let expected = if read_only {
                    format!("{mount},readonly")
                } else {
                    mount.to_owned()
                };
                assert!(
                    args.windows(2)
                        .any(|pair| pair[0] == "--mount" && pair[1] == expected),
                    "the complete mount must be one argument: {args:?}"
                );
            }
        }
    }

    #[test]
    fn prepare_stream_args_rejects_workspace_mount_option_injection() {
        let runtime = DockerRuntime::new(RuntimeConfig::default(), Path::new("/tmp/ws"));
        let cmd = vec!["echo".to_owned()];
        for workspace in [
            "/work/project,readonly",
            "/work/project\0",
            "/work/project\n",
            "/work/project\r",
        ] {
            let error = runtime
                .prepare_stream_args(
                    &cmd,
                    Path::new(workspace),
                    &limits(),
                    &SandboxOptions::default(),
                )
                .expect_err("mount delimiters must be rejected before dispatch");
            assert!(error.to_string().contains("delimiter"), "{error}");
        }
    }

    #[test]
    fn prepare_stream_args_rejects_invalid_workspace_mount_targets() {
        for target in [
            "/work,readonly",
            "/work\0",
            "/work\n",
            "/work\r",
            "/work/../outside",
            "work",
        ] {
            let runtime = DockerRuntime::new(
                RuntimeConfig {
                    container_workspace: target.to_owned(),
                    ..RuntimeConfig::default()
                },
                Path::new("/tmp/ws"),
            );
            let error = runtime
                .prepare_stream_args(
                    &["echo".to_owned()],
                    Path::new("/work/clean"),
                    &limits(),
                    &SandboxOptions::default(),
                )
                .expect_err("primary container target must be validated before dispatch");
            assert!(error.to_string().contains("mount target"), "{error}");
        }
    }

    #[test]
    fn prepare_stream_args_quotes_complete_mount_target_fields() {
        let runtime = DockerRuntime::new(
            RuntimeConfig {
                container_workspace: "/work/a\"b".to_owned(),
                ..RuntimeConfig::default()
            },
            Path::new("/tmp/ws"),
        );
        let (args, _name) = runtime
            .prepare_stream_args(
                &["echo".to_owned()],
                Path::new("/work/clean"),
                &limits(),
                &SandboxOptions {
                    workspace_read_only: true,
                    ..SandboxOptions::default()
                },
            )
            .unwrap();
        assert!(
            args.windows(2).any(|pair| pair[0] == "--mount"
                && pair[1] == "type=bind,source=/work/clean,\"target=/work/a\"\"b\",readonly"),
            "quoted target must preserve the read-only option: {args:?}"
        );
    }

    #[test]
    fn prepare_stream_args_preserves_command_text_matching_a_placeholder_mount() {
        let runtime = DockerRuntime::new(RuntimeConfig::default(), Path::new("/tmp/ws"));
        let cmd = vec![
            "echo".to_owned(),
            "/tmp/oxfuzz_workspace:/work".to_owned(),
            "type=bind,source=/tmp/oxfuzz_workspace,target=/work".to_owned(),
        ];
        let (args, _name) = runtime
            .prepare_stream_args(
                &cmd,
                Path::new("/work/clean"),
                &limits(),
                &SandboxOptions::default(),
            )
            .unwrap();
        assert!(args.ends_with(&cmd), "command must remain intact: {args:?}");
    }
}

#[cfg(test)]
mod line_read_tests {
    use super::{BoundedOutput, StreamOutput, OUTPUT_TRUNCATION_MARKER};

    #[test]
    fn retained_output_is_bounded_and_marks_truncation() {
        let mut output = BoundedOutput::new(40);
        output.push(b"head-1234567890");
        output.push(b"middle-that-is-discarded");
        output.push(b"tail-abcdefghij");

        let rendered = output.finish();
        assert!(rendered.len() <= 40);
        assert!(rendered.starts_with("head-"));
        assert!(rendered.contains(OUTPUT_TRUNCATION_MARKER));
        assert!(rendered.ends_with("fghij"));
        assert!(!rendered.contains("discarded"));
    }

    #[test]
    fn streamed_unterminated_lines_are_bounded() {
        let mut output = StreamOutput::new(64, 8);
        let mut lines = Vec::new();
        output.push(b"abcdefghijklmnop\nnext\n", &mut |line| {
            lines.push(line.to_owned());
        });

        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("abcdefgh"));
        assert!(lines[0].contains("truncated"));
        assert_eq!(lines[1], "next");
    }
}

#[cfg(test)]
mod pinned_image_tests {
    use super::valid_pinned_image_reference;

    #[test]
    fn pinned_image_reference_rejects_flag_injection() {
        // The reference is later emitted verbatim into the `docker run` argv,
        // so a leading `-` would be parsed as a docker CLI flag, voiding the
        // pinned-image guarantee.
        assert!(!valid_pinned_image_reference("-w/tmp:x"));
        assert!(!valid_pinned_image_reference("-evil"));
        // A tag or digest without a name component is not a usable reference.
        assert!(!valid_pinned_image_reference(":1.2.3"));
        assert!(!valid_pinned_image_reference(
            "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
    }

    #[test]
    fn pinned_image_reference_accepts_pinned_tags_and_digests() {
        assert!(valid_pinned_image_reference("repo/name:1.2.3"));
        assert!(valid_pinned_image_reference("name:2.7.0"));
        assert!(valid_pinned_image_reference(
            "repo/name@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
        assert!(valid_pinned_image_reference(
            "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        ));
        assert!(!valid_pinned_image_reference("repo/name:latest"));
        assert!(!valid_pinned_image_reference("repo/name"));
    }
}

#[cfg(test)]
mod refused_create_tests {
    use super::daemon_refused_create;

    const NO_IMAGE: &str = "docker: Error response from daemon: No such image: sha256:1c29\n\n\
                            Run 'docker run --help' for more information\n";

    #[test]
    fn the_daemon_refusing_the_run_is_a_refused_create() {
        assert!(daemon_refused_create(125, NO_IMAGE));
        assert!(daemon_refused_create(
            125,
            "Unable to find image 'oxfuzz/x:1' locally\n\
             docker: Error response from daemon: pull access denied for oxfuzz/x\n"
        ));
    }

    #[test]
    fn other_endings_say_nothing_about_the_create() {
        assert!(!daemon_refused_create(1, NO_IMAGE));
        assert!(!daemon_refused_create(-1, NO_IMAGE));
        assert!(!daemon_refused_create(
            125,
            "docker: failed to connect to the docker API at unix:///var/run/docker.sock\n"
        ));
        assert!(!daemon_refused_create(
            125,
            "output docker: Error response from daemon: not at a line start\n"
        ));
    }

    #[test]
    fn an_answer_that_may_not_come_from_the_daemon_keeps_ownership() {
        // A socket proxy that gives up answers with its own body while the
        // daemon can still finish the create.
        assert!(!daemon_refused_create(
            125,
            "docker: Error response from daemon: <html><body><h1>504 Gateway Time-out</h1>\n"
        ));
        // Only the client's final error counts, not text relayed before it.
        assert!(!daemon_refused_create(
            125,
            "docker: Error response from daemon: No such image: sha256:1c29\n\
             docker: error during connect: EOF\n"
        ));
    }
}
