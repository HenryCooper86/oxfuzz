# Sandbox Runtime Design

Status: **active**. Owner: `hf-runtime`.

## 1. Goal

`hf-runtime` is the only execution boundary for generated harness builds,
fuzzer processes, crash reproduction, minimization, and coverage tooling. The
production adapter launches ephemeral Docker containers with explicit resource,
network, capability, process-count, and wall-clock limits.

`RuntimeConfig` configures that Docker boundary directly; it does not expose a
backend selector. Test doubles implement `RuntimeAdapter` explicitly, but there
is no production native-host fallback for generated or untrusted execution.

The production image uses the release-version tag
`oxfuzz/fuzz-sandbox:0.2.4`; floating `latest` references are forbidden. Its
Dockerfile pins the base-image digest, source revisions, language toolchains,
and top-level installed tool versions. The canonical build script rejects a
floating tag and runs a network-disabled, read-only toolchain smoke check after
the build. Dockerfile verification steps are release gates and must fail rather
than masking missing advertised tools.
The image also carries its third-party licence notices and an installed-package
manifest under `/usr/share/doc/oxfuzz-sandbox/` (source of the notices:
`docker/sandbox/NOTICES.md`), added at image 0.2.4 so a published image
distributes its GPL and LGPL source locations with it. Ubuntu binary packages
are not version-pinned, so image builds are not binary-reproducible. The first
`apt-get update` of a build writes its UTC time, rounded up to the next hour, to
`ubuntu-snapshot.txt` beside the manifest. The Ubuntu source packages for the
manifest's versions are looked up at
`https://snapshot.ubuntu.com/ubuntu/<timestamp>/` (Launchpad as fallback).
Only the main archive path serves snapshots; `ubuntu-ports`, the arm64 binary
archive, does not, so binaries cannot be pinned that way on both architectures.
The smoke check also links a small C program with each advertised userspace
compiler using the sanitizer and profile flags applied to live harnesses.
Listing a compiler binary alone does not establish that its architecture's
runtime libraries are installed.
The honggfuzz run profile requests a bounded 192 MiB `/dev/shm` and a matching
per-file ceiling for its 151 MiB runtime feedback file. Other profiles keep
their ordinary 64 MiB per-file ceiling. The shared-memory request is explicit
per sandbox invocation and remains under the run's memory limit.

## 2. Host Workspace Boundary

Each `DockerRuntime` is constructed with one approved host workspace root.
Before a primary workspace is mounted, read, or written, the runtime resolves
the real filesystem path and proves that it is the root or one of its
descendants. Missing paths are validated through their nearest existing parent.
Parent traversal and symlink escapes fail closed.

The primary workspace and extra mounts use Docker's structured `--mount` bind syntax.
This preserves the colon in Windows drive-qualified paths and Unix filenames
without confusing it with a volume-option separator. Resolved host sources
reject comma, NUL, CR, and LF characters before argument construction; container
mount targets reject the same characters. Embedded double quotes remain supported:
the complete CSV field is quoted and each embedded quote is doubled. Read-only
state is an explicit mount option. The runtime supplies the primary source directly
to the argument builder, without replacing matching text in command arguments.

The service constructs the production runtime with
`hf_service::workspace_root()`. A caller-controlled project path or target name
must never cause Docker to bind-mount another host directory.

Dictionary inspection treats files left by sandbox builds as untrusted. Both
static token extraction and provider excerpts use descriptor-relative regular
file opens that reject links and special files. The optional scan visits at
most 20,000 directory entries and reads at most 8 MiB of source in aggregate;
provider excerpts retain their smaller requested byte limit. UTF-8 prefixes
end at complete characters. Sources beyond those safety ceilings contribute no
optional dictionary tokens.

`SandboxOptions.user` can select an explicit numeric container UID/GID. Omitting
it preserves the image's configured identity. This does not add capabilities or
change mount permissions, networking, process limits, or approval requirements.

Specialized extra mounts, currently limited to the service-owned Syzkaller
flow, are explicit `SandboxOptions` inputs rather than substitutes for the
primary workspace. The service first copies user-selected inputs into a unique
run staging directory below the approved workspace root. The runtime never
bind-mounts the original kernel image, rootfs, SSH key, or manager config.
Immutable staged inputs are read-only. Only the run's disposable rootfs/scratch
directory and Syzkaller work directory are writable. Staging is bounded before
copy (1 MiB manager config and SSH key, 2 GiB kernel, 32 GiB rootfs), and the
copy verifies a stable source metadata snapshot and exact byte count.

`HF_WORKSPACE_DIR` is an untrusted input. Before the service writes a new root,
it resolves the real path, rejects filesystem, home, repository, configuration,
and data ancestors, and commits a versioned ownership manifest containing that
canonical root. For upgrades, only the implicit `user_app_dir()/workspaces`
default may adopt existing pre-manifest artifacts. A non-empty explicit
`HF_WORKSPACE_DIR` override without the manifest is never adopted. Whole-root
cleanup requires the same regular-file manifest, rejects a symlinked root or
manifest, and first takes the canonical root's exclusive workspace lease.
Build, smoke, fuzz, Syzkaller, triage/regression, coverage, corpus, evidence,
export, and project-cleanup operations take a shared lease before their first
workspace access and retain its owned guard across asynchronous execution.
The process-local gate is shared by independent service containers, while a
SHA-256-root-keyed advisory lock file outside the deletable workspace extends
the lease across CLI, GUI, TUI, and web processes. Cleanup therefore fails busy
while any such operation is active; once cleanup holds the exclusive lease,
new operations cannot enter and either wait on the local gate or fail busy on
the cross-process gate. The active-run registry check remains defense in depth
but is not the lifecycle lock. An absent root is a successful no-op.

## 3. Execution Profiles

- Harness build: network disabled, capabilities dropped, no new privileges,
  bounded memory/CPU/processes/time, approved workspace mounted. The shared
  service compile path captures its exact input set and passes the resolved
  immutable image reference through `SandboxOptions.image` before every attempt.
- Project build: the same hardened limits, fixed CMake or Make/Bear argv, and
  explicit `RunProjectBuild` human authorization. Stage the complete bounded
  project; mount the staging root at `/work` and select the configured component
  with the existing `SandboxOptions.workdir`.
- Build dependency diagnosis: fixed non-project probes in a unique empty
  managed workspace with disabled networking and the captured immutable image.
  No project is mounted, no project command or installer executes, and no
  provider is called.
- Fuzzer run: the same hardened profile with cooperative cancellation and a
  unique container name for reliable teardown.
- Crash triage: the hardened profile with `SYS_PTRACE` added back and the
  seccomp filter off (`seccomp=unconfined`), for the CASR command only. CASR
  calls `personality(ADDR_NO_RANDOMIZE)` before each input, which Docker's
  default seccomp profile refuses, and under that profile it writes no report
  (measured 2026-12-21, Docker 29.8.2, sandbox image 0.2.4). Every other
  capability stays dropped, networking stays off and the workspace is
  read-only. The narrower grant, Docker's default profile plus that one
  personality value, is not shipped: it has to be measured on both
  architectures, and a profile that is wrong fails without a sign.
- Patch verification: fixed patch application, harness compilation, original
  and patched replay, bounded corpus regression, and bounded follow-up fuzzing
  in operation-owned directories. Networking is disabled; original run inputs
  and corpus are read-only; only candidate source, build output, and follow-up
  output directories are writable.
- Syzkaller: the hardened profile with a target platform, staged mounts, and at
  most `/dev/kvm` declared per call. Container networking remains disabled;
  qemu user networking is constrained by that outer boundary. The profile does
  not disable capability dropping or `no-new-privileges`. Its per-file limit
  accommodates the staged rootfs plus 4 GiB, while a live service monitor
  cancels the campaign if combined scratch/workdir growth exceeds 4 GiB, the
  tree exceeds 100,000 entries, or a symlink/special file appears.

Host device passthrough (decided 2026-11-24). `SandboxOptions.devices` reaches
`docker run --device` unchanged, so `DockerRuntime::validate_sandbox_options`
admits exactly one value, `/dev/kvm`, and only when that path is itself a
character device node on a Linux host (`hf_runtime::host_kvm_available`). Any
other device, a `host:container[:permissions]` mapping, a symlink, or a host
without the node fails closed with a sandbox error before Docker is called.
The service asks for the device only for a syzkaller campaign whose sandbox
platform is the host's own and uses the same host check, so the qemu
arguments it writes (`accel=kvm -cpu host`) and the device the runtime passes
cannot disagree. Passing the device adds no capability, keeps
`--cap-drop=ALL`, `no-new-privileges`, `--network=none` and the staged mounts,
and never uses `--privileged`. The container's user is the image's root,
which owns the node inside the container, so no group is added either. The
residual exposure is the host kernel's KVM interface, reachable by the
untrusted guest kernel through qemu; that is the purpose of the device and is
why it is limited to kernel campaigns. Rejected: `--privileged` or a device
cgroup rule (both grant more than one node), and checking only that the path
exists (a non-device path would reach Docker).

Full fuzzer campaigns, smoke qualification, and engine-backed corpus operations
receive their memory, CPU, and requested-duration limits from the validated
service-owned fuzzing policy. Auxiliary operations may impose a stricter
per-command deadline than their validated operation-wide duration. The runtime
remains the final enforcement boundary for those resolved values. Fuzzer
networking is always disabled; it is not an operator setting. Harness approval,
capability dropping, `no-new-privileges`, workspace containment, and sandbox use
are likewise mandatory and cannot be weakened from Settings.

Smoke qualification has no implicit wall-clock headroom: its engine command,
runtime deadline, summary, and persisted `FuzzRunConfig` all carry the same
resolved duration. Any future startup or shutdown allowance must be an explicit,
separately configured budget rather than silently exceeding the operator limit.

### 3.1 Automotive Sidecar Profile

`hf-automotive` performs no execution. The Scapy adapter is a separate, pinned
process that may run only through `hf-runtime`; importing
Scapy into Rust, launching host Python, or passing a raw sidecar command through
a generic tool is outside the runtime contract.

The service stages digest-addressed PCAP/request inputs read-only and exposes
only an operation-owned output directory writable. JSONL stdin/stdout and
retained outputs must be bounded by schema size, event count, payload size,
wall-clock time, aggregate bytes, and line length. Offline PCAP analysis keeps
`SandboxNetworkMode::None`, receives no interface, and adds no capabilities.
Virtual CAN uses `SandboxNetworkMode::None` with only
`SandboxCapability::NetAdmin` and `SandboxCapability::NetRaw`. Physical bench
uses `SandboxNetworkMode::Host` with only `SandboxCapability::NetRaw`. These are
typed runtime options rather than a boolean network switch or arbitrary
capability/device flags; all retain capability dropping and
`no-new-privileges`, and automotive flows do not select `Bridge` by default.
The runtime rejects this host-network/raw-socket profile unless the image is a
direct lowercase `sha256:<image-id>` resolved by the service for that operation;
a tag or named digest is insufficient at this final execution check.

A virtual profile exposes only a service-allowlisted vcan interface. A physical
profile is disabled by default and requires the service to validate the exact
plan, approval record, interface, arbitration/service allowlists, rate, and
duration before runtime staging. The runtime then enforces the resolved values;
it never interprets an approval id itself. Cancellation and terminal outcomes
use the same explicit completed/timed-out/cancelled semantics as fuzz engines.

### 3.2 Semgrep Enrichment Profile

Semgrep target enrichment runs only through a fixed wrapper bundled in the
pinned sandbox image. The image pins Semgrep CE to `1.169.0` and
`0xdea/semgrep-rules` to commit
`4d66ecf30bfb1809a984085f2c86a8c3915bfc71`, restricted to `rules/c`. The
wrapper invokes only those bundled, reviewed rules. It accepts no
caller-provided arguments, environment, configuration, or rule paths. Network
and Semgrep Registry access are disabled; access to registry rules is
forbidden.

The source snapshot is mounted read-only at its fixed container path. The only
writable mount is an operation-owned output directory, and its JSON output is
bounded. The pinned rules remain read-only in the image. There is no host
fallback. The container drops every capability, sets `no-new-privileges`, and
uses this fixed resource profile:

- 2 CPUs;
- 4 GiB memory;
- 128 PIDs;
- 600 seconds wall-clock time; and
- 64 MiB `RLIMIT_FSIZE`.

After the 64 MiB raw-output ceiling, normalization accepts at most 50,000
findings, 512 bytes per rule identifier, and 4,096 bytes per message. Raw
source snippets, metavariable captures, upstream fingerprints, credentials or
login state, absolute host paths, and arbitrary upstream Semgrep JSON cannot
cross the normalized result boundary.

Timeout, cancellation, non-zero exit, missing or oversized output, and forced
teardown are explicit non-success outcomes. `hf-service` validates the bounded
output before any result is published.

### 3.3 Optional Project Build Profiles

[Build Doctor](build-doctor-design.md) owns the Phase 6 profile specification.
Profiles are optional; runtime does not require one for ordinary legacy C/C++
or Rust execution. When configured, the service validates exact component,
database, options, dependencies, marker digest, image tag, and immutable image
ID before generation/build. Missing generated output is `NeedsBuild`, which
permits the reviewed project-build plan while stopping harness generation.
Changed marker/image assumptions require explicit profile review/save.
Provider-bearing generation/review admission resolves configured image freshness
live before any provider access; matching retained/filesystem evidence cannot
admit a moved tag. Final executors repeat the live check before dispatch. The
zero-runtime/image rule applies only to read-only corpus availability.

For project builds, runtime `cwd` is the complete staging root, and
`SandboxOptions.workdir` is `/work/<component_root>`. Do not pass only the
component as runtime `cwd`, because that would hide safe sibling includes and
change database path interpretation. The service derives the CMake `-B`
directory and Bear `--output` from the configured project-relative database
path relative to the component workdir. Make uses fixed `mkdir -p -- <parent>`
then `bear --output <database> -- make -B`. No arbitrary shell build steps or
host execution are introduced. The existing workdir option suffices; no second
working-directory mechanism is needed.

Phase 6 adds Bear beside existing CMake, Make, Ninja, and pkg-config in the
pinned image. Image verification must include `bear --version`,
`cmake --version`, `make --version`, and `pkg-config --version`. Autotools,
Meson, and Bazel plans were outside Phase 6 execution; Meson and Autotools
joined at image 0.2.0 and Bazel at 0.2.3, under the same network-disabled
limits (`docs/design/build-doctor-design.md`).

Save/diagnosis resolves the configured tag to an immutable ID. Executing build,
probe, and compile steps passes that captured ID, never merely records it while
dispatching the tag. Command dependency lookup uses the service's fixed
nonexecuting lookup script with a validated positional argument; pkg-config
lookup uses `pkg-config --exists <module>`. Both operate in the empty managed
workspace. Absent dependencies are named diagnosis results; runtime failures
are errors. Read-only corpus capabilities do not invoke this probe profile or
image resolution; they use retained diagnosis evidence and report unavailable
when matching evidence is absent.

The service owns a shared workspace lease, bounded snapshot, bounded output,
compile-database normalization and allowlist parsing. Immediately before atomic
publication to the exact configured project-relative destination, it rechecks
the reviewed profile digest and destination containment. A concurrent profile
save/clear rejects publication. Terminal success/failure stays attributed to the
captured profile. No other untrusted build output leaves disposable staging for
the project. See [Build Doctor](build-doctor-design.md) for snapshot and JSON
limits and [Database Schema](../standards/DATABASE_SCHEMA.md) for retained rows.

## 4. Artifact Integrity

The promoted harness source and binary identify the exact revision approved by
the operator. A full run must verify that revision immediately before launch.
Each smoke or full campaign owns a unique run directory. Its output, logs, and
other evidence are written below that directory rather than a target-wide
shared `out` path. The run record persists the approved source and binary
digests; the service recomputes both immediately before launch and fails closed
on a mismatch. For configured projects it also requires matching immutable
`harness_build_inputs`, whose profile, database-byte, staged-flags, and image
digests were captured before the successful compile. Harness and input evidence
commit atomically before the active marker. The shared service checks run before
review, smoke, promotion/final reload, campaign seed generation, and final
fuzzer/corpus dispatch; feature-disabled Build Doctor surfaces do not disable
these checks. Historical unconfigured harnesses without an input row retain
existing exact source/binary approval behavior.

The primary workspace mount is read-only for fuzzer execution. Only explicit,
service-created disposable corpus snapshots and run-output directories are
mounted writable; the retained corpus is never exposed writable. Extra
mounts use structured host/container/read-only fields rather than raw Docker
volume strings. Immediately before launch, the runtime canonicalizes every host
source and rejects anything outside its approved workspace root, including a
directory redirected through a symlink. This prevents an untrusted engine from
rewriting its approved executable, source, configuration, or evidence belonging
to another run.

A harness build mounts the target's workspace writable, so anything a build
can leave there is untrusted when the host next writes into it: a symbolic
link at a file's name, or in place of a directory, would send a host write to
whatever the link names. Where the host writes into a directory a sandbox
command has had writable, it writes a file by replacing what holds its name
(a new file beside it, renamed over it), resolves a directory one component
at a time and requires a directory at each, and starts from a directory
nothing was left in rather than reuse one. `DockerRuntime::write_file`
follows the same rule below the approved root, which holds the workspaces of
all targets: resolving inside the root is not enough, since a link from one
target's workspace to another's resolves inside it. A marker, list, seed or
dictionary read back from a workspace is read only when it is a regular
file.

A directory is checked when it is resolved, not held open, so the check
holds only while no build of the same target runs. Every operation that
writes into a target's workspace therefore holds the target's revision
lease, the one a build holds while it has the workspace mounted writable: a
crash scan and a fix verification for their whole work, a bisection while it
reads the harness, the crash input and the recorded link units. A campaign
holds the lease for its run, so in one process such an operation waits for
the campaign; from another process an operation someone asked for is refused
at once with a message that the target is busy. Two operations wait for
another process as well, because refusing them would lose work that is
already done or claimed: a fix verification, which is claimed before it runs
and cannot be started twice, and the triage a campaign runs on its own
finished run. The wait is not counted against the time budget of a triage
pass or a scan, and a queued scan can be stopped.

One limit remains: a few writes still go by path, on files the same
operation has just replaced under that lease (the staged marker of a build
context, the restored binary of a revert).

Fuzzer profiles set a per-file `RLIMIT_FSIZE` through
`SandboxOptions.max_file_size_bytes`. The service combines this with an
aggregate run-directory budget; either limit stops the run before oversized
output is accepted as retained evidence.

## 5. Failure Semantics

### Interrupted Docker ownership

Each `DockerRuntime` command uses a unique `hf-run-` name. Before asking Docker
to create that container, the runtime durably records the name and a digest of
its canonical approved workspace root in an owner-only directory beside the
root, outside the container mount. The container receives the same workspace
digest as a Docker label. A failed inventory write stops the launch.

The runtime supplies Docker's `--cidfile` with a unique path beside that record.
Docker writes the container ID only after its create request succeeds, before
starting the container. A bounded regular file containing the complete
64-character hexadecimal ID is positive creation acknowledgment; an absent or
empty file is not. The inventory and ID file are never mounted into the target.
A matching-label container observation also confirms creation. The locked JSON
identity stays immutable; a separate empty `.created` checkpoint is created and
synced before forced removal. An interrupted checkpoint write therefore cannot
truncate the only recoverable name and workspace identity. Legacy records
without acknowledgment remain unresolved. A malformed CID never overrides a
matching-label observation or an existing creation confirmation.

The record and creation acknowledgment remain until verified cleanup. Killing or
reaping the Docker client, including a natural nonzero exit, does not by itself
prove that the daemon has finished a submitted create request.

One natural exit does: Docker's client exiting by itself with status 125 when
its final error, the last stderr line that starts with `docker: `, is
`docker: Error response from daemon: No such image: ...` or
`... pull access denied for ...`. The client sends its requests one at a time,
and both answers say the image is absent and cannot be pulled, so no create of
that client can still complete; a deleted image ends a run this way. The record
is then cleared once the container is observed absent, without a `.created`
checkpoint. A container that is present follows verified cleanup as before.
Other answers with the same prefix are not trusted, because a socket proxy that
gives up writes it too while the daemon may still finish the create. Those, a
transport failure, any other status, and a stopped client leave an
unacknowledged absence unresolved. A container that has started has
acknowledged its creation, so output of the target cannot reach this decision.

Once absence is verified, cleanup durably removes the identity record before
deleting its acknowledgment files. A crash during metadata retirement can leave
unused checkpoint files, but cannot erase acknowledgment while retaining an
unresolved identity.

Before a new invocation, recovery inspects only names from that root's
inventory. It may remove a surviving container only when Docker reports the
same workspace label. An absent container clears an entry only with positive
creation acknowledgment; an inspection failure, unresolved creation, or label
mismatch blocks new sandbox work from that root. Recovery never enumerates and
removes every `hf-run-` container on the host, since other workspaces may be
active. It waits for
removal confirmation before reporting cleanup. A forced stop first terminates
and reaps its owned Docker client, then force-removes only its label-verified
container, whether running or merely created. The active ownership lock remains
held throughout this awaited cleanup. A failed inspection, removal, or absence
confirmation retains the record and returns a sandbox error.

An in-process dropped future may request best-effort label-verified removal, but
its durable inventory remains until the next verified reconciliation. A
per-record file lock distinguishes an active invocation in any process from an
abandoned record, so concurrent work is not selected by reconciliation. Normal
completion waits briefly for Docker's automatic removal.

An absent container clears a record only when creation was positively
acknowledged. For unresolved creation, recovery waits ten seconds and checks
again for a late-created container. If it remains absent without acknowledgment,
recovery returns a sandbox error and retains the record; repeated absence is not
evidence that an in-flight daemon request can no longer complete. The error names
the record file: an operator who finds no `docker run` client left
running and no container of that name in `docker ps -a` may delete it. A later
matching-label observation permits verified removal. Docker inspection and
removal have bounded deadlines; an unresponsive daemon or unresolved creation
blocks new sandbox work from that root.

The service WAL still identifies interrupted runs and preserves their project
and run IDs. Dismissing one of those reminders acknowledges the interruption;
it is not evidence that Docker stopped. Live recovery acceptance inspects the
owned container state separately before allowing another campaign.

Production runtime construction and system-readiness reporting resolve the
same `HF_USE_DOCKER` decision. When Docker execution is explicitly disabled,
the service installs the refusing stub runtime and diagnostics report Docker,
the sandbox image, and its engines as unavailable even if an unrelated local
daemon happens to be reachable.

Spawn errors, invalid workspace paths, and failed forced teardown are sandbox
errors. Once a command has started, its result carries one explicit terminal
outcome: `Completed`, `TimedOut`, or `Cancelled`. Exit status is authoritative
only for `Completed`; callers must branch on the terminal outcome before
interpreting it. A fuzz campaign that exceeds the sandbox headroom is a failed
run, while an explicit user cancellation is retained as cancelled evidence.

Captured stdout and stderr are capped independently. Streaming callbacks may
observe further bounded lines, but retained buffers never grow without limit
and include a truncation marker when data was discarded. A single unterminated
line is bounded as well, so malformed output cannot bypass the cap.

### Host readiness queries

Docker daemon/image/toolchain queries keep their synchronous public API. Their
existing per-query deadline covers both child completion and stdout EOF. Output
is drained while the child runs; a full pipe must not prevent a successful
query. An inherited stdout handle held by a descendant must not extend capture
past that deadline. Timeout or capture failure closes the pipe and kills and
reaps the owned CLI child before returning unavailable. This does not assert
that killing a Docker client stops a container; execution ownership and recovery
remain governed by the inventory rules above.

An owned worker thread runs the asynchronous process capture and joins before
returning, so calls made inside an existing Tokio runtime do not nest a runtime
on the caller thread. Windows uses a unique local named pipe with overlapped
I/O for stdout, one server instance and no remote clients. Its connect and read
are inside the capture deadline; cancellation drops the reader without leaving
a blocking-pool read for runtime shutdown to await. Unix uses the asynchronous
child stdout pipe. The absolute deadline starts before worker setup. Spawn,
worker setup, capture, and teardown errors are diagnosed rather than silently
accepted as successful output. The existing executable discovery/version probes
are separate from these daemon/image queries; this change does not give the
entire readiness operation a shared deadline.

## 6. Tests

- Pure argument tests cover resource, network, capability, device, and mount
  flags without requiring a Docker daemon.
- Filesystem tests prove outside-root paths, parent traversal, and symlink
  escapes are rejected before Docker or host I/O is attempted.
- Mocked process tests cover timeout/cancellation status and bounded output.
- Trusted test subprocesses cover stdout larger than the pipe buffer, a
  descendant retaining stdout after parent exit, and synchronous query calls
  inside an existing Tokio runtime. They use owned temporary markers and finite
  fixture lifetimes; no Docker or generated target is executed.
- Service contract tests prove every build and run uses `hf-runtime`, the
  promoted-revision gate, digest verification, run-scoped evidence, and the
  read-only execution mount profile.
- Deterministic workspace-lease tests prove independent containers share the
  canonical-root gate, cleanup is refused during pre-run staging or any other
  workspace operation, and the underlying advisory file lock excludes cleanup
  even when the process-local gate is bypassed.
- Syzkaller staging tests prove configs contain only managed container paths,
  implicit config references cannot escape the config directory, symlinks are
  rejected, and mutating the staged rootfs cannot modify the selected original.
- Automotive runtime tests use fake JSONL transcripts and prove offline,
  virtual, and bench profiles cannot gain host Python, undeclared interfaces,
  raw device mounts, network access, or output beyond their explicit limits.
- Project-build fixtures cover nested component cwd with complete project mount,
  sibling includes/output, fixed CMake/Make/Bear argv, and validated publication
  only at the saved database path after the final profile check.
- Dependency and compile fixtures inspect actual `SandboxOptions.image`, not
  only recorded hashes: probes mount no project and compiles dispatch the
  captured immutable ID despite concurrent tag/profile changes.
- Read-only readiness fixtures assert zero runtime/image/provider calls;
  configured-input denial is separately tested through final executors,
  including builds without the optional `build-doctor` surface.

The run's `input/corpus` directory retains the starting corpus along with the
approved source and binary. It is covered by the primary read-only workspace
mount and is never included in writable overlays. Fuzzer writes go to the
separate run corpus/output directories.

The run's `input/source-context` tree retains launch-time source-context bytes.
Like the harness and starting corpus, it is covered by the read-only workspace
mount and is never exposed through a writable run mount. Copying files out of
the live workspace prevents later source edits from changing this retained tree.

## Clang Analysis Execution Profile

The optional compiler analysis uses the image-bundled LLVM 18 helper through
`hf-runtime` streaming execution. The service resolves the image to an immutable
content ID, grants only read-only source/input mounts and a separate writable
output mount, disables network/capability additions/ptrace, and applies explicit
configured CPU, memory, deadline, output-file, graph, and snapshot limits.
On Unix hosts, analysis selects the UID/GID owning its staged workspace so the
helper can read private inputs and create host-owned output after capabilities
are dropped. It does not broaden directory permissions or use a root DAC bypass.
There is no host analyzer fallback. The helper parses source and never executes
it. Terminal runtime outcome is checked before process exit status; output is
strictly normalized before atomic publication. Cancellation awaits teardown.
A per-operation OS owner lease prevents startup recovery from interrupting a
live process. Abandoned records become interrupted without automatic restart.
Snapshots and helper output live under the project workspace at
`.service/clang-analysis/OPERATION_ID`; project deletion removes them after the
shared workspace lease confirms quiescence. Knowledge cleanup removes durable
analysis evidence while preserving workspaces, as for other operations.
See [Clang Harness Analysis](clang-harness-analysis-design.md).
