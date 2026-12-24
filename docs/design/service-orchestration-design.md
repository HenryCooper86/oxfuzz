# Service Orchestration Design

Status: **draft**. Owner: `hf-service`.

## 1. Goal

`hf-service` owns all business logic: it orchestrates the
discover -> harness -> run -> triage -> corpus -> coverage loop, manages
sub-agent delegation, and exposes a clean API to presentation layers.

## 2. Service API (sketch)

```rust
pub trait FuzzService: Send + Sync {
    async fn discover(&self, req: DiscoverRequest) -> Result<TargetInventory>;
    async fn generate_harness(&self, req: HarnessRequest) -> Result<Harness>;
    async fn run_fuzz(&self, req: FuzzRunRequest) -> Result<FuzzRunHandle>;
    async fn triage(&self, req: TriageRequest) -> Result<Vec<Crash>>;
    async fn corpus_ops(&self, req: CorpusOp) -> Result<Corpus>;
    async fn coverage_report(&self, run_id: Uuid) -> Result<CoverageReport>;
}
```

## 3. Workbench Readiness

`hf-service` owns workbench readiness derivation. Presentation layers receive a
dashboard DTO with state, score, blockers, and detail text instead of
re-deriving readiness from raw counts. This keeps REST, Tauri, CLI, and future
surfaces aligned on the same operational status.

Operational health follows the same ownership rule. The service probes the
mandatory Docker boundary and the engine tools inside the sandbox image, then
derives core fuzzing readiness. CLI, web, and desktop surfaces may format that
result, but they must not infer readiness from host engine binaries or make an
optional integration such as DefectDojo a release gate.

### 3.1 Selected campaign preflight

#### GUI first-run setup

Setup reads only provider configuration present in the runtime configuration
directory; a bundled provider example is not a saved AI connection. The service
reports malformed saved configuration as an error and refuses first-provider
initialization when a configured pool already exists. Successful initialization
refreshes the live service pool so no restart is required. Ordinary provider
editing remains in Settings.

The first-run GUI presents AI configuration, sandbox readiness and an explicit
handoff to the connected project workflow. Optional integrations remain in
Settings. Setup deferral is a persisted presentation preference, distinct from
completion and never execution authority. A persistent reminder permits return.

The existing system probe supplies a setup view with its service-derived
`runtime_ready` value. Desktop may explicitly invoke its existing supported
Docker/sandbox preparation operation, then recheck the service. Browser clients
inspect their server's readiness and do not pretend a status GET installs tools.
Readiness is an observation; all later execution checks remain mandatory.

New provider configuration is tested only after an explicit user action, using
the existing short service probe through either desktop or authorized HTTP.
The UI warns that the probe contacts the provider. Editing any configuration
invalidates its test result, and superseded replies cannot approve a new value.
Existing provider pools are retained when setup is reopened; editing those
pools remains in Settings. Saving a first provider rechecks for an existing pool
and refuses to replace it. Setup is completed only after provider configuration
has been handled and the sandbox probe reports ready. No sample campaign or
fuzzer starts automatically.

The service's selected-engine preflight combines sandbox/tool presence, the
current engine/duration policy resolution, and optional provider configuration
readiness. It returns named problems and a service-derived ready flag; CLI exit
status follows that result. `doctor --engine <engine> [--duration <duration>]
[--require-provider]` exposes it without creating a session, database, draft or
campaign. Ordinary `doctor` retains its existing any-engine status API.
Provider readiness means a pool can be constructed from the existing config/env
resolution, not that authentication, network access or model quality was tested.
The preflight never invokes a model; authoring still enforces its required-model
policy, and qualification/execution repeat their own admission checks.
CLI duration notation is converted with checked arithmetic before service
bootstrap. Values that cannot be represented in seconds return a named input
error, while representable values remain subject to the service duration policy.

### 3.2 CI Gate Ownership

The non-interactive CI pipeline is a service operation. `hf-service` selects an
explicit permissive guardrail instance for that operation, requires an already
smoke-qualified and human-promoted harness, attempts seed generation, runs the
bounded campaign, triages its artifacts, and always produces SARIF. The CLI
only parses input, renders progress/outcome, writes the service-produced SARIF
to the requested destination, and chooses its process exit status. It never
mutates process-global guardrail environment variables.

### 3.3 Project knowledge ownership

Ingested documents use a versioned directory keyed by a SHA-256 digest of the
canonical project path bytes. The same identity keys the in-memory index.
Legacy punctuation-replaced directories have no reliable ownership evidence:
they are preserved in place, never automatically indexed, migrated, or deleted.
Knowledge status identifies preserved legacy documents and directs operators to
re-ingest their original documents into the selected project.

Indexing, ingestion, and project cleanup share an exclusive project knowledge
lease outside the deletable document directory. Busy operations return an
explicit error. Index generation markers invalidate stale caches when another
process removes or recreates a project's knowledge directory. Project deletion
removes owned documents and invalidates the local index while holding that
lease; unrelated projects and original source repositories remain untouched.

Completed knowledge operations explicitly unlock their lease before closing the
file. Closing alone can leave ownership held by a duplicated descriptor, including
one inherited during concurrent subprocess creation. Unlock failures are logged;
closing the owned file remains the fallback. Regression tests retain a duplicated
descriptor across completion and verify that the next operation acquires ownership.

### 3.4 Incremental knowledge refresh

Ensured search compares content and configuration SHA-256 fingerprints before
querying. Changed entries replace their chunks and vectors; deleted or unreadable
entries lose their old searchable text. Unchanged entries retain their chunks
and vectors. A cloned retriever snapshot is published atomically so concurrent
readers never observe a partially updated index. Source files and ingested
documents have distinct internal identities even when their display names collide.

Concurrent refreshes for one canonical project serialize and recheck the latest
snapshot, sharing completed work. The existing cross-process knowledge lease
still excludes ingestion and deletion. Refresh reads the tree and hashes contents;
it does not claim constant-time refresh or rely only on timestamps. No filesystem
watcher is introduced. Explicit refresh retries degraded embeddings.

Each index captures its configuration and embedding provider. Cached queries
use that provider instead of mixing new-model queries with old-model vectors.
Keyword relevance uses a query-relative 0–1 scale before the configured similarity
threshold; raw BM25 remains available separately. The default offline hybrid
mode retains its existing lexical-overlap contribution without claiming an
embedding model. Provider responses must have the expected count, finite coordinates and declared
dimensions. Missing runtime, failed requests or malformed vectors cause explicit
keyword fallback. Status reports effective versus configured strategy, token
limit and model, stale or unknown source state, and bounded diagnostics for
unreadable inputs or degraded embeddings. Source/status walks run on blocking
workers in asynchronous transports. Pure cached prompt-context lookup retains
its existing non-refreshing semantics; model-visible hits still use the existing
persisted tool and prompt paths.

Interactive and assistant tool searches use ensured refresh and return an error
when configuration or refresh fails; an empty successful result means the
search completed without matches. The GUI scopes search state to the selected
project and query, discards superseded responses, and reports status-check
failures without retaining a current-index claim. Document selection cannot
start ingestion after the selected project changes. Database history remains a
separate all-project summary, with any display limit explicitly identified.

## 4. Orchestration Flow

1. `discover` -> `TargetInventory` persisted; the progressive Discover operation
   publishes that scan first, then an optional AI assessment. HITL selects targets.
2. For each selected target: `generate_harness` -> compile -> persisted smoke
   evidence (`SmokePassed`).
3. HITL explicitly promotes the exact revision -> `run_fuzz` -> streaming
   `FuzzRunHandle`. Agents and schedules fail closed before this approval.
4. On crash: `triage` -> `Vec<Crash>` with draft reports.
5. Background: `corpus_ops` + `coverage_report` loop; on stagnation, propose
   new harness.

`run_campaign` consumes an already smoke-qualified, explicitly promoted
harness. It does not generate, repair, refine, or promote code in a headless
flow, and its outcome reports only work that it actually performed. Harness
generation and repair remain separate reviewable operations.

`hf-service` owns `start_ranked_discovery`, status/result reads, cancellation,
and retry. A start creates a durable operation, authorizes discovery, scans,
and publishes revision 1 before any provider call. It then records each exact
prompt and resolved model before dispatch and publishes one revision 2 overlay
after all batches settle. The base `fit_score` stays unchanged. At most 64
candidates enter AI assessment in batches of at most 16; each prompt is at
most 32 KiB. Missing, malformed, or failed AI output leaves usable heuristic
results, with source and reason recorded. Cancellation prevents late
publication; bootstrap marks unfinished operations interrupted without
discarding a published scan. Retry uses the retained scan under a new UUID.
Presentation layers only start and poll the operation. REST reads authorize
the operation's project, and desktop/browser Discover shows the scan before
the final assessed order. See [AI Target Ranking in Discover](ai-target-ranking-gui-design.md).

Every engine-specific harness or execution entrypoint first resolves the
service-owned fuzzing policy. A disabled engine, zero duration, or request above
the configured duration ceiling fails before filesystem staging, database run
reservation, recovery-journal mutation, or sandbox launch. Accepted runs use
the resolved memory/CPU values in their persisted `FuzzRunConfig`; changing
Settings affects subsequent operations without rewriting an active run.

This preflight also covers smoke qualification and maintenance commands that
invoke an engine. Smoke resolves its 60-second qualification request into the
single `FuzzRunConfig` shared unchanged by persistence, `hf-harness`, the engine
command, and the runtime deadline. AFL++ coverage pruning and libFuzzer corpus minimization validate their bounded operation
durations and resolve sandbox resources before workspace preparation, corpus
reads, artifact staging, or guardrail authorization.

Corpus operation availability is also service-owned. The read-only query uses
the validated engine policy and exact active harness qualification and target
ownership evidence; it does not probe the runtime, contact a provider, or run
an engine. Presentation controls may explain and disable unavailable work,
while the corpus executor still repeats policy, promotion, smoke-run, and
artifact checks at execution. Import and byte deduplication resolve the
canonical target before filesystem mutation and report exact input and byte
inventories measured under the same workspace operation. Browser imports also
require the web layer to approve the canonical source directory and destination
project.

Every persisted execution, including smoke qualification, carries the harness
identifier in its run configuration. Target-specific consumers resolve the run
through `run.config.harness_id -> harness.target_id`; they never infer target
ownership from whichever project run happened most recently.

Project identity is service-owned and canonical. Every project-scoped entrypoint
resolves an existing project root before discovery, persistence, workspace
selection, or deterministic target-id derivation. Relative paths and symlink
aliases therefore address the same project. A requested target must resolve to
a discovered or durably stored candidate; the nil UUID is reserved for legacy
fixtures and is never a valid service persistence identity.

Configured persistence is part of an evidence-bearing operation's success
contract. Discovery, ranking, compiled harness revisions, triaged crashes, and
other authoritative results return a storage error when their required write
fails. Filesystem markers are committed only after the corresponding database
record is durable, or are compensated before returning an error. Best-effort
maintenance may warn and continue only when its outcome cannot be presented as
durable evidence.

Before smoke or full execution, the service allocates the run id and its
evidence directory. The run stores its kind (`smoke` or `campaign`), full source
and binary SHA-256 digests, and a comparison-context digest covering the staged
target sources, starting corpus, and sandbox image. Launch is rejected if
either active artifact no longer matches the approved revision. Records that
claim run-scoped evidence never fall back to mutable active paths: crash,
corpus, coverage, export, and report flows verify the exact run directory and
staged executable digest first. Only pre-migration records with no evidence
metadata may use the legacy flat paths.

Presentation layers that need non-blocking execution call the service run-start
API. The service completes all preflight checks, stages immutable evidence,
inserts the running row, syncs the recovery journal, and registers cooperative
cancellation before returning the UUID. It then owns the background task and
emits run-id-attributed progress and lifecycle callbacks. Each subscriber is
isolated from panics; notification failure is logged and cannot abort the
campaign or prevent reservation acknowledgement. Only the background task
owns the acknowledgement sender, so an unexpected pre-start task failure also
resolves the caller's wait. A pre-reservation
failure returns directly to the caller and never creates a phantom id; a
post-reservation failure repairs the persisted row to `failed` before emitting
the terminal lifecycle event. Status and cancellation queries use service DTOs
rather than presentation-side reconstruction from run history.

Run deletion is also evidence-aware. Running records and runs referenced by a
harness qualification cannot be deleted, and successful deletion removes only
the validated, run-owned directory. A cancelled campaign stops orchestration
immediately and is never reported to schedulers or presentation layers as a
successful iteration.

Whole-workspace cleanup is likewise service-owned and fail-closed. The service
uses a canonical-root lease shared by independent containers, plus a
root-digest-keyed advisory file lock outside the deletable workspace so separate
CLI, GUI, TUI, and web processes share the same boundary. All workspace staging,
build, smoke, fuzz, corpus, crash, coverage, export, evidence, discovery, and
ranking operations hold a shared lease for their complete asynchronous lifetime.
Whole-root cleanup, project deletion, and global knowledge clearing require the
exclusive lease. Cleanup fails busy if an operation is
already active, including the pre-registration window before a run appears in
the cancellation registry; an operation arriving after cleanup began cannot
enter and either waits on the process-local gate or fails busy on the file gate.
A target's revision lease is exclusive per target and is taken after the
workspace lease and before the lock of a run. Builds, smoke runs, campaigns,
crash scans, fix verifications and the reading step of a bisection hold it;
within one process a second holder waits, and across processes it is refused
as busy, except a claimed fix verification and a campaign's own triage, which
wait.
Combined workspace and target revision leases explicitly unlock the advisory
file before releasing the process guard on completion or cancellation. Releasing the process
guard wakes queued local callers, so the file lock must already be available
when they resume. Unlock failure is logged; the file still closes before the
process guard as an operating-system cleanup fallback. Cross-process contention
still fails busy.
Cleanup then deletes only a canonical, non-symlink workspace root whose
versioned ownership manifest names that exact path.
Environment overrides cannot authorize deletion of filesystem, home,
repository, configuration, or data ancestors. The implicit per-user default may
be marked during a legacy upgrade, while an unmarked non-empty environment
override is preserved for explicit operator recovery.

Discovery acquires its lease before scanning or reserving a ranked operation and
retains it through inventory/result persistence, including provider work, retries,
and supplied-inventory ranking. Cleanup cannot finish between a scan and its
inventory write and then have the worker recreate deleted data. Project deletion
removes that project's retained AI discovery operations and prompts; global
knowledge clearing removes them across projects while preserving configuration
and on-disk workspaces. Cleanup exclusion is workspace-wide, including when the
active operation belongs to another project. Database and filesystem deletion
remain sequential; a filesystem error is reported, not treated as atomic success.

Campaign lifecycle recovery is fail-closed. Before creating run-owned files or
launching the sandbox, the service rejects a recovery journal with a replay,
compaction, or append durability error. Opening and closing a run are synced WAL
events. The database becomes terminal only after metrics and coverage samples
are durable; if the final journal close cannot be confirmed, the database row
is downgraded to failed and later campaigns remain blocked. WAL replay is
bounded and preserves malformed input for operator recovery instead of
compacting ambiguous evidence away. This bounded JSONL WAL is owned directly by
`hf-service` and is the sole recovery-state model; there is no parallel
in-memory scope journal.
Startup reconciliation is repeatable: it downgrades each retained row named by
an unclosed WAL entry once, including a terminal row whose journal close was
never confirmed. A second pass leaves an already failed row untouched.
The WAL does not prove a container has stopped after process termination.
`hf-runtime` separately records owned container names and checks their Docker
state before new sandbox work. A journal dismissal only acknowledges the
interrupted run; it cannot be treated as verified runtime cleanup. Recovery
refuses a mismatched label or unverifiable Docker inspection instead of clearing
the runtime record.

For one-time schedule creation and execution, `hf-service` requires readable
SQLite. It loads and validates occurrence receipts before recovery planning,
reconciles stale JSON cursors before ticking, and owns recovery DTOs plus
acknowledgement. Corrupt or unavailable receipt evidence blocks one-time work
only. Startup preserves a safely decoded schedule identity before strict row
conversion and quarantines each identifiable malformed receipt before cursor
restoration or schedule-file writes. An undecodable schedule identity
quarantines the complete startup definition snapshot, so later full writes
cannot overwrite unknown damaged evidence; recurring schedules still execute
from their in-memory definitions. Recovery acknowledgement serializes cursor
reconciliation with direct remove and enable/disable, then re-reads and updates
only the current definition; it never recreates a removed schedule or restores
a stale enabled value.

Recurring catch-up and backfill persist a compact checkpoint in the schedule
definition before admission. The service rejects malformed checkpoints, prevents
stale cursor writes from recreating removed definitions or clearing pending
recovery, and clears only the expected checkpoint after terminal history is
durable. Missing SQLite or a history-write failure blocks recovered dispatch and
retains the checkpoint. Interrupted batches require a fresh arm decision and
provide at-least-once execution, as described in `portfolio-campaigns.md`.

Schedule-file mutations acquire the per-path process mutex before the
advisory file lock. Completion and cancellation explicitly unlock the file
while retaining the process mutex, before waking a queued local waiter.
Unlock failure is logged; file close precedes process-mutex release as an
operating-system fallback. External contenders retain the existing bounded
polling and timeout policy. Workspace and schedule leases use the same
service-owned advisory-unlock helper.

The service maps recovery failures to stable public
`not_found`, `conflict`, `unavailable`, or `internal` codes and bounded messages.
REST, Tauri, and CLI never format the underlying path-, SQL-, OS-, or
stored-JSON-bearing error directly.

Persistent chat context is session-owned. Presentation-supplied session ids are
validated before transcript file I/O, and the session metadata row must exist
before the service loads model context or retains a per-session turn lock. Raw
session strings never become filesystem paths outside the transcript store.

### 4.1 Persistent Chat Durability

Every mutation of a persistent conversation is serialized through one
per-session service lock. This includes model turns, rollback, branching, and
deletion; presentation layers never mutate chat state directly.

A completed turn is visible only after its user and assistant messages have
been written to both the display and context transcripts, session metadata has
been updated, and its rollback checkpoint has been persisted. Transcript
dual-writes use pre-mutation counts for compensating truncation. If any step
fails, the service returns an error and restores the prior transcript counts;
it never returns an assistant answer as though persistence succeeded.

Rollback snapshots both transcripts before changing them. A failure in the
second transcript, metadata update, or checkpoint invalidation triggers a
best-effort restoration of the pre-rollback transcript and metadata state and
is surfaced to the caller. Branch creation copies through the session manager;
a failed copy cleans up the incomplete child instead of returning its id.
Deletion clears both transcripts before deleting or tombstoning metadata, so a
reported success cannot leave a live transcript behind.

The branch picker includes only user-facing main and branch sessions, excluding
tombstones while preserving their surviving descendants. It uses a manual title
when present, then the generated title. An unnamed fork derives its title from
that same visible parent title; an explicit fork title takes precedence.

Cross-channel aggregation has no active caller. Its unused in-memory manager
was removed; the persisted `canonical` session-type value remains readable and
is treated as an internal session, so existing database rows need no migration.

After any successful persistent mutation, presentation layers reload the
canonical display transcript. Optimistic tool-progress entries are transient
and are not used to calculate rollback or branch indices. A cached session id
that no longer exists is discarded and replaced with a newly-created session
instead of silently switching to frontend-only history.

The assistant waits for the selected project's conversation to load before
accepting a turn. Progress events from a turn belonging to the previous
project are not rendered in the newly selected conversation. Enter confirms
IME composition without submitting the draft. The composer labels its prompt
steering as "Plan & act": it is not a read-only execution policy. Chat undo
and checkpoint restoration change the conversation, not completed tool side
effects. The composer does not present a fuzz-run flag as an assistant task
count.

### 4.1.1 Chat Turn Control

A turn may name the provider that answers it. `run_chat_turn` runs the agent on
a container scoped to the turn whose provider pool pins every route to that
provider id, so the agent's steps, compaction, delegated sub-agents, and the
service tools the turn calls all go to it. A pin is enforced by the pool's
router: an unregistered, frozen, or tag-mismatched pinned provider fails the
call with an error naming it, and no other provider is substituted. No
selection keeps the agent's tag-preference routing. The persisted assistant
message records the selection and the provider and model that served the
turn's last model call in its `metadata.provider`.

A turn may carry a caller-chosen UUID; `cancel_chat_turn` cancels it. The
cancelled turn is rolled back, not recorded: it writes no transcript rows and
no checkpoint, which is the state the failure path already leaves, so the
transcript never holds a question without its answer and rollback keeps
counting whole turns. Cancel and commit are linearized under the turn
registry lock: a cancel that lands before the turn claims its commit returns
`Cancelled` and persists nothing; a later cancel reports `not_running` and the
answer stands. Cancellation drops an in-flight model request, denies a pending
approval and withdraws its prompt, and cancels a fuzz run the turn started
through the run's own token (a child of the turn token). A tool without
cancellation support (harness build or smoke, triage) finishes its current
call and the loop stops at the next step. A turn waiting for its session lock
can be cancelled; a new turn on the same session waits for the cancelled one
to release the lock.

Interactive approvals use one service-owned gate for every presentation layer
that asks a person: requests are registered in `PendingApprovals`, announced as
`chat:permission_request` (a Tauri event, or an SSE event in web mode), and
answered through `chat_answer_permission` / `POST /chat/permission`. Whatever
ends a wait -- an answer, the five-minute timeout, or cancellation -- removes
the request and announces `chat:permission_closed`. While a request waits,
`PendingApprovals::pending` lists its prompt (with the seconds left), which the
web UI reads on SSE reconnect and on `stream:lagged` to recover a dropped
`chat:permission_request`. A notifier reports whether
the prompt reached a client; one that reached nobody (no `/events` subscriber,
or a failed emit) is denied at once instead of waiting for the timeout. The
web routes sit behind the same bearer-token middleware as every other
non-`/health` route, and the web server installs the interactive gate only
when a bearer token is configured. An open-access server
(`HF_WEB_TOKEN_OPTIONAL`) or one with `HF_AUTO_APPROVE` set keeps the
environment gate instead, and an open-access server refuses
`POST /chat/permission` (see `web-api-security-design.md` section 2).

An explicit workflow action is a second, narrower source of approval:
`workflow_approval::with_user_approval` clones the container with a gate that
approves exactly the operation the person selected. The desktop shell applies
it to its workflow commands, and the web server applies it to the matching
routes when a bearer token is configured. The two presentation layers share
this one implementation.

### 4.2 Coverage Regression Rollback

Automatic harness rollback is evidence-gated. A completed campaign run may be
compared only with an earlier successful campaign for the same target whose
engine, requested duration, memory/CPU limits, sanitizer, corpus location,
environment, engine arguments, and comparison-context digest match. Smoke
qualification, cross-engine, cross-budget, failed, cancelled, unattributed,
same-revision, and legacy runs without complete provenance are not rollback
baselines. Baseline search continues past ineligible or same-revision runs.

Two parts of the persisted run config are deliberately outside the
comparison. The seed is unique per run by design (derived from the run id), so
comparing it would make every pair incomparable; the revision gate attributes
a coverage change to the harness and treats seed randomness as run-to-run
noise. And the environment comparison excludes service-assigned run-scoped
destinations (`LLVM_PROFILE_FILE`, whose value names where this run's own raw
profile lands): they route evidence, they do not describe the experiment, and
their per-run values would otherwise silently disable every comparison. The
persisted run config keeps those entries verbatim; only the comparison ignores
them.

Restoring a historical run reactivates the exact persisted source and staged
binary only after both digests are verified against that run and its promoted
harness qualification. It never recompiles historical text and transfers old
qualification metadata onto different bytes.

The active source revision is stored separately from language-specific compiler
inputs and is committed only after a successful sandbox build. Failed builds may
leave attempt files for diagnostics, but they do not change the active revision
or the binary/source attribution used by run history and rollback decisions.
Coverage-drop thresholds are finite percentages in `(0, 100]`; invalid global
values fall back to the safe default and invalid per-project writes are rejected.

Run-history presentation receives an opaque service-owned comparison key. This
prevents desktop/web clients from calling adjacent runs a regression when they
belong to another target or use incomparable execution conditions.

### 4.3 Syzkaller Campaign Isolation

Kernel campaign admission creates its permanent target workspace under the
validated, owned workspace root before persisting the run. Every directory
component must be a regular directory, not a symbolic link. Kernel campaigns
have no harness preparation step, so admission must establish this directory
to retain corpus and crash evidence even for the first run.

The sandbox includes OpenSSH client tools: `syz-manager` uses `ssh` to check
guest readiness and `scp` to install its executor.

Before `syz-manager` starts, `hf-service` allocates a unique staging directory
below the runtime's approved workspace root. It validates the selected config,
kernel, rootfs, and SSH key as regular non-symlink files and copies them into
that directory. The rootfs copy is disposable; qemu never receives a writable
mount of the selected original. An existing manager config may reference files
beside the config, but an implicit reference that resolves outside that config
directory is rejected. A separately selected artifact is treated as an
explicit override and is still copied before use.

The service parses and rewrites both supplied and synthesized manager configs.
`kernel`, `image`, `sshkey`, `workdir`, and `syzkaller` resolve only to fixed
container locations backed by the unique staging directory. Other absolute or
parent-traversing config paths fail closed. The sandbox mounts the primary
workspace and staged inputs read-only, exposes only the disposable rootfs
directory and work directory as writable, disables container networking, keeps
the standard capability and privilege hardening, and passes through only
`/dev/kvm` when native KVM is available: a Linux host whose `/dev/kvm` is a
character device node and a sandbox platform equal to the host's. The same
condition writes `accel=kvm -cpu host` into a synthesized config; otherwise it
writes `accel=tcg -cpu max` and rewrites a supplied config to match,
including the `-enable-kvm` and `-accel kvm` spellings, which become the
machine property `accel=tcg`. The runtime independently refuses any other
device (see the runtime design).

The outer sandbox deadline adds a teardown grace per VM to the campaign
duration. The VM count comes from the staged manager config, so a supplied
config's own `vm.count` sets it. An exit status of 137 is reported from the
time the campaign ran: after the full window it is attributed to the
`timeout --kill-after` escalation (with the memory budget named as the other
possible cause), before it to the memory limit.

The container runs as the image's root user with every capability dropped,
so on a Linux host it owns none of the staged files and cannot bypass their
modes (Docker Desktop and OrbStack hide this by mapping ownership). The stage
root is therefore 0700 and owned by the host user, which keeps other host
users out, while inside it `inputs` is 0755 with 0444 files, the rootfs copy
is 0666, and `scratch` and `workdir` are 0777. syz-manager rejects an SSH key
with any group or other bit, so a fixed launch script copies the staged key
to a 0600 file in the container-local `/syzbench/key` and the rewritten
config names that copy. The same script runs syz-manager under `timeout`,
keeps its exit status, and on exit makes the root-owned workdir and scratch
output readable and removable by the host user, so evidence retention and
staging removal work. All values reach the script as positional parameters.
A campaign removed with `docker rm -f` skips that last step and can leave
root-owned files in the staging directory. Rejected: running the container as
the host user (OpenSSH refuses to run for a user without a passwd entry, and
`/dev/kvm` would need a supplementary group) and adding `CAP_DAC_OVERRIDE`. Staging is removed when the service
call ends or is aborted. The rewritten config clamps both manager processes and
VM count to a maximum of four, including values inherited from a supplied
config.

Input staging and writable output are bounded independently. The service
rejects manager configs and SSH keys over 1 MiB, kernels over 2 GiB, and rootfs
images over 32 GiB before copying. Each copy is limited while reading and
rechecks the open source metadata and destination byte count to reject files
that change during staging. During execution a live aggregate monitor cancels
the runtime if scratch/workdir logical growth exceeds 4 GiB, their combined
tree exceeds 100,000 entries, or any symlink/special file appears. A final scan
runs before success is returned. The container also receives a per-file limit
large enough for the staged rootfs and that growth allowance.

Rejected alternatives: mounting an existing config directory verbatim exposes
unreviewed host paths; mounting the selected rootfs writable lets a campaign
modify the user's source artifact; and disabling the entire hardening profile
grants qemu more privilege than its device contract requires.

### 4.4 Automotive Protocol Orchestration

The feature-gated `hf-automotive` crate owns only versioned DTOs, validation,
and canonical evidence hashes. It does not grant a capability or perform an
operation. Automotive workflows are service operations, not engine or
presentation shortcuts.

Before filesystem staging or operation persistence, `hf-service` checks the
compile-time feature, runtime setting, schema, pinned-adapter contract,
protocol, mode, artifact digest, and operation limits. Virtual execution also
requires an allowlisted vcan interface. Physical-bench execution additionally
requires a fresh human approval tied to the exact replay-plan digest, interface,
arbitration/service allowlists, rate, and duration; an agent-supplied approval id
is evidence to verify, never authority by itself.

After preflight, the service takes the workspace operation lease, stages only
immutable artifact references into an operation directory, persists recovery
state, and invokes one bounded sidecar request through `hf-runtime`. It validates
the correlated result/error envelope, declared output sizes, artifact hashes,
and canonical transcript/state digests before marking the operation complete.
Presentation layers receive redacted service-owned summaries and cannot
construct JSONL, choose devices, or reinterpret state novelty as source
coverage.

Offline capture analysis, mutation generation, replay planning, virtual replay,
physical replay, and state-corpus promotion are distinct operations with
distinct policy and approval requirements. Failure before persistence leaves no
operation record; failure after persistence is retained with a terminal status
and redacted failure reason.

Campaign synthesis is also service-owned, but it is read-only and never invokes
the sidecar. The service loads a bounded operation/state-corpus snapshot,
validates every retained typed result and digest, removes canonical host paths,
and renders the deterministic Automotive report. The report carries workflow
stage status, typed result summaries, failed and partial operations,
protocol-state evidence, request/transcript attribution, safety posture,
limitations, and deterministic next actions. State novelty remains explicitly
separate from source coverage and vulnerability claims.

When requested and a provider is configured, the service sends the complete
fact sheet through the provider pool and accepts only bounded prose whose
`[OP:<uuid>]`, `[STATE:<sha256>]`, and `[TRANSCRIPT:<sha256>]` citations resolve
to the snapshot. Accepted AI interpretation is appended after the fact sheet;
empty, malformed, uncited, or ungrounded output falls back to the deterministic
report. REST, CLI, Tauri, and React transport this one service DTO and do not
recompute its metrics or authority boundaries.

### 4.5 Session Diagnostics

The diagnostics recorder assigns a fresh identifier to each recorder instance.
Its cost summary includes only generation traces carrying that identifier, even
when the trace store is persistent and contains earlier sessions. Persisted
traces remain available for retention, search, and historical reporting, but
they are not presented as current-session spend.

Summary reads are fail-closed. Trace or observation query failures propagate
through the service API and presentation transports; callers may retain a last
known value only while visibly reporting that diagnostics are unavailable. A
storage failure must never be converted into a zero-call summary, because zero
is a valid measurement and would conceal an observability outage.

Provider snapshots use the running pool's metadata and per-provider counters,
including tokens and estimated cost. Saved configuration and model-wide totals
are not substitutes: providers may share a model, and configuration may change
after the pool was created. Pool counters cover the current pool lifetime;
Diagnostics covers the recorder session. An unfrozen provider is available for
routing, not a successful health probe. Registered agent definitions are shown
as definitions, never as execution slots. Unmeasured agent telemetry is omitted.

Header panels share one visible side panel so opening another does not squeeze
the workspace. Polling accepts only the latest response and distinguishes
loading, failure, and measured empty state. Campaign Info describes the selected
target, or an active run owned by the selected project, and clears old artifacts
when that context changes. Workflow progress remains a project checklist, not
execution readiness; partial progress can also be reset.

Appearance controls in the header and General settings share a button. Each
press cycles Dark -> Light -> System -> Dark; the button displays the current
mode and its accessible label identifies the next mode. The provider panel
inherits its containing panel width rather than imposing a wider fixed width.

Appearance offers System, Light, and Dark in both header and Settings. New or
invalid preferences resolve to System; saved explicit choices are retained.
System follows live OS appearance changes, while explicit modes ignore them.
The document receives the resolved light/dark colors and native color scheme.

### 4.6 Proof-Carrying Campaign Intelligence

Behind the `proof-carrying` feature, `hf-service` assembles canonical campaign
evidence from durable run, harness-promotion, crash, coverage, corpus, sandbox,
and diagnostics records. Missing legacy provenance is an explicit incomplete
result; mutable active paths are never substituted for run-owned evidence.

The service also packages `hf-crash` remediation contracts. The output is
advisory until an operator uses the existing guarded workflow. A remediation
claim becomes verified only from service-owned sandbox evidence tied to the
exact patch and reproducer digests. See
`proof-carrying-campaign-intelligence.md` for the versioned contracts.

Behind `patch-to-proof`, the service persists remediation drafts and immutable
approval scope, claims approved work with an atomic transition, executes the
five required stages through `hf-runtime`, and publishes one terminal result.
Presentation callers cannot submit stage outcomes. Startup recovery marks an
orphaned running operation inconclusive before it can be retried. See
`patch-to-proof-design.md`.

### 4.7 Semgrep Target Enrichment

Semgrep enrichment is an explicit, feature-gated service operation for a
persisted C or C++ inventory. Normal discovery, agents, schedules, campaigns,
and effective-ranking reads never start a scan. `hf-service` exposes
asynchronous start, status, cancel, and result operations; start completes
admission, inserts a durable running operation, registers cooperative
cancellation, and returns the operation UUID without awaiting Semgrep. One
project may have only one active Semgrep scan, and a second start fails busy.
The `semgrep-enrichment` feature is off by default in every product crate,
because its ranking benefit has not been measured against the baseline. A build
without the feature excludes the integration and every Semgrep presentation
entrypoint; CI still builds and tests it with the feature enabled.

The service takes the shared workspace lease before the first Semgrep database
or journal write, transfers it into the background worker, and retains it
through cleanup and journal close or abort. It also retains an exclusive
digest-keyed cross-process project lease for that interval so the one-active
project rule remains true while a published database row is `done` but not yet
durably closed. Admission rechecks recovery health after taking both leases.
Global knowledge deletion takes the exclusive workspace lease before deleting
Semgrep rows. Project deletion takes the exclusive workspace lease and then the
same canonical digest-keyed project lease as admission before deleting that
project's database rows or workspace. A conflicting explicit deletion fails
busy. These boundaries prevent deletion from removing an active parent while
its journal remains open and preserve the global workspace-then-project lock
order.
After nondurable preflight, an owned service task performs lease acquisition,
reservation, the staging-row insert, synced journal `Begin`, and worker
handoff. The start API awaits a one-shot result, but dropping that caller does
not cancel the owned durable-admission task. A successful UUID is sent only
after the scan worker owns the reservation and both leases. The service then
creates a source snapshot from the canonical C/C++ discovery set. Every input
must be a regular, non-symlink file below the canonical project root and remain
stable while copied. The normalized relative path and source snapshot bounds
are:

- 25,000 files;
- 2 MiB per file;
- 512 MiB aggregate bytes; and
- 4,096 bytes per normalized relative path.

Exceeding a bound fails the whole operation; a partial project is never
scanned. The snapshot is mounted read-only, and its deterministic SHA-256 is
the enrichment revision.

After output validation and immediately before `ready_to_commit`, the service
re-walks and re-hashes the current eligible source set under the same bounds.
Any added, removed, changed, unstable, or newly ineligible source changes the
revision and rejects the operation atomically before publication. No finding
or score row is published for that scan.

Semgrep CE `1.169.0` may omit `paths.skipped` when no target was skipped.
`hf-discovery` normalizes only that omission to an empty collection. An
explicit non-empty `paths.skipped`, a missing `paths` or `paths.scanned`, or a
normalized `paths.scanned` set that differs from the staged snapshot manifest
remains an atomic incomplete-analysis failure. This compatibility rule lives
in the strict parser; the fixed in-image wrapper stays an `exec`-based
no-argument boundary so PID 1 receives cancellation signals directly.

The durable publication sequence is:

```text
synced WAL open
-> synced ready_to_commit
-> one database publication transaction
-> staged-artifact cleanup
-> synced WAL close
```

The WAL open is durable before background work begins. After validation, the
`ready_to_commit` record contains the provenance and output digest. The
database transaction publishes every finding and target score together with
the terminal `done` run. The service then durably removes the source snapshot
and raw output and only afterward appends the synced successful close. Keeping
the journal in `ready_to_commit` through cleanup means a cleanup, close, or
compensation failure remains recoverable and cannot expose a
`done`-plus-closed overlay.

The database `done` state is internal until the journal close is verifiable.
The process-local reservation moves from cancellable to finalizing at the
completion claim and remains busy until terminal journal persistence. During
that interval, status reports `persisting`, cancellation reports inactive, and
the project lease rejects competing starts from other processes. Only a
successfully closed publication is externally `done`; an externally observed
success cannot later regress because cleanup compensation ran.

Every persistent journal replay or transition is serialized by an exclusive
advisory lock on a fixed, securely descriptor-opened lock file in the journal
directory. Initial replay and each replay/validate/read/append transaction hold
the lock for the complete transaction. Journal construction is filesystem-lazy:
it normalizes and retains the path without creating, opening, validating, or
replaying journal state. The first write/replay access occurs only while the
service owns its workspace lease. Result-only reads may open existing state but
never create missing state. The fixed lock entry is excluded from
operation-journal enumeration. The global lock order is workspace lease,
project lease, journal lock, then database transaction. Result-only reads take
only the journal lock and never acquire an earlier lease afterward.

The successful close record is deliberately distinct from a terminal abort
record. After a failed/cancelled database transition or a recovery
compensation is durable, the service may append a synced abort from either the
open or ready state. An abort contains only the terminal category, never
invented ready-to-commit provenance, and never satisfies the successful-close
gate used by result readers. If cleanup, compensation, or the abort append
fails, the journal stays interrupted so recovery can retry and new starts fail
closed.

If cleanup fails after database publication, a compensation transaction
deletes that scan's findings and scores and marks the run `failed`. A close
append error is indeterminate because the record may already have been synced;
the service marks recovery degraded, exposes only an `IncompleteJournal`
base-only view, and does not compensate solely from that return value. On
restart, a valid replayed close preserves the successful publication, while a
replayed ready state triggers compensation. Startup recovery performs the same
fail-closed repair for interrupted non-terminal runs, unclosed
`ready_to_commit` runs, and already-failed or cancelled rows whose abort was
interrupted, then cleans only the validated operation-owned staging directory
before appending the terminal abort. Failed and explicitly cancelled runs
publish no finding or score rows. If compensation or cleanup cannot be made
durable, the journal remains unclosed so startup recovery can repair the run.

Recovery also reconciles the two durable stores instead of assuming every
active database parent has a journal. It first repairs every open or
`ready_to_commit` journal. An interrupted journal whose database parent is
absent is still authoritative for its operation UUID: recovery removes only
that exact operation directory and appends a recovered abort. It then queries
all remaining `staging`, `scanning`, `validating`, or `persisting` parents. Such
a residual parent has no recoverable journal lifecycle, including the crash
window after the staging-row commit and before journal `Begin`. Recovery
removes the exact UUID operation directory first and only then atomically
deletes any children and marks the parent `failed` with
`recovered_missing_journal`. It does not fabricate `Begin` or `Abort`. The
active parent remains the retry marker until cleanup and terminalization both
succeed, so a second crash cannot strand artifacts without recovery evidence.
This repair derives its cleanup target from the managed workspace and validated
operation UUID; it does not require the source project to still exist.

Startup recovery takes the exclusive workspace recovery lease before journal
replay and retains it through database repair, cleanup, and terminal abort. If
a live process holds a shared workspace lease, recovery is deferred without
reading or mutating the journal and the new container rejects Semgrep starts.
The corresponding live operation acquired its shared lease before its database
insert and journal open, so bootstrap cannot misclassify a live pre-`Begin`
database row as interrupted. The same exclusion covers the complete
journal-to-database reconciliation pass.

Recovery cleanup is idempotent. Descriptor-relative validation must prove
either that the exact `workspace/semgrep/<operation-uuid>` directory was
removed and its parent synced or that this exact UUID child is already absent
beneath validated, non-symlink ancestors. An absent staging directory is
expected after a crash between cleanup and close; ambiguous or replaced
ancestors remain errors. An absent `semgrep` child beneath the validated
managed workspace is also proven absence for an operation that failed before
staging created that parent, but only through `openat` on a retained workspace
descriptor followed by a pathname/descriptor identity post-check. A path-based
`NotFound` is never sufficient evidence. Cleanup then repeats the
descriptor-relative `semgrep` lookup and accepts absence only if the second
lookup also returns `ENOENT`; a recreated parent or exact operation child is
rejected. Recovery's exclusive workspace lease prevents compliant service
operations from creating the parent during this proof. Live-operation cleanup
uses a shared lease and therefore detects and fails safely if a different
project creates the parent concurrently.

Every ranking consumer asks `hf-service` for `SemgrepInventoryView`; clients do
not join or rescore results. A result reader accepts an overlay only when the
database row is terminal `done` and the corresponding recovery journal is
successfully closed. A missing, interrupted, aborted, corrupt, or otherwise
unverifiable journal maps to `IncompleteJournal`: status and historical
findings remain readable, but ranking uses base scores only. New starts still
fail closed on sticky journal or recovery degradation.

After that publication gate, an overlay is current only when the eligible
source digest matches its scan revision and every stored base score matches
the current candidate base score. A mismatch makes it stale: the historical
scan remains queryable, but effective ranking immediately uses base scores
only. Repeated successful scans recompute from the current immutable base
inventory and never compound prior boosts.

Exact historical reconstruction permits an empty current same-language
inventory and reports a findings-preserving `StaleBase` view. Admission still
requires at least one persisted candidate. If reconstruction fails for another
reason, the status endpoint still returns the parent operation and uses a null
result rather than hiding the lifecycle row.

## 5. Sub-Agents

`hf-agent` owns only the model reason/act loop and depends on an inward
`AgentBackend` port. `hf-service` implements that port and owns tool dispatch,
knowledge access, diagnostics, guardrails, session locking, checkpoints, and
transcript persistence. Presentation crates depend on `hf-service` only; CI
manifest tests enforce this boundary and prevent a service/agent cycle.

- `discovery-agent` -- owns target ranking.
- `harness-agent` -- owns harness draft/iterate.
- `triage-agent` -- owns crash classification and bug report drafting.
- `coverage-agent` -- owns stagnation detection and harness proposals.

### 5.1 User Agents and Skills

User-authored agent and skill registries are service-owned configuration. Agent
definitions live under `config_dir()/agents`; skill definitions live under
`config_dir()/skills`. This makes source-checkout CLI/web use `<repo>/config`
while an installed desktop app uses its pinned per-user configuration root.

`ServiceContainer` owns list/read/save/delete operations and chat execution uses
the same resolvers. Registry writes use same-directory atomic replacement. Tauri
and REST handlers are typed transports only; neither constructs a registry or
chooses a path. A missing selected agent is a validation error rather than a
silent fallback, while an omitted agent id intentionally selects the default.

### Frontend view loading

Desktop and HTTP share the same React navigation and service DTOs. Dashboard
remains part of startup. Settings, Workflow, and the individual Discover,
Harness, Run, and Triage views load when first selected. Workflow imports the
same stage modules, so their code is shared between guided and direct navigation.
The shared project, target, pipeline, and run providers stay mounted above
navigation while a view loads.

Loading replaces only the view content; workspace navigation stays available.
Full-window Settings offers a return action both while loading and after a
module-load failure, preserving the originating view. Existing per-view error
handling contains failed imports. Build checks measure the complete static
import graph, not just the entry file, so moving bytes to another eagerly
loaded chunk cannot satisfy the startup budget.

## 6. Tests

- Integration: end-to-end loop with mocked LLM and mocked engine.
- Regression: failed harness builds preserve the active revision.
- Regression: auto-revert baselines reject target, engine, budget, sanitizer,
  corpus, environment, and argument mismatches, while run-scoped profile
  destinations and per-run seeds never split a baseline.
- Regression: target rediscovery preserves the original target id and all
  harness/corpus/crash attribution.
- Regression: reports, exports, regression replay, and corpus absorption ignore
  a newer run that belongs to another target in the same project.
- Security regression: malformed session ids cannot escape transcript storage,
  and unknown sessions are rejected before model invocation.
- Durability regression: failed transcript, metadata, checkpoint, rollback,
  branch, and delete mutations return errors without reporting partial success.
- Concurrency regression: every persistent mutation for one session shares a
  lock, while independent sessions remain concurrent.
- Concurrency regression: whole-workspace cleanup cannot overlap pre-run
  staging, builds, smoke, fuzz, corpus, crash, coverage, or evidence operations;
  independent containers share the root gate and an advisory-file regression
  proves the same exclusion primitive used by separate processes.
- Semgrep recovery regression: a committed active parent without a journal is
  cleaned and failed without a fabricated lifecycle, while an interrupted
  journal without a database parent is cleaned and recovered-aborted.
- Semgrep concurrency regression: global knowledge deletion holds the exclusive
  workspace lease, and project deletion holds the canonical project lease, so
  neither can remove a live Semgrep parent or its open journal.
- Presentation regression: successful turns, rollback, and branching reload the
  canonical display transcript instead of slicing optimistic local messages.
- Diagnostics regression: a current-session summary excludes persisted traces
  from earlier sessions, and storage read failures are surfaced to callers.
- Contract: presentation manifests contain no direct domain, runtime, or agent
  dependencies.
- Automotive contract: feature-enabled pure tests cover schema/version,
  protocol/mode/capability negotiation, replay validation, structured errors,
  and canonical transcript/state hashing. Future service tests use fake runtime
  envelopes and prove every invalid or unapproved request fails before staging.

### Selected-run admission before CLI side effects

A configured provider pool must contain at least one constructed provider after
resolving enabled entries and API keys. An empty result is a configuration error,
not a usable pool. Empty environment-variable keys are unavailable, like missing
keys. This keeps bootstrap fallback and selected preflight consistent; neither
claims authentication or network success.

The CLI resolves the service-owned engine/duration policy before bootstrapping
storage or preparing seeds. Omitted duration uses the configured default. Invalid
syntax, disabled engines, and rejected durations fail before database or workspace
creation. The campaign executor repeats policy checks at actual launch.

## CLI argument construction

CLI startup must handle help/version and configuration errors on a 1 MiB process
stack. Each top-level command has a separate derived `clap::Args` struct. The
command enum delegates argument construction to those structs instead of
embedding all argument builders in one generated function. Command names,
flags, defaults, feature selection and service dispatch remain unchanged.

Boxing asynchronous dispatch was rejected after the bounded-stack test still
failed and the crash trace located the overflow in Clap's argument construction.
Subprocess tests exercise version output without configuration and bounded-stack
startup/validation on Unix; ordinary subprocess tests also run on Windows.

### GUI navigation and next-step presentation

The sidebar lists every view in flat, always-visible sections; no navigation
is hidden behind a collapsible group. The workflow and retained results lead,
followed by the stage pages, results tools, AI system pages, automotive, and
configured integrations.
The workflow offers a next-step navigation action from its existing progress
context. That context is a navigation hint, not service readiness or approval.
Opening a step never starts an operation, and all execution checks remain in
its owning service operation. Completed workflows offer a findings review.

Persisted GUI progress is validated when loaded: each project's completed and
skipped stages must be arrays of known stage IDs. Malformed entries are discarded
and repaired on persistence rather than crashing the provider or claiming a stage
completed. Replacing a pending confirmation, or unmounting its provider, resolves
the old request as cancelled instead of leaving its caller suspended.

Streaming run logs and health details remain in the bounded display cache, not
the persisted summary. Those updates do not rebuild and serialize the entire
summary projection; owner, status, metrics, and terminal-summary changes still
persist, and a failed write remains eligible for retry.

### GUI interruption recovery and launch review

The interruption banner reads the persisted journal and links the exact run ID
and owning project into Run History. Dismissal acknowledges the journal entry;
it does not delete evidence or resume execution. Read and dismissal failures
remain visible with retry, and outstanding writes are serialized in the view.
The GUI makes no claim that interrupted artifacts survived intact.
The journal reminder uses desktop IPC only. Browser users review the existing
project-scoped interrupted category in Run History's service health summary.

The Run screen displays selected scope, requested duration, and current resource
limits beside the explicit launch action. Invalid duration input disables
launch and identifies the accepted range; the service remains responsible for
enforcing current policy at execution. A new campaign is distinct from resuming
an analysis closeout or dismissing an interruption.

### Retained campaign result presentation

Expanded run history presents the retained target selector, engine, requested
budget, observed status, crash artifact count, and coverage availability. A
zero-crash result describes this observation only and never establishes project
safety. Coverage read failure is distinct from an empty retained sample series.
Finding navigation selects the owning project and passes the exact run ID to
the existing service finding filter, including all dispositions for this review.
Report navigation opens the owning project's report tools without generating
or publishing a report. Evidence interpretation remains in service proof and
closeout reports.

Run History clearing uses the same project selection as its inventory on both
desktop and browser. Only an unselected desktop view can clear every project's
history; browser clearing requires a selected project. Confirmations name that
scope, and duplicate destructive requests are excluded before confirmation.
Harness comparison failures report the source-read error to the operator instead
of silently removing the loading dialog.

### First-use GUI audit corrections

Browser project selection uses an authenticated server-path dialog. A read-only
HTTP selection operation canonicalizes the supplied directory through the same
approved-project policy used by execution. Only a successful response becomes a
recent/active project. Browser file selection requests a server file path and
never treats a client filename as uploaded content. Native dialogs remain local.
A server-path field was chosen over browsing arbitrary server directories: the
operator supplies the approved path, and existing authorization stays unchanged.

Readiness displays observed, checking, or disconnected state, with the last
successful observation time. Status polling never prepares Docker or builds an
image. Sandbox preparation is an explicit desktop action in setup/settings and
uses the selected architecture; the browser explains that the server owns it.

Discovery results and the active ranking operation remain in the shared GUI
context by project and language while
navigating. Finishing discovery does not auto-advance: users review and select a
candidate, then explicitly continue to harness creation. Empty discovery does not
complete the step. Specialist project-entry routes converge on the guided flow.
Optional build profiles, work orders, tournaments, and oracle tools are grouped
under Advanced, with build blockers still visible. A cached discovery inventory
is presentation state only and grants no build, approval, or execution authority.

Setup includes offline key/model guidance and service-error recovery text.
Result empty states distinguish no campaigns from no matching findings and link
back to the workflow. Composed reports describe the explicit composition action
and advertise only available exports. Settings expose host-appropriate controls;
inputs have accessible names, and help navigation collapses at narrow widths.

Reports, triage, and automotive previews offer only Markdown downloads in the
browser, which has no native document-conversion download operation. Desktop
previews use the service-supported format list. Deleting a saved report from
either report surface notifies the other listings to reload.

Report draft saves stage each complete serialized draft in an exclusively owned
temporary file in the reports directory, then atomically replace the report's
stable-ID file. Concurrent saves use independent staging files and retain
last-writer-wins semantics; a failed publication removes only its own temporary
file and leaves the previously published draft intact.
Report-storage I/O failures return only their error category to callers.
Underlying OS and temporary-file details, which can contain private paths,
remain in diagnostic tracing rather than HTTP responses.

### One-click project fuzzing in the GUI

The GUI's **Fuzz this project** action uses `ServiceContainer::fuzz_prepare`,
the first stages of the `oxfuzz fuzz` pipeline: discover and pick a target
(explicit or top-ranked), reuse the target's approved harness or draft and
compile one with the repair loop, and smoke-test it behind the pre-execution
review. It stops before the approval stage and returns the target, engine,
language, harness revision, whether an approved revision was reused, and how
many crashes the smoke test retained (`FuzzPrepared::smoke_crashes`).
`fuzz_onboard` composes `fuzz_prepare`, approval, and the campaign, so the
CLI and GUI share one implementation of the preparation stages.

The preparation ends by copying the seed corpus the project ships for the
target into the target's corpus (`corpus-coverage-design.md`, Project seeds)
and reports what it copied as one log line. It does so after the smoke test,
so the smoke test still judges the harness on its own, and not when the smoke
test found a crash, where the pipeline stops for a decision.

A smoke test that finds a crash is a result of preparation, not a failure of
it: on a target with a shallow memory error the smoke test is where the bug
first shows. `fuzz_prepare` therefore returns the crash count, and the GUI
tells the person that the smoke test already found a crash and that the
revision can be approved only through **Approve with Known Findings**.
`fuzz_onboard` promotes on one prompt and then starts a campaign, so it still
stops with an error on a crash-bearing smoke test and never reaches the
promotion gate. Rejected alternative: keeping the error for the GUI as well.
It ended the headline action on a red "Could not prepare the project" for the
bundled `utf8_decoder` example while the harness step beside it was ready for
the known-findings approval.

The assistant's `harness` tool follows the same rule. Its guidance after a
smoke test that retained crashes (`verification::harness_next_step`) is to
triage and report, and to leave the revision to the operator's
known-findings approval. The earlier guidance, refine and re-smoke until the
verdict is clean, cannot terminate on a target whose defect every harness
reaches, and each round asked the operator to approve the same smoke test.

A web chat turn publishes its steps as `chat:event` over SSE
(`SseChatSink`), the event the desktop shell emits under the same name, so
the Assistant view renders tool activity during the turn on both surfaces.
The events are advisory: with no subscriber the turn still returns its
complete answer.

Approving a harness completes the Harness stage in the GUI's progress model
whichever screen ran the earlier steps: a revision can be approved only after
it was drafted, compiled, and smoke-tested, and the optional seed step is
recorded as skipped when it was not run. Before this the stage stayed "next"
after a one-click preparation or a known-findings approval, because neither
marks the seed step.

The click carries one explicit consent, `RunHarness`, which covers the
sandboxed smoke test and its repair re-runs (as the Harness step's own button
does). It never approves the harness or starts a campaign. After preparation
the GUI opens the Harness step's approval with the source and smoke evidence
on screen; approval is the existing explicit `PromoteHarness` action. Only
after that approval, and only for the target the action prepared, does the GUI
start one fuzz run with the configured default duration through the existing
`RunFuzzer` action. When the target already had an approved revision, nothing
is built or smoke-tested and the GUI offers an explicit "Start run" action
instead of starting one. While preparing, both the desktop shell and
`POST /fuzz/prepare` (over SSE) emit `fuzz:stage` events, serialized from
`FuzzStageView` in `hf-service` so the two carry one payload: stage boundaries
(`discover`, `harness`, `smoke`) and, inside the harness stage, steps
(`FuzzStage::HarnessStep`: drafting, each compile attempt, a failed attempt, and
each repair). The harness compiler's output streams line by line as `fuzz:log`
events (`FuzzProgress::LogLine`). The panel lists the steps with their elapsed
time and keeps the last 400 log lines in a collapsible build log, which opens on
failure. A failure names its stage and leaves completed stages retained. The
CLI pipeline prints the same steps and output lines.

Rejected alternative: running the whole CLI pipeline and approving through the
app-wide approval prompt. That prompt shows only the action label, so the
person would approve a harness without its source in view.

### Interactive scan control

The service owns `scan_crashes`, progress events, and cancellation by scan UUID.
Tauri and REST forward these operations and progress without deciding AI policy.
An interactive scan never drafts AI reports or minimizes inputs; those longer
operations remain explicit enrichment. Completed classifications survive a stop.
Chat turns and scans use separate instances of the same bounded cancellation
registry, so identifiers and cancellation cannot cross operation types.

### Assistant response language

The UI sends its selected `en` or `zh` locale on each chat turn, including turns
in an existing session. The service resolves an omitted locale to English for
CLI and older clients and rejects unsupported wire values. It adds a bounded,
service-owned instruction to the selected agent's system role: conversational
prose uses English or Simplified Chinese regardless of the input or history
language. Code, paths, identifiers, quoted source text and required tool JSON
remain unchanged. A language switch takes effect on the next submitted turn.

When storage is configured, the service retains the exact language instruction
in `chat_turn_languages` before model dispatch and fails closed on write errors.
Failed and cancelled attempts retain this evidence; session deletion cascades
to its records. Stateless clients without storage have no durable history.
Successful turns also persist the resolved locale and exact language instruction in
the user message metadata with the existing atomic transcript/checkpoint write.
Cancelled or failed turns retain the existing rollback semantics. Previous turn
metadata is evidence, not an instruction for subsequent turns. Rollback and
branching preserve the metadata alongside their messages.

Rejected alternatives: inferring the language from user text or transcript
history ignores the explicit preference; a frontend-only prompt prefix gives
presentation code ownership of chat behavior and loses the selected locale from
persisted evidence. Model compliance is verified with live bilingual examples;
a prompt directive is not a deterministic language classifier.

### Registry and settings presentation evidence

Registry editor views expose whether a shipped definition exists independently
of the current definition's provenance. Removing a user override is presented as
resetting to that shipped definition; deleting a custom skill referenced by an
agent is rejected by the service and names the referencing agents. The editable
tool roster includes delegation. Editing an agent preserves its completion rule.

Editors discard superseded reads and save completions, preserve a newer draft
when an earlier save finishes, and report tool/skill selection failures with retry.
Creating a new entry cannot silently replace an existing entry in the loaded
roster. Invalid numeric limits are reported instead of silently clamped.
The new-agent ID follows the display name only until the operator edits the ID;
an explicitly cleared or replaced ID is not regenerated behind the operator.
List refreshes apply only the latest response and distinguish loading and failure
from an empty registry.

Agent list/detail JSON includes registry-assigned provenance in a service-owned
view DTO. Persisted agent TOML continues to omit provenance, and saving always
assigns user-defined trust. Presentation must not infer built-in status from IDs.
Settings' data-directory display follows the parent of an explicit HF_DB_PATH;
without that override it uses the existing data-directory resolution. Dashboard
pending-crash actions describe the project backlog, not the latest run alone.
