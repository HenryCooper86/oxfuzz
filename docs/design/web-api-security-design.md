# Web API Security and Run Transport Design

Status: **active**. Owner: `hf-web`.

## 1. Goal

`hf-web` is an untrusted network presentation boundary over `hf-service`. It
must not weaken the service's human-approval, sandbox, workspace, or persistence
contracts. HTTP handlers translate validated requests into service calls and
return redacted transport DTOs; they do not implement fuzzing business logic.

## 2. Exposure and Authentication

`oxfuzz serve` binds to `127.0.0.1` by default. A non-loopback bind is
rejected before opening a socket unless a non-empty `HF_WEB_TOKEN` is configured.
This is a startup invariant, not a warning.

All routes except `/health` are fail-closed unless either a bearer token is
configured or the operator explicitly sets `HF_WEB_TOKEN_OPTIONAL=1` for local
development. Bearer values are compared in constant time and are never written
to logs, URLs, error bodies, or tracing fields.

Interactive approval of chat tool calls requires a bearer token. With a token,
a gated chat turn announces its prompt as `chat:permission_request` on
`GET /events` and accepts the answer at `POST /chat/permission`; both routes
require the token, so whoever reads and answers the prompt is the token holder,
the same single-principal model as the desktop shell. An open-access server
(`HF_WEB_TOKEN_OPTIONAL` without a token) cannot distinguish the operator from
any other local process, which could read the prompt and approve its own turn,
so it keeps the environment gate: a gated action is denied with guidance unless
`HF_AUTO_APPROVE` is set, no prompt is published, and `POST /chat/permission`
returns `403`. `GET /chat/permission/pending` lists the prompts still waiting,
as they were announced but with the seconds left, so a browser whose event
stream lagged or reconnected shows a prompt it missed; it answers nothing, needs
the token, and returns `403` on an open-access server like the answer route.
A prompt that reaches no connected `/events` client (or fails
the SSE size limit) is denied at once with a logged reason instead of waiting
for the five-minute approval timeout, so a headless caller of `/chat/agent`
gets its answer immediately.

Explicit workflow routes carry scoped approval on a token-authenticated server.
A request to a route that selects one gated operation (harness smoke test,
harness approval, fuzz run or replay start, engine-backed corpus operations
including concolic enrichment, triage and crash scan, issue filing for a
source or a binary finding, DefectDojo publication, project build,
change-comparison publication, remediation verification, work-order
qualification and promotion) is the operator's decision for that operation,
exactly as the corresponding desktop click is. The route runs on a clone of the
container whose gate approves only that `Action`
(`hf_service::workflow_approval`), so no other request and no background work
inherits it, a hard policy denial (`deny_at`) still applies, and the decision
is recorded in the policy audit trail. This grants the token holder nothing
new: the same principal already answers every chat approval prompt. An
open-access server keeps the environment gate for these routes.

Automotive routes follow the same rule for a private virtual bus only: a
virtual CAN scan, live monitor or replay is the operator's decision for that
one operation. A physical-bench replay keeps the environment gate on every
web server and also needs keyed single-use approval evidence, so a request
alone never sends a frame to hardware. `POST /automotive/approval/mint`, which
makes that evidence, is refused with `403` on an open-access server and writes
each mint to the policy audit trail.

Browser cross-origin access is denied except for exact origins in
`HF_WEB_CORS_ORIGINS`. The default allowlist contains only the standard local
Vite origins. CORS permits `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, and `OPTIONS`, plus
the `Authorization` and `Content-Type` headers; it never uses a wildcard origin. Actual requests
carrying an unlisted cross-origin `Origin` header are rejected before handler
execution, so CORS is not treated as response-only CSRF protection.

Every request body is limited to 1 MiB at the router before JSON extraction or
handler execution. Current APIs carry paths, settings, source snippets, and
bounded DTOs rather than bulk artifacts; captures and other large inputs are
staged in the managed workspace. A future bulk-upload route must declare its
own narrower authenticated streaming policy instead of raising this global
limit.

## 3. Host Filesystem Boundary

Network requests may refer only to projects below the canonical roots in
`HF_WEB_PROJECT_ROOTS`. When that variable is absent, a source checkout's
repository root is the sole allowed root; an installed server with no known
repository root denies project-path requests until roots are configured.

Project and document paths are canonicalized before use. Parent traversal,
outside-root paths, and symlink escapes fail closed. An ingested document must
also be a regular file below its approved project root. The policy is resolved
once when the router is built so a request cannot alter it through process
environment races.

Change-impact requests authorize the project before processing supplied diffs
or invoking Git. Change comparison and publication authorize both retained
run owners before service dispatch; publication still requires its separate
human approval.

REST project export requires an explicit approved project. An omitted project
must not select the service's all-project export mode, which is reserved for
trusted local presentation.
Run history, auto-revert audit, workbench dashboard, and harness review reads
likewise require an explicit approved project on the REST transport.
Persisted crash and corpus browse reads use the approved project's target IDs;
the desktop's browse-all service calls remain local-only.
The REST artifact clear operation requires an approved project and removes only
that project's persisted crashes and corpus entries. The desktop can retain its
trusted-local all-project clear operation.
The REST run-history clear operation likewise requires an approved project and
removes only that project's terminal runs and their retained evidence.
Deleting one crash through REST requires an approved project, and the service
checks the persisted crash, run, and target ownership before deleting its row.
REST corpus browse records carry their target ID so deletion can select one
stored entry by project, target ID, and digest. The server resolves the managed
path from storage; browser clients do not send a redacted path back as identity.

Saved-report publication uses the bodyless
`POST /reports/{report_id}/defectdojo` operation, not a redacted project path
copied from a report DTO. The service resolves that report once; REST authorizes
its saved owner and binds the approved canonical path before executing the same
saved-target snapshot. A concurrent edit of the draft cannot replace the
authorized owner or target. Missing and malformed draft errors do not disclose
stored paths. Existing publication guardrails still apply.

Report saves distinguish content editing from project reassignment. A new draft
includes an explicit `project`; an empty string retains support for an unowned,
manually authored report. An update identifies an existing report by `id` and
may omit `project` to preserve its saved owner. The server authorizes a saved
nonempty owner before updating it, and authorizes any nonempty explicit
replacement against its configured project roots. A browser editor does not
resubmit an unchanged project value from the redacted DTO. Explicit replacement
uses an actual approved project path, never a public redaction marker.

The report list and report deletion follow the same ownership. `GET /reports`
returns the drafts of projects under the approved roots and the drafts no
project owns: a draft is its title, target and whole text, so redacting the
owner of another project's draft does not make it this server's to show.
`POST /reports/delete` resolves the saved owner by id and authorizes it
before deleting; an id with no draft stays a success, and a stored draft that
cannot be decoded is refused, since its owner cannot be checked. A draft
whose project directory is gone cannot be checked either (approval resolves
a directory that exists), so the server neither lists nor deletes it. The
desktop app, a local client, lists and deletes the drafts of every project,
those included.

Schedule definition lists and create/update/delete responses include only projects
under the router's approved roots. Exact schedule deletion and enable/disable use
service methods that check stored project ownership under the scheduler mutation
admission lock before changing any definition or campaign state. Invalid persisted
project ownership fails with a bounded error; trusted local scheduler methods
retain their all-project access.

REST scheduler history reads and clearing authorize the project retained in each
execution's request parameters, including after its schedule definition is removed.
The service reads bounded pages and applies the requested visible count after
project filtering. Clearing compares the authorized stored JSON snapshot inside
the deletion transaction and fails if a selected record disappeared or changed;
nonterminal one-time occurrence receipts continue to protect their executions.
Missing or invalid retained project ownership produces a bounded error before
clearing begins. Trusted local history operations retain their all-project access.

REST one-time recovery lists and acknowledgements authorize the validated retained
execution parameters, including when the schedule definition is absent. Missing
ownership evidence fails with the bounded unavailable outcome. Acknowledgements
check retained ownership and any current definition while holding mutation admission
through cancellation and cursor reconciliation; foreign ownership is forbidden
before mutation. Lists preserve all-receipt health validation and expose current
definition names only within approved roots. A cancelled receipt whose execution
history was cleared cannot supply REST ownership from a current definition.

REST aggregate scheduler status, arming and concurrency operations require every
project admitted during this scheduler process, every current definition and all
retained nonterminal work to be within approved roots. The service retains each
canonical admitted project before registration until process exit, so removed
definitions, active history eviction and a trigger's captured definition cannot
erase ownership. Invalid ownership fails loudly; foreign ownership denies the
whole operation. Deleting a foreign definition does not grant aggregate control
until a restart without foreign nonterminal evidence. Definition registration and
scoped aggregate operations share mutation admission. Trusted local aggregate
operations retain their current access.

## 4. Public Response DTOs

REST responses do not expose absolute host paths, provider credentials,
authorization headers, environment-variable secret names, or raw secret config
values. Path-bearing service records retain their shape where browser parity
requires it, but absolute path values are replaced by an explicit redaction
marker. One value is exempt: a `project_root` that lies inside the server's
approved project roots is returned as is within the request that asked for it.
The browser selected the project by that path and repeats it on every
project-scoped request, and run events already carry it, so it is the client's
identity for the project rather than a host secret; the browser keys run
output, run health and findings by it. The exemption is request-scoped
(`security::with_public_project_roots`), applies to that key only, and never
to a path containing `..`; workspace, evidence, corpus and configuration paths
stay redacted, and report DTOs keep their redacted `project`. File-listing
rows (corpus inputs and crash reproducers) additionally
carry `name`, the file's final path component, because a redacted path no
longer names or identifies the row; clients display `name` and never use a
redacted path as identity. Provider and raw-config reads clear secret fields. Desktop commands are
not changed in general; their trusted local presentation can continue to show
local paths. One-time recovery is stricter across every presentation: REST,
Tauri, and CLI use the service-owned bounded recovery error code and message,
never the underlying path-, SQL-, OS-, or stored-JSON-bearing cause.

DefectDojo and issue-tracker settings use dedicated typed GET/PATCH routes. Their
public DTOs replace secrets, secret environment names, and compose-file paths
with configured-state booleans. An omitted protected patch field means preserve;
replacement and clearing are explicit operations. The service performs the
merge, semantic validation, and atomic private-file write. Generic raw browser
writes are rejected for these sections, preventing a redacted read from becoming
a destructive write. The REST PATCH refuses any replacement or clearing
of `lifecycle.compose_files`: `POST /defectdojo/start` hands those paths to
`docker compose up` on the host, and a compose file can bind-mount the host or
run privileged containers, so only the desktop app or the config file sets
them. It refuses `lifecycle.compose_project` the same way: start and stop act
on the compose project of that name, and with no compose files configured
they take the files from the labels of its containers, so a client that could
name the project could start and stop any compose project on the host. The
browser GUI shows both read-only and never sends them.

Potentially path-shaped Compose project and repository values use a public
`configured`/optional-`value` state. Absolute legacy values produce no value and
no redaction marker; clients must keep, explicitly replace, or explicitly clear
them. Same-directory patch transactions are serialized within one process.

`GET /config/fuzzing` returns the service-validated `FuzzingSettings` policy.
Presentation clients do not reconstruct this policy by parsing redacted raw
TOML and must propagate an invalid-policy error instead of substituting defaults.

## 5. Run Control and Events

Run status, start, and cancellation use service-owned run UUIDs. The web layer
never invents an execution id and never aborts a task as a substitute for
cooperative runtime cancellation. `POST /runs/start` validates the approved
project boundary, delegates reservation and launch to `hf-service`, and returns
`202 Accepted` only after the run row and recovery journal entry are durable and
the cancellation token is registered. Execution continues in a service-owned
task, so disconnecting the HTTP request does not orphan or implicitly cancel the
campaign. Status and cancellation resolve the durable row through service APIs;
missing and inactive runs remain distinct transport outcomes.

The network run-control surface is intentionally limited to harness-backed
user-space engines. Syzkaller remains a trusted-local Tauri workflow because it
accepts kernel, rootfs, SSH-key, and manager-config artifacts and may request
KVM device access; exposing that launch contract remotely would expand the web
threat model beyond approved project paths. Browser mode reports that boundary
explicitly. The REST API likewise exposes exact-id cancellation instead of a
blanket `cancel_all_runs` operation, preventing one client from stopping an
unrelated operator's campaign.

SSE uses a bounded broadcast channel. Oversized events are rejected before
enqueueing. Events are not passed through the section 4 response redaction:
`GET /events` sends each event's JSON as its producer built it, to
authenticated subscribers only. Run events carry the run's absolute
`project_root`, which the browser keys run output by, so redacting them by
key would break that. Free text also reaches the stream unredacted: build and
repair output lines (`fuzz:log`), chat turn steps including tool results
(`chat:event`), approval prompt reasons, and campaign progress. Provider
credentials travel in request headers and are not part of any event payload. A slow subscriber receives a `stream:lagged` event with the number
of dropped messages, then continues from the channel's current position. The
web transport exposes only channels with production producers: run progress,
run lifecycle, stream lag, scheduled-campaign crash notices (`campaign:crash`,
only for projects under an approved root), and (token mode only) chat approval prompts. Run progress and lifecycle events always carry
the service-owned run id. The service emits `running` before execution and
exactly one terminal lifecycle event (`done`, `failed`, or `cancelled`) after
the background task returns.

Some routes have no desktop command because the desktop shell reads the same
data another way; they stay as scripting interfaces: `POST /agents/read` (one
agent definition, as `POST /skills/read` does for skills), `GET /config/sections`
(the names `POST /config/read` accepts), `GET /providers/status` (pool health
and freeze state), and `POST /automotive/diff-captures` (the desktop-only capture
diff). `POST /issues/export` is also served at the legacy `POST /gitlab/issue`.

Every `ClassifiedError` crosses the HTTP boundary through one mapping:
validation is `400`, harness/engine execution rejection is `422`, provider
failure is `502`, sandbox unavailability is `503`, timeout is `504`, and
storage/internal failure is `500`. Handlers do not choose a different status
for the same service error category.

One-time recovery uses its narrower service-owned public mapping:
`not_found` is `404`, `forbidden` is `403`, `conflict` is `409`, `unavailable` is `503`, and
`internal` is `500`. Recovery error JSON includes that stable code and a
bounded message.

## 6. Validation

- Unit tests cover loopback/non-loopback bind decisions and bearer semantics.
- Router tests cover exact-origin preflight, unauthorized responses, and
  redacted config/path DTOs, typed integration preservation, explicit protected
  value updates, and fail-closed integration writes.
- Filesystem tests cover outside-root and symlink escape rejection.
- Run-route tests cover invalid ids, mapped preflight failures,
  missing/inactive runs, event-size bounds, and lag notification. Service tests
  prove a background start returns a queryable durable UUID before mocked
  execution, then exact cooperative cancellation reaches a terminal row.
- `hf-web` depends only on `hf-service`, never on domain/runtime crates.

## Browser event delivery

SSE parsing and subscriber delivery are separate operations. A throwing
subscriber is logged by event name without payload data, and remaining
subscribers and subsequent frames continue on the same connection. Subscriber
exceptions are never retried as raw JSON payloads or treated as transport loss.

The browser cancels and releases each stream reader before reconnecting after
an incomplete event exceeds the receive limit. A response arriving after its
subscription was aborted cannot announce a connection or deliver events to
replacement subscribers.
