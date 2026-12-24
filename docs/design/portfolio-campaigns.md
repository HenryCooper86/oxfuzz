# Portfolio Campaigns -- Design

## Goal

Fuzz a whole project on autopilot. A scheduled campaign points at a project
*folder* (independent of any "active project" in the GUI) and rotates through
every promoted target in it, under a global concurrency cap and a per-campaign
budget, auto-reporting and notifying when it finds crashes.

## The one constraint everything bends around

A scheduled campaign only ever runs a **human-promoted** harness. `run_campaign`
(`hf-service/src/container.rs`) refuses anything else -- generation, smoke, and
promotion are deliberately human steps (ENGINEERING_PROTOCOL.md 2.5/2.12). Portfolio campaigns
do not weaken this: they only ever select from `schedulable_targets`, which
returns promoted harnesses. "Choose the folder and target and run" means *choose
among what a human already approved*, not generate-and-run.

## Model

`CampaignParams` (`scheduler.rs`) is backward-compatible; old `schedules.json`
loads unchanged:

| field | meaning |
|-------|---------|
| `project` | absolute path (canonicalised at creation -- a relative path hashes to the wrong workspace) |
| `target: Option<String>` | `None` = portfolio (rotate all promoted targets); `Some` = one target. An old bare-string `target` deserialises to `Some`. |
| `engine` | required for a single-target campaign (creation refuses an empty engine with a pinned target); a portfolio runs each promoted harness under its own engine |
| `lang` | the promoted harness's language, shown in the campaign list; creation refuses an unknown language. Each fire runs in the language of the harness it picks, so this field never selects how a target is discovered or built. Absent in old schedules, it loads as `c`. |
| `duration_secs` | one target's fuzz-run length |
| `max_runs` / `max_total_secs` | budget (either, both, or neither) |
| `schedule_id` | injected at creation so the headless dispatcher -- handed only the constant workflow kind -- can key per-campaign state |

## Runtime state -- JSON sidecar, not a DB table

Rotation cursor and budget consumption live in `campaign_state.json` beside
`schedules.json`, via `campaign_state::CampaignStateStore`. **This is deliberate.**
The state is private to the scheduler and is updated atomically with its
schedule definitions, so storing it alongside those definitions keeps one
durability boundary. Shared application data remains in `hf-storage`, whose
single `Store::connect` initializer applies forward-only SQL migrations without
archiving a user's database.

`record_success` advances the target cursor once after a successful campaign
outcome, adds every completed fuzz iteration to `runs_done`, and adds measured
wall-clock campaign work to `secs_done`. A fire that failed after it fuzzed, or
that the user cancelled, is charged the same way for the iterations it started
and the time it ran, and moves the cursor on (`record_failed_fire`): a
schedule cancelled every time would otherwise never reach its budget. A fire
that failed or was cancelled before it fuzzed, and a skipped fire, consume
nothing. Deleting a schedule forgets its state. Deleting a recurring schedule
cancels its run in flight; the run of a one-time occurrence finishes. Either
way the late result does not re-create the deleted schedule's state, and its
crashes get no report draft, DefectDojo push, alert or notice, because the
schedule that would own them is gone: they stay stored and show in triage and
in the findings list.
A per-schedule dispatch permit covers reading this
state, executing the campaign, and persisting its result; overlapping fires for
that schedule skip rather than reuse an uncharged allowance. Different schedules
still run concurrently under the global cap.

Each fire passes at most the remaining run count to the campaign operation.
When a time budget is configured, the operation checks the remaining elapsed
allowance before every iteration and caps that fuzzer's requested duration to
the remaining whole-second budget. Elapsed time is measured in completed seconds,
matching the persisted counter and engine duration setting; a one-second budget
therefore permits a one-second run despite fractional setup time. Zero remaining
seconds ends the loop. Qualification,
triage, cancellation, and teardown may finish beyond the time allowance; this
success budget is not a hard process deadline. Refinement is skipped once time
is spent. Work that ended without a record is not charged: a dispatch task
aborted by a newer fire, by stopping the scheduler or by quitting the app
drops its future before anything is written. A strict resource-spend budget
would require durable reservations and separate attempt accounting.

Both `campaign_state.json` and `schedules.json` use same-directory temporary
files, file `fsync`, atomic replacement, and parent-directory `fsync`. A missing
file is an empty initial state; an unreadable or corrupt existing file is a
startup error and is preserved for recovery instead of silently resetting
budgets or schedules.

## Each fire (`FuzzCampaignDispatcher::dispatch`)

1. **Budget.** Spent -> record one skip, pause the schedule (via a `Weak<SchedulerManager>`, fire-and-forget so it cannot re-enter the store lock), return.
2. **Authorization.** While the scheduler is disarmed, the fuzz-run approval is asked once before any target work: if the environment gate declines it too, the fire is skipped with the reason "scheduler not armed", so the rotation cursor does not move and no discovery or seed generation runs. A one-time schedule's occurrence was already admitted to the dispatcher, so like any skipped one-time dispatch it becomes recovery-required rather than consumed as failed. With `HF_AUTO_APPROVE` set, a disarmed scheduler still runs campaigns.
3. **Concurrency.** `ConcurrencyGate::try_enter` (a resizable CAS-guarded counter). Full -> skip this fire. Skipped, never queued: a short interval over long runs would otherwise pile up unbounded background work.
4. **Rotate.** `schedulable_targets(project)` -> `priority_order` (highest `fit_score` first) -> `rotate(cursor)` picks this fire's target. A single-target campaign narrows to its one target first.
5. **Run** one promoted target through `run_campaign` (engine + language from the harness, never a guess), then atomically record the successful outcome's actual iterations and measured duration. A failed outcome leaves budget state unchanged.
6. **On crashes:** best-effort auto-report (a "Needs Review" report draft), DefectDojo push if configured, and a `CampaignNotice` to the notifier. Failures here are logged, never fatal. This follow-up runs even when recording the outcome fails; the fire then still reports that its progress could not be persisted.

The pure pieces -- `priority_order`, `rotate`, `budget_skip_reason`, the state
store, the gate -- are unit-tested; `schedulable_targets` and the scheduler
surface are integration-tested.

## Concurrency setting + notifier

- The **active fuzz-campaign limit** is persisted in the sidecar and applied
  live to the campaign gate; `CampaignScheduler::{max_concurrent,
  set_max_concurrent}` expose it. A fire that cannot enter this gate is skipped
  instead of queued.
- The **scheduler workflow-dispatch limit** comes from
  `SchedulerConfig.max_concurrent_executions` at scheduler startup. It bounds
  manager-owned workflow tasks and is intentionally separate from the live
  campaign gate.
- Every active fuzz run holds one workflow-dispatch slot and one campaign-gate
  slot, so the effective maximum number of concurrent fuzz runs is the minimum
  of those two limits. `CampaignScheduler::concurrency_limits` returns the
  read-only `CampaignConcurrencyLimits` DTO with
  `active_fuzz_campaign_limit`, `scheduler_workflow_dispatch_limit`, and
  `effective_max_concurrent_fuzz_runs`. Presentation layers must show the two
  controls with these distinct meanings rather than presenting either one as
  the sole global cap.
- The crash notifier is a late-bound slot (`Arc<Mutex<Option<..>>>`): the desktop
  shell only has an `AppHandle` to emit with *after* the scheduler is built, so
  it calls `set_notifier` in Tauri `setup()` to emit `campaign:crash`. CLI/web
  pass `None`. Mirrors the DefectDojo autostart `on_status` pattern.

## Restart and shutdown durability

Every changed `Schedule`, including `last_fire`, is written back to
`schedules.json`. Existing recurring schedule definitions whose cursor predates
this persistence are repaired once from persisted execution history before
recovery is planned. One-time recovery instead loads and validates occurrence
receipts before planning, then reconciles a stale JSON cursor from the durable
receipt timestamp; terminal execution history may have been cleared.

Only one-time triggers use permanent SQLite occurrence receipts. Their admission
first checks global and schedule-specific journal health before any hourly or
other preflight that can mutate the cursor or execution history. Its durable
admission order is receipt+pending transaction -> JSON `last_fire` -> tracked
task -> running transaction -> dispatcher -> terminal transaction. A 60-second
owner lease renews every 15 seconds. Expired non-terminal receipts require
acknowledgement as cancelled and never retry automatically. Recurring schedules
do not use occurrence APIs. SQLite unique constraints, not process-local
scheduler locks or the JSON write mutex, are the cross-process admission
authority. Retrying work requires a newly created one-time schedule with a new
schedule identifier. Acknowledgement cursor reconciliation shares the
service-local mutation-admission boundary with remove and enable/disable,
re-reads the current definition under that boundary, and advances only its
cursor; a removed definition stays absent and a current enabled state is
preserved. An exact terminal transition remains receipt-idempotent after
terminal history clearing only when all permanent receipt metadata matches; the
replay never recreates cleared execution history.

Recovery creates compact batches rather than filling the trigger channel before
its receiver exists. `Skip` advances to the latest due occurrence without
dispatching, `CatchUp` queues one occurrence, and `Backfill` lazily submits every
missed occurrence through the bounded channel. Backfills serialize per schedule;
the scheduler-wide semaphore bounds active workflow execution.

For catch-up and backfill, a compact recovery checkpoint is persisted in the
schedule before submission. It records the original batch and its target cursor,
and remains until every occurrence reaches a terminal execution state. Normal
time evaluation is held until the recovered occurrences are admitted, then uses
the batch's target cursor to avoid generating them again. Newly due occurrences
follow the configured concurrency policy. Explicit triggers remain available.
If the process stops before checkpoint removal, it
restores the recorded batch and requires a new arm decision. This gives
at-least-once execution: an interruption can cause already completed occurrences
in the batch to run again. A cancelled or unrecorded occurrence cannot clear the
checkpoint. A persistence error leaves the schedule held and is logged rather
than discarding recovery work. Skip policies have no checkpoint and advance
their cursors immediately.

Recovery dispatch requires its pending execution record in SQLite, and clearing
the checkpoint requires terminal execution history there. If SQLite is not
configured or a history write fails, the checkpoint remains pending and the
affected schedule stays held; other schedules continue. This avoids executing
unrecorded recovered work or reporting it as durably complete without evidence.

The scheduler retains every spawned workflow task. `stop` first stops trigger
production and queue consumption, then aborts and joins active campaign tasks and
reconciles recurring execution records from `Running` or `Pending` to `Cancelled`.
This includes reservations recorded before interrupted dispatch-task creation.
The recorded trigger identifies recurring work even if its schedule was removed.
One-time executions never enter that generic sweep: cancellation uses the paired
terminal receipt-and-execution transaction; a failed terminal transition leaves
the receipt non-terminal for acknowledgement after its lease expires.
The service-level `CampaignScheduler::stop` exposes this lifecycle operation.

Event matching prepares only matching triggers while the schedule store is
borrowed, then releases the store before awaiting queue capacity. The event
bridge remains serialized across preparation and sending, and consumes debounce
windows only for successful sends.

## Schedule policy enforcement

`SchedulerConfig` is resolved by `hf-service` at scheduler startup. Its global
workflow-dispatch cap bounds active scheduler tasks, its history limit applies
per schedule (zero means unlimited), and its missed-fire/concurrency defaults
are materialized when a schedule omits an override. Per-schedule policies are
enforced before a workflow starts:

- `allow` permits overlapping executions;
- `skip_if_running` records a visible skipped execution;
- `queue` preserves trigger order and serializes the schedule;
- `cancel_previous` cancels and records the displaced execution before starting
  the newer one;
- `max_executions_per_hour` is a rolling one-hour admission limit over started
  executions plus all live queued reservations, including historical backfill;
  policy skips and executions whose dispatcher skipped the workflow do not
  consume it.

Queued work remains `Pending` until it owns both its per-schedule queue position
and a global execution slot. Pending/running rows and started rows still needed
by the rolling-hour limit are protected from history pruning; the configured
display-history cap is restored as those rows finish or age out.

A newly created cron schedule waits for the first calendar occurrence strictly
after its creation time. Recovery uses that same starting point and applies the
configured missed-fire policy only to occurrences that were actually due.
Re-enabling a cron schedule advances its cursor to activation time; re-enabling
an interval schedule that missed occurrences while disabled advances its cursor
to the latest missed occurrence, keeping its interval grid. Disabled periods are
not implicitly replayed. Interval schedules retain their immediate first-fire
behavior, including one that is enabled for the first time. Operator and persisted intervals must be positive and
representable as a Chrono duration; next-date calculation is checked and an
unrepresentable future occurrence is never dispatched.

Cron values may be created as `CRON_TZ=<IANA zone> <five-field expression>`.
The zone is validated at creation, persisted in `TriggerConfig`, and used by
normal evaluation and recovery. Recovery advances through actual cron calendar
occurrences, so month boundaries and daylight-saving transitions are not
approximated as fixed UTC intervals. Legacy unknown zones remain fail-safe UTC
with an operator warning.

## Parameter resolution and event triggers

Before every dispatch the manager resolves the schedule's `parameter_values`
through `hf-scheduler::params`: schema defaults (none today -- an empty object)
-> static schedule overrides -> trigger-time expressions. Supported
expressions: `{{ trigger.time }}`, `{{ trigger.type }}`,
`{{ execution.sequence }}`, and `{{ event.payload.<field> }}`. An expression
that cannot resolve (unknown name, missing event field) **fails the dispatch**:
a `Failed` execution is recorded with the reason and the fire cursor advances,
so a broken template is loud once per fire instead of silently leaking a raw
`{{ ... }}` string into a campaign.

Event-driven schedules (`TriggerConfig::Event`) fire when the service emits a
matching event, not on the evaluation tick. The events the service genuinely
has today:

| event type | emitted at | payload fields |
|------------|-----------|----------------|
| `crash.found` | triage completion with classified crashes (`triage_run_record_inner`) | `project`, `target`, `run_id`, `crashes` |
| `run.completed` | fuzz-run termination, success or cancellation (`run_fuzzer_with_started`) | `project`, `target`, `run_id`, `engine`, `edges`, `execs`, `crashes`, `termination` |
| `run.failed` | a *started* fuzz run terminating with a failure, including one the sandbox wall-clock cap stopped (stored `Failed` with its evidence kept) | `project`, `target`, `run_id`, `engine`, `error` |

`ServiceContainer` holds a late-bound, clone-shared `Weak<SchedulerManager>`
slot that `CampaignScheduler::try_start` binds; every surface built from that
container (scheduled or interactive) emits through `SchedulerManager::
emit_event` -> `EventBridge` -> the normal trigger queue, so event fires get
`last_fire`, history, and policy enforcement exactly like cron fires. Errors
before a run becomes durable are rejections and emit nothing. An optional
payload `filter` (glob on a payload field, e.g. `payload.target` = `parse_*`)
and `debounce_secs` narrow and collapse fires. The trigger itself comes from
`parse_trigger("event", "<type>")`; unknown event types are rejected so a typo
can never arm a schedule that can never fire.

## Optional schedule settings

`CampaignScheduler::try_create_with_options` takes `ScheduleOptions` alongside
the trigger; every surface forwards its fields unchanged.

| setting | applies to | validation at creation |
|---------|------------|------------------------|
| `debounce_secs` | event triggers | at most `MAX_EVENT_DEBOUNCE_SECS` (86400) |
| `filter_field` | event triggers | given with `filter_pattern`; a dot path below `payload` |
| `filter_pattern` | event triggers | given with `filter_field`; compiles with the same glob builder that matching uses |
| `max_executions_per_hour` | every trigger | absent or 0 means unlimited |

Debounce or a filter on any other trigger is a validation error rather than
being ignored. A filter that could never match is an error too, because at run
time it would only look like a schedule that never fires. Schedules already in
`schedules.json` load unchanged. `CampaignView` returns the stored values.

## Layering (ENGINEERING_PROTOCOL.md 2.9 -- all logic in hf-service)

| Layer | Location |
|-------|----------|
| State + gate | `hf-service/src/campaign_state.rs` |
| Campaign logic | `hf-service/src/scheduler.rs` (`CampaignParams`, dispatcher, `CampaignScheduler`) |
| Target set | `container.rs::schedulable_targets` (`SchedulableTarget` gains `fit_score`) |
| CLI | `hf-cli`: `schedule create --target ""` (empty = portfolio), `--max-runs`, `--max-total-secs`, `--debounce-secs`, `--filter-field`, `--filter-pattern`, `--max-executions-per-hour` |
| Web | `hf-web`: `POST /schedule` (target optional + budget + optional schedule settings), `GET/POST /schedule/concurrency`, `GET /schedule/concurrency/limits` |
| Tauri | `commands.rs`: `schedule_create` (target `Option`, budget, optional schedule settings), `schedule_concurrency_get/set/limits`; notifier bound in `lib.rs` setup |
| GUI | Automation view: folder picker, scope toggle (all/single), budget inputs, hourly limit, event debounce and filter, editable active-campaign cap plus read-only dispatch/effective limits, per-campaign progress; `campaign:crash` toaster in `App.tsx` |

## Non-goals

- No autonomous harness generation/promotion -- the safety gate is the point.
- No queuing of blocked fires -- skip and record why, so it stays visible and bounded.

## Read-only schedule preview

Each `CampaignView` carries a service-produced `preview` with up to three
scheduling opportunities, the effective timezone, any legacy timezone fallback,
and remaining successful-run/time allowance. Desktop and HTTP return the same
DTO through their existing list/create/update responses; rendering formats the
returned instants but does not calculate schedule rules.

The preview uses the evaluator's current persisted cursor and calendar parser.
New cron schedules start after creation; intervals are initially due now. An
overdue trigger is labelled due at the next scheduler tick, followed by future
calendar occurrences. Interval occurrences follow the grid of the cursor: a fire
handled after its due time advances the cursor to the latest due occurrence, not
to the dispatch time, so the cadence does not drift with tick or dispatch
latency, and live firing agrees with the occurrences recovery computes after a
restart. Projections after an overdue interval opportunity therefore continue
from the latest due occurrence that fire advances the cursor to, not from the
displayed tick time. A one-time schedule
has at most one opportunity; an event schedule has no predicted timestamp.

Recovery-required and consumed one-time schedules have no opportunities. An
exhausted budget or a paused schedule also has no opportunities. Remaining
allowances saturate at zero; absent limits remain explicitly unbounded. An
invalid retained trigger or undecodable campaign parameters produces an
unavailable preview. Legacy unknown cron zones display effective UTC and a
fallback notice, matching the evaluator's existing behavior.

This is a bounded calendar preview, not a reservation or a forecast of completed
work. It does not expand recovery queues, allocate future budget across fires,
or promise that concurrency, policy, or recovery admission will permit a run.
Reading a preview never dispatches or advances a schedule.

## Scheduler runtime status

Automation polls a service-owned runtime status alongside its schedule list.
Running requires both the long-lived trigger evaluator and executor tasks to be
alive. A finished task in a started runtime is failed even if its sibling is
still alive. Startup, stopped loops, missing scheduler, and disarmed execution
are displayed separately. The recovery producer is finite and its normal
completion does not mark the runtime failed. Failure directs the operator to
inspect service logs and restart the service; the UI never silently rearms or
restarts work. While the runtime is running, Automation offers an explicit
**Authorize scheduled runs** action (confirmed before it is sent) and
**Withdraw authorization**. The desktop shell calls the scheduler's `arm` and
`disarm` through `schedule_arm` / `schedule_disarm`; the browser build uses
`POST` / `DELETE /schedule/arm`. Both reply `{ "armed": bool }`. While
armed, the campaign dispatcher's approval gate
(`hf_service::scheduler::run_approval`) approves the fuzz run of an
already-approved harness; disarmed, or for any other action, the decision
falls to the environment gate. Arming is therefore what lets a scheduled
campaign execute, not only what releases recovered work. This reports loop liveness, not successful dispatch or quiescence
of campaigns during shutdown.

Automation refreshes the service snapshot after schedule and authorization
changes and after clearing history. That refresh supersedes older polls, so a
late pre-change response cannot restore obsolete controls. History clearing
renders the retained rows returned by the service, including protected
nonterminal one-time executions. Target lookup failures are shown as failures,
not as evidence that no approved targets exist. Invalid numeric form values
are rejected before submission; the displayed duration and budget are never
silently replaced with a previous value or a minimum allowance.

## Event cascade budget

`scheduler.max_event_cascade_depth` bounds the number of event-generated links
following an external or time-triggered dispatch. The default is eight; zero
allows external/time roots but rejects events generated by a scheduled dispatch.
Depth is execution context, not a user parameter or an event-payload field.
Incoming events and fired triggers carry it explicitly. A scheduled producer's
event increments the current depth; direct self-trigger suppression remains.

The manager rejects excessive depth before any workflow dispatcher or fallback
executor starts, and persists a skipped execution with the attempted depth and
reason. Accepted dispatches retain their depth in request evidence and scope it
over the workflow future. Service health-monitor tasks capture and restore both
schedule identity and depth across spawning and final assessment. Two schedules
that emit matching events therefore cannot reset each other's budget. Time and
operator events start at zero. Recovery of time occurrences starts a new root;
event triggers are not reconstructed from old payloads on restart.
