# Run Closeout

Status: **implemented**. Owner: `hf-service`, over retained SQLite closeout records.

## 1. Goal

After a run ends, six closeout decisions should be retained: triage,
minimization, corpus absorption, edge-set capture, disposition derivation, and
a trust report. The steps compose existing service operations. The edge-set step captures the run's
covered AFL map offsets by replaying its retained run-local corpus through
`afl-showmap` against its staged binary; it consumes no other step's output,
reuses a set retained at run end or on demand, and skips runs whose binaries
carry no AFL map. When it has to measure, the replay is put to the approval
gate as the on-demand capture is (`RunFuzzer`, "AFL++ showmap"), after the
checks that need no execution; a refusal is a failed step, which a later
closeout retries. Where nothing can approve (a server with no token, a
command with no terminal and no `HF_AUTO_APPROVE`) the step fails each time
and the run stays unprocessed in the morning summary; the step's error says
where the approval can be given. An on-demand capture does not record the
step: the closeout after it finds the retained set, needs no approval, and
records the step as completed. Failing is deliberate: a skip would record
the set as not needed when it was not allowed. The desktop command and the REST route of a
token-authenticated server carry the operator's consent for that one action,
as the capture's own command and route do.

Closeout runs that chain once per run, records what each step did, and can be
resumed.

## 2. Feature and Ownership

Enabled by the `run-closeout` feature in `hf-service`, which implies
`triage-disposition`, `campaign-trust`, `unreached-surface`, and
`coverage-blockers`. Closeout composes existing service operations and
implements none of their logic itself.

## 3. Durability

Closeout stores one outcome per `(run_id, step)` in the SQLite
`run_closeout_steps` table. This table is separate from the recovery operation
log. Each outcome is committed before the next step begins. A read operation
returns these rows without executing or resuming the chain.

The retained rows let an interrupted closeout resume at the first retryable
step without repeating successful triage, minimization, or corpus absorption.
Reading the chain never resumes it.

Schema 3 retired the coverage and blocker steps. They were always recorded as
skipped: exact run-bound source coverage is not available at closeout, and
current-workspace coverage is never attributed to an old run (run-bound
function coverage is shown separately in Run History). Storage migration 0050
deletes their retained rows and any trust result that was blocked by them or
recorded after a legacy completed coverage step, so the next closeout
recomputes that verdict on the current ladder.

## 4. Step Outcomes

Four, all recorded:

- **`Completed`** -- with a reference to what the step produced.
- **`Skipped`** -- with a reason code. A run with no crashes skips minimization,
  and that is a correct outcome, not a failure.
- **`Failed`** -- with a `ClassifiedError`. A failed step does not abort the
  chain by default; steps that do not consume its output still run.
- **`Blocked`** -- with the failed dependency. It is nonterminal and is retried
  after that dependency succeeds. Legacy dependency-failure skip records decode
  to this value.

The distinction between `Skipped` and `Failed` is load-bearing. A closeout
reporting "minimization did not run" without saying whether there was nothing to
minimize or minimization broke is not worth reading.

## 5. Step Order

Fixed, by data dependency:

1. **triage** -- attributes origin and produces crash records.
2. **minimize** -- reports minimization already performed during triage and is
   skipped when triage retained no crashes; it does not run a second minimizer.
3. **corpus absorb** -- folds run inputs into the retained corpus.
4. **edge set** -- retains the run's covered AFL map offsets (measured by
   replaying the run-local corpus through `afl-showmap`), reusing the set when
   one was already captured at run end or on demand. It consumes nothing, so a
   failed triage or absorb never blocks it; a run without an AFL-instrumented
   binary or with its staged corpus gone skips with the reason.
5. **disposition** -- consumes triage output and any remediation records.
6. **trust report** -- consumes every prior step and is therefore last.

The trust report is last on purpose: it audits the closeout that produced it,
so a step that failed appears as an `Unavailable` gate rather than being
silently absent.

Only terminal campaign runs (`Done`, `Failed`, or `Cancelled`) are admitted.
Runs without a retained harness-backed target scope, including current
syzkaller records with no `FuzzRunConfig`, are read as unavailable with a
service-owned reason and cannot start closeout.
The retained target project must agree with the run project; a run cannot use a
harness or target owned by another project to start closeout.
Replay and closeout resolve the retained workspace selector from the exact stored
target. When the run records a seed-corpus path, it must match exactly the
service-computed corpus path for either the bare symbol or its relative-file
qualified selector. A nonmatching path is a named validation error, never an
execution root. Missing seed-corpus provenance retains the legacy bare-symbol
selection; normal target ambiguity checks still apply. Imported Work Order runs
therefore retain their file-qualified workspace through closeout and replay.
Run-evidence deletion uses the same resolver before it removes either database
rows or managed files.

The resolver compares the two service-computed locations in deterministic
bare-then-qualified order. This explicitly supersedes the earlier requirement
that exactly one computed location match: workspace names append only eight hex
digits of the selector digest, and this bounded retained-run fix preserves the
existing deterministic precedence instead of adding collision handling to that
broader workspace naming scheme. Both candidates still come from the exact
retained target; an arbitrary or nonmatching retained path is refused. No
practical collision has been demonstrated; truncated-digest collision handling
remains an explicit workspace-naming limitation.
An exclusive per-run file lease covers the complete closeout pass, including
calls from independent service containers. The closeout executor does not hold
a workspace lease because composed operations acquire their own workspace and
target leases.

## 6. Rejected Alternatives

- **An in-memory step loop** -- section 3.
- **Aborting the chain on the first failure** -- a failed corpus absorption
  should not prevent disposition derivation, which does not consume it.
- **Running closeout automatically at run end** -- closeout performs sandboxed
  work, and starting sandboxed work without an approval surface contradicts
  ENGINEERING_PROTOCOL.md 2.12. Closeout is offered when a run ends; it is invoked
  deliberately. Evidence collection that is part of the run's own authorized
  execution is a different thing and stays at run end: the edge-set replay and
  the terminal function-coverage export run under the run's own sandbox
  profile and approval scope, best-effort, and are journaled rather than
  failing the run. A run the operator stopped does not start the edge-set
  replay, and a Stop that arrives during it abandons it, so the Stop is not
  held up by a replay of up to ten minutes; the closeout `EdgeSet` step
  measures that run later.
- **Adding new analysis inside closeout** -- closeout composes; any new analysis
  is its own subsystem with its own design.
- **A single combined result document** -- each step already persists its own
  output; a merged copy would be a second home for the same meaning.

## 7. Verification Criteria

- A closeout interrupted mid-chain resumes at the first non-terminal step.
- A service process terminated immediately after committing a step outcome
  retains that outcome; a fresh service resumes with the next step and does
  not execute the completed step again.
- A run with no crashes records minimization as `Skipped` with a reason, not
  `Failed`.
- A failed step does not prevent later steps that do not consume its output.
- The trust report step observes the outcomes of the steps before it.
- Retrying a changed earlier outcome refreshes the trust report and releases
  retryable blocked dependents.
- Unknown retained step or outcome values fail as durable-data errors and never
  trigger work.
- Reading retained state and reading campaign trust invoke no runtime or
  provider operation.
- After migration 0050, no retained coverage or blocker row remains, and no
  trust result that depended on one is shown.
- Re-running a completed closeout is a no-op that reports the retained result.
- An AFL++ run with staged corpus evidence records its covered edge set exactly
  once; a later pass reports the retained set without re-measuring, and a run
  whose binary carries no AFL map skips the step with the engine named.
