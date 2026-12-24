# Patch-to-Proof

Status: **active implementation**. Owner: `hf-service`, with evidence types in
`hf-crash`, persistence in `hf-storage`, sandbox execution in `hf-runtime`, and
rendering in `hf-gui`.

## 1. Goal

Turn a reviewed patch candidate into a durable verification result without
allowing a draft, model response, exported directory, or presentation-supplied
boolean to claim that a finding is fixed.

The first release supports findings produced by AFL++, honggfuzz, and
libFuzzer harnesses of C and C++ targets. Syzkaller verification remains
unavailable because its kernel build, VM reset, and reproducer requirements
need a separate typed workflow. Go native, Atheris, Jazzer, and Jazzer.js
findings are unavailable too: the stages rebuild a C or C++ harness and replay
the reproducer on that program, and each of those runtimes needs its own
build, replay, and finding detection. A draft for an unsupported engine is
refused before it is persisted, with the engine named. An AFL++ or libFuzzer
finding must be minimized first; honggfuzz has no minimizer in the sandbox, so
its retained input is used as recorded. A visible unavailable
result is preferable to reusing C userspace assumptions for a kernel or
managed-runtime finding.

Windows Patch-to-Proof remains unavailable in this release. Evidence assembly
fails closed before draft persistence because Windows does not yet have the
handle-relative traversal required to read a retained reproducer without a
path-reopen race. Positive workflow verification runs on Unix; Windows tests
assert the explicit refusal. A canonicalize-then-open fallback is rejected.

## 2. Feature and Ownership

The subsystem is enabled by the `patch-to-proof` feature, which depends on
`proof-carrying`. `hf-service` owns every workflow transition and all derived
status. REST and Tauri serialize service requests and views. React renders the
view and collects an explicit confirmation; it does not derive verification
from command output or crash fields.

`hf-crash` owns remediation evidence version 3. Version 3 corrects the previous
binary identity model by naming the original binary in the immutable binding
and the patched binary separately in execution evidence. The patched digest is
not known until the approved sandbox build completes and therefore cannot be
copied from the original binding.

## 3. Durable Workflow

`hf-storage` retains one `remediation_operations` row per attempt. The row
contains the immutable binding JSON, exact approval scope, current stage,
terminal evidence, bounded failure information, and an operation-owned artifact
directory.

The allowed states are:

```text
draft -> approved -> running -> verified
                             -> rejected
                             -> inconclusive
```

Only the service draft operation inserts `draft`. Only the explicit approval
operation may transition the exact row to `approved`. Only the execution
operation may claim `approved`, set `running`, and produce a terminal state.
Every transition is compare-and-set in SQLite. Retrying a stale transition
fails rather than overwriting newer evidence.

On startup, a `running` row has no live sandbox process and becomes
`inconclusive` with `interrupted_after_restart`. Draft and approved rows remain
reviewable. Terminal evidence is retained.

## 4. Immutable Review Scope

The binding names:

- finding and run UUIDs;
- original source revision;
- patch text and SHA-256;
- reproducer SHA-256: the minimized input, or for an engine with no crash
  minimizer (honggfuzz) the input as retained;
- approved harness source SHA-256;
- original binary SHA-256;
- pinned sandbox image SHA-256;
- campaign evidence manifest SHA-256;
- retained regression corpus SHA-256; and
- the complete verification specification and its SHA-256.

The specification contains the replay deadline, regression-case ceiling,
follow-up fuzzing duration, memory, CPU, engine, and deterministic seed. The
service resolves it before draft persistence. Approval records a UUID,
operator label, timestamp, and SHA-256 of the complete immutable scope.

Patch paths must be relative source paths. Absolute paths, parent traversal,
backslashes, NUL, version-control metadata, generated output directories, and
empty file names fail draft validation. The patch is applied only to an
operation-owned source snapshot.

## 5. Sandboxed Verification

After durable approval and guardrail authorization, the service performs these
steps through `hf-runtime` with the pinned image and no network access:

1. **Original replay** -- execute the exact retained original binary with the
   exact reproducer of the binding. A harness built around
   `LLVMFuzzerTestOneInput` gets the reproducer as its argument. A harness
   that owns its input loop is fed as every other replay of the service feeds
   it (`crash-triage-design.md`): an AFL++ loop gets the reproducer by name
   and on standard input with `handle_abort=1`, and an `HF_ITER` loop is
   replayed through honggfuzz under the run's per-input timeout. A binary
   that was fuzzed without leak detection (AFL++, honggfuzz, libFuzzer in
   fork mode) is replayed without it, so a leak in the patched target is not
   read as the crash. The reproducer of an out-of-memory finding of libFuzzer
   is replayed under the per-allocation limit of the finding
   (`-malloc_limit_mb`: 1024 MiB, or the run's own limit where that is lower;
   `crash-triage-design.md`), whatever its file is named: a minimized
   reproducer that asks for 1100 MiB exits 0 without it, and the verification
   ended with the original crash not reproduced. The patched and
   retained-corpus replays feed the patched binary the same way; the limit
   belongs to the reproducer and is not passed to a corpus replay. A patch
   that splits one allocation into several below the limit passes the patched
   replay. Memory in use as a whole is measured by the libFuzzer follow-up of
   step 5 alone, which runs under the memory limit of the run. Only an
   observed crash counts as
   reproduction: a sanitizer or engine fault report, or an exit by a fault
   signal (SIGSEGV, SIGABRT, SIGBUS, SIGFPE, SIGILL, SIGTRAP). A SIGKILL
   (exit 137) counts only when the finding is itself a kill at the sandbox
   memory limit. A clean exit, a timeout, a sandbox failure (docker's 125,
   126, 127, or no exit status), or a failing status without a fault report
   makes the result inconclusive, and later steps are skipped. A replay
   through honggfuzz that stopped the input at the per-input timeout is a
   timeout: honggfuzz reports no crash for it, and it is not a clean replay.
2. **Patch and build** -- copy the current staged source snapshot into the
   operation directory, prove that its digest still equals the original source
   revision, apply the reviewed patch with fixed arguments, and compile the
   approved harness. A patch that does not apply or a build that does not
   compile (the tool's own failure status, 1 to 124) rejects the candidate.
   A step the sandbox did not let finish -- a timeout, cancellation, sandbox
   failure, or a kill by a signal -- is inconclusive. The build gets the time
   the approved harness compile gets.
3. **Patched replay** -- execute the patched binary with the same reproducer. A
   crash, observed as in step 1, rejects the candidate. Timeout,
   cancellation, sandbox failure, or a failing status without a fault report
   is inconclusive. Step 4 judges each corpus replay, and step 5 a libFuzzer
   exit status, the same way.
4. **Regression corpus** -- replay a bounded, deterministic ordering of the
   retained starting corpus. An empty set is inconclusive; a crash rejects the
   candidate.
5. **Follow-up fuzzing** -- run the original engine, through its adapter,
   against the retained corpus (read-only) for the approved duration and seed,
   writing into a disposable directory. A new crash rejects the candidate:
   libFuzzer reports it by its exit status, AFL++ and honggfuzz by the crash
   files they save. Missing completion is inconclusive. An input that ran
   past the per-input timeout is no pass either (`follow_up_hung`,
   inconclusive): AFL++ and honggfuzz keep fuzzing after one and exit 0,
   afl-fuzz saving it under `hangs` and honggfuzz only counting it in the
   summary of its log and in its statistics, so the service reads both
   counts, and a honggfuzz run that left neither did not say it ran every
   input to its end (measured 2026-12-24, fuzz-sandbox 0.2.4). Nothing says
   the change caused the hang, so it does not reject the candidate; a
   libFuzzer follow-up a hanging input keeps from finishing ends at the
   sandbox deadline, which is inconclusive too. The follow-up looks
   for leaks only where the run did: AFL++ and honggfuzz turn leak detection
   off themselves, and the libFuzzer follow-up of a run that fuzzed without
   it gets `-detect_leaks=0` and `ASAN_OPTIONS=detect_leaks=0`, because a
   leaking target ends a libFuzzer run with exit 77 under the flag alone
   (measured 2026-12-23, fuzz-sandbox 0.2.4). The libFuzzer follow-up is one
   process, held to the memory limit one process of the run's configuration
   gets (`-rss_limit_mb`, `hf_engine::libfuzzer::memory_limit_mb`: the
   caller's own flag, or the one derived from the run's whole sandbox), and
   never to more than its own sandbox leaves room for. The share a run in
   fork mode gave each of its children is not used: the follow-up loads the
   whole retained corpus into one process that lives as long as the step,
   and a child's share would end a correct change there. The follow-up gets
   the run's own `-malloc_limit_mb` where the run applied one and the
   follow-up, started with leak detection on, can. libFuzzer's default is
   2048 MiB whatever the run was held to, so without the flag a patched
   target that kept more memory in use than the run allowed passed, and one
   above the sandbox limit was killed there with no report. A run without a
   memory limit gets no flag, and libFuzzer's default applies as it did. A
   change that bounded one
   allocation but kept 512 MiB in use in pieces of 16 MiB, for a run held to
   384 MiB, ended verified without the limit and is rejected with it
   (measured 2026-12-24, fuzz-sandbox 0.2.4).

Each command uses an operation-owned writable directory below the managed
workspace. The original run inputs and corpus remain read-only. The service
revalidates retained digests before the first command and the patched binary
digest before every patched execution: the patched replay, each regression
case, and the follow-up run. A patched binary that no longer has its build's
digest, or cannot be read, is not executed, and the stage is inconclusive
(`patched_binary_changed`).

## 6. Evidence and Result Rules

Each stage is `passed`, `failed`, `inconclusive`, or `skipped`, with a stable
detail code and bounded counters. Terminal status is derived in one function:

- any inconclusive required stage makes the attempt `inconclusive`;
- otherwise any failed stage makes it `rejected`;
- all five required stages passed makes it `verified`;
- every other combination is `inconclusive`.

Exact input mismatches fail without mutating the retained row. A completed
verified claim is revalidated from the immutable binding and terminal evidence
whenever it is read.

The Finding Proof Card uses the latest terminal remediation for the finding.
`verified`, `rejected`, and `inconclusive` retain those exact meanings. Draft,
approved, running, missing, feature-disabled, or unreadable data remains
`not_verified` or `unavailable`; it is never converted to a positive result.

## 7. Operator Experience

The selected Triage finding contains a Patch-to-Proof panel:

- bounded unified-diff editor and follow-up duration;
- draft review with immutable digest summary;
- explicit confirmation before sandbox execution;
- durable status and current-stage polling;
- five stage results with evidence references; and
- optional draft-bundle export after persistence.

Closing the application does not lose the operation. A restarted application
shows an interrupted run as inconclusive and allows a new attempt. Pull-request
creation is not part of this phase; a verified result remains a reviewable
handoff until a later, separately approved integration is added.

## 8. Rejected Alternatives

- **Accepting verification booleans over REST or IPC** -- a caller could bypass
  the executor that actually runs the checks.
- **Scanning exported remediation directories** -- mutable files outside the
  indexed workflow cannot supply authoritative state.
- **Using a clean patched replay alone** -- it omits original reproduction,
  regression, and follow-up evidence.
- **Binding the patched binary to the original binary digest** -- a source patch
  normally changes the binary; equality would prove the wrong artifact.
- **Running synchronously from the UI** -- it hides intermediate durable state
  and cannot recover an interrupted desktop session.
- **Host patching or execution** -- all patch application, compilation, replay,
  and fuzzing operate through `hf-runtime`.

## 9. Verification Criteria

- Domain tests reject every identity mismatch and unsafe patch path.
- Storage tests prove compare-and-set transitions, immutable scope, cleanup,
  and interrupted-run recovery.
- Service tests prove command order, read-only original inputs, bounded limits,
  terminal status derivation, and no execution before approval.
- Cancellation, timeout, missing corpus, patch failure, build failure, and new
  crashes produce their documented terminal state.
- A verified result requires matching original replay, patched replay,
  non-empty regression, and completed follow-up fuzzing evidence.
- Finding Proof Card, REST, Tauri, and GUI consume the same service-owned view.
- Feature-disabled builds compile and show fix verification as not verified.
- Tests use runtime doubles and execute no generated harness, target, patch,
  fuzzer, or host process.
