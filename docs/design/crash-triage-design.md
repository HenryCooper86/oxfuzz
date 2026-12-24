# Crash Triage Design

Status: **draft**. Owner: `hf-crash`.

## 1. Goal

Ingest crash artifacts from a fuzz run, deduplicate, minimize, and produce a
draft bug report for human review.

## 2. Crash

```rust
pub struct Crash {
    pub id: Uuid,
    pub run_id: Uuid,
    pub target_id: Uuid,
    pub input_path: PathBuf,
    pub stack_signature: String,   // sha256 of top-N frames
    pub kind: CrashKind,           // Asan | Ubsan | Segv | Abort | ...
    pub summary: String,
    pub minimized: bool,
    pub bug_report: Option<BugReport>,
    pub casr: Option<CasrReport>,  // exploitability, when CASR ran
    pub origin: CrashOrigin,       // Target | Harness | Runtime | Unknown
}
```

## 3. Pipeline

1. **Ingest** -- classify filenames with the producing engine's contract and
   scan only a bounded number of regular, non-symlink artifacts. AFL++ accepts
   entries below instance `crashes/` directories except `README.txt`;
   honggfuzz accepts `SIG*.PC.*`; libFuzzer-family engines accept their known
   `crash-`, `leak-`, `timeout-`, and `oom-` prefixes. Coverage corpus files,
   reports, metadata, and unknown names are not crash evidence.
2. **Classify** -- parse sanitizer log / engine log -> `CrashKind` + stack,
   and from the same read, which layer the fault lies in. oxfuzz's harnesses are
   LLM-authored, so a fault inside the harness is an expected failure mode
   rather than an unusual one; without this every downstream artifact presents a
   harness bug as a finding about the project. The verdict keys on the first
   non-runtime frame: an ASan frame `#0` is the faulting access, so a target bug
   reached through the harness still reports `#0` inside the target, and only a
   fault whose innermost non-runtime frame is the harness is a harness defect.
   Classification uses names oxfuzz itself writes -- the harness source is
   always `harness.<ext>` and the engine entry points are fixed -- so it is a
   lookup, not a heuristic. A report with no symbolized frames is `Unknown`
   rather than guessed.
   Atheris, Jazzer and Jazzer.js report through the trace their runtime prints,
   and `hf_crash::managed` reads it when the log holds no sanitizer frame: the
   last Python traceback, the frames of the exception Jazzer reports (not of
   its cause), and the frames below a Jazzer.js report. A frame is the
   project's when its file lies below the sandbox mount `/work/`; the run's
   retained copy (`/work/runs/<id>/input/source-context/`) and the mount are
   removed, so the path is the one below the project. The generated harness
   (`harness.py` or the extensionless harness script, `OxfuzzFuzzTarget`,
   `/tmp/oxfuzz-harness.mjs`) is the harness; the interpreter, the JDK, Node.js
   internals, `atheris`, `com.code_intelligence.jazzer` and `@jazzer.js` are the
   runtime. The innermost project frame is the finding's location, and the first
   frame outside the runtime decides the origin, as for a sanitizer's frames. A
   Java stack trace names a class and a file name, so the frame carries the
   package path (`com/example/Codec.java`); triage replaces it with the one
   retained source file that ends with it, and keeps it when none or several
   do. The program writes an exception's message, so a line is a frame only in
   the exact form the runtime prints, the frames are the last unbroken run of
   the report, a traceback cut off before its exception line is not read, and
   a trace longer than 4096 lines is not read. A missing frame costs a
   location; a wrong one would misplace the finding. Go traces are not read
   this way yet.
   A replay that ends without a fault marker, for an input whose engine left no
   report, titles the finding with that fact. The program's ordinary output is
   not a title: libtiff prints an IO error for every malformed file.
   From the same log, triage keeps what the sanitizer measured
   (`hf_crash::fault_facts`, `Crash.fault`): the access and its size, the memory
   object's kind, size, name and position relative to the address, and the
   project frames of the access, the allocation and the free. For a managed
   trace the facts are the exception's type (or the bug detector's title) and
   the project frames down to the harness, at most four; they are the finding's
   stored stack. It then copies a
   few source lines around each of those sites from the sources the run retained
   (`runs/<id>/input/source-context`, kept as `Crash.source_excerpts`). The
   project and the target's shared workspace can both change before anyone reads
   the finding. A run that retained no sources gets no excerpt. Facts and
   excerpts are taken again after minimization, because a smaller input faults
   at its own sizes. Both are absent on older records; the facts are then read from
   the retained reference log. A sanitizer reports the first invalid address,
   not where a bulk operation began, so no text states an overflow length.
3. **Dedup** -- group by `stack_signature`; keep one representative per group.
   An abort is raised in libc and reported from libFuzzer's handler, and so is
   every Rust panic, so its signature is made of the innermost frames outside the
   runtime (the toolchain, Rust's standard library and the fuzzer's driver). An
   allocation above libFuzzer's limit is reported from libFuzzer's allocation
   hook, and is signed by the same kind of frames: two places of a program
   that trust a length are two findings. A
   saved finding is matched by its crash file when its signature changed.
   A leak is signed by the same kind of frames of the first leak in the report, at
   most four, from a replay log and from a CASR report alike. CASR's crash line and
   its clusters are not used for leaks: a project that allocates through its own
   wrapper has that wrapper's line in every leak. Callers behind more than three
   wrappers are not told apart.
4. **Minimize** -- call `engine.minimize` (afl-tmin / libFuzzer `-minimize_crash`).
   libFuzzer judges each candidate by starting the binary again with the
   flags it was given itself, so its minimizer runs under the flags and the
   environment of the replay (`CrashReplay::minimizer_flags`,
   `minimizer_env`): the per-allocation limit of an out-of-memory finding,
   and the leak setting of the run.
5. **Draft report** -- LLM produces a bug report: title, summary, repro steps,
   stack, severity guess, root cause, and suggested fix. The prompt
   (`hf_prompt::render_bug_report_prompt`, version 3) shows the measured fault
   with its source and the input bytes, and the code under test: the target's
   definition and the project's own callers. It asks for one cause derived from
   that evidence, or none. When the crash has no stored excerpt, the source
   lines around the faulting line are read from the project instead (the log's
   innermost project frame, else CASR's crashline; `/work/` maps to the project
   root, read with containment checks). It carries the
   fault origin, CASR crash class, crashline and normalized frames, and the
   log fenced and bounded as untrusted output. The run's harness is labelled
   as the driver, not the code under test; the dedup hash is not sent. The
   prompt is retained in `crash_report_drafts` before dispatch and the
   response after, so a report is reconstructable from durable state. Every campaign report also carries a deterministic
   `CASR Vulnerability Verdicts` section. It records CASR's exploitability
   classification for every target finding, or states that CASR evidence is
   unavailable; it does not treat that classification as independent proof
   that the crash is a target vulnerability.
6. **Verify (advisory)** -- on request, and after a CLI triage, a model judges
   whether a real caller could trigger the fault. The prompt
   (`hf_prompt::render_crash_verify_prompt`) holds the measured fault, the replay
   counts, the conclusive control replays, the run's harness, the target's
   definition and the project's callers, and asks for the precondition the
   harness breaks, if any. The prompt and the raw reply are retained in
   `crash_verify_drafts`. Every reader parses the newest reply from there, so a
   verdict outlives the view that asked for it. Two rules bound it: a replay
   that ran overrides the model's opinion on reproducibility, and a verdict that
   calls the crash genuine while blaming the harness is reduced to low
   confidence. It never changes a disposition, an export, or a hold.
7. **HITL** -- human reviews, edits, and approves/closes.

### Interactive crash scans

`scan_crashes` classifies and persists findings without minimization or model
requests. AI report composition and verification are explicit follow-up actions;
existing automated `triage` callers may still request enrichment through their
AI policy. Scanning must never call a provider, even when one is configured.

Each scan has a caller-selected UUID and service-owned cancellation registration.
Progress identifies the scan and retained run, phase, elapsed time, input count,
and completed replay count when known. An explicit collection-limit flag warns
when retained inputs exceed the bounded pass; completion never implies every
retained crash was examined. CASR progress is reported from its own
completed-input messages; an unknown count is not a fabricated percentage.
The UI subscribes before starting and ignores events for other scans. Stop
remains pending until the sandbox is reaped. Early cancellation is remembered
briefly in a bounded registry and also interrupts workspace-lock waits.

Cancellation and the five-minute scan deadline signal the runtime token rather
than dropping an active sandbox future. Completed CASR reports or fallback
classifications are persisted before returning a cancellation; partial results
are explicitly labelled. The original run evidence remains read-only.

Non-AFL inputs staged for CASR use stable opaque `crash-<id>` names, preventing collisions and debugger
argument metacharacters. Report resolution reverses that staging name and the optional `.gdb` suffix to
recover original input provenance. CASR stack frames also feed the shared fault-origin
classifier; unresolved `??` frames cannot establish target attribution. CASR runs with bounded worker count and
per-input timeouts. Sandbox image 0.2.2 patches gdb-command 0.7.8 to drain both output
pipes while waiting, with bounded capture, and to reap GDB on timeout; otherwise
a symbolized stack plus process mappings can fill a pipe and falsely time out.

### Which image a scan replays in

A run records the sandbox image it was fuzzed in. CASR and the scan's own
replays run the run's binary in that image while it is still on the machine:
the binary was built there, against its libraries, and the configured tag may
name another image after an update. The image is looked up once per scan. One
that has been removed is not named, because a sandbox command that cannot
start is not a replay that found no fault; the scan then runs on the
configured image, as it does for a run from before the image was recorded.
Minimization and the confirming replays already ran in the recorded image.
The tools of that image are the ones that run, its CASR included: an image
from before a CASR fix behaves as it did then, and where its CASR gives no
result the scan falls back to its own replay, in the same image.

### Re-triage when replays cannot run

A replay that never started (the run's pinned sandbox image is gone, the daemon
is down) is not evidence against a finding. Re-triage then keeps the earlier
reproduction record and the minimized input, and the report says how many
replays could not run instead of counting them as clean.

## 4. Finding Evidence

`hf_service::finding_evidence` renders one finding's evidence in English and
Chinese: a statement of the fault, the marked source at each site, and the input
as a hexdump with its digest. The same text goes to the campaign report, the
issue draft, the advisory, and the prompts above. A model-composed report that
drops a finding's evidence gets it back in a `Finding Evidence` section.

A reproduction bundle also carries `ADVISORY.md` and `ADVISORY.html`
(`hf_service::advisory`), written for a maintainer who has no oxfuzz: the
evidence, the replay counts (or, when no retained log identifies the original
fault, how many replays ended in any fault), the drafted cause and fix labelled as model output,
the build and run commands, the expected sanitizer report without fuzzer frames,
the harness source, and, for an input of at most 1024 bytes, a POSIX `printf`
that recreates it. The bundle names the project, never a host path. Exporting
over an earlier bundle removes that bundle's advisory when none is written. No
advisory is written for a harness fault or a finding held for usage review, which is the
rule SARIF and `DefectDojo` apply.

The bundle's Build and Reproduce text follows the program it describes
(`hf_service::repro`, `hf_service::repro_recipe`). A C or C++ harness built
around `LLVMFuzzerTestOneInput` is run as `./fuzz_bin crash_input`. A harness
that owns its input loop (`__AFL_LOOP`, `__AFL_FUZZ_INIT`) is run the way the
service replays it: the input as the argument and on standard input, with
`ASAN_OPTIONS`, `UBSAN_OPTIONS` and `MSAN_OPTIONS` set to `handle_abort=1` and
`ASan`'s leak detection off (`detect_leaks=0`), and it is built without the
libFuzzer driver. A harness that owns its honggfuzz
loop (`HF_ITER`) takes its input from honggfuzz alone, so it is replayed under
honggfuzz, unmutated, and the report honggfuzz writes is printed. A Go, Python, Java, JavaScript or
Rust bundle carries only the harness and the input, not the project, and says
so. It prints the steps the service runs, restated for the language's own
toolchain and the public fuzzing package at the version the sandbox image pins:
`go test -c` with a replay by test name from `testdata/fuzz`, Atheris run as
`python3 -I harness.py`, `javac` and the Jazzer launcher, the Jazzer.js
launcher the harness starts, and a cargo-fuzz crate. It names what the reader
supplies (the project checkout and its dependencies) and never a compiler line
the language does not use. The Python, Java, JavaScript and Rust run lines
carry the settings of the service's replay, as the C and C++ one does:
Atheris, Jazzer and Jazzer.js hand their arguments to the libFuzzer inside
them, and the service's launchers pass the flags on. For these three engines
that is the allocation limit of an out-of-memory finding; the service sets no
variable for their replays. The line states what the service runs. It does not make an out-of-memory finding of Atheris
show: libFuzzer has no allocation hook without a sanitizer runtime, and a
replay of a 1100 MiB allocation exits 0 with `-malloc_limit_mb` as without it
(measured 2026-12-24, fuzz-sandbox 0.2.4).

The same holds for Jazzer and Jazzer.js, measured the same day in the same
image with a harness that allocates 1100 MiB on one input: the replay exits 0
with `-malloc_limit_mb=1024`, with `-rss_limit_mb=1024` and with neither.
What these two engines do report about memory is not libFuzzer's:

- Jazzer starts the JVM with a heap of its own size (1600 MiB, in a 2 GiB and
  in a 4 GiB container alike). An input that exhausts it is a finding of the
  ordinary kind: `FuzzerSecurityIssueLow: Out of memory`, exit 77 and a
  `crash-` artifact, never an `oom-` one. Its replay shows the same exception
  with or without the flag, so it is confirmed as any other Jazzer finding.
- Jazzer.js has no such report. An input that exhausts the V8 heap aborts
  Node (`FATAL ERROR: Reached heap limit`, exit 134) and no artifact is
  written, in a replay and in a fuzz run alike. The run ends as a failed run
  whose log holds that line; no finding is recorded, because no input is
  named.

A harness that owns its honggfuzz loop cannot be started by itself: it stops
in `HonggfuzzFetchData` with exit 1 before it reads an argument or standard
input (measured 2026-12-22, fuzz-sandbox 0.2.4). The replays of its crashes
(the triage scan, a bisection, a regression check with no run to go by, and
the original, patched and corpus replays of fix verification) are therefore
one command, `hf_engine::honggfuzz::build_loop_replay_command`: it stages the
input in a temporary directory inside the container, runs the dry run of a
replay through honggfuzz, and prints the sanitizer report honggfuzz keeps
(`HF.sanitizer.log.<pid>`), or a line that names a deadly signal and
honggfuzz's own report when no sanitizer wrote one. It exits 1 on a crash, 0
without one and 125 when the replay did not run. A replay that did not run is
no observation: the scan and the regression check treat it as a replay that
did not complete, a bisection skips the commit, and fix verification reads
125 as a sandbox failure. CASR starts the binary itself, so it is not asked to
triage such a harness; the built-in replay classifies its crashes.

An input that runs past the per-input timeout is no observation either.
honggfuzz kills it, counts it and writes no report, and exits 0: only
`timeout_count` in the summary line of its log tells the run from a clean one
(measured 2026-12-23, fuzz-sandbox 0.2.4, honggfuzz 2.6). The command reads
that count when no crash was recorded and exits 124 with a line that says so.
The scan and the regression check treat it as a replay that did not complete,
a bisection skips the commit, and fix verification ends the stage as a
timeout, so a patch that turns the crash into a hang does not pass the
patched replay. The regression check of a build under honggfuzz that does not
own its loop runs honggfuzz itself and reads the same count from the log
(`hf_engine::honggfuzz::summary_timeouts`): without a report and with an
input stopped at the timeout, the replay did not complete.

A project's harness may carry both loops behind the preprocessor. The engine
the binary was built under decides which one it runs
(`CrashReplay::built_under`); the AFL++ tools, which name no engine, keep
feeding such a harness on standard input.

Fix verification feeds a harness that owns its input loop the same way: one
that owns an AFL++ loop gets the input by name and on standard input with
`handle_abort=1`, because a project's own such harness reads nothing from an
argument and exits 0 (measured 2026-12-22, fuzz-sandbox 0.2.4). A harness
built around `LLVMFuzzerTestOneInput` is started with the input as its
argument. Every replay of fix verification follows the run the finding comes
from (`CrashReplay::fuzzed_with`): its leak setting, and for a replay through
honggfuzz its per-input timeout, where the replay default is 5 seconds.

A replay looks for leaks only where the run did. AFL++ and honggfuzz fuzz
with `ASan`'s leak detection off, so no finding of theirs is a leak, and a
binary built under either is replayed with `ASAN_OPTIONS=detect_leaks=0`
(`CrashReplay::env`; honggfuzz sets it itself for a replay through it). With
leak detection on, a patched binary that no longer overflows but leaks 64
bytes per input exits 1 with a `LeakSanitizer` report, which a fix
verification reads as the crash still being there and a regression check as
an input that still crashes (measured 2026-12-23, fuzz-sandbox 0.2.4, for a
harness that owns its AFL++ loop and for entry-point builds of both engines).
libFuzzer looks for leaks while it fuzzes and names such an input `leak-`, so
a replay of its binary keeps the default. The exception is a libFuzzer run
that fuzzed without leak detection, which is fork mode (more than one CPU, or
a run that continues past known findings) or the caller's own
`-detect_leaks=0`, or an `ASAN_OPTIONS` of the run that sets `detect_leaks=0`
(`hf_engine::libfuzzer::detects_leaks`). Every replay of a finding follows
the run that found it: the scan, confirmation and its controls, a regression
check, a bisection (each revision's build is replayed under the settings of
the finding's run), and fix verification. The bundle's run line of an
entry-point binary carries the same setting
(`ASAN_OPTIONS=detect_leaks=0 ./fuzz_bin crash_input`).

An out-of-memory finding of libFuzzer is replayed under a per-allocation
limit. libFuzzer saves an input as `oom-<sha1>` when one allocation, or the
memory of the process, crossed the limit of the run (`-rss_limit_mb`). A
plain replay runs under libFuzzer's default of 2048 MiB, which is all the
memory the replay has: an input that asks for 1600 MiB exits 0 in a 2 GiB
sandbox. Replays of the finding therefore pass `-malloc_limit_mb`, and
libFuzzer reports the allocation with the stack that made it (exit 71). The
limit is 1024 MiB, half the replay's memory, or the limit the run itself
fuzzed under where that is lower (`hf_engine::libfuzzer::allocation_limit_mb`).
A run given 512 MiB fuzzes under 384 MiB, and so does each of four processes
that share 2048 MiB. A 500 MiB allocation such a run saved as `oom-` exits 0
at 1024 (measured 2026-12-23, fuzz-sandbox 0.2.4: exit 71, and a minimized
input of 3 bytes, at 384). The limit follows the
finding, not the name of the file a replay is given (`CrashReplay::reproducing`): the minimized input is
`<crash id>.min`, a bisection stages it under another name and a bundle
copies it as `crash_input`, and each is still the same finding. What says so
is the engine's own artifact: the original input of a minimized finding, the
input itself otherwise. Without the limit the minimizer answered that the
input "did not crash" and wrote nothing, and with it a 36-byte input became 3
bytes (measured 2026-12-23, fuzz-sandbox 0.2.4). The service's own scan, the
minimizer, confirmation and its controls, a regression check, a bisection and
the reproducer replays of fix verification pass the limit, and the bundle's
run line prints it (`./fuzz_bin -malloc_limit_mb=1024 crash_input`), for a
C or C++ binary and for a Rust one built by cargo-fuzz. Only a binary that
takes libFuzzer's flags gets it: one built under AFL++ or honggfuzz, or fed
on standard input or through honggfuzz, does not. CASR starts the binary on
each input with no flags of its own, so an out-of-memory input exits 0 under
it and gets no report; beside another crash of the same run its finding was
left out of the result. CASR still classifies the run, and the service's own
replay then scans the inputs that need flags and adds their findings; an
input CASR did report stays CASR's. Where the service scans every input
itself, those inputs are replayed first: the scan stops when replays stop
showing new signatures, and a long row of inputs of one crash ended it before
an `oom-` file, which is listed after them, was replayed. A run without leak
detection (fork mode) saves an input as `oom-` only for memory in use, since
libFuzzer installs its allocation hook only while its leak detection is on;
the replay of such an input still shows one allocation above the run's limit.
The limit is per allocation. An
input that reaches the run's limit through many allocations, each below the
replay's limit, replays cleanly and stays unconfirmed.

The minimizer follows the leak setting of the run as the replays do. With
leak detection on, libFuzzer's minimizer accepts any smaller input that
leaks: a 64-byte stack overflow of a target that leaks on every input was
"minimized" to one byte that only leaks, which no replay confirmed. For a run
that fuzzed without leak detection the minimizer runs under
`ASAN_OPTIONS=detect_leaks=0`, and the same input becomes 9 bytes that still
overflow. It does not get libFuzzer's own `-detect_leaks=0`: libFuzzer
installs its allocation hook only while its leak detection is on, so the flag
takes the allocation limit away with it, and the minimizer of an
out-of-memory input answers that the input "did not crash" (both measured
2026-12-23, fuzz-sandbox 0.2.4).

A regression check is run after a fix: compile, qualify the new build by a
smoke run, then check. It replays the crashes of the newest campaign of the
target that has any, persisted or staged under its output directory. The
smoke qualification of the build under check is the newest run and saved
none, so a check that read the newest run replayed nothing. A smoke run that
crashed qualified nothing, and what it saved is as likely a fault of its
draft as one of the target: its crashes are replayed only for a target no
campaign found a crash in. The build is started the way the engine of the
active harness revision starts it, whatever engine found the crashes: a
build under AFL++ gets no libFuzzer flag, and only a build under honggfuzz
is replayed through honggfuzz. An out-of-memory finding of libFuzzer
therefore cannot show on a build under AFL++ or honggfuzz, which has no
allocation limit to pass. The run that found the crashes still says where
its inputs are and which leak setting, per-input timeout and allocation
limit it fuzzed under: a replay looks for leaks only where that run did,
whatever the build was made under. A target from before revisions were
recorded has only the run to go by.

A regression check of a honggfuzz build replays through honggfuzz and reads the
report it writes. honggfuzz writes the report only for a crash; for a plain
signal its one sign of the fault is the `SIGNAL:` line, so a report the fault
check does not read gets the same line the loop replay prints above a report
without a sanitizer verdict.

A harness that owns its input loop has no source-coverage build: that build
is clang with the libFuzzer driver, which cannot link a harness that owns
`main` (`coverage_build_script` returns `None` for an AFL++ loop and for an
`HF_ITER` loop alike).

The source-coverage build compiles the source of the active harness revision
as the store recorded it. The harness file in the workspace is not that: every
compile attempt writes its source there before it compiles, so an attempt
that failed leaves its draft in the file while the build before it stays
active, and any build in the sandbox can write the file. Before a measurement
the file is put back to the recorded source when it holds anything else
(replaced, never written through a link). A workspace with no recorded
revision is measured as it stands.

Rejected alternative: refuse the measurement when the file differs. Reverting
to an earlier revision leaves the newer source in the file as well, and
neither case gives the operator anything to do but compile again.

Rejected alternative: a separate `advisory` command. The bundle is what a
maintainer is sent, and the advisory's commands need the bundle's files.

## 5. Reporting Origin

A finding's location is CASR's crash line. A finding without one, which is
every finding of a managed-language engine, is located by the innermost
project frame of its stored stack (`finding_evidence::frame_location`), as a
path below the project. The report's findings table and recommendations,
SARIF and `DefectDojo` read it through that one function; SARIF falls back to
the crash input only when neither is known.

A `CrashOrigin::Harness` crash is a harness bug to fix, not a statement about
the project under test, so it is excluded from the findings list, every severity
and kind count, both Mermaid charts, SARIF results, and DefectDojo findings. It
is listed instead under its own report section, which says what it is and why it
sits apart.

Nothing is hidden or deleted: the crash is still ingested, still persisted, and
still visible in the crash list. The separation is applied inside the renderer
and each exporter rather than at their call sites, so a caller assembling report
data directly gets the same result. SARIF filters before computing the per-CWE
maximum severity, which would otherwise let a harness defect raise a rule's
score with no result of its own. `DefectDojo` has its own mapper rather than
reusing the SARIF path and carries the same filter; filing a finding is not
reversible.

The deterministic CASR verdict section is rendered by `hf-service`, not left to
provider prose. Provider-composed campaign reports are checked at the operation
that returns them and receive the exact deterministic section when the provider
drops or changes it. This applies equally to dashboard, triage, CLI, REST, and
scheduled callers because they all use the same service operation. A report
with no target findings still includes the section and explicitly states that
there is no crash to classify.

The finding review DTO carries both the display symbol and an actionable target
selector derived by `hf-service` from the finding's exact retained run, harness,
and target. Latest report and `DefectDojo` actions submit that selector together
with the retained run identifier. Reproduction submits the selector and exact
crash identifier; the service recovers the crash's retained run and requires it
to be the latest selected-target run before reading the retained workspace. The
executing service operation still resolves the target and refuses stale action
selection. Legacy runs without retained corpus provenance use their bare-symbol
workspace; qualified Work Order runs keep the complete relative-file-qualified
selector. Presentation code never converts every finding to qualified form or
reconstructs this decision from the display symbol.

Re-triage preserves the identifier of an existing finding with matching run,
stack signature, and input provenance. A confirmed minimization retains the
original input path for this lookup even when the active input is the smaller
candidate. New identifiers include the complete input path so worker-local files
with the same basename remain distinct. Required AI drafting failures are
reported after preserving completed crash classifications.

An optional remediation handoff may bind the reviewed finding, patch candidate,
minimized reproducer, exact run evidence manifest, and a later sandbox
verification result. A draft is explicitly unverified. The state can become
verified only when the service supplies matching original-crash, patched-replay,
and regression evidence as specified by
`proof-carrying-campaign-intelligence.md`.

When `patch-to-proof` is enabled, Triage can persist that handoff, record an
exact-scope human approval, and start the service-owned sandbox workflow
described in `patch-to-proof-design.md`. Draft or running state never changes a
finding's fix-verification determination.

## 6. Safety

- Crash inputs are untrusted; minimization runs in sandbox.
- Minimization accepts only a bounded regular crash artifact owned by the exact
  persisted run. The original run output remains immutable. Derived artifacts
  are written below `runs/<run-id>/triage/minimized` through a fresh partial
  file and atomically published only after validation.
- The primary workspace, staged harness, and original crash input are mounted
  read-only. Only the run-owned minimization directory is writable; networking
  remains disabled and the command is constructed as argv without a shell.
- A triage pass attempts at most 20 unique crashes. Only AFL++ and libFuzzer
  use their native minimizers; unsupported engines retain the original input
  and `minimized = false`.
- `minimized = true` requires successful native minimization followed by
  repeated independent sandbox confirmation of both original and candidate.
  The minimizer's output is published before its replays, so a candidate no
  replay confirmed stays on disk. A later triage takes a minimized input on
  disk for finished work only when confirmed evidence names it; any other is
  removed and made again, because an earlier pass, or an earlier release, may
  have minimized under other settings than the finding is replayed under.
  Replay uses the retained binary and content-addressed image, read-only inputs,
  and no network. The original and candidate must reproduce the same nonempty
  normalized stack signature, crash kind, failure class, and origin on every
  attempt, and that identity must match the retained log and classification of
  the finding being minimized. The report retains that bounded reference log,
  run/finding identities, version, and requested repetition count. For a CASR
  finding the reference log is the sanitizer output retained in its own CASR
  report, and it must name the report's crash line and failure class. CASR names
  an access violation by its operand (`SourceAv` for a read, `DestAv` for a
  write, with `NearNull` in the zero page) where the sanitizer says `SEGV`; such
  a log must report a `SEGV` in the same direction, and so must every replay.
  `memory-leaks` is the leak `LeakSanitizer` reports, and `AbortSignal` a libFuzzer
  `deadly signal` raised through `abort`. CASR's name for an abort fits every abort
  of a program, and the innermost frames of a leak can be an allocator's. An abort
  or a leak must therefore also show the same project frames, and one that names
  none is not confirmed. An allocation above libFuzzer's limit
  (`ERROR: libFuzzer: out-of-memory (malloc(N))`) is a failure class of its own,
  compared the same way: its innermost frames are the allocator's and
  libFuzzer's, so two reports are the same failure when the program asked for
  the memory at the same place. The size is the input's and may differ between
  the original and the minimized input. The limit reached across many inputs
  (`used: ...`) names no allocation, and a kill at the sandbox memory limit
  prints no report; neither can be confirmed. An abort CASR read from a debugger has no sanitizer log to
  compare. CASR
  findings without a comparable original sanitizer log remain explicitly
  unconfirmed.
  Failure categories exclude variable process IDs, addresses, and operand values;
  unrecognized categories cannot support confirmation. Clean exits, different failures, incomplete runs, and frameless
  reports cannot confirm identity. Native minimizer success alone is insufficient.
- `[triage] confirmation_runs` defaults to 3 (range 2–10), and
  `replay_timeout_secs` defaults to 10 (range 1–30). The existing total triage
  deadline still bounds the operation. Legacy runs without an immutable image
  remain classified but cannot receive confirmed minimized evidence.
- Crash records retain original/candidate paths and digests, binary/image
  identity, individual bounded replay logs and observed outcomes. Reproduction
  counts describe observations, never a promise of future determinism. Failed
  confirmation keeps the original input and log. Confirmed candidates use their
  actual replay logs; original logs are never relabelled as candidate evidence.
- Proof cards and markdown use one assessment of durable replay evidence. It
  recomputes matching from completed nonzero outcomes and actual logs, validates
  reference identity, count completeness, artifact identifiers and run-owned
  paths, and treats saved booleans only as consistency checks. A clean exit or
  missing reference cannot become confirmed by changing saved flags.
- Ingestion and report parsing enforce entry, per-file, and aggregate byte
  limits before allocating or replaying data. Truncation is surfaced rather
  than silently treating an unbounded directory as fully triaged.
- A timeout or cancellation is not a crash classification. Only a completed
  sandbox replay may produce a stack signature or a no-crash observation. A
  clean replay alone does not verify a fix; only the complete Patch-to-Proof
  workflow can establish fix verification. `RegressionResult.verified` records
  replay completion, never patch verification.
- Triage uses one bounded deadline across CASR, replay, and report drafting;
  forced CASR termination does not fan out into a longer fallback pass.
- Raw crash artifacts are interpreted by CASR or replayed only inside the
  sandbox. The host decodes only CASR's normalized JSON reports and accepts
  regular, non-symlink files through a deterministic walk capped by depth,
  report count, per-report bytes, and aggregate bytes.
- Bug reports never auto-publish; HITL gate mandatory.

## 7. Tests

- Unit: fault facts are parsed from real ASan, MSan, UBSan and LSan reports, and
  text a program prints before the sanitizer header is ignored.
- Unit: the command that recreates an input reproduces all 256 byte values
  through `sh`.
- Integration: re-triage keeps a confirmed reproduction when no replay can run.
- Integration: the verifier's prompt holds the target and its callers, and a
  measured replay overrides its opinion.
- Integration: a bundle for a harness fault has no advisory, and no bundle file
  names a host path.

- Unit: dedup groups two crashes with the same top-3 frames.
- Unit: classify parses an ASan log into `CrashKind::Asan`.
- Unit: a fault whose innermost non-runtime frame is `LLVMFuzzerTestOneInput`
  or a `harness.*` file classifies as `Harness`; a fault in project code
  through the same harness classifies as `Target`; a frameless log is `Unknown`.
- Unit: a crash persisted before `origin` existed decodes as `Unknown` rather
  than failing, so no migration is needed.
- Unit: the replay logs of the Atheris, Jazzer and Jazzer.js example findings
  (2026-12-15 walk) each give a location, a stack and origin `Target`, and keep
  the signature release 0.9.16 stored; a harness-only trace is `Harness`, a
  runtime-only one `Unknown`; frame-like lines of a message, malformed frames
  and an oversized trace locate nothing wrong.
- Unit: a finding without a CASR crash line shows its project frame in the
  report table, SARIF and `DefectDojo`; a Java frame is named by the single
  retained source file that fits, and by its package path otherwise.
- Integration: a harness-origin crash appears in the report's harness-defect
  section and in neither the findings list, the SARIF results, nor the
  `DefectDojo` findings.
- Unit: deterministic and provider-composed reports contain the complete CASR
  vulnerability-verdict section, including explicit unavailable and no-crash
  states.
- Integration: ingest engine-specific real/false-positive fixtures, directory
  floods, and oversized reports from a mocked engine output dir.
- Integration: mocked AFL++/libFuzzer minimizers receive only run-owned paths;
  successful output is persisted and timeout/non-zero/missing output never sets
  the minimized flag or replaces the original evidence path.
