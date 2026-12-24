# The Desktop App

[← Back to the README](../../README.md)

The desktop app (Tauri v2 + React 19) is the primary way to drive oxfuzz. It
links the `hf-service` core directly, so the AI Assistant, discovery, fuzzing,
and triage all run locally with the same sandboxing and guardrails as the CLI.

```bash
./scripts/build-app.sh        # builds target/release/bundle/macos/oxfuzz.app + .dmg
open target/release/bundle/macos/oxfuzz.app
```

On first launch, setup has three steps: **AI connection**, **Sandbox**, and
**Start a project**. Test a new provider before saving it; existing provider
pools remain available for editing in Settings. Custom endpoints are under
Advanced connection settings. The sandbox step checks service readiness and
offers **Prepare sandbox** on desktop when setup needs attention. Preparation
requires an installed Docker application and the sandbox build files; browser
users ask their server administrator to prepare it and use **Check again**.

**Set up later** retains an unfinished-setup reminder across restarts.
**Finish setup** returns to the wizard. Completion opens the guided workflow;
it never grants execution approval. Optional integrations and detailed settings
stay in Settings. Later launches open on the Fuzzing Workflow when a project
is already open, and on the Dashboard otherwise; with no project selected, the
Dashboard presents one action to open the project workflow.

The sidebar shows every screen in always-visible sections. **Workspace**
holds the Dashboard, guided workflow, Triage, Run History, Reports, Projects,
and AI Assistant. **Pipeline** holds Discover, Harness, Run, and Corpus.
**Results** holds Artifacts, Change Review, and Policy Audit. **AI System**
holds Agents, Skills, Knowledge, and Automation. **Vehicle Security** holds Automotive,
and **Integrations** holds DefectDojo once it is configured. Help and Settings
remain available at the bottom. The workflow's **Next** button opens the
current stage; starting work still requires that stage's action and approvals.

Use **Cmd-K** on macOS or **Ctrl-K** to open the command palette, including
Change Review. Type to filter, use arrow keys to select a visible result, and
press Enter to open it. Tab stays within the palette; Escape closes it and
returns focus to the control that opened it.

### A campaign, end to end

**0. Confirm readiness and the next operator action.** The Dashboard summarizes
sandbox and engine readiness, retained evidence, harness promotion state,
recent campaigns, and crash handoff. A blocked requirement stays visible
instead of being hidden behind a generic status.

**1. Discover the attack surface.** Choose a project and language, then click
**Discover**. A scan-ranked Target Inventory appears first. When AI is
configured, oxfuzz assesses promising targets automatically and updates the
same list once. The first assessed target is marked **Recommended first**;
each card shows one score out of 100 and its source (AI assessment, or the code
scan when unassessed) with a one-line explanation; **Why this score** holds the
scan numbers and the AI's bug potential, reachable code, and harness
feasibility ratings.
Unassessed targets say **Scan only** and keep their scan order. If no provider
is configured, **AI Settings** opens setup. If assessment fails, **Retry AI
assessment** uses the retained scan without rescanning. You choose the target
explicitly before continuing to Harness. In builds with the
`semgrep-enrichment` feature (off by default), Semgrep enrichment remains a
separate action after assessment finishes.

![Discover -- ranked Target Inventory](../screenshots/discover.png)

**One click: Fuzz this project.** At the top of the Fuzzing Workflow, this
action finds the most promising target, builds and smoke-tests a harness in the
sandbox, and stops at step 2 for you to review and approve it. Approving starts
one run with the default duration. An already-approved harness gets a **Start
run** button instead. The engine follows the project's main language; **Options**
can pin the language, the engine (libFuzzer, AFL++ or honggfuzz for C and C++)
and the sanitizer. A project that already ships a fuzz harness is fuzzed with
that harness, unchanged: step 2 shows its complete source before you approve. If the smoke test already finds a crash, which happens
when the bug is shallow, the action says so and step 2 offers **Approve with
Known Findings**; the crash is then waiting in Triage. The steps below are
what it automates.

**2. Generate, smoke-test, and approve a harness.** Pick a target and the agent
drafts a harness, compiles it in the sandbox, runs a time-limited smoke test,
and prepares a seed corpus. You then review and explicitly approve that exact
revision before any full fuzz run can start. Regeneration invalidates the prior
approval. (The CLI and API call approval `promote`.)

The app has one active project. Discover, Harness, and Run show it at the top
with a **Change** action (the same picker the Fuzzing Workflow and sidebar use),
so no page works on a different project than the rest of the app. Harness
progress belongs to the active project. Removing a project from recents
discards its cached progress; a late retained-harness reply does not restore
the removed entry. An explicit new action can register it again.

![Harness -- promoted revision and five-step sandbox qualification flow](../screenshots/harness.png)

The Harness screen also supports **External harness work orders**. Exporting a
packet retains the selected target, source excerpt, build context, rules, seed
references, and validation steps for an external author or tool. Paste the
returned source as either a human or named external-tool submission. Source is
limited to 64 KiB of UTF-8, and an external submission requires a tool name;
model and response ID are optional. Repair parent, lint results, provenance, and
source digest stay in history. Importing does not compile or approve anything.
**Smoke-test in sandbox** is a separate action. Ranking compares retained attempts
for the selected immutable submission, and **Approve selected attempt** approves
only the exact smoke-passed attempt you selected after its independent review
evidence is available. The selected row retains its submission and attempt IDs.
When duplicate file-local symbols exist, the service-returned
`relative-file::complete-symbol` selector identifies the reviewed target; the
display symbol alone does not. Promotion carries that selector into Harness,
Run, and run history.

**3. Run the fuzzer.** Launch an enabled engine against the promoted harness.
The Run view shows campaign limits and retained metrics. Current rate, whole-run
mean rate, and peak rate are separate values; unknown telemetry remains unknown
instead of being shown as zero. Raw crash signals and retained crash artifacts
are also separate: signals are live engine reports, while retained artifacts are
the durable result. Stop applies only to the exact foreground run UUID, even if
you select another project while it is running.

Campaign Health is read-only. The Run view keeps a retained alert history and
shows the selected target, budget, and resource limits before the launch action.
Invalid duration input prevents launch and explains the accepted range.
After a desktop interruption, **Review run** opens its owning project and exact
retained history entry. A failed journal read or dismissal offers retry.
**Dismiss** removes the reminder; it neither deletes evidence nor continues the
campaign. Browser users review interrupted campaigns through Run History's
health summary. Retained artifacts may be incomplete after an interruption.

The Run view
can explicitly load older alert pages. Run History shows the service-defined
morning categories for failed, stalled, interrupted, and unprocessed campaign
runs; one run may appear in more than one category. Scheduled campaigns have no
global progress or log stream. Their identity and telemetry are recovered from
retained run history, ownership, and periodic status/telemetry reads while they
are selected; no log is fabricated when the service did not publish one.

A health feature error leaves ordinary run history and foreground Stop available.
Morning-summary run IDs open the exact retained run in Run History. Initial and
older alert pages are silent; newly delivered error alerts notify once within
the retained notification cache, while warnings remain in the history.

The desktop display cache keeps at most 64 run records, 64 legacy project
summaries, 600 log lines per run, and 200 displayed health events per run. Log
lines and health details are limited to 4,096 characters. Owner, telemetry and
health-page reads each admit at most eight concurrent requests. Selection,
foreground execution and cached active runs are protected from ordinary run
record eviction; when protected records fill the cache, durable Run History
remains the recovery source. Loading older health pages keeps the newest loaded
page reachable while trimming earlier displayed pages. Logs stay in memory.
Legacy summaries have no invented run UUID: old throughput is peak evidence,
and old callback counts cannot establish raw crash deltas, so those remain
Unknown. A failed v2 write or unreadable v1 source does not delete recoverable
legacy storage.

The telemetry labels are literal: **Current** is the latest valid sample,
**Mean** is the service-owned arithmetic mean over every retained valid sample
for the run, and **Peak** is the highest such sample. Reconnect replaces local
partial telemetry with the retained service snapshot. Campaign Health never
stops, restarts, or resizes a run and does not independently prove that a
Docker process, worker, or VM is alive.

![Run -- approved target, bounded campaign configuration, and retained metrics](../screenshots/run.png)

**Finding defects that do not crash.** A sanitizer finds memory faults. It does
not find a decoder that returns the wrong answer, a round trip that loses data,
or an invariant that quietly stops holding. The Oracle Studio lets you state such
a property and check it on every input.

Six kinds are available. Three are stateless: differential (the target and a
reference implementation must agree), round trip (decoding an encoded value must
reproduce it), and invariant (a predicate must hold after every call). Three go
further: metamorphic (transforming an input must relate its result to the
original's -- unchanged, not smaller, or not larger), stateful (a sequence of
operations derived from one input, checked after every step), and resource (a
measurement the target reports must not grow by more than an allowance across
one call, which catches leaks that return correct answers).

You name the functions and describe what the property means; oxfuzz shows the
exact harness that produces, which you review before building it through the
usual compile and run steps. Each kind expects a specific signature for the
functions it calls -- shown next to the fields -- and a mismatch fails the build
naming the symbol, rather than compiling into an oracle that tests nothing.

A metamorphic relation is chosen from a fixed set rather than typed, because an
expression would be code going straight into the harness. Stateful oracles need
a step ceiling and resource oracles a growth allowance; both are part of what you
review, and a stateful oracle without a ceiling would loop on a large input
instead of finding anything.

An oracle harness deliberately stops the process when the property is violated;
that is the signal. A resulting finding is identified as a violation of that
named property, and for the sequence and resource kinds it also records which
step failed or how much the measurement grew. A memory-safety crash in the same harness stays a memory-safety
finding, because only the recorded property marker makes it an oracle violation.

**Choosing between harnesses.** One draft is a sample of one. The compile step
offers a tournament: oxfuzz generates several candidates for the same target --
one deterministic template baseline plus independent model drafts -- compiles
each in the sandbox, and smoke-qualifies each that built. Every candidate's
evidence is kept, not just the winner's, so you can see what the selection beat:
whether it built, how many repair passes it needed, its compile diagnostics if it
failed, and its smoke verdict and throughput if it ran.

Ranking is deterministic and uses only what was observed -- built before not
built, then smoke verdict, then fewer repairs, then throughput. No model opinion
enters it, and throughput never outranks a better verdict, because a harness that
does nothing quickly is not better than one that does the right thing. A
tournament selects; it does not promote. Promotion stays the explicit step you
take after reviewing the winner.

**When the harness will not build.** A failed compile usually means oxfuzz does
not know the include directories, defines, and language standard the project's
own build uses. The compile step then offers Build Doctor: it reads the project
root and reports which build systems it found and on which marker files. CMake
(`CMakeLists.txt`), Meson (`meson.build`), Autotools (`configure.ac`,
`configure.in`, `Makefile.am`), and plain Make (`GNUmakefile`, `makefile`,
`Makefile`) are reported as supported, as is Bazel when the workspace has
`MODULE.bazel`; a Cargo project needs no compile database; a Bazel workspace
without `MODULE.bazel` is reported as not runnable in the sandbox image. Detection
runs nothing. A build plan exists only once you save a build profile: the exact
commands are then shown in full before anything happens; you approve them, and
they run in the sandbox, not on your machine. Running the plan creates an
oxfuzz-owned `.oxfuzz-build/` directory inside your project, which is part of
what you are approving.

Each profile type has a fixed plan. CMake configures with
`-DCMAKE_EXPORT_COMPILE_COMMANDS=ON` and builds; Meson runs `meson setup` and
`meson compile`; plain Make runs
a forced `make -B` under `bear`; Autotools runs `autoreconf -f -i`, `./configure`,
removal of leftover object files (not the project's own `make clean`), and a `bear`-observed `make -j2`; Bazel runs one offline query over
the vendor directory the project carries. The sandbox image (0.2.0 or later)
installs `cmake`, `meson`, `autoconf`/`automake`/`libtool`, `make`, and `bear`,
and from 0.2.3 Bazel 8 and 9.
Diagnosis probes each required tool and every declared dependency inside the
pinned image and names any that is missing rather than offering a plan that
would fail. Dependency fetching is not supported. A run whose commands all
succeed but produces no compile database is reported as a failure, because the
database is the evidence, not the exit code.

The desktop profile editor currently offers CMake and plain Make profiles;
Meson, Autotools, and Bazel profiles are saved with `oxfuzz build profile set
--build-system meson|autotools|bazel` (see the
[CLI Reference](CLI_REFERENCE.md#build-profiles)) and are then diagnosed and run
the same way. **Save profile**
retains the normalized component, compile-database path, definitions, and
dependencies. **Diagnose** is read-only and shows the exact proposed argv,
immutable sandbox image, and profile SHA-256. Review those values before
**Run build plan**; a changed profile digest is refused instead of running a
stale plan. **Clear profile** removes the saved configuration but preserves
diagnosis and build history. Builds without the optional feature still allow
the saved profile to be inspected while diagnosis, mutation, history, and
execution report that they are unavailable.

**4. Triage the crashes.** Crashes are ingested, deduplicated by stack
signature, minimized, and classified with CASR for severity and exploitability.
The default queue shows unfinished findings first. Filters expose resolved
history and narrow by target, run, fault origin, disposition, or CASR
classification. When runs retained crash artifacts that have not been scanned
yet, the empty queue says so and offers the scan instead of suggesting other
filters. **Push to DefectDojo** appears only when a DefectDojo instance is
configured. A selected finding is restored per project by its retained
crash and run identifiers, so an older crash keeps its original input path,
target language, and engine even after a newer run completes. Opening the queue
or a finding is read-only; Scan and report creation remain explicit actions.

The Dashboard's Reports tab lists the saved report drafts of the open project
and the drafts no project owns; the Reports view lists those of every project.

Current report, reproduction, and DefectDojo actions operate on the latest run
for a target. The smoke run that qualifies a rebuilt harness is not that run
unless it kept a crash, so the findings of the campaign before a rebuild keep
these actions. They are disabled with an explanation when the selected finding
belongs to an older run, instead of substituting newer evidence. The agent can
Report and DefectDojo requests from a selected finding also carry its run
identifier, so the service refuses the action if a newer run completed after
the detail was loaded. The agent can draft a latest-run report for human
review, and that result can be exported or handed off to DefectDojo.

![Triage -- deduplicated sanitizer crash and exploitability classification](../screenshots/triage.png)

**Close out a terminal campaign.** Expand a row in **Run History** to read its
retained six-step closeout state. Opening the row is read-only. **Analyze /
Resume** is available only for terminal harness-backed campaign runs and runs
the pending steps after an explicit click. Failed and dependency-blocked steps
remain retryable; successful and legitimate skipped steps remain retained.
Kernel runs without a retained harness scope explain why closeout is
unavailable. The trust report likewise uses exact retained harness approval and
finding review evidence and never runs coverage or calls a model while reading.
The six steps are triage, minimize, add new inputs to the corpus, record
covered code edges, disposition, and summarize what the evidence shows (the
trust report).

**Prove a fix, do not assert one.** The selected finding carries a Patch to
Proof panel. Paste a candidate unified diff and a bounded follow-up fuzzing
duration, and oxfuzz persists an unverified draft. The draft shows the exact
scope approval will bind: the patch, minimized reproducer, harness, original
binary, sandbox image, and verification specification digests. Nothing is
built or executed until you approve that scope and confirm the run.

Verification then runs entirely in the sandbox, in five recorded stages:
original replay, patch and build, patched replay, regression corpus, and
bounded follow-up fuzzing. The result is `verified` only when all five stages
pass against the approved inputs; a reproduced crash after patching is
`rejected`, and missing or interrupted evidence is `inconclusive` with a named
reason rather than a silent pass. The outcome is persisted, so closing the
application does not lose it -- a run interrupted by a restart is reported as
inconclusive and can be attempted again. The finding's proof card reflects that
same service-owned result; a draft, a model response, or a clean patched replay
on its own never marks a finding fixed.

**Review a proposed change.** The Change Review view describes what retained
base and head runs observed. It does not claim the source change introduced or
remediated a finding. Give it a base and head revision, or paste a unified diff,
and it maps the change onto the discovered targets. A target whose definition
overlaps a changed line is reported as
changed; a target that only reaches the change through the call graph is
reported as approximate. Nothing is ever reported as unaffected, because the
retained call graph is bounded and syntactic.

Comparing two retained runs requires the same target, engine, approved harness
source, sanitizer, duration, resource limits, ordered engine arguments and
environment, random seed, starting corpus, and sandbox image, with differing
source revisions. An incomparable pair names the first mismatch. For a
comparable pair oxfuzz reports findings observed only in the base, only in the
head, or in both runs. The edge coverage delta is descriptive under those
matched settings and does not identify a lost source path. Cross-revision replay
or the Patch to Proof workflow is required for stronger causal or remediation
claims. Publishing is a separate step that you approve explicitly.

**When coverage stops climbing.** "62% of lines" does not say what to do next.
The Corpus view shows the selected target's exact retained input and byte totals.
You can import nonempty regular files from a desktop-selected folder; in the web
app, the source must be a server directory inside an approved root. Import
results report added inputs and bytes, duplicates, and skipped entries.

The basic reduction removes byte-identical inputs and makes no coverage claim.
The AFL++ survival and whole-showmap reduction actions, and libFuzzer's canonical
merge, require the exact active, promoted, smoke-qualified harness revision.
They execute in the sandbox, and destructive reductions require confirmation.
Survival compares each input's edge tuples with empty-input coverage; this is a
heuristic rather than proof of parser progress. Showmap reduction uses byte
deduplication for unmeasured inputs. The screen explains unavailable capabilities
without starting discovery or an engine. An unknown survival measurement means
the input was not measured.

The Corpus view offers a blocker exploration: it names the uncovered functions
that would unlock the most still-unreached code, shows how far each sits from
where the fuzzer actually got to, and gives the call path from that frontier to
the blocker. A blocker with no observed route from covered code is reported as
having none -- which is a different and more serious statement than "it is
nearby", and usually means the harness itself cannot get there.

It also proposes one concrete next experiment: grow the corpus when the fuzzer
reaches a caller but never takes the branch, or refine the harness when nothing
covered has a route at all. The proposal names the function to aim at and the
reason behind it. It is advisory and starts nothing; you run the existing refine
or corpus step yourself. If no coverage measurement exists yet, that is what it
says, rather than showing an empty blocker list.

**Replay a run.** Expand a terminal campaign in Run History and choose
**Review replay** to inspect the project, target, engine, retained seed and
duration, and current memory/CPU limits. **Start reviewed replay** starts a new
campaign from the run's retained inputs. Changed review settings are refused;
reload the review before retrying. Keep the original project available.
Progress and cancellation remain available in Run, even after leaving the
review. Ordinary Run chooses a fresh seed, and a legacy run with no retained
seed cannot be replayed.

Expand a run in Run History to review its exact target, requested budget,
retained crash count, and coverage availability. Zero retained crashes does not
establish project safety. Failed coverage reads offer retry, and a single
sample is distinguished from a trend. **Review findings** opens that run's
owning project and applies the exact run filter with all dispositions visible.
**Open project reports** opens the owning project's report tools without
generating or publishing anything.

In **Dashboard → Reports**, **Save draft** stores the clicked revision. Edits
made while saving remain in the editor for another save, and selecting a
different report does not switch back when the earlier save finishes. Browser
content edits retain the report's saved project, even when another project is
active. Editing the **Project** field explicitly requests reassignment; the
server must approve both the existing owner and any nonempty replacement.

**Review retained evidence.** The Artifacts view collects persisted crash
reproducers and corpus inputs across the selected project in one place. Reports,
run history, policy audit, and evidence export provide the wider audit trail.

![Artifacts -- crashes and corpus](../screenshots/artifacts.png)

**CAN simulator.** Virtual CAN operations each get a private, empty bus. The
Automotive view's CAN simulator panel names the project file that answers on
it; the live monitor and UDS scan need one, as does a replay that expects a
frame. The [CLI reference](CLI_REFERENCE.md#can-simulators) describes what such
a program must do.

**Automotive state sequences.** For a protocol whose defects depend on the order
of calls, the Automotive view's Stateful Lab shows which protocol states the
retained evidence actually reached and proposes an ordered plan for reaching what
it has not. The plan is advisory: you run its steps through the usual automotive
operations, and the lab itself opens no interface.

Two things are deliberate. Only virtual CAN and offline capture can be
sequenced -- the physical bench cannot, because each physical transmission
requires its own fresh approval and a sequence would turn one approval into many
transmissions. And the lab reports no coverage percentage unless you supply a
reviewed state model: retained evidence shows which states were reached but
cannot show how many exist, and treating the observed set as the total would
report every campaign as complete coverage of itself.

**Checking a plan and a reset.** You can supply a responder script -- an initial
state plus rules mapping a state and request to a response and next state -- and
the lab walks the plan against it, reporting which steps the script could take.
Read that result for exactly what it is: the responder is a **model**, not a real
ECU. It does not answer requests on a bus, and a step it marks reachable tells
you what the script would do, not what hardware will do. A step marked "not in
the script" usually means the script is incomplete, which is what you want to
see rather than an error.

Reset evidence checks the claim that the target returned to a known state: the
state observed after a reset must equal a recorded baseline. There are three
outcomes and only three -- restored, not restored, and unconfirmed when a digest
is missing so nothing was compared. An unconfirmed reset is never shown as a
successful one, and findings after it are marked as not attributable to the
sequence that followed, because the starting state was never established.


### Fuzz a program without its source

The **Binary** view fuzzes a compiled Linux ELF in AFL++ QEMU mode inside the
sandbox, for when there is no source to build a harness from. The binary is
never run on the host, and a session passes the same approval as a generated
harness. Sessions belong to the active project.

1. Name the binary. It is read without running it: architecture, linking,
   size, imports, and a suggested input mode with its reasons.
2. Choose how it takes its input: a file argument, standard input, a server
   socket, or a message sequence separated by the bytes `FF FE FD FC`.
3. Give seeds as a folder, or describe the input in one line and use **Draft
   seeds with AI**. The model's proposals are shown first and used only after
   **Use these seeds**.
4. The dictionary comes from the binary's strings. **Refine with AI** lets the
   model prune and extend it.
5. **Split comparisons (CompCov)** is on by default. **Persistent mode** (file
   input only) loops on one function, usually `main`, inside one emulated
   process; it is often several times faster. Turn on **Restore memory each
   iteration** for targets that keep state between inputs.
6. **Start session.** The progress panel shows the stage, executions, speed,
   edges, crashes, hangs, and stability. **Stop** ends the fuzz run early and
   still replays and minimizes what was found.

Each finding is a card with its signal, crash kind, replay confirmation, and
minimized size. **Explain with AI** asks the model for a likely bug class and
next steps from the replay, the input, and the disassembly around the fault,
and shows the disassembly it was sent. The note is model output: it never
changes the finding and does not prove exploitability. Earlier sessions can be
opened or continued from **Session history**, and they are listed in
**Triage** as well. In a recorded one-minute session on a small image parser,
persistent mode ran 420,504 executions at 100% stability and found the planted
crash. See the [design](../design/binary-only-fuzzing-design.md) for the
limits.

### Talk to it instead

Everything above is also available conversationally. The **AI Assistant** uses
the same service tools for discovery, harnessing, running, and triage. It can
recommend and prepare work, but it cannot turn a draft into an approved full
campaign by itself. Guardrails, sandbox policy, and the human approval record
remain authoritative.

### Settings

The Settings panel is the single source of truth for operator configuration:
LLM providers, enabled fuzzing engines, run defaults, sandboxed campaign limits,
storage cleanup, and external integrations. Mandatory sandboxing, blocked
fuzzer networking, and human approval before full fuzz runs are displayed as
enforced guarantees rather than switches.

**Save Changes** persists the values present when you clicked it. If you edit
again while that save is pending, the newer values stay in the editor and the
Save button remains enabled; save again to persist them. A provider connection
test describes only the configuration that was tested. Editing that provider
clears its result, including replies that arrive after the edit.

![Fuzzing settings -- engine availability, campaign limits, and mandatory protections](../screenshots/settings.png)

> The GUI also runs in the browser against the REST API for development:
> `cd crates/hf-gui && npm run dev:web` (talks to `oxfuzz serve` over HTTP).
