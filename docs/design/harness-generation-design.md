# Harness Generation Design

Status: **active implementation**. Owners: `hf-service` for workflow and input
policy, `hf-harness` for generation/compilation, and `hf-storage` for evidence.
Phase 6 build-input capture and enforcement below specify the next implementation.

## 1. Goal

Given a `TargetCandidate` and an engine, produce a compilable, smoke-fuzzed
`Harness`.

## 2. Harness

```rust
pub struct Harness {
    pub id: Uuid,
    pub target_id: Uuid,
    pub engine: EngineKind,
    pub source: String,
    pub language: TargetLanguage,
    pub build_cmd: BuildCommand, // compiler, engine args, project flags
    pub sanitizer: Sanitizer,
    pub status: HarnessStatus, // Draft | Compiled | SmokePassed | Promoted
    pub smoke_run: Option<SmokeRunSummary>,
}
```

## 2.1 A project's own fuzz harness

A project may already ship a fuzz harness: a C/C++ unit that defines
`LLVMFuzzerTestOneInput`, or one that owns an AFL++ (`__AFL_LOOP`,
`__AFL_FUZZ_INIT`) or honggfuzz (`HF_ITER`) loop. `hf_core::c_unit` classifies
such a unit as `FuzzEntry`. Discovery offers its entry point as a candidate of
kind `TargetKind::ShippedHarness`; the unit's other functions stay out of the
inventory because the unit is never linked next to a harness.

- **Draft**: the draft is the file itself, byte for byte. No model writes or
  repairs it, and neither a compile failure nor a smoke failure edits it
  (the repair budgets are zero). Anything else would fuzz code the project
  did not write.
- **Engine**: a `LLVMFuzzerTestOneInput` harness builds under libFuzzer, AFL++
  and honggfuzz. An AFL++ loop builds only under AFL++, and an `HF_ITER` loop
  only under honggfuzz (`c_unit::persistent_engine`). Another engine is
  refused by name.
- **Lint**: rules about how well a harness measures (`no-process-exit`,
  `no-sleep`, `no-unterminated-fuzz-string`) become warnings for the project's
  exact bytes: an engine's example often calls `abort()` as its planted bug, and
  the file is not ours to rewrite. Rules about processes and sockets still
  block. An edited copy is linted like any drafted harness.
- **Review**: the independent review keeps every safety criterion. For the
  project's exact bytes only the demand that the harness call another function
  is dropped, because the harness contains its own target. The service states
  this from its own byte comparison, never from the source under review, and
  the review record keeps what was stated (`HarnessReviewFacts`). A managed
  engine starts the project's file from a fixed template, so the reviewer and
  the person approving are shown that file in full beside the template.
- **Attribution**: a fault in a shipped C or C++ harness is the project's, so
  triage records it as a target fault. "Harness defect" means code oxfuzz
  wrote.
- **Replay**: an `HF_ITER` harness takes its input from honggfuzz alone, so
  its crashes are replayed under honggfuzz and a reproduction bundle prints
  those steps (`crash-triage-design.md`). An AFL++ loop reads standard input by
  itself and is replayed there.
- **Unchanged**: the sandboxed build, the independent review, the smoke
  test and human approval apply exactly as for a drafted harness.
- **Selection**: the one-click pipeline prefers a library function over bytes
  to a shipped harness, and a shipped harness to a function whose arguments a
  harness would have to invent. `LLVMFuzzerTestOneInput` repeats across files, so the pipeline
  selects an ambiguous symbol by `file::symbol`.

A managed language's shipped entry point is offered the same way: an Atheris
script's callback, a Jazzer `fuzzerTestOneInput`, a Jazzer.js `fuzz` export,
and a Go fuzz test (`func FuzzXxx(f *testing.F)` in one of the project's
`_test.go` files; the file's other functions are tests and helpers and are not
offered, and `vendor/` is not scanned).

A Go fuzz test is run as the project wrote it, with its own seeds and checks;
no call is generated. Its harness source is a marker file that defines nothing
(`hf_harness::go_native::ShippedTest`):

```go
// oxfuzz:package-dir .
// oxfuzz:go-fuzz-test FuzzReverse reverse_test.go string sha256:<digest>
// This file defines nothing. The build compiles the project's own fuzz test
// FuzzReverse in reverse_test.go and the run selects it by name.
package main
```

- **Build**: `go test -c -fuzz=^FuzzReverse$ ./<dir>` compiles the package's
  own test files, which the service stages for a marker build only
  (`stage_go_fuzz_test_package`); a generated harness is still built without
  them. All `_test.go` files of the package directory are staged, because the
  test may use helpers its neighbours define, and they count as build inputs
  of the run's source digest.
- **Approval**: the marker records the SHA-256 of the test file, so the source
  digest that a review and an approval name changes whenever the test does.
  Before every build the marker is rendered again from the project's file and
  must come out identical; a changed test is refused with "draft the harness
  again". Lint holds the source to the rendered marker, so nothing can be
  added to it.
- **Run**: a package can define several fuzz tests and Go refuses a pattern
  that matches more than one, so the run selects the test by its exact name
  (`FuzzRunConfig.fuzz_test`, resolved from the harness source for every Go
  run and recorded).
- **Supported class**: a function literal passed to `f.Fuzz` with one `[]byte`
  or `string` argument, the one form the corpus bridge encodes. Other fuzz
  tests are listed and refused at draft with the reason, and the one-click
  pipeline passes over them.
- **Not covered**: the package's `testdata/` is not staged and the run's
  working directory is the run output, so a seed corpus under
  `testdata/fuzz/` and files a test reads from `testdata/` are not there. A
  failing `f.Add` seed is reported by Go without a saved input and so is a
  failed run, not a finding.

Rejected alternatives for Go: copying the test file into the harness source
(helpers in neighbouring test files would be missing, and the copy is no
longer the project's file); staging test files for every Go build (a
`TestMain`, a test `init` or a second fuzz test would enter the binary of a
generated harness); a generated wrapper test that calls the project's
(`^Fuzz` would still match both).

Rejected alternative: refusing the project and telling the person to build the
harness elsewhere (the earlier behavior). Every engine's own examples have this
form, so the first thing a new user tried failed.

## 2.2 Engine selection

`fuzz_prepare` accepts an explicit engine or none. With none, the project's
languages decide: the candidate group (by engine that drives it) with the most
candidates wins, a tie goes to the configured default engine, and C, C++ and
Rust use the configured default engine when it drives them. Only enabled
engines are considered, and a project whose only candidates need a disabled
engine is refused with the setting that enables it.

## 3. Pipeline

0. **Build diagnosis and context** -- before draft authorization, discovery,
   or any provider call, `hf-service` checks saved-profile readiness, including
   live configured image freshness, as defined in
   [Build Doctor](build-doctor-design.md). Profiles are optional. An
   `Unconfigured` project keeps the ordered search of `compile_commands.json`,
   `build/compile_commands.json`, `out/compile_commands.json`, then
   `.oxfuzz-build/compile_commands.json`, and proceeds without a database when
   its existing language workflow allows it. Prompt context remains best-effort
   only in this unconfigured case; compilation still fails on a selected
   malformed database. A configured project uses its exact saved database and
   component. `NeedsBuild`, `Stale`, or `Invalid` stops generation before a
   provider call, with named reasons. Direct harness compilation requires the
   same configured readiness and actual valid database. `NeedsBuild` still offers its reviewed
   project-build plan. `Stale` marker/image assumptions require review/save.
1. **Draft** -- LLM produces harness source from target signature + project
   context (includes, types, existing test patterns) and, when step 0 produced
   one, the project's real include directories, defines, and standard. Without
   those the model guesses header paths and guesses whether a configuration
   macro is set, and each wrong guess costs a repair round through the provider.
   For a C or C++ target the draft also shows how the project itself uses it
   (`hf_discovery::usage`, gathered by `hf-service` under the same containment
   and size rules as the target definition): up to three callers with the
   function around each call, the definitions of the target's parameter types,
   and the declared functions that create and release them. A test or example is
   preferred first, because it sets the target up from nothing, then library
   code, because it shows which arguments really arrive. The prompt asks the
   draft to keep what every caller does. The section is part of the retained
   target-source record (`harness_target_sources`); when the two do not fit its
   16 KiB together, the definition alone is kept.
   Every later model step on the same harness -- compile and smoke repair, the
   undeclared-target correction, and coverage refinement -- receives the same
   build context, analysis, definition and callers, retained again before its
   dispatch. Without them a repair knew less than the draft it corrected.
   Callers are found by parsing, so a name in a comment or a string is not a
   call, and a recursive call is left out. Calls made through a macro or a
   function pointer are not found.
   A project with neither a saved build profile nor a compile database gets
   inferred include directories instead
   (`hf_discovery::include_roots`): for every project `#include` that does
   not resolve beside the including file or from the project root, the
   project directory under which that spelling names an existing file. The
   inference reads project files only and executes nothing; the directories
   are confined to the project root by construction, reach the compiler
   through the same `staged_compile_flags` path, and are covered by the
   retained compile-flags digest. A bare `<name.h>` is never resolved against
   project files, so a project file named like a system header cannot shadow
   it. A database or profile, when present, is used alone. Rejected
   alternative: adding a conventional `include/` directory unconditionally,
   which is wrong for projects that keep headers elsewhere and unneeded for
   projects whose includes already resolve.
   A project unit that defines `main` is compiled alone with `main` renamed,
   and those objects are linked as one static archive after the library
   units. The linker takes an archive member only to resolve a symbol the
   link already needs, so a project that ships several programs (bzip2's
   `bzip2.c`, `bzip2recover.c`, `unzcrash.c`, each defining `progName`) links,
   while a target that lives in a program file is still found. Linked as
   plain objects those programs collided on every build, and the repair loop
   spent its attempts on an error no harness edit can fix.
   When a compile database is selected, the harness links only the units it
   lists (`harness.units` in the target workspace, written by
   `CapturedBuildInputs::stage_link_units`). A source tree holds more than
   its build compiles: libxml2 ships `os400/`, `win32/`, examples, and test
   programs that do not compile on this platform, and the harness build
   failed on the first of them even after the project's own CMake build had
   succeeded. Without a database every staged unit is linked, as before.
   A compile failure whose failing translation units do not include the
   harness (`hf_harness::generator::project_build_failure`) ends the build
   at once with guidance to configure the project build. The repair loop is
   for harness errors; an unconfigured libxml2 spent both repairs on a
   missing generated `xmlversion.h` that no harness edit provides.
   The target-definition section also names the project header that declares
   the target and the exact `#include` directive that reaches it under those
   directories (`find_declaring_header`); the note is part of the retained
   `harness_target_sources` text. A Rust target's section instead names the
   crate identifier the cargo-fuzz build links (`rust_crate_ident`: the root
   `Cargo.toml` package name with `-` as `_`), because a model shown only the
   file guesses the crate from the directory name. A Rust project that
   carries a `cargo vendor` tree (`vendor/`) has it staged whole, because
   cargo verifies every file of a vendored crate, and the cargo-fuzz build
   links the image's crates and the project's crates into one directory
   source, so crates.io dependencies resolve with networking disabled
   (live test `rust_vendor_tests`, passed 2026-11-22 in image 0.2.3: the
   build fails naming the crate without the tree and, with it, a panic
   planted inside the vendored crate is found). Git dependencies and
   unvendored crates do not build. The base prompt forbids `__has_include`
   probing, code guarded by a macro the model was not shown, rewriting the
   fuzzer's input before the call, and uninitialized output structures; each
   was observed in first drafts for the bundled `cmake_tlv_lib` example.
   The draft is also conditioned on the project's previously promoted
   harnesses (accepted examples): up to two, same language as the target,
   newest first, read from the persisted `harnesses` rows a human promotion
   approved, each source bounded to 6 000 characters. A project without
   promotions, a failed read, or a missing store renders the prompt exactly
   as without this step, so the conditioning only ever adds signal.
   Every draft path also shows the target's own definition: the discovered
   `location.line..end_line` span (120 lines when no end line was recorded),
   read from inside the canonical project root (no symlink escape, regular
   file, at most 1 MiB), bounded to 6 000 characters, and labelled as
   untrusted data. The signature alone hides how the target consumes its
   input, for example a `char *filename` that is passed to `fopen`. The
   exact rendered section is retained in `harness_target_sources` before
   dispatch; a storage failure stops the provider call, and without a store
   or a readable definition the section is omitted.
2. **Compile** -- `hf-runtime` builds the harness in-sandbox with the
   selected sanitizer + engine link flags, plus the step 0 flags. Project
   sources are staged preserving the complete project directory layout, so
   `<project>/include` resolves at `/work/include` and safe sibling includes
   remain usable for nested components. Every staged C/C++ translation unit
   is linked, with two exceptions (`hf_harness::project_sources`): a unit
   that defines `main` is compiled alone first with
   `-Dmain=oxfuzz_project_main_<n>` and its object is linked, so it cannot
   collide with the engine driver's `main` while its other symbols stay
   available; a unit that is itself a fuzz harness (it defines
   `LLVMFuzzerTestOneInput`, or uses `HF_ITER`, `__AFL_LOOP`, or
   `__AFL_FUZZ_INIT`) is left out. Discovery does not offer `main` or
   `LLVMFuzzer*` callbacks as targets, and a project whose only units are fuzz
   harnesses fails at discovery with a message naming them. Before each direct or repair attempt,
   capture the exact build inputs and dispatch the captured immutable image
   as specified below. Successful compilation creates a new harness revision
   and atomically persists its input record before publishing the active marker.
3. **LLM safety review** -- recheck the exact compiled harness's build inputs
   before provider access or reuse of previous review evidence. Before any
   compiled harness binary executes, a separate model call reviews the exact
   persisted source for target exercise, fuzz-input use, and unsafe side effects. The structured verdict, model,
   response id, exact source and compiled-binary digests, and review time are persisted. Missing
   provider, provider failure, malformed output, a source larger than the review
   ceiling, or a negative verdict fails closed. A draft/model generation call is
   not its own independent review. The one exception is the explicit operator
   opt-out (`--no-llm-review` per invocation, or `harness.allow_unreviewed_smoke`
   per deployment): the step then persists a marked bypass record
   (`verdict: "bypassed"`, `reviewer: "none"`) bound to the same digests, writes
   a policy audit row per qualification, and never satisfies the human
   promotion gate by itself.
4. **Smoke fuzz** -- after the LLM review passes, reload the exact harness and
   recheck its build inputs before authorization, run allocation, image
   resolution, or staging. Request a 60-second run with a tiny seed corpus; before
   staging evidence, `hf-service` validates that engine and duration against the
   current fuzzing policy. The resolved duration, memory, and CPU values are one
   immutable `FuzzRunConfig` used unchanged by the engine command, runtime limits,
   persisted run evidence, and smoke summary. Require no immediate crash on
   empty input and at least one exec/sec.
5. **Iterate** -- on a static-rule error (`docs/standards/HARNESS_STANDARD.md`
   section 2), compile failure, or smoke failure, feed diagnostics back to the
   LLM for up to N rounds (default 3). A rule error short-circuits before the
   container starts, and no repair is requested once the budget is spent.
   Smoke repair (`harness_smoke_with_repair`, used by `oxfuzz fuzz` and
   `oxfuzz harness --repair N`) covers the two smoke outcomes a source rewrite
   can fix, as classified by `hf_harness::repairable_smoke_failure`: no fuzzer
   activity, and a hung run. The engine output is the repair diagnostics; the
   rewrite compiles through the compile-repair loop as a new revision, which
   is reviewed and approved again before it runs. A smoke crash is a finding,
   not a defect to repair away, and a rejected review is never fed to the
   generator, so the review stays independent of it.
6. **Review** -- persist the smoke evidence on the exact active harness record;
   the evidence binds the full source and executable SHA-256 digests to the
   smoke-run id, and a crash-free run leaves it at `SmokePassed`.
7. **Promote** -- only an explicit human action changes that exact revision to
   `Promoted`. Both promotion modes, the final post-qualification reload,
   and every full or scheduled fuzz run recheck captured build inputs as well
   as source/binary digests. Mismatches fail closed and require rebuild and
   requalification. Campaign admission performs this check before seed-provider
   calls or corpus mutation; the final fuzzer executor repeats it for all callers.
   Promotion also requires target-exercise evidence from the exact smoke run:
   when that run retained a function profile, the selected target symbol must
   carry a positive counter. A measured run that never entered the target is
   refused, because compiling, passing review, and running without a crash are
   all satisfiable by a harness that never calls the target. A run that retained
   no profile is unverified rather than failed;
   `fuzzing.collect_function_coverage` defaults to whether the `proof-carrying`
   feature is built, at a measured cost of about 4% of fuzzing throughput, so
   disabling it trades target-exercise evidence for that throughput.

### 3.1 One Captured Input Set per Compile Attempt

The service owns one resolver for both direct `harness_compile` and each
`compile_source_with_repair_locked` attempt. After staging and immediately
before compilation, capture canonical project, optional current profile digest,
selected database path and its exact bounded bytes, parsed context, selected
marker identity/digest, image tag, and resolved immutable image reference.
Validate staged marker identity against the saved profile. Read database bytes
once (at most 64 MiB, regular-file and containment checks), hash those bytes,
and derive compilation flags from that same parsed value. The ordered token
vector returned by `hf_discovery::build_context::staged_compile_flags` is both
the emitted vector and the source of the flags digest; do not independently
reconstruct flags for hashing.

Configured compile-database readiness requires a successfully parsed nonempty
entry list with nonempty compiler invocations, even when the allowlisted ordered extra-flag vector is empty. Such
an empty vector remains captured build-input evidence, together with the exact
database bytes; it is not absence of a configured database. Legacy unconfigured
resolution continues treating databases without extra flags as no context. The
shared parser decodes command-form quoting and escaping without shell execution
or expansion; normalized databases use argument arrays to preserve token values.

`build_input_sha256` hashes versioned canonical serialization with explicit
fields for optional `profile_sha256`, optional raw database-byte SHA-256,
ordered emitted-flags SHA-256, and immutable image ID. Absent database/profile
values are explicit nulls, including Rust/no-database compilation. Profile
identity already binds the component, database path, options, dependencies,
marker, and saved image. The in-memory capture owns the exact bytes and tokens
for its attempt; the durable input row records their digests, not a later reread.

Use an image/options-aware `hf-harness` compile/try-compile entry point and pass
`SandboxOptions.image = Some(captured_immutable_reference)`. Recording an image
ID while dispatching a mutable tag is insufficient. The existing wrapper may
remain for unaffected callers, but shared service compile paths use the pinned
entry point. Resolve a fresh capture before each repair attempt. If a profile,
database, or image changes during the awaited compile, retain successful
compilation with its old captured inputs; the next guarded action must reject
it against current inputs. Never reread after the await and label the old binary
with new inputs. A configured readiness failure is not a repair-provider prompt.

Every new service compilation requires an available persistent Store before provider
or runtime work, including projects without a profile or database. Pure draft/read
paths may remain store-free. Historical unconfigured stored harnesses without
input rows preserve exact source/binary approval behavior.

Configured provider context is retained before dispatch in immutable
`harness_build_contexts` records: version 1, canonical project, profile digest,
exact database digest, and the exact serialized BuildContext supplied to prompt
rendering. No additional profile fields are rendered. A storage failure prevents
the provider call. This is scoped to configured context; legacy prompt behavior
is unchanged. Records survive profile replacement and are deleted with project
knowledge. The serialized context is strict and bounded to 64 KiB.

Executing admission reuses a retained successful Ready diagnosis matching the
exact profile, immutable image, and all merged prerequisites, then checks the
live image and current filesystem inputs. An immutable image with network-free
probes in an empty workspace permits reuse of dependency evidence. Missing
matching diagnosis is `build_diagnosis_unavailable`, including feature-off builds.
Compile staging explicitly copies the selected bounded regular marker and checks
its digest; legacy source staging alone does not include build markers.

A successful attempt inserts the new immutable harness revision and its
`harness_build_inputs` row in one storage transaction before `harness.source`
and `harness.active` expose it. A failed compile writes no input record. If
persistence fails, publish no new active marker and propagate the error. The
storage transaction reserves the SQLite writer before reads, shares the
existing exact-revision checks, and accepts an identical input retry for the
same harness UUID only; differing fields are rejected. Input evidence is not
mutated when ordinary qualification updates the harness status. No fields are
added to `hf-core::Harness`, core approval types, or Work Order v2 solely for
profiles; exact Work Order compile/review/smoke/promotion uses these shared paths.

### 3.2 Enforcement and Read-Only Availability

A configured harness requires a retained input row matching current profile,
database, staged flags, and immutable image. Adding a profile to a historical
harness without a row requires rebuilding and requalifying it. Unconfigured
historical harnesses without a row retain existing source/binary/approval
checks; clearing a profile explicitly returns the project to that behavior.
Storage failures never masquerade as missing optional configuration.

Provider-bearing `harness_generate`/draft and review admission must resolve the
configured image tag live and compare its immutable ID with the saved profile
before any provider access. A moved tag is `Stale` even when retained diagnosis,
profile, marker, database, and flags still match; image-resolution failure is an
error. Retained diagnosis cannot substitute for this admission check.

Use one pre-review input check after exact harness/language/status selection
and before `require_harness_ai_review`, including the live image check above.
Shared `harness_smoke_locked` rechecks retained/filesystem inputs after review
awaits and reloads, before `Action::RunHarness`, run allocation, or staging.
The executing-mode check also verifies the live immutable image immediately
before sandbox dispatch. Compose the input checks with
`verify_harness_qualification_locked` for already-qualified harnesses, including
policy/revert and corpus operations. Both
`harness_promote_locked` and `harness_promote_with_findings` check before
mutation; the exact clean path checks again after its final reload. The
promotion transaction reserves the writer before reads, compares the expected
current profile/input digest, and preserves existing exact revision/approval
logic. Concurrent profile saves have a defined before/after order with promotion.
Filesystem checks occur immediately before mutation; later filesystem changes
are rejected again at execution.

`run_campaign` passes its exact promoted harness into the shared seed-generation
operation. That operation checks current configured inputs after discovery and
before provider dispatch, and again after provider/target-resolution awaits,
immediately before publishing provider or heuristic seeds. A provider failure
still uses the existing heuristic fallback. Campaign discovery, validation,
storage, and corpus-publication errors propagate before fuzzer dispatch; they
are not optional provider failures. Standalone seed generation does not require
a qualified campaign harness and preserves its existing fallback behavior.
`run_fuzzer_with_started_inner` and each engine-backed corpus executor repeat
executing-mode checks immediately before sandbox dispatch, preserving existing
source/binary, human approval, policy, and workspace checks. Each later showmap
dispatch rechecks after the preceding command returns. Coverage pruning and
minimization check again before corpus mutation; regeneration checks before
removal, provider access, and seeding. Changed inputs leave an operation-specific
failure and prevent the next side effect. A UI readiness view,
wrapper, or Work Order preflight is not the executor check.

Executing mode must resolve the configured image tag, compare it to the saved
immutable ID, and probe prerequisites through the sandbox as needed. The
zero-runtime/image/provider rule applies only to read-only corpus availability,
not provider-bearing generation/review admission. Read-only corpus capabilities
use only validated stored profile/input records, current marker
and database bytes/flags, and a retained successful diagnosis for the same
profile/image ID with satisfied dependencies. They never call `RuntimeAdapter`,
`system_status`, `resolve_image_reference`, or a provider. Missing matching
retained evidence returns `build_diagnosis_unavailable`; retained evidence does
not claim that a Docker tag still identifies that image now. The executor
performs the live check. Durable records and configured-input enforcement
remain available with `build-doctor` disabled, including no-default builds.

## 4. Templates

Harness prompts are rendered by `hf-prompt`'s built-in per-language,
per-engine renderers in the binary; each renderer guarantees the engine entry
point is present. No template files live in `config/prompts/`.

## 5. Safety

- Harness source is written to `fuzz_workspace/` only, never into the target
  project unless the user opts in.
- Generated harness source passes the static rules in
  `docs/standards/HARNESS_STANDARD.md` section 2 before any container starts.
- The exact compiled source passes a separate fail-closed LLM review before the
  high-risk human approval prompt and smoke execution. Review evidence is
  durable and bound to both source and compiled-binary digests; a review of an
  earlier or substituted revision is invalid.
- A `compile_commands.json` is a file inside the untrusted project whose values
  reach a compiler invocation, so it is validated by an allowlist rather than a
  denylist: include directories must resolve inside the project root, a `-D`
  must name a C identifier and carry no control character, `-std=` must name a
  dialect and version, and code-generation flags come from a fixed list.
  Optimization and warning flags are dropped so a project cannot override the
  sanitizer build oxfuzz needs. Rejected tokens are recorded, not discarded
  silently. Every emitted token is shell-quoted in the single place the compile
  command is built.
- Staging a project into the sandbox workspace refuses symlinks, skips version
  control and build output, and stops at a file cap, so an untrusted project
  cannot turn staging into an unbounded host traversal or pull in a file from
  outside its own root. The corpus and run-output directories are never
  compiled: they hold attacker-controlled bytes that may carry a source name.
- Build and smoke fuzz always run in `hf-runtime` sandbox.
- Smoke qualification fails before staging or run reservation when its engine
  is disabled or its 60-second request exceeds the configured duration ceiling.
- The agent never executes a harness directly on the host.
- `harness.source` and `harness.active` bind the active binary to its persisted
  source and qualification id. The smoke summary binds that record to the full
  source and executable digests that actually ran. Every successful recompile
  creates a new active revision and invalidates prior approval.
- Agents may prepare and smoke-test a harness, but they cannot promote it.

### 5.1 Coverage-Plateau Refine Proposals

A campaign whose final iteration plateaus on coverage without a crash may
draft a refined harness aimed at the uncovered frontier (only when a provider
is configured and `CompileHarness` is already policy-allowed). The proposal is
compiled in `<project workspace>/.refine-proposals/<target>`, not in the target
workspace: compiling there would replace the promoted binary and active marker
and block the next campaign until the unqualified revision was smoke-tested and
promoted. The proposal is persisted as a `Compiled` revision and its id is
reported in `CampaignOutcome.refine.harness_id`. `harness_adopt_revision`
(`oxfuzz harness --adopt <id>`) recompiles that exact source in the target
workspace as a new revision with the stored sanitizer and CmpLog setup; it
requires the same target, engine and language, and carries no approval, so the
normal review, smoke qualification and promotion follow.

### 5.2 Finding Repair Proposals

The `finding-repair` feature turns one retained finding into a harness repair
proposal through `oxfuzz triage --repair-harness <id>`, the REST route
`POST /findings/{id}/harness-repair`, or the Triage view.

Only a finding that points at the harness qualifies: `HarnessDefect`, or
`InputIndependentFault` (`triage-disposition-design.md` section 4.1). Changing
the harness in response to any other finding would hide it, so the operation
refuses those before any provider call. It also refuses `--ai off`, because
repair is model-only, and a finding whose run used a different harness than the
active one, because its evidence describes other source.

The request is rendered, retained in `finding_harness_repairs`, and only then
dispatched. Crash output and project source are labelled as untrusted data, and
code fences inside them are neutralized so they cannot end the block they are
shown in. The prompt asks for a correction of the API usage throughout the
harness, and forbids skipping the target, signal handlers, disabled sanitizers,
and checks for the bytes of this crash. For an input-independent fault it asks
the model to return a correct harness unchanged.

| Answer | Outcome | Effect |
| --- | --- | --- |
| Changed source that compiles | `proposed` | `Compiled` revision in the proposal workspace |
| Same source | `unchanged` | No revision |
| Defines its own copy of the target, or no longer calls it in a function body | `rejected` | Not compiled |
| No code block, provider failure, or compile failure | `failed` | No revision |

A proposal uses the workspace and adoption path of section 5.1. It replaces no
active revision, binary, or source, runs no code, and carries no approval.
Adoption is a separate explicit action that creates a new revision, followed by
the normal review, smoke qualification, and human promotion. A proposal does not
count as a usage review, so a held finding stays out of SARIF and `DefectDojo`.

The target checks guard against two direct ways to make a crash vanish:
dropping the call, and replacing the project's function with a local copy, which
would still compile and appear to call it. They are not proof that the repair
exercises the target, and they cannot tell whether its use of the API is right;
a trial with a local model produced a compiling fix that passed unterminated
input to a C-string API. Review, behavioral qualification, and promotion remain
responsible for that. The operation does
not replay the crash against the proposal, because that would execute source no
one has reviewed.

## 6. Harness Tournament

Status: **active implementation**. Owner: `hf-service`, behind the
`harness-tournament` feature.

### 6.1 Goal

One draft is a sample of one. The tournament generates several harness
candidates for the same target, takes each through the existing compile and
smoke paths, and ranks them on what actually happened, so the operator promotes
a harness that was chosen against alternatives rather than the first one the
model produced.

### 6.2 Candidates

A tournament of `n` candidates produces one deterministic heuristic draft and
`n - 1` LLM drafts. The heuristic baseline is always included: it costs no
model call, and a tournament where every LLM draft fails should still leave the
operator something that builds. LLM variation comes from independent draft
calls, not from prompt mutation, so a candidate is never handicapped by a
prompt the others did not get.

The candidate count is bounded. Each candidate costs a model call, a sandbox
compile, and a sandbox smoke run, so an unbounded tournament is an unbounded
bill.

### 6.3 Evidence

Every candidate is compiled through the existing repair loop, and every
candidate that compiles is smoke-qualified. Both results are retained for every
candidate, not only the winner:

- source digest, so a candidate is reconstructable;
- whether it compiled, and how many repair passes it needed;
- the compile diagnostics when it did not;
- the smoke verdict, executions per second, and crash count when it did; and
- whether the smoke profile shows the target entered, when one was collected.

A tournament that produces no compiling candidate is a result with its
diagnostics, not an error.

### 6.4 Ranking

Ranking is deterministic and objective. Candidates are ordered by, in sequence:

1. compiled before not compiled;
2. a candidate whose smoke profile shows the target was never entered, after
   every other one that compiled: it cannot be promoted;
3. smoke verdict `Pass` before `Suspect` before `Fail` or absent;
4. target entry measured before not measured;
5. fewer repair passes;
6. higher executions per second; and
7. lower candidate index, so equal evidence yields a stable order.

No model opinion enters the ranking. Executions per second is a tie-break among
candidates that already passed, never a primary signal: a harness that does
nothing quickly is not better than one that does the right thing.

### 6.5 What the Tournament Does Not Do

It does not promote. Promotion stays the existing explicit human step against
the existing approval evidence, and the tournament's ranking is an input to that
decision rather than a substitute for it.

Because each compile writes the workspace's active-harness marker and binary,
the tournament recompiles the winner after ranking so the workspace holds the
winner's artifacts rather than the last candidate's. That recompile creates a
new harness revision with a fresh captured input record. It must be reviewed
and smoke-qualified before promotion; a previous candidate's evidence cannot
qualify the new binary.

### 6.6 Rejected Alternatives

- **Ranking with an LLM judge** -- the product position is that model opinions
  are advisory; a promotion decision must rest on what was observed.
- **Skipping smoke for all but the front-runner** -- a candidate that compiles
  but does nothing at runtime would win on static signals alone.
- **Prompt-mutating each candidate** -- differences would then reflect the
  prompt rather than the draft, and a losing candidate could not be attributed.
- **Auto-promoting the winner** -- promotion is a human approval bound to
  qualification evidence, and the tournament does not create that authority.
- **Dropping losing candidates' evidence** -- an operator cannot judge a
  selection without seeing what it beat.

## 7. Open Questions

- Native AFL++ and libFuzzer mutators use the existing review/qualification/promotion lifecycle; see [Managed native mutators](managed-mutators-design.md).
- How to share harness scaffolding across engines for the same target?

## 8. Tests

- Unit: draft -> compile -> smoke loop with a mocked LLM and a trivial
  target function.
- Integration: generate a harness for a fixture `parse_value` and assert
  smoke fuzz completes.
- Integration: promotion before smoke fails; a full campaign before promotion
  fails; smoke and promotion update the same persisted harness id; tampering
  with either qualified artifact blocks promotion and campaign execution.
- Unit: a compile database yields only allowlisted flags, rejects an include
  directory outside the project root, and its tokens survive shell quoting.
- Unit: a harness whose source breaks a static rule never reaches the sandbox.
- End-to-end: a project with sources under `src/`, headers under `include/`,
  and a compile database compiles; the same project without the build-context
  feature fails on the missing header.
- Unit: tournament ranking orders compiled over uncompiled, `Pass` over
  `Suspect` over `Fail`, then fewer repairs, then higher throughput, then index.
- Integration: every candidate's evidence is retained, a tournament with no
  compiling candidate is a result rather than an error, and the tournament
  promotes nothing.

- Integration: configured `NeedsBuild`/`Stale`/`Invalid` stops draft before
  provider calls; unconfigured best-effort prompts and four-location resolution
  remain available.
- Integration: direct and repaired compiles use one bytes/flags capture per
  attempt and the captured immutable image; concurrent profile/database edits
  never relabel an old binary. Failed compilation stores no inputs.
- Storage: atomic harness/input insertion failure leaves no partial pair or
  active marker, exact retries succeed, and differing input retries fail.
- Integration: direct review/smoke, both promotion modes and final reload,
  campaign admission before seed generation, and final fuzzer/corpus executors
  reject stale configured inputs, including Work Order callers. Rebuilding and
  requalifying restores eligibility.
- Integration: changed configured image tag with otherwise identical retained
  diagnosis/profile/marker/database/flags reports `Stale` at generation/review
  admission and makes zero generation/review provider calls. For the same
  fixture, read-only corpus availability still makes zero runtime/image calls;
  final executors independently recheck the live image before dispatch.
- Integration: read-only corpus readiness invokes no runtime/image/provider
  and names missing diagnosis evidence; feature-off builds retain configured
  enforcement and accept unconfigured historical harnesses without input rows.

## Optional Clang Context

With the `clang-analysis` feature, ordinary and persistent drafts may consume a
previous explicit compiler analysis. The service selects successful evidence
by canonical project, target ID, and language, verifies source/database/profile/
scope/image freshness, and retains the exact rendered section in
`harness_clang_contexts` before provider dispatch. Storage errors stop dispatch;
stale or absent analysis preserves baseline drafting. Drafting starts no scan.
The section supplies typed declarations, header locations, call sites, potential
forward/reverse routes, and explicit unresolved/omitted counts. It establishes
neither symbolic feasibility nor observed target entry. See
[Clang Harness Analysis](clang-harness-analysis-design.md).

## 9. Behavioral qualification

The `hf-service/harness-behavior` feature extends the reviewed, human-authorized
smoke operation with bounded AFL++ observations on the exact retained binary.
One versioned immutable report belongs to the smoke run, source digest, binary
digest, and immutable image. The smoke response and historical read API expose
that report. Unsupported engines and incomplete measurements report unavailable.

The service retains deterministic input A and a same-length mutation B, sampled
from the initial corpus when possible, and an empty baseline. Independent
`afl-showmap -I` invocations measure fresh A, repeated fresh A, and fresh B. An
ordered three-file list measures A, B, A in one forkserver session when the
executable advertises AFL persistent support. `AFL_FUZZER_LOOPCOUNT=100` keeps the
canonical driver alive across this three-input sequence. Per-file maps, exact
inputs, invocation arguments, limits, and outcome are retained. The AFL cmin
output mode (`-Z`) leaves an empty map for each crashed or timed-out input, so
an earlier B failure cannot disappear behind the final A exit status. Its
single-digit count class and following edge identifier are strictly decoded. A missing map,
nonzero exit, timeout, malformed/oversized map, or absent persistent signature
never counts as a successful observation. The empty-input observation uses the
single-file showmap form because AFL's file-list reader skips empty files.

Comparisons distinguish input-sensitive coverage, no observed variation, fresh
repeat instability, and A-B-A contamination. Identical maps only establish that
these samples did not distinguish behavior; they do not prove the harness ignores
all input. Comparing nonempty maps with empty input is an entry-rejection proxy,
not a target return-code measurement. The forkserver may restart a child that exits normally; equal maps establish
only no observed contamination under that protocol, not proof of process reuse
or complete state reset. AFL maps include harness code, so target-only
coverage growth remains explicitly unavailable; existing exact function profiles
continue to measure target entry. Repeated-input instability or measured A-B-A
contamination refuses promotion through both promotion executors; inconclusive
input variation remains advisory. Feature-off and historical runs retain explicit
unavailable reports and existing human approval requirements.

Each command receives a validated `harness.behavior_probe_timeout_secs` ceiling
(default five seconds, range 1–60), capped by the resolved smoke duration and
fuzzing resource policy. There are at most five commands and seven input
observations. Inputs and list files are immutable sandbox mounts; only map output
is writable. Before every dispatch the exact binary/source and image are checked
again. All commands execute through `hf-runtime`, never on the host. This uses
AFL++ 4.09c's documented ordered `-I` reader and persistent forkserver, avoiding a
second diagnostic build with different instrumentation or unreviewed source.

## Exact operator-supplied source in onboarding

The existing onboarding pipeline accepts `FuzzRequest.prepared_harness:
Option<PreparedHarnessSource>`, with exact UTF-8 `source` and lowercase full
`sha256`. Its executor requires an explicit target and validates a nonempty
source of at most 1 MiB, no NUL, and exact SHA-256 before any discovery, model
request or sandbox operation. This is a hard ingress ceiling, not a replacement
for sandbox resource limits.

For supplied source, onboarding never reuses a promoted harness and never calls
drafting or repair. It calls the existing `harness_compile` exactly once; a
compile error or failed status terminates the pipeline. Smoke/model review and
promotion use the exact compiled harness ID/source. Campaign dispatch checks
that same ID/source digest inside the executor, including every campaign
iteration, so a concurrent active-revision replacement cannot silently run a
different harness. Existing sandbox, independent model-review/audited-bypass,
and human approval checks remain mandatory.

CLI `oxfuzz fuzz PROJECT --target SELECTOR --harness-source FILE
--harness-sha256 SHA256` reads the frozen file with a bounded reader. Both flags
and the explicit target are required together. Service validation is authoritative
for direct callers as well. `--ai require` still requires the model for independent
review and other configured enrichment; `--ai off` needs the existing explicit
review bypass. Supplying a source never implies approval. Stage/output provenance
labels it supplied and records its digest, without claiming model authorship.

The existing Harness editor/import flow continues to compile supplied source and
then review/smoke/promote it through these same service methods. This extension
adds an exact-source entry to onboarding for repeatable trials, not a competing
editor or a new execution permission.

### Retained behavioral evidence in the workbench

Harness review items expose the retained qualification run ID. The Harness view
loads that run's behavioral report on hydration through the existing read-only
service API; History exposes the same panel for qualification runs. Before
showing results, presentation checks the service-owned run project/target and
report run identity, plus source/binary identity when supplied by the harness
review item. Missing evidence and read errors remain explicit. Selection changes
invalidate pending reads. Each check displays its translated name separately
from its observed/suspect/unavailable status.

### Current revision evidence in the desktop and web workflow

Approval and Run readiness read the service-resolved active harness revision,
not the first historical review or any previously promoted revision. The review
history remains available separately. Compilation invalidates the displayed
qualification evidence, and finishing a smoke test reloads the active revision's
independent review, digests, and smoke measurements before approval is enabled.
