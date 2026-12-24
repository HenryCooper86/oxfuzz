# CLI Reference

[← Back to the README](../../README.md)

## Quick Start (CLI)

### 1. Initialize configuration

```bash
oxfuzz init
oxfuzz doctor
```

This materializes the supported `*.example.toml` templates and creates the
database. `init` prints the config directory it wrote to. Every command
resolves that directory in the same order:

1. `--config <dir>` (a global flag, accepted before or after the subcommand),
2. the `HF_CONFIG_DIR` environment variable,
3. the per-user config dir, when it already holds config files
   (`~/Library/Application Support/oxfuzz/config` on macOS,
   `$XDG_DATA_HOME/oxfuzz/config` or `~/.local/share/oxfuzz/config` on Linux,
   `%APPDATA%\oxfuzz\config` on Windows, which is not supported for now),
4. the enclosing source tree's `config/`, found by walking up from the current
   directory (kept for development). A walk-up binding prints a one-line
   stderr warning naming the directory and the `HF_CONFIG_DIR` override, so
   running the CLI inside an unrelated Rust project that has a `config/`
   directory never binds that project's files silently.

A `--config`/`HF_CONFIG_DIR` value naming an existing non-directory fails at
startup with the exact problem; a directory that does not exist yet is created
on demand (this is how `init` and the test fixtures use it). Environment
overrides remain explicit in `.env.example`; `init` does not create or modify
`.env`.

### 2. Configure an LLM provider

A provider drives harness drafting and repair, AI ranking, seed and dictionary
generation, triage reports, and the independent pre-execution review that smoke
qualification requires by default. To run without one, see "Offline / no-key
operation" below.

Copy `config/providers.example.toml` to `config/providers.toml` (in the
resolved config directory) and fill it in, then export the matching key in the
environment that launches `oxfuzz`:

```toml
[[providers]]
id = "openai-main"
provider_type = "openai"
model = "gpt-4o"
tags = ["reasoning", "general"]
api_key_env = "OPENAI_API_KEY"
```

```bash
export OPENAI_API_KEY=sk-...
```

`api_key_env` names the environment variable that holds the key; it is not the
key itself. An inline `api_key = "..."` is also accepted, but keep it for
placeholders such as a local Ollama endpoint: a key written into a config file
is easy to copy or commit by accident. A provider whose key variable is unset
or empty is not constructed.

`HF_PROVIDER_API_KEY` (with optional `HF_PROVIDER_MODEL`, default `gpt-4o`, and
`HF_PROVIDER_BASE_URL`, default `https://api.openai.com/v1`) is a
single-provider, OpenAI-compatible fallback. It is used only when
`providers.toml` yields no usable provider: the file is absent, no provider in
it could be constructed, or the config directory failed its private-permission
check. When `providers.toml` has a usable provider, `HF_PROVIDER_API_KEY` is
ignored. See [Choosing an LLM provider](CONFIGURATION.md#choosing-an-llm-provider)
for provider types and examples.

`.env.example` is a variable reference, not an automatically loaded file. If
you keep local values in `.env`, export them before launching the process (for
example, `set -a; source .env; set +a` in a POSIX shell).

Offline / no-key operation uses two separate controls:

- `--ai off` (on `discover`, `harness`, `run`, `campaign`, `fuzz`, `triage`,
  and `ci`) means the command calls no model for authoring or analysis:
  `harness` drafts from the heuristic template and skips repairs, `run` uses
  heuristic seeds and no dictionary enrichment, `triage` persists crashes with
  no report drafts or verdicts, and `discover --rank` keeps scan ranking.
  `--ai off` does not bypass the pre-execution review. `run`, `campaign`, and
  `ci` execute an already promoted harness, so they need no review and run
  fully offline with `--ai off`. `fuzz --ai off` detaches the provider for the
  whole pipeline, so a fresh smoke stage fails closed unless you also pass
  `--no-llm-review`. `harness --ai off` still sends the smoke review to a
  configured provider.
- `--no-llm-review` (on `harness` and `fuzz`) smoke-qualifies without the
  independent LLM pre-execution review. Without it, smoke qualification with no
  provider fails closed. `harness.allow_unreviewed_smoke = true` in
  `oxfuzz.toml` sets the same bypass for the deployment. Every bypass is
  persisted as a marked review record and a policy audit row; without the
  model review, only the lexical lint and your own promotion decision check the
  harness, and promotion still requires human approval.

A fully offline first run is therefore
`oxfuzz fuzz <project> --ai off --no-llm-review`.

### 3. Authorize execution before the first run

Running a generated harness and launching a fuzzer are high-risk actions. The
default guardrail policy requires approval for them. Compiling a harness in the
sandbox is allowed without a prompt and recorded. On a terminal
(stdin and stderr both TTYs) the CLI asks per action:

```text
[approval] High-risk action 'run libfuzzer for 1800s' requires approval [y]es/[n]o/[a]lways:
```

- `y` approves that one request; the next one asks again.
- `n` denies it. An empty answer, end of input, or anything unrecognized also
  denies -- the prompt fails closed.
- `a` approves and allows that action kind (`run_fuzzer`, `run_harness`, ...)
  for the rest of the process. The memory is per kind and per invocation; it
  is never persisted.

Every outcome is echoed to the transcript (`[approval] approved: ...` /
`[approval] denied: ...`) and persisted in the policy audit trail (`oxfuzz
policy decisions`).

When stdin or stderr is not a terminal -- a pipe, CI, or any headless launch --
the CLI never prompts and never blocks on input. Approval then comes from the
environment, as before:

```bash
export HF_AUTO_APPROVE=1
```

`HF_AUTO_APPROVE=1` also approves without prompting on a terminal.
`HF_GUARDRAILS=permissive` instead auto-approves every action with an audit
trail; reserve it for trusted local loops. `oxfuzz serve` always uses the
environment policy: a server's approvals cannot come from its own terminal.
The desktop app asks for approval through an interactive dialog and does not
read these variables: it removes both from its own environment at startup, so
neither its scheduler nor its embedded REST server sees a value exported in
the shell it was started from. See `.env.example` for the full variable reference and
the [Safety Model](SAFETY_MODEL.md) for the reasoning.

### 4. Qualify and review a retained harness

```bash
# Discover and rank targets in a project
oxfuzz discover /path/to/project --lang c --rank

# Export an immutable authoring packet. The packet carries its work-order SHA-256.
oxfuzz work-order export /path/to/project --target parse_value --lang c \
  --engine afl++ --out work-order.md

# Author harness.c from that packet, then retain the submission UUID in the JSON.
oxfuzz work-order import --work-order <work-order SHA-256> \
  --source harness.c --origin human

# Compile, independently review, and smoke-test that immutable submission.
# Retain the attempt UUID returned in the JSON.
oxfuzz work-order qualify --submission <submission UUID>

# Stop and review the exact source, lint, review, binary digest, and smoke result.
# Promotion is a separate human action bound to that retained attempt.
oxfuzz work-order promote --attempt <attempt UUID>
```

`--rank` uses AI assessment when a provider is available. The JSON includes
the ordered inventory, per-target UUID assessments, `candidate_sources`
(`ai_assessed` or `scan_only` in inventory order), `ranking_source`, and a
reason when it falls back to scan ranking. `--ai auto` keeps scan results when
the provider is missing or fails; `--ai require` reports an error if AI cannot
assess every admitted target; `--ai off` uses scan ranking only. AI assessment
considers at most 64 targets in batches of 16, and leaves every original
`fit_score` unchanged. The desktop Discover screen runs this assessment
automatically after its initial scan and displays the three factors directly.

Discovery scans more languages than the harness pipeline can build. Every
candidate carries a derived `harnessable` flag from the single
`TargetLanguage::harnessable` predicate (C, C++, Rust, Go, Python, Java, and
JavaScript today; Go builds only under the `go-native` engine, Python only
under the `atheris` engine, Java only under the `jazzer` engine, and
JavaScript only under the `jazzer-js` engine). A scan of a language without a harness path still runs and
persists its inventory, but each candidate is marked `"harnessable": false`
and stderr notes that harness generation is not yet available for that
language, naming the supported set. Harness draft/compile/generate, `oxfuzz fuzz` target
auto-selection, and `oxfuzz campaign` enforce the same predicate, so a
discovery-only target fails with that message at the harness boundary rather
than at a late build step.

### 5. Run and inspect the campaign

```bash
# Work Order runs always use the complete selector returned by the retained order.
oxfuzz run /path/to/project --target src/parser.c::parse_value \
  --engine afl++ --duration 60m

# Read retained health without changing the run.
oxfuzz health --run <run UUID>

# Triage the crashes it found
oxfuzz triage /path/to/project --target src/parser.c::parse_value

# Explicitly run or resume the retained six-step terminal closeout.
oxfuzz closeout --run <run UUID>
```

`work-order import` and `work-order qualify` never promote. Rerunning
`oxfuzz harness` generates a new draft, so it is not an approval operation for
the source you just reviewed. A full campaign requires the exact promoted
harness revision and still executes only through the mandatory sandbox.

### Optional Semgrep target enrichment

After ordinary C or C++ discovery, you can explicitly enrich the ranking:

```bash
oxfuzz discover /path/to/c-project --lang c --semgrep
```

`--semgrep` exists only in builds with the non-default `semgrep-enrichment`
feature (`cargo build -p hf-cli --features semgrep-enrichment`); the default
binary does not accept it. The feature is off by default because its ranking
benefit has not been measured against the baseline. CI still builds and tests
it.

Without `--semgrep`, discovery is unchanged and Semgrep does not run. The
enriched output is labelled **Semgrep static-analysis signals**. A signal is an
advisory prioritization hint, not a confirmed vulnerability or a fuzzing crash.
Each target retains its immutable base discovery score, shows the Semgrep
boost separately, and reports the effective score used for ordering. Distinct
matched rules contribute by severity, but the total boost is capped at `0.20`
and the effective score cannot exceed `1.0`.

The first release supports only C and C++, permits one active enrichment
operation per canonical project, and lets Ctrl-C or the desktop **Stop** action
cancel that exact operation. Source or base-score changes make a saved overlay
stale; oxfuzz then uses base-only ranking and asks you to rediscover or rerun
enrichment. Scan, validation, mapping, persistence, cancellation, or cleanup
failure is atomic: partial findings and partial score changes are never
published.

The sandbox uses Semgrep CE `1.169.0` and the reviewed
[`0xdea/semgrep-rules` commit `4d66ecf30bfb1809a984085f2c86a8c3915bfc71`](https://github.com/0xdea/semgrep-rules/tree/4d66ecf30bfb1809a984085f2c86a8c3915bfc71)
offline. Runtime scans do not contact the Semgrep Registry and do not accept
user-provided rules, configuration, flags, tokens, or autofix requests. CVE
Binary Tool integration is outside this release's scope.

### Optional Clang analysis (`discover --clang`)

```bash
oxfuzz discover /path/to/c-project --lang c --clang
```

`--clang` exists only in builds with the non-default `clang-analysis` feature
(`cargo build -p hf-cli --features clang-analysis`); the default binary does
not accept it. It runs a sandboxed Clang helper over the C/C++ build
configuration and retains compiler-resolved function identities, typed
declarations, and call sites as advisory context for harness drafting. It does
not combine with `--rank`, `--ai`, or `--semgrep`. The feature stays opt-in
because the [Clang effectiveness comparison](../acceptance/clang-effectiveness-2026-10-20.md)
measured no aggregate coverage gain. See
[Clang Harness Analysis](../design/clang-harness-analysis-design.md).

## Command Reference

| Command | What it does |
| --- | --- |
| `init` | Scaffold config from templates into the resolved config directory (see Quick Start) and create/migrate the database. |
| `doctor [--engine <e> [--duration <d>] [--require-provider]] [--build-image] [--json]` | Probe Docker and bundled engines. When the sandbox image is missing, the output names how to build it (`oxfuzz doctor --build-image`, `scripts/build-sandbox.sh`, or the canonical `docker build` command; JSON carries it as `sandbox_image_remedy`). `--build-image` runs that build from the source checkout's `docker/sandbox/Dockerfile` -- the same build the desktop app runs on first launch -- then re-probes; it fails loud when Docker is unavailable or no source checkout is found. With `--engine`, enforce selected-engine availability and run policy; optionally require provider configuration. Exit non-zero on failure. |
| `discover <project> --lang c [--rank] [--ai auto\|require\|off] [--semgrep] [--json]` | Scan a project; `--rank` requests service-owned AI assessment, and `--semgrep` (only in builds with the `semgrep-enrichment` feature) explicitly adds separate C/C++ enrichment. On a terminal the result is a ranked table (best target first, with the `oxfuzz fuzz` command for the top harnessable one); when stdout is piped, or with `--json`, it is the full JSON inventory. `--lang` takes `c`, `cpp`, `rust`, `go`, `python`, or `java`. Every candidate carries a derived `harnessable` flag, `true` for each of those languages today; a language scanned without a harness path would be marked `false` with a note naming the supported set. |
| `harness <project> --target <sym> --engine <e> [--lang c\|cpp\|rust\|go\|python\|java\|javascript] [--ai auto\|require\|off] [--draft-only [--json]] [--repair N] [--refine] [--adopt <harness-id>] [--promote \| --promote-with-findings] [--no-llm-review] [--sanitizer address\|undefined] [--cmplog] [--persistent]` | `--lang` defaults to `c`; pass `cpp`, `rust`, `go`, `python`, or `java` for those targets. A Go target needs `--engine go-native`, a Python target `--engine atheris`, and a Java target `--engine jazzer`; the operator enables each under `[fuzzing] enabled_engines`. Their harnesses are always the fixed template (Go: a package-level exported function whose parameters are each `[]byte`, `string`, `bool`, an integer or a float type, or an `any` decode destination such as `json.Unmarshal`'s `v`, which gets a fresh `*map[string]interface{}`; Python: a top-level synchronous function whose required parameters each take `bytes`, `str`, `int`, `float` or `bool`; Java: a `public static` method whose parameters are each `byte[]`, `String` or a primitive; JavaScript, with `--engine jazzer-js`: an exported function whose parameters are JSDoc-typed, or undocumented, in which case the first takes the input as a string; each template lets pass the exceptions the target's own module or `throws` clause uses to reject an input, as Troubleshooting describes), so `--ai require`, `--repair`, `--refine`, `--cmplog`, `--persistent`, and any `--sanitizer` other than the default do not apply to them. `--ai` governs the draft, compile and smoke repairs, and `--refine` (`off` drafts from the template and skips repairs; `--refine` refuses `off`); it does not affect the smoke review. Write, compile (optionally auto-repair or coverage-refine), and smoke-qualify a newly generated harness. The draft prompt carries the target's own definition and the project's promoted harnesses. `--repair N` also repairs a smoke run in which the fuzzer never reached the harness or the harness hung: the engine output goes to the model, the rewrite compiles as a new revision, and that revision is reviewed and approved again before it runs (a smoke crash is a finding and is never repaired). `--adopt <harness-id>` recompiles a stored revision of the target, such as the refine proposal a campaign prints after a coverage plateau, as the new active revision and smoke-qualifies it; it keeps that revision's sanitizer, CmpLog setup and shape, and still needs `--promote` or a later promotion. Smoke requires the independent LLM pre-execution review; with no provider configured it fails closed unless you pass `--no-llm-review` (or set `harness.allow_unreviewed_smoke = true`), which persists a marked bypass record and an audit row -- without the model review, only the lexical lint and your own promotion decision check the harness. `--promote-with-findings` promotes the active revision that the last `harness` smoke run qualified when that smoke run crashed, after you inspected the crashes with `oxfuzz triage`: it drafts, compiles and runs nothing, is refused when the smoke run was clean (use `--promote` then), and records a known-findings approval so the revision is never reported as crash-free. Without `--promote`, review the output; rerunning creates another draft. `--cmplog` (AFL++ only) also builds the CmpLog companion binary; see "AFL++ CmpLog/redqueen" below. `--persistent` (AFL++ only) drafts a persistent-mode harness (custom `main`, deferred forkserver, explicit per-iteration reset); see "AFL++ persistent mode" below. Use the retained Work Order flow below when approval must name a previously reviewed source. |
| `work-order export\|import\|list\|submissions\|qualify\|rank\|promote ...` | Manage immutable external harness packets, submissions, qualification attempts, deterministic ranking, and exact-attempt promotion. |
| `run <project> --target <sym> --engine <e> [--lang <l>] [--duration 60m] [--cpus N] [--timeout-ms N] [--resume] [--sanitizer address\|undefined] [--cmplog] [--seed N] [--dict <file>] [--ai auto\|require\|off]` | Run a sandboxed campaign with the active promoted harness (Ctrl-C cancels cooperatively). Without `--lang` the run inherits the language of the active harness; an explicit `--lang` overrides only the target lookup used to seed the corpus. `--dict <file>` stores that file as your own dictionary for the target before the run, as `dict --set` does (it does not combine with `--replay`). `--ai` covers the LLM seed corpus and the run dictionary: `off` uses heuristic seeds and no dictionary enrichment, `require` refuses to start without a usable provider and fails the run if dictionary enrichment fails. A file-qualified selector is `<relative-file>::<complete-symbol>`; a retained Work Order run always uses that complete selector. `--cpus N` requests a per-run CPU allocation within the configured `fuzzing.sandbox.max_cpus` ceiling; an allocation above one runs libFuzzer fork mode (`-fork=N`) and honggfuzz `--threads N` (AFL++ runs a single instance). `--timeout-ms N` overrides the per-input timeout for this run. `--resume` (AFL++ only) continues the most recent compatible AFL++ session instead of cold-starting; see "AFL++ session resume" below. `--sanitizer` asserts the promoted harness's build sanitizer (mismatch fails before any engine starts); see "Sanitizer selection" below. `--cmplog` (AFL++ only) drives the harness's recorded CmpLog companion via `afl-fuzz -c`; see "AFL++ CmpLog/redqueen" below. `--seed N` selects the retained campaign seed; see "Campaign seeds" below. |
| `run . --replay <run UUID>` | Replay a retained run with its recorded engine, duration, per-input timeout, and seed under current policy. The positional `.` is ignored in replay mode; the retained run resolves its original project. `--lang`, `--duration`, `--cpus`, `--seed`, `--timeout-ms`, `--resume`, `--sanitizer`, `--cmplog`, `--dict`, and `--ai` do not combine with `--replay`: the recorded configuration replays exactly (the CmpLog companion, when the original run used one, is part of the retained inputs). |
| `runs list [--project <path>] [--active] [--limit N] [--json]` | List persisted runs, newest first: short id, target, engine, status, start, duration, crashes. |
| `runs status <run-id-or-prefix> [--json]` | Show one run's full record plus its latest persisted live telemetry, when any was retained. |
| `runs stop <run-id-or-prefix>` | Cooperatively cancel a run owned by this process; exits non-zero with the reason otherwise. |
| `runs diff <run-a> <run-b> [--json]` | Exact edge-set diff between two runs' retained coverage: counts of edges only a covered (lost), only b covered (gained), shared, and union, plus capped id samples. See "Edge-set capture and diffs" below. |
| `runs capture-edges <run-id-or-prefix> [--json]` | Capture a terminal AFL++ campaign run's covered edge set on demand (replays its retained corpus through afl-showmap in the sandbox); a run that already retains one is reported without re-measurement. |
| `campaign <project> [--target <sym>] [--engine <e>] [--lang <l>] [--duration-secs N] [--iterations N] [--timeout-ms N] [--resume] [--sanitizer address\|undefined] [--cmplog] [--seed N] [--ai auto\|require\|off]` | Run and triage a bounded campaign using an already smoke-qualified, human-promoted harness. `--target` omitted picks the top-ranked discovered target (a deterministic fit-score sort, not a model call); the campaign then fails unless that target has a promoted harness for the engine and language. `--engine` defaults to `libfuzzer`, `--lang` to `c` (Go, Python, Java and JavaScript campaigns need their engine enabled under `[fuzzing] enabled_engines`), `--duration-secs` to 60 per iteration, and `--iterations` to 3; the loop stops at the first crash or the iteration cap. `--ai` covers seed generation, the run dictionary, triage reports, and the coverage-plateau refine proposal (`off` calls no model). Prints an iteration marker per iteration plus the same throttled live status line as `run`; raw engine output lines stay internal to the campaign. `--timeout-ms N` applies the per-input timeout to every iteration. `--resume` (AFL++ only) applies to every iteration: iteration N continues the output tree iteration N-1 produced. `--sanitizer` asserts the promoted harness's build sanitizer for every iteration. `--cmplog` (AFL++ only) drives the recorded CmpLog companion every iteration. `--seed N` applies the selected campaign seed to every iteration. |
| `fuzz <project> [--target <sym>] [--harness-source <file> --harness-sha256 <hex>] [--engine <e>] [--lang <l>] [--duration-secs N] [--iterations N] [--timeout-ms N] [--resume] [--sanitizer address\|undefined] [--cmplog] [--seed N] [--ai auto\|require\|off] [--no-llm-review] [--fresh] [--json]` | One-command onboarding: discover -> harness -> smoke -> promote -> campaign in a single invocation. Defaults: `--engine libfuzzer`, `--duration-secs 60`, `--iterations 3`; `--lang` omitted scans every discoverable language. `--harness-source` (with `--harness-sha256`, the expected lowercase SHA-256 of the file, and `--target`) compiles exactly that frozen UTF-8 source instead of drafting, with no repair; review, smoke, and promotion still apply. The only pause is the human promotion gate; a denial stops the pipeline before any campaign. Reuses an already-promoted harness for the same target/engine unless `--fresh` is given. `--resume` (AFL++ only) forwards to the campaign stage. `--sanitizer` selects the build sanitizer for a fresh harness and re-qualifies rather than reusing a promoted harness built with the other sanitizer. `--cmplog` (AFL++ only) builds the fresh harness with its CmpLog companion and drives it in the campaign; a promoted harness without a recorded companion is rebuilt, not reused. `--seed N` selects the campaign seed, not the smoke seed. When the smoke test already finds a crash, no harness is promoted and no campaign runs: the command triages the crash, prints the finding with its reproducing input, and exits 0 (`--json` prints `{"stopped":"smoke_crashes", ...}`). |
| `health --run <run UUID>` | Assess retained campaign health. This read-only command never stops, restarts, or resizes the run. |
| `trust --run <run UUID>` | Audit which claims about a finished run its retained evidence supports. Read-only; starts no build, run, or coverage measurement. |
| `closeout --run <run UUID>` | Explicitly run or resume the six retained terminal closeout steps. Successful/skipped steps remain retained; failed or dependency-blocked work can be retried. |
| `triage <project> --target <sym> [--ai auto\|require\|off] [--accept-usage <id> \| --hold-usage <id> \| --repair-harness <id>]` | Ingest, dedup, classify (CASR), and draft reports for crashes. `--ai` covers the bug-report drafts and the advisory per-crash verification verdicts: `off` ingests and persists crashes with no model calls; `require` fails on a missing provider or a failed verdict call. Triage works from the target's retained run workspace, so it takes no `--lang`. A fault that every benign control input reproduces is held out of SARIF and DefectDojo until reviewed: `--accept-usage` records that the harness uses the API validly and releases it, and `--hold-usage` withdraws that decision. Both run no triage. `--repair-harness` asks the model to fix the harness behind a harness defect or input-independent fault. A changed harness compiles as a proposal that replaces nothing until you adopt it with `oxfuzz harness --adopt`. |
| `corpus <project> --target <sym> --op seed\|llmseed\|grow\|prune\|cprune\|afl-cmin\|survival\|regen\|minimize\|absorb\|concolic\|import\|list [--lang c] [--from <dir>]` | Manage the corpus. `prune` removes byte duplicates; `cprune`, `afl-cmin`, `survival`, `regen`, `minimize`, and optional `concolic` have the distinct execution/provider requirements below; `import` requires `--from <dir>`, and every other operation rejects `--from`. `--lang` (default `c`) names the language the target was discovered under; `llmseed` and `regen` discover and resolve the target in it. |
| `build diagnose <project> [--json]` | Read current build prerequisites and the exact available plan without building. |
| `build profile show\|set\|clear ...` | Read or explicitly change the optional project build profile (`--build-system cmake\|make\|meson\|autotools\|bazel`; see "Build profiles" below). `show` remains available in builds without Build Doctor. |
| `build history <project> [--limit N] [--json]` | Read retained diagnosis and build output. |
| `build run <project> --expected-profile-sha256 <digest> [--json]` | Execute the exact reviewed profile in the sandbox and reject a stale profile digest. |
| `coverage <project> --target <sym> [--lcov <file>] [--html <file>]` | Summarize line/region/function coverage. `--lcov` writes the line-by-line result as an lcov tracefile with project-relative paths (for `genhtml`, Codecov, or an editor gutter); `--html` writes it as one self-contained page with the staged source, no script and no external resource. Both read the same cached measurement as the summary and exit non-zero when no measurement is available. The measurement is the C or C++ harness corpus replay under the libFuzzer coverage build. |
| `unreached <project> [--lang c]` | Rank entry points that no retained coverage measurement has ever covered. Reads cached measurements; never triggers one. |
| `attribution <project> [--lang c]` | Attribute every discovered target against retained coverage and order the result for the next harness: untouched first, partial frontier next, saturated last. |
| `regress <project> --target <sym>` | Re-run the known crash reproducers and report which still crash. honggfuzz inputs are replayed through honggfuzz, because its input buffer is what exposes a short over-read. A clean replay is reported as `NO CRASH ON REPLAY`, not as a fix. Exits non-zero when at least one stored crash still reproduces; replays that could not be verified are reported as `INCONCLUSIVE` and do not fail the command. A stored crash whose input file is gone is listed as not checked. The replay runs the workspace's current build only when it is the smoke-qualified build of the active harness; after a rebuild, smoke the harness again first. |
| `ci <project> --target <sym> [--engine <e>] [--duration 120s] [--sarif oxfuzz.sarif] [--ai auto\|require\|off]` | CI gate: requires a previously smoke-qualified, promoted harness for the target; seeds, runs, triages, and always writes SARIF (also with zero findings, so stale alerts clear); exits non-zero when crashes are found. Defaults: `--engine libfuzzer`, `--duration 120s`, `--sarif oxfuzz.sarif`. `--ai` covers the run dictionary and triage reports (seeds come from the heuristic generator); `off` spends no tokens. `ci` works from the promoted harness, so it takes no `--lang`. See [CI](CI.md). |
| `sarif <project> --target <sym> [--out results.sarif]` | Export the latest run's triaged crashes as a SARIF report for code scanning; prints to stdout without `--out`. |
| `defectdojo <project> [--target <sym>] [--test]` | Push the latest run's triaged crashes to DefectDojo as findings, using `config/defectdojo.toml`. `--target` sets the DefectDojo test title. `--test` only verifies the configured URL and token and pushes nothing. |
| `issue <project> --crash <uuid> [--draft]` / `issue <project> --test` | File one crash as an issue in the GitHub or GitLab repository, or the Jira project, named by `config/issue_tracker.toml` (Jira needs `host` and a project key in `repo`; issues are created as type Bug with a plain-text description). Filing is an approval-gated publish action and is deduplicated by stack signature. `--draft` prints the title, labels, body, and a new-issue URL without filing (prefilled on GitHub and GitLab; Jira opens its empty create form). `--test` only verifies the repository and token. |
| `kernel <project> --kernel-image <image> --rootfs <img> [--ssh-key <key>] [--manager-cfg <cfg>] [--vms 1-4] [--arch amd64\|arm64] [--duration 1h] [--json]` | Run a syzkaller kernel campaign in the sandbox: the KCOV-instrumented kernel and a disposable copy of the rootfs boot in managed qemu VMs, with KVM when the host is Linux with `/dev/kvm` and under emulation otherwise. `--kernel-image` and `--rootfs` are required unless `--manager-cfg` names them; a supplied configuration is rewritten to the managed paths and VM sizing. The run is recorded like any other, and `oxfuzz triage <project> --target <kernel image name>` ingests its crashes. See [SYZKALLER_SETUP.md](SYZKALLER_SETUP.md). |
| `binary <project> --binary <elf> [--stdin \| --socket \| --messages] [--seeds <dir>] [--libs <dir>] [--dict <file>] [--continue-from <session-id>] [--compcov] [--persistent <entry> [--persistent-iterations N] [--restore-memory]] [--arg <arg>]... [--duration 60s] [--timeout-ms 1000] [--json]` | Fuzz a Linux ELF executable you have no source for, with AFL++ QEMU mode in the sandbox. The target takes the input file as its one argument, or on standard input with `--stdin`. With `--socket` the target is a server: a preload shim compiled in the sandbox delivers each input as the byte stream of the first connection the server accepts, or as one datagram on the UDP socket it binds, and ends the process when the server asks for another connection or datagram. With `--messages` (a server mode; `--socket` is implied) the input is a sequence of messages separated by the bytes `FF FE FD FC`, and each message is sent only after the server has read the one before: one message per read on a stream, one datagram per message on UDP. The fuzzer is given the separator as a dictionary token. Write multi-message seeds with the separator between messages, for example `printf 'LOGIN\377\376\375\374LIST' > seeds/two`. Server modes need a dynamically linked target; what the server sends is discarded, so an exchange that depends on a value the server chose is not followed, and a crash in a forked connection handler is not seen. `--seeds` is a flat directory of starting inputs (one default seed otherwise) and `--libs` a flat directory of shared objects the target loads. `--dict` passes an AFL++ dictionary file (`name="token"` lines) to the fuzzer. `--continue-from <session-id>` seeds the corpus from the queue of an earlier session of the same binary (same digest). `--compcov` sets `AFL_COMPCOV_LEVEL=2` for the fuzz run, so the emulator splits multi-byte comparisons against constants into byte steps; it does not split `memcmp` or `strcmp`, which is what the dictionary is for. `--persistent <entry>` (file input only) loops on one function inside one emulated process instead of starting a process per input: a defined function name such as `main`, or a module offset such as `0x9d8` as crash frames print it. Registers are restored each iteration, each process takes `--persistent-iterations` inputs (1000 by default, at most 100,000), and `--restore-memory` also restores writable memory, which is slower. Replay and minimization still start a fresh process, so a crash that needs state left by an earlier iteration is not confirmed. The report records the resolved entry and AFL++'s stability; below about 90% the entry leaks state between inputs. The binary must be a 64-bit ELF for the sandbox image's own architecture and at most 256 MiB; it passes the same approval as running a generated harness and is never executed on the host. Each saved crash is replayed under the emulator with a crash reporter preloaded: a finding is `confirmed` when the replay ends with the signal the fuzzer recorded, and it carries the crash kind, the stack frames as module offsets, and a stack signature. Findings with one signature are grouped (`duplicate_of`, `distinct_findings`), and each distinct finding is minimized with `afl-tmin -Q`; a minimized input is kept only when it replays as the same crash. A statically linked target gets no report and its findings keep the signal only. Findings are written to the session directory and `report.json`; they are not rows of the crash table. File one with `binary-issue`. The desktop Binary view runs the same sessions and adds inspection with a suggested input mode, model-drafted seeds and dictionary refinement, live progress with stop, session history and continue, and a model explanation of each finding that reads its disassembly; see [The Desktop App](DESKTOP_APP.md). Requires the `binary-only-fuzzing` feature (on by default). See `docs/design/binary-only-fuzzing-design.md`. `--arg` (repeatable) passes an argument to the target, in order; for file input `@@` marks where the input file goes (`--arg -D --arg -j --arg @@`), and without one the file comes last. Fuzzing, replay, and minimization use the same arguments, and the session report records them. |
| `binary-issue <project> --report <session>/report.json --finding <digest prefix> [--draft]` | Draft or file one finding of a `binary` session in the tracker named by `config/issue_tracker.toml`. `--report` is the `report.json` in the session directory `binary` printed and must belong to this project; `--finding` is at least eight hex digits of the finding's input sha256, as the session summary lists it. `--draft` prints the title, labels, body, and a prefilled new-issue URL and files nothing. Filing asks for the same publishing approval as `issue`, and a finding whose stack signature was already filed returns the existing issue. The body carries the binary name and digest, signal, replay result, input and minimized-input digests, signature, and frames; no host path. |
| `bisect <project> --target <sym> --crash <uuid> --good <rev> [--bad <rev>] [--json]` | Find the first commit, on the first-parent path from `--good` to `--bad` (default `HEAD`), at which the crash input crashes. Each tested commit's sources are read from git as stored objects (no checkout, the working tree is untouched), the promoted harness is built against them in the sandbox, and the input is replayed. A commit that does not build is skipped, never guessed; when skips leave several candidates the result is that range. Compiling and running are approval-gated. C and C++ harnesses on libFuzzer, AFL++, and honggfuzz. The reported commit is where the crash is first observed, which can be a commit that exposes an older defect. See [Crash Bisection](../design/crash-bisection-design.md). |
| `dict <project> --target <sym> [--set <file> \| --clear]` | Show, set, or clear your own fuzzing dictionary for a target. The file uses the AFL++/libFuzzer format (`"token"` or `name="token"` per line; `\\`, `\"`, `\xNN` escapes; tokens of 1 to 128 bytes; at most 4096). A line an engine would reject fails with its line number. Stored tokens lead the dictionary of every later run of the target, ahead of the tokens extracted from source and proposed by the model. `run --dict <file>` performs the same store before the run. |
| `notify <project> --target <sym>` / `notify --test` | Alert the webhook named by `config/notifications.toml` when the latest run of the target has crashes; a clean run sends nothing. The alert carries the project directory name, the target, and the crash count, never inputs, traces, source, or the project path. Sending is an approval-gated publish action. Scheduled campaigns send the same alert on their own when the webhook is configured. `--test` posts a message that carries no project data. Requires the `crash-alerts` feature (default on). |
| `repro <project> --target <sym> [--engine <e>] [--lang c] [--crash <id>] [--out <dir>]` | Bundle a crash reproducer (harness, input, sources, and `REPRODUCE.md`) for handoff outside oxfuzz. For a fault in the target it also writes `ADVISORY.md` and `ADVISORY.html`: the evidence, the commands that show the fault again, and the harness, for a maintainer without oxfuzz. Defaults to the first crash and `oxfuzz_repro`. |
| `ingest <project> --file <file>` | Ingest a document (PDF/Office/HTML) into the knowledge base. |
| `knowledge index <project>` / `knowledge search <project> <query> [--limit N]` | Index a project's source files into its BM25 knowledge base, or run a full-text query over it (`--limit` defaults to 10). |
| `agent "<message>" [--project <dir>] [--agent <id>]` | Drive the conversational agent from the terminal. Requires an LLM provider. |
| `schedule list` / `schedule history [--limit N]` | List scheduled campaigns, or show recent scheduled-execution history (default 20 entries). Both only read the saved schedules, whether or not a server or the desktop app is running; a schedule that has never run lists as `last=never`, with its next fire time. |
| `schedule create <name> --project <dir> --trigger-kind interval\|cron\|once\|event --trigger-value <v> [--target <sym>] [--engine <e>] [--lang <l>] [--duration 1h] [--max-runs N] [--max-total-secs N] [--debounce-secs N] [--filter-field <path> --filter-pattern <glob>] [--max-executions-per-hour N]` | Create a scheduled headless campaign. `--trigger-value` is interval seconds, a standard five-field cron expression (minute, hour, day of month, month, day of week; for example `0 2 * * *`, with no seconds field), an RFC 3339 time, or an event type (`crash.found`, `run.completed`, `run.failed`). `--target` omitted (or empty) makes a portfolio campaign that rotates through every promoted target in the project. Defaults: `--engine libfuzzer`, `--lang c`, `--duration 1h`. `--max-runs` and `--max-total-secs` are optional budgets. `--max-executions-per-hour` limits runs per rolling hour for any trigger (absent or 0: unlimited). For event triggers only, `--debounce-secs` (at most 86400) ignores events that soon after a fire, and `--filter-field` with `--filter-pattern` fires only when the payload value at a path such as `payload.target` matches the glob. `POST /schedule` takes the same settings as `debounce_secs`, `filter_field`, `filter_pattern` and `max_executions_per_hour`. Scheduled runs use only already promoted harnesses. |
| `schedule delete\|enable\|disable <id>` | Delete, enable, or disable a scheduled campaign by id. While `oxfuzz serve` or the desktop app is running it owns the schedules, and `create`, `delete`, `enable`, `disable`, and `recovery acknowledge` refuse: make the change through that process (the server's `/schedule` routes or the desktop schedule view) or stop it first. With neither running, the change is saved for the next start and no campaign fires from the CLI. |
| `schedule recovery list` / `schedule recovery acknowledge <occurrence-id>` | List ambiguous one-time occurrences, or acknowledge one as cancelled. See "Recover an ambiguous one-time campaign" below. |
| `session new\|history\|checkpoints\|branches\|rollback ...` | Manage chat sessions and their per-turn checkpoints. |
| `report <project> --target <sym> --out report.md [--report-lang en\|zh]` | Render a full Markdown campaign report. `--report-lang zh` writes it in Simplified Chinese; file paths, stack frames, symbol names, crash signatures, engine and sanitizer names and all figures stay verbatim. |
| `export [project] [-o\|--output evidence.json]` | Export a reproducibility bundle containing scoped targets, runs, harnesses, crashes, corpus, and filesystem evidence. Omitting the project exports every persisted project; the output defaults to `oxfuzz_export.json`. |
| `serve --host 127.0.0.1 --port 8081` | Start the REST + SSE API (`hf-web`). Non-loopback hosts require `HF_WEB_TOKEN`. |
| `arm [--url <url>] [--off\|--status]` | Grant, withdraw, or report the execution authorization a restarted server needs before its scheduler resumes restored or missed work. |
| `providers` | List configured provider ids with their frozen/healthy state. |
| `providers thaw <id>` | Thaw a frozen provider after a verifying health check. |
| `model-budget` | Report the retained spending for the configured `[model_budget]` workflow in `oxfuzz.toml`. Read-only. See [Model budgets](../design/model-budgets-design.md). |
| `mutator <project> --target <sym> [--engine afl++\|libfuzzer] attach --source <file>\|grammar --grammar <file> [--emit <file>]\|status\|qualify\|promote` | Managed native custom mutators (AFL++ default, or libFuzzer). `attach` compiles a new unpromoted harness revision containing the C/C++ mutator source; `grammar` generates that source from a BNF grammar (`name = alt \| alt ;` rules of quoted terminals and rule names, first rule is the start rule) and attaches it the same way, so the generated code is reviewed, qualified, and promoted like hand-written source (`--emit` also writes it to a file); `status` reads source, artifact, image, and bounded smoke evidence; `qualify` runs the independent review and bounded sandbox smoke qualification; `promote` approves that exact qualified revision through the human gate. See [Managed Mutators](MANAGED_MUTATORS.md). |
| `automotive <subcommand> ...` | Sandboxed automotive protocol analysis and replay preparation; see "Optional automotive protocol workflows" below. |
| `policy decisions [--limit N]` | List recorded guardrail authorization decisions, newest first (default 50). |
| `tui <project> [--lang c\|cpp\|rust\|go\|python\|java\|javascript]` | Browse the target inventory and copy accurate next-step commands. `--lang` defaults to `c`. |

Userspace engines for `harness`, `run`, and `campaign`: `afl++`, `honggfuzz`,
`libfuzzer`. `syzkaller` fuzzes kernel images through `oxfuzz kernel` or the
desktop app; the harness and run commands do not accept it.

The latest run of a target, which `triage`, `report`, `sarif`, `defectdojo`,
`notify`, `repro` and the corpus commands read, is its newest run that ended
(done, failed or cancelled) and is not a smoke qualification without a crash.
Compiling a harness again ends with such a smoke run: it has nothing to
report, so the campaign before it is still the latest run, and `sarif` after
a rebuild does not export an empty document. A smoke run that kept a crash is
read like a campaign, and a target that was only ever smoked has its smoke
run.

### One-command onboarding (`oxfuzz fuzz`)

```bash
oxfuzz fuzz /path/to/project
```

`fuzz` runs the whole pipeline in one invocation, printing a stage header as
each step starts:

```text
--- [1/5] discover: scanning /path/to/project (language: auto-detect) ---
--- [2/5] harness: drafting and compiling 'parse_value' for libfuzzer (auto-repair up to 2x) ---
--- [3/5] smoke: qualifying 'parse_value' ---
--- [4/5] promote: 'parse_value' needs your approval ---
--- [5/5] campaign: 3 iteration(s) x 60s on 'parse_value' (libfuzzer) ---
```

Each stage is the operation the standalone commands run: target discovery
(`--target` picks one explicitly, otherwise the highest-fit candidate with a
working harness path that the engine can drive wins -- a Go target is
picked only when the engine is `go-native`, a Python target only when it
is `atheris`, a Java target only when it is `jazzer`, and a JavaScript
target only when it is `jazzer-js`; `--lang` pins the
language, otherwise every supported language is scanned and the picked
candidate carries its own), harness
generation with the auto-repair loop, smoke qualification behind the
pre-execution review, and the same bounded campaign `oxfuzz campaign` runs,
with the same throttled live status line. `campaign` itself is unchanged and
still requires a pre-promoted harness.

Promotion is the pipeline's human gate and is never skipped for a fresh
harness: on a terminal it asks `[y]es/[n]o/[a]lways`, and a denial stops the
pipeline before any campaign -- nothing is promoted and no fuzzer runs. For
unattended runs, export `HF_AUTO_APPROVE=1`.

Re-running `fuzz` on a target that already has a promoted harness for the
chosen engine reuses that exact revision -- no re-draft, no re-smoke, no
re-approval -- so the command is idempotent once a project is onboarded.
`--fresh` forces a full re-qualification (new draft, new review, new approval).

A failure at any stage exits non-zero and names the stage plus a remediation
(for example, a harness that still does not compile after the repair loop
suggests `--ai require` or the manual work-order flow). `--ai` governs every
model call in the pipeline (harness drafting, campaign seed generation, the
run dictionary, triage reports); `--no-llm-review` is the same audited
smoke-review bypass as on `oxfuzz harness`; `--json` prints the pipeline
outcome as JSON on stdout and moves stage headers and live progress to
stderr.

### Live run status

`run` and `campaign` print a throttled afl-fuzz-style status line (at most one
per second) as the engine reports stats:

```text
execs=128934 exec/s=842 edges=1523 corpus=91 cycles=2 stability=100.0% crashes=0 hangs=0 last_find=14s
```

Only fields the engine reports are printed. `execs` and `corpus` come from
all three userspace engines (honggfuzz via its Iterations and Corpus Size
ticks); `edges` comes from libFuzzer and AFL++ (honggfuzz reports no edge
count); `cycles`, `stability`, `last_find`, and `uptime` come from AFL++'s
`fuzzer_stats` (polled from the bind-mounted output tree about every 2 seconds
and re-read once at run close); honggfuzz `hangs` comes from its Timeouts
tick. `crashes` counts crash signal events as they stream in. Engine log
lines print unthrottled in `run`; `campaign` prints only iteration markers,
the status line, and crash markers.

### Run lifecycle (list, status, stop)

```bash
oxfuzz runs list [--project /path/to/project] [--active] [--limit 20] [--json]
oxfuzz runs status <run-id-or-prefix> [--json]
oxfuzz runs stop <run-id-or-prefix>
```

`runs list` reads the same persisted history as the web Run History view and
prints it newest first: short id (the first eight characters, accepted as the
id argument by the other two commands whenever the prefix is unambiguous),
target, engine, status, start time, duration, and crash count. `--active`
keeps only runs still in flight (pending or running).

`runs status` prints the full persisted record for one run — both revisions,
evidence directory, requested budget, terminal edges/execs/crash count — plus
the latest retained live telemetry snapshot when the campaign-health monitor
persisted one (observation time, edges, current/mean/peak throughput, free
disk). A running run's terminal metrics stay absent until it closes; the
telemetry snapshot is what is durable mid-run.

`runs stop` requests cooperative cancellation through the same service
operation as the REST `POST /runs/{id}/cancel`. Cancellation is an in-process
signal to the run's cancellation token, so a one-shot CLI process can stop
only a run that process owns; for a run owned by a server or another CLI/TUI
the command exits non-zero and names the owning-process recourse instead of
pretending to signal anything. Unknown, ambiguous, and already-terminal ids
also exit non-zero with the reason.

There is deliberately no `runs attach`: the progress event stream (engine
stats snapshots, log lines, crash markers) is delivered only to in-process
subscribers of the owning process, and the run row's metrics persist only at
termination. The one cross-process mid-run record is the campaign-health
telemetry snapshot, refreshed on the health-assessment cadence (30 seconds by
default) for health assessment rather than progress rendering; `runs status`
already surfaces it. A faithful attach needs a persisted progress journal or
a cross-process broadcast channel, which is a separate design.

### Edge-set capture and diffs

```bash
oxfuzz runs capture-edges <run-id-or-prefix> [--json]
oxfuzz runs diff <run-a> <run-b> [--json]
```

A terminal AFL++ campaign run retains its *covered edge set*: the union of
AFL coverage-map offsets its run-local corpus (`runs/<id>/corpus`, seeds plus
the queue entries the engine discovered) exercises, replayed through
`afl-showmap` against the run's exact staged binary under its recorded sandbox
image. Capture is best-effort at run end (a failure is journaled and never
fails the run) and runs again as the `edge_set` step of `oxfuzz closeout`;
`runs capture-edges` captures on demand while the run's retained corpus and
binary are still staged. The retained set is immutable (a 64 KiB bitmap in
the database) and is never re-measured for a run that already has one.
libFuzzer, honggfuzz, and Rust runs have no AFL map (their harnesses are not
AFL-instrumented), so capture skips them with the reason named.

`runs diff <a> <b>` answers "run B lost which edges that run A had": exact
counts of edges only a covered, only b covered, shared, and the union, plus a
capped (ascending, at most 64) sample of the lost/gained edge ids; `--json`
carries the full capped report. A diff between runs of different projects or
a run with no captured set exits non-zero and names the remedy. AFL assigns
edge ids per build, so when the two runs measured different harness binaries
the report carries `same_binary: false` and prints the caveat: the counts
still answer how much the covered set moved, but id-level samples may reflect
id reassignment rather than coverage change.

### Harness Work Order commands

The Work Order feature exposes exactly seven CLI operations:

```bash
oxfuzz work-order export <project> --target <symbol> --lang c \
  --engine libfuzzer [--out packet.md | --json]
oxfuzz work-order import --work-order <work-order SHA-256> \
  --source harness.c --origin human [--parent <submission UUID>]
oxfuzz work-order import --work-order <work-order SHA-256> \
  --source harness.c --origin external-tool --tool <name> \
  [--model <label>] [--response-id <id>] [--parent <submission UUID>]
oxfuzz work-order list [--project <project>]
oxfuzz work-order submissions --work-order <work-order SHA-256>
oxfuzz work-order qualify --submission <submission UUID>
oxfuzz work-order rank --attempt <attempt UUID> [--attempt <attempt UUID> ...]
oxfuzz work-order promote --attempt <attempt UUID>
```

CLI tracing diagnostics go to stderr, keeping JSON stdout parseable even with
verbose logging or invalid provider configuration.

For scripts, `work-order export --json` returns the complete retained packet,
including its ID and file-qualified target. It cannot be combined with `--out`.
`harness <project> --target <symbol> --engine <engine> --draft-only --json`
returns a draft including its exact source. JSON draft output requires
`--draft-only` and rejects repair, refinement, and promotion. Add `--ai require`
when model authoring is required. Import that source and qualify the returned
submission ID; approve the retained attempt rather than rerunning authoring.

`doctor --engine <engine> --duration <duration> --require-provider --json`
returns `ready`, named `problems`, the selected engine, system probes, and
`provider_configured`. The provider field is null when not requested. Provider
configuration is checked without contacting a model; a configured provider does
not prove valid credentials or connectivity. A pool with no constructed providers
(for example, all API-key variables missing or empty) fails preflight. Duration and provider flags require
`--engine`. Ordinary `doctor` keeps its general any-engine readiness check, and
its JSON gains `sandbox_image_remedy` (a one-line build instruction) whenever
Docker answers and the sandbox image is missing. With Docker down the image and
engine lines read `UNKNOWN` and the remedy is to start Docker.

For normal `run`, an omitted `--duration` uses `fuzzing.default_duration_secs`.
An omitted `--cpus` uses the configured `fuzzing.sandbox.max_cpus`
allocation; a request above that ceiling fails before seed preparation. The
CLI resolves engine, duration, and CPU policy before storage bootstrap or seed
preparation. The service rechecks policy when launching the campaign.

### Campaign seeds

`run`, `campaign`, and `fuzz` accept `--seed <u64>` for new userspace campaigns:

```bash
oxfuzz run <project> --target <symbol> --engine libfuzzer --seed 12345
oxfuzz fuzz <project> --target <symbol> --seed 12345 --iterations 1
```

The selected value is retained in the run configuration, execution-input
manifest, and campaign evidence. Multi-iteration campaigns reuse that explicit
value for each iteration. Omission preserves a separate run-ID-derived seed
per run. libFuzzer uses the low 32 bits and rejects values whose truncated
result is zero, which requests randomization. Seeds differing only in higher
bits select the same libFuzzer RNG state.
`--seed` cannot combine with `run --replay`: replay uses the original seed.
Smoke qualification retains its independent run-derived seed.

AFL++ and libFuzzer receive their genuine RNG options. honggfuzz records the
seed but has no fixed-RNG control. Fixed seeds do not guarantee identical
coverage, crash timing, or results, particularly with concurrent workers.

### Per-input timeout

Every campaign run carries an explicit per-input timeout: one input running
longer is a hang finding instead of a wedged run. An omitted `--timeout-ms`
uses `fuzzing.default_timeout_ms` (default 1000 ms); both are validated to
`1..=3600000` and a rejected value fails before any run starts. The unit is
milliseconds because AFL++ takes `-t` in ms; libFuzzer `-timeout=<s>` and
honggfuzz `--timeout=<s>` take whole seconds, so a sub-second budget rounds
up, never to zero. The resolved value is persisted with the run configuration,
so `run --replay` re-executes it exactly, and an explicit timeout is never
silently overridden by engine `extra_args` (it is emitted last, and all three
userspace engines apply the last occurrence of a repeated flag).

Hang findings surface in the live status line (`hangs=N`: AFL++ `saved_hangs`,
honggfuzz `Timeouts`) and in the run summary (`hangs (per-input timeouts): N`),
which additionally counts libFuzzer's `timeout-*` artifacts. Syzkaller has no
per-input timeout knob; a wedged kernel campaign is bounded by the sandbox
wall-clock cap only.

### Sanitizer selection

C/C++ harnesses build with AddressSanitizer by default; `--sanitizer
undefined` builds them with UndefinedBehaviorSanitizer instead (halt-on-error:
a finding aborts the process so the engine records a crash). UBSan catches a
bug class ASan misses -- signed overflow, invalid shifts, misalignment, null
dereference -- so practitioners run both. The sanitizer is baked into the
harness binary: the harness revision records it, and a run always records the
harness's own sanitizer in its persisted run configuration, so replays,
auto-revert baselines, change-impact comparisons, and AFL++ resume donors
never mix sanitizers.

- `oxfuzz harness --sanitizer undefined` builds (and `fuzz --sanitizer
  undefined` builds and qualifies) a UBSan harness; the configured
  `[fuzzing] default_sanitizer` (default `address`) applies when no flag is
  given.
- `oxfuzz run --sanitizer undefined` and `campaign --sanitizer undefined`
  ASSERT the promoted harness was built with that sanitizer: a mismatch fails
  before any engine starts and names the rebuild command. With no flag, the
  run uses whatever the promoted harness was built with. `--sanitizer` does
  not combine with `run --replay` (a replay re-executes the recorded
  configuration exactly) or with `harness --refine` (refinement keeps the
  active revision's build sanitizer).
- Rust targets build AddressSanitizer-only (cargo-fuzz/libfuzzer-sys has no
  UBSan path); a non-`address` selection fails before any drafting or build.
- `--sanitizer thread` builds a ThreadSanitizer harness for C and C++ on
  libFuzzer and honggfuzz. `--sanitizer memory` builds a MemorySanitizer
  harness for C on libFuzzer, AFL++, and honggfuzz, and for C++ on libFuzzer
  and honggfuzz (against the sandbox image's instrumented libc++). Any other engine or
  language is rejected with the reason before a build starts.
- `none` is rejected: the crash evidence comes from sanitizer reports. See
  `docs/standards/ENGINE_ADAPTER_STANDARD.md` 3.5 for the per-engine flag
  mapping and evidence.

### AFL++ session resume

By default every AFL++ run cold-starts: staging builds a fresh output tree,
so an interrupted run's queue cycle position, favored bookkeeping, and cycle
counts are lost (its queue *inputs* survive -- closeout absorbs them into the
retained corpus -- but the AFL-internal state does not).

`--resume` (on `run`, `campaign`, and `fuzz`) opts into session continuation.
A resumed run copies the most recent compatible output tree into its own
fresh staging directory and launches `afl-fuzz` with `AFL_AUTORESUME=1`, so
every prior instance directory resumes in place and any instance added by a
larger `--cpus` allocation cold-starts from the staged corpus. Compatible
means: same target workspace, AFL++ campaign kind, terminal status, and the
exact same harness binary (the staged binary's SHA-256 must match -- a
recompiled harness cold-starts). With no compatible prior tree the run
cold-starts and journals that fact; a donor tree over the 32 MiB copy ceiling
is a loud error, not a silent cold start.

Resume is AFL++-only: requesting it for another engine fails at policy
resolution. `run --replay` never resumes -- a replay re-executes the retained
inputs exactly, so it conflicts with `--resume` at the flag level. The
deployment-wide default is `[fuzzing] default_resume` (off); the flag
overrides it per invocation, and scheduled campaigns and the web/desktop
launch follow the configured default. Hand-rolled resume flags are rejected:
the AFL adapter refuses `-i -`/`-i-` in engine extra args, and the runner
refuses a hand-set `AFL_AUTORESUME` in the run environment -- the typed
`resume` setting is the only source of resume truth.

A resumed tree is the new run's own evidence: closeout reads its
`fuzzer_stats`, absorbs its queue, and ingests crash artifacts (prior
sessions' crashes included) through the same deduplicated triage path.

Export returns a content-addressed work-order ID. Import returns an immutable
submission UUID and records provenance; source must be a nonempty regular,
non-symlink UTF-8 file of at most 65,536 bytes. Qualification returns a new
attempt UUID and is the only operation above that compiles, reviews, and smoke
tests. Rank reads retained attempts. Before promote, inspect the source and the
retained lint, independent review, source/binary digests, verdict, crashes, and
throughput for the selected attempt. Promote accepts only that exact attempt ID
and does not redraft or requalify it. A `Suspect` attempt can technically be
promoted explicitly, but refinement and a new smoke qualification are the
recommended response. A crash-bearing failed attempt is ineligible.

The work order retains the complete `relative-file::symbol` selector. Use it
for every run, coverage, and corpus command that follows the Work Order flow,
including when the display symbol is currently unique. A symbol label by itself
does not preserve the reviewed Work Order workspace identity.

### AFL++ CmpLog/redqueen

CmpLog is the AFL++ answer to magic-byte and multi-byte comparison targets
(magic constants, fixed tokens, version checks): a second build of the same
harness source, compiled with `AFL_LLVM_CMPLOG=1`, logs every comparison
operand, and `afl-fuzz -c <companion>` runs redqueen input-to-state solving
over it -- the fuzzer stops guessing `0xDEADBEEF` and reads it out of the
comparison log.

CmpLog is a build-and-run pair, both opt-in per invocation:

- `oxfuzz harness --target <sym> --engine afl++ --cmplog` compiles the
  companion beside the main binary (same driver, sanitizer, and project
  flags; `<main>.cmplog`) and records the build plus the companion's exact
  digest on the harness revision. `--cmplog` does not combine with
  `--refine` (refinement keeps the active revision's CmpLog setup and
  rebuilds the companion when one exists) and is ignored with `--draft-only`.
- `oxfuzz run --cmplog` / `campaign --cmplog` / `fuzz --cmplog` drive the
  recorded companion. A run that opts in without one fails before any engine
  starts, naming the build that produces it; a companion whose workspace file
  no longer matches the recorded digest fails the same way. Requesting
  `--cmplog` for a non-AFL++ engine fails at policy resolution. There is no
  `[fuzzing]` default: CmpLog taxes every interesting-input pass, so opting
  in is a deliberate per-run choice, and the run summary and journal say when
  it was active.

Under a multi-CPU allocation, the `-M` primary fuzzes the plain build and
every `-S` secondary carries `-c` (AFL++ 4.09c's multi-core guidance puts
CmpLog on secondaries). A CmpLog run is a different experimental setup: it
never shares an auto-revert baseline or comparison group with a plain run,
and a replay of a CmpLog run re-executes with the identical companion (it is
part of the retained inputs). Edge-set capture, replay, and minimization keep
reading the main binary; the companion only feeds the fuzzer's solving stage.
See `docs/standards/ENGINE_ADAPTER_STANDARD.md` 3.6 for the exact mechanics.

### AFL++ persistent mode

The stock AFL++ harness links AFL++'s libFuzzer-compatible driver, which
already loops in the forkserver child over shared-memory input. Persistent
mode is for the targets that shape cannot serve well: a stateful target whose
per-input state must be explicitly reset, or a slow-to-initialize target whose
setup must sit before the fork point. `oxfuzz harness --target <sym> --engine
afl++ --persistent` drafts the canonical structure (`__AFL_FUZZ_INIT()` at
file scope, one-time setup before `__AFL_INIT()` defers the forkserver, a
`while (__AFL_LOOP(N))` loop over the shared-memory testcase buffer, and a
standalone branch replaying each argv file once for crash replay and the
showmap/cmin tools), with the target call filled in by the model or by the
no-model template.

The one rule that matters: every mutable global or static the target or
harness keeps between calls must return to its initial value in the reset
function before every target call, or state leaks between inputs and crashes
stop reproducing. The lint warns on mutable file-scope state in a persistent
harness so the obligation cannot be missed. The loop count defaults to 1000
(AFL++'s recommended starting point) and honors the `AFL_FUZZER_LOOPCOUNT`
environment override; the build links no libFuzzer driver (the harness owns
`main`), which the compile derives from the source's structure -- a persistent
source handed in through any surface builds driver-less, and paired with the
driver or a non-AFL++ engine fails with the fix named. `--persistent` does not
combine with `--refine` (refinement keeps the active revision's shape) and
there is no `[fuzzing]` default: the flavor is a deliberate per-target choice.
Smoke, review, and promotion gates are unchanged. See
`docs/standards/HARNESS_STANDARD.md` section 7 and
`docs/standards/ENGINE_ADAPTER_STANDARD.md` 3.8.

### Campaign health and closeout

`oxfuzz health --run <UUID>` evaluates retained evidence for coverage plateau,
stale worker statistics, missing managed invocation, disk pressure, and terminal
failure. Missing evidence is reported as unavailable. Health is observational;
it does not control the campaign and does not prove a Docker process, worker, or
VM is alive.

`oxfuzz closeout --run <UUID>` operates only on a terminal, harness-backed
campaign and resumes at unfinished work. The retained steps are triage,
minimize, corpus absorb, edge set, disposition, and trust report. Closeout no
longer has coverage or blockers steps: exact run-bound source coverage is not
available at closeout, so coverage and blocker analysis stay separate
operations on the current workspace.
The edge set step replays the run's corpus through its harness in the sandbox
when no set is retained yet, and asks for approval as `runs capture-edges`
does; the other steps ask as their own commands do. A step that is refused is
recorded as failed and runs at the next closeout that is allowed. In the
desktop app and on a token-authenticated server the request to close the run
out is that approval. A server with no token and a command with no terminal
(and no `HF_AUTO_APPROVE`) refuse it every time: the edge set step stays
failed, the other steps complete, and the run stays listed as not closed out
until a closeout that can be approved measures the set, or until
`runs capture-edges` has measured it and the run is closed out once more: that
closeout finds the retained set and asks for nothing.
Opening Run History in the desktop app is read-only; the CLI command itself is
the explicit execution request.

### Build profiles

Build profiles support `cmake`, `make`, `meson`, `autotools`, and `bazel`,
matching the five systems Build Doctor detects from root marker files
(dependency fetching is unsupported: the sandbox has no network). Each type
has a fixed plan: CMake configures with `-DCMAKE_EXPORT_COMPILE_COMMANDS=ON`
and then builds (`cmake --build`), Meson runs `meson setup` and `meson compile`, plain Make runs `make -B` under `bear`, Autotools
runs `autoreconf -f -i`, `./configure`, removal of leftover object files (not the project's own `make clean`, which can be broken), and a `bear`-observed `make -j2`,
and Bazel runs `oxfuzz-bazel-compdb`, one offline `bazel aquery` over the
dependencies the project carries in a Bazel vendor directory (see
[Fuzz your project](FUZZ_YOUR_PROJECT.md)); the sandbox image ships all of
those tools (0.2.0 or later; Bazel from 0.2.3). A Bazel profile needs
`MODULE.bazel` in the component root. Meson, Autotools, and Bazel profiles
carry no definitions (the `--define` allowlist is CMake's `-D` model). The
desktop profile editor currently offers only CMake and plain Make, so save
Meson, Autotools, and Bazel profiles here. A set operation is explicit:

```bash
oxfuzz build profile set /path/to/project \
  --component-root . --build-system cmake \
  --compile-database-path build/compile_commands.json \
  --define BUILD_TESTING=OFF --dependency command:cmake
oxfuzz build diagnose /path/to/project --json
oxfuzz build run /path/to/project \
  --expected-profile-sha256 <reviewed profile SHA-256> --json
oxfuzz build history /path/to/project --limit 20 --json
oxfuzz build profile clear /path/to/project --json
```

Review the normalized component, expected compile database, dependencies,
exact argv, immutable image, and profile digest returned by diagnose. `build
run` writes the oxfuzz-owned build area inside the selected project and runs
only through the sandbox. Clearing a profile keeps diagnosis/build history.

### Corpus operation meanings

`seed`, `grow`, `prune`, `absorb`, `import`, and `list` use deterministic corpus
operations. `llmseed` contacts the configured provider. `survival`, `cprune`,
`afl-cmin`, and `regen` require an exact promoted, smoke-qualified AFL++
harness; `regen` also asks the provider for bounded replacement seeds.
`minimize` (also accepted as `cmin`) requires an exact promoted,
smoke-qualified libFuzzer harness. `concolic` is available only with its
feature and performs sandboxed symbolic enrichment. Engine-backed actions
repeat qualification and current policy checks at execution time. `prune`
claims byte deduplication only; `cprune` retains one input per whole-map
fingerprint (one `afl-showmap` container spawn per input, capped at 10,000
inputs in a 10-minute budget) and is not a global minimum covering set.
`afl-cmin` is the batch tier for large AFL++ corpora: one sandboxed afl-cmin
invocation reduces the whole corpus to a minimum covering set in parallel
(`-T` follows the sandbox CPU ceiling, `-t` the configured per-input timeout,
`-m none` for sanitizer builds), bounded by the same 10-minute budget. It is
never auto-selected: the two reductions answer different questions, so the
operator picks the tier. A failed or empty afl-cmin run keeps the retained
corpus untouched. The op is spelled `afl-cmin`, not `cmin`, because `cmin` is
already the libFuzzer `minimize` alias.

### Historical replay

```bash
# Run this with the same oxfuzz configuration/database used by the application.
oxfuzz run . --replay <run UUID>
```

Replay resolves the original project from the retained run, which must still
be available. It reuses the retained source, binary, starting corpus,
dictionary, sandbox image, seed, engine, and duration under current policy, and
records the new run as a replay of the original. Missing or changed retained
inputs fail instead of falling back to the current harness or corpus. A legacy
run with a null seed cannot be replayed; run a new seeded campaign instead.
Ordinary `oxfuzz run` derives a new seed.

The REST API exposes deterministic discovery and start/status/result/cancel/retry
for progressive AI discovery, plus harness, user-space run start/status/cancel,
corpus, triage, reporting, and management endpoints. Syzkaller stays a
local workflow (the desktop app and `oxfuzz kernel`) because its kernel,
rootfs, SSH, and VM inputs are host files and require a stronger boundary
than a network request.

#### Recover an ambiguous one-time campaign

```bash
oxfuzz schedule recovery list
oxfuzz schedule recovery acknowledge <occurrence-id>
```

Acknowledgement records an expired, non-terminal occurrence with an unknown
prior outcome as cancelled and permanently consumes that one-time schedule. It
does not stop, resume, or adopt an orphaned sandbox process, and does not prove
its termination. To retry, create a new one-time schedule so it receives a new
schedule identifier and a new durable receipt. Recurring schedules remain
available when the one-time journal is blocked.

The equivalent REST operations are:

```text
GET  /schedule/recovery
POST /schedule/recovery/{occurrence_id}/acknowledge
```

### Optional automotive protocol workflows

The `automotive-scapy` feature adds sandboxed automotive capture analysis,
deterministic mutation and replay-plan generation, retained operation evidence,
state-signature corpus promotion, and evidence-backed campaign reporting. It is
enabled by default in the product crates (CLI, web, desktop) and turned on at
runtime out of the box, so the CAN/UDS workspace is always present; build with
`--no-default-features` to drop it. Physical-bench access stays disabled and
approval-gated regardless. The Rust application never imports Scapy or runs host
Python; Scapy 2.7.0 and optional `python-can` support live in a separately built
GPL-2.0 sidecar image.

```bash
# Build the separately distributed, pinned sidecar image.
./scripts/build-scapy-sidecar.sh

# The transport contract is compiled in by default (use --no-default-features
# to exclude it).
cargo build -p hf-cli

# The subsystem is enabled by default; inspect the active policy (and
# `automotive disable` if you need to turn it off).
target/debug/oxfuzz automotive settings

# Offline capture analysis never contacts a CAN interface.
target/debug/oxfuzz automotive analyze /path/to/project \
  --protocol uds --capture /path/to/capture.pcap

# Compose a deterministic report from retained operations and protocol states.
target/debug/oxfuzz automotive report /path/to/project \
  --output automotive-campaign.html --format html

# Compose it in Simplified Chinese. Evidence citations, pipeline stage
# identifiers, protocol/bus/ECU/adapter names, digests, paths and every figure
# stay verbatim; omitting the flag composes in English.
target/debug/oxfuzz automotive report /path/to/project --report-lang zh

# Optionally append provider-neutral AI interpretation. Unknown evidence
# citations are rejected and the deterministic report remains authoritative.
target/debug/oxfuzz automotive report /path/to/project --ai
```

`oxfuzz automotive` subcommands (run `oxfuzz automotive <subcommand> --help`
for each one's flags):

| Subcommand | What it does |
| --- | --- |
| `settings` | Print the validated automotive policy as JSON. |
| `enable` / `disable` | Enable the runtime automotive policy without changing its limits, or disable it. |
| `capabilities` | Inspect the capabilities of the configured pinned sidecar. |
| `analyze <project> --protocol <p> --capture <pcap>` | Analyze an immutable PCAP capture offline. |
| `import` | Import and analyze a CAN log offline (`candump`, `vector_asc`, `crtd`, `gvret_csv`), optionally decoding signals with a DBC database; prints JSON. CAN FD frames in a `vector_asc` trace are not supported: they are left out and counted in `skipped_frames`. A capture with no frame of the chosen format is refused. |
| `diff` | Compare two CAN logs of the same format offline and report per-id differences (ids in only one log, and ids whose payloads differ; not timing); prints JSON. |
| `monitor <project> --simulator <file> [--seconds <n>]` | Run a bounded, read-only live capture on an allowlisted virtual CAN interface and retain the evidence. Listens for 10 seconds by default. |
| `scan <project> --simulator <file>` | Run a read-only UDS ECU/service discovery scan on a virtual CAN interface; only read-only discovery services are permitted. |
| `mutate` | Generate a deterministic field-aware mutation artifact. |
| `plan` | Build a typed replay plan from a transcript without contacting an interface. A virtual UDS plan sends the capture's requests and expects their responses; `omitted_events` counts the frames that belong to no exchange. Plans for other protocols transmit nothing. |
| `replay <project> --plan <file> [--simulator <file>]` | Execute a typed replay plan, only on an allowlisted virtual CAN interface. A plan with a step that expects a frame needs a simulator. |
| `operations` / `operation` | List a project's retained automotive evidence, or read one operation by its service-owned id. |
| `promote-state` / `state-corpus` | Promote one verified operation artifact into the protocol-state corpus, or list the promoted entries. |
| `report <project> [--format md\|html\|pdf\|docx] [--output <file>] [--report-lang en\|zh] [--ai]` | Compose an evidence-backed campaign report; Markdown to stdout without `--output`. |

#### CAN simulators

Every virtual CAN operation gets a bus of its own, which exists only for that
operation and starts empty. `--simulator` names the program that answers on it:
one file inside the project, either a `.py` file or a Linux executable for the
sidecar image's platform. It receives the interface name as its first argument
and must print `READY` on a line of its own once it is listening; the operation
starts then. [`examples/can_simulator/uds_ecu.py`](../../examples/can_simulator/uds_ecu.py)
is a small UDS ECU to start from:

```bash
cp examples/can_simulator/uds_ecu.py /path/to/project/
oxfuzz automotive scan /path/to/project --simulator /path/to/project/uds_ecu.py
oxfuzz automotive monitor /path/to/project --simulator /path/to/project/uds_ecu.py --seconds 5
```

The simulator is treated as untrusted code. It runs in the sidecar image as an
unprivileged user with every capability dropped, no network but the bus, and
only its own file visible. Python programs run isolated, with the standard
library and the image's packages. The approval names the program's SHA-256, and
the result says whether it ended early and with which exit code.

The design is in
[Automotive protocol fuzzing](../design/automotive-protocol-fuzzing-design.md).

The Automotive workspace follows a practical evidence pipeline: inspect the
pinned adapter, analyze an immutable capture, generate deterministic mutations,
build a typed replay plan, optionally perform a separately confirmed virtual
replay, and compose a campaign report. Reports retain failed and partial
operations, distinguish protocol-state novelty from source coverage, cite
operation/request/transcript/state evidence, show the effective safety posture,
and list concrete missing stages and next actions. When an LLM provider is
configured, AI may add a clearly labelled interpretation with hypotheses and
recommendations; it cannot modify a plan, enable policy, approve traffic, or
replace deterministic facts. Composed reports are saved to the shared Reports
workspace and can be exported as Markdown or HTML, plus DOCX/PDF when the host
has the required document tools.

Offline analysis uses a network-disabled sandbox. Virtual CAN additionally
requires an allowlisted `vcanN` interface and a high-risk guardrail approval.
Physical-bench mode is excluded from the default policy and requires explicit
enablement, an exact interface/arbitration/service allowlist, a fresh
plan-scoped human approval, and stricter limits. No generated plan is executed
on a host or vehicle as part of the normal test or build process.

## Environment variables

oxfuzz never loads `.env` itself; export these in the environment that launches
the process. `.env.example` carries commented examples. Variables used only by
the test suite are not listed. Logging uses the standard `RUST_LOG` filter;
when it is unset the CLI shows warnings and errors on stderr (`tui` shows
errors only).

| Variable | Meaning | Default |
| --- | --- | --- |
| `HF_CONFIG_DIR` | Config directory. Wins over the per-user config dir and source-tree discovery; the `--config` flag wins over it. | Unset; see the resolution order in Quick Start. |
| `HF_DB_PATH` | SQLite database path. | `<per-user app dir>/data/oxfuzz.db` (`HF_APP_DIR` relocates it), the same database the desktop app and REST server use. |
| `HF_DATA_DIR` | Runtime data directory, shown in system information and protected from workspace cleanup. It does not move the database; use `HF_DB_PATH` for that. | `<source checkout>/data`, else `<per-user app dir>/data`. |
| `HF_APP_DIR` | Application state directory: run journal, schedules, locks, transcripts, knowledge index, and default workspaces. Must be absolute; an unusable value is a startup error rather than a silent fallback. | per-user app directory |
| `HF_WORKSPACE_DIR` | Root of the managed per-project workspaces (harness builds, corpora, crash artifacts, run output). | `<per-user app dir>/workspaces`. |
| `HF_REPORTS_DIR` | Directory for saved reports. | `<per-user app dir>/reports`. |
| `HF_USE_DOCKER` | `0` or `false` forces the non-executing stub runtime, so every build and fuzz run fails closed. No value runs a harness on the host. | Docker sandbox when the daemon is reachable. |
| `HF_GUARDRAILS` | `permissive` auto-approves every action with an audit trail; any other value (including `strict`) selects the default approval-required policy (CLI and `serve`; the desktop app does not read it). | Approval required. |
| `HF_AUTO_APPROVE` | `1`, `true`, `yes`, or `on` approves high-risk actions without prompting (CLI and `serve`; the desktop app does not read it). | Unset: a terminal prompts, a headless run denies. |
| `HF_PROVIDER_API_KEY` | API key for the single-provider, OpenAI-compatible fallback, used only when `providers.toml` yields no usable provider. | Unset. |
| `HF_PROVIDER_MODEL` | Model for that fallback provider. | `gpt-4o`. |
| `HF_PROVIDER_BASE_URL` | Base URL for that fallback provider. | `https://api.openai.com/v1`. |
| `HF_WEB_TOKEN` | Bearer token for the REST API; required for a non-loopback `serve --host`. `oxfuzz arm` sends it to the server. | Unset: the API rejects every request except `/health`. |
| `HF_WEB_TOKEN_OPTIONAL` | `1` or `true` allows unauthenticated API access when no token is set. Local development only. Such a server never prompts for chat approvals: gated actions are denied unless `HF_AUTO_APPROVE` is set, and `POST /chat/permission` returns `403`. | Unset. |
| `HF_WEB_CORS_ORIGINS` | Comma-separated exact browser origins allowed to call the API. | `http://127.0.0.1:5173,http://localhost:5173`. |
| `HF_WEB_PROJECT_ROOTS` | Host project roots the web API may read, separated by the platform path-list separator (`:` on Unix, `;` on Windows). | The source checkout root when one is found, otherwise none. |
| `HF_COVERAGE_STAGNATION_SECS` | Seconds without new coverage before a run counts as stagnant. Overrides `oxfuzz.toml`. | `120`. |
| `HF_COVERAGE_STAGNATION_NEW_HARNESS_WINDOWS` | Consecutive stagnant windows before a campaign proposes a fresh harness. Overrides `oxfuzz.toml`. | `2`. |
| `HF_COVERAGE_STAGNATION_STOP_WINDOWS` | Consecutive stagnant windows before the run stops instead. Overrides `oxfuzz.toml`. | `4`. |
| `HF_AUTO_REVERT` | Enables automatic rollback of a harness revision that loses coverage against the previous one (`1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`). Overrides `oxfuzz.toml`. | Off. |
| `HF_AUTO_REVERT_THRESHOLD_PCT` | Coverage loss, in percent, that triggers the revert. Overrides `oxfuzz.toml`. | `20`. |
| `HF_AUTO_REVERT_NOTIFY_ONLY` | Report the regression without reverting. Overrides `oxfuzz.toml`. | Off. |
| `HF_GITLAB_URL`, `HF_GITLAB_PROJECT` | When no issue tracker is configured, the GitLab base URL and project path used to build a crash's prefilled new-issue link. Both must be set. | Unset: derived from the project's git `origin` remote. |
| `HF_DEFECTDOJO_TOKEN` | DefectDojo API v2 token. Read because the default `config/defectdojo.toml` names it in `api_token_env`. | Unset. |
| `OXFUZZ_SANDBOX_IMAGE` | Image reference built by `scripts/build-sandbox.sh`; it must carry an explicit version tag. | `oxfuzz/fuzz-sandbox:0.2.4`. |
| `OXFUZZ_SANDBOX_PLATFORM` | `--platform` passed to the `scripts/build-sandbox.sh` build and probe. | Unset (host platform). |
| `OXFUZZ_SCAPY_IMAGE` | Image reference built by `scripts/build-scapy-sidecar.sh`; must be pinned, not `latest`. | `oxfuzz/scapy-automotive:2.7.0`. |
