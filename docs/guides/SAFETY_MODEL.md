# Safety Model

[← Back to the README](../../README.md)

Defense in depth, non-negotiable:

1. **Sandboxed build & run** -- every harness build, fuzzer invocation, and
   crash replay goes through Docker-backed `hf-runtime`; engine binaries and
   generated harnesses are treated as untrusted and never execute on the host.
2. **Middleware interception** -- `hf-guardrails` scores each action, enforces a
   permission policy, and detects agent loops.
3. **Human-approved execution** -- generated harnesses are reviewed by an LLM
   triage step *and* a human before running. Smoke evidence and approval are
   persisted against the exact active revision; regenerating invalidates the
   approval. Crash artifacts are replayed and classified in the sandbox; their
   JSON/text output is parsed on the host in memory-safe Rust with size caps,
   and untrusted inputs never touch the host outside the workspace.

### Opting out of the LLM review (offline operation)

The LLM triage step in point 3 is mandatory by default. An operator may
explicitly skip it -- per invocation with `oxfuzz harness --no-llm-review`
(also accepted by `oxfuzz fuzz`), or
deployment-wide with `harness.allow_unreviewed_smoke = true` in `oxfuzz.toml`
-- so smoke qualification works offline or without a provider key. The bypass
is never silent or default: each one is persisted as a marked,
digest-bound review record (`verdict: "bypassed"`, `reviewer: "none"`) and a
guardrail policy-decision row, and the approval surface shows it as a bypass
rather than a review. The human promotion gate is unchanged, and a bypass
never overturns a persisted negative LLM verdict. Residual risk: without the
model review, only the 17-rule lexical lint and the human promoter's own
reading stand between generated harness code and the sandbox.

**Generated harnesses are never run on the host. Human approval authorizes a
sandboxed run of the exact promoted revision; it never weakens isolation.**

## How approval reaches the gate

The desktop assistant asks through an interactive dialog. In desktop workflow
tools, an explicit execution or publication button supplies consent for that
operation on the selected inputs. Smoke qualification and campaign promotion
remain separate approvals. The command uses a temporary, action-scoped approval
gate; the configured policy, advisors, and deny guards still apply. It does not
grant consent to the startup container, background work, or unrelated actions.
Opening a view or expanding a call tree does not supply execution consent.

The CLI asks on the terminal when it has one: with stdin and stderr both TTYs, a high-risk action
prints one line naming the action and its detail and waits for `y` (this once),
`n` (deny), or `a` (always allow that action kind for the rest of the process;
never persisted). Empty, unrecognized, or missing input denies -- the prompt
fails closed, and every outcome is echoed to the transcript and persisted in
the policy audit trail.

Piped, CI, and other headless launches never prompt and never block on input:
the CLI (like `serve`, which always runs unattended) reads consent from the
environment instead (`.env.example` documents every variable):

- `HF_AUTO_APPROVE=1` -- with the default guardrail policy, approves the
  high-risk actions (harness run, promotion, fuzzer launch) for an
  unattended process. It also approves without prompting on a terminal. Leave
  it unset until you have decided to trust the reviewed harness. A harness
  compile needs no approval and is recorded: it runs the build tools in the
  no-network sandbox, which for Rust can include the project's build scripts.
- `HF_GUARDRAILS=permissive` -- auto-approves every action with an audit
  trail. For trusted local loops only.
- `HF_USE_DOCKER=0` -- forces the non-executing stub runtime; every build and
  fuzz run then fails closed instead of leaving the sandbox. There is no
  configuration that runs a harness on the host.

Scheduled campaigns have one more source of consent. They run with nobody
present, so **Automation > Authorize scheduled runs** is the operator's
standing decision: while it is granted, a scheduled campaign may run the
harness a person already smoke-tested and approved, without the environment
variables above. Authorization is withdrawn again on every start of the app or
service and whenever you choose **Withdraw authorization**; it covers only the
campaign's fuzz run, never compiling, promoting or running a new harness.
