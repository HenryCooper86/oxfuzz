# Campaign Trust Report

Status: **implemented**. Owner: `hf-service`, over retained target, run, harness,
corpus, coverage, and crash state.

## 1. Goal

"The campaign ran for six hours" is not evidence that its output means anything.
A harness that never reached the parser, a corpus of one empty file, or a
coverage pipeline that never completed all produce a run that looks finished and
supports no conclusion.

This subsystem answers one question per target and run: **which claims about
this campaign are supported by retained evidence, and which are not?** It
produces a gate audit, one verdict per claim, and an overall determination that
names what may not yet be asserted.

## 2. Feature and Ownership

Enabled by the `campaign-trust` feature in `hf-service`, which implies
`triage-disposition`. `hf-service` owns the gates and the verdict. Presentation
layers render and never recompute.

## 3. Gates Are Grouped By The Claim They Support

fuzzctl groups its gates by subsystem (`core`, `campaign`, `coverage`,
`triage`, `advanced`), which tells a reader where a check lives rather than what
it establishes. This subsystem groups by claim, because the report exists to
qualify claims:

- **"A harness exercises the target."** The run's exact retained source and
  executable digests have a durable human approval. Mutable current harness
  status is not historical evidence.
- **"The fuzzer had inputs to work from."** The run's sealed input manifest
  (`execution-inputs.json`) lists the starting corpus. The manifest must match
  the digest in the run record, and every retained input must match the
  manifest. The gate then counts the starting inputs that hold at least one
  byte and cites the manifest by its digest: one or more is `Supported`, none is
  `Refuted`. A run without a manifest, or one that does not verify, is
  `Unavailable` with the reason.
- **"The fuzzer ran."** A run record exists and reached a terminal state; the
  engine reported execution progress.
- **"Coverage was measured."** The run has a row in `run_function_coverage`: the
  LLVM function export of the campaign's own binary, stored with the run. Only
  instrumented C and C++ runs produce one. Any other run is `Unavailable`, and
  the reason says whether the language, the instrumentation, or the retained
  measurement was missing. Retained evidence that is corrupt fails the audit.
- **"Coverage reached target code."** The measurement attributes covered
  functions to project sources rather than only to the generated harness. A
  function is covered when its counter is positive, and it belongs to the file
  that defines it, which LLVM lists first. A file under the sandbox workspace
  that is neither the harness nor runtime code, by the rule crash triage uses,
  is a project source. The measurement is per function, so the gate counts
  functions and not lines.
- **"Crashes were triaged."** Every retained crash for the run carries an
  attributed origin and a disposition.
- **"The findings are worth reporting."** At least one crash reaches a
  disposition of `ReachabilityUnproven` or better. A run without crashes has
  nothing to report, so this gate is `Unsupported` and the run is at best
  `Qualified`, never `Trusted`.

## 4. Gate Verdicts

Four values, and the distinction between the last two is the point of the
design:

- **`Supported`** -- retained evidence establishes the claim.
- **`Refuted`** -- retained evidence establishes that the claim is false. A
  harness that failed to compile refutes "a harness exercises the target".
- **`Unsupported`** -- evidence exists and does not establish the claim. A
  coverage measurement that attributes nothing to project sources leaves
  "coverage reached target code" unsupported.
- **`Unavailable`** -- the measurement does not exist, with a reason code. No
  coverage run has completed, so nothing at all is known about coverage.

fuzzctl collapses the last two into `warn`, which makes "we looked and it is
bad" indistinguishable from "we never looked". Those demand different next
actions and the report must not merge them.

Every gate carries a `FindingEvidenceReference` list -- the same evidence
vocabulary the proof card uses, extended with the record kinds a campaign gate
cites (harness, sealed input manifest, coverage measurement). A gate with no evidence is
`Unavailable` by construction; it cannot be `Supported`.

## 5. Overall Determination

Evaluated in order, so the four are total and mutually exclusive:

1. **`Untrustworthy`** -- the gate for "a harness exercises the target" or for
   "the fuzzer ran" is `Refuted`. Nothing downstream means anything.
2. **`Unqualified`** -- no core gate is refuted, and at least one gate is
   `Unavailable`. The campaign may be fine; it has not been measured. This
   outranks a refutation elsewhere, because an unmeasured gate could itself be a
   refutation once measured.
3. **`Qualified`** -- nothing is `Unavailable`, and at least one gate is
   `Refuted` or `Unsupported`. Every such gate is named.
4. **`Trusted`** -- every gate is `Supported`.

The determination carries the list of claims the report does **not** license,
so a consumer exporting a SARIF or DefectDojo record can refuse to assert
coverage-informed completeness that no measurement supports.

## 6. Scope

Per target and per run. The audit reads retained records only and never creates
a cache entry, builds a coverage harness, replays a corpus, or calls a provider.
Current-workspace coverage cannot support a claim about a historical run. A run
without its own retained function measurement leaves both source-coverage gates
`Unavailable` even when aggregate run edge totals exist.

The run, harness, and target must resolve to the same retained project before
the audit reads target evidence. Crash reportability is derived through the
shared finding-review view so completed remediation can lower a finding's
current disposition. A project corpus or mutable run-local corpus is never used
as the run's starting inventory. Verifying the sealed inputs reads and hashes
them under the size limits that apply when they are sealed, refuses links, and
takes no lock: the inputs do not change after the run starts, and a run removed
during the audit fails verification.

The crash set is evidence only when ingestion is known to have completed. A
successful retained triage closeout establishes that fact, as does a retained
run crash count for runs audited before closeout existed. A failed, blocked, or
incomplete retained triage makes both crash-triage and reportability claims
`Unavailable`; an empty crash table must not be interpreted as a successful
zero-crash campaign after ingestion failed. Closeout rows use the same strict
decoder as Run Closeout, so unknown durable values fail the audit rather than
being guessed at.

fuzzctl computes one blob per target against whatever
run it last found, which silently mixes evidence from different harnesses. A
trust report names the run it audits, and a target-level view is the ordered
list of its run reports, not a merge of them.

## 7. Rejected Alternatives

- **One global readiness blob per target** -- mixes evidence across harnesses
  and runs and cannot be cited.
- **Reusing `WorkbenchReadiness`** -- that is a dashboard next-action note for
  the whole workspace, not a per-run evidence audit; overloading it would give
  one type two meanings.
- **A percentage-ready figure** -- the same false precision rejected in
  `triage-disposition-design.md` section 8.
- **Fixed coverage thresholds as pass criteria** -- fuzzctl gates on
  `line >= 40 and function >= 50`. Those numbers suit one project shape and
  misjudge every other; the gate asserts that coverage reached target code at
  all, which is checkable without inventing a threshold.
- **Blocking a run on an untrustworthy report** -- the report qualifies claims;
  starting and stopping runs already has an approval path.

## 8. Verification Criteria

- A gate with no cited evidence is always `Unavailable`.
- A missing coverage measurement yields `Unavailable`, never `Unsupported`.
- A manifest that is missing or does not verify yields `Unavailable`, never
  `Supported` or `Refuted`.
- A function of the generated harness is never counted as target code.
- A refuted harness gate forces `Untrustworthy` regardless of other gates.
- A report names the run it audits, and two runs of one target produce two
  reports.
- The unlicensed-claims list is non-empty whenever the determination is below
  `Trusted`.
