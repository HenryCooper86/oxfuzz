# Corpus & Coverage Design

Status: **partially implemented**. Owner: `hf-corpus` + `hf-coverage`.

The bounded corpus operations, shared retained corpus, deterministic run seed
and replay, qualified reductions, operator capability reads, and retained
coverage reports described below are implemented. Automatic corpus/coverage
iteration that independently proposes and executes a new campaign remains
future work; current coverage blocker suggestions are advisory and require
explicit operator action.

## 1. Goal

Manage seed corpora, grow them during fuzzing, prune redundant entries, and
track coverage deltas to detect stagnation and trigger new harness proposals.

## 2. Corpus

```rust
pub struct Corpus {
    pub id: Uuid,
    pub target_id: Uuid,
    pub root: PathBuf,
    pub entries: Vec<CorpusEntry>,
}

pub struct CorpusEntry {
    pub path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub source: CorpusSource, // Seed | Fuzzer | Minimized | Manual
    pub coverage_hash: Option<String>,
}
```

## 3. Operations

- **Seed** -- initialize from project-supplied seeds or LLM-suggested seeds.
  Before writing, validate the final inventory after all replacements: count
  every occupied directory entry, including nonregular entries, and sum the
  resulting regular-file sizes. Batch order does not change admission.
- **Grow** -- pull new coverage-inducing inputs from engine output queue.
- **Prune** -- remove entries that no longer increase coverage.
- **Survive** -- measure seed survival: each corpus seed runs once through
  `afl-showmap` on the promoted AFL++ harness and is classified against the
  empty input's edge tuples. A seed covering at least one tuple the empty
  input does not reaches past the harness's entry validation (`survives`); a
  seed whose coverage never leaves that footprint dies at entry -- the most
  common reason a seed corpus finds nothing. Seeds that produce no map are
  `not_measured`, never guessed at. Read-only, gated on an explicitly promoted
  AFL++ harness like coverage pruning, and advisory: it tells the operator
  which seeds to regenerate, it does not delete or gate anything.
- **Regenerate** -- act on the survival metric: one bounded pass removes the
  generated seeds flagged `dies_at_entry`, requests that many replacements
  from the provider, writes them, and re-measures so the outcome reports how
  the replacements fared. Eligibility is the reserved generated-seed name
  namespace (`seed_`, `llmseed_`, `regen_` prefixes): a filesystem listing
  carries no durable source tag, and every other entry is an input a fuzzer
  or a human earned. Provider-only replacements (heuristic replacements for
  dead seeds would die the same way); one round per invocation, idempotent.
- **Merge** -- combine corpora across engines for the same target.
- **Remove** -- validate the current corpus budgets and every requested name
  before deleting. Repeated names, including equivalent filename spellings,
  are rejected without mutation. Return the complete surviving inventory.
- **Import** -- bring an external corpus directory (for example an OSS-Fuzz
  corpus checkout) into the target's corpus: bounded listing of regular files
  only, hash-deduplicated against what the corpus already retains and within
  the import itself, and validate every candidate plus the final entry and byte
  budgets before the first destination write. Accepted inputs are committed
  through fresh-inode atomic writes under content-addressed names, so
  re-importing the same directory adds nothing.
  Unlike grow, whose input filter is engine-output-shaped, every regular file
  of a flat external corpus is imported, tagged `Fuzzer`: a fuzzer earned
  them, just not ours. The source must be a regular directory; a mistyped path
  fails loudly instead of silently importing nothing. The result reports exact
  before/after input and byte inventories plus added input and byte counts,
  measured while the target workspace operation is held. Validation failures
  leave the destination unchanged. A later destination I/O failure may follow
  an earlier atomic file commit; import is not a whole-directory transaction.
- **Project seeds** -- copy the seed corpus a project ships for a target into
  the target's corpus (`hf_corpus::import_seeds`,
  `ServiceContainer::import_project_seeds`). The one-click preparation does
  this once the harness is reused or has passed a crash-free smoke test, so a
  campaign does not start empty beside a directory of example inputs
  (Jazzer.js's path-traversal example found nothing in 2.5 million executions
  from an empty corpus and fell in 4,706 once its own `corpus/test.zip` was
  imported by hand).
  The directories, most specific first: for a Node.js target the ones the
  `fuzz` script of `package.json` hands to Jazzer.js after the fuzz target,
  when that script fuzzes the target's module; then `corpus`, `seeds` and
  `seed_corpus` at the project root and beside the target's file, where a
  subdirectory named after the function wins over the directory itself. At
  most eight are read. Go's `testdata/fuzz` is not read: its files are in Go's
  own encoding.
  The directory is untrusted project content, so unlike Import the copy is
  capped and tolerant rather than strict: every path component must be a real
  directory inside the project (no symlink, no `..`, no absolute path); a
  symlink is never followed and a directory is not entered; a file over 1 MiB
  is skipped; at most 1,000 files and 64 MiB are copied for one target, in
  name order; what is left out is counted and reported in one log line. Copies
  are named `project_<digest>` after their content, written through the same
  fresh-inode atomic writes, and tagged `Seed`. Content already held is not
  copied again, so repeating the preparation adds nothing. A directory that
  cannot be read is named in the result and the others are still used; a
  failure of the target's own corpus fails the stage.
- **Snapshot** -- copy the retained flat corpus into an empty run-owned corpus
  before sandbox execution.
- **Merge snapshot** -- hash-deduplicate new run-owned inputs back into the
  retained corpus after execution.

### 3.1 Bounded filesystem contract

All payload reads are bounded before allocation. The default `CorpusLimits`
budget is 100,000 inspected directory entries, 16 MiB per input, and 512 MiB
of aggregate corpus data. Explicit-limit APIs may lower but never raise this
safety ceiling. Directory traversal is sorted by filename so that hashing,
collision naming, and returned entry order are deterministic.

`snapshot` and `merge_snapshot` are the service boundary for fuzz runs. They:

1. accept flat, real directories only;
2. fail closed if either input directory contains a symlink, directory,
   socket, or other non-regular entry;
3. complete bounded reads, hashes, deduplication, and combined-budget checks
   before writing any destination payload;
4. replace each destination through a fresh-inode atomic write; and
5. never overwrite different content that shares a filename.

`snapshot` requires an empty run-owned destination. `merge_snapshot` skips
content already retained by SHA-256, tags additions as `Fuzzer`, and reports
the number added. Generic `list`, `grow`, and `absorb` retain compatibility
with existing callers by ignoring static non-regular candidate entries, but
those entries still consume the traversal budget and are never followed.

Engine discoveries are normalized before the retained merge:

| Engine | Run-owned discovery source | Retention flow |
| --- | --- | --- |
| AFL++ | `out/queue` or `out/<instance>/queue` | `grow(run_corpus, run_out)`, then `merge_snapshot` |
| honggfuzz | top-level `--output` files | `grow(run_corpus, run_out)`, then `merge_snapshot` |
| libFuzzer | inputs added in place to `run_corpus` | `merge_snapshot` directly |

Crash artifacts and engine bookkeeping are excluded by `grow`; they remain in
the run-owned output tree for crash ingestion and evidence retention.

### 3.2 One canonical corpus per target, shared across engines

A target has exactly one retained corpus: `<workspace>/corpus`, where the
workspace is scoped per project and target but never per engine. Every engine
run for the target -- AFL++, honggfuzz, libFuzzer -- seeds from that single
root and feeds it, so findings compound across engines:

1. **Seed**: `hf-service` `snapshot`s the canonical root into the run-owned,
  disposable `runs/<run_id>/corpus` before sandbox execution. The canonical
  root itself is mounted read-only and is immutable while the engine runs.
2. **Grow + merge**: after the sandbox exits, engine discoveries are
  normalized (`grow` for AFL++/honggfuzz output; libFuzzer writes in place)
  and `merge_snapshot` hash-deduplicates the run snapshot back into the
  canonical root.
3. **Absorb**: crash reproducers surfaced by triage are `absorb`ed into the
  same canonical root, closing the run -> triage -> corpus loop for every
  engine.

Run state stays per-run: `runs/<run_id>/{corpus,out}` and the engine queue are
disposable evidence owned by that run id. Only the retained seed corpus is
shared. Persisted corpus rows reconcile exactly against the canonical survivor
set after every mutation (`replace_corpus_entries` with the exact `list`
output of the root).

**Transition**: there is none -- this layout predates the cross-engine
guarantee and no engine-scoped corpus location ever existed on disk, so no
legacy per-engine corpus needs reconciliation and nothing is destroyed. The
integration test `hf-service/tests/corpus_sharing.rs` pins the property: two
engines seed from one root, absorbed crash survivors from one engine's run
feed the next engine's run, pre-existing content is never lost, and persisted
rows match the survivor set.

### 3.3 Deterministic run seeds and replay

Reproducibility is a run property layered on top of the shared corpus: every
persisted run config records a `seed` (`u64`, derived deterministically from
the run id when not supplied), and `ServiceContainer::replay_run` starts a new
run with the retained source, binary, starting corpus, dictionary, sandbox
image, seed, and execution settings. It persists a new row linked through
`replay_of`. Seed flags per engine are specified in
`docs/standards/ENGINE_ADAPTER_STANDARD.md` section 3.1. The service verifies
the retained input manifest before staging and again before dispatch. Missing
or changed inputs fail instead of falling back to the canonical corpus. The
recorded settings must still be admitted by current policy without silently
changing them. An explicit current-input rerun uses the currently promoted
harness and corpus as a separate run; it does not claim to replay the
historical inputs. See `engine-integration-design.md` for retained execution
inputs and their limits.

Coverage-guided minimization is an execution workflow, not a direct corpus
filesystem operation. The service accepts only the exact promoted libFuzzer
harness revision, verifies its persisted smoke evidence, and requires the
high-risk execution guardrail before launch. It stages the qualified source,
binary, and a bounded corpus snapshot below a unique run directory. The
primary workspace and snapshot are mounted read-only; only the empty,
run-owned merge output is writable. Live and terminal budgets bound both trees.
Only a successfully completed `-merge=1` command may feed the output through
the bounded `minimize` API and exact database reconciliation. Qualification,
sandbox, timeout, output, or persistence failures leave the retained corpus
untouched and are returned to the caller.

Whole-directory transactions were rejected: they require platform-specific
directory exchange primitives and do not compose with a retained directory
that may be observed by the UI. Instead, all validation is front-loaded and
each accepted file is committed atomically.

### 3.4 Operator-visible corpus operations

The service exposes current corpus inventory and engine-specific operation
availability. Availability is derived without invoking a provider, runtime, or
engine: it reads the validated fuzzing policy and the exact active harness,
promotion, smoke-run, source-digest, binary-digest, target ownership, and
on-disk artifact evidence. A disabled engine is an unavailable capability with
a stable reason; storage or configuration failures remain errors. The executor
repeats policy and qualification checks immediately before any harness
execution, so a stale client capability cannot authorize work.

The operations have distinct evidence and claims:

- Basic prune is SHA-256 byte deduplication because filesystem corpus listings
  do not contain measured coverage hashes. It makes no coverage-preservation
  claim and resolves the selected target before deleting files.
- AFL++ coverage reduction executes the exact promoted and smoke-qualified
  harness through sandboxed `afl-showmap`, then retains one input for each
  whole-map fingerprint. Inputs that were not measured fall back to their
  distinct content hash. This is fingerprint reduction, not a global minimum
  covering set.
- Seed survival executes that same qualified AFL++ harness. A survivor has an
  edge tuple absent from the empty-input baseline; this is a heuristic that it
  passed entry validation, not proof that parsing succeeded. Missing maps are
  reported as `not_measured`, and a run with no measured verdict has an unknown
  ratio rather than zero.
- libFuzzer minimization executes the exact promoted and smoke-qualified
  harness with `-merge=1` over immutable staged inputs. Only a successful,
  bounded merge output replaces the retained corpus.

Browser directory import names a server-side directory. Both the destination
project and source directory must resolve within administrator-approved roots;
symlink escapes are rejected before the service reads the source. A trusted
desktop import may use an explicitly selected external directory. Presentation
layers only collect the path, show destructive confirmations, and render the
service result.

## 4. Coverage

```rust
pub struct CoverageReport {
    pub run_id: Uuid,
    pub edges: u64,
    pub blocks: u64,
    pub delta_edges: i64,
    pub stagnation_secs: u64,
    pub new_edges_files: Vec<PathBuf>,
}
```

When `stagnation_secs` exceeds a threshold, `hf-service` may propose a new
harness variant or a custom mutator to the user. The proposal escalates as the
plateau drags on, counted in whole windows of the threshold: improving the
mutation inputs (seeds / dictionary / custom mutator) first, then regenerating
the harness, and finally recommending to stop spending on the target.

Coverage tracking starts at the first measurement, including a zero-edge
measurement. Reusing a tracker for another run resets its edge baseline and
stagnation interval. The service retains the highest recommendation reached
during a run; progress followed by a shorter plateau cannot lower that result.

Structural coverage parsing combines every export data entry for totals,
covered functions, and uncovered locations. Impossible covered/total pairs or
aggregate counter overflow make totals unavailable. Uncovered locations require
a valid filename index and positive representable line/column numbers; invalid
locations are omitted rather than replaced with invented coordinates.

## 5. Tests

- Unit: prune removes a duplicate-coverage entry.
- Unit: stagnation flag triggers when delta_edges == 0 for N seconds.
- Integration: oversized payloads and excessive directory entries fail before
  a destination payload is written.
- Integration: snapshots reject symlinks and non-regular entries.
- Integration: listing and snapshot merging are deterministic and bounded.

## Retained starting corpus

Every new staged userspace run keeps the starting flat corpus at
`runs/<run-id>/input/corpus`. The service snapshots the canonical corpus into
that directory once, then copies those retained bytes into the run's writable
`corpus` directory. Engine discoveries and later canonical-corpus edits cannot
replace the original starting inputs. Existing corpus size and entry limits
apply to each copy; retaining the original requires one additional corpus copy.

Campaign and smoke provenance hashes the captured starting directory under the
same logical `corpus/<filename>` names used by existing context digests. It does
not independently hash a mutable canonical directory before copying it. The
primary sandbox workspace is read-only; only the working corpus and output
receive writable overlays, never the retained input directory.

Historical `replay_run` uses this retained starting corpus and the verified
execution-input manifest. Explicit current-input reruns use the current
promoted harness and canonical corpus and are identified separately. Legacy
records without retained inputs cannot reconstruct them from a matching digest
or today's corpus; historical replay reports their absence.
# Run-attributed function evidence

The `proof-carrying` implementation may collect source-function counters from
the actual C/C++ campaign executable. The operator controls it with
`fuzzing.collect_function_coverage`, which defaults to whether the owning feature
is built. Collection is on by default because promotion proves a harness entered
its target from this profile, so a build that can collect and does not leaves a
C/C++ promotion unverifiable. Instrumentation costs about 4% of fuzzing
throughput, measured on the qualification fixture
(`docs/acceptance/instrumentation-overhead-2026-10-07.md`); an operator who wants
that back turns collection off and accepts an unverified promotion, until a
qualification build separate from the campaign binary removes the tradeoff.
Enabling it without the owning feature fails configuration load.
New C/C++ compilation adds Clang's profile-generation and coverage-mapping flags
to the retained build inputs before compilation and qualification. Existing
uninstrumented binaries are not relabeled or rebuilt during measurement.

Instrumented campaigns write raw profiles to a dedicated run-owned writable
directory through `LLVM_PROFILE_FILE`. Profile filenames use the binary signature with LLVM’s locked merge pool. After execution, `llvm-profdata` and `llvm-cov` process only
that run's profiles and exact retained executable inside its pinned sandbox.
No second harness execution or source rebuild occurs. Raw profiles, indexed
profile, export, hashes and run ownership remain retained. Storage binds evidence
to the run's executable and image and rejects replacement with different evidence.

Missing profiles, unsupported language/toolchain, malformed export, or interrupted
collection yield unavailable evidence. Positive counters establish observed
entry for the uniquely identified function. Zero counters mean not observed in
the retained profiles; they never prove that no worker entered a function, since
terminated workers may not flush profiles. A free-text function name matching
multiple files is ambiguous. Uninstrumented linked libraries are outside the
measurement. Legacy runs cannot acquire retrospective function-entry claims.

Reference: [Clang source-based coverage](https://clang.llvm.org/docs/SourceBasedCodeCoverage.html).
