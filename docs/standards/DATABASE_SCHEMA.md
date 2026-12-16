# Database Schema

Status: **implemented through migration 0056**. Scope: `hf-storage` and
`hf-diagnostics`.

## 1. Storage and migration ownership

SQLite is embedded through `sqlx`. The bundled engine must be SQLite 3.54.0
or newer to include the WAL page-size mismatch repair (RUSTSEC-2026-0459).
The local `sqlx-sqlite` manifest patch selects the repaired native dependency
while retaining SQLx 0.8 APIs and the existing schema. Every entry point opens the path
`hf_service::init::database_path` resolves: `HF_DB_PATH` when configured,
otherwise `data/oxfuzz.db` under the per-user application directory
(`HF_APP_DIR`), beside the default workspaces. `Store::connect` creates the parent
directory and database when needed, then applies the forward-only migrations
in `crates/hf-storage/migrations/`. Connections wait up to 30 seconds for a
transient SQLite writer to finish before returning `SQLITE_BUSY`; the bound
prevents concurrent storage operations from failing under short-lived write
contention while still surfacing a persistently locked database.
Every file-backed store explicitly selects SQLite write-ahead logging before
the pool is opened. WAL is therefore an enforced recoverability and concurrent
reader setting rather than an assumption about a database previously opened by
another process.

The migrations are the schema source of truth. Applied migration files are
immutable because `sqlx` records their checksums. Schema changes therefore use
a new numbered migration rather than editing an existing file.

The fuzzing-domain tables `targets`, `harnesses`, `crashes`, and
`corpus_entries` contain query columns plus `data_json`, which holds the full
serialized `hf-core` model. `runs` is reconstructed from its typed columns and
does not contain `data_json`. Infrastructure tables use the storage strategy
listed in their individual sections below.

## 2. Fuzzing-domain tables

### `runs`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | UUID |
| `project_root` | `TEXT NOT NULL` | |
| `engine` | `TEXT NOT NULL` | |
| `status` | `TEXT NOT NULL` | pending/running/done/failed/cancelled |
| `started_at` | `TEXT NOT NULL` | RFC 3339 |
| `ended_at` | `TEXT` | nullable |
| `config_json` | `TEXT` | nullable serialized `FuzzRunConfig` |
| `edges` | `INTEGER` | nullable terminal peak edge count |
| `execs` | `REAL` | nullable terminal peak executions/second; NULL when the engine never measured a rate |
| `crash_count` | `INTEGER` | nullable terminal crash count |
| `samples_json` | `TEXT` | nullable serialized run samples |
| `harness_rev` | `TEXT` | nullable SHA-256 of approved harness source |
| `harness_source` | `TEXT` | nullable source used by the run |
| `binary_rev` | `TEXT` | nullable SHA-256 of the staged executable |
| `evidence_dir` | `TEXT` | nullable workspace-relative evidence directory |
| `run_kind` | `TEXT NOT NULL DEFAULT 'campaign'` | campaign/smoke |
| `context_rev` | `TEXT` | nullable SHA-256 of source/corpus/runtime context |
| `source_rev` | `TEXT` | nullable SHA-256 of staged target-source inputs |
| `corpus_rev` | `TEXT` | nullable SHA-256 of the starting corpus snapshot |
| `sandbox_rev` | `TEXT` | nullable typed exact identity, `docker-image-id-sha256:<digest>`; legacy untyped values are not proof-bearing |
| `execs_total` | `INTEGER` | nullable inputs executed over the run (migration 0053 moved syzkaller's cumulative count here from `execs`) |

Indexes: `idx_runs_project(project_root)`, `idx_runs_status(status)`.

New campaign `config_json` records include `input_manifest_sha256`, binding the
versioned `runs/<id>/input/execution-inputs.json` manifest. The manifest covers
the complete retained execution workspace, source/binary, starting corpus,
image, configuration, and normalized engine arguments. Missing values deserialize
as `None`; legacy rows remain readable but cannot claim immutable-input replay.

### `run_function_coverage`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `run_id` | `TEXT PRIMARY KEY` | references runs(id), cascading deletion |
| `binary_sha256` | `TEXT NOT NULL` | owning campaign executable digest |
| `sandbox_rev` | `TEXT NOT NULL` | owning campaign image identity |
| `profile_sha256` | `TEXT NOT NULL` | indexed profile digest |
| `export_sha256` | `TEXT NOT NULL` | exact export bytes digest |
| `export_json` | `TEXT NOT NULL` | valid LLVM JSON, at most 8 MiB |
| `collected_at` | `TEXT NOT NULL` | RFC 3339 collection time |

Migration `0034_run_function_coverage.sql` retains one immutable source-function
export per campaign. `run_id` is the primary key and references `runs(id)` with
`ON DELETE CASCADE`. Required text fields are `binary_sha256`, `sandbox_rev`,
`profile_sha256`, `export_sha256`, `export_json`, and `collected_at` (RFC 3339).
The export is valid JSON bounded to 8 MiB. The owning run's executable and image
must match in the insertion transaction. Identical retries are idempotent;
different evidence for the same run is rejected. Absence means unavailable, not
zero coverage. Raw profiles and the indexed profile remain in run-owned output.

### `run_edge_sets`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `run_id` | `TEXT PRIMARY KEY` | references runs(id), cascading deletion |
| `binary_sha256` | `TEXT NOT NULL` | owning campaign executable digest |
| `sandbox_rev` | `TEXT NOT NULL` | owning campaign image identity |
| `inputs` | `INTEGER NOT NULL` | corpus inputs replayed to build the set |
| `edge_count` | `INTEGER NOT NULL` | covered offsets; equals the bitmap popcount |
| `edge_map` | `BLOB NOT NULL` | fixed 65,536-byte bitmap; bit `i` marks map offset `i` covered |
| `collected_at` | `TEXT NOT NULL` | RFC 3339 collection time |

Migration `0038_run_edge_sets.sql` retains one immutable covered edge set per
run: the union of AFL coverage-map offsets the run's retained corpus
exercises, replayed through `afl-showmap` against the run's exact staged
binary at run closeout (or on demand). Edge id presence only; hit-count
buckets are folded away. The owning run's executable and image must match in
the insertion transaction. Identical retries are idempotent; different
evidence for the same run is rejected. Absence means unavailable, not zero
coverage. The bitmap bounds every row to 65,536 bytes (524,288 addressable
offsets; AFL's default instrumented map is 65,536 entries), and a measured
map offset beyond that capacity fails capture rather than silently dropping
coverage.

### `automotive_operations`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | service-owned UUID |
| `project_root` | `TEXT NOT NULL` | canonical project root |
| `operation` | `TEXT NOT NULL` | capability/analyze/plan/session/replay/minimize/promotion operation |
| `mode` | `TEXT NOT NULL` | offline_pcap/virtual_can/physical_bench |
| `protocol` | `TEXT` | nullable primary protocol |
| `status` | `TEXT NOT NULL` | running/done/failed/cancelled |
| `started_at` | `TEXT NOT NULL` | RFC 3339 |
| `ended_at` | `TEXT` | nullable terminal timestamp |
| `request_hash` | `TEXT NOT NULL` | canonical request SHA-256 |
| `transcript_hash` | `TEXT` | nullable JSONL transcript SHA-256 |
| `artifact_dir` | `TEXT NOT NULL` | workspace-relative evidence directory |
| `approval_json` | `TEXT` | nullable serialized approval evidence |
| `result_json` | `TEXT` | nullable serialized domain result/state findings |
| `error` | `TEXT` | nullable sanitized failure reason |

Indexes: `idx_automotive_operations_project(project_root, started_at DESC)`,
`idx_automotive_operations_status(status)`.

### `automotive_state_corpus`

This table retains protocol-state novelty evidence separately from source
coverage corpus entries.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `project_root` | `TEXT NOT NULL` | canonical project root |
| `protocol` | `TEXT NOT NULL` | stable automotive protocol id |
| `state_digest` | `TEXT NOT NULL` | validated protocol-state SHA-256 |
| `artifact_sha256` | `TEXT NOT NULL` | digest of retained artifact bytes |
| `source_operation_id` | `TEXT NOT NULL` | completed automotive operation UUID |
| `artifact_path` | `TEXT NOT NULL` | workspace-relative digest-addressed copy |
| `created_at` | `TEXT NOT NULL` | RFC 3339 first-promotion timestamp |

Primary key: `(project_root, protocol, state_digest, artifact_sha256)`.
Foreign key: `source_operation_id -> automotive_operations(id)`.
Indexes: `idx_automotive_state_corpus_project(project_root, created_at DESC)`,
`idx_automotive_state_corpus_state(protocol, state_digest)`.

### `automotive_consumed_approvals`

Single-use ledger for physical-bench approvals. The service claims an approval
by inserting its id here before running the sidecar; the primary key makes a
second claim of the same id fail atomically, so one human approval authorizes at
most one physical transmission even within its freshness window.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `approval_id` | `TEXT PRIMARY KEY` | operator-issued approval id (single-use) |
| `scope_sha256` | `TEXT NOT NULL` | plan, budget, allowlist, and immutable sidecar-image scope hash the approval covered |
| `operation_id` | `TEXT NOT NULL` | automotive operation UUID that claimed it |
| `project_root` | `TEXT NOT NULL` | project the operation ran under (retention) |
| `consumed_at` | `TEXT NOT NULL` | RFC 3339 claim timestamp |

Primary key: `approval_id`.
Index: `idx_automotive_consumed_approvals_project(project_root)`.
Cleared for a project by `delete_project` and globally by `clear_knowledge`.

### `targets`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `project_root` | `TEXT NOT NULL` |
| `symbol` | `TEXT NOT NULL` |
| `language` | `TEXT NOT NULL` |
| `fit_score` | `REAL NOT NULL` |
| `rationale` | `TEXT NOT NULL` |
| `discovered_at` | `TEXT NOT NULL` |
| `data_json` | `TEXT NOT NULL` |
| `file` | `TEXT NOT NULL DEFAULT ''` |

Indexes: `idx_targets_project(project_root)`; unique
`idx_targets_project_symbol_file(project_root, symbol, file)`. The `file`
column is the defining file relative to `project_root` (added and backfilled
from `data_json` by migration 0019); the triple is the persistence identity of
a target. Legacy rows whose file could not be backfilled keep `''` and remain
valid.

### AI target ranking tables

Migrations `0035_ai_target_ranking.sql` and
`0036_ai_rank_resolved_model.sql` retain progressive Discover operations and
the exact model-visible prompt for each admitted batch. The scan is published
at revision 1 before provider dispatch; a final assessment overlay is
published at revision 2. Cancellation and final publication use conditional
state updates, so a late provider response cannot replace a terminal result.

#### `ai_discovery_operations`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | operation UUID |
| `project_root` | `TEXT NOT NULL` | canonical project |
| `language` | `TEXT NOT NULL` | selected language |
| `state` | `TEXT NOT NULL` | scanning, ranking, completed, failed, cancelled, or interrupted |
| `revision` | `INTEGER NOT NULL` | 0 before scan, 1 scan, 2 final overlay |
| `scan_json` | `TEXT` | retained base inventory |
| `assessment_json` | `TEXT` | final validated assessments |
| `source` | `TEXT NOT NULL` | pending, ai, mixed, or heuristic |
| `reason_code` | `TEXT` | optional fallback reason |
| `total_count` | `INTEGER NOT NULL` | scanned candidate count |
| `assessed_count` | `INTEGER NOT NULL` | AI-assessed candidate count |
| `started_at` | `TEXT NOT NULL` | operation start timestamp |
| `scanned_at` | `TEXT` | scan publication timestamp |
| `ended_at` | `TEXT` | terminal timestamp |

Index: `ai_discovery_project_idx(project_root, started_at DESC)`.

#### `ai_rank_batches`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `operation_id` | `TEXT NOT NULL` | parent operation; cascade on delete |
| `batch_index` | `INTEGER NOT NULL` | batch number; composite primary key with operation ID |
| `prompt` | `TEXT NOT NULL` | exact bounded prompt persisted before dispatch |
| `provider_model` | `TEXT NOT NULL` | requested model tag |
| `outcome` | `TEXT NOT NULL` | pending or recorded batch outcome |
| `assessment_json` | `TEXT` | validated batch result when available |
| `resolved_model` | `TEXT` | selected provider model from migration 0036 |

### Semgrep enrichment tables

Migration `0022_semgrep_enrichment.sql` creates the durable Semgrep operation,
finding, and target-score overlay records.

#### `semgrep_enrichment_runs`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | service-owned operation UUID |
| `project_root` | `TEXT NOT NULL` | canonical project root |
| `language` | `TEXT NOT NULL CHECK (language IN ('c', 'cpp'))` | first-release language set |
| `source_sha256` | `TEXT` | set when staging completes; required for `done` |
| `sandbox_image` | `TEXT NOT NULL` | pinned image reference |
| `sandbox_image_sha256` | `TEXT NOT NULL` | resolved image digest |
| `semgrep_version` | `TEXT NOT NULL` | pinned Semgrep version |
| `rules_commit` | `TEXT NOT NULL` | pinned rules revision |
| `rules_tree_sha256` | `TEXT NOT NULL` | deterministic bundled-rules tree digest |
| `command_schema_version` | `INTEGER NOT NULL CHECK (command_schema_version = 1)` | typed wrapper schema |
| `status` | `TEXT NOT NULL CHECK (status IN ('staging','scanning','validating','persisting','done','failed','cancelled'))` | operation lifecycle |
| `started_at` | `TEXT NOT NULL` | RFC 3339 |
| `ended_at` | `TEXT` | terminal timestamp |
| `output_sha256` | `TEXT` | normalized output digest |
| `finding_count` | `INTEGER` | terminal finding count, at most 50,000 |
| `matched_candidate_count` | `INTEGER` | terminal matched-candidate count |
| `duration_ms` | `INTEGER` | terminal duration |
| `failure_code` | `TEXT` | nullable bounded redacted code |
| `failure_message` | `TEXT` | nullable bounded redacted message |

The table check for a `done` row is:

```sql
CHECK (
    status <> 'done' OR (
        source_sha256 IS NOT NULL AND ended_at IS NOT NULL AND
        output_sha256 IS NOT NULL AND finding_count IS NOT NULL AND
        matched_candidate_count IS NOT NULL AND duration_ms IS NOT NULL
    )
)
```

Indexes:

```sql
CREATE UNIQUE INDEX idx_semgrep_one_active_project
ON semgrep_enrichment_runs(project_root)
WHERE status IN ('staging','scanning','validating','persisting');

CREATE INDEX idx_semgrep_latest_project_language
ON semgrep_enrichment_runs(project_root, language, ended_at DESC)
WHERE status = 'done';
```

#### `semgrep_findings`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `scan_id` | `TEXT NOT NULL REFERENCES semgrep_enrichment_runs(id) ON DELETE CASCADE` | parent scan |
| `fingerprint` | `TEXT NOT NULL` | service-owned deterministic fingerprint |
| `rule_id` | `TEXT NOT NULL` | normalized rule id, at most 512 bytes |
| `severity` | `TEXT NOT NULL CHECK (severity IN ('error','warning','info'))` | normalized severity |
| `message` | `TEXT NOT NULL` | advisory message, at most 4,096 bytes |
| `relative_file` | `TEXT NOT NULL` | normalized project-relative path |
| `start_line` | `INTEGER NOT NULL CHECK (start_line > 0)` | one-based |
| `start_col` | `INTEGER NOT NULL CHECK (start_col > 0)` | one-based |
| `end_line` | `INTEGER NOT NULL CHECK (end_line > 0)` | one-based |
| `end_col` | `INTEGER NOT NULL CHECK (end_col > 0)` | one-based |
| `target_id` | `TEXT` | nullable logical target reference |
| `nominal_weight` | `REAL NOT NULL CHECK (nominal_weight IN (0.10, 0.05, 0.01))` | severity weight |

Primary key: `(scan_id, fingerprint)`. The `scan_id` foreign key cascades when
the parent run is deleted. `target_id` is deliberately a nullable logical
reference so unmatched findings remain visible. Upstream fingerprints, raw
source snippets, metavariable captures, absolute host paths, credentials or
login state, and arbitrary upstream Semgrep JSON are prohibited from durable
records.

#### `semgrep_target_scores`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `scan_id` | `TEXT NOT NULL REFERENCES semgrep_enrichment_runs(id) ON DELETE CASCADE` | parent scan |
| `target_id` | `TEXT NOT NULL` | logical target reference |
| `base_score` | `REAL NOT NULL CHECK (base_score >= 0.0 AND base_score <= 1.0)` | immutable base observed at scan time |
| `boost` | `REAL NOT NULL CHECK (boost >= 0.0 AND boost <= 0.20)` | capped overlay |
| `effective_score` | `REAL NOT NULL CHECK (effective_score >= 0.0 AND effective_score <= 1.0)` | capped effective score |
| `matched_rule_count` | `INTEGER NOT NULL CHECK (matched_rule_count >= 0)` | distinct matched rules |

Primary key: `(scan_id, target_id)`. The `scan_id` foreign key cascades when the
parent run is deleted. `target_id` remains a logical reference; overlay
staleness is validated against the current target inventory by `hf-service`.

Successful publication is one transaction: verify that the parent is
`persisting`; insert every normalized finding; insert every candidate score;
update exactly one parent to `done` with all terminal fields; then commit. Any
insert or update failure rolls back the entire transaction. A separate
compensation marks the run `failed` if publication cannot complete safely.
Storage publication alone does not make an overlay visible: `hf-service`
requires both the database row and its recovery journal to be terminal before
returning it to a ranking consumer.

Transitions to `failed` or `cancelled` delete finding and score children in the
same transaction before updating the parent, so those terminal states prohibit
child rows. Project deletion and `clear_knowledge` remove
`semgrep_findings` and `semgrep_target_scores` first (directly or through the
parent cascade), then `semgrep_enrichment_runs`, and only then `targets`. This
order prevents stale logical target references during cleanup. Service-owned
global deletion takes the exclusive workspace lease, while project deletion
takes the shared workspace lease followed by the canonical project's Semgrep
lease, so neither deletion can remove a parent from an active journal
lifecycle.

Startup recovery queries every parent whose status is `staging`, `scanning`,
`validating`, or `persisting` after repairing interrupted journals. A remaining
active parent has no recoverable journal lifecycle. Recovery first removes its
exact operation-owned workspace directory, then uses the ordinary atomic
failure transition to delete any children and set `failed` with
`recovered_missing_journal`. The parent remains active until that sequence
finishes and therefore serves as the durable retry marker.

### `harnesses`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `target_id` | `TEXT NOT NULL` |
| `engine` | `TEXT NOT NULL` |
| `source` | `TEXT NOT NULL` |
| `status` | `TEXT NOT NULL` |
| `smoke_run_json` | `TEXT` |
| `data_json` | `TEXT NOT NULL` |

Index: `idx_harnesses_target(target_id)`. `target_id` is a logical reference;
the migration does not declare a SQL foreign key.

### `harness_ai_reviews`

Durable evidence from the mandatory independent review performed before an
exact generated harness source revision may execute. The normalized provider
response contains the response id, model, routed provider id, stop reason,
usage, and strict structured opinion. Negative valid decisions remain
auditable; missing, malformed, incomplete, or oversized responses are not
accepted as review evidence and execution fails closed.

When the operator explicitly bypasses the review (`--no-llm-review` or
`harness.allow_unreviewed_smoke = true`), the row instead carries the marked
bypass evidence, bound to the same digests:
`{"schema_version": 1, "verdict": "bypassed", "reviewer": "none",
"target": ..., "bypass_source": "cli_flag" | "config", "rationale": ...}`.
`cli_flag` is any opt-in for one run: the flag, or the desktop app's "Skip the
model review" option. The name is kept so stored records still parse.
A bypassed record satisfies the review-existence check for execution but
remains distinguishable on every audit and approval surface; it never
overrides a persisted negative model verdict and never promotes a harness.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `harness_id` | `TEXT PRIMARY KEY` | exact compiled harness revision |
| `source_sha256` | `TEXT NOT NULL` | lowercase digest of the complete reviewed source |
| `binary_sha256` | `TEXT NOT NULL` | lowercase digest of the compiled executable bound before review |
| `review_json` | `TEXT NOT NULL` | versioned review decision and normalized provider response; must be valid JSON |
| `reviewed_at` | `TEXT NOT NULL` | RFC 3339 review time |

The primary key prevents a later review from replacing evidence for the same
harness id. Recompilation creates a new harness id and requires a new review.

### `harness_approvals`

Durable human-promotion provenance for proof-carrying campaign evidence. The
service writes the approval and promoted harness state in one transaction.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | service-owned approval UUID |
| `harness_id` | `TEXT NOT NULL` | exact promoted harness |
| `source_sha256` | `TEXT NOT NULL` | smoke-qualified source revision |
| `binary_sha256` | `TEXT NOT NULL` | smoke-qualified binary revision |
| `approval_kind` | `TEXT NOT NULL` | `clean_smoke` or `known_findings` |
| `approved_at` | `TEXT NOT NULL` | RFC 3339 human approval time |

Unique key: `(harness_id, source_sha256, binary_sha256, approval_kind)`.
Index: `idx_harness_approvals_harness(harness_id, approved_at DESC)`. Harness
ids are logical references so historical approval evidence remains readable if
other project data is cleaned independently.

### `crashes`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `run_id` | `TEXT NOT NULL` |
| `target_id` | `TEXT NOT NULL` |
| `stack_signature` | `TEXT NOT NULL` |
| `kind` | `TEXT NOT NULL` |
| `summary` | `TEXT NOT NULL` |
| `minimized` | `INTEGER NOT NULL` |
| `bug_report_json` | `TEXT` |
| `data_json` | `TEXT NOT NULL` |

Indexes: `idx_crashes_run(run_id)`, `idx_crashes_target(target_id)`. `run_id`
and `target_id` are logical references; the migration does not declare SQL
foreign keys. The cross-run list uses SQLite row insertion order because the
model has no creation timestamp.

### `remediation_operations`

Migration `0026_patch_to_proof.sql` creates the durable Patch-to-Proof workflow.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | service-owned operation UUID |
| `run_id` | `TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE` | exact campaign |
| `finding_id` | `TEXT NOT NULL REFERENCES crashes(id) ON DELETE CASCADE` | exact finding |
| `project_root` | `TEXT NOT NULL` | canonical project root |
| `target` | `TEXT NOT NULL` | persisted target symbol |
| `status` | `TEXT NOT NULL CHECK (...)` | draft/approved/running/verified/rejected/inconclusive |
| `current_stage` | `TEXT NOT NULL CHECK (...)` | review/original_replay/patch_build/patched_replay/regression/follow_up/complete |
| `binding_json` | `TEXT NOT NULL` | immutable serialized remediation binding |
| `approval_json` | `TEXT` | immutable exact-scope human approval |
| `verification_json` | `TEXT` | terminal sandbox evidence |
| `artifact_dir` | `TEXT NOT NULL` | workspace-relative operation directory |
| `created_at` | `TEXT NOT NULL` | RFC 3339 |
| `updated_at` | `TEXT NOT NULL` | RFC 3339 |
| `ended_at` | `TEXT` | terminal timestamp |
| `failure_code` | `TEXT` | bounded stable terminal reason |
| `failure_message` | `TEXT` | bounded sanitized terminal detail |

The row checks require approval for every state after `draft`, terminal fields
only for terminal states, and verification evidence for `verified` or
`rejected`. Triggers reject changes to identity, binding, approval, artifact
directory, and creation time after they are first written. Store transitions
use the expected prior state in the `UPDATE` predicate and require exactly one
affected row.

Indexes:
`idx_remediation_finding(finding_id, created_at DESC)` and
`idx_remediation_status(status, updated_at)`.

### `coverage_experiments` (retired)

**Retired.** Migration **0051_drop_coverage_experiments.sql** drops this table
and `coverage_experiment_executions`, together with any retained experiment
records, their indexes, and their triggers. The coverage experiment feature was
removed on 2026-11-04. Run deletion is no longer checked against experiment
references. The rest of this section records the table as it existed between
migrations 0033 and 0051.

Created by migration **0033_coverage_experiments.sql**, following delivered 0031
and 0032. This table, its Store module, and run-reference protection were
unconditional, including builds with `coverage-experiments` disabled. It
recorded no execution or provider operation.

| column | SQLite declaration | exact meaning / limits |
| --- | --- | --- |
| `id` | `TEXT NOT NULL PRIMARY KEY` | canonical non-nil v4 UUID, service-assigned |
| `schema_version` | `INTEGER NOT NULL CHECK (schema_version = 1)` | exact record version |
| `project_root` | `TEXT NOT NULL` | canonical absolute owner, 1–4,096 UTF-8 bytes |
| `target_id` | `TEXT NOT NULL` | canonical non-nil UUID; logical reference to persisted target |
| `target_symbol` | `TEXT NOT NULL` | captured label, 1–1,024 bytes |
| `baseline_run_id` | `TEXT NOT NULL REFERENCES runs(id) ON DELETE RESTRICT` | retained terminal Campaign baseline |
| `kind` | `TEXT NOT NULL CHECK (kind IN ('grow_corpus','refine_harness'))` | reviewed intervention |
| `goal_function` | `TEXT NOT NULL` | operator-reviewed function text, 1–1,024 bytes |
| `hypothesis` | `TEXT NOT NULL` | operator-written text, 1–4,096 bytes |
| `duration_secs` | `INTEGER NOT NULL CHECK (duration_secs BETWEEN 1 AND 604800)` | explicit integral requested seconds |
| `baseline_evidence_json` | `TEXT NOT NULL` | exact `CoverageExperimentRunEvidenceV1`, at most 65,536 bytes |
| `status` | `TEXT NOT NULL CHECK (status IN ('prepared','completed','cancelled'))` | experiment lifecycle, independent of run status |
| `result_run_id` | `TEXT REFERENCES runs(id) ON DELETE RESTRICT` | nullable, distinct from baseline |
| `result_evidence_json` | `TEXT` | nullable exact `CoverageExperimentResultEvidenceV1`, at most 65,536 bytes |
| `cancellation_reason` | `TEXT` | nullable operator text, 1–4,096 bytes when present |
| `created_at` | `TEXT NOT NULL` | canonical UTC creation time |
| `updated_at` | `TEXT NOT NULL` | creation time or first terminal time |
| `ended_at` | `TEXT` | nullable first terminal time |

No SQL defaults fill proposal, JSON, duration, status, or timestamp values.
There is no result uniqueness constraint across experiments: separate reviewed
hypotheses may attach the same later campaign. Baseline/result references are
protected even for cancelled experiments. Target/harness IDs in snapshots are
logical provenance; direct deletion of a harness cannot delete a snapshot.

All scalar SQL checks include `typeof` for required values (and the equivalent
`IS NULL OR (...)` clause for optional values). UUID checks require 36 lowercase
hex/hyphen characters, hyphens at positions 9/14/19/24, exactly 32 hex digits
when hyphens are removed, and non-nil text. The experiment ID also requires
version nibble 4 and variant nibble in `8,9,a,b`. Text byte limits use
`length(CAST(value AS BLOB))`; never SQLite character count. SQL rejects NUL in
text, whitespace-only goal/symbol/hypothesis/reason, and invalid enum values.
Typed durable validation additionally enforces Unicode trimming/control rules
and normalized cross-platform project path syntax from the design, without
filesystem access. It never canonicalizes a historical owner against today's
filesystem.

Timestamps use exact `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ` text (30 bytes), valid
calendar values in years 0001–9999, UTC, no leap-second spelling. SQL checks
length, separators, numeric positions, and nondecreasing ordering; typed reads
and writes parse and require an exact canonical round-trip. SQL equality/order
thus agrees with typed chronology. Do not accept a noncanonical timestamp
because SQLite or chrono can parse it.

SQL JSON checks require TEXT, `json_valid`, top-level object, integer
`schema_version = 1`, and 1–65,536 UTF-8 bytes. Use explicit non-null JSON-type
checks so a missing key cannot pass CHECK via SQL NULL. Required relational
fields in baseline JSON (`run_id`, `project_root`, `target_id`, `target_symbol`,
`duration_secs`) equal the corresponding columns. In result JSON, `run.run_id`,
`run.project_root`, and `run.target_id` equal the result/owner columns; nested
`run.schema_version` is 1. First-level result fields `run`, `input_change`,
`build_comparison`, `edge_comparison`, `target_entry`, and `limitations` are
required with their documented JSON types. Full nested validation belongs to
the strict typed reader/writer, rejecting unknown fields, duplicate object keys,
missing explicit nullable keys, invalid digests/images, bounds, and internal
state inconsistencies. No malformed read becomes `None` or an empty page.

SQL state check (in addition to `updated_at >= created_at`):

```sql
CHECK (
  (status = 'prepared'
   AND result_run_id IS NULL AND result_evidence_json IS NULL
   AND cancellation_reason IS NULL AND ended_at IS NULL
   AND updated_at = created_at)
  OR
  (status = 'completed'
   AND result_run_id IS NOT NULL AND result_run_id <> baseline_run_id
   AND result_evidence_json IS NOT NULL AND cancellation_reason IS NULL
   AND ended_at IS NOT NULL AND updated_at = ended_at)
  OR
  (status = 'cancelled'
   AND result_run_id IS NULL AND result_evidence_json IS NULL
   AND cancellation_reason IS NOT NULL
   AND ended_at IS NOT NULL AND updated_at = ended_at)
)
```

Indexes:

```sql
CREATE INDEX idx_coverage_experiments_project
ON coverage_experiments(project_root, created_at DESC, id DESC);
CREATE INDEX idx_coverage_experiments_target
ON coverage_experiments(project_root, target_id, created_at DESC, id DESC);
CREATE INDEX idx_coverage_experiments_baseline
ON coverage_experiments(baseline_run_id);
CREATE INDEX idx_coverage_experiments_result
ON coverage_experiments(result_run_id) WHERE result_run_id IS NOT NULL;
```

Three triggers are required: `coverage_experiments_no_replace` rejects every
INSERT with an existing ID (including REPLACE/UPSERT);
`coverage_experiments_immutable_proposal` rejects a change to any column from
`id` through `baseline_evidence_json` plus `created_at`, using NULL-safe `IS NOT`
comparisons; `coverage_experiments_terminal_immutable` rejects every UPDATE when
old status is completed/cancelled, and any UPDATE whose old status is prepared
but new status is not completed/cancelled. Exact Store retries return the
existing row without issuing SQL UPDATE. Explicit DELETE remains permitted for
project and knowledge cleanup. An experiment is never individually updated back
to prepared or overwritten on a conflicting retry.

`insert_coverage_experiment` validates and inserts only a prepared row. In a
writer-reserved transaction it verifies referenced baseline/config, existing
harness/target ownership, exact snapshot identity, and optional build-input row.
The baseline must be Done/Failed/Cancelled Campaign with end at or before
creation. Snapshot build-input capture must precede its run start. A missing
build-input row is an explicit legacy snapshot, never a current-profile lookup.
`complete_coverage_experiment` verifies the result matches current persisted
source evidence in the same transaction, including exact config/component
fields and build inputs. It requires a distinct terminal Campaign of the same
owner/target with `result.started_at > created_at`, run end at or after run
start, and attachment end at or after run end. Snapshot-derived comparison
metadata must be structurally consistent; service computes comparison/limits.
No Store method silently supplies missing setup fields.

All writes and cleanup operations reserve the SQLite writer **before** reads
(`BEGIN IMMEDIATE`), with source reads on that transaction's connection.
Complete/cancel update only `WHERE id = ? AND status = 'prepared'`; a zero-row
update reloads and accepts only the exact terminal retry. Complete retry
compares result UUID and all retained result evidence. Cancel retry compares the
exact reason. Retry candidate timestamps never replace the original terminal
time. Differing terminal input returns conflict, preserving every field.
Prepared and terminal reads validate column/JSON agreement and chronology using
the immutable snapshots; they do not depend on later workspace state. List
requires limit 1–100 and uses `(created_at DESC, id DESC)` keyset pagination.
A supplied cursor must identify a record in the requested project/target scope;
invalid/foreign cursors fail. Fetch at most limit + 1 rows to determine the next
cursor; SQL/deserialization failure aborts the whole page.

`coverage_experiment_run_reference` owns baseline/result reference meaning and
returns the deterministic first experiment UUID/role for a run. Direct
`Store::delete_run` and `clear_all_runs` use its transaction-capable query before
any crash/run deletion and return a precise retained-run refusal. Service uses
the same query before filesystem removal and translates a raced Store refusal
identically. FKs remain final SQL protection. Every failed delete/clear rolls
back all rows; `clear_all_runs` never deletes experiments itself. These checks
are unconditional when optional features are disabled.

Explicit `delete_project` deletes only that project's experiments first, before
harness inputs, harnesses, crashes, runs, and targets in its existing ordered
transaction, even if the project has no targets left. Any unexpected foreign
project run reference causes rollback rather than cross-project deletion.
`clear_knowledge` deletes experiments before its existing learned-data sequence;
it continues preserving build profiles and project settings as configuration.
No SQL error may be swallowed. Experiments own no filesystem artifacts.

### `harness_work_orders`

One immutable canonical Harness Work Order v2 packet. `target_id` remains a
logical target UUID and `project_root` is retained only for lookup and explicit
project cleanup; neither is packet content.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | lowercase SHA-256 packet identifier |
| `target_id` | `TEXT NOT NULL` | logical target UUID |
| `project_root` | `TEXT NOT NULL` | canonical project root for lookup |
| `schema_version` | `INTEGER NOT NULL CHECK (schema_version = 2)` | packet schema version |
| `packet_json` | `TEXT NOT NULL` | valid JSON, at most 262,144 bytes |
| `created_at` | `TEXT NOT NULL` | RFC 3339 first-persisted time |

Index: `idx_harness_work_orders_target_project(target_id, project_root,
created_at DESC)`. The update trigger rejects all row mutation.

### `harness_work_order_submissions`

Immutable externally or human-authored harness source retained under one work
order. `parent_submission_id` records repair ancestry and refers to an earlier
submission; the Store validates that parent and child share one work order.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | UUID |
| `work_order_id` | `TEXT NOT NULL` | retained work-order identifier |
| `source` | `TEXT NOT NULL` | non-empty UTF-8, at most 65,536 bytes |
| `source_sha256` | `TEXT NOT NULL` | lowercase source SHA-256 |
| `origin_json` | `TEXT NOT NULL` | canonical origin JSON, at most 4,096 bytes |
| `parent_submission_id` | `TEXT` | nullable UUID repair parent |
| `lint_json` | `TEXT NOT NULL` | valid lint JSON, at most 65,536 bytes |
| `submitted_at` | `TEXT NOT NULL` | RFC 3339 submission time |

Indexes: `harness_work_order_submissions_identity(work_order_id,
source_sha256, origin_json, COALESCE(parent_submission_id, ''))` and
`idx_harness_work_order_submissions_work_order(work_order_id, submitted_at
DESC, id DESC)`. The identity index rejects raw duplicate insertion; exact
retry handling belongs to the Store API. The update trigger rejects all row
mutation.

### `harness_work_order_attempts`

Durable qualification state for one immutable submission. `smoke_run_id` is a
logical UUID without a foreign key to `runs`, so clearing run history retains
terminal attempt evidence in `result_json` and the linked harness id.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | UUID |
| `submission_id` | `TEXT NOT NULL` | immutable source submission UUID |
| `status` | `TEXT NOT NULL CHECK (...)` | running/compile_failed/review_failed/smoke_failed/smoke_passed/interrupted |
| `current_stage` | `TEXT NOT NULL CHECK (...)` | compile/review/smoke/complete |
| `harness_id` | `TEXT` | nullable logical compiled harness UUID |
| `smoke_run_id` | `TEXT` | nullable logical smoke-run UUID; no run foreign key |
| `result_json` | `TEXT` | nullable valid result summary, at most 65,536 bytes |
| `failure_code` | `TEXT` | nullable bounded failure code |
| `failure_message` | `TEXT` | nullable bounded failure message |
| `started_at` | `TEXT NOT NULL` | RFC 3339 start time |
| `updated_at` | `TEXT NOT NULL` | RFC 3339 latest state time |
| `ended_at` | `TEXT` | nullable RFC 3339 terminal time |

The row check permits `running` only at `compile`, `review`, or `smoke`, and
requires every terminal status at `complete` with `ended_at`. Attempt identity
is immutable and terminal rows reject all updates. Indexes:
`idx_harness_work_order_attempts_submission(submission_id, started_at DESC,
id DESC)` and `idx_harness_work_order_attempts_status(status, updated_at DESC)`.

Qualification owns a process-independent OS advisory lease derived from the
attempt UUID before inserting a `running` row and holds it until the terminal
transition. Startup recovery lists running rows and non-blockingly tries each
attempt's lease. It leaves a busy, demonstrably live attempt unchanged and may
compare-and-set only an attempt whose lease it acquired to `interrupted`.
Failure to enumerate, acquire, or transition fails work-order recovery closed;
recovery never applies a blanket status update.

Explicit cleanup deletes attempts before submissions and submissions before
work orders. Clearing run history does not delete any work-order table.

### `corpus_entries`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `target_id` | `TEXT NOT NULL` |
| `sha256` | `TEXT NOT NULL` |
| `size` | `INTEGER NOT NULL` |
| `source` | `TEXT NOT NULL` |
| `coverage_hash` | `TEXT` |
| `data_json` | `TEXT NOT NULL` |

Indexes: `idx_corpus_target(target_id)` and unique
`idx_corpus_target_sha(target_id, sha256)`. `target_id` is a logical reference;
the migration does not declare a SQL foreign key.

Corpus persistence is reconciled transactionally per target. Rows absent from
the latest on-disk snapshot are deleted, while retained rows preserve known
source and coverage metadata when a filesystem rescan can classify them only
as manual. Single-entry deletion is keyed by both target and hash.

### `run_closeout_steps`

Per-run outcomes for the post-run closeout chain, so an interrupted closeout
resumes at the first step that never reached a terminal outcome instead of
repeating terminal work.

Deliberately not held in the run WAL: that journal is compacted on open to the
still-open run events, so notes against a finished run would not survive a
restart, and a finished run is exactly what closeout operates on.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `run_id` | `TEXT NOT NULL` | the run being closed out |
| `step` | `TEXT NOT NULL` | Triage/Minimize/CorpusAbsorb/EdgeSet/Disposition/TrustReport |
| `outcome` | `TEXT NOT NULL` | `completed`, `skipped`, or `failed` |
| `detail` | `TEXT NOT NULL DEFAULT ''` | what it produced, why it was skipped, or what went wrong |
| `recorded_at` | `TEXT NOT NULL` | RFC3339 write time |

Primary key: `(run_id, step)`, so a retried step replaces its earlier outcome.
Index: `idx_run_closeout_steps_run(run_id)`. `completed` and `skipped` are
terminal; a `failed` step is retried by a later closeout, which is what
separates "there was nothing to do" from "it broke".

Migration 0050 retired the `Coverage` and `Blockers` steps. It deletes their
rows, and it deletes `TrustReport` rows that were blocked by either step or
that belong to a run with a completed `Coverage` step, so the next closeout
recomputes the trust verdict from the current six steps.

### `retired_engine_records`

Immutable, evidence-only storage for complete rows archived when a fuzzing
engine is retired. Archived records retain their original identity and payload
but cannot be replayed, promoted, scheduled, or dispatched. There is no
repository API for replaying or promoting this evidence.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `record_kind` | `TEXT NOT NULL` | run/harness/harness_approval/crash/schedule_execution/schedule_occurrence |
| `record_id` | `TEXT NOT NULL` | original active-table primary key |
| `retired_engine` | `TEXT NOT NULL` | constrained to the canonical identifier exposed by `hf_core::retired_engine::RETIRED_ENGINE_ID` |
| `payload_json` | `TEXT NOT NULL` | valid JSON preserving every original source column |
| `migration_version` | `INTEGER NOT NULL` | archive schema provenance; constrained to `24` |
| `archived_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` | archival timestamp |

Primary key: `(record_kind, record_id)`. Index:
`idx_retired_engine_records_archived_at(archived_at DESC, record_kind,
record_id)`. The `retired_engine_records_no_update` and
`retired_engine_records_no_delete` triggers reject mutation or deletion. A
forward trigger in migration 0025 also rejects an INSERT when the composite key
already exists, so `REPLACE` and UPSERT cannot bypass the archive-only
provenance boundary.

### `schedule_retirement_operations`

Immutable completion proofs for the service-owned file-schedule retirement
protocol. The proof is inserted in the same SQLite transaction that archives
linked schedule executions and occurrences and deletes their active rows. A
retry must match all three bound values; completed-state verification also
requires that no new active history exists for the bound schedule IDs.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `operation_id` | `TEXT NOT NULL PRIMARY KEY` | checked canonical lowercase RFC 4122 version-4 UUID, also bound by the file receipt and completion certificate |
| `plan_digest` | `TEXT NOT NULL` | checked lowercase SHA-256 of the operation ID and exact retirement plan |
| `schedule_ids_json` | `TEXT NOT NULL` | TEXT-only, non-empty compact JSON array containing 1–4096 sorted unique linked schedule IDs; each ID is TEXT, 1–512 bytes, and contains no NUL; the exact canonical encoding is at most 2,097,152 bytes including JSON syntax, UTF-8, and escaping |
| `completed_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` | transactional history-phase completion time |

`schedule_retirement_schedule_ids` normalizes that manifest into immutable,
bounded schedule-ID tombstones. `BEFORE INSERT` conflict triggers prevent
`REPLACE` and UPSERT from replacing an operation proof or a tombstone through
either its schedule-ID key or operation/ordinal key. Every tombstone must equal
the parent JSON value at its exact ordinal; extra or mismatched ordinals fail.
UPDATE and DELETE triggers protect both tables. Insert/update triggers on
`schedule_executions` and `schedule_occurrences` reject non-TEXT schedule IDs
and future rows linked to a proven-retired schedule ID. The archival transaction
also rejects any pre-existing non-TEXT history ID before completion. The
evidence rows, active-row deletion, operation proof, and tombstones commit in
one transaction; an exact retry revalidates the full proof and absence of linked
active rows in its own transaction.

The service reloads this validated proof authority in every receipt phase when
persistence is available. A non-empty database-backed receipt must match the
exact operation ID, plan digest, and normalized schedule-ID set. An empty
database-backed receipt requires this table to be empty. Explicit no-database
receipts reject a later store attachment, and configured-but-unavailable
persistence is never interpreted as an empty proof set. Only a successful
reconciliation supplies permanent IDs to registration, persistence, and
dispatch guards. Service preflight and Store operations use one validated
manifest value that owns both the sorted unique IDs and their exact bounded
canonical JSON, preventing either layer from accepting an identity set that
the other cannot persist.

### `schedule_retirement_schedule_ids`

Normalized immutable tombstones bound to a file-schedule retirement operation.
The table is evidence-only and has no API that promotes a retired schedule.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `schedule_id` | `TEXT NOT NULL PRIMARY KEY` | TEXT-only bounded original schedule identifier without NUL; globally and permanently retires the schedule identity |
| `operation_id` | `TEXT NOT NULL` | references `schedule_retirement_operations(operation_id)` |
| `ordinal` | `INTEGER NOT NULL` | checked zero-based position in the operation's sorted unique ID manifest; unique with `operation_id` |

## 3. Conversation and session tables

Legacy and unused: migration `0002` created `sessions` and `messages`, and no
code reads or writes them. Conversation transcripts live in `hf-session` files.
The tables stay so existing databases keep their rows and checksums; no
migration drops them.

### `sessions`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `parent_id` | `TEXT` |
| `title` | `TEXT` |
| `created_at` | `TEXT NOT NULL` |

### `messages`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `session_id` | `TEXT NOT NULL` |
| `seq` | `INTEGER NOT NULL` |
| `role` | `TEXT NOT NULL` |
| `content` | `TEXT NOT NULL` |
| `created_at` | `TEXT NOT NULL` |

Index: `idx_messages_session(session_id, seq)`.

### `session_metadata`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `parent_id` | `TEXT REFERENCES session_metadata(id)` |
| `root_id` | `TEXT NOT NULL REFERENCES session_metadata(id)` |
| `depth` | `INTEGER NOT NULL DEFAULT 0` |
| `path` | `TEXT NOT NULL` |
| `session_type` | `TEXT NOT NULL` | checked: main/child/branch/ephemeral/sub_agent/canonical |
| `state` | `TEXT NOT NULL DEFAULT 'active'` | checked: active/paused/archived/merged/tombstone |
| `agent_id` | `TEXT` |
| `title` | `TEXT` |
| `manual_title` | `TEXT` |
| `token_count` | `INTEGER NOT NULL DEFAULT 0` |
| `message_count` | `INTEGER NOT NULL DEFAULT 0` |
| `transcript_path` | `TEXT NOT NULL` |
| `channel` | `TEXT` |
| `label` | `TEXT` |
| `last_compaction` | `TEXT` |
| `compaction_count` | `INTEGER NOT NULL DEFAULT 0` |
| `context_reset_index` | `INTEGER` |
| `custom_system_prompt` | `TEXT` |
| `created_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` |
| `updated_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` |

Indexes: `idx_session_parent(parent_id)`, `idx_session_root(root_id)`,
`idx_session_state(state)`.

### `chat_checkpoints`

| column | SQLite declaration |
| --- | --- |
| `checkpoint_id` | `TEXT PRIMARY KEY` |
| `session_id` | `TEXT NOT NULL` |
| `turn_number` | `INTEGER NOT NULL` |
| `message_count_before` | `INTEGER NOT NULL` |
| `journal_scope_id` | `TEXT NOT NULL` | retained checkpoint field; not a SQL reference |
| `invalidated` | `INTEGER NOT NULL DEFAULT 0` |
| `created_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` |

Constraints/indexes: unique `(session_id, turn_number)` and
`idx_chat_cp_session(session_id, turn_number DESC)`.

JSONL transcript counts and checkpoint positions refer to successfully parsed
`Message` records, not non-empty file lines. Context and display counts use the
same recovery rules as transcript reads: torn or malformed records are skipped
with a warning. Reading the last N messages retains N valid messages when
available; malformed records do not consume a position in that tail.

### `chat_turn_languages`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | server-generated attempt identifier |
| `turn_id` | `TEXT NOT NULL` | caller's operation UUID |
| `session_id` | `TEXT REFERENCES session_metadata(id) ON DELETE CASCADE` | nullable for stateless attempts |
| `instruction` | `TEXT NOT NULL` | checked: 1–2,048 UTF-8 bytes |
| `created_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` | UTC insertion timestamp |

Migration `0052_chat_turn_languages.sql` retains one language instruction per
chat attempt before provider dispatch, including failed or cancelled attempts.
`id` is a server-generated UUID primary key; `turn_id` is the caller's operation
UUID; nullable `session_id` references `session_metadata(id)` with deletion
cascade. `instruction` stores the exact system-role addition (1–2,048 UTF-8
bytes); `created_at` defaults to the UTC insertion timestamp.
`idx_chat_turn_languages_session` indexes `session_id`. Successful transcript
messages also retain the locale and instruction in their metadata so branches
and rollback preserve the successful turn's evidence.

## 4. Diagnostics tables

Every model call writes one `diag_traces` row and one `diag_observations` row.
They are read back only for the cost summary of the session that wrote them.
At start-up the service deletes traces that started more than 90 days ago
(`hf_service::diagnostics::TRACE_RETENTION_DAYS`); their observations go with
them through the foreign key.

### `diag_traces`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `session_id` | `TEXT NOT NULL` |
| `name` | `TEXT NOT NULL` |
| `status` | `TEXT NOT NULL DEFAULT 'active'` |
| `user_input` | `TEXT` |
| `metadata` | `TEXT NOT NULL DEFAULT 'null'` |
| `tags` | `TEXT NOT NULL DEFAULT '[]'` |
| `replay_context` | `TEXT` |
| `started_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` |
| `completed_at` | `TEXT` |
| `total_input_tokens` | `INTEGER NOT NULL DEFAULT 0` |
| `total_output_tokens` | `INTEGER NOT NULL DEFAULT 0` |
| `total_cost_usd` | `REAL NOT NULL DEFAULT 0.0` |
| `llm_duration_ms` | `INTEGER NOT NULL DEFAULT 0` |
| `tool_duration_ms` | `INTEGER NOT NULL DEFAULT 0` |

Index: `idx_diag_traces_session(session_id, started_at DESC)`.

### `diag_observations`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `trace_id` | `TEXT NOT NULL REFERENCES diag_traces(id) ON DELETE CASCADE` |
| `parent_id` | `TEXT` |
| `session_id` | `TEXT` |
| `obs_type` | `TEXT NOT NULL` |
| `name` | `TEXT NOT NULL` |
| `status` | `TEXT NOT NULL DEFAULT 'running'` |
| `model` | `TEXT` |
| `input_tokens` | `INTEGER NOT NULL DEFAULT 0` |
| `output_tokens` | `INTEGER NOT NULL DEFAULT 0` |
| `cost_usd` | `REAL NOT NULL DEFAULT 0.0` |
| `input` | `TEXT NOT NULL DEFAULT 'null'` |
| `output` | `TEXT NOT NULL DEFAULT 'null'` |
| `metadata` | `TEXT NOT NULL DEFAULT 'null'` |
| `sequence` | `INTEGER NOT NULL DEFAULT 0` |
| `depth` | `INTEGER NOT NULL DEFAULT 0` |
| `path` | `TEXT NOT NULL DEFAULT '[]'` |
| `error_message` | `TEXT` |
| `started_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` |
| `completed_at` | `TEXT` |

Index: `idx_diag_obs_trace(trace_id, sequence ASC)`.

### `diag_scores`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `trace_id` | `TEXT NOT NULL REFERENCES diag_traces(id) ON DELETE CASCADE` |
| `observation_id` | `TEXT REFERENCES diag_observations(id) ON DELETE CASCADE` |
| `name` | `TEXT NOT NULL` |
| `value` | `REAL NOT NULL DEFAULT 0.0` |
| `data_type` | `TEXT NOT NULL DEFAULT 'numeric'` |
| `string_value` | `TEXT` |
| `comment` | `TEXT` |
| `source` | `TEXT NOT NULL DEFAULT 'system'` |
| `created_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` |

Indexes: `idx_diag_scores_trace(trace_id)`,
`idx_diag_scores_obs(observation_id)`.

## 5. Scheduler and policy tables

### `schedule_executions`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `schedule_id` | `TEXT NOT NULL` |
| `triggered_at` | `TEXT NOT NULL` |
| `status` | `TEXT NOT NULL DEFAULT 'pending'` |
| `data_json` | `TEXT NOT NULL` | serialized schedule execution |

Indexes: `idx_sched_exec_time(triggered_at DESC)`,
`idx_sched_exec_schedule(schedule_id)`. Retention pruning is schedule-scoped
and orders rows by `triggered_at DESC, id DESC` for deterministic ties. It
never removes pending/running records or records whose serialized `started_at`
is still inside the rolling one-hour admission window. Hourly counts likewise
read the serialized `started_at`; trigger time is not a substitute for a real
execution start.

### `schedule_occurrences`

Migration `0023_schedule_occurrences.sql` creates permanent
`schedule_occurrences` receipts. Each receipt is unique per `schedule_id` and
`execution_id`; the execution reference is intentionally soft so terminal
history can be cleared while durable occurrence evidence remains.

Migration 0023 creates permanent schedule_occurrences receipts, one receipt per
schedule_id and execution_id, non-terminal lease requirements, terminal lease
clearing, a 4,096-byte recovery_detail check, soft execution references, atomic
paired transitions, and retention protection.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | occurrence identifier |
| `schedule_id` | `TEXT NOT NULL UNIQUE` | one receipt per one-time schedule |
| `execution_id` | `TEXT NOT NULL UNIQUE` | soft reference to `schedule_executions` |
| `triggered_at` | `TEXT NOT NULL` | durable trigger timestamp |
| `state` | `TEXT NOT NULL CHECK (state IN ('reserved', 'running', 'completed', 'failed', 'cancelled'))` | durable occurrence state |
| `owner_id` | `TEXT NOT NULL` | scheduler-instance owner |
| `lease_expires_at` | `TEXT` | required for non-terminal states and cleared for terminal states |
| `recovery_detail` | `TEXT CHECK (recovery_detail IS NULL OR length(CAST(recovery_detail AS BLOB)) <= 4096)` | bounded UTF-8 recovery detail |
| `created_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` | receipt creation time |
| `updated_at` | `TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))` | receipt update time |

The table requires this lease-shape check:

```sql
CHECK (
    (
        state IN ('reserved', 'running')
        AND lease_expires_at IS NOT NULL
    )
    OR (
        state IN ('completed', 'failed', 'cancelled')
        AND lease_expires_at IS NULL
    )
)
```

Index: `idx_schedule_occurrences_state(state, lease_expires_at, updated_at)`.
Receipt and execution state transitions are paired atomic transactions.
Retention and explicit history clearing protect every execution referenced by a
non-terminal receipt; receipts are retained permanently. When terminal history
still exists, an idempotent transition replay must match both the receipt and
serialized execution. After that history is explicitly cleared, replay is
idempotent only from an exact match of the permanent occurrence, schedule,
execution, owner, destination-state, lease, and recovery-detail fields. Such a
receipt-only replay never recreates the cleared execution row.

### `project_settings`

| column | SQLite declaration |
| --- | --- |
| `project_root` | `TEXT PRIMARY KEY` |
| `auto_revert_enabled` | `INTEGER NOT NULL` |
| `auto_revert_threshold_pct` | `REAL NOT NULL` |
| `auto_revert_notify_only` | `INTEGER NOT NULL` |

### `auto_revert_events`

| column | SQLite declaration |
| --- | --- |
| `id` | `TEXT PRIMARY KEY` |
| `ts` | `TEXT NOT NULL` |
| `project_root` | `TEXT NOT NULL` |
| `target` | `TEXT NOT NULL` |
| `run_id` | `TEXT NOT NULL` |
| `from_rev` | `TEXT NOT NULL` |
| `to_rev` | `TEXT NOT NULL` |
| `previous_edges` | `INTEGER NOT NULL` |
| `regressed_edges` | `INTEGER NOT NULL` |
| `drop_pct` | `REAL NOT NULL` |
| `reverted` | `INTEGER NOT NULL` |

Indexes: `idx_auto_revert_events_ts(ts DESC)`,
`idx_auto_revert_events_project(project_root)`.

### `filed_issues`

Durable dedup ledger for issue-tracker filings. The filing path claims its
dedup key (crash UUID, or the comparison signature) with an atomic insert
before creating the remote issue, records the created issue, and every retry
returns the recorded issue instead of creating again. `attempt_id` is the
ownership token: a claim can be completed or released only by the attempt that
holds it, so a delayed claimant cannot clobber or free a row a newer claimant
now owns. `issue_json` is NULL only while a claim is held and its remote
create is in flight. A create the tracker did not perform (the connection was
never made, or the tracker answered with a 4xx status) releases the claim so
the filing can be retried at once. A create whose outcome is unknown (the
request was sent and the answer was lost, was a server error, or could not be
read) keeps the claim: the issue may exist, so a retry waits for the claim to
go stale and reconciles. The comment in `0044_filed_issues.sql` says only "a
failed create releases the claim"; migrations are checksummed, so it is left
as written. Recovery of a stale claim (the holder died before completion) is
reconciliation-gated: a later claimant searches the remote tracker and only
reclaims-and-creates after an empty search, adopting a found issue instead.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `dedup_key` | `TEXT PRIMARY KEY` | filing identity: crash UUID or `comparison:{signature}` |
| `attempt_id` | `TEXT NOT NULL` | ownership token fencing completion and release to the holding attempt |
| `issue_json` | `TEXT` | recorded created issue (valid JSON, bounded); NULL while in flight |
| `created_at` | `TEXT NOT NULL` | RFC 3339 |

### `guardrail_decisions`

Durable audit trail of guardrail authorization decisions. Every authorizing
service entry point appends one row per authorization: the policy outcome, and
the human approval outcome where the gate was consulted. Recording is
best-effort (a storage failure is logged and never changes the authorization
outcome), and the service prunes the table to a bounded newest window on write.
It is deliberately not cleared by `clear_knowledge`/`delete_project`: an
authorization audit trail must survive project data cleanup.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | UUID |
| `decided_at` | `TEXT NOT NULL` | RFC 3339 |
| `action` | `TEXT NOT NULL` | action kind: discover/draft_harness/compile_harness/run_harness/run_fuzzer/automotive_offline/automotive_virtual_can/automotive_physical_bench/triage/corpus_op/chat |
| `risk_tier` | `TEXT NOT NULL` | low/medium/high/critical |
| `decision` | `TEXT NOT NULL` | allowed/denied/approved/denied_by_operator |
| `origin` | `TEXT NOT NULL` | service entry point that authorized |
| `project` | `TEXT` | nullable project root |
| `detail` | `TEXT` | nullable policy reason (bounded length) |

Index: `idx_guardrail_decisions_ts(decided_at DESC)`.

### `run_telemetry`

One latest, monotonic Campaign Health snapshot per retained run. It stores a
strict bounded sample array, cumulative finite throughput count and sum,
current/mean/peak throughput, latest edges and metric time, managed invocation
counts, and nullable workspace capacity. Older delayed observations cannot
replace a newer row.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `run_id` | `TEXT PRIMARY KEY REFERENCES runs(id) ON DELETE CASCADE` | campaign UUID |
| `observed_at` | `TEXT NOT NULL` | RFC 3339 snapshot time |
| `last_progress_at` | `TEXT` | nullable latest structured metric time |
| `samples_json` | `TEXT NOT NULL` | strict bounded sample array |
| `current_execs` | `REAL` | nullable latest executions per second |
| `mean_execs` | `REAL` | nullable whole-run sample mean |
| `peak_execs` | `REAL` | nullable peak executions per second |
| `edges` | `INTEGER` | nullable latest edge count |
| `throughput_sample_count` | `INTEGER NOT NULL` | whole-run valid sample count |
| `throughput_sample_sum` | `REAL NOT NULL` | finite sum paired with count |
| `managed_invocations_expected` | `INTEGER NOT NULL` | explicitly admitted invocations |
| `managed_invocations_alive` | `INTEGER NOT NULL` | admitted invocations still awaited |
| `free_disk_bytes` | `INTEGER` | nullable available workspace bytes |

### `campaign_health_events`

Immutable version 2 Campaign Health events. Each row carries a UUID, run UUID,
condition, severity, bounded detail, strict evidence JSON, and observation
time. `UNIQUE(run_id, condition, dedup_key)` atomically suppresses only the
same condition state for the same run. Retention preserves durable `Pending`
and `Running` campaigns plus supplied teardown run IDs. Retained hydration uses
newest-first `(observed_at, id)` keyset pagination; the cursor row must belong
to the requested run, and summary classification queries all distinct retained
conditions rather than truncating to a display page.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | lowercase UUID |
| `schema_version` | `INTEGER NOT NULL` | exactly 2 |
| `run_id` | `TEXT NOT NULL REFERENCES runs(id) ON DELETE CASCADE` | campaign UUID |
| `dedup_key` | `TEXT NOT NULL` | bounded condition-state identity |
| `condition` | `TEXT NOT NULL` | owned health condition |
| `severity` | `TEXT NOT NULL` | warning or error |
| `detail` | `TEXT NOT NULL` | bounded operator explanation |
| `evidence_json` | `TEXT NOT NULL` | strict version 2 evidence object |
| `observed_at` | `TEXT NOT NULL` | RFC 3339 assessment time |

## 5.1 Build profile and input tables (delivered Phase 6)

Migration `0031_build_profiles.sql` adds the following three tables after
Phase 5 migration `0030_campaign_health.sql`, without changing Phase 5 declarations.
[Build Doctor](../design/build-doctor-design.md) owns profile normalization,
diagnosis policy, limits, and plan execution; [Harness Generation
Design](../design/harness-generation-design.md) owns captured input checks.

These typed storage records are always compiled, including when the service's
`build-doctor` feature is disabled. Storage methods are
`set_project_build_profile`, `project_build_profile`,
`clear_project_build_profile`, `append_build_diagnosis`,
`build_diagnosis_history`, `harness_build_inputs`,
`upsert_harness_with_build_inputs`, and
`promote_harness_with_approval_and_build_identity`. Profile normalization,
readiness, and digest composition belong to `hf-service`; durable decoding in
`hf-storage` rejects malformed JSON, unknown enums, invalid UUIDs/timestamps,
noncanonical paths, and invalid digests rather than returning optional absence.
SHA-256 columns contain 64 lowercase hexadecimal characters; image IDs are
validated immutable `sha256:<64 lowercase hexadecimal characters>` references.
The Store writes top-level timestamps as UTC RFC 3339 with nine fractional
second digits and UUIDs as lowercase hyphenated text. Durable reads require
these canonical ordering keys so textual history ordering matches time/UUID
ordering. Profile snapshots inside diagnosis JSON use typed UTC timestamps.
Project-root validation accepts canonical Unix, Windows drive, UNC, and
verbatim-root syntax without filesystem access; saved relative paths use the
portable slash-separated syntax specified below.

### `project_build_profiles`

One current row per canonical project. Saving identical normalized fields is
idempotent; a changed save deliberately replaces configuration, preserves
`created_at`, and updates `updated_at`. Historical diagnosis and harness input
rows reference a digest value, not this mutable row through a foreign key.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `project_root` | `TEXT PRIMARY KEY` | canonical project root; configuration identity |
| `component_root` | `TEXT NOT NULL` | normalized UTF-8 project-relative component directory; `.` is the root |
| `build_system` | `TEXT NOT NULL CHECK (build_system IN ('cmake', 'make', 'meson', 'autotools', 'bazel'))` | supported saved system |
| `compile_database_path` | `TEXT NOT NULL` | normalized project-relative path ending in `compile_commands.json` |
| `cmake_definitions_json` | `TEXT NOT NULL` | canonical sorted definition map; valid JSON, at most 65,536 UTF-8 bytes |
| `dependencies_json` | `TEXT NOT NULL` | canonical sorted unique typed dependency array; valid JSON, at most 65,536 UTF-8 bytes |
| `sandbox_image_tag` | `TEXT NOT NULL` | configured image tag captured at save |
| `sandbox_image_id` | `TEXT NOT NULL` | resolved immutable image reference captured at save |
| `marker_path` | `TEXT NOT NULL` | selected marker's normalized project-relative path |
| `marker_sha256` | `TEXT NOT NULL` | digest of selected marker bytes |
| `profile_sha256` | `TEXT NOT NULL` | versioned canonical digest of all saved assumptions; excludes timestamps |
| `created_at` | `TEXT NOT NULL` | RFC 3339 first-save time |
| `updated_at` | `TEXT NOT NULL` | RFC 3339 latest-save time |

The JSON size limits also apply at save validation, and the service rejects
profile/plan metadata that cannot fit the retained diagnosis envelope. SQL checks use
`json_valid(...)` and `length(CAST(... AS BLOB)) <= 65536`. Typed reads validate
exact map/array content, path syntax, build system, option/dependency identifiers,
and digest formats. The service additionally validates current deployment
allowlists and filesystem/image assumptions at the earliest relevant operation.
It must not accept a configured-but-unreadable row as `Unconfigured`.

### `build_diagnosis_runs`

Retained terminal diagnosis/build evidence. A record captures its profile digest
before work starts and retains it even after profile save/clear. Diagnosis and
project-build outcomes share strict versioned JSON containing the operation
kind, profile snapshot when present, detected systems, state/reasons, dependencies,
reviewed argv/component/image, and bounded terminal output. A completed diagnosis
can report `NeedsBuild`, `Invalid`, or `Stale` without being an operation error.
Runtime failures and terminal build failures remain explicit failed evidence.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | retained operation UUID |
| `project_root` | `TEXT NOT NULL` | canonical project root for history and cleanup |
| `profile_sha256` | `TEXT` | nullable captured profile digest; null for unconfigured diagnosis |
| `status` | `TEXT NOT NULL CHECK (status IN ('succeeded', 'failed', 'cancelled'))` | terminal operation outcome; state and kind are in typed JSON |
| `diagnosis_json` | `TEXT NOT NULL` | strict versioned JSON, at most 65,536 UTF-8 bytes |
| `created_at` | `TEXT NOT NULL` | RFC 3339 retained terminal time |

Index: `idx_build_diagnosis_runs_project(project_root, created_at DESC, id
DESC)`. SQL checks require valid JSON and
`length(CAST(diagnosis_json AS BLOB)) <= 65536`. The service bounds individual
outputs before serialization and includes explicit truncation evidence; valid
JSON itself is never cut. Rows are immutable once appended. SQL triggers reject updates and duplicate-ID
insert/replace attempts; the Store handles exact retries before insertion. History validates
`limit` in 1–100 and returns newest first by `(created_at, id)`, without silently
clamping invalid limits. Do not delete old-profile records merely because the
current profile changed or disappeared. Read-only readiness uses only successful
diagnosis evidence whose captured profile/image match and whose dependencies
were satisfied; absence is named unavailable evidence, not a live image probe.

### `harness_build_inputs`

Immutable evidence for the exact inputs captured before a successful compile.
There is one row per harness UUID; source/binary and human approval remain in
the existing harness evidence tables and core types.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `harness_id` | `TEXT PRIMARY KEY REFERENCES harnesses(id) ON DELETE CASCADE` | exact compiled harness revision UUID |
| `project_root` | `TEXT NOT NULL` | canonical project root for lookup and cleanup |
| `profile_sha256` | `TEXT` | nullable profile digest captured before the attempt |
| `compile_database_sha256` | `TEXT` | nullable SHA-256 of exact bounded database bytes read for the attempt; null when no database applies |
| `compile_flags_sha256` | `TEXT NOT NULL` | SHA-256 of canonical ordered staged flags actually emitted |
| `sandbox_image_id` | `TEXT NOT NULL` | immutable image reference actually dispatched |
| `build_input_sha256` | `TEXT NOT NULL` | versioned canonical digest of optional profile/database digests, flags digest, and image ID |
| `created_at` | `TEXT NOT NULL` | RFC 3339 capture time |

Index: `idx_harness_build_inputs_project(project_root)`. The table check
`CHECK (profile_sha256 IS NULL OR compile_database_sha256 IS NOT NULL)`
requires actual database evidence for configured compilation; typed reads
validate the same persisted relationship. A row cannot be replaced with different evidence for its UUID. The Store accepts an identical
retry only after comparing all immutable fields; updates and conflicting
REPLACE/UPSERT attempts must not replace existing evidence. SQL triggers reject updates and duplicate-ID insert/replace attempts. Deletion
remains possible through explicit cleanup and the harness foreign-key cascade.

The new-harness-plus-input operation reserves the SQLite writer before reads
(for example, `BEGIN IMMEDIATE`), checks exact existing revision/identity,
inserts both rows, and commits once. Failure rolls back both. It must validate
that the input UUID/project correspond to the inserted harness and its target.
The shared transaction helper also preserves existing `upsert_harness` and
`promote_harness_with_approval` exact-revision and approval checks while avoiding
a deferred read-then-write transaction upgrade. Qualification status updates
do not rewrite immutable inputs. Direct standalone input insertion cannot
substitute for atomic creation in production compile paths.

`hf-service` publishes `harness.source` and `harness.active` only after that
commit. A failed compilation stores no input row. Changes to a profile while
compilation awaits never relabel the successful binary: commit its captured old
inputs, then reject them at the next guarded action if they no longer match.
Promotion reserves the writer before reads and verifies the expected current
profile/input digest in the same transaction as the existing exact promotion
and approval write, ordering concurrent profile saves against promotion. No
extra fields are added solely for profiles to core Harness/approval types or
Work Order v2 packets.

Configured harnesses without matching input evidence cannot review, smoke,
promote, or run until rebuilt and requalified. Unconfigured historical harnesses
without rows keep existing exact source/binary approval behavior. These rules
remain enforced with optional Build Doctor surfaces disabled.

Cleanup classification: profiles are configuration, diagnosis runs are learned
operation evidence, and harness inputs belong to harness revisions.
`clear_knowledge` preserves `project_build_profiles` just as it preserves
`project_settings`, deletes all `build_diagnosis_runs`, and removes
`harness_build_inputs` before or with harness deletion. `Store::delete_project`
explicitly removes all three row families for the canonical project in its
existing transaction, including profiles/history when no targets remain. Target
cleanup removes harness children before targets; SQL/read failures propagate.
Tests must exercise atomic rollback, immutable retries, malformed durable reads,
bounded deterministic history, and both cleanup operations.

## 6. Migration inventory

| migration | schema effect |
| --- | --- |
| `0001_init.sql` | creates runs, targets, harnesses, crashes, corpus entries |
| `0002_sessions.sql` | creates sessions and messages |
| `0003_diagnostics.sql` | creates diagnostic traces, observations, and scores |
| `0004_schedule_executions.sql` | creates schedule execution history |
| `0005_session_metadata.sql` | creates session tree metadata |
| `0006_chat_checkpoints.sql` | creates durable chat checkpoints |
| `0007_run_stats.sql` | adds run edge/throughput/crash totals |
| `0008_run_samples.sql` | adds run sample history |
| `0009_run_harness_rev.sql` | adds approved harness digest |
| `0010_run_harness_source.sql` | adds the run's harness source |
| `0011_project_settings.sql` | creates per-project auto-revert settings |
| `0012_auto_revert_events.sql` | creates the auto-revert audit trail |
| `0013_run_evidence.sql` | adds binary, evidence, run-kind, and context fields |
| `0014_automotive_operations.sql` | creates durable automotive operation evidence |
| `0015_automotive_state_corpus.sql` | creates protocol-state corpus promotion evidence |
| `0016_targets_unique.sql` | collapses duplicate targets and adds `UNIQUE(project_root, symbol)` |
| `0017_automotive_consumed_approvals.sql` | creates the single-use physical-bench approval ledger |
| `0018_guardrail_decisions.sql` | creates the guardrail authorization audit trail |
| `0019_targets_file_scoped_identity.sql` | adds and backfills `targets.file`; replaces the unique index with `UNIQUE(project_root, symbol, file)` |
| `0020_harness_approvals.sql` | creates atomic, digest-bound human harness-promotion provenance |
| `0021_run_provenance_components.sql` | adds independently verifiable source, corpus, and sandbox-reference digests to runs |
| `0022_semgrep_enrichment.sql` | creates Semgrep operation history, normalized findings, and atomic target-score overlays |
| `0023_schedule_occurrences.sql` | creates permanent schedule occurrence receipts with paired execution transitions and retention protection |
| `0024_retired_engine_records.sql` | archives complete retired-engine records as immutable, non-executable evidence before typed deserialization |
| `0025_schedule_retirement_operations.sql` | adds canonical lowercase RFC 4122 v4, shape-checked immutable operation proofs and exact normalized permanent-ID tombstones committed with linked schedule-history retirement; hardens retired archive and history insert/update immutability |
| `0026_patch_to_proof.sql` | creates durable remediation attempts with immutable review scope, compare-and-set lifecycle states, and terminal sandbox evidence |
| `0027_run_closeout.sql` | records per-run closeout step outcomes so an interrupted chain resumes rather than repeating terminal work |
| `0028_harness_ai_reviews.sql` | creates source-digest-bound independent pre-execution harness review evidence |
| `0029_harness_work_orders.sql` | creates immutable work-order packets, submissions, and qualification attempts with bounded durable evidence |
| `0030_campaign_health.sql` | creates monotonic run telemetry and immutable version 2 campaign-health event evidence with run-scoped deduplication |
| `0031_build_profiles.sql` | creates optional project build profiles, strict retained diagnosis evidence, and immutable harness build inputs |
| `0032_harness_build_contexts.sql` | retains immutable configured BuildContext provider inputs |
| `0033_coverage_experiments.sql` | immutable coverage-experiment proposal/evidence, prepared-to-terminal CAS, RESTRICT baseline/result run references (retired by 0051) |
| `0034_run_function_coverage.sql` | retains per-function coverage evidence for a run |
| `0035_ai_target_ranking.sql` | creates progressive discovery operations and durable AI prompt batches |
| `0036_ai_rank_resolved_model.sql` | records the resolved provider model for each AI batch |
| `0037_build_profile_systems.sql` | widens saved build profiles to Meson and Autotools by rebuilding the profile table's system check |
| `0038_run_edge_sets.sql` | retains one immutable, bounded per-run covered edge set (64 KiB AFL map bitmap) for exact run-to-run edge diffs |
| `0039_clang_analysis.sql` | retains Clang operation lifecycle, immutable semantic results, and exact provider context |
| `0040_harness_clang_context_v2.sql` | widens the harness context renderer version check to accept compact advanced rendering (version 2) |
| `0041_model_budgets.sql` | retains durable model-budget scopes and per-attempt reservations with terminal outcomes |
| `0042_guided_coverage_experiments.sql` | retains guided coverage-experiment definitions, reviewed inputs, and execution links (retired by 0051) |
| `0043_harness_behavior.sql` | retains AFL++ behavioral qualification evidence (fresh-input and persistent-sequence maps) |
| `0044_filed_issues.sql` | creates the issue-filing dedup ledger (`filed_issues`) |
| `0045_harness_target_sources.sql` | retains the exact target-definition section rendered into each harness draft prompt |
| `0046_crash_report_drafts.sql` | retains each bug-report drafting prompt before dispatch and its response once |
| `0047_dictionary_llm_drafts.sql` | retains each dictionary-augmentation prompt before dispatch and its response once |
| `0048_crash_verify_drafts.sql` | retains each crash-verification prompt before dispatch and its response once |
| `0049_seed_llm_drafts.sql` | retains each seed-drafting prompt before dispatch and its response once |
| `0050_retire_closeout_coverage_steps.sql` | deletes `run_closeout_steps` rows for the retired `Coverage` and `Blockers` steps, and `TrustReport` rows that depended on them |
| `0051_drop_coverage_experiments.sql` | drops `coverage_experiment_executions` and `coverage_experiments`, deleting retained experiment records |
| `0052_chat_turn_languages.sql` | retains per-attempt response-language instructions before provider dispatch |
| `0053_run_execution_totals.sql` | adds `runs.execs_total` and moves syzkaller's cumulative executed count there from `execs` |
| `0054_build_profile_bazel.sql` | widens saved build profiles to Bazel by rebuilding the profile table's system check |
| `0055_finding_harness_repairs.sql` | retains each finding-driven harness repair prompt before dispatch and its response and outcome once |
| `0056_binary_llm_drafts.sql` | retains each binary-only-fuzzing model prompt before dispatch and its response once |

## 7. Read failure contract

An unconfigured optional store may produce an explicitly documented empty or
unavailable view. Once a store is configured, a SQL, pool, or deserialization
failure is never converted into a successful empty collection.

Diagnostics reads reject malformed JSON payloads, unknown status/type/source
values, and invalid optional UUID links. An absent optional field remains absent;
a present corrupt field never becomes a default or a shortened observation path.
Stored counters must fit their Rust representation, numeric evidence must be
finite, and boolean scores must be encoded as zero or one. Writes reject counters
that exceed SQLite's signed integer range instead of silently clamping them.

Service APIs with a fallible presentation boundary return
`ClassifiedError::Storage`. Composite views abort instead of combining defaults
with partial database state. CLI, REST, and Tauri adapters translate that error
without re-reading storage or inventing substitute data. Best-effort internal
maintenance may continue only when it emits a structured error and its result
cannot be mistaken for an authoritative persisted-data view.

## 8. Write failure contract

Once a store is configured, a required evidence write is part of the service
operation's success condition. Target inventories, harness revisions,
qualification state, runs, crashes, corpus state, and operator-visible audit
records must propagate `ClassifiedError::Storage` when the write fails.

Filesystem state that refers to a database identifier is committed after the
database record, or restored to its prior value if a later step fails. A service
method must not return an authoritative model that the configured store rejected.
Optional stores may remain absent, but a present broken store is never treated as
if persistence were disabled.


### `harness_build_contexts`

Migration 0032 retains configured provider-visible compile context before dispatch.

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | immutable context UUID |
| `project_root` | `TEXT NOT NULL` | canonical project root for lookup and cleanup |
| `profile_sha256` | `TEXT NOT NULL` | profile identity at provider admission |
| `compile_database_sha256` | `TEXT NOT NULL` | digest of exact selected database bytes |
| `context_json` | `TEXT NOT NULL` | bounded versioned exact rendered context |
| `created_at` | `TEXT NOT NULL` | canonical UTC nanosecond capture time |

Index: `idx_harness_build_contexts_project(project_root, created_at DESC, id DESC)`.
`context_json` is a strict version-1 envelope with `schema_version` and `context`;
context carries include_dirs, defines, explicit nullable std_flag, extra_flags,
entry_count and dropped tokens exactly as rendered. Its UTF-8 serialization is
bounded to 65,536 bytes. Identity/time/digest validation follows 0031. Exact retries
are accepted; differing retries, UPDATE and duplicate INSERT/REPLACE are refused.
Project deletion and clear_knowledge delete these records explicitly. They have no
harness foreign key because drafting precedes compilation and may fail.

## Clang Analysis Evidence

Migration `0039_clang_analysis.sql` adds unconditional storage for the optional
compiler analysis feature:

- `clang_analysis_operations`: service-owned operation UUID, canonical project,
  language, exact resolved admission JSON, lifecycle state, timestamps, and a
  failure category. State transitions use compare-and-swap.
- `clang_analysis_results`: one immutable normalized index per successful
  operation, exact versioned input fingerprint, its SHA-256, and immutable
  runtime image identity. Result insertion and the successful terminal state
  commit atomically. Identical publication retries are accepted.
- `harness_clang_contexts`: immutable context UUID, owning result, project and
  target, renderer version 1 or 2, exact rendered provider section (at most
  64 KiB), and creation timestamp. Version 1 is the full `ClangTargetContext`
  JSON; version 2 is the compact advanced projection. The record commits before
  provider dispatch. Migration `0040_harness_clang_context_v2.sql` widens the
  renderer version check in place.

Reads strictly decode retained values. Context/result children are deleted
before operation parents during project deletion and knowledge cleanup; that
cleanup remains available without the feature. Historical evidence is retained
when source or configuration becomes stale. See
[Clang Harness Analysis](../design/clang-harness-analysis-design.md).

### `clang_analysis_operations`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | operation UUID |
| `project_root` | `TEXT NOT NULL` | canonical project root |
| `language` | `TEXT NOT NULL` | c or cpp |
| `state` | `TEXT NOT NULL` | staging, analyzing, validating, done, failed, cancelled, interrupted |
| `request_json` | `TEXT NOT NULL` | exact admission JSON, at most 64 MiB |
| `started_at` | `TEXT NOT NULL` | UTC admission time |
| `ended_at` | `TEXT` | present exactly for terminal operations |
| `failure` | `TEXT` | optional failure category |

### `clang_analysis_results`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `operation_id` | `TEXT PRIMARY KEY` | owning successful operation, cascading foreign key |
| `project_root` | `TEXT NOT NULL` | canonical project root |
| `input_sha256` | `TEXT NOT NULL` | 64-character input fingerprint digest |
| `image_id` | `TEXT NOT NULL` | immutable sandbox image identity |
| `inputs_json` | `TEXT NOT NULL` | exact fingerprint JSON, at most 64 MiB |
| `index_json` | `TEXT NOT NULL` | normalized semantic index, at most 64 MiB |

### `harness_clang_contexts`

| column | SQLite declaration | notes |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | context UUID |
| `operation_id` | `TEXT NOT NULL` | owning result, cascading foreign key |
| `project_root` | `TEXT NOT NULL` | canonical project root |
| `target_id` | `TEXT NOT NULL` | associated discovery candidate |
| `renderer_version` | `INTEGER NOT NULL` | version 1 (full JSON) or 2 (compact advanced) |
| `rendered` | `TEXT NOT NULL` | exact provider section, at most 64 KiB |
| `created_at` | `TEXT NOT NULL` | UTC capture time |


## Model spending reservations (migration 0041)

`model_budget_scopes` retains immutable workflow policy JSON and aggregate call,
token, and integer microdollar usage including unresolved reservations. A blocked
flag records observed usage beyond its reservation; `terminal_reason` names the
most recent denial. `model_budget_attempts` binds each reservation UUID to the
scope, provider, model, input/output allowances, cost, observed usage, state and
creation time. Admission and settlement each commit atomically. Admission writes
before reading the balance to serialize SQLite writers. No project evidence
cleanup deletes these workflow accounting records. Restart retains unresolved
charges; only reported completed usage can return unused allowance.

### `model_budget_scopes`

| Column | Type | Meaning |
| --- | --- | --- |
| `scope_id` | `TEXT PRIMARY KEY NOT NULL` | Stable workflow identifier |
| `policy_json` | `TEXT NOT NULL` | Immutable validated limits |
| `calls` | `INTEGER NOT NULL DEFAULT 0` | Admitted attempts, including retries |
| `tokens` | `INTEGER NOT NULL DEFAULT 0` | Settled usage plus unresolved reservations |
| `cost_microusd` | `INTEGER NOT NULL DEFAULT 0` | Charged cost in millionths of USD |
| `terminal_reason` | `TEXT` | Most recent denial or overrun reason |
| `blocked` | `INTEGER NOT NULL DEFAULT 0` | Boolean overrun block |

### `model_budget_attempts`

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY NOT NULL` | Reservation UUID |
| `scope_id` | `TEXT NOT NULL` | Foreign key to the workflow scope |
| `provider` | `TEXT NOT NULL` | Selected provider identifier |
| `model` | `TEXT NOT NULL` | Selected model identifier |
| `reserved_input` | `INTEGER NOT NULL` | Reserved input tokens |
| `reserved_output` | `INTEGER NOT NULL` | Reserved output tokens |
| `reserved_cost_microusd` | `INTEGER NOT NULL` | Reserved integer cost |
| `observed_input` | `INTEGER` | Reported input tokens after completion |
| `observed_output` | `INTEGER` | Reported output tokens after completion |
| `observed_cost_microusd` | `INTEGER` | Cost derived from reported usage |
| `state` | `TEXT NOT NULL` | `reserved`, `settled`, or `overrun` |
| `created_at` | `TEXT NOT NULL` | UTC reservation timestamp |

## Guided coverage experiment executions (0042, retired)

**Retired.** Migration 0051 drops this table together with `coverage_experiments`.
The description below records the table as it existed between migrations 0042
and 0051.

`coverage_experiment_executions` stores `experiment_id` (primary key and
`coverage_experiments` foreign key with cascading deletion), `run_id` (unique,
`runs` foreign key with restricted deletion), and `review_json` (2–16,384 UTF-8
bytes). Run allocation and association are one reserved-writer transaction.
Only a prepared proposal without an existing association can reserve a run.
Updates are forbidden; result attachment must match the associated run. Record
cancellation leaves this association intact. Existing run-reference checks treat
the associated run as a result reference even before comparison. Scoped service
reads reconcile terminal campaigns after restart and expose comparison refusals.

### `coverage_experiment_executions` (retired)

| Column | Type | Meaning |
| --- | --- | --- |
| `experiment_id` | `TEXT PRIMARY KEY` | Proposal foreign key; cascading deletion |
| `run_id` | `TEXT NOT NULL UNIQUE` | Associated run foreign key; restricted deletion |
| `review_json` | `TEXT NOT NULL` | Exact reviewed inputs and settings, 2–16384 UTF-8 bytes |

## Harness behavioral qualification (0043)

### `harness_behavior`

Migration 0043 retains one immutable versioned behavioral report per smoke run.
`run_id` references `runs(id)` with cascading deletion. `source_sha256`,
`binary_sha256`, and `sandbox_rev` must match that run on insert and read.
`report_json` is valid JSON capped at 1 MiB; `report_sha256` authenticates its
bytes. Identical retries are accepted and replacement is refused. The service
report retains exact probe input bytes, per-input AFL tuples, commands, limits,
check outcomes and unavailable reasons. Historical runs have no row and remain
explicitly unmeasured. Both promotion executors read this retained evidence.

| Column | Type | Meaning |
| --- | --- | --- |
| `run_id` | `TEXT PRIMARY KEY` | Smoke run foreign key; cascading deletion |
| `source_sha256` | `TEXT NOT NULL` | Exact retained harness source digest |
| `binary_sha256` | `TEXT NOT NULL` | Exact retained executable digest |
| `sandbox_rev` | `TEXT NOT NULL` | Content-addressed run image revision |
| `report_sha256` | `TEXT NOT NULL` | Digest of the exact JSON bytes |
| `report_json` | `TEXT NOT NULL` | Valid JSON at most 1 MiB |

## Harness target definitions (0045)

### `harness_target_sources`

Migration 0045 retains the target-definition section a harness draft sends to
a provider, before dispatch. The section is cut from the project's source file
at draft time and the project can change afterwards, so the exact
model-visible text is kept rather than re-read. A storage failure stops the
provider call; without a store the section is not rendered. Rows are
immutable: identical retries are accepted, differing retries, `UPDATE`, and
duplicate inserts are refused. There is no harness foreign key, because
drafting precedes compilation and may fail. Project deletion and
`clear_knowledge` delete these rows.

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Immutable record UUID |
| `project_root` | `TEXT NOT NULL` | Canonical project root the source was read from |
| `target_id` | `TEXT NOT NULL` | Discovery target the section describes |
| `source_file` | `TEXT NOT NULL` | Source file relative to the project root |
| `source_sha256` | `TEXT NOT NULL` | 64-character digest of the complete source file |
| `rendered` | `TEXT NOT NULL` | Exact provider section, at most 16 KiB |
| `created_at` | `TEXT NOT NULL` | UTC capture time, RFC 3339 with nanoseconds |

Index: `idx_harness_target_sources_project(project_root, created_at DESC, id DESC)`.

## Bug-report drafts (0046)

### `crash_report_drafts`

Migration 0046 retains each bug-report drafting request before provider
dispatch and the model's response once it arrives. The prompt carries the
crash evidence, the harness and target source excerpts, and retrieved project
context, so the exact text is kept rather than rebuilt. A row whose prompt
cannot be written is never dispatched; without a store no report is drafted.
`crash_id` references `crashes(id)` with cascading deletion; crash upserts
update in place, so only deleting the crash removes its drafts. The only
permitted update sets `response` and `completed_at` on a pending row, once.

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Immutable draft UUID |
| `crash_id` | `TEXT NOT NULL` | Crash foreign key; cascading deletion |
| `run_id` | `TEXT NOT NULL` | Run that found the crash |
| `project_root` | `TEXT NOT NULL` | Canonical project root |
| `prompt_version` | `INTEGER NOT NULL` | `hf_prompt::BUG_REPORT_PROMPT_VERSION` |
| `prompt` | `TEXT NOT NULL` | Exact provider prompt, at most 64 KiB |
| `response` | `TEXT` | Provider response, at most 64 KiB; NULL while pending |
| `created_at` | `TEXT NOT NULL` | UTC capture time, RFC 3339 with nanoseconds |
| `completed_at` | `TEXT` | Response time; NULL exactly when `response` is NULL |

Index: `idx_crash_report_drafts_crash(crash_id, created_at DESC, id DESC)`.

## Finding harness repairs (0055)

### `finding_harness_repairs`

Migration 0055 retains each finding-driven harness repair request before
provider dispatch, and its response and outcome once it finishes. A row whose
prompt cannot be written is never dispatched. `crash_id` references
`crashes(id)` with cascading deletion. The only permitted update records the
result of a pending row, once.

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Immutable repair UUID |
| `crash_id` | `TEXT NOT NULL` | Crash foreign key; cascading deletion |
| `run_id` | `TEXT NOT NULL` | Run that found the crash |
| `project_root` | `TEXT NOT NULL` | Canonical project root |
| `prompt_version` | `INTEGER NOT NULL` | `hf_prompt::FINDING_REPAIR_PROMPT_VERSION` |
| `base_source_sha256` | `TEXT NOT NULL` | SHA-256 of the harness source the repair started from |
| `prompt` | `TEXT NOT NULL` | Exact provider prompt, at most 64 KiB |
| `response` | `TEXT` | Provider response, at most 64 KiB; NULL when none was received or it did not fit |
| `outcome` | `TEXT` | `proposed`, `unchanged`, `rejected`, or `failed`; NULL while pending |
| `detail` | `TEXT` | Why it finished that way, at most 4 KiB; NULL exactly while pending |
| `harness_id` | `TEXT` | Compiled proposal revision; set exactly when `outcome` is `proposed` |
| `created_at` | `TEXT NOT NULL` | UTC capture time, RFC 3339 with nanoseconds |
| `completed_at` | `TEXT` | Outcome time; NULL exactly while pending |

Index: `idx_finding_harness_repairs_crash(crash_id, created_at DESC, id DESC)`.

## Dictionary LLM drafts (0047)

### `dictionary_llm_drafts`

Migration 0047 retains each dictionary-augmentation request before provider
dispatch and the model's response once it arrives. The prompt names the
target's own definition and the tokens the static dictionary already contains,
so the exact text is kept rather than rebuilt. A row whose prompt cannot be
written is never dispatched; without a store no augmentation happens and the
static dictionary stays as extracted. The latest completed draft for a
`(project_root, target, static_dict_sha256)` triple is reused without a
provider call, so each static dictionary version is proposed at most once.
There is no crash or run foreign key, because augmentation happens during
pre-run staging; project deletion and `clear_knowledge` delete these rows.
The only permitted update sets `response` and `completed_at` on a pending
row, once.

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Immutable draft UUID |
| `project_root` | `TEXT NOT NULL` | Canonical project root |
| `target` | `TEXT NOT NULL` | Target selector of the run being staged |
| `static_dict_sha256` | `TEXT NOT NULL` | 64-character hex SHA-256 of the static dictionary text |
| `prompt` | `TEXT NOT NULL` | Exact provider prompt, at most 64 KiB |
| `response` | `TEXT` | Provider response, at most 64 KiB; NULL while pending |
| `created_at` | `TEXT NOT NULL` | UTC capture time, RFC 3339 with nanoseconds |
| `completed_at` | `TEXT` | Response time; NULL exactly when `response` is NULL |

Index: `idx_dictionary_llm_drafts_reuse(project_root, target, static_dict_sha256, created_at DESC, id DESC)`.

### `binary_llm_drafts`

Migration 0056 retains each binary-only-fuzzing model prompt (seed drafting,
dictionary drafting, crash explanation) before provider dispatch and the
response once it arrives. The prompt carries disassembly, strings, and crash
evidence of an untrusted binary, so the exact text is kept rather than
rebuilt. A row whose prompt cannot be written is never dispatched. The latest
completed `explain` row for a `(project_root, session, finding_sha256)` key is
shown without another provider call. There is no run or crash foreign key.
The only permitted update sets `response` and `completed_at` on a pending
row, once.

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Immutable draft UUID |
| `project_root` | `TEXT NOT NULL` | Canonical project root |
| `binary_sha256` | `TEXT NOT NULL` | 64-character hex SHA-256 of the binary |
| `purpose` | `TEXT NOT NULL` | `seeds`, `dictionary`, or `explain` |
| `session` | `TEXT` | Fuzzing session UUID; set exactly when `purpose = 'explain'` |
| `finding_sha256` | `TEXT` | 64-character hex SHA-256 of the finding; set exactly when `purpose = 'explain'` |
| `prompt_version` | `INTEGER NOT NULL` | Prompt renderer version, at least 1 |
| `prompt` | `TEXT NOT NULL` | Exact provider prompt, at most 64 KiB |
| `response` | `TEXT` | Provider response, at most 64 KiB; NULL while pending |
| `created_at` | `TEXT NOT NULL` | UTC capture time, RFC 3339 with nanoseconds |
| `completed_at` | `TEXT` | Response time; NULL exactly when `response` is NULL |

Index: `idx_binary_llm_drafts_explain(project_root, session, finding_sha256, created_at DESC, id DESC)`.

## Crash verification drafts (0048)

### `crash_verify_drafts`

Migration 0048 retains each crash-verification request before provider
dispatch and the model's response once it arrives. The prompt carries the
triaged crash classification evidence, so the exact text is kept rather than
rebuilt. A row whose prompt cannot be written is never dispatched; without a
store the verification pass yields no verdicts, and a crash unknown to the
store gets neither a row nor a verdict. `crash_id` references `crashes(id)`
with cascading deletion; crash upserts update in place, so only deleting the
crash removes its drafts. Project deletion and `clear_knowledge` also delete
these rows. The only permitted update sets `response` and `completed_at` on a
pending row, once.

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Immutable draft UUID |
| `crash_id` | `TEXT NOT NULL` | Crash foreign key; cascading deletion |
| `run_id` | `TEXT NOT NULL` | Run that found the crash |
| `project_root` | `TEXT NOT NULL` | Canonical project root |
| `prompt` | `TEXT NOT NULL` | Exact provider prompt, at most 64 KiB |
| `response` | `TEXT` | Provider response, at most 64 KiB; NULL while pending |
| `created_at` | `TEXT NOT NULL` | UTC capture time, RFC 3339 with nanoseconds |
| `completed_at` | `TEXT` | Response time; NULL exactly when `response` is NULL |

Index: `idx_crash_verify_drafts_crash(crash_id, created_at DESC, id DESC)`.

## Seed LLM drafts (0049)

### `seed_llm_drafts`

Migration 0049 retains each seed-drafting request before provider dispatch
and the model's response once it arrives. The prompt names the target's own
definition, the harness entry gate, the corpus seeds that already exist, the
dead seeds being replaced, and the measured coverage frontier, so the exact
text is kept rather than rebuilt. A row whose prompt cannot be written is
never dispatched: first-time seeding falls back to the heuristic seeds and
survival-driven regeneration reports zero replacements. `purpose` separates
the two paths, and `prompt_version` names the renderer
(`hf_prompt::SEED_PROMPT_VERSION`). There is no crash or run foreign key,
because seeding happens outside run records; project deletion and
`clear_knowledge` delete these rows. The only permitted update sets
`response` and `completed_at` on a pending row, once.

| Column | Type | Meaning |
| --- | --- | --- |
| `id` | `TEXT PRIMARY KEY` | Immutable draft UUID |
| `project_root` | `TEXT NOT NULL` | Canonical project root |
| `target` | `TEXT NOT NULL` | Target selector being seeded |
| `purpose` | `TEXT NOT NULL` | Seed path: `initial` or `regenerate` |
| `prompt_version` | `INTEGER NOT NULL` | `hf_prompt::SEED_PROMPT_VERSION` |
| `prompt` | `TEXT NOT NULL` | Exact provider prompt, at most 64 KiB |
| `response` | `TEXT` | Provider response, at most 64 KiB; NULL while pending |
| `created_at` | `TEXT NOT NULL` | UTC capture time, RFC 3339 with nanoseconds |
| `completed_at` | `TEXT` | Response time; NULL exactly when `response` is NULL |

Index: `idx_seed_llm_drafts_project(project_root, target, created_at DESC, id DESC)`.

