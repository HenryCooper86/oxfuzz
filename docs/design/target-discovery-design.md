# Target Discovery Design

Status: **draft**. Owner: `hf-discovery`.

## 1. Goal

Given a project root and a target language, produce a ranked `TargetInventory`
of `TargetCandidate` entries suitable for fuzzing.

## 2. TargetCandidate

```rust
pub struct TargetCandidate {
    pub id: Uuid,
    pub project_root: PathBuf,
    pub language: TargetLanguage,
    pub symbol: String,
    pub kind: TargetKind,         // Function | Parser | API entry | FFI
    pub location: SourceLocation, // file, start line/col, optional end line/col
    pub signature: Option<String>,
    pub input_surface: InputSurface, // Bytes | Structured | File | Stdin
    pub complexity: Complexity,      // Cyclomatic-ish score
    pub fit_score: f64,              // 0.0 - 1.0
    pub sanitizers: Vec<Sanitizer>,
    pub rationale: String,           // scan explanation
}
```

## 3. Pipeline

1. **Resolve** -- canonicalize the existing project root so relative paths and
   symlink aliases have one persistence and workspace identity.
2. **Index** -- walk project with `ignore`; parse C/C++ with Tree-sitter and
   conservatively scan public Rust functions and exported Go/Python functions
   lexically. Walk, read, and parse failures are surfaced rather than
   converted into a successful partial scan.
3. **Filter** -- drop symbols that are trivially not fuzzable (pure
   formatting, no input).
4. **Enrich** -- compute complexity, detect input surface, infer sanitizers
   from build flags.
5. **Rank** -- compute a deterministic heuristic `fit_score` and rationale.
6. **Emit** -- persist the base `TargetInventory` and surface it for HITL
   selection. The service can add a separate AI assessment afterward.

**Identity:** persistence identity is `(project_root, relative_file, symbol)`
(`deterministic_target_id` in `hf-discovery::scanner`) -- stable across
scans, so rediscovery of one definition keeps its id, while two same-named
functions in different files of one project are distinct persisted targets.
For analysis the scanner still unions same-named functions' call edges and
keeps the maximum complexity (the call graph is name-keyed by design). Every
C and C++ function definition enters that call graph, including the ones that
are never candidates: `static` functions, anonymous-namespace and non-public
members, zero-parameter functions, and `main`. A harness cannot call them,
but the entry point that does call them reaches their code, and in C most of
a parser's depth sits in `static` helpers; leaving them out made such an
entry point look like a leaf. Target
resolution accepts a `file::symbol` qualifier; a plain symbol matching more
than one definition is rejected as ambiguous with the qualified forms listed.
The older direct LLM ranking method matches `(relative_file, symbol)` pairs;
symbol-only updates cannot select one of several definitions. Progressive AI
assessment uses the stable candidate UUID. It never overwrites `fit_score`.

Migration 0019 backfills `targets.file` from the stored `data_json` and swaps
the unique index for the file-scoped one: historical linkage for a
pre-migration collided symbol stays attached to the surviving legacy row, and
the second definition becomes a distinct new row on the next scan.

### 3.1 AI Target Recommendations

The `ai-target-ranking` feature keeps the scan and AI assessment as separate
revisions of a service-owned discovery operation. Revision 1 publishes the
heuristic inventory before provider dispatch. Revision 2 publishes one final
ordering and validated per-target assessments. `hf-discovery` admits at most
64 candidates in heuristic order; `hf-prompt` renders batches of at most 16
with a 32 KiB prompt limit. The model returns target UUIDs and three ratings:
bug potential, reachable code, and harness feasibility. Reachable code may be
unknown. Each known rating is 0 through 4; their mean divided by 4 is the
advisory score. Responses above 64 KiB and other invalid batches contribute
no assessments. Assessed targets
sort by advisory score, then base score and stable identity; the remaining
targets retain heuristic order and an explicit scan-only source.

`hf-service` persists each rendered prompt before sending it to the provider,
validates complete batches, and publishes a final `ai`, `mixed`, or `heuristic`
source. Missing or failed providers leave the scan visible. Retry reassesses
the retained scan under a new operation UUID. An interrupted process retains
the published scan. The desktop Discover view polls status and displays one
list with all three factors on assessed rows. No target is selected or run by
the ranking operation. See [AI Target Ranking in Discover](ai-target-ranking-gui-design.md).

### 3.2 Semgrep Target Enrichment

C and C++ discovery records the complete Tree-sitter function-definition span:
the definition start line and column plus optional `end_line` and `end_col`.
The end coordinates are optional so existing serialized inventories remain
readable. Semgrep enrichment requires complete spans; an older C/C++ inventory
without them must be rediscovered before enrichment.

Behind the `semgrep-enrichment` feature, `hf-discovery` owns pure Semgrep JSON
normalization, finding-to-candidate mapping, distinct-rule deduplication,
scoring, deterministic ordering, and the enriched-inventory overlay. The
domain layer accepts bytes and domain values. It does not launch Semgrep,
access the network, stage source, mutate storage, or authorize another action.
Normalized findings are advisory static-analysis signals, not confirmed
vulnerabilities or fuzzing crashes.

`hf-discovery` defines the `semgrep-enrichment` feature, and the corresponding
`hf-service` feature enables it. The feature is off by default in every
product crate because its ranking benefit has not been measured against the
baseline; build with `--features semgrep-enrichment` to include it. Builds
without it exclude the integration and its presentation entrypoints.
Compile-time availability never starts a scan.

Normalization accepts at most 50,000 findings. A rule identifier is limited to
512 bytes, and a message is limited to 4,096 bytes. Any limit breach rejects
the entire result. Each durable fingerprint is service-owned and deterministic;
upstream fingerprints, raw source snippets, metavariable captures, absolute
host paths, credentials or login state, and arbitrary upstream Semgrep JSON
are never persisted or returned.

A finding maps to a candidate only when its normalized relative path exactly
matches the candidate definition path, the candidate belongs to the scanned
C/C++ inventory revision, and the finding start coordinate is contained by
exactly one complete function span. A finding with zero or multiple containing
spans remains visible but unmatched and contributes no score.

`TargetCandidate.fit_score` is the immutable base score. Scoring deduplicates
by `(candidate_id, rule_id)`, uses the highest severity when one rule reports
multiple severities for the same candidate, and applies these weights:

| Semgrep severity | Per-distinct-rule boost |
| --- | ---: |
| `Error` | `0.10` |
| `Warning` | `0.05` |
| `Info` | `0.01` |

The total Semgrep boost is capped at `0.20`, and the effective score is capped
at `1.0`:

```text
semgrep_boost = min(0.20, sum(distinct matched-rule weights))
effective_score = min(1.0, fit_score + semgrep_boost)
```

Repeated scans recompute the overlay from the current base inventory and never
compound prior boosts. Effective ranking sorts by effective score descending,
base score descending, then relative file, symbol, and target UUID ascending.

## 4. Fit Score Heuristics

The weights sum to 1.0, so the best target of a large project is not tied
with dozens of others at a clamped maximum. Scanning zstd 1.5.7 under the
earlier weights put fifteen internal stage decoders at exactly 1.0 ahead of
`ZSTD_decompress`.

| Signal | Weight |
| --- | --- |
| Has parameters (base) | 0.15 |
| Parser, decoder, or deserializer: the name contains `parse`, `decode`, `deserial`, `unmarshal`, `unpack`, `inflate`, `decompress`, or `tokeniz` | 0.25 |
| Input surface `Bytes` | 0.15 |
| Input surface `Structured` | 0.05 |
| A byte buffer immediately followed by an integer parameter, the `(data, len)` signature a harness calls with no decoding; a Rust, Go, or Python slice or string counts, since it carries its length | 0.10 |
| Complexity, scaled from 0 to 100 | up to 0.10 |
| Two or more parameters | 0.02 |
| Reachable complexity beyond the function's own, logarithmic, saturating at 2000 | up to 0.15 |
| Declared in a public header: one nearer the project root than the definition, or under `include`, `inc`, `api`, or `public`. Such a `Function` is classified `ApiEntry` | 0.08 |

A C or C++ parameter is a byte surface only when it is a pointer, array, or
reference to a byte type (`char`, `void`, `uint8_t`, `BYTE`, ...) or a
standard string, vector, span, or array. A pointer to the project's own state
(`DState *s`) is `Structured`: a harness has to build it.

Candidates exclude what a harness cannot call or should not start from:
`static` functions, including those whose specifier is spelled through a
macro containing `INLINE` or ending in `STATIC`, `PRIVATE`, `INTERNAL`, or
`LOCAL`, or as zlib's `local` (an export macro containing `API` or `EXPORT`
is not one); anonymous-namespace and non-public members;
zero-parameter functions; `main`; and C functions defined in a `.h` file.
All of them stay in the call graph. A definition written
`ret MACRO(name) (params)`, as bzip2 writes its API, is named `name`.

## 5. Languages

| Language | Parser | Harness template |
| --- | --- | --- |
| C/C++ | Tree-sitter (C/C++ grammar) | `fuzz_*.c` with `LLVMFuzzerTestOneInput` |
| Rust | conservative lexical scanner | `cargo-fuzz` target |
| Go | conservative lexical scanner | planned native fuzz target |
| Python | conservative lexical scanner | planned Atheris target |

The lexical scanners (Rust, Go, Python) vendor no grammar, so they match
declaration lines and balanced delimiter/indentation blocks instead of
parsing. They are intentionally conservative: a missed multi-line signature
is a lost candidate, never a wrong one. Shared rules: only parameter-bearing,
non-test entry points qualify (a zero-parameter function has no untrusted
input to feed), complexity is the same 1-plus-control-flow-keywords estimate
as the C scanner, and no call edges are extracted, so candidates flow into
ranking without reachability annotation. Language-specific rules:

- **Go** -- only exported (capitalized) package-level functions and methods;
  `main`/`init` (unexported) and `Test*`/`Benchmark*` are skipped, as is
  `vendor/` (third-party code is not the project's fuzz surface). A `_test.go`
  file offers its fuzz tests (`func FuzzXxx(f *testing.F)`) as
  `ShippedHarness` candidates and nothing else
  (`hf_core::go_fuzz_test`). Methods are named `Receiver.Method` so same-named methods of
  different types do not collide in the name-keyed inventory.
- **Python** -- top-level `def`s and direct class methods, including `async`
  and decorated definitions; `self`/`cls` are excluded from the parameter
  count; underscore-privates, dunders, `test_*`, and closures nested inside
  another `def` are skipped (a nested closure is not importable from a
  harness). Methods are named `Class.method`. Body complexity uses an
  indentation-aware end-of-block instead of balanced braces.

## 6. Open Questions

- Should we integrate `codeql` for richer dataflow on C/C++?
- How to handle projects with multiple build systems (CMake, Meson, Bazel)?

## 7. Tests

- Unit: parse a fixture C project, assert `parse_value` is ranked highest.
- Unit: filter removes `printf` wrappers.
- Integration: discovery on a sample project produces a non-empty inventory.

## Optional Clang Semantic Analysis

The optional `clang-analysis` feature adds `discover --clang` for an explicit
sandboxed operation after persisted heuristic discovery. The service selects a
bounded deterministic shortlist, indexes all compiler units in the selected
scope (including zero-parameter and low-scoring helpers), and persists a separate
semantic graph. Candidate IDs, heuristic scores, the name-keyed scanner graph,
and native/Semgrep overlays remain independent. Cross-unit definition joins
require a declared linked scope. See
[Clang Harness Analysis](clang-harness-analysis-design.md).
