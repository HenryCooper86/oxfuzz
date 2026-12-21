// Shared types for oxfuzz GUI.

export type ViewType =
  | "dashboard"
  | "workflow"
  | "discover"
  | "harness"
  | "run"
  | "triage"
  | "corpus"
  | "binary"
  | "settings"
  | "chat"
  | "projects"
  | "artifacts"
  | "reports"
  | "runs"
  | "changes"
  | "audit"
  | "agents"
  | "skills"
  | "knowledge"
  | "automation"
  | "automotive"
  | "defectdojo"
  | "help";

export interface CoverageSample {
  t: number;
  edges: number;
  execs: number;
}

export interface RunHistoryItem {
  id: string;
  target_id: string | null;
  requested_duration_secs: number | null;
  /** The engine ended the run at its first crash, before the requested budget. */
  stopped_at_first_crash?: boolean;
  kind: string;
  project_root: string;
  target: string | null;
  target_selector: string | null;
  /** Service-owned key for runs with comparable coverage conditions. */
  comparison_key: string | null;
  engine: string;
  status: string;
  started_at: string;
  ended_at: string | null;
  duration_secs: number | null;
  crashes: number;
  edges: number | null;
  /** Peak executions per second; null when the engine never measured one. */
  execs: number | null;
  /** Inputs executed over the run; null when the engine reported no total. */
  execs_total?: number | null;
  harness_rev: string | null;
  binary_rev: string | null;
  evidence_dir: string | null;
}

export interface HarnessWorkOrder {
  schema_version: number;
  id: string;
  payload: Record<string, unknown>;
  validation_commands?: Array<Record<string, unknown>>;
}

export type WorkOrderSubmissionOrigin =
  | "human"
  | { external_tool: { tool: string; model: string | null; response_id: string | null } };

export interface HarnessWorkOrderSubmission {
  id: string;
  work_order_id: string;
  source: string;
  source_sha256: string;
  origin: WorkOrderSubmissionOrigin;
  parent_submission_id: string | null;
  lint: HarnessLintFinding[];
  submitted_at: string;
}

export interface HarnessWorkOrderAttemptResult {
  compiled: boolean;
  smoke_verdict: "pass" | "suspect" | "fail" | null;
  repair_depth: number;
  source_sha256: string | null;
  binary_sha256: string | null;
  execs_per_sec: number | null;
  crashes: number | null;
}

export interface HarnessWorkOrderAttempt {
  id: string;
  submission_id: string;
  status: string;
  current_stage: string;
  harness_id: string | null;
  smoke_run_id: string | null;
  result: HarnessWorkOrderAttemptResult | null;
  failure_code: string | null;
  failure_message: string | null;
  started_at: string;
  updated_at: string;
  ended_at: string | null;
}

export interface HarnessWorkOrderRanking {
  attempt_ids: string[];
  winner_attempt_id: string | null;
}

export type CloseoutStep =
  | "triage"
  | "minimize"
  | "corpus_absorb"
  | "edge_set"
  | "disposition"
  | "trust_report";

export type CloseoutStepOutcome =
  | { outcome: "completed"; detail: string }
  | { outcome: "skipped"; reason: string }
  | { outcome: "blocked"; dependency: CloseoutStep }
  | { outcome: "failed"; error: string };

export interface RunCloseoutReport {
  schema_version: number;
  run_id: string;
  availability: { status: "available" } | { status: "unavailable"; reason: string };
  steps: Array<{ step: CloseoutStep; outcome: CloseoutStepOutcome }>;
  resumed_at: CloseoutStep | null;
}

export interface TargetCandidate {
  id: string;
  project_root: string;
  language: string;
  symbol: string;
  kind: string;
  location: { file: string; line: number; col: number };
  signature: string | null;
  input_surface: string;
  complexity: number;
  fit_score: number;
  sanitizers: string[];
  rationale: string;
  reachable_functions?: string[];
  accumulated_complexity?: number;
}

export interface TargetInventory {
  project_root: string;
  candidates: TargetCandidate[];
  /** Project-only call adjacency (caller -> direct project callees). */
  call_graph?: Record<string, string[]>;
}

export type RankedDiscoveryState = "scanning" | "ranking" | "completed" | "failed" | "cancelled" | "interrupted";
export type RankingSource = "pending" | "ai" | "mixed" | "heuristic";

export interface TargetAssessment {
  target_id: string;
  bug_potential: number;
  reachable_code: number | null;
  harness_feasibility: number;
  rationale: string;
  advisory_score: number;
}

export interface RankedDiscoveryStatus {
  operation_id: string;
  state: RankedDiscoveryState;
  revision: number;
  assessed_count: number;
  total_count: number;
  reason_code: string | null;
}

export interface RankedDiscoveryResult {
  operation_id: string;
  revision: number;
  project_root: string;
  language: string;
  scanned_at: string;
  inventory: TargetInventory;
  assessments: TargetAssessment[];
  assessed_count: number;
  total_count: number;
  ranking_source: RankingSource;
  reason_code: string | null;
}

export type SemgrepOperationState =
  | "staging"
  | "scanning"
  | "validating"
  | "persisting"
  | "done"
  | "failed"
  | "cancelled";

export type SemgrepOverlayState =
  | "none"
  | "current"
  | "stale_source"
  | "stale_base"
  | "incomplete_journal";

export type SemgrepCancelOutcome = "accepted" | "inactive" | "not_found";

export interface SemgrepOperationView {
  operation_id: string;
  project_root: string;
  language: "c" | "cpp";
  state: SemgrepOperationState;
  active: boolean;
  started_at: string;
  ended_at: string | null;
  failure_code: string | null;
  failure_message: string | null;
  result: SemgrepInventory | null;
}

export interface SemgrepTargetCandidate extends TargetCandidate {
  base_score: number;
  semgrep_boost: number;
  effective_score: number;
  semgrep_matched_rule_count: number;
}

export interface SemgrepFinding {
  fingerprint: string;
  rule_id: string;
  severity: "error" | "warning" | "info";
  message: string;
  relative_file: string;
  start_line: number;
  start_col: number;
  end_line: number;
  end_col: number;
  matched_target_id: string | null;
  nominal_weight: number;
}

export interface SemgrepInventory {
  project_root: string;
  language: "c" | "cpp";
  scan_id: string | null;
  source_sha256: string | null;
  overlay_state: SemgrepOverlayState;
  candidates: SemgrepTargetCandidate[];
  findings: SemgrepFinding[];
  call_graph: Record<string, string[]>;
}

export interface CorpusEntry {
  target_id?: string;
  /** File name; present on browser rows, whose `path` is redacted. */
  name?: string;
  path: string;
  sha256: string;
  size: number;
  source: string;
  coverage_hash: string | null;
}

export type CrashSeverity = "Exploitable" | "ProbablyExploitable" | "NotExploitable" | "Undefined";

/** CASR crash-analysis report attached to a triaged crash. */
export interface CasrReport {
  severity: CrashSeverity;
  severity_short: string;
  crashline: string;
  stack: string[];
  cluster: number | null;
}

export interface Crash {
  id: string;
  run_id: string;
  target_id: string;
  /** File name; present on browser rows, whose `input_path` is redacted. */
  name?: string;
  input_path: string;
  stack_signature: string;
  kind: string;
  summary: string;
  minimized: boolean;
  bug_report: { title: string; summary: string; repro_steps: string; stack: string; severity_guess: string; suggested_fix?: string | null } | null;
  casr: CasrReport | null;
  origin: "target" | "harness" | "runtime" | "unknown";
  /** Source around the fault, its allocation and its free, as the run compiled it. */
  source_excerpts?: SourceExcerpt[];
}

export interface SourceExcerpt {
  site: "access" | "allocation" | "free";
  function?: string | null;
  file: string;
  first_line: number;
  line: number;
  text: string;
}

/** LLM verdict for a triaged crash (matches hf-service CrashVerdict). */
export interface CrashVerdict {
  reproduces_deterministically: boolean;
  likely_target_bug: boolean;
  /** The condition of the target's API the harness breaks, when one is named. */
  broken_precondition?: string | null;
  confidence: "low" | "medium" | "high";
  reasons: string[];
}

export interface SystemStatus {
  docker: boolean;
  sandbox_image: boolean;
  libfuzzer: boolean;
  aflplusplus: boolean;
  honggfuzz: boolean;
  syzkaller: boolean;
  /** The image carries the Go toolchain Go native fuzzing builds with. */
  go_native?: boolean;
  atheris?: boolean;
  jazzer?: boolean;
  jazzer_js?: boolean;
  engine_probe_failed?: boolean;
  /** The configured DefectDojo is answering (false also when unconfigured). */
  defectdojo: boolean;
  /** How to obtain the sandbox image; present only when it is missing. */
  sandbox_image_remedy?: string;
}

/** Lifecycle state of the DefectDojo instance the app is pointed at. */
export type DefectDojoState =
  | "not_configured"
  | "remote"
  | "docker_down"
  | "not_installed"
  | "stopped"
  | "starting"
  | "ready";

export interface DefectDojoStatus {
  state: DefectDojoState;
  url: string | null;
  /** Human-readable explanation of `state`, safe to render as-is. */
  message: string;
  /** True when oxfuzz can start/stop this instance itself. */
  managed: boolean;
}

/** Engine identifiers used across the Run view and status bar. */
export type EngineId = "libfuzzer" | "afl++" | "honggfuzz" | "syzkaller";

export interface WorkbenchTotals {
  projects: number;
  targets: number;
  harnesses: number;
  harnesses_needing_review: number;
  runs: number;
  active_runs: number;
  crashes: number;
  /** Crashes with no drafted bug report yet -- what "triage required" keys on. */
  crashes_needing_triage: number;
  /** Crash artifacts of runs with no findings yet; absent on older servers. */
  crashes_unscanned?: number;
  corpus_entries: number;
}

export interface WorkbenchRun {
  id: string;
  project_root: string;
  engine: string;
  status: string;
  started_at: string;
  ended_at: string | null;
  crash_count: number;
}

export interface WorkbenchTarget {
  id: string;
  project_root: string;
  symbol: string;
  language: string;
  fit_score: number;
  rationale: string;
}

/** Verdict half of the persisted independent LLM review for one harness. */
export interface HarnessAiReviewSummary {
  exercises_target: boolean;
  safe_to_execute: boolean;
  reasons: string[];
  /** RFC 3339; empty when unknown. */
  reviewed_at: string;
  /** What bypassed the independent LLM review: `cli_flag` is a per-run opt-in
   * (the `--no-llm-review` flag or this app's "Skip the model review"),
   * `config` the deployment setting; null/absent when a model
   * reviewed this exact revision. A bypassed record is not a review: the
   * approval surface must show it, never collapse it into "reviewed". */
  bypass_source?: "cli_flag" | "config" | null;
}

/** One lexical lint finding for a harness source. */
export interface HarnessLintFinding {
  severity: "error" | "warning";
  rule: string;
  message: string;
  line: number;
}

export interface HarnessReviewItem {
  harness_id: string;
  target_id: string;
  project_root: string;
  target_symbol: string;
  target_selector: string | null;
  engine: string;
  language: string;
  status: string;
  build_output: string;
  smoke_run_id?: string | null;
  smoke_passed: boolean;
  /** Crashes the retained smoke run found; 0 when there is none. */
  smoke_crashes: number;
  smoke_execs_per_sec: number;
  needs_review: boolean;
  next_action: string;
  source_preview: string;
  /** The complete source of the one revision up for approval; absent in lists. */
  source?: string;
  /** The project's own harness file that `source` starts, when it does. */
  project_harness?: { file: string; source: string };
  /** Independent review bound to this exact source and binary; null = none
   * persisted, which the approval surface must state, not imply. */
  ai_review: HarnessAiReviewSummary | null;
  source_sha256: string | null;
  binary_sha256: string | null;
  lint: HarnessLintFinding[];
}

export type FindingProofStatus = "supported" | "not_verified" | "unavailable";
export type FindingEvidenceKind =
  | "crash_record"
  | "run_record"
  | "casr_report"
  | "remediation_record";
export type FaultOriginDetermination = "target" | "harness" | "runtime" | "unknown";
export type ReproductionDetermination = "deterministic" | "not_verified";
export type CasrExploitabilityDetermination =
  | "exploitable"
  | "probably_exploitable"
  | "not_exploitable"
  | "undefined"
  | "unavailable";
export type InputDependenceDetermination =
  | "input_independent"
  | "size_or_content_sensitive"
  | "input_dependent"
  | "inconclusive"
  | "not_verified";
export type FindingUsageReviewState = "not_applicable" | "held" | "released";
export type ReachabilityDetermination = "demonstrated" | "not_verified";
export type FixVerificationDetermination =
  | "verified"
  | "rejected"
  | "inconclusive"
  | "not_verified";

export interface FindingEvidenceReference {
  kind: FindingEvidenceKind;
  record_id: string;
}

export interface FindingProofClaim<T extends string> {
  determination: T;
  status: FindingProofStatus;
  detail_code: string;
  detail: string;
  evidence: FindingEvidenceReference[];
}

export interface FindingProofCard {
  schema_version: number;
  fault_origin: FindingProofClaim<FaultOriginDetermination>;
  deterministic_reproduction: FindingProofClaim<ReproductionDetermination>;
  input_dependence: FindingProofClaim<InputDependenceDetermination>;
  casr_exploitability: FindingProofClaim<CasrExploitabilityDetermination>;
  external_reachability: FindingProofClaim<ReachabilityDetermination>;
  fix_verification: FindingProofClaim<FixVerificationDetermination>;
}

/// Durable Patch-to-Proof workflow state, owned by hf-service. The presentation
/// layer renders these values; it never derives them from stage results.
export type RemediationOperationStatus =
  | "draft"
  | "approved"
  | "running"
  | "verified"
  | "rejected"
  | "inconclusive";

export type RemediationOperationStage =
  | "review"
  | "original_replay"
  | "patch_build"
  | "patched_replay"
  | "regression"
  | "follow_up"
  | "complete";

export type VerificationStageStatus = "passed" | "failed" | "inconclusive" | "skipped";

export interface VerificationStageEvidence {
  status: VerificationStageStatus;
  detail_code: string;
  cases: number;
  failures: number;
  findings: number;
}

export interface SandboxVerificationEvidence {
  verification_id: string;
  source_revision_sha256: string;
  patch_sha256: string;
  reproducer_sha256: string;
  harness_sha256: string;
  original_binary_sha256: string;
  patched_binary_sha256: string | null;
  sandbox_image_sha256: string;
  regression_corpus_sha256: string;
  verification_spec_sha256: string;
  original_replay: VerificationStageEvidence;
  patch_build: VerificationStageEvidence;
  patched_replay: VerificationStageEvidence;
  regression: VerificationStageEvidence;
  follow_up_fuzz: VerificationStageEvidence;
}

export interface RemediationVerificationSpec {
  schema_version: number;
  engine: string;
  replay_timeout_secs: number;
  max_regression_cases: number;
  follow_up_fuzz_seconds: number;
  max_mem_mb: number;
  max_cpus: number;
  seed: number;
}

/// The exact scope an operator approves before any sandbox execution.
export interface RemediationBinding {
  finding_id: string;
  run_id: string;
  source_revision_sha256: string;
  patch_sha256: string;
  patch: string;
  reproducer_sha256: string;
  harness_sha256: string;
  original_binary_sha256: string;
  sandbox_image_sha256: string;
  evidence_manifest_sha256: string;
  regression_corpus_sha256: string;
  verification_spec_sha256: string;
  verification_spec: RemediationVerificationSpec;
}

export interface RemediationOperationView {
  operation_id: string;
  run_id: string;
  finding_id: string;
  status: RemediationOperationStatus;
  current_stage: RemediationOperationStage;
  binding: RemediationBinding;
  verification: SandboxVerificationEvidence | null;
  failure_code: string | null;
  failure_message: string | null;
}

export interface RemediationDraftView {
  operation_id: string;
  status: RemediationOperationStatus;
}

/// Change-Aware Pull-Request Fuzzing, owned by hf-service. The presentation
/// layer renders these determinations; it never recomputes one.
///
/// There is deliberately no "unaffected" impact: the retained reachable set is
/// bounded and syntactic, so absence from it is missing analysis, not proof.
export type TargetImpact = "changed" | "reaches_change" | "unknown";

export type FindingChange =
  | "observed_only_in_base"
  | "observed_only_in_head"
  | "observed_in_both";

export type ComparabilityRefusal =
  | "base_not_terminal"
  | "head_not_terminal"
  | "missing_revision"
  | "sandbox_not_exact"
  | "different_target"
  | "different_engine"
  | "missing_harness"
  | "missing_harness_source"
  | "different_harness_source"
  | "missing_run_settings"
  | "different_sanitizer"
  | "different_duration"
  | "different_memory_limit"
  | "different_cpu_limit"
  | "different_engine_environment"
  | "different_engine_arguments"
  | "different_random_seed"
  | "different_corpus"
  | "different_sandbox"
  | "same_source_revision";

export interface LineRange {
  start: number;
  end: number;
}

export interface ChangedFile {
  old_path: string | null;
  new_path: string | null;
  ranges: LineRange[];
  binary: boolean;
}

export interface AffectedTarget {
  target_id: string;
  symbol: string;
  impact: TargetImpact;
  reason_code: string;
  approximate: boolean;
}

export interface ChangeAwarePlanEntry {
  target_id: string;
  symbol: string;
  impact: TargetImpact;
  reason_code: string;
  baseline_run_id: string | null;
}

export interface ChangeImpactView {
  schema_version: number;
  files: ChangedFile[];
  affected: AffectedTarget[];
  plan: ChangeAwarePlanEntry[];
}

export interface ClassifiedFinding {
  stack_signature: string;
  change: FindingChange;
}

export type CoverageComparison =
  | { status: "unavailable" }
  | { status: "stable"; delta_pct: number }
  | { status: "regressed"; delta_pct: number };

export interface RevisionComparisonView {
  schema_version: number;
  base_run_id: string;
  head_run_id: string;
  comparable: boolean;
  refusal: ComparabilityRefusal | null;
  findings: ClassifiedFinding[];
  coverage: CoverageComparison;
}

export interface PublishedComparison {
  destination: string;
  observed_only_in_head: number;
  coverage_regressed: boolean;
  url: string | null;
}

/// Build Doctor diagnosis, owned by hf-service. The presentation layer renders
/// these determinations; it never decides that a build system is supported.
export type BuildSystem =
  | "cmake"
  | "meson"
  | "autotools"
  | "make"
  | "bazel"
  | "cargo"
  | "unknown";

export type BuildSystemStatus =
  | "ready"
  | "supported"
  | "unsupported_in_image"
  | "not_needed"
  | "unknown";

export interface BuildPlanStep {
  argv: string[];
  working_dir: string;
  purpose: string;
}

export interface BuildPlan {
  steps: BuildPlanStep[];
  component_root: string;
  expected_artifact: string;
  profile_sha256: string;
  sandbox_image_tag: string;
  sandbox_image_id: string;
}
export type BuildProfileState = "unconfigured" | "needs_build" | "ready" | "stale" | "invalid";
export type ProfileBuildSystem = "cmake" | "make" | "meson" | "autotools" | "bazel";
export interface BuildDependency { kind: "command" | "pkg_config"; name: string }
export interface BuildProfileView {
  project_root: string;
  component_root: string;
  build_system: ProfileBuildSystem;
  compile_database_path: string;
  cmake_definitions: Record<string, string>;
  dependencies: BuildDependency[];
  sandbox_image_tag: string;
  sandbox_image_id: string;
  marker_path: string;
  marker_sha256: string;
  profile_sha256: string;
  created_at: string;
  updated_at: string;
}
export interface BuildSystemDiagnosis {
  build_system: BuildSystem;
  status: BuildSystemStatus;
  markers: string[];
  missing_tool: string | null;
}
export type BuildPlanRunStatus = "succeeded" | "step_failed" | "timed_out" | "cancelled" | "artifact_missing" | "artifact_invalid" | "runtime_failed" | "denied" | "profile_changed";
export interface BuildTerminalEvidence {
  status: BuildPlanRunStatus;
  step_index: number | null;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  output_truncated: boolean;
  failure_code: string | null;
  failure_message: string | null;
}
export interface ProjectBuildDiagnosis {
  schema_version: number;
  operation: "diagnose" | "build";
  profile: BuildProfileView | null;
  detected: BuildSystemDiagnosis[];
  profile_state: BuildProfileState;
  dependency_statuses: { dependency: BuildDependency; available: boolean }[];
  reasons: string[];
  plan: BuildPlan | null;
  legacy_build_context_available: boolean;
  terminal: BuildTerminalEvidence | null;
}
export interface BuildDiagnosisRecord {
  id: string;
  project_root: string;
  profile_sha256: string | null;
  status: "succeeded" | "failed" | "cancelled";
  diagnosis: ProjectBuildDiagnosis;
  created_at: string;
}
export interface BuildPlanRunOutcome {
  status: BuildPlanRunStatus;
  build_system: ProfileBuildSystem;
  steps_run: number;
  build_context: unknown | null;
  diagnosis: ProjectBuildDiagnosis;
}

/// Harness Tournament, owned by hf-service. The presentation layer renders the
/// service ranking; it never recomputes one, and a tournament never promotes.
export type CandidateOrigin = "heuristic" | "llm";

export type VerdictLevel = "Pass" | "Suspect" | "Fail";

export interface SmokeEvidence {
  verdict: VerdictLevel;
  execs_per_sec: number;
  crashes: number;
  /** Whether the smoke run entered the target; null when it was not measured. */
  target_entered?: boolean | null;
}

export interface HarnessCandidateEvidence {
  index: number;
  origin: CandidateOrigin;
  source_sha256: string;
  compiled: boolean;
  repairs_used: number;
  compile_error: string | null;
  smoke: SmokeEvidence | null;
}

export interface HarnessTournamentResult {
  schema_version: number;
  candidates: HarnessCandidateEvidence[];
  /** Candidate indices, best first. */
  ranking: number[];
  winner_index: number | null;
  /** Always false: promotion stays an explicit human step. */
  promoted: boolean;
}

/// Coverage Blocker Explorer, owned by hf-service. The presentation layer
/// renders the service ranking and proposal; it derives neither, and it starts
/// nothing.
export type MeasurementStatus =
  | { status: "available"; signature: string }
  | { status: "unavailable"; reason_code: string };

export type NextExperimentKind = "grow_corpus" | "refine_harness" | "no_experiment_available";

export interface CoverageBlocker {
  function: string;
  location: string | null;
  /** Still-uncovered functions transitively reachable from here. */
  unlocked_uncovered: number;
  /** null means no observed route at all, not "nearby". */
  frontier_distance: number | null;
  nearest_covered: string | null;
  path: string[];
}

export interface NextExperiment {
  kind: NextExperimentKind;
  target_function: string | null;
  reason_code: string;
}

export interface CoverageBlockerView {
  schema_version: number;
  measurement: MeasurementStatus;
  /** Empty whenever no measurement backs the view. */
  blockers: CoverageBlocker[];
  experiment: NextExperiment;
}

/// Oracle Studio, owned by hf-service. The scaffold is rendered by the service
/// and shown in full before anything is built; the panel assembles no C source.
export type OracleKind =
  | "differential"
  | "round_trip"
  | "invariant"
  | "metamorphic"
  | "stateful"
  | "resource";

/// A closed vocabulary, never an expression: an expression would be code
/// supplied as a string and interpolated into the harness.
export type MetamorphicRelation = "equal" | "not_less" | "not_greater";

export type OracleProperty =
  | { kind: "differential"; reference: string }
  | { kind: "round_trip"; encode: string; decode: string }
  | { kind: "invariant"; predicate: string }
  | { kind: "metamorphic"; transform: string; relation: MetamorphicRelation }
  | { kind: "stateful"; apply: string; check: string; max_steps: number }
  | { kind: "resource"; measure: string; max_growth: number };

export interface OracleSpec {
  id: string;
  target_symbol: string;
  property: OracleProperty;
  /** What the property means, in the author's words. */
  description: string;
}

export interface OracleScaffoldView {
  schema_version: number;
  spec: OracleSpec;
  kind: OracleKind;
  /** The exact source that will be built. */
  source: string;
  lint: string[];
  /** A scaffold the lint would refuse is not worth reviewing. */
  blocking_lint: boolean;
}

/// Stateful Automotive Lab, owned by hf-service. The physical bench is not a
/// sequenceable mode and does not appear here.
export type LabMode = "offline_pcap" | "virtual_can";

export type PlanRefusal =
  | "physical_bench_not_sequenceable"
  | "no_operations"
  | "operation_not_available";

export interface ObservedState {
  digest: string;
  source_operation_id: string;
  first_observed_at: string;
  last_observed_at: string;
}

export interface ProtocolStateCoverage {
  schema_version: number;
  protocol: string;
  observed: ObservedState[];
  /** Present only when a reviewed model supplied one. */
  expected_total: number | null;
  model_name: string | null;
  /** Empty without a model. */
  unreached: string[];
}

export interface SequenceStep {
  index: number;
  operation: string;
  expected_start_state: string | null;
  reason_code: string;
}

export interface SequencePlan {
  schema_version: number;
  protocol: string;
  mode: string;
  steps: SequenceStep[];
  refusal: PlanRefusal | null;
}

/// The responder is a model driven by a reviewed script, not a bus
/// participant. Its verdicts are statements about the script, never about
/// hardware.
export type StepReachability = "reachable" | "unreachable_under_script";

export interface SimulatedStep {
  index: number;
  operation: string;
  state_before: string;
  state_after: string | null;
  reachability: StepReachability;
}

export interface PlanSimulation {
  schema_version: number;
  script_name: string;
  steps: SimulatedStep[];
}

export type ResetOutcome = "confirmed" | "mismatched" | "unconfirmed";

export interface ResetEvidence {
  outcome: ResetOutcome;
  baseline_digest: string | null;
  observed_digest: string | null;
  reason_code: string;
  /** False unless the reset was confirmed. */
  attributable: boolean;
}

/**
 * What a crash needs next and what may be claimed about it, derived by the
 * service from the finding proof card. The UI renders these values and never
 * derives a disposition, an action, or a claim of its own.
 *
 * `disposition` is ordered most-urgent first; the crash list arrives already
 * sorted by it. See `docs/design/triage-disposition-design.md`.
 */
export interface TriageDisposition {
  schema_version: number;
  disposition:
    | "resolved"
    | "report_ready"
    | "reachability_unproven"
    | "minimization_pending"
    | "input_independent_fault"
    | "symbolization_pending"
    | "runtime_artifact"
    | "harness_defect";
  action:
    | "no_action"
    | "write_report"
    | "demonstrate_reachability"
    | "minimize_input"
    | "review_harness_usage"
    | "rebuild_with_symbols"
    | "review_engine_configuration"
    | "repair_harness";
  action_detail: string;
  claim_ceiling:
    | "no_target_claim"
    | "fault_observed"
    | "target_frames_fault"
    | "target_fault_observed"
    | "target_fault_minimized"
    | "exploitability_classified"
    | "remediation_verified";
  /** What the evidence does not support. Never omit this when showing a claim. */
  claim_limit: string;
  evidence: FindingEvidenceReference[];
}

export interface CrashReviewItem {
  crash_id: string;
  run_id: string;
  target_id: string;
  target_symbol: string;
  kind: string;
  summary: string;
  severity: string;
  minimized: boolean;
  has_bug_report: boolean;
  proof: FindingProofCard;
  disposition: TriageDisposition;
}

export type FindingDispositionFilter =
  | { mode: "open" }
  | { mode: "all" }
  | { mode: "only"; value: TriageDisposition["disposition"] };

export interface FindingReviewFilter {
  target_id?: string | null;
  run_id?: string | null;
  disposition: FindingDispositionFilter;
  origin?: Crash["origin"] | null;
  severity?: CasrExploitabilityDetermination | null;
}

/** A harness repair requested from a finding. A proposal replaces nothing. */
export interface FindingHarnessRepair {
  repair_id: string;
  outcome: "proposed" | "unchanged" | "rejected" | "failed";
  detail: string;
  harness_id: string | null;
  target: string;
  engine: string;
  lang: string;
  repairs_used: number;
}

export interface FindingReviewItem {
  crash: Crash;
  project_root: string;
  target_id: string;
  target_symbol: string;
  target_selector: string;
  target_language: string;
  engine: string;
  proof: FindingProofCard;
  disposition: TriageDisposition;
  /** Whether SARIF and DefectDojo leave this finding out (service-derived). */
  usage_review: FindingUsageReviewState;
  latest_scoped_actions_allowed: boolean;
  latest_scoped_action_reason: string | null;
  /** Equal for findings of this target that are the same bug (service-derived). */
  bug_key?: string;
  /** What the sanitizer measured, in words (service-derived). */
  fault_statement?: { en: string; zh: string };
  /** The newest retained model verdict. Advisory. */
  verdict?: CrashVerdict;
}

/** A localizable readiness/next-action note: a stable code plus a count. */
export interface ReadinessNote {
  code: string;
  count: number;
}

export interface WorkbenchReadiness {
  state: string;
  score: number;
  headline: string;
  detail: string;
  blockers: string[];
  /** Localizable form of `blockers`, parallel to it (same order and length). */
  blocker_items: ReadinessNote[];
}

export interface WorkbenchDashboard {
  active_project: string | null;
  active_target: string | null;
  totals: WorkbenchTotals;
  recent_runs: WorkbenchRun[];
  top_targets: WorkbenchTarget[];
  harness_reviews: HarnessReviewItem[];
  crash_reviews: CrashReviewItem[];
  readiness: WorkbenchReadiness;
  next_actions: string[];
  /** Localizable form of `next_actions`, parallel to it (same order/length). */
  next_action_items: ReadinessNote[];
}

export interface IssueExport {
  crash_id: string;
  title: string;
  description: string;
  labels: string[];
  /** "github" | "gitlab" | "jira" -- which tracker the URLs/API target. */
  provider: string;
  project_web_url: string | null;
  issue_url: string | null;
  /** True when the issue can be filed directly via the API (repo + token). */
  can_file: boolean;
}

/** The issue created by filing via the provider API. */
export interface CreatedIssue {
  url: string;
  number: number | null;
}

export interface ReportDraft {
  id: string;
  title: string;
  project: string;
  target: string | null;
  status: string;
  updated_at: string;
  content: string;
}

/** Service-owned progress for one interactive crash scan. */
export interface ScanProgress {
  scan_id: string;
  run_id: string | null;
  phase: "queued" | "staging" | "casr" | "fallback" | "persisting" | "completed" | "cancelled" | "failed";
  total_inputs: number | null;
  input_limit_reached: boolean;
  collection_limit: number;
  replay_limit: number;
  processed_inputs: number | null;
  findings: number;
  elapsed_secs: number;
}
