import type { Locale } from "../i18nContext";
import { getTransport } from "./index";
import type { Transport } from "./transport";

export type AutomotiveProtocol =
  | "can"
  | "can_fd"
  | "iso_tp"
  | "uds"
  | "gmlan"
  | "some_ip"
  | "some_ip_sd"
  | "do_ip"
  | "obd"
  | "ccp"
  | "xcp"
  | "bmw_hsfz"
  | "sec_oc";

export type AutomotiveMode = "offline_pcap" | "virtual_can" | "physical_bench";

export type AutomotiveCapability =
  | "decode_capture"
  | "generate_mutations"
  | "build_replay_plan"
  | "execute_virtual"
  | "execute_physical"
  | "state_feedback";

export interface AutomotiveLimitSettings {
  max_packets: number;
  max_input_bytes: number;
  max_payload_bytes: number;
  max_duration_secs: number;
  max_rate_per_second: number;
  max_output_bytes: number;
  max_mem_mb: number;
  max_cpus: number;
}

export interface AutomotivePhysicalBenchSettings {
  enabled: boolean;
  require_approval: boolean;
  interfaces: string[];
  arbitration_ids: number[];
  uds_services: number[];
  allow_dangerous_services: boolean;
}

export interface AutomotiveSettings {
  enabled: boolean;
  sidecar_image: string;
  allowed_protocols: AutomotiveProtocol[];
  allowed_modes: AutomotiveMode[];
  virtual_interfaces: string[];
  limits: AutomotiveLimitSettings;
  physical_bench: AutomotivePhysicalBenchSettings;
}

export interface AutomotiveStateSignature {
  protocol: string;
  digest: string;
  observations: Record<string, string>;
}

export interface AutomotiveArtifactRef {
  artifact_id: string;
  sha256: string;
  media_type: string;
  size_bytes: number;
}

export interface AutomotiveCapabilityReport {
  adapter_name: string;
  adapter_version: string;
  schema_versions: number[];
  protocols: AutomotiveProtocol[];
  modes: AutomotiveMode[];
  capabilities: AutomotiveCapability[];
  limits: {
    max_events: number;
    max_payload_bytes: number;
    max_duration_ms: number;
    max_rate_per_second: number;
  };
}

export interface AutomotiveCaptureAnalysis {
  protocol: AutomotiveProtocol;
  event_count: number;
  transcript: AutomotiveArtifactRef;
  transcript_hash: string;
  state_signatures: AutomotiveStateSignature[];
}

export interface AutomotiveProtocolMessage {
  protocol: AutomotiveProtocol;
  payload_hex: string;
  fields: Record<string, string>;
}

export interface AutomotiveReplayStep {
  sequence: number;
  delay_micros: number;
  action: "send" | "expect_response";
  message: AutomotiveProtocolMessage;
}

export interface AutomotiveReplayPlan {
  protocol: AutomotiveProtocol;
  mode: "virtual_can" | "physical_bench";
  deterministic_seed: number;
  steps: AutomotiveReplayStep[];
}

export type AutomotiveModeConfig =
  | { mode: "virtual_can"; interface: string }
  | { mode: "physical_bench"; interface: string; approval_id: string };

export interface AutomotiveReplay {
  protocol: AutomotiveProtocol;
  mode: "virtual_can" | "physical_bench";
  planned_events: number;
  executed_events: number;
  transcript_hash: string;
  state_signatures: AutomotiveStateSignature[];
  completed: boolean;
}

export interface AutomotiveMutation {
  protocol: AutomotiveProtocol;
  generated: number;
  transcript_hash: string | null;
  artifacts: AutomotiveArtifactRef[];
}

export type AutomotiveCapabilitiesResult = {
  result: "capabilities";
  data: AutomotiveCapabilityReport;
};

export type AutomotiveCaptureAnalysisResult = {
  result: "capture_analysis";
  data: AutomotiveCaptureAnalysis;
};

export type AutomotiveReplayResult = {
  result: "replay";
  data: AutomotiveReplay;
};

export type AutomotiveMutationResult = {
  result: "mutations";
  data: AutomotiveMutation;
};

export type AutomotiveReplayPlanResult = {
  result: "replay_plan";
  data: AutomotiveReplayPlan;
};

export type AutomotiveFrontendResult =
  | AutomotiveCapabilitiesResult
  | AutomotiveCaptureAnalysisResult
  | AutomotiveMutationResult
  | AutomotiveReplayPlanResult
  | AutomotiveReplayResult;

/** How the program on the private virtual bus ended. */
export interface AutomotiveSimulatorOutcome {
  program_sha256: string;
  /** Set when it ended during the operation; null when it ran to the end. */
  exit_code: number | null;
  output_tail: string;
}

export interface AutomotiveOperationOutcome<
  TResult extends AutomotiveFrontendResult = AutomotiveFrontendResult,
> {
  operation_id: string;
  result: TResult;
  transcript_sha256: string | null;
  artifact_dir: string;
  simulator?: AutomotiveSimulatorOutcome;
  /** Captured frames a replay plan leaves out: they belong to no UDS exchange. */
  omitted_events?: number;
}

export type AutomotiveOperationStatus =
  | "running"
  | "done"
  | "failed"
  | "cancelled";

export interface AutomotiveOperationSummary {
  id: string;
  project_root: string;
  operation: string;
  mode: string;
  protocol: string | null;
  status: AutomotiveOperationStatus;
  started_at: string;
  ended_at: string | null;
  transcript_sha256: string | null;
  artifact_dir: string;
  error: string | null;
  state_signatures: AutomotiveStateSignature[];
  promotable_artifacts: AutomotiveStateArtifactSource[];
}

/**
 * Service-owned selector naming one artifact of a retained operation. Callers
 * choose an operation-local identifier, never a host path, and hand a value
 * from `promotable_artifacts` back verbatim.
 */
export type AutomotiveStateArtifactSource =
  | { location: "input"; artifact_id: string }
  | { location: "output"; artifact_id: string };

/** Redacted protocol-state corpus row the campaign report and lab view read. */
export interface AutomotiveStateCorpusEntry {
  project_root: string;
  protocol: AutomotiveProtocol;
  state_digest: string;
  artifact_sha256: string;
  source_operation_id: string;
  artifact_path: string;
  created_at: string;
}

export interface PromoteAutomotiveStateInput {
  projectRoot: string;
  sourceOperationId: string;
  stateSignature: AutomotiveStateSignature;
  artifact: AutomotiveStateArtifactSource;
}

export type AutomotiveReportAiStatus =
  | "not_requested"
  | "not_configured"
  | "not_applicable"
  | "applied"
  | "fallback";

export interface AutomotiveCampaignReport {
  generated_at: string;
  project_name: string;
  ai_status: AutomotiveReportAiStatus;
  ai_model: string | null;
  operation_count: number;
  failed_operation_count: number;
  unique_state_count: number;
  promoted_state_count: number;
  markdown: string;
}

export interface AnalyzeAutomotiveCaptureInput {
  projectRoot: string;
  protocol: AutomotiveProtocol;
  capturePath: string;
}

export interface ExecuteAutomotiveReplayInput {
  projectRoot: string;
  mode: AutomotiveModeConfig;
  plan: AutomotiveReplayPlan;
  /** Program in the project that answers on the private virtual bus. */
  simulatorPath?: string | null;
}

export interface GenerateAutomotiveMutationsInput {
  projectRoot: string;
  protocol: AutomotiveProtocol;
  sourcePath: string;
  deterministicSeed: number;
  mutationCount: number;
  mediaType: string;
}

export interface BuildAutomotiveReplayPlanInput {
  projectRoot: string;
  protocol: AutomotiveProtocol;
  sourcePath: string;
  targetMode: "virtual_can" | "physical_bench";
  deterministicSeed: number;
}

export function getAutomotiveSettings(
  transport: Transport = getTransport(),
): Promise<AutomotiveSettings> {
  return transport.invoke<AutomotiveSettings>("get_automotive_settings");
}

export function setAutomotiveSettings(
  settings: AutomotiveSettings,
  transport: Transport = getTransport(),
): Promise<AutomotiveSettings> {
  return transport.invoke<AutomotiveSettings>("set_automotive_settings", { settings });
}

export function inspectAutomotiveCapabilities(
  projectRoot: string,
  transport: Transport = getTransport(),
): Promise<AutomotiveOperationOutcome<AutomotiveCapabilitiesResult>> {
  return transport.invoke<AutomotiveOperationOutcome<AutomotiveCapabilitiesResult>>(
    "automotive_capabilities",
    { projectRoot },
  );
}

export function analyzeAutomotiveCapture(
  input: AnalyzeAutomotiveCaptureInput,
  transport: Transport = getTransport(),
): Promise<AutomotiveOperationOutcome<AutomotiveCaptureAnalysisResult>> {
  return transport.invoke<AutomotiveOperationOutcome<AutomotiveCaptureAnalysisResult>>(
    "automotive_analyze_capture",
    { ...input },
  );
}

export function executeAutomotiveReplay(
  input: ExecuteAutomotiveReplayInput,
  transport: Transport = getTransport(),
): Promise<AutomotiveOperationOutcome<AutomotiveReplayResult>> {
  return transport.invoke<AutomotiveOperationOutcome<AutomotiveReplayResult>>(
    "automotive_execute_replay",
    { ...input },
  );
}

export function generateAutomotiveMutations(
  input: GenerateAutomotiveMutationsInput,
  transport: Transport = getTransport(),
): Promise<AutomotiveOperationOutcome<AutomotiveMutationResult>> {
  return transport.invoke<AutomotiveOperationOutcome<AutomotiveMutationResult>>(
    "automotive_generate_mutations",
    { ...input },
  );
}

export function buildAutomotiveReplayPlan(
  input: BuildAutomotiveReplayPlanInput,
  transport: Transport = getTransport(),
): Promise<AutomotiveOperationOutcome<AutomotiveReplayPlanResult>> {
  return transport.invoke<AutomotiveOperationOutcome<AutomotiveReplayPlanResult>>(
    "automotive_build_replay_plan",
    { ...input },
  );
}

export function listAutomotiveOperations(
  projectRoot: string,
  limit: number,
  transport: Transport = getTransport(),
): Promise<AutomotiveOperationSummary[]> {
  return transport.invoke<AutomotiveOperationSummary[]>("list_automotive_operations", {
    projectRoot,
    limit,
  });
}

/**
 * Promote one validated artifact of a completed operation into the
 * protocol-state corpus. The signature and the artifact selector are handed
 * back exactly as the operation summary reported them; the service revalidates
 * both against its own retained evidence.
 */
export function promoteAutomotiveStateArtifact(
  input: PromoteAutomotiveStateInput,
  transport: Transport = getTransport(),
): Promise<AutomotiveStateCorpusEntry> {
  return transport.invoke<AutomotiveStateCorpusEntry>("promote_automotive_state_artifact", {
    ...input,
  });
}

export function listAutomotiveStateCorpus(
  projectRoot: string,
  limit: number,
  transport: Transport = getTransport(),
): Promise<AutomotiveStateCorpusEntry[]> {
  return transport.invoke<AutomotiveStateCorpusEntry[]>("list_automotive_state_corpus", {
    projectRoot,
    limit,
  });
}

/**
 * Compose the automotive campaign report. `language` is the caller's UI locale;
 * its two values are exactly the identifiers the service parses, so it is
 * forwarded unchanged rather than mapped.
 */
export function generateAutomotiveReport(
  projectRoot: string,
  includeAi: boolean,
  language: Locale,
  transport: Transport = getTransport(),
): Promise<AutomotiveCampaignReport> {
  return transport.invoke<AutomotiveCampaignReport>("generate_automotive_report", {
    projectRoot,
    includeAi,
    language,
  });
}

// --- Offline analysis (SavvyCAN-inspired: import, DBC decode, sniffer, diff) ---

export type OfflineCaptureFormat = "candump" | "vector_asc" | "crtd" | "gvret_csv";

export interface DecodedSignalView {
  name: string;
  value: number;
  unit: string;
  label: string | null;
}

export interface OfflineFrameView {
  timestamp_micros: number;
  channel: string;
  id: number;
  extended: boolean;
  fd: boolean;
  kind: string;
  data_hex: string;
  direction: string | null;
  message: string | null;
  signals: DecodedSignalView[];
}

export interface OfflineIdStat {
  id: number;
  extended: boolean;
  count: number;
  avg_period_micros: number | null;
}

export interface OfflineChangeMap {
  id: number;
  extended: boolean;
  observations: number;
  byte_changed: boolean[];
  distinct_values: number[];
}

export interface OfflineFrameIdentity {
  id: number;
  extended: boolean;
}

export interface ProtocolStreamView {
  channel: string;
  frame: OfflineFrameIdentity;
  direction: string | null;
}

export interface ProtocolStateLabelView {
  kind: "request" | "positive_response" | "negative_response" | "other";
  service: number;
  detail: number | null;
}

export interface ProtocolStateObservationView {
  stream: ProtocolStreamView;
  state: ProtocolStateLabelView;
}

export interface ProtocolStateTransitionView {
  stream: ProtocolStreamView;
  from: ProtocolStateLabelView;
  to: ProtocolStateLabelView;
  count: number;
}

export interface ProtocolStateView {
  completed_pdus: number;
  malformed_frames: number;
  unique_states: ProtocolStateObservationView[];
  transitions: ProtocolStateTransitionView[];
}

export interface CaptureImport {
  format: string;
  frame_count: number;
  /** Frames of a kind the importer does not support (Vector ASC CAN FD). */
  skipped_frames: number;
  truncated: boolean;
  dbc_message_count: number;
  unique_ids: number;
  duration_micros: number;
  frames_per_second: number;
  frames: OfflineFrameView[];
  per_id: OfflineIdStat[];
  change_maps: OfflineChangeMap[];
  protocol_states: ProtocolStateView;
}

export interface CaptureDiffView {
  only_in_first: OfflineFrameIdentity[];
  only_in_second: OfflineFrameIdentity[];
  changed: OfflineFrameIdentity[];
  skipped_frames: number;
}

export interface ImportAutomotiveCaptureInput {
  capturePath: string;
  format: OfflineCaptureFormat;
  dbcPath?: string | null;
}

export function importAutomotiveCapture(
  input: ImportAutomotiveCaptureInput,
  transport: Transport = getTransport(),
): Promise<CaptureImport> {
  return transport.invoke<CaptureImport>("automotive_import_capture", {
    capturePath: input.capturePath,
    format: input.format,
    dbcPath: input.dbcPath ?? null,
  });
}

export interface DiffAutomotiveCapturesInput {
  firstPath: string;
  secondPath: string;
  format: OfflineCaptureFormat;
}

export function diffAutomotiveCaptures(
  input: DiffAutomotiveCapturesInput,
  transport: Transport = getTransport(),
): Promise<CaptureDiffView> {
  return transport.invoke<CaptureDiffView>("automotive_diff_captures", {
    firstPath: input.firstPath,
    secondPath: input.secondPath,
    format: input.format,
  });
}

export const OFFLINE_CAPTURE_FORMAT_OPTIONS: { value: OfflineCaptureFormat; label: string }[] = [
  { value: "candump", label: "candump (SocketCAN)" },
  { value: "vector_asc", label: "Vector ASC" },
  { value: "crtd", label: "CRTD (OVMS)" },
  { value: "gvret_csv", label: "GVRET CSV" },
];

export interface LiveMonitorInput {
  projectRoot: string;
  /** Allowlisted virtual CAN interface, e.g. vcan0. */
  interface: string;
  protocol?: AutomotiveProtocol;
  /** Program in the project that answers on the private virtual bus. */
  simulatorPath: string;
  /** Seconds to listen; the service default when absent. */
  windowSecs?: number;
}

/**
 * Run a bounded, read-only live capture on a virtual CAN interface. Returns the
 * retained capture-analysis operation outcome (transcript + state signatures).
 */
export function liveMonitorAutomotive(
  input: LiveMonitorInput,
  transport: Transport = getTransport(),
): Promise<AutomotiveOperationOutcome<AutomotiveCaptureAnalysisResult>> {
  return transport.invoke<AutomotiveOperationOutcome<AutomotiveCaptureAnalysisResult>>(
    "automotive_live_monitor",
    {
      projectRoot: input.projectRoot,
      interface: input.interface,
      protocol: input.protocol ?? "can",
      simulatorPath: input.simulatorPath,
      ...(input.windowSecs === undefined ? {} : { windowSecs: input.windowSecs }),
    },
  );
}

export interface UdsServiceView {
  sid: number;
  supported: boolean;
  nrc: number | null;
}

export interface UdsEcuView {
  request_id: number;
  response_id: number;
  services: UdsServiceView[];
}

export interface UdsScanData {
  mode: string;
  ecus: UdsEcuView[];
  transcript: AutomotiveArtifactRef;
  transcript_hash: string;
}

export interface AutomotiveUdsScanOutcome {
  operation_id: string;
  result: { result: "uds_scan"; data: UdsScanData };
  transcript_sha256: string | null;
  artifact_dir: string;
  simulator?: AutomotiveSimulatorOutcome;
}

export interface ScanUdsInput {
  projectRoot: string;
  interface: string;
  requestIds: number[];
  services: number[];
  /** Program in the project that answers on the private virtual bus. */
  simulatorPath: string;
}

/**
 * Run a read-only UDS ECU/service discovery scan on a virtual CAN interface. The
 * service rejects any non-read-only service before dispatch.
 */
export function scanUdsAutomotive(
  input: ScanUdsInput,
  transport: Transport = getTransport(),
): Promise<AutomotiveUdsScanOutcome> {
  return transport.invoke<AutomotiveUdsScanOutcome>("automotive_scan_uds", {
    projectRoot: input.projectRoot,
    interface: input.interface,
    requestIds: input.requestIds,
    services: input.services,
    simulatorPath: input.simulatorPath,
  });
}

/** The read-only UDS discovery services a scan may probe, with display labels. */
export const READ_ONLY_UDS_SERVICES: { sid: number; label: string }[] = [
  { sid: 0x3e, label: "TesterPresent" },
  { sid: 0x22, label: "ReadDataByIdentifier" },
  { sid: 0x10, label: "DiagnosticSessionControl" },
  { sid: 0x19, label: "ReadDTCInformation" },
  { sid: 0x1a, label: "ReadEcuIdentification" },
];
