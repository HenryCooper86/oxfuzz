import type { ReplayReview } from "../lib/transport";
import type { RunFuzzerOptions } from "../lib/parityRun";
import { createContext, useContext } from "react";

export interface RunStats {
  currentExecs: number | null;
  meanExecs: number | null;
  peakExecs: number | null;
  edges: number | null;
  rawCrashSignals: number | null;
}

/**
 * The Raw crash signals figure: the live count, raised to the finished run's
 * crash count once a summary exists, so a run with zero crashes reads 0 and a
 * reloaded run keeps its count. Null only while nothing is known.
 */
export function rawCrashSignalCount(live: number | null, summaryCrashes: number | null | undefined): number | null {
  if (summaryCrashes === null || summaryCrashes === undefined) return live;
  return Math.max(live ?? 0, summaryCrashes);
}

export interface AutoRevert {
  reverted_to_run: string;
  from_rev: string;
  to_rev: string;
  previous_edges: number;
  regressed_edges: number;
  drop_pct: number;
  reverted: boolean;
}

export interface RunSummary {
  edges: number | null;
  crashes: number;
  /** Peak executions per second; null when the engine never measured one. */
  execs: number | null;
  /** Inputs executed over the run; null when the engine reported no total. */
  executions: number | null;
  stagnation?: string | null;
  autoRevert?: AutoRevert | null;
  /** The engine ended the run at its first crash, before the requested budget. */
  stoppedAtFirstCrash?: boolean;
  /** How the engine process ended; "cancelled" means the user pressed Stop. */
  termination?: "completed" | "timed_out" | "cancelled" | null;
}

/** What a foreground launch tells its caller once the run has ended. */
export interface RunOutcome {
  crashes: number;
  /** The user stopped the run; callers must not treat it as a clean finish. */
  cancelled: boolean;
}

export interface RunOutputValue {
  selectedRun?: import("../lib/transport").RunOwner | null;
  requestState?: "idle" | "pending" | "admitted";
  requestError?: string | null;
  healthState?: { loading: boolean; error: string | null; hasOlder: boolean };
  log: string[];
  stats: RunStats;
  /** Coverage over time for the selected run, from service telemetry. */
  coverageSeries?: import("../lib/transport").CoverageSample[];
  summary: RunSummary | null;
  running: boolean;
  cancelling: boolean;
  lastTarget: string;
  lastEngine: string;
  healthEvents?: Array<{
    id: string;
    severity: "warning" | "error";
    condition: string;
    detail: string;
  }>;
  loadOlderHealthEvents?: () => Promise<void>;
  runFuzzer: (params: {
    project: string;
    target: string;
    engine: string;
    duration: number;
    /** RNG seed as decimal text (keeps all 64 bits). */
    seed?: string;
    options?: RunFuzzerOptions;
  }) => Promise<RunOutcome>;
  replayRun: (review: ReplayReview) => Promise<RunOutcome>;
  runSyzkaller: (options: Record<string, unknown>) => Promise<RunOutcome>;
  cancelRun: () => Promise<void>;
}

export const EMPTY_RUN_STATS: RunStats = {
  currentExecs: null,
  meanExecs: null,
  peakExecs: null,
  edges: null,
  rawCrashSignals: null,
};
export const RunOutputContext = createContext<RunOutputValue | null>(null);

/** Access shared run output. Safe outside a provider. */
export function useRunOutput(): RunOutputValue {
  return (
    useContext(RunOutputContext) ?? {
      log: [],
      stats: EMPTY_RUN_STATS,
      summary: null,
      running: false,
      cancelling: false,
      lastTarget: "",
      lastEngine: "",
      healthEvents: [],
      loadOlderHealthEvents: async () => {},
      runFuzzer: async () => ({ crashes: 0, cancelled: false }),
      replayRun: async () => { throw new Error("Run controller unavailable"); },
      runSyzkaller: async () => ({ crashes: 0, cancelled: false }),
      cancelRun: async () => {},
    }
  );
}
