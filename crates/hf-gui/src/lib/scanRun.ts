import type { RunHistoryItem } from "../types";

// The service scans the newest run of the target that ended (done, failed or
// cancelled), not every run of the project.
const ENDED = new Set(["done", "failed", "cancelled"]);

/**
 * The run a crash scan of `target` reads: the newest ended run of that target.
 * Null when there is none.
 */
export function scanRun(runs: RunHistoryItem[], target: string): RunHistoryItem | null {
  const candidates = runs.filter((run) => ENDED.has(String(run.status).toLowerCase()) && (!target || run.target === target));
  candidates.sort((a, b) => (a.started_at < b.started_at ? 1 : a.started_at > b.started_at ? -1 : 0));
  return candidates[0] ?? null;
}
