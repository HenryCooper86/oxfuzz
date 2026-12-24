import type { RunHistoryItem } from "../types";

// The service scans the newest run of the target that ended (done, failed or
// cancelled), not every run of the project.
const ENDED = new Set(["done", "failed", "cancelled"]);

// A rebuild ends with the smoke run that qualifies the new build. It kept no
// crash and has nothing to scan: the service passes over it while an older
// run has more to say (`is_clean_qualification` in hf-service).
function isCleanQualification(run: RunHistoryItem): boolean {
  return String(run.kind).toLowerCase() === "smoke" && !(run.crashes > 0);
}

/**
 * The run a crash scan of `target` reads: the newest ended run of that target
 * that is not a smoke qualification without a crash, and that qualification
 * only when the target has no other. Null when there is none.
 */
export function scanRun(runs: RunHistoryItem[], target: string): RunHistoryItem | null {
  const candidates = runs.filter((run) => ENDED.has(String(run.status).toLowerCase()) && (!target || run.target === target));
  candidates.sort((a, b) => (a.started_at < b.started_at ? 1 : a.started_at > b.started_at ? -1 : 0));
  return candidates.find((run) => !isCleanQualification(run)) ?? candidates[0] ?? null;
}
