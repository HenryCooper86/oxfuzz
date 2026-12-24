import { describe, expect, it } from "vitest";
import type { RunHistoryItem } from "../types";
import { scanRun } from "../lib/scanRun";

function run(id: string, started_at: string, over: Partial<RunHistoryItem> = {}): RunHistoryItem {
  return {
    id,
    target_id: "t",
    requested_duration_secs: 60,
    kind: "campaign",
    project_root: "/p",
    target: "parse",
    target_selector: "parse",
    comparison_key: null,
    engine: "libfuzzer",
    status: "done",
    started_at,
    ended_at: started_at,
    duration_secs: 60,
    crashes: 0,
    edges: null,
    execs: null,
    ...over,
  } as RunHistoryItem;
}

describe("scanRun", () => {
  it("reads the newest ended run of the target", () => {
    const runs = [
      run("old", "2026-12-01T10:00:00Z", { crashes: 3 }),
      run("new", "2026-12-02T10:00:00Z", { crashes: 1 }),
      run("other", "2026-12-03T10:00:00Z", { target: "decode", crashes: 9 }),
      run("running", "2026-12-04T10:00:00Z", { status: "running" }),
    ];
    expect(scanRun(runs, "parse")?.id).toBe("new");
  });

  // A rebuild ends with the smoke run that qualifies the new build. It kept
  // no crash, and the service scans the campaign before it.
  it("passes over the smoke qualification of a rebuild", () => {
    const runs = [
      run("campaign", "2026-12-01T10:00:00Z", { crashes: 3 }),
      run("smoke", "2026-12-02T10:00:00Z", { kind: "smoke", crashes: 0 }),
    ];
    expect(scanRun(runs, "parse")?.id).toBe("campaign");
  });

  it("reads a smoke run that kept a crash, and one that is all the target has", () => {
    const crashed = [
      run("campaign", "2026-12-01T10:00:00Z", { crashes: 3 }),
      run("smoke", "2026-12-02T10:00:00Z", { kind: "smoke", crashes: 1 }),
    ];
    expect(scanRun(crashed, "parse")?.id).toBe("smoke");
    const only = [run("smoke", "2026-12-02T10:00:00Z", { kind: "smoke", crashes: 0 })];
    expect(scanRun(only, "parse")?.id).toBe("smoke");
    expect(scanRun([], "parse")).toBeNull();
  });
});
