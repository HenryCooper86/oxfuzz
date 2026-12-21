import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { enExtra, zhExtra } from "../i18n.extra";
import { rawCrashSignalCount } from "../providers/runOutput";
import { parseSummary } from "../providers/runOutputValidation";

// Regressions for the run figures a check against retained engine evidence
// found on 2026-11-19: total executions were collected for every engine but
// shown only for syzkaller, and syzkaller's "Executed" card read the rate
// field, which carried a count for that one engine.

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("total executions", () => {
  it("are read from the service's execs_total", () => {
    expect(parseSummary({ edges: 11, crashes: 3, execs: 16637.22, execs_total: 998483 })?.executions).toBe(998483);
    expect(parseSummary({ edges: 11, crashes: 3, execs: 16637.22 })?.executions).toBeNull();
  });

  it("reject a malformed total instead of showing it", () => {
    expect(parseSummary({ edges: 11, crashes: 3, execs: 1, execs_total: -4 })).toBeNull();
    expect(parseSummary({ edges: 11, crashes: 3, execs: 1, execs_total: "many" })).toBeNull();
  });

  it("are shown for every engine, not only syzkaller", () => {
    const run = source("../views/RunView.tsx");
    expect(run).toContain('label={t("run.totalExecutions")} value={summary.executions}');
  });

  it("appear in run history and comparison", () => {
    const runs = source("../views/RunsView.tsx");
    expect(runs).toContain("runs.totalExecutions");
    expect(runs).toContain("r.execs_total");
  });

  it("are carried by the browser transport", () => {
    expect(source("../lib/httpTransport.ts")).toContain("execs_total: finiteMetric(completed.execs_total)");
  });

  it("call the per-run crash figure what it is: inputs the engine retained", () => {
    // honggfuzz saved 2972 crashing inputs of one bug; "Crashes: 2972" read as
    // 2972 bugs next to Triage's single finding.
    expect(enExtra["runs.crashes"]).toBe("Crashing inputs");
    expect(zhExtra["runs.crashes"]).toBe("崩溃输入");
    // The Dashboard's Recent Runs row read "2972 crashes" for the same figure.
    expect(enExtra["dashboard.crashesCount"]).toBe("{count} crashing inputs");
    expect(zhExtra["dashboard.crashesCount"]).toBe("{count} 个崩溃输入");
  });

  it("show a finished run's measured peak rate instead of Unknown", () => {
    // A selected smoke run measured 3,232 exec/s, but the peak card read only
    // live telemetry and said Unknown.
    const run = source("../views/RunView.tsx");
    expect(run).toContain("value={liveStats.peakExecs ?? (running ? null : summary?.execs ?? null)}");
  });

  it("do not ask a smoke run for campaign health history", () => {
    // Selecting a smoke run printed "Health history unavailable: validation
    // error: run '...' is not a campaign".
    const run = source("../views/RunView.tsx");
    expect(run).toContain('const showsCampaignHealth = selectedRun?.kind.toLowerCase() !== "smoke";');
    expect(run).toContain("{showsCampaignHealth && (healthEvents.length > 0");
  });

  it("are labelled in both languages", () => {
    for (const key of ["run.totalExecutions", "runs.totalExecutions", "run.notMeasured"]) {
      expect(enExtra[key], key).toBeTruthy();
      expect(zhExtra[key], key).toBeTruthy();
    }
  });
});

describe("raw crash signals tile", () => {
  it("reads 0 for a finished run with no crashes and no events", () => {
    expect(rawCrashSignalCount(null, 0)).toBe(0);
  });

  it("never shows less than the live count and stays unknown with nothing known", () => {
    expect(rawCrashSignalCount(5, 3)).toBe(5);
    expect(rawCrashSignalCount(2, 7)).toBe(7);
    expect(rawCrashSignalCount(null, null)).toBeNull();
    expect(rawCrashSignalCount(4, undefined)).toBe(4);
  });

  it("is fed to the tile from the summary", () => {
    expect(source("../views/RunView.tsx")).toContain("value={rawCrashSignalCount(liveStats.rawCrashSignals, summary?.crashes)}");
  });
});
