// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { CoverageCurve } from "../components/CoverageCurve";
import { I18nProvider } from "../i18n";

it("draws the shared coverage curve from service samples", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  try {
    await act(async () => root.render(<I18nProvider><CoverageCurve samples={[{ t: 0, edges: 0, execs: 0 }, { t: 30, edges: 120, execs: 900 }]} /></I18nProvider>));
    expect(host.querySelector("svg path")).not.toBeNull();
    expect(host.textContent).toContain("120");
  } finally { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); }
});

it("shows coverage over time on the Run page while the run streams", () => {
  const run = readFileSync(resolve(__dirname, "../views/RunView.tsx"), "utf8");
  expect(run).toMatch(/coverageSeries\.length >= 2 && <[^>]*>?\s*<CoverageCurve samples=\{coverageSeries\}/);
});

async function renderCurve(samples: { t: number; edges: number; execs: number }[]) {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div"); document.body.append(host); const root = createRoot(host);
  await act(async () => root.render(<I18nProvider><CoverageCurve samples={samples} /></I18nProvider>));
  return { host, done: async () => { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); } };
}
const lineY = (host: HTMLElement) => [...(host.querySelector("svg[preserveAspectRatio] ")!.querySelectorAll("path")[1].getAttribute("d") ?? "").matchAll(/,([\d.]+)/g)].map((m) => Number(m[1]));

it("draws a flat series mid-height instead of on the top edge", async () => {
  const { host, done } = await renderCurve([{ t: 0, edges: 18, execs: 1 }, { t: 60, edges: 18, execs: 2 }, { t: 120, edges: 18, execs: 3 }]);
  try {
    const ys = lineY(host);
    expect(new Set(ys).size).toBe(1);
    expect(ys[0]).toBeGreaterThan(10);
    expect(ys[0]).toBeLessThan(134);
  } finally { await done(); }
});

it("draws an all-zero series off the baseline and labels the extent", async () => {
  const { host, done } = await renderCurve([{ t: 0, edges: 0, execs: 0 }, { t: 30, edges: 0, execs: 0 }]);
  try {
    expect(lineY(host)[0]).toBeLessThan(134);
    expect(host.textContent).toMatch(/Lowest 0 edges/);
    expect(host.textContent).toMatch(/Highest 0 edges/);
  } finally { await done(); }
});
