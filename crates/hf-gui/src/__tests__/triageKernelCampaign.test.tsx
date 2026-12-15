// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ToastProvider } from "../components/ui/Toast";
import { TriageView } from "../views/TriageView";
import type * as LibModule from "../lib";

// Found walking the app on 2026-12-15: after a kernel (syzkaller) campaign
// Compose Report and Export SARIF were disabled and nothing said why; their
// tooltips still described what the buttons do for a userspace target.
const invoke = vi.hoisted(() => vi.fn());
vi.mock("../lib", async (importOriginal) => ({
  ...(await importOriginal<typeof LibModule>()),
  getTransport: () => ({ invoke, listen: async () => () => {} }),
  isTauriEnvironment: () => false,
}));
vi.mock("../providers/project", () => ({ useProject: () => ({ activeProject: "/kernel", recentProjects: ["/kernel"] }) }));
vi.mock("../providers/target", () => ({ useTarget: () => ({ target: "", lang: "c", engine: "syzkaller" }) }));
vi.mock("../providers/runOutput", () => ({
  useRunOutput: () => ({ lastTarget: "", lastEngine: "syzkaller", summary: { crashes: 0 } }),
}));

let host: HTMLDivElement; let root: Root;
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  localStorage.clear();
  invoke.mockReset();
  invoke.mockImplementation(async (command: string) => (command === "defectdojo_configured" ? false : []));
  host = document.createElement("div"); document.body.append(host); root = createRoot(host);
});
afterEach(async () => { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); });

it("says why a kernel campaign has no composed report or SARIF export", async () => {
  await act(async () => root.render(<I18nProvider><ToastProvider><TriageView /></ToastProvider></I18nProvider>));
  await act(async () => { for (let i = 0; i < 10; i++) await Promise.resolve(); });
  const button = (label: string) => [...host.querySelectorAll("button")].find((b) => b.textContent?.includes(label));
  for (const label of ["Compose Report", "Export SARIF"]) {
    expect(button(label)?.disabled, label).toBe(true);
    expect(button(label)?.title, label).toContain("kernel campaign");
  }
  expect(host.textContent).toContain("A composed report and a SARIF export are not available for a kernel campaign yet");
});
