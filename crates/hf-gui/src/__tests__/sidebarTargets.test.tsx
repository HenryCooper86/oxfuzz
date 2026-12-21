// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { Sidebar } from "../components/Sidebar";
import { I18nProvider } from "../i18n";

const project = vi.hoisted(() => ({
  activeProject: "/work/t0",
  recentProjects: Array.from({ length: 8 }, (_, i) => `/work/t${i}`),
  removeRecent: vi.fn(),
  setActiveProject: vi.fn(),
}));
const target = vi.hoisted(() => ({ value: "parse" }));
vi.mock("../providers/project", () => ({ useProject: () => project }));
vi.mock("../providers/target", () => ({ useTarget: () => ({ target: target.value }) }));
vi.mock("../lib", () => ({ useDefectDojo: () => ({ configured: false }), pickFolder: vi.fn() }));

async function mount() {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  await act(async () => root.render(
    <I18nProvider><Sidebar activeView="workflow" onNavigate={vi.fn()} onNewTarget={vi.fn()} onSelectTarget={vi.fn()} /></I18nProvider>,
  ));
  return { host, done: async () => { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); } };
}

it("bounds the recent targets in their own scroll area so the Pipeline rows stay outside it", async () => {
  const { host, done } = await mount();
  try {
    const block = host.querySelector<HTMLElement>("[data-sidebar-targets]")!;
    expect(block).not.toBeNull();
    expect(block.style.overflowY).toBe("auto");
    expect(block.style.maxHeight).toBe("128px");
    expect(block.querySelectorAll('button[aria-current="true"], .group').length).toBeGreaterThan(0);
    const run = [...host.querySelectorAll("button")].find((b) => b.textContent === "Run")!;
    const discover = [...host.querySelectorAll("button")].find((b) => b.textContent === "Discover")!;
    expect(block.contains(run)).toBe(false);
    expect(block.contains(discover)).toBe(false);
    expect(block.querySelectorAll(".group")).toHaveLength(8);
  } finally { await done(); }
});
