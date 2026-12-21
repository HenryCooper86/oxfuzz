// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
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

it("renders the target name, symbol and parent as separate truncating spans and puts the symbol in the title", async () => {
  project.recentProjects = ["/a/same", "/b/same"];
  project.activeProject = "/a/same";
  target.value = "a_very_long_target_symbol_name_that_cannot_fit";
  const { host, done } = await mount();
  try {
    const row = host.querySelector<HTMLElement>('[aria-current="true"]')!;
    const part = (name: string) => row.querySelector<HTMLElement>(`[data-target-part="${name}"]`);
    expect(part("name")?.textContent).toBe("same");
    expect(part("symbol")?.textContent).toBe("/ a_very_long_target_symbol_name_that_cannot_fit");
    expect(part("name")?.style.minWidth).toBe("7ch");
    expect(row.title).toBe("/a/same / a_very_long_target_symbol_name_that_cannot_fit");
  } finally { await done(); }
});

it("keeps the nav icon from shrinking", () => {
  const css = readFileSync(resolve(__dirname, "../styles/index.css"), "utf8");
  expect(css).toMatch(/\.hf-nav-row > \.hf-nav-icon \{\s*display: flex;\s*flex-shrink: 0;/);
});
