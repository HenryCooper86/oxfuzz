import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { enExtra, zhExtra } from "../i18n.extra";

const source = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

it("routes the status bar, header and sidebar chrome strings through the dictionary", () => {
  expect(source("../components/StatusBar.tsx")).not.toMatch(/Fuzzing: \{|LLM spend this session/);
  expect(source("../components/Header.tsx")).not.toContain('"Toggle sidebar"');
  expect(source("../components/Sidebar.tsx")).not.toContain('title="Open DefectDojo');
  for (const key of ["status.fuzzing", "status.llmSpend", "header.toggleSidebar", "sidebar.openDefectDojo", "ui.viewError", "ui.reloadView"]) {
    expect(enExtra[key], key).toBeTruthy();
    expect(zhExtra[key], key).toBeTruthy();
  }
});

it("has no unused provider 'Active' key and no dead PanelShell title", () => {
  expect(enExtra["settings.providers.active"]).toBeUndefined();
  expect(zhExtra["settings.providers.active"]).toBeUndefined();
  expect(source("../App.tsx")).not.toMatch(/<PanelShell title=/);
});

it("lets the side panels shrink with the window instead of a fixed 320 px", () => {
  const app = source("../App.tsx");
  expect(app).toContain('width: "clamp(220px, 30vw, 320px)"');
  expect(app).not.toContain('width: "320px"');
});
