import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

const view = readFileSync(new URL("../views/TriageView.tsx", import.meta.url), "utf8");

it("gives the search field two grid cells so its placeholder is not cut off", () => {
  expect(view).toMatch(/<Input style=\{\{ gridColumn: "span 2" \}\} aria-label=\{t\("triage\.searchFindings"\)\}/);
});

it("makes every filter select fill its cell and match the inputs", () => {
  expect(view.match(/<select className=\{FILTER_SELECT_CLASS\}/g)).toHaveLength(3);
  expect(view).toMatch(/const FILTER_SELECT_CLASS = "w-full min-w-0 px-3 py-1\.5 text-12px[^"]*var\(--border-strong\)/);
});
