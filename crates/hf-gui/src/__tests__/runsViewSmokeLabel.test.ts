import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { enGui, zhGui } from "../i18n.gui";

const runs = readFileSync(new URL("../views/RunsView.tsx", import.meta.url), "utf8");

// A harness smoke test is listed in Run History beside campaigns. Its row was
// indistinguishable from a campaign's, so it was picked for comparisons that
// only campaigns support.
it("labels a smoke run in its Run History row", () => {
  expect(runs).toContain('{r.kind.toLowerCase() === "smoke" && <span className="text-xs shrink-0 text-text-muted">{t("gui.runKindSmoke")}</span>}');
  expect(enGui["gui.runKindSmoke"]).toBe("Smoke test");
  expect(zhGui["gui.runKindSmoke"]).toBeTruthy();
});
