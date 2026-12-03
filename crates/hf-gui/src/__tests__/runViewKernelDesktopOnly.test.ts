import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { enParityRun, zhParityRun } from "../i18n.parityRun";

const run = readFileSync(new URL("../views/RunView.tsx", import.meta.url), "utf8");

// The browser GUI offered the syzkaller engine with its whole form and only
// answered "Syzkaller campaigns are unavailable in web mode" after Launch
// Campaign. A kernel campaign boots VMs on the desktop host, so the browser
// says so before anything is filled in and keeps the button off.
it("tells a browser operator up front that kernel campaigns need the desktop app", () => {
  expect(run).toContain("const kernelNeedsDesktop = isSyz && !isTauriEnvironment();");
  expect(run).toContain('{kernelNeedsDesktop && <p role="note"');
  expect(run).toContain('t("run.kernelDesktopOnly")');
  expect(run).toMatch(/disabled=\{kernelNeedsDesktop \|\| selectionBlocked/);
  expect(enParityRun["run.kernelDesktopOnly"]).toContain("desktop app");
  expect(zhParityRun["run.kernelDesktopOnly"]).toBeTruthy();
});
