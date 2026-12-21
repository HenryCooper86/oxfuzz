import { createHash } from "node:crypto";
import { expect, it } from "vitest";
import { enExtra, zhExtra } from "../i18n.extra";

function dictionaryDigest(dictionary: Record<string, string>) {
  const sorted = Object.entries(dictionary).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
  return createHash("sha256").update(JSON.stringify(sorted)).digest("hex");
}

// Captured before deduplicating the shipped translation table. Changing user-facing
// text intentionally requires reviewing and updating these characterization values.
it("preserves every shipped English and Chinese key and value", () => {
  expect(Object.keys(enExtra)).toHaveLength(2028);
  expect(Object.keys(zhExtra)).toHaveLength(2026);
  expect(dictionaryDigest(enExtra)).toBe("cd321abcd23749ec15bd5c52a1799ac854d3fceb08328854045d991f367134a7");
  expect(dictionaryDigest(zhExtra)).toBe("69b0d0643f282a3bab6e976a16bbdd19bc69da5c38bb318c3a3fe3d0276052de");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
