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
  expect(Object.keys(enExtra)).toHaveLength(2032);
  expect(Object.keys(zhExtra)).toHaveLength(2030);
  expect(dictionaryDigest(enExtra)).toBe("ea7e60167f178dfc7274c5e440e0e9854e6773891c58e6c36b74878ac30f85f2");
  expect(dictionaryDigest(zhExtra)).toBe("b0500a2291d76de291e8c45b5ab0dada21fb263df58a1e947917a4d374286631");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
