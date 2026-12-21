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
  expect(Object.keys(enExtra)).toHaveLength(2022);
  expect(Object.keys(zhExtra)).toHaveLength(2020);
  expect(dictionaryDigest(enExtra)).toBe("1ea01a4fb8c193bc9c19d6c98c952666767ba198af880582d7bd605691726d91");
  expect(dictionaryDigest(zhExtra)).toBe("02f44ad082921b081f6ac60fd7eed5b7fa761c6a2468ad558d3555d01e9e47b4");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
