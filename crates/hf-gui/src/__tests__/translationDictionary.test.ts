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
  expect(Object.keys(enExtra)).toHaveLength(2012);
  expect(Object.keys(zhExtra)).toHaveLength(2010);
  expect(dictionaryDigest(enExtra)).toBe("5381151026b278df7eb15ba1fa177fc42290ed345fb4f83a7c3fc12b6ee6dca8");
  expect(dictionaryDigest(zhExtra)).toBe("3fcb05319bb43e6d2a057e560c7ce8068b35bbafad1b77a09a49ebc139d9be25");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
