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
  expect(Object.keys(enExtra)).toHaveLength(2075);
  expect(Object.keys(zhExtra)).toHaveLength(2073);
  expect(dictionaryDigest(enExtra)).toBe("b2779a0595a70e1a1f19fcbca0a21cac80fe8cb0df9a07c31e468f44d2bc3ed4");
  expect(dictionaryDigest(zhExtra)).toBe("49c5f2671170ec515d7c81a54d6b85750e509fc120a38bcd6000e8cc3b822851");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
