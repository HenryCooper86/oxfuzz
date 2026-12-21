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
  expect(dictionaryDigest(enExtra)).toBe("9ce73ab7e0878957bb04ec5db99434470bed402ad40f2ec63ccf0f81781e9eed");
  expect(dictionaryDigest(zhExtra)).toBe("121c168f37d455b712cac2369a508bb5810b9e268a8d5cab9e7ec7a0aa5c8e6a");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
