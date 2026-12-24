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
  expect(Object.keys(enExtra)).toHaveLength(2037);
  expect(Object.keys(zhExtra)).toHaveLength(2035);
  expect(dictionaryDigest(enExtra)).toBe("8e0e70f0baa756af4a7b0a32b726435d6c6ff6474c7f28f4abe9b18003774e86");
  expect(dictionaryDigest(zhExtra)).toBe("7195dcba323cad9c58d948c039c390088d96721a8a32921a2c1e443933f3875a");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
