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
  expect(Object.keys(enExtra)).toHaveLength(2020);
  expect(Object.keys(zhExtra)).toHaveLength(2018);
  expect(dictionaryDigest(enExtra)).toBe("4001420344359f6e2fe0c93c88e21edf66e72e95e005ad2071ab77e69e654299");
  expect(dictionaryDigest(zhExtra)).toBe("053d4e029d2868a14412cdd0b17c8056d69ac8f7c4050da845da72a91fd3eb36");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
