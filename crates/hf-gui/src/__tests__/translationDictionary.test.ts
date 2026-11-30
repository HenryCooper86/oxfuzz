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
  expect(Object.keys(enExtra)).toHaveLength(2021);
  expect(Object.keys(zhExtra)).toHaveLength(2019);
  expect(dictionaryDigest(enExtra)).toBe("2e46e6f92c06386b1850e69093ad17d3b311b2be4e233f9b3ff9edc8ac94ffca");
  expect(dictionaryDigest(zhExtra)).toBe("a9c3a9126a19ab5a77cd3b39346721aa67abce39c243d4465cf0214fc9a75e0d");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
