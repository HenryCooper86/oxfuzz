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
  expect(dictionaryDigest(enExtra)).toBe("bd702e1cf5daff5d5ada6d985d8657be221847e4a5f9104e0b8c4e38c0774ced");
  expect(dictionaryDigest(zhExtra)).toBe("eb28c0dc6bef4ef50176a65c02e23114728f38ee722bb9992d00825883788841");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
