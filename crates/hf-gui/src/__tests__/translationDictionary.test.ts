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
  expect(Object.keys(enExtra)).toHaveLength(2018);
  expect(Object.keys(zhExtra)).toHaveLength(2016);
  expect(dictionaryDigest(enExtra)).toBe("2a32fe57f363f6212eb7fc29d6d6db2b3ee99ce7e1bf940a61af8d26b6a9169a");
  expect(dictionaryDigest(zhExtra)).toBe("ef8b928f3856150af83c3fe1edfbd1c1b272f189f5230d9b56769c911a06ddc6");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
