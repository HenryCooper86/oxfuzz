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
  expect(Object.keys(enExtra)).toHaveLength(2019);
  expect(Object.keys(zhExtra)).toHaveLength(2017);
  expect(dictionaryDigest(enExtra)).toBe("99bf5a7a37bbbe6bc11b3a7a7cb0048cc01a24c3943653bd42be5bea957a681c");
  expect(dictionaryDigest(zhExtra)).toBe("872be8b72052ee210a5c924a1c77e77c6c954e6a8efec736f613bab4615d78f4");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
