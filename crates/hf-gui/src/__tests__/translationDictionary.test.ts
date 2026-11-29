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
  expect(Object.keys(enExtra)).toHaveLength(2076);
  expect(Object.keys(zhExtra)).toHaveLength(2074);
  expect(dictionaryDigest(enExtra)).toBe("0db617e6b5f168e0307c08148b686800a09baf0c779b7f2fd41fc612273650f4");
  expect(dictionaryDigest(zhExtra)).toBe("d8afd6e08acf3331a274327c0457c50c80af2ea1d2cef44a1544d3b62ff9fc0b");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
