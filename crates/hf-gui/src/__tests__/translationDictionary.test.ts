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
  expect(Object.keys(enExtra)).toHaveLength(2046);
  expect(Object.keys(zhExtra)).toHaveLength(2044);
  expect(dictionaryDigest(enExtra)).toBe("71825ef2daebc40d8d66efe25d5e596048aa2be9eadb0abb958ce8b6c740f358");
  expect(dictionaryDigest(zhExtra)).toBe("1f091a9736416b58db621c06344e17b7ab941631559c91bc1edc2893d6edfc72");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
