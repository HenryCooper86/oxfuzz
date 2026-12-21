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
  expect(dictionaryDigest(enExtra)).toBe("1cbae5c804590590837029a9b58f4c95facd58b01248a96eb39fbd7125495354");
  expect(dictionaryDigest(zhExtra)).toBe("1878622736393bde91bf17b0fe635cad09e74b1be54203d8c1028e410abe8866");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
