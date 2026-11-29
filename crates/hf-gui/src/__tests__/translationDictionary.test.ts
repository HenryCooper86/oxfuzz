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
  expect(Object.keys(enExtra)).toHaveLength(2068);
  expect(Object.keys(zhExtra)).toHaveLength(2066);
  expect(dictionaryDigest(enExtra)).toBe("712a794a139c2c7f10b3eb09b10815ce2c176d30a10b72bd5a7123718fcdbb67");
  expect(dictionaryDigest(zhExtra)).toBe("b8b29e34bd9ba81ff5e574bba94b144a8ff7c28eb2649ecc06412ac99c7929b1");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
