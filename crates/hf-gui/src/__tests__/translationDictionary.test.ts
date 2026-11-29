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
  expect(Object.keys(enExtra)).toHaveLength(2081);
  expect(Object.keys(zhExtra)).toHaveLength(2079);
  expect(dictionaryDigest(enExtra)).toBe("cbcc7ae5098a99c1c08c7457ddea8cdf40a36a4e1baef26ce5a4cd8721d8e824");
  expect(dictionaryDigest(zhExtra)).toBe("a0fb81f3781ab8fb872eeeb262bb91268e07eb3b187b3a0c02af35f8b5bca3e6");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
