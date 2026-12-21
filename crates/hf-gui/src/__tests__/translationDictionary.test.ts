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
  expect(dictionaryDigest(enExtra)).toBe("c03b5765dedc690021c9dabc46c7dcf28183f66be0123023551bdb32852926d7");
  expect(dictionaryDigest(zhExtra)).toBe("db90445f19ad4af8ce9c7b7e06f06e912c4b9d2099456757ab7d7cdd683342ba");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
