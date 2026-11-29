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
  expect(dictionaryDigest(enExtra)).toBe("51dce7e499f8a751cadf53053c75a510305fc4693d66705b81d5230275cbc8e7");
  expect(dictionaryDigest(zhExtra)).toBe("0189491d6d73fffd7dcd94682b20cf6a0f6032f616e677ffde578a12c34dce75");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
