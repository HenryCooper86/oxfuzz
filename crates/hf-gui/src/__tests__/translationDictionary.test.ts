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
  expect(Object.keys(enExtra)).toHaveLength(2067);
  expect(Object.keys(zhExtra)).toHaveLength(2065);
  expect(dictionaryDigest(enExtra)).toBe("3ab4fc681b703588feadd4da5f124e1fd662ea0c849da81a7be305451d9bf228");
  expect(dictionaryDigest(zhExtra)).toBe("2be2070d5316a59f6f0385f5c768c7eaf9c0b5d93a392587d3ed2d772eb08a69");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
