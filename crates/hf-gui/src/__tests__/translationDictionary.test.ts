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
  expect(Object.keys(enExtra)).toHaveLength(2035);
  expect(Object.keys(zhExtra)).toHaveLength(2033);
  expect(dictionaryDigest(enExtra)).toBe("75ef6648c832f3030e79b739226ae07c8d6e2f8e1cbf63f363b0dc08ce8c5447");
  expect(dictionaryDigest(zhExtra)).toBe("00d3b496d8c2623fb7e55da304d05d6c5eca08f579131a754f53f61a519d7686");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
