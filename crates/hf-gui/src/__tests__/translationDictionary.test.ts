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
  expect(Object.keys(enExtra)).toHaveLength(2022);
  expect(Object.keys(zhExtra)).toHaveLength(2020);
  expect(dictionaryDigest(enExtra)).toBe("eb879a554e3c29da674eb84ae546bdd3fca09fdc88ed9584e62a29888eca72e9");
  expect(dictionaryDigest(zhExtra)).toBe("c975a039614a3c1049496d88e62695f17e8ef46e8e5af125b8833a67addbf9ea");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
