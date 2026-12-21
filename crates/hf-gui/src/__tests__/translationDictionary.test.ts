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
  expect(Object.keys(enExtra)).toHaveLength(2027);
  expect(Object.keys(zhExtra)).toHaveLength(2025);
  expect(dictionaryDigest(enExtra)).toBe("0888b9acbfe62cb13aa14d577158b932ae59d81e6437f5148e3696bdfb8e95bf");
  expect(dictionaryDigest(zhExtra)).toBe("6ce3429057166d658432f25723d4387b609723f118c51a4d8a749c3203c801fe");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
