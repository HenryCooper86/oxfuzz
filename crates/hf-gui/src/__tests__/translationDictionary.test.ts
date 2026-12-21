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
  expect(Object.keys(enExtra)).toHaveLength(2030);
  expect(Object.keys(zhExtra)).toHaveLength(2028);
  expect(dictionaryDigest(enExtra)).toBe("69177b2a82e2b598936534bb20fb133dba5e6833f8bd3fa3686e1e8d6fb3db8c");
  expect(dictionaryDigest(zhExtra)).toBe("bc57d06a34f91f3a228e17fb3bc4d0b71e34a3624bbb67c36e97a6dc8fe30ba6");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
