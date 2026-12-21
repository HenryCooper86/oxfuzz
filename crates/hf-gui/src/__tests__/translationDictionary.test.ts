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
  expect(dictionaryDigest(enExtra)).toBe("df0d38876c0fc05c4a83813ef7c262bc733b7be32e7f6778058e740dd55efdbc");
  expect(dictionaryDigest(zhExtra)).toBe("39893e83a0f53e3a5f2e9490d9256662b4fc132990624f80782dff7e38453ecb");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
