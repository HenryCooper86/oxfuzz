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
  expect(Object.keys(enExtra)).toHaveLength(2021);
  expect(Object.keys(zhExtra)).toHaveLength(2019);
  expect(dictionaryDigest(enExtra)).toBe("d013ab95980cbb6b4fc289547a23beed5ef309e95402836e34951cc29e62fb26");
  expect(dictionaryDigest(zhExtra)).toBe("871460e9fb95d30defee8ca683aaee6a58e4c3ab971a1a6447b0192909c6889d");
});
it("preserves deliberate missing Chinese entries and existing locale fallback", () => {
  expect(Object.keys(enExtra).filter(key => !(key in zhExtra)).sort()).toEqual(["triage.downloadRepro", "triage.reproSaved"]);
});
