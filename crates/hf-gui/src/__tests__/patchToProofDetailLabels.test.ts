import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { enExtra, zhExtra } from "../i18n.extra";
import { enGui, zhGui } from "../i18n.gui";

const workflow = readFileSync(
  new URL("../../../hf-service/src/remediation_workflow.rs", import.meta.url),
  "utf8",
);
const PREFIX = "patchToProof.detail.";

// Every detail code the verification workflow can record, read from its source:
// the literal codes of the stage constructors, the changed-binary constant, and
// each stage of an execution that proved nothing joined with each reason.
function emittedCodes(): string[] {
  const codes = new Set<string>();
  for (const match of workflow.matchAll(/\b(?:passed|failed|inconclusive|skipped)\("([a-z_]+)"/g)) {
    codes.add(match[1]);
  }
  for (const match of workflow.matchAll(/const [A-Z_]+: &str = "(patched_binary_[a-z_]+)";/g)) {
    codes.add(match[1]);
  }
  const reasons = [...workflow.matchAll(/format!\("\{stage\}(_[a-z_]+)"\)/g)].map(match => match[1]);
  const stages = [...workflow.matchAll(/\.detail\("([a-z_]+)"\)/g)].map(match => match[1]);
  for (const stage of stages) {
    for (const reason of reasons) codes.add(`${stage}${reason}`);
  }
  return [...codes].sort();
}

function labelled(dictionaries: Record<string, string>[]): string[] {
  return dictionaries
    .flatMap(dictionary => Object.keys(dictionary))
    .filter(key => key.startsWith(PREFIX))
    .map(key => key.slice(PREFIX.length))
    .sort();
}

// The panel shows a raw code when it has no label for it. Most codes had
// none: the labels were keyed by names the workflow never recorded.
it("labels exactly the detail codes the verification workflow records", () => {
  const codes = emittedCodes();
  expect(codes.length).toBeGreaterThan(25);
  expect(labelled([enExtra, enGui])).toEqual(codes);
  expect(labelled([zhExtra, zhGui])).toEqual(codes);
});
