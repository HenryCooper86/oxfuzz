// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { OtherEngineHarness } from "../components/OtherEngineHarness";
import { otherHarnessEngine } from "../lib/harnessScope";
import { I18nProvider } from "../i18n";
import type { HarnessReviewItem } from "../types";

(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const item = {
  harness_id: "h", target_id: "t", project_root: "/p", target_symbol: "decode_utf8", target_selector: null,
  engine: "AflPlusPlus", language: "C", status: "Promoted",
} as HarnessReviewItem;

it("names the engine of the target's harness only when another engine is selected", () => {
  expect(otherHarnessEngine(item, "decode_utf8", "libfuzzer")).toBe("afl++");
  expect(otherHarnessEngine(item, "decode_utf8", "afl++")).toBeNull();
  // Another target's harness says nothing about this one.
  expect(otherHarnessEngine(item, "parse_number", "libfuzzer")).toBeNull();
  expect(otherHarnessEngine(null, "decode_utf8", "libfuzzer")).toBeNull();
});

it("tells the operator which engine has the approved harness and switches to it", async () => {
  const host = document.createElement("div");
  const root = createRoot(host);
  const onSwitch = vi.fn();
  await act(async () => root.render(<I18nProvider><OtherEngineHarness item={item} target="decode_utf8" engine="libfuzzer" onSwitch={onSwitch} /></I18nProvider>));
  // The Run view said only "(not built)" for libFuzzer.
  expect(host.textContent).toContain("approved harness of this target is built for AFL++");
  expect(host.textContent).toContain("libFuzzer");
  await act(async () => host.querySelector("button")!.click());
  expect(onSwitch).toHaveBeenCalledWith("afl++");
  await act(async () => root.render(<I18nProvider><OtherEngineHarness item={{ ...item, status: "Compiled" }} target="decode_utf8" engine="libfuzzer" onSwitch={onSwitch} /></I18nProvider>));
  expect(host.textContent).toContain("current harness of this target is built for AFL++");
  await act(async () => root.render(<I18nProvider><OtherEngineHarness item={item} target="decode_utf8" engine="afl++" onSwitch={onSwitch} /></I18nProvider>));
  expect(host.textContent).toBe("");
  await act(async () => root.unmount());
});
