import { expect, it } from "vitest";
import { invokeFailure, plainInvokeError } from "../lib/invokeError";

it("drops the stacked prefixes and the command-line remediation", () => {
  expect(plainInvokeError(new Error(
    "validation error: fuzz smoke failed: harness error: the harness never ran; remediation: pass --no-llm-review",
  ))).toBe("The harness never ran");
});

it("keeps a reason that has nothing to drop", () => {
  expect(plainInvokeError("no provider configured")).toBe("No provider configured");
  expect(plainInvokeError({ code: "busy", message: "a run is active" })).toBe("Busy: a run is active");
});

it("leaves a leading file name as it is spelled", () => {
  expect(plainInvokeError(new Error("harness error: persistent-png.c does not build"))).toBe("persistent-png.c does not build");
});

it("never returns an empty reason", () => {
  expect(plainInvokeError(new Error("validation error: "))).not.toBe("");
});

it("drops the lead word of an internal error and keeps the full text", () => {
  expect(invokeFailure(new Error("internal: mkdir /work/fuzz/corpus: File exists (os error 17)"))).toEqual({
    message: "Mkdir /work/fuzz/corpus: File exists (os error 17)",
    detail: "internal: mkdir /work/fuzz/corpus: File exists (os error 17)",
  });
});

it("shows the missing model review without the command-line opt-in", () => {
  expect(plainInvokeError(new Error(
    "validation error: fuzz smoke failed: provider error: harness execution requires an independent LLM review, "
    + "but no LLM provider is configured; configure a provider, or skip the model review; "
    + "remediation: pass --no-llm-review, or set harness.allow_unreviewed_smoke = true, to skip it",
  ))).toBe(
    "Harness execution requires an independent LLM review, but no LLM provider is configured; "
    + "configure a provider, or skip the model review",
  );
});

it("pairs the plain reason with the full text, which is null when nothing was dropped", () => {
  expect(invokeFailure(new Error("harness error: the harness never ran; remediation: pass --no-llm-review"))).toEqual({
    message: "The harness never ran",
    detail: "harness error: the harness never ran; remediation: pass --no-llm-review",
  });
  // A capital letter is not something left out.
  expect(invokeFailure("no provider configured")).toEqual({ message: "No provider configured", detail: null });
});

it("gives a failure of many lines its first line as the reason, and all of it as the full text", () => {
  const full = "harness error: compile failed (exit 1): /work/fuzz.js:44\n\n\n\nSyntaxError: Unexpected end of input\n"
    + "    at wrapSafe (node:internal/modules/cjs/loader:1861:18)\n\nNode.js v24.22.3";
  expect(invokeFailure(new Error(full))).toEqual({
    message: "Compile failed (exit 1): /work/fuzz.js:44",
    detail: full,
  });
});

it("takes the next line too when the first one ends with a colon", () => {
  expect(invokeFailure(new Error(
    "harness error: compile failed (exit 1): \nharness.c:12:5: error: unknown type name 'frame_t'\n   12 |     frame_t frame;",
  )).message).toBe("Compile failed (exit 1): harness.c:12:5: error: unknown type name 'frame_t'");
});
