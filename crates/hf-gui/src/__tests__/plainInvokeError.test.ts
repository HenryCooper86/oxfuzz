import { expect, it } from "vitest";
import { plainInvokeError } from "../lib/invokeError";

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
