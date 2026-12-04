// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it } from "vitest";
import { useLeaveGuard } from "../hooks/useLeaveGuard";

(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

function Probe({ active }: { active: boolean }) {
  useLeaveGuard(active);
  return null;
}

/** Whether the page asks for confirmation before it unloads. */
function asksBeforeLeaving(): boolean {
  const event = new Event("beforeunload", { cancelable: true });
  window.dispatchEvent(event);
  return event.defaultPrevented;
}

it("asks before the page is left only while the guarded work is running", async () => {
  const host = document.createElement("div");
  const root = createRoot(host);
  await act(async () => root.render(<Probe active={false} />));
  expect(asksBeforeLeaving()).toBe(false);
  // A report is being composed: closing the tab now would lose it silently.
  await act(async () => root.render(<Probe active />));
  expect(asksBeforeLeaving()).toBe(true);
  await act(async () => root.render(<Probe active={false} />));
  expect(asksBeforeLeaving()).toBe(false);
  await act(async () => root.render(<Probe active />));
  await act(async () => root.unmount());
  expect(asksBeforeLeaving()).toBe(false);
});
