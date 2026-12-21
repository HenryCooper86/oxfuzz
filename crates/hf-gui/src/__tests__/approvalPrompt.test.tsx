// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ApprovalPrompt } from "../components/ApprovalPrompt";
import { I18nProvider } from "../i18n";

// The prompt must be reachable from every view: it is mounted once in the app
// shell and is driven only by the backend's `chat:permission_request` event.
const transport = vi.hoisted(() => ({
  emit: undefined as undefined | ((payload: unknown) => void),
  close: undefined as undefined | ((payload: unknown) => void),
  streams: {} as Record<string, () => void>,
  pending: [] as unknown[],
  invoke: vi.fn(async (...args: unknown[]): Promise<unknown> => (args[0] === "chat_pending_permissions" ? transport.pending : true)),
}));
vi.mock("../lib", () => ({
  getTransport: () => ({
    invoke: transport.invoke,
    listen: async (event: string, handler: (e: { payload: unknown }) => void) => {
      if (event === "chat:permission_request") {
        transport.emit = payload => handler({ payload });
        return () => { transport.emit = undefined; };
      }
      if (event === "chat:permission_closed") {
        transport.close = payload => handler({ payload });
        return () => { transport.close = undefined; };
      }
      if (event === "stream:connected" || event === "stream:lagged") {
        transport.streams[event] = () => handler({ payload: undefined });
        return () => { delete transport.streams[event]; };
      }
      return () => {};
    },
  }),
}));
const toast = vi.hoisted(() => vi.fn());
vi.mock("../components/ui/toastContext", () => ({ useToast: () => ({ toast }) }));

let host: HTMLDivElement; let root: Root;
const request = (id: string, action = "shell: make fuzz") => ({ id, action, reason: "agent wants to build", risk: "critical", timeout_secs: 300 });
const dialog = () => host.querySelector('[role="alertdialog"]');
const button = (label: string) => [...host.querySelectorAll("button")].find(b => b.textContent === label)!;

beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.useFakeTimers();
  transport.invoke.mockClear(); toast.mockClear(); transport.pending = [];
  host = document.createElement("div"); document.body.append(host); root = createRoot(host);
  await act(async () => root.render(<I18nProvider><ApprovalPrompt /></I18nProvider>));
});
afterEach(async () => {
  await act(async () => root.unmount()); host.remove();
  vi.useRealTimers(); vi.unstubAllGlobals();
});

it("shows the action, reason, risk tier, and deadline, with Deny focused", async () => {
  expect(dialog()).toBeNull();
  await act(async () => transport.emit!(request("a")));
  expect(dialog()).not.toBeNull();
  expect(host.textContent).toContain("shell: make fuzz");
  expect(host.textContent).toContain("agent wants to build");
  expect(host.textContent).toContain("Critical");
  expect(host.textContent).toContain("5:00");
  expect(document.activeElement?.textContent).toBe("Deny");
});

it("sends the decision and closes", async () => {
  await act(async () => transport.emit!(request("a")));
  await act(async () => button("Approve").click());
  expect(transport.invoke).toHaveBeenCalledWith("chat_answer_permission", { id: "a", approved: true });
  expect(dialog()).toBeNull();
});

it("queues concurrent requests instead of replacing the first", async () => {
  await act(async () => transport.emit!(request("a", "run libfuzzer for 60s")));
  await act(async () => transport.emit!(request("b", "write host file: /tmp/x")));
  expect(host.textContent).toContain("run libfuzzer for 60s");
  expect(host.textContent).toContain("1 more waiting");
  await act(async () => button("Deny").click());
  expect(transport.invoke).toHaveBeenCalledWith("chat_answer_permission", { id: "a", approved: false });
  expect(host.textContent).toContain("write host file: /tmp/x");
});

it("denies on Escape", async () => {
  await act(async () => transport.emit!(request("a")));
  await act(async () => dialog()!.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true })));
  expect(transport.invoke).toHaveBeenCalledWith("chat_answer_permission", { id: "a", approved: false });
});

it("counts down and drops the prompt once the backend has denied it", async () => {
  await act(async () => transport.emit!(request("a")));
  await act(async () => { vi.advanceTimersByTime(61_000); });
  expect(host.textContent).toContain("3:59");
  await act(async () => { vi.advanceTimersByTime(240_000); });
  expect(dialog()).toBeNull();
  // The backend already denied it on its own timeout; nothing is sent.
  expect(transport.invoke).not.toHaveBeenCalled();
});

it("withdraws a prompt the backend closed, such as one of a stopped chat turn", async () => {
  await act(async () => transport.emit!(request("a", "run libfuzzer for 60s")));
  await act(async () => transport.emit!(request("b", "write host file: /tmp/x")));
  await act(async () => transport.close!({ id: "a" }));
  expect(host.textContent).not.toContain("run libfuzzer for 60s");
  expect(host.textContent).toContain("write host file: /tmp/x");
  await act(async () => transport.close!({ id: "b" }));
  expect(dialog()).toBeNull();
  expect(transport.invoke).not.toHaveBeenCalled();
});

// In web mode a prompt event can be lost: the SSE stream lagged and dropped
// events, or the connection was down when the prompt was announced. The
// backend keeps the waiting prompts; the dialog reads them on reconnect and
// on lag, and only shows them.
it("shows a prompt missed while the event stream was down once it reconnects, without answering it", async () => {
  transport.pending = [request("a", "run libfuzzer for 60s")];
  await act(async () => transport.streams["stream:connected"]());
  expect(transport.invoke).toHaveBeenCalledWith("chat_pending_permissions");
  expect(host.textContent).toContain("run libfuzzer for 60s");
  expect(transport.invoke.mock.calls.map(([command]) => command)).toEqual(["chat_pending_permissions"]);
});

it("adds only the prompts not already shown when the stream lags", async () => {
  await act(async () => transport.emit!(request("a", "run libfuzzer for 60s")));
  transport.pending = [request("a", "run libfuzzer for 60s"), request("b", "write host file: /tmp/x")];
  await act(async () => transport.streams["stream:lagged"]());
  await act(async () => transport.streams["stream:lagged"]());
  expect(host.textContent).toContain("1 more waiting");
  await act(async () => button("Deny").click());
  expect(host.textContent).toContain("write host file: /tmp/x");
  expect(host.textContent).not.toContain("more waiting");
  await act(async () => button("Deny").click());
  expect(dialog()).toBeNull();
});

it("does not bring back a prompt answered or withdrawn before a stale list arrived", async () => {
  await act(async () => transport.emit!(request("a", "run libfuzzer for 60s")));
  await act(async () => transport.emit!(request("b", "write host file: /tmp/x")));
  await act(async () => button("Deny").click());
  await act(async () => transport.close!({ id: "b" }));
  transport.pending = [request("a", "run libfuzzer for 60s"), request("b", "write host file: /tmp/x")];
  await act(async () => transport.streams["stream:lagged"]());
  expect(dialog()).toBeNull();
});

it("closes a prompt that a reconnect read shows is no longer waiting", async () => {
  await act(async () => transport.emit!(request("a", "run libfuzzer for 60s")));
  await act(async () => { vi.advanceTimersByTime(5); });
  transport.pending = [];
  await act(async () => transport.streams["stream:connected"]());
  expect(dialog()).toBeNull();
});

it("tells the user when an answer reaches a request that is no longer pending", async () => {
  transport.invoke.mockImplementationOnce(async () => false);
  await act(async () => transport.emit!(request("a")));
  await act(async () => button("Approve").click());
  expect(dialog()).toBeNull();
  expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "That approval request had already expired and was denied." }));
});

it("keeps only the most recent few hundred settled ids", () => {
  const source = readFileSync(resolve(__dirname, "../components/ApprovalPrompt.tsx"), "utf8");
  expect(source).toContain("SETTLED_CAP = 300");
  expect(source).toContain("settled.current.size > SETTLED_CAP");
});
