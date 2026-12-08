// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AutomotiveLabPanel } from "../components/AutomotiveLabPanel";
import { I18nProvider } from "../i18n";
import { createHttpTransport } from "../lib/httpTransport";

const io = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock("../lib", () => ({ getTransport: () => ({ invoke: io.invoke }) }));
vi.mock("../lib/transport", () => ({ getTransport: () => ({ invoke: io.invoke }) }));

const digest = (seed: string) => seed.repeat(64);
const observed = (seed: string) => ({
  digest: digest(seed),
  source_operation_id: seed,
  first_observed_at: "2026-11-29T00:00:00Z",
  last_observed_at: "2026-11-29T00:00:00Z",
});
const operation = (id: string, seed: string) => ({
  id,
  operation: "scan_uds",
  started_at: "2026-11-29T00:00:00Z",
  state_signatures: [{ protocol: "uds", digest: digest(seed), observations: {} }],
});

let host: HTMLDivElement;
let root: Root;

beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  localStorage.clear();
  io.invoke.mockReset();
  io.invoke.mockImplementation((command: string) => {
    switch (command) {
      case "automotive_lab_coverage":
        return Promise.resolve({
          observed: [observed("a"), observed("b")],
          expected_total: null,
          model_name: null,
          unreached: [],
        });
      case "automotive_lab_plan":
        return Promise.resolve({ steps: [], refusal: null });
      case "list_automotive_operations":
        return Promise.resolve([operation("one", "a"), operation("two", "b")]);
      default:
        return Promise.reject(new Error(`unexpected ${command}`));
    }
  });
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
  await act(async () =>
    root.render(
      <I18nProvider>
        <AutomotiveLabPanel project="/p" protocol="uds" />
      </I18nProvider>,
    ),
  );
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
});

const button = (label: string) =>
  [...host.querySelectorAll("button")].find((item) => item.textContent?.trim() === label)!;

it("claims nothing about a reset that nobody named", async () => {
  await act(async () => button("Explore states").click());
  expect(io.invoke.mock.calls.map(([command]) => command)).not.toContain("automotive_lab_reset");
  expect(host.textContent).not.toContain("Baseline");
  expect(button("Check reset").disabled).toBe(true);
  expect(button("Before the reset")).toBeDefined();
  expect(button("After the reset")).toBeDefined();
});

it("plans only operations that exist in the chosen mode", async () => {
  const planned = () =>
    io.invoke.mock.calls.filter(([command]) => command === "automotive_lab_plan").at(-1)![1].request
      .operations;
  await act(async () => button("Explore states").click());
  expect(planned()).toEqual(["scan_uds", "execute_replay"]);
  await act(async () => button("Offline capture").click());
  await act(async () => button("Explore states").click());
  expect(planned()).toEqual(["analyze_capture"]);
});

it("sends the flat body the web routes read", async () => {
  // Every lab request failed with 422 in the browser: its body was still
  // wrapped the way the desktop commands take it.
  const fetchMock = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () =>
      new Response("null", { headers: { "content-type": "application/json" } }),
    );
  const transport = createHttpTransport();
  for (const command of ["coverage", "plan", "simulate", "reset"]) {
    await transport.invoke(`automotive_lab_${command}`, { request: { project: "/p" } });
    expect(JSON.parse(String(fetchMock.mock.calls.at(-1)![1]!.body))).toEqual({ project: "/p" });
  }
  fetchMock.mockRestore();
});

it("walks a script typed with the curly quotes macOS substitutes", async () => {
  // The desktop webview turns typed straight quotes into curly ones, which
  // JSON refuses, so a hand-written script failed with a syntax error.
  await act(async () => button("Explore states").click());
  const field = host.querySelector("textarea")!;
  expect(field.getAttribute("spellcheck")).toBe("false");
  expect(field.getAttribute("autocorrect")).toBe("off");
  const typed =
    "{“name”: “uds-session”, “initial_state”: “default”, " +
    "“rules”: []}";
  const setValue = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!;
  await act(async () => {
    setValue.call(field, typed);
    field.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await act(async () => button("Walk the plan").click());
  const simulated = io.invoke.mock.calls.find(([command]) => command === "automotive_lab_simulate");
  expect(simulated?.[1].request.script).toEqual({
    name: "uds-session",
    initial_state: "default",
    rules: [],
  });
});
