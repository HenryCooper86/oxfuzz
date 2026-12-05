// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { SandboxSetup } from "../components/wizard/SandboxSetup";
import { I18nProvider } from "../i18n";

const mocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  listen: vi.fn(),
  desktop: true,
}));
vi.mock("../lib", () => ({
  getTransport: () => ({ invoke: mocks.invoke, listen: mocks.listen }),
  isTauriEnvironment: () => mocks.desktop,
}));
vi.mock("../providers/prefs", () => ({ usePrefs: () => ({ sandboxArch: "linux/arm64" }) }));

const notReady = { runtime_ready: false, status: { docker: false, sandbox_image: false } };
let cleanup = async () => {};
let handler: ((event: { payload: { message: string } }) => void) | undefined;
const unlisten = vi.fn();
let finishEnsure: (() => void) | undefined;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  handler = undefined;
  finishEnsure = undefined;
  unlisten.mockReset();
  mocks.desktop = true;
  mocks.listen.mockReset().mockImplementation(async (event: string, callback: typeof handler) => {
    if (event === "docker:status") handler = callback;
    return unlisten;
  });
  mocks.invoke.mockReset().mockImplementation((command: string) => {
    if (command === "setup_readiness") return Promise.resolve(notReady);
    if (command === "ensure_docker") return new Promise<void>(resolve => { finishEnsure = resolve; });
    return Promise.resolve(undefined);
  });
});
afterEach(async () => { await cleanup(); cleanup = async () => {}; vi.unstubAllGlobals(); });

async function mount() {
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  cleanup = async () => { await act(async () => root.unmount()); host.remove(); };
  await act(async () => root.render(<I18nProvider><SandboxSetup /></I18nProvider>));
  return host;
}
const prepare = async (host: HTMLElement) => {
  const button = [...host.querySelectorAll("button")].find(b => b.textContent === "Prepare sandbox");
  await act(async () => button!.click());
};

it("shows the latest docker:status message while the sandbox is prepared and unsubscribes after", async () => {
  const host = await mount();
  await prepare(host);
  expect(handler).toBeDefined();
  await act(async () => handler!({ payload: { message: "Starting Docker Desktop" } }));
  expect(host.textContent).toContain("Starting Docker Desktop");
  await act(async () => handler!({ payload: { message: "Loading the sandbox image" } }));
  expect(host.textContent).toContain("Loading the sandbox image");
  expect(host.textContent).not.toContain("Starting Docker Desktop");
  expect(unlisten).not.toHaveBeenCalled();
  await act(async () => finishEnsure!());
  expect(unlisten).toHaveBeenCalledTimes(1);
});

it("unsubscribes when the component unmounts during the call", async () => {
  const host = await mount();
  await prepare(host);
  await cleanup();
  cleanup = async () => {};
  expect(unlisten).toHaveBeenCalledTimes(1);
});

it("does not listen in web mode", async () => {
  mocks.desktop = false;
  await mount();
  expect(mocks.listen).not.toHaveBeenCalled();
});
