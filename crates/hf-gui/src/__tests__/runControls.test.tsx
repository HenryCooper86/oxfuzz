// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ConfirmContext, type ConfirmFn } from "../providers/confirm";
import { ToastContext } from "../components/ui/toastContext";
import { RunHealthPanel } from "../components/RunHealthPanel";
import { StopRunButton } from "../components/StopRunButton";
import type * as LibModule from "../lib";

const mocks = vi.hoisted(() => ({ invoke: vi.fn(), changed: vi.fn() }));
vi.mock("../lib", async (importOriginal) => ({
  ...(await importOriginal<typeof LibModule>()),
  getTransport: () => ({ invoke: mocks.invoke }),
  emitDataChanged: mocks.changed,
}));

const RUN = "10000000-0000-4000-8000-000000000001";
let host: HTMLDivElement;
let root: Root;
const confirm = vi.fn<ConfirmFn>();
const toast = vi.fn();

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  localStorage.clear();
  mocks.invoke.mockReset();
  mocks.changed.mockReset();
  confirm.mockReset().mockResolvedValue(true);
  toast.mockReset();
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
});

async function mount(element: React.ReactElement) {
  await act(async () => root.render(
    <I18nProvider><ToastContext.Provider value={{ toast }}><ConfirmContext.Provider value={confirm}>{element}</ConfirmContext.Provider></ToastContext.Provider></I18nProvider>,
  ));
}
const click = async (label: string) => {
  const found = [...host.querySelectorAll("button")].find((b) => b.textContent?.trim() === label);
  if (!found) throw new Error(`no button ${label}`);
  await act(async () => { found.click(); await new Promise((r) => setTimeout(r, 0)); });
};

describe("run health on demand", () => {
  it("shows the conditions and whether a plateau could be judged", async () => {
    mocks.invoke.mockResolvedValue({
      schema_version: 2, run_id: RUN, plateau_check: { state: "evaluated", window: 5 },
      events: [{ condition: "coverage_plateau", severity: "warning", detail: "Held at 62 edges." }],
    });
    await mount(<RunHealthPanel runId={RUN} />);
    await click("Check run health");
    expect(mocks.invoke).toHaveBeenCalledWith("campaign_health_report", { runId: RUN });
    expect(host.textContent).toContain("Coverage plateau: judged over the last 5 measurements.");
    expect(host.textContent).toContain("Held at 62 edges.");
  });

  it("says when the plateau was not judged and no condition was found", async () => {
    mocks.invoke.mockResolvedValue({
      schema_version: 2, run_id: RUN, plateau_check: { state: "unavailable", reason: "no_coverage_series" }, events: [],
    });
    await mount(<RunHealthPanel runId={RUN} />);
    await click("Check run health");
    expect(host.textContent).toContain("Coverage plateau: not judged (no_coverage_series).");
    expect(host.textContent).toContain("No health conditions.");
  });

  it("reports a failure", async () => {
    mocks.invoke.mockRejectedValue("run not found");
    await mount(<RunHealthPanel runId={RUN} />);
    await click("Check run health");
    expect(host.querySelector('[role="alert"]')?.textContent).toContain("run not found");
  });
});

describe("stopping any active run", () => {
  it("cancels the run after the user confirms", async () => {
    mocks.invoke.mockResolvedValue(1);
    await mount(<StopRunButton runId={RUN} status="Running" />);
    await click("Stop run");
    expect(confirm).toHaveBeenCalledTimes(1);
    expect(mocks.invoke).toHaveBeenCalledWith("cancel_run", { runId: RUN });
    expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Stop requested. The run closes as cancelled." }));
    expect(mocks.changed).toHaveBeenCalled();
  });

  it("does nothing when the user declines", async () => {
    confirm.mockResolvedValue(false);
    await mount(<StopRunButton runId={RUN} status="Running" />);
    await click("Stop run");
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it("says the run was no longer active instead of claiming it stopped", async () => {
    mocks.invoke.mockResolvedValue(0);
    await mount(<StopRunButton runId={RUN} status="Pending" />);
    await click("Stop run");
    expect(toast).toHaveBeenCalledWith({ title: "The run is no longer active; nothing was stopped." });
  });

  it("keeps reporting the stop when the row has already refreshed to finished", async () => {
    mocks.invoke.mockResolvedValue(1);
    await mount(<StopRunButton runId={RUN} status="Running" />);
    await click("Stop run");
    await mount(<StopRunButton runId={RUN} status="Cancelled" />);
    expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: "Stop requested. The run closes as cancelled." }));
    expect(host.querySelector("button")).toBeNull();
  });

  it("is absent on a finished run", async () => {
    await mount(<StopRunButton runId={RUN} status="Done" />);
    expect(host.querySelector("button")).toBeNull();
  });
});
