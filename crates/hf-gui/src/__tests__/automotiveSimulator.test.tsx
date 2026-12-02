// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AutomotiveLiveMonitor } from "../components/AutomotiveLiveMonitor";
import { AutomotiveSimulatorEnded } from "../components/AutomotiveSimulator";
import { AutomotiveUdsScan } from "../components/AutomotiveUdsScan";
import { I18nProvider } from "../i18n";
import type { AutomotiveSettings } from "../lib/automotive";

const io = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock("../lib", () => ({
  isTauriEnvironment: () => true,
  pickFile: vi.fn(),
  getTransport: () => ({ invoke: io.invoke }),
}));
vi.mock("../lib/transport", () => ({ getTransport: () => ({ invoke: io.invoke }) }));
vi.mock("../components/ui/toastContext", () => ({ useToast: () => ({ toast: vi.fn() }) }));

const settings = {
  enabled: true,
  allowed_modes: ["virtual_can"],
  virtual_interfaces: ["vcan0"],
} as unknown as AutomotiveSettings;

let host: HTMLDivElement;
let root: Root;
const button = (label: string) =>
  [...host.querySelectorAll("button")].find((item) => item.textContent?.trim() === label)!;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  localStorage.clear();
  io.invoke.mockReset();
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});
afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
});

async function mount(simulatorPath: string) {
  await act(async () =>
    root.render(
      <I18nProvider>
        <AutomotiveLiveMonitor
          projectRoot="/p"
          settings={settings}
          protocol="can"
          simulatorPath={simulatorPath}
          onOperation={() => undefined}
        />
        <AutomotiveUdsScan
          projectRoot="/p"
          settings={settings}
          simulatorPath={simulatorPath}
          onOperation={() => undefined}
        />
      </I18nProvider>,
    ),
  );
}

it("keeps the monitor and the scan off an empty bus", async () => {
  await mount("");
  expect(button("Start live capture").disabled).toBe(true);
  expect(button("Scan").disabled).toBe(true);
  expect(host.textContent).toContain("Choose a CAN simulator");
});

it("runs the scan against the chosen simulator and says when it died", async () => {
  await mount("ecu.py");
  io.invoke.mockResolvedValueOnce({
    operation_id: "op",
    result: { result: "uds_scan", data: { mode: "virtual_can", ecus: [] } },
    transcript_sha256: null,
    artifact_dir: "a",
    simulator: { program_sha256: "00", exit_code: 139, output_tail: "fault in ecu" },
  });
  await act(async () => button("Scan").click());
  expect(io.invoke).toHaveBeenCalledWith(
    "automotive_scan_uds",
    expect.objectContaining({ simulatorPath: "ecu.py" }),
  );
  expect(host.textContent).toContain("exit code 139");
  expect(host.textContent).toContain("fault in ecu");
});

it("says nothing about a simulator that ran to the end", async () => {
  await act(async () =>
    root.render(
      <I18nProvider>
        <AutomotiveSimulatorEnded
          outcome={{ program_sha256: "00", exit_code: null, output_tail: "READY" }}
        />
      </I18nProvider>,
    ),
  );
  expect(host.textContent).toBe("");
});

it("sends the chosen capture window and the default when it is left empty", async () => {
  await mount("ecu.py");
  io.invoke.mockResolvedValue({
    operation_id: "op", result: { result: "capture_analysis", data: {} }, transcript_sha256: null, artifact_dir: "a", simulator: null,
  });
  await act(async () => button("Start live capture").click());
  expect(io.invoke.mock.calls[0][1]).not.toHaveProperty("windowSecs");
  const field = host.querySelector<HTMLInputElement>('input[aria-label="Capture window (seconds)"]');
  if (!field) throw new Error("no window field");
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set?.call(field, "12");
    field.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await act(async () => button("Start live capture").click());
  expect(io.invoke.mock.calls[1][1]).toMatchObject({ windowSecs: 12 });
});
