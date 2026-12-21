// @vitest-environment jsdom
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ProjectProvider } from "../providers/ProjectContext";
import { TargetProvider } from "../providers/TargetContext";
import { PipelineProvider } from "../providers/PipelineContext";
import { RunOutputProvider } from "../providers/RunOutputContext";
import { RunStatusProvider } from "../providers/RunStatusContext";
import { ToastProvider } from "../components/ui/Toast";
import { RunView } from "../views/RunView";

const invoke = vi.hoisted(() => vi.fn());
vi.mock("../lib", async () => ({ ...await vi.importActual("../lib"), getTransport: () => ({ invoke, listen: async () => () => {} }) }));

let cleanup = async () => {};
afterEach(async () => { await cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

async function summaryLine(selection: Record<string, unknown>) {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  localStorage.clear();
  localStorage.setItem("hf_locale", "en");
  localStorage.setItem("hf_active_project", "/project");
  localStorage.setItem("hf_recent_projects", JSON.stringify(["/project"]));
  localStorage.setItem("hf_target_selection_v1", JSON.stringify({ "/project": selection }));
  invoke.mockReset();
  invoke.mockImplementation(async (command: string) => {
    if (command === "get_fuzzing_settings") return { collect_function_coverage: false, enabled_engines: ["libfuzzer"], default_engine: "libfuzzer", default_duration_secs: 60, sandbox: { max_mem_mb: 2048, max_cpus: 1, max_duration_secs: 7200 } };
    if (command === "system_status_cmd") return { docker: true, sandbox_image: true };
    if (command === "artifact_summary") return { harness_built: false };
    if (command === "campaign_health_events") return { events: [], next_cursor: null };
    return [];
  });
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  cleanup = async () => { await act(async () => root.unmount()); host.remove(); };
  await act(async () => root.render(
    <I18nProvider><ProjectProvider><TargetProvider><PipelineProvider><RunStatusProvider><ToastProvider><RunOutputProvider><RunView /></RunOutputProvider></ToastProvider></RunStatusProvider></PipelineProvider></TargetProvider></ProjectProvider></I18nProvider>,
  ));
  await act(async () => { await new Promise(resolve => setTimeout(resolve, 20)); });
  const section = host.querySelector('section[aria-label="Starting this campaign"]');
  expect(section, host.textContent ?? "").not.toBeNull();
  return section!.querySelectorAll("p")[1].textContent;
}

it("names the project and engine without an empty place for a target not chosen yet", async () => {
  expect(await summaryLine({ target: "", engine: "libfuzzer", lang: "c", compiled: false })).toBe("/project · libFuzzer");
});

it("names the chosen target between the project and the engine", async () => {
  expect(await summaryLine({ target: "parse", engine: "libfuzzer", lang: "c", compiled: false })).toBe("/project · parse · libFuzzer");
});
