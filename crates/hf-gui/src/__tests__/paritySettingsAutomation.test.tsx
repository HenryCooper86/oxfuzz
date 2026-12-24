// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { AutomationView } from "../views/FeatureViews";
import { I18nProvider } from "../i18n";
import { ConfirmContext } from "../providers/confirm";
import { ProjectContext } from "../providers/project";
import { DEFAULT_FUZZING_SETTINGS } from "../lib/fuzzingSettings";

const io = vi.hoisted(() => ({ invoke: vi.fn() }));
vi.mock("../lib", async () => ({ ...await vi.importActual("../lib"), getTransport: () => ({ invoke: io.invoke }) }));
let host: HTMLDivElement;
let root: Root;
let overrideSchedules: unknown[];
beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); vi.useFakeTimers(); localStorage.clear();
  host = document.createElement("div"); document.body.append(host); root = createRoot(host);
  overrideSchedules = [];
  io.invoke.mockReset();
  io.invoke.mockImplementation(async (command: string) => {
    switch (command) {
      case "get_fuzzing_settings": return DEFAULT_FUZZING_SETTINGS;
      case "schedule_targets": return [{ target: "parse", engine: "honggfuzz", language: "c", fit_score: 1 }];
      case "schedule_list": return overrideSchedules;
      case "schedule_history": case "schedule_recovery_list": case "allocation_candidates": return [];
      case "allocation_status": return null;
      case "schedule_concurrency_limits": return { active_fuzz_campaign_limit: 2, scheduler_workflow_dispatch_limit: 10, effective_max_concurrent_fuzz_runs: 2 };
      case "schedule_arm": return { armed: false };
      case "schedule_create": return [];
      default: return null;
    }
  });
});
afterEach(async () => { await act(async () => root.unmount()); host.remove(); vi.useRealTimers(); vi.unstubAllGlobals(); });
async function mount() {
  await act(async () => root.render(<I18nProvider><ProjectContext.Provider value={{
    activeProject: "/project", recentProjects: [], setActiveProject: () => {}, addRecent: () => {}, removeRecent: () => {}, deleteProjectData: async () => {},
  }}><ConfirmContext.Provider value={async () => true}><AutomationView /></ConfirmContext.Provider></ProjectContext.Provider></I18nProvider>));
}
async function pick(comboboxIndexLabel: string, option: string) {
  const trigger = [...host.querySelectorAll<HTMLElement>('[role="combobox"]')].find(item => item.textContent?.includes(comboboxIndexLabel) || item.getAttribute("aria-label") === comboboxIndexLabel)!;
  expect(trigger, comboboxIndexLabel).toBeTruthy();
  await act(async () => trigger.click());
  const item = [...document.querySelectorAll<HTMLElement>('[role="option"]')].find(node => node.textContent === option)!;
  expect(item, option).toBeTruthy();
  await act(async () => item.click());
}
const schedule = () => [...host.querySelectorAll("button")].find(item => item.textContent?.trim() === "Schedule")!;

it("schedules an event trigger with an explicit name", async () => {
  await mount();
  await pick("Interval", "On event");
  await pick("Event", "Run failed");
  const name = host.querySelector<HTMLInputElement>('input[aria-label="Name"]')!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(name, "Alert follow-up");
    name.dispatchEvent(new Event("input", { bubbles: true }));
  });
  await act(async () => schedule().click());
  expect(io.invoke.mock.calls.find(([c]) => c === "schedule_create")?.[1]).toMatchObject({
    name: "Alert follow-up", triggerKind: "event", triggerValue: "run.failed",
  });
});

it("keeps the generated name when the name field is empty", async () => {
  await mount();
  await act(async () => schedule().click());
  expect((io.invoke.mock.calls.find(([c]) => c === "schedule_create")?.[1] as { name: string }).name).toContain(" / ");
});

const field = (label: string) => host.querySelector<HTMLInputElement>(`input[aria-label="${label}"]`)!;
async function type(label: string, value: string) {
  const input = field(label);
  expect(input, label).toBeTruthy();
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}
const created = () => io.invoke.mock.calls.filter(([c]) => c === "schedule_create").map(([, args]) => args);

it("sends the event settings and the hourly limit", async () => {
  await mount();
  await pick("Interval", "On event");
  await type("Debounce (seconds)", "30");
  await type("Filter field", " payload.target ");
  await type("Filter pattern", "parse_*");
  await type("Max runs per hour", "4");
  await act(async () => schedule().click());
  expect(created().at(-1)).toMatchObject({
    debounceSecs: 30, filterField: "payload.target", filterPattern: "parse_*", maxExecutionsPerHour: 4,
  });
});

it("offers event settings only for event triggers and does not send hidden values", async () => {
  await mount();
  await pick("Interval", "On event");
  await type("Debounce (seconds)", "30");
  await type("Filter field", "payload.target");
  await pick("On event", "Interval");
  expect(field("Debounce (seconds)")).toBeNull();
  expect(field("Filter field")).toBeNull();
  await act(async () => schedule().click());
  expect(created().at(-1)).toMatchObject({
    debounceSecs: null, filterField: null, filterPattern: null, maxExecutionsPerHour: null,
  });
});

it.each([["Debounce (seconds)", "-1"], ["Max runs per hour", "1.5"]])("rejects an invalid %s", async (label, value) => {
  await mount();
  await pick("Interval", "On event");
  await type(label, value);
  await act(async () => schedule().click());
  expect(created()).toHaveLength(0);
  expect(host.querySelector('[role="alert"]')).not.toBeNull();
});

it("shows the stored settings in the schedule list", async () => {
  overrideSchedules = [{
    id: "s1", name: "On crash", enabled: true, trigger: "on crash.found", project: "/project", target: null,
    engine: "", lang: "c", duration_secs: 60, max_runs: null, max_total_secs: null, runs_done: 0, secs_done: 0,
    last_fire: null, durability_status: "ready", debounce_secs: 30,
    filter: { field: "payload.target", pattern: "parse_*" }, max_executions_per_hour: 4,
    preview: { state: "waiting_for_event", timezone: "UTC", timezone_fallback: false, next_fires: [], remaining_runs: null, remaining_secs: null },
  }];
  await mount();
  expect(host.textContent).toContain("debounce 30s");
  expect(host.textContent).toContain("only payload.target = parse_*");
  expect(host.textContent).toContain("max 4/h");
});
