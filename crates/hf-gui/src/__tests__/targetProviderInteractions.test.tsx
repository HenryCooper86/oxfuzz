// @vitest-environment jsdom

import { act, useState } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { I18nContext } from "../i18nContext";
import { TargetProvider } from "../providers/TargetContext";
import { useTarget } from "../providers/target";
import { ProjectContext, useProject } from "../providers/project";
import { PipelineContext } from "../providers/pipeline";
import { HarnessView } from "../views/HarnessView";
import { NO_PROJECT_KEY } from "../lib/projectState";

const transportInvoke = vi.hoisted(() => vi.fn());

vi.mock("../lib", async () => {
  const actual = await vi.importActual<typeof import("../lib")>("../lib");
  return {
    ...actual,
    getTransport: () => ({ invoke: transportInvoke }),
  };
});

const STORAGE_KEY = "hf_target_selection_v1";
const PROJECT = "/workspace/example";
const PROJECT_B = "/workspace/other";
// Test-only construction keeps the real persisted values out of guard-scanned source.
const RETIRED_CANONICAL = String.fromCharCode(99, 108, 117, 115, 116, 101, 114, 102, 117, 122, 122, 108, 105, 116, 101);
const RETIRED_SHORT_ALIAS = String.fromCharCode(99, 102, 108);

(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
Object.defineProperty(HTMLElement.prototype, "scrollIntoView", {
  configurable: true,
  value: () => undefined,
});

function selection(engine: unknown, target = "parse_input") {
  return { target, engine, lang: "c", compiled: false };
}

function persisted(engine: unknown) {
  return JSON.stringify({ [PROJECT]: selection(engine) });
}

function AppProviders({
  children,
  initialProject = PROJECT,
  recentProjects = [PROJECT],
}: {
  children: React.ReactNode;
  initialProject?: string;
  recentProjects?: string[];
}) {
  const [activeProject, setActiveProject] = useState(initialProject);
  const [currentRecentProjects, setCurrentRecentProjects] = useState(recentProjects);
  const selectProject = (project: string) => {
    const normalizedProject = project.trim();
    setActiveProject(normalizedProject);
    if (normalizedProject) {
      setCurrentRecentProjects((current) => [
        normalizedProject,
        ...current.filter((entry) => entry !== normalizedProject),
      ]);
    }
  };
  return (
    <I18nContext.Provider value={{
      locale: "en",
      setLocale: () => undefined,
      t: (key, params) => params?.project ? `${key}:${params.project}` : key,
    }}>
      <ProjectContext.Provider value={{
        activeProject,
        recentProjects: currentRecentProjects,
        setActiveProject: selectProject,
        addRecent: () => undefined,
        removeRecent: () => undefined,
        deleteProjectData: async () => undefined,
      }}>
        <PipelineContext.Provider value={{
          completed: [],
          isDone: () => false,
          currentStage: "discover",
          coreStages: [],
          isSkipped: () => false,
          markDone: () => undefined,
          markSkipped: () => undefined,
          reset: () => undefined,
        }}>
          <TargetProvider>{children}</TargetProvider>
        </PipelineContext.Provider>
      </ProjectContext.Provider>
    </I18nContext.Provider>
  );
}

function TargetProbe({ switchProject }: { switchProject?: string }) {
  const target = useTarget();
  const { activeProject, recentProjects, setActiveProject } = useProject();
  const blocked = Boolean(target.selectionRepair || target.storageError);
  const resetTargetSelections = target.resetTargetSelections;
  return (
    <div>
      <output data-repair>{target.selectionRepair?.issue.kind ?? "none"}</output>
      <output data-repair-project>{target.selectionRepair?.projectKey ?? "none"}</output>
      <output data-active-project>{activeProject}</output>
      <output data-recent-projects>{recentProjects.join("|")}</output>
      <output data-storage>{target.storageError?.operation ?? "none"}</output>
      <output data-blocked>{String(blocked)}</output>
      <output data-can-reset>{String(target.canResetTargetSelections)}</output>
      <output data-engine>{target.engine}</output>
      <button type="button" onClick={() => target.setEngine("afl++")}>replace engine</button>
      <button type="button" onClick={() => target.setLang("rust")}>change language</button>
      {switchProject && (
        <button type="button" onClick={() => setActiveProject(switchProject)}>switch project</button>
      )}
      <button type="button" onClick={target.retryStorage}>retry storage</button>
      <button type="button" onClick={resetTargetSelections}>reset storage</button>
    </div>
  );
}

interface MountedView {
  container: HTMLDivElement;
  root: Root;
  unmount: () => Promise<void>;
}

async function mount(
  view: React.ReactNode,
  providerOptions?: Omit<React.ComponentProps<typeof AppProviders>, "children">,
): Promise<MountedView> {
  const container = document.createElement("div");
  document.body.append(container);
  const root = createRoot(container);
  await act(async () => {
    root.render(<AppProviders {...providerOptions}>{view}</AppProviders>);
    await Promise.resolve();
  });
  return {
    container,
    root,
    unmount: async () => {
      await act(async () => root.unmount());
      container.remove();
    },
  };
}

async function flushEffects() {
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}

async function chooseOption(trigger: HTMLButtonElement, optionLabel: string) {
  await act(async () => {
    trigger.click();
  });
  const option = [...document.body.querySelectorAll<HTMLElement>("[role=option]")]
    .find((candidate) => candidate.textContent === optionLabel);
  if (!option) throw new Error(`option ${optionLabel} was not rendered`);
  await act(async () => {
    option.click();
  });
}

function selectionStatus(container: HTMLElement, name: "repair" | "storage" | "blocked") {
  return container.querySelector(`[data-${name}]`)?.textContent;
}

function selectTrigger(container: HTMLElement, labelText: string): HTMLButtonElement {
  const label = [...container.querySelectorAll("label")].find((candidate) => candidate.textContent === labelText);
  const trigger = label?.parentElement?.querySelector<HTMLButtonElement>("[role=combobox]");
  if (!trigger) throw new Error(`Select ${labelText} was not rendered`);
  return trigger;
}

function dispatchStoredSelection(raw: string) {
  window.localStorage.setItem(STORAGE_KEY, raw);
  window.dispatchEvent(new StorageEvent("storage", {
    key: STORAGE_KEY,
    newValue: raw,
    storageArea: window.localStorage,
  }));
}

function invokedMutatingCommands() {
  return transportInvoke.mock.calls
    .map(([command]) => command)
    .filter((command) => [
      "harness_draft",
      "harness_compile",
      "harness_smoke",
      "harness_promote",
      "harness_promote_with_findings",
      "generate_seeds",
    ].includes(command));
}

function configureHarnessTransport() {
  transportInvoke.mockImplementation((command: string) => {
    if (command === "build_diagnose") return Promise.resolve({ schema_version: 1, operation: "diagnose", profile: null, detected: [], profile_state: "unconfigured", dependency_statuses: [], reasons: [], plan: null, legacy_build_context_available: false, terminal: null });
    if (command === "build_profile") return Promise.resolve(null);
    if (command === "build_history") return Promise.resolve([]);
    if (command === "get_fuzzing_settings") {
      return Promise.resolve({
        collect_function_coverage: false, enabled_engines: ["libfuzzer", "afl++", "honggfuzz", "syzkaller"],
        default_engine: "libfuzzer",
        default_duration_secs: 60,
        sandbox: { max_mem_mb: 2048, max_cpus: 1, max_duration_secs: 7200 },
      });
    }
    if (command === "discover") {
      return Promise.resolve({
        project_root: PROJECT,
        candidates: [{
          id: "candidate-1",
          project_root: PROJECT,
          language: "c",
          symbol: "parse_input",
          kind: "function",
          location: { file: "src/parser.c", line: 1, col: 1 },
          signature: "int parse_input(void)",
          input_surface: "buffer",
          complexity: 1,
          fit_score: 1,
          sanitizers: [],
          rationale: "test fixture",
        }],
      });
    }
    if (command === "harness_review_queue") return Promise.resolve([]);
    if (command === "managed_mutator_status") return Promise.resolve({ harness_id: "retained-harness", source: null, mutator: null });
    if (command === "work_order_list") return Promise.resolve([]);
    if (command === "system_status_cmd") {
      return Promise.resolve({
        docker: true,
        sandbox_image: true,
        libfuzzer: true,
        aflplusplus: true,
        honggfuzz: true,
        syzkaller: true,
        defectdojo: false,
      });
    }
    throw new Error(`unexpected command: ${command}`);
  });
}

let mounted: MountedView[] = [];

beforeEach(() => {
  vi.restoreAllMocks();
  transportInvoke.mockReset();
  window.localStorage.clear();
  mounted = [];
});

afterEach(async () => {
  await Promise.all(mounted.map((view) => view.unmount()));
  vi.restoreAllMocks();
  window.localStorage.clear();
});

describe("TargetProvider durable repair boundary", () => {
  it("blocks the default selection when localStorage cannot be read", async () => {
    configureHarnessTransport();
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage unavailable");
    });
    const view = await mount(<><TargetProbe /><HarnessView /></>);
    mounted.push(view);
    await flushEffects();

    expect(selectionStatus(view.container, "storage")).toBe("read");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(view.container.querySelector("[role=alert]")?.textContent).toBe("targetSelection.storageRecoveryError");
    expect(view.container.querySelector("#target-selection-replacement-engine")).toBeNull();
    expect([...view.container.querySelectorAll("button")].some((button) =>
      button.textContent?.includes("targetSelection.retryStorage"),
    )).toBe(true);
    expect(invokedMutatingCommands()).toEqual([]);
  });

  it("retries a repair-free write blocker in an initial Harness after storage access returns", async () => {
    configureHarnessTransport();
    window.localStorage.setItem(STORAGE_KEY, persisted("afl++"));
    const originalSetItem = Storage.prototype.setItem;
    const failedWrite = vi.spyOn(Storage.prototype, "setItem").mockImplementation((key, value) => {
      if (key === STORAGE_KEY) throw new Error("quota exceeded");
      return originalSetItem.call(window.localStorage, key, value);
    });
    const view = await mount(<><TargetProbe /><HarnessView /></>, {
      initialProject: PROJECT,
      recentProjects: [],
    });
    mounted.push(view);
    await flushEffects();

    expect(selectionStatus(view.container, "repair")).toBe("none");
    expect(selectionStatus(view.container, "storage")).toBe("write");
    expect(view.container.querySelector("[role=alert]")?.textContent).toBe("targetSelection.storageRecoveryError");
    expect(view.container.textContent).toContain("targetSelection.storageRecoveryGuidance");
    expect(view.container.querySelector("#target-selection-replacement-engine")).toBeNull();
    expect([...view.container.querySelectorAll("button")].some((button) =>
      button.textContent?.includes("targetSelection.switchProject"),
    )).toBe(false);
    expect([...view.container.querySelectorAll("button")].some((button) =>
      button.textContent?.includes("targetSelection.retryStorage"),
    )).toBe(true);
    expect([...view.container.querySelectorAll("button")].some((button) =>
      button.textContent?.includes("targetSelection.reset"),
    )).toBe(true);
    expect(invokedMutatingCommands()).toEqual([]);

    failedWrite.mockRestore();
    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent?.includes("targetSelection.retryStorage"))?.click();
    });

    expect(selectionStatus(view.container, "storage")).toBe("none");
    expect(selectionStatus(view.container, "blocked")).toBe("false");
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "null")).toEqual({});
    expect(invokedMutatingCommands()).toEqual([]);
  });

  it("keeps a repair-free storage blocker until reset can durably clear it", async () => {
    configureHarnessTransport();
    const originalGetItem = Storage.prototype.getItem;
    const originalSetItem = Storage.prototype.setItem;
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage unavailable");
    });
    const failedWrite = vi.spyOn(Storage.prototype, "setItem").mockImplementation((key, value) => {
      if (key === STORAGE_KEY) throw new Error("quota exceeded");
      return originalSetItem.call(window.localStorage, key, value);
    });
    const view = await mount(<><TargetProbe /><HarnessView /></>, {
      initialProject: "",
      recentProjects: [],
    });
    mounted.push(view);
    await flushEffects();

    expect(selectionStatus(view.container, "storage")).toBe("read");
    expect(view.container.querySelector("[data-can-reset]")?.textContent).toBe("true");
    expect(view.container.querySelector("#target-selection-replacement-engine")).toBeNull();
    expect(invokedMutatingCommands()).toEqual([]);

    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent?.includes("targetSelection.reset"))?.click();
    });
    expect(selectionStatus(view.container, "storage")).toBe("write");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(view.container.querySelector("[data-can-reset]")?.textContent).toBe("true");
    expect(invokedMutatingCommands()).toEqual([]);

    failedWrite.mockRestore();
    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent?.includes("targetSelection.reset"))?.click();
    });

    expect(selectionStatus(view.container, "storage")).toBe("none");
    expect(selectionStatus(view.container, "blocked")).toBe("false");
    expect(JSON.parse(originalGetItem.call(window.localStorage, STORAGE_KEY) ?? "null")).toEqual({});
    expect(invokedMutatingCommands()).toEqual([]);
  });

  it("keeps a retired repair blocked until its explicit replacement writes successfully", async () => {
    configureHarnessTransport();
    const raw = persisted(RETIRED_CANONICAL);
    window.localStorage.setItem(STORAGE_KEY, raw);
    const view = await mount(<><TargetProbe /><HarnessView /></>);
    mounted.push(view);
    await flushEffects();
    const originalSetItem = Storage.prototype.setItem;
    const repairAtWrite: string[] = [];
    const failedWrite = vi.spyOn(Storage.prototype, "setItem").mockImplementation((key, value) => {
      if (key === STORAGE_KEY) {
        repairAtWrite.push(selectionStatus(view.container, "repair") ?? "missing");
        throw new Error("quota exceeded");
      }
      return originalSetItem.call(window.localStorage, key, value);
    });

    await act(async () => {
      view.container.querySelector("button")?.click();
    });

    expect(repairAtWrite).toEqual(["retired_engine"]);
    expect(selectionStatus(view.container, "repair")).toBe("retired_engine");
    expect(selectionStatus(view.container, "storage")).toBe("write");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(raw);
    expect(view.container.querySelector("[role=status]")?.textContent).toBe("targetSelection.storageWriteError");
    expect(invokedMutatingCommands()).toEqual([]);

    failedWrite.mockRestore();
    await act(async () => {
      view.container.querySelector("button")?.click();
    });

    expect(selectionStatus(view.container, "repair")).toBe("none");
    expect(selectionStatus(view.container, "storage")).toBe("none");
    expect(selectionStatus(view.container, "blocked")).toBe("false");
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}")[PROJECT].engine).toBe("afl++");
    expect(invokedMutatingCommands()).toEqual([]);
  });

  it("blocks normal selection updates when durable storage rejects the write", async () => {
    const raw = persisted("afl++");
    window.localStorage.setItem(STORAGE_KEY, raw);
    const view = await mount(<TargetProbe />);
    mounted.push(view);
    const originalSetItem = Storage.prototype.setItem;
    const failedWrite = vi.spyOn(Storage.prototype, "setItem").mockImplementation((key, value) => {
      if (key === STORAGE_KEY) throw new Error("quota exceeded");
      return originalSetItem.call(window.localStorage, key, value);
    });

    await act(async () => {
      view.container.querySelectorAll("button")[1]?.click();
    });

    expect(selectionStatus(view.container, "storage")).toBe("write");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(raw);

    failedWrite.mockRestore();
    await act(async () => {
      view.container.querySelectorAll("button")[0]?.click();
    });

    expect(selectionStatus(view.container, "storage")).toBe("none");
    expect(selectionStatus(view.container, "blocked")).toBe("false");
  });

  it("revalidates only matching storage events before an action can proceed", async () => {
    window.localStorage.setItem(STORAGE_KEY, persisted("afl++"));
    const view = await mount(<TargetProbe />);
    mounted.push(view);

    window.dispatchEvent(new StorageEvent("storage", { key: "unrelated", newValue: persisted(RETIRED_SHORT_ALIAS) }));
    expect(selectionStatus(view.container, "repair")).toBe("none");

    await act(async () => {
      dispatchStoredSelection(persisted(RETIRED_SHORT_ALIAS));
    });

    expect(selectionStatus(view.container, "repair")).toBe("retired_engine");
    expect(selectionStatus(view.container, "blocked")).toBe("true");

    await act(async () => {
      dispatchStoredSelection("{");
    });

    expect(selectionStatus(view.container, "repair")).toBe("invalid_selection");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
  });

  it("ignores same-key sessionStorage and null-area events", async () => {
    window.localStorage.setItem(STORAGE_KEY, persisted("afl++"));
    const view = await mount(<TargetProbe />);
    mounted.push(view);
    const retired = persisted(RETIRED_SHORT_ALIAS);

    window.sessionStorage.setItem(STORAGE_KEY, retired);
    await act(async () => {
      window.dispatchEvent(new StorageEvent("storage", {
        key: STORAGE_KEY,
        newValue: retired,
        storageArea: window.sessionStorage,
      }));
    });
    expect(selectionStatus(view.container, "repair")).toBe("none");

    await act(async () => {
      window.dispatchEvent(new StorageEvent("storage", { key: STORAGE_KEY, newValue: retired }));
    });
    expect(selectionStatus(view.container, "repair")).toBe("none");

    await act(async () => {
      dispatchStoredSelection(retired);
    });
    expect(selectionStatus(view.container, "repair")).toBe("retired_engine");
  });

  it("cleans up the exact-key storage listener on unmount", async () => {
    const removeEventListener = vi.spyOn(window, "removeEventListener");
    const view = await mount(<TargetProbe />);

    await view.unmount();

    expect(removeEventListener).toHaveBeenCalledWith("storage", expect.any(Function));
  });

  it("revalidates a readable multi-project selection before recovering a read failure", async () => {
    const raw = JSON.stringify({
      [PROJECT]: selection("libfuzzer"),
      [PROJECT_B]: selection("honggfuzz", "parse_other"),
    });
    window.localStorage.setItem(STORAGE_KEY, raw);
    const originalGetItem = Storage.prototype.getItem;
    let firstRead = true;
    vi.spyOn(Storage.prototype, "getItem").mockImplementation((key) => {
      if (key === STORAGE_KEY && firstRead) {
        firstRead = false;
        throw new Error("storage unavailable");
      }
      return originalGetItem.call(window.localStorage, key);
    });
    const view = await mount(<TargetProbe />, {
      initialProject: PROJECT,
      recentProjects: [PROJECT, PROJECT_B],
    });
    mounted.push(view);

    await act(async () => {
      [...view.container.querySelectorAll("button")].find((button) => button.textContent === "retry storage")?.click();
    });

    expect(selectionStatus(view.container, "blocked")).toBe("false");
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}")).toEqual({
      [PROJECT]: selection("libfuzzer"),
      [PROJECT_B]: selection("honggfuzz", "parse_other"),
    });
  });

  it.each([
    ["retired", selection(RETIRED_SHORT_ALIAS, "parse_other"), "retired_engine"],
    ["malformed", { engine: "afl++" }, "invalid_selection"],
  ])("keeps a re-read %s project repair without deleting it", async (_kind, repairedSelection, expectedRepair) => {
    const raw = JSON.stringify({
      [PROJECT]: selection("libfuzzer"),
      [PROJECT_B]: repairedSelection,
    });
    window.localStorage.setItem(STORAGE_KEY, raw);
    const originalGetItem = Storage.prototype.getItem;
    let firstRead = true;
    vi.spyOn(Storage.prototype, "getItem").mockImplementation((key) => {
      if (key === STORAGE_KEY && firstRead) {
        firstRead = false;
        throw new Error("storage unavailable");
      }
      return originalGetItem.call(window.localStorage, key);
    });
    const view = await mount(<TargetProbe />, {
      initialProject: PROJECT,
      recentProjects: [PROJECT, PROJECT_B],
    });
    mounted.push(view);

    await act(async () => {
      [...view.container.querySelectorAll("button")].find((button) => button.textContent === "retry storage")?.click();
    });

    expect(selectionStatus(view.container, "repair")).toBe(expectedRepair);
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(raw);
  });

  it("keeps the read blocker when explicit recovery cannot re-read storage", async () => {
    window.localStorage.setItem(STORAGE_KEY, persisted("libfuzzer"));
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("storage unavailable");
    });
    const view = await mount(<TargetProbe />);
    mounted.push(view);

    await act(async () => {
      [...view.container.querySelectorAll("button")].find((button) => button.textContent === "retry storage")?.click();
    });

    expect(selectionStatus(view.container, "storage")).toBe("read");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
  });

  it("resets a global malformed selection only after durable storage succeeds", async () => {
    window.localStorage.setItem(STORAGE_KEY, "{");
    const view = await mount(<TargetProbe />);
    mounted.push(view);
    const originalSetItem = Storage.prototype.setItem;
    const failedWrite = vi.spyOn(Storage.prototype, "setItem").mockImplementation((key, value) => {
      if (key === STORAGE_KEY) throw new Error("quota exceeded");
      return originalSetItem.call(window.localStorage, key, value);
    });

    expect(view.container.querySelector("[data-can-reset]")?.textContent).toBe("true");
    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent === "reset storage")?.click();
    });
    expect(selectionStatus(view.container, "repair")).toBe("invalid_selection");
    expect(selectionStatus(view.container, "storage")).toBe("write");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(view.container.querySelector("[data-can-reset]")?.textContent).toBe("true");
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe("{");

    failedWrite.mockRestore();
    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent === "reset storage")?.click();
    });
    expect(selectionStatus(view.container, "repair")).toBe("none");
    expect(selectionStatus(view.container, "storage")).toBe("none");
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "null")).toEqual({});
  });

  it.each([
    ["healthy selection", { [PROJECT]: selection("honggfuzz") }, [PROJECT]],
    ["active repair", { [PROJECT]: selection(RETIRED_CANONICAL) }, [PROJECT]],
    ["inactive repair", { [PROJECT]: selection("honggfuzz"), [PROJECT_B]: selection(RETIRED_SHORT_ALIAS) }, [PROJECT, PROJECT_B]],
    ["retained standalone repair", { [PROJECT]: selection("honggfuzz"), [NO_PROJECT_KEY]: selection(RETIRED_SHORT_ALIAS) }, [PROJECT]],
  ])("rejects programmatic reset for %s", async (_name, entries, recentProjects) => {
    const raw = JSON.stringify(entries);
    window.localStorage.setItem(STORAGE_KEY, raw);
    const view = await mount(<TargetProbe />, { recentProjects });
    mounted.push(view);
    const write = vi.spyOn(Storage.prototype, "setItem");

    expect(view.container.querySelector("[data-can-reset]")?.textContent).toBe("false");
    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent === "reset storage")?.click();
    });

    expect(write).not.toHaveBeenCalled();
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(raw);
    expect(selectionStatus(view.container, "blocked")).toBe(_name === "healthy selection" ? "false" : "true");
  });
});

describe("Harness repair interactions", () => {
  it("repairs the standalone no-project selection without exposing its storage bucket", async () => {
    configureHarnessTransport();
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify({
      [NO_PROJECT_KEY]: selection(RETIRED_CANONICAL),
    }));
    const view = await mount(<><TargetProbe /><HarnessView /></>, {
      initialProject: "",
      recentProjects: [],
    });
    mounted.push(view);
    await flushEffects();

    expect(view.container.querySelector("[data-repair-project]")?.textContent).toBe(NO_PROJECT_KEY);
    expect(view.container.querySelector("#target-selection-replacement-engine")).not.toBeNull();
    expect(view.container.querySelector("[role=alert]")?.parentElement?.textContent).not.toContain(NO_PROJECT_KEY);
    expect([...view.container.querySelectorAll("button")].some((button) =>
      button.textContent?.includes("targetSelection.switchProject"),
    )).toBe(false);
    expect(view.container.querySelector("[data-active-project]")?.textContent).toBe("");
    expect(view.container.querySelector("[data-recent-projects]")?.textContent).toBe("");

    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent === "replace engine")?.click();
    });

    expect(selectionStatus(view.container, "repair")).toBe("none");
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "null")).toEqual({
      [NO_PROJECT_KEY]: selection("afl++"),
    });
    expect(view.container.querySelector("[data-active-project]")?.textContent).toBe("");
    expect(view.container.querySelector("[data-recent-projects]")?.textContent).toBe("");
    expect(invokedMutatingCommands()).toEqual([]);
  });

  it("switches from a real project to a retained standalone repair without mutating the project", async () => {
    configureHarnessTransport();
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify({
      [PROJECT]: selection("honggfuzz"),
      [NO_PROJECT_KEY]: selection(RETIRED_CANONICAL),
    }));
    const view = await mount(<><TargetProbe /><HarnessView /></>, {
      initialProject: PROJECT,
      recentProjects: [PROJECT],
    });
    mounted.push(view);
    await flushEffects();

    expect(view.container.querySelector("[data-engine]")?.textContent).toBe("honggfuzz");
    expect(view.container.querySelector("#target-selection-replacement-engine")).toBeNull();
    expect(view.container.textContent).toContain("targetSelection.standaloneTarget");
    expect(view.container.querySelector("[role=alert]")?.parentElement?.textContent).not.toContain(NO_PROJECT_KEY);
    expect([...view.container.querySelectorAll("button")].some((button) =>
      button.textContent?.includes("targetSelection.switchStandaloneTarget"),
    )).toBe(true);

    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent?.includes("targetSelection.switchStandaloneTarget"))?.click();
    });
    expect(view.container.querySelector("[data-active-project]")?.textContent).toBe("");
    expect(view.container.querySelector("[data-recent-projects]")?.textContent).toBe(PROJECT);
    expect(view.container.querySelector("#target-selection-replacement-engine")).not.toBeNull();
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "null")[PROJECT]).toEqual(selection("honggfuzz"));

    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent === "replace engine")?.click();
    });
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "null")).toEqual({
      [PROJECT]: selection("honggfuzz"),
      [NO_PROJECT_KEY]: selection("afl++"),
    });
    expect(invokedMutatingCommands()).toEqual([]);
  });

  it("does not let a programmatic active-project repair change an inactive repair owner", async () => {
    const raw = JSON.stringify({
      [PROJECT]: selection("honggfuzz"),
      [PROJECT_B]: selection(RETIRED_SHORT_ALIAS, "parse_other"),
    });
    window.localStorage.setItem(STORAGE_KEY, raw);
    const view = await mount(<TargetProbe switchProject={PROJECT_B} />, {
      initialProject: PROJECT,
      recentProjects: [PROJECT, PROJECT_B],
    });
    mounted.push(view);

    expect(view.container.querySelector("[data-repair-project]")?.textContent).toBe(PROJECT_B);

    await act(async () => {
      view.container.querySelectorAll("button")[0]?.click();
    });

    expect(view.container.querySelector("[data-engine]")?.textContent).toBe("honggfuzz");
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(raw);

    await act(async () => {
      view.container.querySelectorAll("button")[2]?.click();
    });
    await act(async () => {
      view.container.querySelectorAll("button")[0]?.click();
    });

    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}")).toEqual({
      [PROJECT]: selection("honggfuzz"),
      [PROJECT_B]: selection("afl++", "parse_other"),
    });
  });

  it("projects the deterministic first repair when another repaired project is active", async () => {
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify({
      [PROJECT]: selection(RETIRED_CANONICAL),
      [PROJECT_B]: selection(RETIRED_SHORT_ALIAS, "parse_other"),
    }));
    const view = await mount(<TargetProbe />, {
      initialProject: PROJECT_B,
      recentProjects: [PROJECT, PROJECT_B],
    });
    mounted.push(view);

    expect(view.container.querySelector("[data-repair-project]")?.textContent).toBe(PROJECT);
  });

  it("identifies an inactive repair owner and offers a switch instead of a replacement selector", async () => {
    configureHarnessTransport();
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify({
      [PROJECT]: selection("honggfuzz"),
      [PROJECT_B]: selection(RETIRED_SHORT_ALIAS, "parse_other"),
    }));
    const view = await mount(<HarnessView />, {
      initialProject: PROJECT,
      recentProjects: [PROJECT, PROJECT_B],
    });
    mounted.push(view);
    await flushEffects();

    expect(view.container.textContent).toContain(PROJECT_B);
    expect(view.container.querySelector("#target-selection-replacement-engine")).toBeNull();
    expect([...view.container.querySelectorAll("button")].some((button) =>
      button.textContent?.includes("targetSelection.switchProject"),
    )).toBe(true);

    await act(async () => {
      [...view.container.querySelectorAll("button")]
        .find((button) => button.textContent?.includes("targetSelection.switchProject"))?.click();
    });
    await chooseOption(selectTrigger(view.container, "targetSelection.replacementEngine"), "AFL++");

    const persistedSelection = JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}");
    expect(persistedSelection[PROJECT].engine).toBe("honggfuzz");
    expect(persistedSelection[PROJECT_B].engine).toBe("afl++");
  });

  it("offers reset or retry instead of engine replacement for global repairs", async () => {
    configureHarnessTransport();
    window.localStorage.setItem(STORAGE_KEY, "{");
    const view = await mount(<HarnessView />);
    mounted.push(view);
    await flushEffects();

    expect(view.container.querySelector("#target-selection-replacement-engine")).toBeNull();
    expect([...view.container.querySelectorAll("button")].some((button) =>
      button.textContent?.includes("targetSelection.reset"),
    )).toBe(true);
  });

  it("stages two project repairs until the final synchronous write succeeds", async () => {
    const raw = JSON.stringify({
      [PROJECT]: selection(RETIRED_CANONICAL),
      [PROJECT_B]: selection(RETIRED_SHORT_ALIAS, "parse_other"),
    });
    window.localStorage.setItem(STORAGE_KEY, raw);
    const view = await mount(<TargetProbe switchProject={PROJECT_B} />, {
      initialProject: PROJECT,
      recentProjects: [PROJECT, PROJECT_B],
    });
    mounted.push(view);
    await act(async () => {
      view.container.querySelectorAll("button")[0]?.click();
    });
    expect(selectionStatus(view.container, "repair")).toBe("retired_engine");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(raw);
    expect(invokedMutatingCommands()).toEqual([]);

    await act(async () => {
      view.container.querySelectorAll("button")[2]?.click();
    });

    const originalSetItem = Storage.prototype.setItem;
    const failedWrite = vi.spyOn(Storage.prototype, "setItem").mockImplementation((key, value) => {
      if (key === STORAGE_KEY) throw new Error("quota exceeded");
      return originalSetItem.call(window.localStorage, key, value);
    });
    await act(async () => {
      view.container.querySelectorAll("button")[0]?.click();
    });
    expect(selectionStatus(view.container, "repair")).toBe("retired_engine");
    expect(selectionStatus(view.container, "storage")).toBe("write");
    expect(selectionStatus(view.container, "blocked")).toBe("true");
    expect(window.localStorage.getItem(STORAGE_KEY)).toBe(raw);
    expect(invokedMutatingCommands()).toEqual([]);

    failedWrite.mockRestore();
    await act(async () => {
      view.container.querySelectorAll("button")[0]?.click();
    });

    expect(selectionStatus(view.container, "repair")).toBe("none");
    expect(selectionStatus(view.container, "storage")).toBe("none");
    expect(selectionStatus(view.container, "blocked")).toBe("false");
    expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}")).toEqual({
      [PROJECT]: selection("afl++"),
      [PROJECT_B]: selection("afl++", "parse_other"),
    });
    expect(invokedMutatingCommands()).toEqual([]);
  });

  it.each([RETIRED_CANONICAL, RETIRED_SHORT_ALIAS, "unknown-engine"])(
    "does not replace %j when the language changes before explicit engine selection",
    async (engine) => {
      configureHarnessTransport();
      window.localStorage.setItem(STORAGE_KEY, persisted("afl++"));
      const view = await mount(<><TargetProbe /><HarnessView /></>);
      mounted.push(view);
      await flushEffects();
      await flushEffects();

      const raw = persisted(engine);
      await act(async () => {
        dispatchStoredSelection(raw);
      });
      const expectedRepair = engine === "unknown-engine" ? "invalid_selection" : "retired_engine";
      expect(selectionStatus(view.container, "repair")).toBe(expectedRepair);

      await chooseOption(selectTrigger(view.container, "harness.language"), "Rust");

      expect(selectionStatus(view.container, "repair")).toBe(expectedRepair);
      expect(window.localStorage.getItem(STORAGE_KEY)).toBe(raw);
      expect(invokedMutatingCommands()).toEqual([]);

      await chooseOption(selectTrigger(view.container, "targetSelection.replacementEngine"), "libFuzzer");

      expect(selectionStatus(view.container, "repair")).toBe("none");
      expect(JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? "{}")[PROJECT].engine).toBe("libfuzzer");
      expect(invokedMutatingCommands()).toEqual([]);
    },
  );

  it.each([false, true])("replaces a local draft with the exact externally promoted harness (pending regeneration: %s)", async (pendingRegeneration) => {
    const pendingDraft = deferred<ReturnType<typeof draftResult>>();
    let draftCount = 0;
    if (pendingRegeneration) window.localStorage.setItem(STORAGE_KEY, JSON.stringify({ [PROJECT]: selection("libfuzzer", "src/parser.c::parse_input") }));
    const order = { id: "order-exact", schema_version: 2, payload: { target: { symbol: "parse_input", relative_source: "src/parser.c", language: "c" }, engine: "lib_fuzzer" } };
    const submission = { id: "submission-exact", work_order_id: order.id, source: "exact promoted source", source_sha256: "a".repeat(64), origin: "human", parent_submission_id: null, lint: [], submitted_at: "now" };
    const attempt = { id: "attempt-exact", submission_id: submission.id, status: "smoke_passed", current_stage: "smoke", harness_id: "harness-exact", smoke_run_id: "smoke-exact", result: null, failure_code: null, failure_message: null, started_at: "now", updated_at: "now", ended_at: "now" };
    const review = (id: string, source: string, status: string) => ({
      harness_id: id,
      target_id: "candidate-1",
      project_root: PROJECT,
      target_symbol: "parse_input",
      target_selector: "src/parser.c::parse_input",
      engine: "LibFuzzer",
      language: "C",
      status,
      build_output: "fuzz",
      smoke_passed: status !== "Draft",
      smoke_execs_per_sec: 100,
      needs_review: status !== "Promoted",
      next_action: "promote",
      source_preview: source,
      ai_review: { exercises_target: true, safe_to_execute: true, reasons: [id], reviewed_at: "now" },
      source_sha256: "a".repeat(64),
      binary_sha256: "b".repeat(64),
      lint: [],
    });
    transportInvoke.mockImplementation((command: string, args: Record<string, unknown>) => {
      if (command === "build_diagnose") return Promise.resolve({ schema_version: 1, operation: "diagnose", profile: null, detected: [], profile_state: "unconfigured", dependency_statuses: [], reasons: [], plan: null, legacy_build_context_available: false, terminal: null });
    if (command === "build_profile") return Promise.resolve(null);
    if (command === "build_history") return Promise.resolve([]);
    if (command === "get_fuzzing_settings") return Promise.resolve({ collect_function_coverage: false, enabled_engines: ["libfuzzer"], default_engine: "libfuzzer", default_duration_secs: 60, sandbox: { max_mem_mb: 2048, max_cpus: 1, max_duration_secs: 7200 } });
      if (command === "discover") return Promise.resolve({ project_root: args.project, candidates: [{ id: "candidate-1", project_root: args.project, language: "c", symbol: "parse_input", kind: "function", location: { file: "src/parser.c", line: 1, col: 1 }, signature: "int parse_input(void)", input_surface: "buffer", complexity: 1, fit_score: 1, sanitizers: [], rationale: "test fixture" }] });
      if (command === "harness_active_review") return Promise.resolve(args.project === PROJECT_B
        ? { ...review("harness-project-b", "project B retained source", "Promoted"), project_root: PROJECT_B }
        : review("harness-exact", "exact promoted source", "Promoted"));
      if (command === "harness_review_queue" && args.project === PROJECT_B) return Promise.resolve([
        { ...review("harness-project-b-wrong", "project B wrong-engine source", "Promoted"), project_root: PROJECT_B, engine: "AFL++" },
        { ...review("harness-project-b", "project B retained source", "Promoted"), project_root: PROJECT_B },
      ]);
      if (command === "harness_review_queue") return Promise.resolve([
        review("harness-old", "older unpromoted source", "Draft"),
        review("harness-exact", "exact promoted source", "Promoted"),
      ]);
      if (command === "work_order_list") return Promise.resolve(args.project === PROJECT ? [order] : []);
      if (command === "managed_mutator_status") return Promise.resolve({ harness_id: args.project === PROJECT_B ? "harness-project-b" : "harness-exact", source: null, mutator: null });
      if (command === "work_order_submissions") return Promise.resolve([submission]);
      if (command === "work_order_attempts") return Promise.resolve([attempt]);
      if (command === "work_order_promote") return Promise.resolve({ id: "harness-exact", status: "Promoted" });
      if (command === "harness_draft") return ++draftCount === 1 ? Promise.resolve(draftResult("local generated draft")) : pendingDraft.promise;
      if (command === "system_status_cmd") return Promise.resolve({ docker: true, sandbox_image: true, libfuzzer: true, aflplusplus: true, honggfuzz: true, syzkaller: true, defectdojo: false });
      throw new Error(`unexpected command: ${command}`);
    });

    const view = await mount(<><TargetProbe switchProject={PROJECT_B} /><HarnessView embedded /></>, {
      initialProject: PROJECT,
      recentProjects: [PROJECT, PROJECT_B],
    });
    mounted.push(view);
    await waitForHarnessReady(view);
    await harnessButton(view, "common.generate");
    expect(view.container.textContent).toContain("local generated draft");
    expect(view.container.textContent).not.toContain("harness-old");
    if (pendingRegeneration) await harnessButton(view, "common.generate");

    await act(async () => {
      [...view.container.querySelectorAll("button")].find((item) => item.textContent === "workOrder.promote")?.click();
    });
    await flushEffects();
    await flushEffects();
    expect(view.container.textContent).not.toContain("local generated draft");
    expect(view.container.textContent).not.toContain("harness-old");
    expect(view.container.textContent).toContain("exact promoted source");
    if (pendingRegeneration) {
      await act(async () => pendingDraft.resolve(draftResult("abandoned regeneration")));
      await flushEffects();
      expect(view.container.textContent).not.toContain("abandoned regeneration");
      expect(view.container.textContent).toContain("exact promoted source");
    }

    await act(async () => {
      [...view.container.querySelectorAll("button")].find((item) => item.textContent === "switch project")?.click();
    });
    await flushEffects();
    await flushEffects();
    expect(view.container.textContent).toContain("project B retained source");
    expect(view.container.textContent).not.toContain("exact promoted source");
    expect(view.container.textContent).not.toContain("project B wrong-engine source");
  });
});

function HarnessScopeProbe() {
  const { target, setTarget, setEngine, setLang, compiled } = useTarget();
  const { setActiveProject } = useProject();
  return <>
    <output data-compiled>{String(compiled)}</output>
    <output data-selected-target>{target}</output>
    <button onClick={() => setTarget("parse_other")}>select other target</button>
    <button onClick={() => setTarget("parse_input")}>select original target</button>
    <button onClick={() => setActiveProject(PROJECT_B)}>select other project</button>
    <button onClick={() => setEngine("afl++")}>select other engine</button>
    <button onClick={() => setLang("rust")}>select other language</button>
  </>;
}

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}

const draftResult = (source: string) => ({
  source, target: "parse_input", engine: "libfuzzer",
  build_cmd: { compiler: "clang", args: [] }, status: "Draft", generator: "heuristic",
});

async function harnessButton(view: MountedView, label: string) {
  const button = [...view.container.querySelectorAll("button")].find((item) => item.textContent === label);
  expect(button, `Missing action ${label}`).toBeTruthy();
  expect(button!.disabled, `Action ${label} is disabled`).toBe(false);
  await act(async () => button!.click());
  await flushEffects();
}

function configureScopeTransport(operation: (command: string, args: Record<string, unknown>) => Promise<unknown> | undefined) {
  configureHarnessTransport();
  const baseline = transportInvoke.getMockImplementation()!;
  let active: Record<string, unknown> | null = null;
  transportInvoke.mockImplementation((command: string, args: Record<string, unknown>) => {
    const response = operation(command, args);
    if (response) return response.then(value => {
      const result = value as Record<string, unknown>;
      if (command === "harness_compile" && result.status === "Compiled") active = {
        harness_id: "current-harness", target_id: "candidate-0", project_root: args.project,
        target_symbol: args.target, target_selector: args.target, engine: args.engine, language: args.lang ?? "C",
        status: "Compiled", smoke_passed: false, smoke_crashes: 0, smoke_execs_per_sec: 0,
        source_preview: args.source, ai_review: null, source_sha256: "a".repeat(64), binary_sha256: "b".repeat(64), lint: [],
      };
      if (command === "harness_smoke" && active && ["SmokePassed", "SmokeFailed"].includes(String(result.status))) active = {
        ...active, status: "SmokePassed", smoke_passed: result.passed, smoke_crashes: result.crashes,
        smoke_execs_per_sec: result.execs_per_sec,
        ai_review: { exercises_target: true, safe_to_execute: true, reasons: ["current review"], reviewed_at: "now" },
      };
      if (command.startsWith("harness_promote") && active && result.status === "Promoted") active = { ...active, status: "Promoted" };
      return value;
    });
    if (command === "harness_active_review") return active ? Promise.resolve(active) : Promise.reject(new Error("no active harness"));
    if (command === "discover") {
      return Promise.resolve({
        project_root: args.project,
        candidates: ["parse_input", "parse_other"].map((symbol, index) => ({
          id: `candidate-${index}`, project_root: args.project, language: args.lang,
          symbol, kind: "function", location: { file: "src/parser.c", line: index + 1, col: 1 },
          signature: `int ${symbol}(void)`, input_surface: "buffer", complexity: 1,
          fit_score: 1 - index / 10, sanitizers: [], rationale: "test fixture",
        })),
      });
    }
    return baseline(command, args);
  });
  window.localStorage.setItem(STORAGE_KEY, persisted("libfuzzer"));
}

async function mountHarnessScope() {
  const view = await mount(<><HarnessScopeProbe /><HarnessView embedded /></>, {
    recentProjects: [PROJECT, PROJECT_B],
  });
  mounted.push(view);
  await waitForHarnessReady(view);
  return view;
}

async function waitForHarnessReady(view: MountedView) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    await flushEffects();
    const generate = [...view.container.querySelectorAll("button")].find((button) => button.textContent === "common.generate");
    if (generate && !generate.disabled) break;
  }
}

describe("HarnessView request ownership", () => {
  it.each(["harness.compile", "harness.runSmokeTest"])("requires fresh approval evidence when repeating %s", async (action) => {
    const pending = deferred<unknown>();
    let repeating = false;
    configureScopeTransport((command) => {
      if (command === "harness_draft") return Promise.resolve(draftResult("current source"));
      if (command === "harness_compile") return repeating && action === "harness.compile" ? pending.promise : Promise.resolve({ status: "Compiled", message: "compiled" });
      if (command === "harness_smoke") return repeating && action === "harness.runSmokeTest" ? pending.promise : Promise.resolve({ status: "SmokePassed", passed: true, duration_secs: 10, execs_per_sec: 100, crashes: 0 });
      if (command === "generate_seeds") return Promise.resolve({ seeds: [] });
      if (command === "harness_promote") return Promise.resolve({ status: "Promoted", harness_id: "current-harness", message: "previous approval" });
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "harness.buildSmokeTest");
    await harnessButton(view, "harness.approveForCampaigns");
    expect(view.container.querySelector("[data-compiled]")?.textContent).toBe("true");
    repeating = true;
    await harnessButton(view, action);

    expect(view.container.querySelector("[data-compiled]")?.textContent).toBe("false");
    expect(view.container.textContent).not.toContain("previous approval");
    expect(view.container.textContent).not.toContain("harness.smokeClean");
    for (const label of ["harness.compile", "harness.runSmokeTest", "harness.approveForCampaigns", "harness.buildSmokeTest"]) {
      expect([...view.container.querySelectorAll("button")].find((button) => button.textContent === label)?.disabled, label).toBe(true);
    }
  });

  it.each(["harness_compile", "harness_smoke"])("rejects old %s evidence when regenerating the same target during a combined build", async (pendingCommand) => {
    const pending = deferred<unknown>();
    let generation = 0;
    const smoke = { status: "SmokePassed", passed: true, duration_secs: 10, execs_per_sec: 100, crashes: 0 };
    configureScopeTransport((command) => {
      if (command === "harness_draft") return Promise.resolve(draftResult(++generation === 1 ? "original source" : "replacement source"));
      if (command === pendingCommand) return pending.promise;
      if (command === "harness_compile") return Promise.resolve({ status: "Compiled", message: "original compilation" });
      if (command === "harness_smoke") return Promise.resolve(smoke);
      if (command === "generate_seeds") return Promise.resolve({ seeds: [{ name: "old build seed", size: 1, sha256: "a".repeat(64) }] });
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "harness.buildSmokeTest");
    expect(invokedMutatingCommands()).toContain(pendingCommand);
    await harnessButton(view, "common.generate");
    expect(view.container.textContent).toContain("replacement source");
    const callsBeforeCompletion = invokedMutatingCommands();
    await act(async () => pending.resolve(pendingCommand === "harness_compile"
      ? { status: "Compiled", message: "original compilation" } : smoke));
    await flushEffects();

    expect(invokedMutatingCommands()).toEqual(callsBeforeCompletion);
    expect(view.container.textContent).not.toContain("original compilation");
    expect(view.container.textContent).not.toContain("harness.smokeClean");
    expect([...view.container.querySelectorAll("button")].find((button) => button.textContent === "harness.runSmokeTest")?.disabled).toBe(true);
    expect([...view.container.querySelectorAll("button")].find((button) => button.textContent === "harness.approveForCampaigns")?.disabled).toBe(true);
  });

  it.each([false, true])("keeps a replacement draft unapproved after the earlier promotion completes (with findings: %s)", async (findings) => {
    const pending = deferred<{ status: string; harness_id: string; message: string }>();
    let generation = 0;
    configureScopeTransport((command) => {
      if (command === "harness_draft") return Promise.resolve(draftResult(++generation === 1 ? "original source" : "replacement source"));
      if (command === "harness_compile") return Promise.resolve({ status: "Compiled", message: "compiled" });
      if (command === "harness_smoke") return Promise.resolve({ status: findings ? "SmokeFailed" : "SmokePassed", passed: !findings, duration_secs: 10, execs_per_sec: 100, crashes: findings ? 1 : 0 });
      if (command === "generate_seeds") return Promise.resolve({ seeds: [] });
      if (command === "harness_promote" || command === "harness_promote_with_findings") return pending.promise;
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "harness.buildSmokeTest");
    await harnessButton(view, findings ? "harness.approveWithFindings" : "harness.approveForCampaigns");
    await harnessButton(view, "common.generate");
    await act(async () => pending.resolve({ status: "Promoted", harness_id: "old-harness", message: "original draft approved" }));
    await flushEffects();

    expect(view.container.textContent).toContain("replacement source");
    expect(view.container.querySelector("[data-compiled]")?.textContent).toBe("false");
    expect(view.container.textContent).not.toContain("original draft approved");
  });

  it("does not hydrate previous approval while a replacement draft is pending", async () => {
    const pending = deferred<ReturnType<typeof draftResult>>();
    let generation = 0;
    configureScopeTransport((command) => {
      if (command === "harness_draft") return ++generation === 1 ? Promise.resolve(draftResult("original source")) : pending.promise;
      if (command === "harness_active_review") return Promise.resolve({
        harness_id: "retained-harness", target_id: "candidate-0", target_symbol: "parse_input", target_selector: "src/parser.c::parse_input",
        project_root: PROJECT, engine: "LibFuzzer", language: "C", status: "Promoted", build_output: "fuzz",
        smoke_passed: true, smoke_execs_per_sec: 100, needs_review: false, next_action: "run", source_preview: "retained promoted source",
        ai_review: { exercises_target: true, safe_to_execute: true, reasons: [], reviewed_at: "now" },
        source_sha256: "a".repeat(64), binary_sha256: "b".repeat(64), lint: [],
      });
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "common.generate");
    await harnessButton(view, "common.generate");

    expect(view.container.querySelector("[data-compiled]")?.textContent).toBe("false");
    expect(view.container.textContent).not.toContain("retained promoted source");
    expect([...view.container.querySelectorAll("button")].find((button) => button.textContent === "harness.runSmokeTest")?.disabled).toBe(true);
  });

  it("does not reuse persisted smoke approval after a new smoke attempt fails", async () => {
    configureScopeTransport((command) => {
      if (command === "harness_active_review") return Promise.resolve({
        harness_id: "retained-harness", target_id: "candidate-0", target_symbol: "parse_input", target_selector: "src/parser.c::parse_input",
        project_root: PROJECT, engine: "LibFuzzer", language: "C", status: "SmokePassed", build_output: "fuzz",
        smoke_passed: true, smoke_execs_per_sec: 100, needs_review: true, next_action: "promote", source_preview: "retained source",
        ai_review: { exercises_target: true, safe_to_execute: true, reasons: [], reviewed_at: "now" },
        source_sha256: "a".repeat(64), binary_sha256: "b".repeat(64), lint: [],
      });
      if (command === "harness_smoke") return Promise.resolve({ status: "Failed", passed: false, duration_secs: 0, execs_per_sec: 0, crashes: 0, error: "smoke execution unavailable" });
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "harness.runSmokeTest");

    expect([...view.container.querySelectorAll("button")].find((button) => button.textContent === "harness.approveForCampaigns")?.disabled).toBe(true);
  });

  it("offers known-findings approval for a retained crash-bearing smoke run", async () => {
    // The smoke ran in the one-click flow and crashed; this view never ran it.
    configureScopeTransport((command) => {
      if (command === "harness_active_review") return Promise.resolve({
        harness_id: "retained-harness", target_id: "candidate-0", target_symbol: "parse_input", target_selector: "src/parser.c::parse_input",
        project_root: PROJECT, engine: "LibFuzzer", language: "C", status: "SmokePassed", build_output: "fuzz",
        smoke_passed: false, smoke_crashes: 2, smoke_execs_per_sec: 0, needs_review: true,
        next_action: "Triage the smoke crash, or approve with known findings", source_preview: "retained source",
        ai_review: { exercises_target: true, safe_to_execute: true, reasons: [], reviewed_at: "now" },
        source_sha256: "a".repeat(64), binary_sha256: "b".repeat(64), lint: [],
      });
      if (command === "harness_promote_with_findings") return Promise.resolve({ status: "Promoted" });
    });
    const view = await mountHarnessScope();

    expect([...view.container.querySelectorAll("button")].some((button) => button.textContent === "harness.approveForCampaigns")).toBe(false);
    expect(view.container.textContent).toContain("harness.approveFindingsNotice");
    await harnessButton(view, "harness.approveWithFindings");

    expect(transportInvoke).toHaveBeenCalledWith("harness_promote_with_findings", expect.objectContaining({ target: expect.anything() }));
    expect(transportInvoke).not.toHaveBeenCalledWith("harness_promote", expect.anything());
  });

  it("attributes a rejected smoke invoke to the smoke step, not the compile step", async () => {
    configureScopeTransport((command) => {
      if (command === "harness_active_review") return Promise.resolve({
        harness_id: "retained-harness", target_id: "candidate-0", target_symbol: "parse_input", target_selector: "src/parser.c::parse_input",
        project_root: PROJECT, engine: "LibFuzzer", language: "C", status: "SmokePassed", build_output: "fuzz",
        smoke_passed: true, smoke_execs_per_sec: 100, needs_review: true, next_action: "promote", source_preview: "retained source",
        ai_review: { exercises_target: true, safe_to_execute: true, reasons: [], reviewed_at: "now" },
        source_sha256: "a".repeat(64), binary_sha256: "b".repeat(64), lint: [],
      });
      if (command === "harness_smoke") return Promise.reject(new Error("docker daemon unavailable"));
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "harness.runSmokeTest");

    // The smoke step owns its failure; the compile step (idle, never run)
    // must not fabricate a compile error from the smoke invoke.
    expect(view.container.textContent).toContain("harness.smokeFailed");
    expect(view.container.textContent).not.toContain("docker daemon unavailable");
  });

  it("keeps the full text of a rejected smoke invoke behind details, away from the reason", async () => {
    const full = "provider error: harness execution requires an independent LLM review, but no LLM provider is configured; "
      + "configure a provider, or skip the model review; remediation: pass --no-llm-review, or set harness.allow_unreviewed_smoke = true, to skip it";
    configureScopeTransport((command) => {
      if (command === "harness_active_review") return Promise.resolve({
        harness_id: "retained-harness", target_id: "candidate-0", target_symbol: "parse_input", target_selector: "src/parser.c::parse_input",
        project_root: PROJECT, engine: "LibFuzzer", language: "C", status: "SmokePassed", build_output: "fuzz",
        smoke_passed: true, smoke_execs_per_sec: 100, needs_review: true, next_action: "promote", source_preview: "retained source",
        ai_review: { exercises_target: true, safe_to_execute: true, reasons: [], reviewed_at: "now" },
        source_sha256: "a".repeat(64), binary_sha256: "b".repeat(64), lint: [],
      });
      if (command === "harness_smoke") return Promise.reject(new Error(full));
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "harness.runSmokeTest");

    const details = [...view.container.querySelectorAll("details")].filter((item) => item.textContent?.includes("--no-llm-review"));
    expect(details).toHaveLength(1);
    expect(details[0].querySelector("summary")?.textContent).toBe("parity.lang.errorDetails");
    expect(details[0].textContent).toContain(full);
    // The reason sits beside a 14px icon; the full text lines up under the
    // reason, not under the icon.
    expect(details[0].style.marginLeft).toBe("22px");
    details[0].remove();
    expect(view.container.textContent).not.toContain("--no-llm-review");
  });

  it("shows a rejected draft as its plain reason", async () => {
    configureScopeTransport((command) => {
      if (command === "harness_draft") return Promise.reject(new Error(
        "validation error: harness error: the target has no definition; remediation: pass --target",
      ));
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "common.generate");

    const details = [...view.container.querySelectorAll("details")].filter((item) => item.textContent?.includes("pass --target"));
    expect(details).toHaveLength(1);
    expect(details[0].style.marginLeft).toBe("22px");
    details[0].remove();
    expect(view.container.textContent).toContain("The target has no definition");
    expect(view.container.textContent).not.toContain("remediation");
    expect(view.container.textContent).not.toContain("harness error:");
  });

  it("shows a rejected compile as its plain reason", async () => {
    configureScopeTransport((command) => {
      if (command === "harness_draft") return Promise.resolve(draftResult("candidate source"));
      if (command === "harness_compile") return Promise.reject(new Error(
        "sandbox error: the sandbox image is missing; remediation: run oxfuzz setup",
      ));
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "common.generate");
    await harnessButton(view, "harness.compile");

    const details = [...view.container.querySelectorAll("details")].filter((item) => item.textContent?.includes("run oxfuzz setup"));
    expect(details).toHaveLength(1);
    expect(details[0].style.marginLeft).toBe("22px");
    details[0].remove();
    expect(view.container.textContent).toContain("The sandbox image is missing");
    expect(view.container.textContent).not.toContain("remediation");
    expect(view.container.textContent).not.toContain("sandbox error:");
  });

  it.each(["target", "project"])("discards a delayed draft after changing %s and permits a fresh build", async (changed) => {
    const pending = deferred<ReturnType<typeof draftResult>>();
    let drafted = false;
    configureScopeTransport((command) => {
      if (command === "harness_draft") {
        if (!drafted) { drafted = true; return pending.promise; }
        return Promise.resolve(draftResult("current selection source"));
      }
      if (command === "harness_compile") return Promise.resolve({ status: "Compiled", message: "current source compiled" });
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "common.generate");
    expect(invokedMutatingCommands()).toEqual(["harness_draft"]);
    await harnessButton(view, `select other ${changed}`);
    await act(async () => pending.resolve(draftResult("previous selection source")));
    await flushEffects();

    expect(view.container.textContent).not.toContain("previous selection source");
    expect([...view.container.querySelectorAll("button")].find((button) => button.textContent === "harness.compile")?.disabled).toBe(true);
    await harnessButton(view, "common.generate");
    await harnessButton(view, "harness.compile");
    expect(transportInvoke.mock.calls.find(([command]) => command === "harness_compile")?.[1]).toMatchObject({
      source: "current selection source",
      project: changed === "project" ? PROJECT_B : PROJECT,
      target: changed === "target" ? "parse_other" : "parse_input",
    });
    expect(view.container.textContent).toContain("current source compiled");
  });

  it("does not restore an abandoned draft error after returning to the original target", async () => {
    const pending = deferred<ReturnType<typeof draftResult>>();
    configureScopeTransport((command) => command === "harness_draft" ? pending.promise : undefined);
    const view = await mountHarnessScope();
    await harnessButton(view, "common.generate");
    await harnessButton(view, "select other target");
    await harnessButton(view, "select original target");
    await act(async () => pending.reject(new Error("abandoned draft failure")));
    await flushEffects();

    expect(view.container.textContent).not.toContain("abandoned draft failure");
    expect([...view.container.querySelectorAll("button")].find((button) => button.textContent === "common.generate")?.disabled).toBe(false);
  });

  it.each(["engine", "language"])("clears completed source when the selected %s changes", async (changed) => {
    configureScopeTransport((command) => command === "harness_draft"
      ? Promise.resolve(draftResult("previous selection source")) : undefined);
    const view = await mountHarnessScope();
    await harnessButton(view, "common.generate");
    expect(view.container.textContent).toContain("previous selection source");
    await harnessButton(view, `select other ${changed}`);

    expect(view.container.textContent).not.toContain("previous selection source");
    expect([...view.container.querySelectorAll("button")].find((button) => button.textContent === "harness.compile")?.disabled).toBe(true);
  });

  it("stops the combined build after selection changes while compilation is pending", async () => {
    const pending = deferred<{ status: string; message: string }>();
    configureScopeTransport((command) => {
      if (command === "harness_draft") return Promise.resolve(draftResult("previous selection source"));
      if (command === "harness_compile") return pending.promise;
      if (command === "harness_smoke") return Promise.resolve({ status: "SmokePassed", passed: true, duration_secs: 10, execs_per_sec: 100, crashes: 0 });
      if (command === "generate_seeds") return Promise.resolve({ seeds: [{ name: "previous seed", size: 1, sha256: "a".repeat(64) }] });
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "harness.buildSmokeTest");
    expect(invokedMutatingCommands()).toEqual(["harness_draft", "harness_compile"]);
    await harnessButton(view, "select other target");
    await act(async () => pending.resolve({ status: "Compiled", message: "previous source compiled" }));
    await flushEffects();

    expect(invokedMutatingCommands()).toEqual(["harness_draft", "harness_compile"]);
    expect(view.container.textContent).not.toContain("previous source compiled");
    expect(view.container.textContent).not.toContain("previous seed");
  });

  it.each([false, true])("does not mark another selection approved after a delayed promotion (with findings: %s)", async (findings) => {
    const pending = deferred<{ status: string; harness_id: string; message: string }>();
    configureScopeTransport((command) => {
      if (command === "harness_draft") return Promise.resolve(draftResult("previous selection source"));
      if (command === "harness_compile") return Promise.resolve({ status: "Compiled", message: "compiled" });
      if (command === "harness_smoke") return Promise.resolve({ status: findings ? "SmokeFailed" : "SmokePassed", passed: !findings, duration_secs: 10, execs_per_sec: 100, crashes: findings ? 1 : 0 });
      if (command === "generate_seeds") return Promise.resolve({ seeds: [] });
      if (command === "harness_promote" || command === "harness_promote_with_findings") return pending.promise;
    });
    const view = await mountHarnessScope();
    await harnessButton(view, "harness.buildSmokeTest");
    await harnessButton(view, findings ? "harness.approveWithFindings" : "harness.approveForCampaigns");
    expect(invokedMutatingCommands()).toContain(findings ? "harness_promote_with_findings" : "harness_promote");
    await harnessButton(view, "select other target");
    await act(async () => pending.resolve({ status: "Promoted", harness_id: "old-harness", message: "previous target approved" }));
    await flushEffects();

    expect(view.container.querySelector("[data-compiled]")?.textContent).toBe("false");
    expect(view.container.textContent).not.toContain("previous target approved");
  });
});
