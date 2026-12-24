// @vitest-environment jsdom
import { act, useEffect } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { DashboardView } from "../views/DashboardView";
import { I18nContext } from "../i18nContext";
import { ProjectContext } from "../providers/project";
import { ConfirmContext, type ConfirmOptions } from "../providers/confirm";
import { UnsavedWorkProvider } from "../providers/UnsavedWorkContext";
import { useConfirmLeave } from "../providers/unsavedWork";
import { DEFAULT_TARGET_STATE, TargetContext, type TargetContextValue } from "../providers/target";
import { ToastContext } from "../components/ui/toastContext";
import type { ReportDraft } from "../types";
import type * as LibModule from "../lib";
import { emitDataChanged } from "../lib";

const runtime = vi.hoisted(() => ({ invoke: vi.fn(), desktop: false, httpOverride: false, saveDelay: null as Promise<void> | null }));
vi.mock("../lib", async () => ({
  ...(await vi.importActual<typeof LibModule>("../lib")),
  getTransport: () => ({ invoke: runtime.invoke }),
  isTauriEnvironment: () => runtime.desktop,
  usesHttpBackend: () => !runtime.desktop || runtime.httpOverride,
  useDefectDojo: () => ({ configured: false }),
}));

const OWNER = "/projects/saved-owner";
const ACTIVE = "/projects/another-project";
let stored: ReportDraft;
let createdReports: number;
let host: HTMLDivElement;
let root: Root;

beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  runtime.desktop = false;
  runtime.httpOverride = false;
  runtime.saveDelay = null;
  createdReports = 0;
  stored = { id: "saved-report", title: "Original title", project: OWNER, target: "parse", status: "Draft", content: "# Original report", updated_at: "2026-10-01T00:00:00Z" };
  const publicReport = () => ({ ...stored, project: runtime.desktop && !runtime.httpOverride ? stored.project : "<redacted-path>" });
  runtime.invoke.mockReset();
  runtime.invoke.mockImplementation(async (command, args) => {
    if (command === "workbench_dashboard") return {
      active_project: ACTIVE, active_target: null,
      totals: { projects: 1, targets: 0, harnesses: 0, harnesses_needing_review: 0, runs: 0, active_runs: 0, crashes: 0, crashes_needing_triage: 0, corpus_entries: 0 },
      recent_runs: [], top_targets: [], harness_reviews: [], crash_reviews: [],
      readiness: { state: "setup_required", score: 0, headline: "Discover", detail: "No targets", blockers: [], blocker_items: [] },
      next_actions: [], next_action_items: [],
    };
    if (command === "list_report_drafts") return [publicReport()];
    if (command === "system_status_cmd" || command === "effective_auto_revert_policy") return null;
    if (command === "save_report_draft") {
      if (runtime.saveDelay) await runtime.saveDelay;
      const id = typeof args.id === "string" ? args.id : `created-${++createdReports}`;
      stored = { ...stored, ...args, id, project: args.project === undefined ? stored.project : args.project };
      return publicReport();
    }
    throw new Error(`Unexpected operation: ${command}`);
  });
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
});

async function mount(activeProject = ACTIVE) {
  await act(async () => root.render(
    <I18nContext.Provider value={{ locale: "en", setLocale: () => {}, t: key => key }}>
      <ProjectContext.Provider value={{ activeProject, recentProjects: [activeProject], setActiveProject: () => {}, addRecent: () => {}, removeRecent: () => {}, deleteProjectData: async () => {} }}>
        <ToastContext.Provider value={{ toast: () => {} }}><DashboardView /></ToastContext.Provider>
      </ProjectContext.Provider>
    </I18nContext.Provider>,
  ));
  await click("dashboard.tabReports");
}

async function click(text: string) {
  const button = [...host.querySelectorAll("button")].find(item => item.textContent?.startsWith(text));
  if (!button) throw new Error(`Missing action ${text}: ${host.textContent}`);
  await act(async () => button.click());
}

async function edit(label: string, value: string) {
  const input = [...host.querySelectorAll("label")].find(item => item.textContent === label)?.querySelector("input");
  if (!input) throw new Error(`Missing field ${label}`);
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")!.set!.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

it("asks for the reports of the active project, not for those of every project", async () => {
  await mount();
  const listed = runtime.invoke.mock.calls.filter(([command]) => command === "list_report_drafts");
  expect(listed.length).toBeGreaterThan(0);
  for (const [, args] of listed) expect(args).toEqual({ project: ACTIVE });
});

it("preserves a redacted report's saved owner across repeated content edits in another project", async () => {
  await mount();
  for (const title of ["First edit", "Second edit"]) {
    await edit("dashboard.labelTitle", title);
    await click("common.saveDraft");
    expect(stored.title).toBe(title);
    expect(stored.project).toBe(OWNER);
  }
});

it("replaces a browser report owner only after an explicit project edit", async () => {
  await mount();
  await edit("dashboard.labelProject", "/projects/replacement");
  await click("common.saveDraft");
  expect(stored.project).toBe("/projects/replacement");
  await edit("dashboard.labelTitle", "Later content edit");
  await click("common.saveDraft");
  expect(stored.project).toBe("/projects/replacement");
});

it("keeps explicit local project editing on desktop", async () => {
  runtime.desktop = true;
  await mount();
  await edit("dashboard.labelProject", "/projects/local-replacement");
  await click("common.saveDraft");
  expect(stored.project).toBe("/projects/local-replacement");
});

it("preserves the saved owner when a desktop host selects the HTTP backend", async () => {
  runtime.desktop = true;
  runtime.httpOverride = true;
  await mount();
  await edit("dashboard.labelTitle", "Desktop HTTP edit");
  await click("common.saveDraft");
  expect(stored.title).toBe("Desktop HTTP edit");
  expect(stored.project).toBe(OWNER);
});

it("keeps report edits made during save and persists them on the next save", async () => {
  await mount();
  await edit("dashboard.labelTitle", "Clicked snapshot");
  let release!: () => void;
  runtime.saveDelay = new Promise<void>(resolve => { release = resolve; });
  await click("common.saveDraft");
  await edit("dashboard.labelTitle", "Newer edit");
  await edit("dashboard.labelProject", "/projects/newer-owner");
  await act(async () => release());
  expect(stored.title).toBe("Clicked snapshot");
  expect(host.querySelector<HTMLInputElement>("label input")?.value).toBe("Newer edit");
  runtime.saveDelay = null;
  await click("common.saveDraft");
  expect(stored.title).toBe("Newer edit");
  expect(stored.project).toBe("/projects/newer-owner");
});

it("does not replace a newly selected blank draft with an earlier save response", async () => {
  await mount();
  let release!: () => void;
  runtime.saveDelay = new Promise<void>(resolve => { release = resolve; });
  await click("common.saveDraft");
  await click("common.new");
  await edit("dashboard.labelTitle", "Different draft");
  await act(async () => release());
  expect(host.querySelector<HTMLInputElement>("label input")?.value).toBe("Different draft");
  expect(host.querySelector("textarea")?.value).toBe("");
});

it("retains the first saved ID for newer edits without creating duplicate drafts", async () => {
  await mount();
  await click("common.new");
  await edit("dashboard.labelTitle", "New report");
  const body = host.querySelector("textarea")!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(body, "# New report");
    body.dispatchEvent(new Event("input", { bubbles: true }));
  });
  let release!: () => void;
  runtime.saveDelay = new Promise<void>(resolve => { release = resolve; });
  await click("common.saveDraft");
  await click("common.saveDraft");
  await edit("dashboard.labelTitle", "New report edited while saving");
  await act(async () => release());
  const firstId = stored.id;
  runtime.saveDelay = null;
  await click("common.saveDraft");
  expect(stored.title).toBe("New report edited while saving");
  expect(stored.id).toBe(firstId);
  expect(createdReports).toBe(1);
});

it("does not assign an earlier save ID to an automatically selected report", async () => {
  await mount();
  let release!: () => void;
  runtime.saveDelay = new Promise<void>(resolve => { release = resolve; });
  await click("common.saveDraft");
  const body = host.querySelector("textarea")!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(body, "");
    body.dispatchEvent(new Event("input", { bubbles: true }));
  });
  const other = { ...stored, id: "other-report", title: "Other report", content: "# Other report", project: "<redacted-path>" };
  const originalInvoke = runtime.invoke.getMockImplementation()!;
  runtime.invoke.mockImplementation((command, args) => command === "list_report_drafts" ? Promise.resolve([other]) : originalInvoke(command, args));
  await mount("/projects/newly-selected-project");
  expect(host.querySelector<HTMLInputElement>("label input")?.value).toBe("Other report");
  await act(async () => release());
  runtime.saveDelay = null;
  await click("common.saveDraft");
  expect(stored.id).toBe(other.id);
  expect(stored.content).toBe(other.content);
});

function reportsByProject(lists: Record<string, ReportDraft[]>, slow?: { project: string; until: Promise<void> }) {
  const original = runtime.invoke.getMockImplementation()!;
  runtime.invoke.mockImplementation(async (command, args) => {
    if (command !== "list_report_drafts") return original(command, args);
    if (slow && args?.project === slow.project) await slow.until;
    return lists[args?.project] ?? [];
  });
}

const titleField = () => host.querySelector<HTMLInputElement>("label input")?.value;

it("does not show a slower answer for the project that was left", async () => {
  const ofA = { ...stored, id: "a-report", title: "Report of A", content: "# A", project: "<redacted-path>" };
  const ofB = { ...stored, id: "b-report", title: "Report of B", content: "# B", project: "<redacted-path>" };
  let release!: () => void;
  const until = new Promise<void>(resolve => { release = resolve; });
  reportsByProject({ "/projects/a": [ofA], "/projects/b": [ofB] }, { project: "/projects/a", until });

  await mount("/projects/a");
  await mount("/projects/b");
  await act(async () => release());

  expect(host.textContent).toContain("Report of B");
  expect(host.textContent).not.toContain("Report of A");
});

it("opens a report of the project switched to, unless the open one has unsaved edits", async () => {
  const ofA = { ...stored, id: "a-report", title: "Report of A", content: "# A", project: "<redacted-path>" };
  const ofB = { ...stored, id: "b-report", title: "Report of B", content: "# B", project: "<redacted-path>" };
  reportsByProject({ "/projects/a": [ofA], "/projects/b": [ofB] });

  await mount("/projects/a");
  expect(titleField()).toBe("Report of A");
  await mount("/projects/b");
  expect(titleField()).toBe("Report of B");

  await edit("dashboard.labelTitle", "Words not saved yet");
  await mount("/projects/a");
  expect(titleField()).toBe("Words not saved yet");
});

const projectField = () => [...host.querySelectorAll("label")]
  .find(item => item.querySelector("span")?.textContent === "dashboard.labelProject")
  ?.querySelector("input")?.value;

it("lets go of a report once it is saved, when the project changes again", async () => {
  const ofA = { ...stored, id: "a-report", title: "Report of A", content: "# A", project: "<redacted-path>" };
  const ofC = { ...stored, id: "c-report", title: "Report of C", content: "# C", project: "<redacted-path>" };
  reportsByProject({ "/projects/a": [ofA], "/projects/b": [], "/projects/c": [ofC] });

  await mount("/projects/a");
  await edit("dashboard.labelTitle", "Words not saved yet");
  await mount("/projects/b");
  expect(titleField()).toBe("Words not saved yet");
  await click("common.saveDraft");
  await mount("/projects/c");
  expect(titleField()).toBe("Report of C");
});

it("starts the blank draft of the project switched to, not of the one that was left", async () => {
  runtime.desktop = true;
  reportsByProject({});

  await mount("/projects/a");
  expect(projectField()).toBe("/projects/a");
  await mount("/projects/b");
  expect(projectField()).toBe("/projects/b");
});

it("does not put the workbench of the project that was left on screen after a reload", async () => {
  const base = runtime.invoke.getMockImplementation()!;
  let slow: Promise<void> | null = null;
  let release!: () => void;
  runtime.invoke.mockImplementation(async (command, args) => {
    if (command === "list_report_drafts") return [];
    if (command !== "workbench_dashboard") return base(command, args);
    const answer = {
      ...(await base(command, args)),
      readiness: { state: "unlisted", score: 0, headline: `Headline of ${args.project}`, detail: "", blockers: [], blocker_items: [] },
    };
    if (slow && args.project === "/projects/a") await slow;
    return answer;
  });
  await mount("/projects/a");
  // The reload a data change starts in A answers after the switch to B.
  slow = new Promise<void>(resolve => { release = resolve; });
  await act(async () => { emitDataChanged(); });
  await mount("/projects/b");
  await act(async () => release());
  await click("dashboard.tabOverview");

  expect(host.textContent).toContain("Headline of /projects/b");
  expect(host.textContent).not.toContain("Headline of /projects/a");
});

// Unsaved edits live only in the editor: whatever would replace them asks first.

const OTHER: ReportDraft = { id: "other-report", title: "Other title", project: "<redacted-path>", target: "parse", status: "Draft", content: "# Other report", updated_at: "2026-10-02T00:00:00Z", created_at: "2026-10-02T00:00:00Z" } as ReportDraft;
let questions: ConfirmOptions[];
let agree: boolean;
let leaveDashboard: () => Promise<boolean>;

function LeaveProbe() {
  const confirmLeave = useConfirmLeave();
  useEffect(() => {
    leaveDashboard = confirmLeave;
  }, [confirmLeave]);
  return null;
}

const TARGET: TargetContextValue = {
  ...DEFAULT_TARGET_STATE,
  target: "parse",
  selectionRepair: null,
  storageError: null,
  setTarget: () => {},
  setEngine: () => {},
  setLang: () => {},
  setCompiled: () => {},
  canResetTargetSelections: false,
  resetTargetSelections: () => {},
  retryStorage: () => {},
};

async function mountWithTwoReports() {
  questions = [];
  agree = false;
  const base = runtime.invoke.getMockImplementation()!;
  let listed: ReportDraft[] | null = null;
  runtime.invoke.mockImplementation(async (command, args) => {
    if (command === "list_report_drafts") {
      listed ??= [(await base(command, args))[0], OTHER];
      return listed;
    }
    if (command === "delete_report_draft") {
      listed = (listed ?? []).filter(report => report.id !== args.id);
      return null;
    }
    return base(command, args);
  });
  await act(async () => root.render(
    <I18nContext.Provider value={{ locale: "en", setLocale: () => {}, t: key => key }}>
      <ProjectContext.Provider value={{ activeProject: ACTIVE, recentProjects: [ACTIVE], setActiveProject: () => {}, addRecent: () => {}, removeRecent: () => {}, deleteProject: async () => {} } as never}>
        <ToastContext.Provider value={{ toast: () => {} }}>
          <ConfirmContext.Provider value={(options) => { questions.push(options); return Promise.resolve(agree); }}>
            <TargetContext.Provider value={TARGET}>
              <UnsavedWorkProvider><DashboardView /><LeaveProbe /></UnsavedWorkProvider>
            </TargetContext.Provider>
          </ConfirmContext.Provider>
        </ToastContext.Provider>
      </ProjectContext.Provider>
    </I18nContext.Provider>,
  ));
  await click("dashboard.tabReports");
}

function body(): string {
  return host.querySelector("textarea")!.value;
}

async function editBody(value: string) {
  const area = host.querySelector("textarea")!;
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, "value")!.set!.call(area, value);
    area.dispatchEvent(new Event("input", { bubbles: true }));
  });
}

it("asks before another saved report replaces unsaved edits", async () => {
  await mountWithTwoReports();
  await editBody("# Edited and not saved");

  await click("Other title");
  expect(questions.map(question => question.title)).toEqual(["unsaved.discardTitle"]);
  expect(body()).toBe("# Edited and not saved");

  agree = true;
  await click("Other title");
  expect(body()).toBe("# Other report");
});

it("opens another saved report without a question when nothing was edited", async () => {
  await mountWithTwoReports();
  await click("Other title");
  expect(questions).toEqual([]);
  expect(body()).toBe("# Other report");
});

it("asks before a blank report replaces unsaved edits", async () => {
  await mountWithTwoReports();
  await editBody("# Edited and not saved");
  await click("common.new");
  expect(questions.map(question => question.title)).toEqual(["unsaved.discardTitle"]);
  expect(body()).toBe("# Edited and not saved");
});

it("keeps unsaved edits of the open report when another report is deleted", async () => {
  await mountWithTwoReports();
  await editBody("# Edited and not saved");
  agree = true;
  const remove = [...host.querySelectorAll("button")].filter(item => item.textContent?.startsWith("common.delete"))[1];
  await act(async () => remove.click());
  expect(questions.map(question => question.title)).toEqual(["dashboard.deleteReportTitle"]);
  expect(body()).toBe("# Edited and not saved");
});

it("tells the app that leaving the dashboard would drop unsaved edits", async () => {
  await mountWithTwoReports();
  expect(await leaveDashboard()).toBe(true);
  expect(questions).toEqual([]);

  await editBody("# Edited and not saved");
  expect(await leaveDashboard()).toBe(false);
  expect(questions.map(question => question.title)).toEqual(["unsaved.discardTitle"]);

  await click("common.saveDraft");
  questions = [];
  expect(await leaveDashboard()).toBe(true);
  expect(questions).toEqual([]);
});

it("asks before a generated report replaces text typed while it was being written", async () => {
  await mountWithTwoReports();
  const base = runtime.invoke.getMockImplementation()!;
  let deliver!: (content: string) => void;
  runtime.invoke.mockImplementation(async (command, args) => (
    command === "generate_report" ? new Promise<string>(resolve => { deliver = resolve; }) : base(command, args)
  ));

  // Nothing is unsaved when the report is asked for, so nothing is asked.
  await click("dashboard.draftReport");
  expect(questions).toEqual([]);

  await editBody("# Typed while the model wrote");
  await act(async () => deliver("# Generated"));
  expect(questions.map(question => question.title)).toEqual(["unsaved.discardTitle"]);
  expect(body()).toBe("# Typed while the model wrote");
});

it("does not ask twice about edits the user already agreed to replace", async () => {
  await mountWithTwoReports();
  const base = runtime.invoke.getMockImplementation()!;
  runtime.invoke.mockImplementation(async (command, args) => (
    command === "generate_report" ? "# Generated" : base(command, args)
  ));
  await editBody("# Edited and not saved");
  agree = true;

  await click("dashboard.draftReport");
  expect(questions.map(question => question.title)).toEqual(["unsaved.discardTitle"]);
  expect(body()).toBe("# Generated");
});
