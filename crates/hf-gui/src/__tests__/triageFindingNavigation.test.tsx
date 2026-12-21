// @vitest-environment jsdom

import { act, useState } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { I18nContext } from "../i18nContext";
import { FindingSelectionProvider, FINDING_SELECTION_STORAGE_KEY } from "../providers/FindingSelectionContext";
import { PipelineContext } from "../providers/pipeline";
import { ProjectContext } from "../providers/project";
import { RunOutputContext, EMPTY_RUN_STATS } from "../providers/runOutput";
import { TargetContext } from "../providers/target";
import { ConfirmContext } from "../providers/confirm";
import { ToastContext } from "../components/ui/toastContext";
import { TriageView } from "../views/TriageView";
import { DashboardView } from "../views/DashboardView";
import { ReportsView } from "../views/ReportsView";
import type { FindingReviewItem, ReportDraft } from "../types";

const invoke = vi.hoisted(() => vi.fn());
const scanListeners = vi.hoisted(() => new Set<(event: { payload: unknown }) => void>());
const environment = vi.hoisted(() => ({ tauri: false }));
vi.mock("../lib", async () => ({
  ...(await vi.importActual<typeof import("../lib")>("../lib")),
  getTransport: () => ({ listen: async (_event: string, callback: (event: { payload: unknown }) => void) => { scanListeners.add(callback); return () => scanListeners.delete(callback); }, invoke: (command: string, args?: Record<string, unknown>) => command === "run_history" ? Promise.resolve([{ id: "retained-run" }]) : command === "defectdojo_configured" ? Promise.resolve(true) : invoke(command, args) }),
  isTauriEnvironment: () => environment.tauri,
}));

(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
Object.defineProperty(HTMLElement.prototype, "scrollIntoView", { configurable: true, value: () => undefined });

const PROJECT_A = "/workspace/a";
const PROJECT_B = "/workspace/b";

function finding(id: string, runId: string, project: string, input: string): FindingReviewItem {
  const claim = {
    determination: "not_verified" as const,
    status: "not_verified" as const,
    detail_code: "fixture",
    detail: "fixture",
    evidence: [],
  };
  return {
    crash: {
      id,
      run_id: runId,
      target_id: `${project}-target`,
      input_path: input,
      stack_signature: `${id}-signature`,
      kind: "Asan",
      summary: `${id} summary`,
      minimized: true,
      bug_report: null,
      casr: null,
      origin: "target",
    },
    project_root: project,
    target_id: `${project}-target`,
    target_symbol: "parse_packet",
    target_selector: "src/parser.c::parse_packet",
    target_language: "C",
    engine: "LibFuzzer",
    proof: {
      schema_version: 1,
      fault_origin: { ...claim, determination: "target", status: "supported" },
      deterministic_reproduction: claim,
      input_dependence: claim,
      casr_exploitability: { ...claim, determination: "unavailable", status: "unavailable" },
      external_reachability: claim,
      fix_verification: claim,
    } as FindingReviewItem["proof"],
    disposition: {
      schema_version: 1,
      disposition: "reachability_unproven",
      action: "demonstrate_reachability",
      action_detail: "show reachability",
      claim_ceiling: "target_fault_minimized",
      claim_limit: "not shown exploitable",
      evidence: [],
    },
    usage_review: "not_applicable",
    latest_scoped_actions_allowed: false,
    latest_scoped_action_reason: "This finding belongs to a historical run.",
  };
}

const older = finding("older-crash", "older-run", PROJECT_A, "/evidence/older/crash-input");
older.crash.casr = {
  severity: "Exploitable",
  severity_short: "write outside allocation",
  crashline: "historical/parser.c:73",
  stack: ["parse_legacy_frame", "dispatch_historical_input"],
  cluster: 17,
};
const newer = finding("newer-crash", "newer-run", PROJECT_A, "/evidence/newer/crash-input");
const projectB = finding("project-b-crash", "project-b-run", PROJECT_B, "/evidence/b/crash-input");
const resolved = {
  ...finding("resolved-crash", "older-run", PROJECT_A, "/evidence/resolved/crash-input"),
  disposition: { ...older.disposition, disposition: "resolved", action: "no_action", claim_ceiling: "remediation_verified" },
} as FindingReviewItem;

function Providers({ children, locale = "en", translate = (key) => key, selectedTarget = "", lastTarget = "latest_target" }: {
  children: React.ReactNode;
  selectedTarget?: string;
  lastTarget?: string;
  locale?: "en" | "zh";
  translate?: (key: string, params?: Record<string, string | number>) => string;
}) {
  const [activeProject, setActiveProject] = useState(PROJECT_A);
  return (
    <I18nContext.Provider value={{ locale, setLocale: () => undefined, t: translate }}>
      <ProjectContext.Provider value={{
        activeProject,
        recentProjects: [PROJECT_A, PROJECT_B],
        setActiveProject,
        addRecent: () => undefined,
        removeRecent: () => undefined,
        deleteProjectData: async () => undefined,
      }}>
        <PipelineContext.Provider value={{ completed: [], isDone: () => false, currentStage: "triage", coreStages: [], isSkipped: () => false, markDone: () => undefined, markSkipped: () => undefined, reset: () => undefined }}>
          <TargetContext.Provider value={{ target: selectedTarget, engine: "libfuzzer", lang: "c", compiled: false, selectionRepair: null, storageError: null, setTarget: () => undefined, setEngine: () => undefined, setLang: () => undefined, setCompiled: () => undefined, canResetTargetSelections: false, resetTargetSelections: () => undefined, retryStorage: () => undefined }}>
            <RunOutputContext.Provider value={{ log: [], stats: EMPTY_RUN_STATS, summary: { edges: 12, crashes: 1, execs: 40, executions: null }, running: false, cancelling: false, lastTarget, lastEngine: "libfuzzer", runFuzzer: async () => ({ crashes: 0, cancelled: false }), replayRun: async () => ({ crashes: 0, cancelled: false }), runSyzkaller: async () => ({ crashes: 0, cancelled: false }), cancelRun: async () => undefined }}>
              <ToastContext.Provider value={{ toast: () => undefined }}>
                <ConfirmContext.Provider value={async () => true}>
                  <FindingSelectionProvider>
                    <button type="button" onClick={() => setActiveProject(PROJECT_B)}>switch project</button>
                    {children}
                  </FindingSelectionProvider>
                </ConfirmContext.Provider>
              </ToastContext.Provider>
            </RunOutputContext.Provider>
          </TargetContext.Provider>
        </PipelineContext.Provider>
      </ProjectContext.Provider>
    </I18nContext.Provider>
  );
}

function NavigationHost() {
  const [view, setView] = useState<"dashboard" | "triage">("dashboard");
  return view === "dashboard"
    ? <DashboardView onNavigate={(next) => setView(next === "triage" ? "triage" : "dashboard")} />
    : <TriageView />;
}

async function flush() {
  await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}

// The report preview is a fixed overlay; scope control lookups to the newest
// one so a hidden duplicate elsewhere in the tree cannot satisfy a selector.
function previewOverlay(root: HTMLElement): HTMLElement | null {
  const overlays = [...root.querySelectorAll<HTMLElement>("div")].filter(
    (node) => typeof node.className === "string" && node.className.includes("fixed inset-0"),
  );
  return overlays[overlays.length - 1] ?? null;
}

async function untilOverlay(root: HTMLElement): Promise<HTMLElement> {
  await act(async () => { await vi.dynamicImportSettled(); });
  // The preview mounts on the document body, not inside the view.
  const overlay = previewOverlay(root.ownerDocument.body);
  if (!overlay) throw new Error(`report preview never appeared: ${root.textContent}`);
  return overlay;
}

const draft: ReportDraft = {
  id: "draft-1",
  title: "Parser findings",
  project: PROJECT_A,
  target: "src/parser.c::parse",
  status: "Reviewed",
  updated_at: "2026-10-01T00:00:00Z",
  content: "# Parser findings",
};

describe("retained finding navigation", () => {
  let container: HTMLDivElement;
  let root: ReturnType<typeof createRoot>;

  beforeEach(() => {
    invoke.mockReset();
    environment.tauri = false;
    localStorage.clear();
    localStorage.setItem(FINDING_SELECTION_STORAGE_KEY, JSON.stringify({
      [PROJECT_A]: { findingId: older.crash.id, runId: older.crash.run_id },
      [PROJECT_B]: { findingId: projectB.crash.id, runId: projectB.crash.run_id },
    }));
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") return Promise.resolve(args?.project === PROJECT_B ? [projectB] : [newer, older]);
      if (command === "finding_review") {
        return Promise.resolve(args?.findingId === older.crash.id ? older : projectB);
      }
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    container = document.createElement("div");
    document.body.append(container);
    root = createRoot(container);
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });

  it("shows repeated crashes as one group with their occurrence and run counts", async () => {
    const repeat = (id: string, run: string) => ({ ...finding(id, run, PROJECT_A, `/evidence/${id}`), crash: { ...finding(id, run, PROJECT_A, `/evidence/${id}`).crash, stack_signature: "shared-signature" } });
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([repeat("first-hit", "run-1"), newer, repeat("second-hit", "run-1"), repeat("third-hit", "run-2")]);
      if (command === "finding_review") return Promise.resolve(older);
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    const translate = (key: string, params?: Record<string, string | number>) => params ? `${key}:${Object.values(params).join("/")}` : key;
    await act(async () => root.render(<Providers translate={translate}><TriageView /></Providers>));
    await flush();
    const rows = [...container.querySelectorAll("button")].filter((button) => button.textContent?.startsWith("parse_packet ·"));
    expect(rows).toHaveLength(2);
    expect(container.textContent).toContain("triage.occurrences:3/2");
    expect(container.textContent).not.toContain("third-hi");
    const toggle = container.querySelector<HTMLButtonElement>('[aria-label="triage.showOccurrences"]');
    expect(toggle).not.toBeNull();
    await act(async () => toggle!.click());
    expect(container.textContent).toContain("third-hi");
  });

  it("shows what happened, the source it happened in, and the retained verdict", async () => {
    const evidenced: FindingReviewItem = {
      ...older,
      fault_statement: { en: "A write of 1 byte, 0 bytes past a heap block.", zh: "写入 1 字节。" },
      verdict: { reproduces_deterministically: true, likely_target_bug: false, broken_precondition: "text ends in NUL", confidence: "high", reasons: ["no caller passes it"] },
      crash: { ...older.crash, source_excerpts: [{ site: "allocation", function: "make", file: "src/buffer.c", first_line: 3, line: 4, text: "int n = len;\nbuf = malloc(n);" }] },
    };
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([newer, evidenced]);
      if (command === "finding_review") return Promise.resolve(evidenced);
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    const translate = (key: string, params?: Record<string, string | number>) => params ? `${key}:${Object.values(params).join("/")}` : key;
    await act(async () => root.render(<Providers translate={translate}><TriageView /></Providers>));
    await flush();
    expect(container.querySelector('[data-testid="fault-statement"]')?.textContent).toBe("A write of 1 byte, 0 bytes past a heap block.");
    const source = container.querySelector('[data-testid="fault-source"]');
    expect(source?.textContent).toContain("src/buffer.c:4");
    expect(source?.querySelector('[aria-current="location"]')?.textContent).toContain("buf = malloc(n);");
    // The verdict was read back, not asked for.
    expect(container.textContent).toContain("triage.brokenPrecondition:text ends in NUL");
    expect(container.textContent).toContain("triage.verifyAgain");
    expect(invoke.mock.calls.some(([command]) => command === "verify_crash")).toBe(false);
  });

  it("drafts a GitHub or GitLab issue for the open finding", async () => {
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") return Promise.resolve([newer, older]);
      if (command === "finding_review") return Promise.resolve(older);
      if (command === "issue_export") return Promise.resolve({ crash_id: args?.crashId, provider: "gitlab", title: "Heap overflow in parse_legacy_frame", description: "body", labels: ["fuzzing"], project_web_url: null, issue_url: null, can_file: false });
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const draft = [...container.querySelectorAll("button")].find((button) => button.textContent === "triage.draftIssue");
    expect(draft).toBeTruthy();
    await act(async () => draft!.click());
    await flush();
    expect(invoke).toHaveBeenCalledWith("issue_export", { project: PROJECT_A, crashId: older.crash.id });
    expect(container.textContent).toContain("Heap overflow in parse_legacy_frame");
  });

  it.each([false, true])("exports the latest run as SARIF (desktop %s)", async (desktop) => {
    environment.tauri = desktop;
    localStorage.clear();
    const downloads: string[] = [];
    const createObjectURL = vi.fn(() => "blob:sarif");
    Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() });
    const click = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(function (this: HTMLAnchorElement) { downloads.push(this.download); });
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([newer, older]);
      if (command === "sarif_document") return Promise.resolve("{\"version\":\"2.1.0\"}");
      if (command === "export_sarif") return Promise.resolve("/exports/latest_target.sarif");
      if (command === "report_formats") return Promise.resolve(["md"]);
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    try {
      await act(async () => root.render(<Providers><TriageView /></Providers>));
      await flush();
      const button = [...container.querySelectorAll("button")].find((item) => item.textContent === "triage.exportSarif");
      expect(button).toBeTruthy();
      await act(async () => button!.click());
      await flush();
      if (desktop) {
        expect(invoke).toHaveBeenCalledWith("export_sarif", { project: PROJECT_A, target: "latest_target" });
        expect(container.textContent).toContain("triage.sarifSaved");
      } else {
        expect(invoke).toHaveBeenCalledWith("sarif_document", { project: PROJECT_A, target: "latest_target" });
        expect(downloads).toEqual(["oxfuzz_latest_target.sarif"]);
      }
    } finally {
      click.mockRestore();
    }
  });

  it("shows one finding status: state, next step, and what is not established", async () => {
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const status = container.querySelector('[data-testid="finding-status"]');
    expect(status?.textContent).toContain("triage.disposition.reachability_unproven");
    expect(status?.textContent).toContain("show reachability");
    expect(status?.textContent).toContain("not shown exploitable");
    // The list row no longer repeats the raw CASR determination.
    const rows = [...container.querySelectorAll("button")].filter((button) => button.textContent?.startsWith("parse_packet ·"));
    expect(rows.every((row) => !row.textContent?.includes("· unavailable"))).toBe(true);
  });

  it("releases and re-holds a finding only through the explicit usage review", async () => {
    const held = { ...older, usage_review: "held", disposition: { ...older.disposition, disposition: "input_independent_fault" } } as FindingReviewItem;
    const released = { ...older, usage_review: "released" } as FindingReviewItem;
    let current = held;
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") return Promise.resolve([current]);
      if (command === "finding_review") return Promise.resolve(current);
      if (command === "finding_usage_review") {
        current = args?.accepted ? released : held;
        return Promise.resolve(current);
      }
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const panel = () => container.querySelector<HTMLElement>('[data-testid="usage-review"]');
    expect(panel()?.textContent).toContain("triage.usageHeldDetail");
    expect(invoke).not.toHaveBeenCalledWith("finding_usage_review", expect.anything());

    await act(async () => panel()?.querySelector("button")?.click());
    await flush();
    expect(invoke).toHaveBeenCalledWith("finding_usage_review", { project: PROJECT_A, findingId: older.crash.id, accepted: true });
    expect(panel()?.textContent).toContain("triage.usageReleasedDetail");

    await act(async () => panel()?.querySelector("button")?.click());
    await flush();
    expect(invoke).toHaveBeenCalledWith("finding_usage_review", { project: PROJECT_A, findingId: older.crash.id, accepted: false });
    expect(panel()?.textContent).toContain("triage.usageHeldDetail");
  });

  it("reloads the open finding after a full triage changed it", async () => {
    let triaged = false;
    const minimized = { ...older, disposition: { ...older.disposition, action_detail: "minimized and confirmed" } } as FindingReviewItem;
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([newer, older]);
      if (command === "finding_review") return Promise.resolve(triaged ? minimized : older);
      if (command === "triage") { triaged = true; return Promise.resolve([older.crash]); }
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    expect(container.querySelector('[data-testid="finding-status"]')?.textContent).toContain("show reachability");
    const aiTriage = [...container.querySelectorAll("button")].find((button) => button.textContent === "parity.analysis.triage.ai");
    await act(async () => aiTriage?.click());
    await flush();
    await flush();
    expect(container.querySelector('[data-testid="finding-status"]')?.textContent).toContain("minimized and confirmed");
  });

  it("requests all dispositions for the exact run opened from history", async () => {
    localStorage.clear();
    await act(async () => root.render(<Providers><TriageView initialRunId="older-run" /></Providers>));
    await flush();
    const request = invoke.mock.calls.find(([command]) => command === "finding_review_queue")?.[1];
    expect(request).toMatchObject({ project: PROJECT_A, filter: { run_id: "older-run", disposition: { mode: "all" } } });
    expect(invoke.mock.calls.some(([command]) => command === "scan_crashes" || command === "triage_crashes")).toBe(false);
  });

  it("keeps a saved finding from another run out of the scoped review", async () => {
    await act(async () => root.render(<Providers><TriageView initialRunId="newer-run" /></Providers>));
    await flush();
    expect(invoke.mock.calls.some(([command, args]) => command === "finding_review" && args.findingId === older.crash.id)).toBe(false);
    expect(container.textContent).not.toContain("historical/parser.c:73");
  });

  it("opens the latest occurrence when the saved finding's bug recurred in the latest run", async () => {
    // The saved selection was an older occurrence; the latest run reproduced
    // the same bug, so restoring the old one disabled Compose Report, SARIF
    // and DefectDojo until the user found and clicked the newer row.
    const oldOccurrence = { ...older, bug_key: "t:bug-1" } as FindingReviewItem;
    const latestOccurrence = {
      ...finding("latest-crash", "latest-run", PROJECT_A, "/evidence/latest/crash-input"),
      bug_key: "t:bug-1",
      latest_scoped_actions_allowed: true,
      latest_scoped_action_reason: null,
    } as FindingReviewItem;
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") return Promise.resolve([oldOccurrence, latestOccurrence]);
      if (command === "finding_review") {
        return Promise.resolve(args?.findingId === latestOccurrence.crash.id ? latestOccurrence : oldOccurrence);
      }
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    await flush();
    const reviewed = invoke.mock.calls.filter(([command]) => command === "finding_review").map(([, args]) => args.findingId);
    expect(reviewed[reviewed.length - 1]).toBe(latestOccurrence.crash.id);
    expect(container.textContent).not.toContain("This finding belongs to a historical run.");
  });

  it("restores exact historical evidence per project without starting work", async () => {
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    expect(container.textContent).toContain("crash-input");
    expect(container.querySelector('[title="/evidence/older/crash-input"]')).not.toBeNull();
    expect(container.textContent).toContain("historical/parser.c:73");
    expect(container.textContent).toContain("parse_legacy_frame");

    const switchButton = [...container.querySelectorAll("button")].find((button) => button.textContent === "switch project");
    await act(async () => switchButton?.click());
    await flush();
    expect(container.querySelector('[title="/evidence/b/crash-input"]')).not.toBeNull();

    const commands = invoke.mock.calls.map(([command]) => command);
    expect(commands).toContain("finding_review_queue");
    expect(commands).toContain("finding_review");
    expect(commands).not.toContain("triage");
    expect(commands).not.toContain("generate_report");
    expect(commands).not.toContain("export_repro");
    expect(commands).not.toContain("push_to_defectdojo");
  });

  it("opens the exact dashboard finding in Triage", async () => {
    localStorage.removeItem(FINDING_SELECTION_STORAGE_KEY);
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "workbench_dashboard") return Promise.resolve({
        active_project: PROJECT_A,
        active_target: null,
        totals: { projects: 1, targets: 1, harnesses: 1, harnesses_needing_review: 0, runs: 2, active_runs: 0, crashes: 1, crashes_needing_triage: 1, corpus_entries: 0 },
        recent_runs: [], top_targets: [], harness_reviews: [],
        crash_reviews: [{ crash_id: older.crash.id, run_id: older.crash.run_id, target_id: older.target_id, target_symbol: older.target_symbol, kind: older.crash.kind, summary: older.crash.summary, severity: "Unclassified", minimized: true, has_bug_report: false, proof: older.proof, disposition: older.disposition }],
        readiness: { state: "active", score: 90, headline: "active", detail: "active", blockers: [], blocker_items: [] },
        next_actions: [], next_action_items: [],
      });
      if (command === "list_report_drafts") return Promise.resolve([]);
      if (command === "system_status_cmd") return Promise.resolve(null);
      if (command === "effective_auto_revert_policy") return Promise.reject(new Error("unconfigured"));
      if (command === "finding_review_queue") return Promise.resolve([newer, older]);
      if (command === "finding_review") return Promise.resolve(args?.findingId === older.crash.id ? older : newer);
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><NavigationHost /></Providers>));
    await flush();
    const open = [...container.querySelectorAll("button")].find((button) => button.textContent?.includes("dashboard.openFinding"));
    expect(open).toBeDefined();
    await act(async () => open?.click());
    await flush();

    expect(container.querySelector('[title="/evidence/older/crash-input"]')).not.toBeNull();
    const detailCall = invoke.mock.calls.find(([command]) => command === "finding_review");
    expect(detailCall?.[1]).toMatchObject({ project: PROJECT_A, findingId: older.crash.id });
    expect(invoke.mock.calls.map(([command]) => command)).not.toContain("triage");
  });

  it("ignores late queue and detail responses from the previous project", async () => {
    let resolveQueueA: (items: FindingReviewItem[]) => void = () => undefined;
    let resolveDetailA: (item: FindingReviewItem) => void = () => undefined;
    const queueA = new Promise<FindingReviewItem[]>((resolve) => { resolveQueueA = resolve; });
    const detailA = new Promise<FindingReviewItem>((resolve) => { resolveDetailA = resolve; });
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") return args?.project === PROJECT_A ? queueA : Promise.resolve([projectB]);
      if (command === "finding_review") return args?.project === PROJECT_A ? detailA : Promise.resolve(projectB);
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><TriageView /></Providers>));
    const switchButton = [...container.querySelectorAll("button")].find((button) => button.textContent === "switch project");
    await act(async () => switchButton?.click());
    await flush();
    expect(container.querySelector('[title="/evidence/b/crash-input"]')).not.toBeNull();

    await act(async () => {
      resolveQueueA([older]);
      resolveDetailA(older);
      await Promise.resolve();
    });
    expect(container.querySelector('[title="/evidence/b/crash-input"]')).not.toBeNull();
    expect(container.querySelector('[title="/evidence/older/crash-input"]')).toBeNull();
  });

  it("requests resolved history only after the explicit filter change", async () => {
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") {
        const filter = args?.filter as { disposition?: { mode?: string; value?: string } };
        return Promise.resolve(filter.disposition?.value === "resolved" ? [resolved] : [older]);
      }
      if (command === "finding_review") return Promise.resolve(args?.findingId === resolved.crash.id ? resolved : older);
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const disposition = container.querySelector<HTMLSelectElement>('[aria-label="triage.filterDisposition"]');
    expect(disposition).not.toBeNull();
    await act(async () => {
      if (disposition) {
        disposition.value = "only:resolved";
        disposition.dispatchEvent(new Event("change", { bubbles: true }));
      }
    });
    await flush();
    expect(container.textContent).toContain("resolved");
    expect(invoke.mock.calls.some(([command, args]) => command === "finding_review_queue" && args.filter.disposition.value === "resolved")).toBe(true);

    const resolvedRow = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("resolved-crash summary"));
    await act(async () => resolvedRow?.click());
    await flush();
    expect(disposition?.value).toBe("only:resolved");
    expect(container.textContent).toContain("resolved-crash summary");
    expect(container.querySelector('[title="/evidence/resolved/crash-input"]')).not.toBeNull();
  });

  it("renders verification confidence, reproduction, and retained reasons", async () => {
    const verifiable = {
      ...newer,
      latest_scoped_actions_allowed: true,
      latest_scoped_action_reason: null,
    };
    localStorage.setItem(FINDING_SELECTION_STORAGE_KEY, JSON.stringify({
      [PROJECT_A]: { findingId: verifiable.crash.id, runId: verifiable.crash.run_id },
    }));
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([verifiable]);
      if (command === "finding_review") return Promise.resolve(verifiable);
      if (command === "verify_crash") return Promise.resolve({
        likely_target_bug: true,
        reproduces_deterministically: true,
        confidence: "high",
        reasons: ["distinctive retained verdict reason"],
      });
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const verify = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("triage.verifyCrash"));
    await act(async () => verify?.click());
    await flush();
    expect(container.textContent).toContain("distinctive retained verdict reason");

    const verifyCall = invoke.mock.calls.find(([command]) => command === "verify_crash");
    expect(verifyCall?.[1]).toEqual({
      project: PROJECT_A,
      target: "parse_packet",
      runId: verifiable.crash.run_id,
      crashId: verifiable.crash.id,
    });
    expect(container.textContent).toContain("triage.confidence");
    expect(container.textContent).toContain("triage.reproduces");
  });

  it("keeps an exact selected finding visible outside the active queue filter", async () => {
    localStorage.setItem(FINDING_SELECTION_STORAGE_KEY, JSON.stringify({
      [PROJECT_A]: { findingId: resolved.crash.id, runId: resolved.crash.run_id },
    }));
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([]);
      if (command === "finding_review") return Promise.resolve(resolved);
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();

    expect(container.querySelector('[title="/evidence/resolved/crash-input"]')).not.toBeNull();
    expect(container.textContent).toContain("gui.noFindingsHint");
  });

  it("moves on from a remembered finding that a re-scan replaced", async () => {
    // A re-scan can retire the finding the view last showed. Reopening Triage
    // then greeted the operator with "finding ... is unavailable or was
    // deleted" for something they never asked to open.
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") return Promise.resolve([newer]);
      if (command === "finding_review") {
        return args?.findingId === newer.crash.id
          ? Promise.resolve(newer)
          : Promise.reject(new Error(`validation error: finding ${String(args?.findingId)} not found`));
      }
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    await flush();

    expect(container.textContent).not.toContain("triage.findingUnavailable");
    expect(container.querySelector('[title="/evidence/newer/crash-input"]')).not.toBeNull();
    const stored = JSON.parse(localStorage.getItem(FINDING_SELECTION_STORAGE_KEY) ?? "{}");
    expect(stored[PROJECT_A].findingId).toBe(newer.crash.id);
  });

  it("forgets a remembered finding that is gone when nothing else is retained", async () => {
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") return Promise.resolve([]);
      if (command === "finding_review") {
        return Promise.reject(new Error(`validation error: finding ${String(args?.findingId)} not found`));
      }
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    await flush();

    expect(container.textContent).not.toContain("triage.findingUnavailable");
    const stored = JSON.parse(localStorage.getItem(FINDING_SELECTION_STORAGE_KEY) ?? "{}");
    expect(stored[PROJECT_A]).toBeUndefined();
  });

  it("does not expose latest-target actions while exact detail is pending or missing", async () => {
    let rejectDetail: (error: Error) => void = () => undefined;
    const pendingDetail = new Promise<FindingReviewItem>((_resolve, reject) => { rejectDetail = reject; });
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([]);
      if (command === "finding_review") return pendingDetail;
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const reportButton = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("triage.composeReport"));
    expect(reportButton?.disabled).toBe(true);

    await act(async () => {
      rejectDetail(new Error("deleted"));
      await Promise.resolve();
    });
    await flush();
    expect(reportButton?.disabled).toBe(true);
    expect(container.textContent).toContain("triage.findingUnavailable");
    expect(invoke.mock.calls.map(([command]) => command)).not.toContain("generate_report");
  });

  it.each(["completed", "cancelled"])("keeps a newer row selection when an earlier scan is %s", async (outcome) => {
    let resolveScan: (crashes: FindingReviewItem["crash"][]) => void = () => undefined;
    let rejectScan: (error: Error) => void = () => undefined;
    const pendingScan = new Promise<FindingReviewItem["crash"][]>((resolve, reject) => { resolveScan = resolve; rejectScan = reject; });
    invoke.mockImplementation((command: string, args?: Record<string, unknown>) => {
      if (command === "finding_review_queue") return Promise.resolve([older, newer]);
      if (command === "finding_review") return Promise.resolve(args?.findingId === newer.crash.id ? newer : older);
      if (command === "scan_crashes") return pendingScan;
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const scan = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("triage.scanForCrashes"));
    await act(async () => scan?.click());
    const newerRow = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("newer-crash summary"));
    await act(async () => newerRow?.click());
    await flush();

    expect(container.querySelector('[title="/evidence/newer/crash-input"]')).not.toBeNull();
    expect(scan?.disabled).toBe(true);
    await act(async () => scan?.click());
    expect(invoke.mock.calls.filter(([command]) => command === "scan_crashes")).toHaveLength(1);

    await act(async () => {
      if (outcome === "cancelled") rejectScan(new Error("cancelled"));
      else resolveScan([older.crash]);
      await Promise.resolve();
    });
    await flush();
    expect(container.querySelector('[title="/evidence/newer/crash-input"]')).not.toBeNull();
    expect(container.textContent).toContain(`triage.scanPhase.${outcome}`);
  });

  it("scans the selected target when no run finished in this session", async () => {
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review") return Promise.resolve(older);
      return Promise.resolve([]);
    });
    await act(async () => root.render(<Providers selectedTarget="parse_packet" lastTarget=""><TriageView /></Providers>));
    await flush();
    const scan = [...container.querySelectorAll("button")].find(b => b.textContent?.includes("triage.scanForCrashes"));
    expect(scan?.disabled).toBe(false);
    await act(async () => scan?.click());
    await flush();
    expect(invoke.mock.calls.find(([cmd]) => cmd === "scan_crashes")?.[1]).toMatchObject({ target: "parse_packet" });
  });

  it("explains why a scan is unavailable when no target is known", async () => {
    invoke.mockImplementation((command: string) => Promise.resolve(command === "finding_review" ? older : []));
    await act(async () => root.render(<Providers lastTarget=""><TriageView /></Providers>));
    await flush();
    const scan = [...container.querySelectorAll("button")].find(b => b.textContent?.includes("triage.scanForCrashes"));
    expect(scan?.disabled).toBe(true);
    expect(scan?.title).toBe("triage.scanNeedsTarget");
  });

  it("shows only its scan progress and waits for cancellation teardown", async () => {
    let rejectScan: (error: Error) => void = () => undefined;
    const pendingScan = new Promise<never>((_resolve, reject) => { rejectScan = reject; });
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([]);
      if (command === "scan_crashes") return pendingScan;
      if (command === "cancel_crash_scan") return Promise.resolve("accepted");
      if (command === "finding_review") return Promise.resolve(older);
      return Promise.resolve([]);
    });
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    await act(async () => [...container.querySelectorAll("button")].find(b => b.textContent?.includes("triage.scanForCrashes"))?.click());
    const args = invoke.mock.calls.find(([cmd]) => cmd === "scan_crashes")?.[1];
    expect(args?.scanId).toEqual(expect.any(String));
    expect(args).not.toHaveProperty("ai");
    const event = { scan_id: args?.scanId, run_id: "run", phase: "casr", total_inputs: 100, input_limit_reached: true, collection_limit: 1024, replay_limit: 128, processed_inputs: 12, findings: 0, elapsed_secs: 4 };
    await act(async () => { for (const listener of scanListeners) listener({ payload: event }); });
    expect(container.textContent).toContain("triage.scanPhase.casr");
    expect(container.textContent).toContain("triage.scanLimitNotice");
    expect(container.textContent).toContain("triage.scanProcessed");
    await act(async () => { for (const listener of scanListeners) listener({ payload: { ...event, scan_id: "another-scan", phase: "failed" } }); });
    expect(container.textContent).not.toContain("triage.scanPhase.failed");
    const stop = [...container.querySelectorAll("button")].find(b => b.textContent?.includes("triage.stopScan"));
    await act(async () => stop?.click());
    expect(invoke).toHaveBeenCalledWith("cancel_crash_scan", { scanId: args?.scanId });
    expect(container.textContent).toContain("triage.stoppingScan");
    expect(stop?.disabled).toBe(true);
    await act(async () => { rejectScan(new Error("cancelled")); });
    await flush();
    expect(container.textContent).toContain("triage.scanCancelled");
    expect(container.textContent).not.toContain("triage.scanFailed");
    expect(scanListeners.size).toBe(0);
  });

  it("composes and saves a selected latest finding in the interface language", async () => {
    const selected = {
      ...newer,
      target_symbol: "selected_target",
      target_selector: "src/selected.c::selected_target",
      latest_scoped_actions_allowed: true,
      latest_scoped_action_reason: null,
    };
    environment.tauri = true;
    localStorage.setItem(FINDING_SELECTION_STORAGE_KEY, JSON.stringify({
      [PROJECT_A]: { findingId: selected.crash.id, runId: selected.crash.run_id },
    }));
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([selected]);
      if (command === "finding_review") return Promise.resolve(selected);
      if (command === "report_formats") return Promise.resolve(["md"]);
      if (command === "generate_report") return Promise.resolve("# 中文分类报告");
      if (command === "save_report_draft") return Promise.resolve({ id: "draft-id" });
      if (command === "export_repro") return Promise.resolve("/tmp/reproduction");
      if (command === "push_to_defectdojo") return Promise.resolve({ findings_pushed: 1 });
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    const translate = (key: string, params?: Record<string, string | number>) => (
      key === "reports.triageDraftTitle"
        ? `分类定级报告 — ${params?.target}`
        : key
    );

    await act(async () => root.render(<Providers locale="zh" translate={translate}><TriageView /></Providers>));
    await flush();
    const compose = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("triage.composeReport"));
    await act(async () => compose?.click());
    await flush();
    const reproduction = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("triage.downloadRepro"));
    await act(async () => reproduction?.click());
    await flush();
    const publish = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("triage.pushToDefectDojo"));
    await act(async () => publish?.click());
    await flush();

    expect(invoke.mock.calls.find(([command]) => command === "generate_report")?.[1]).toEqual({
      project: PROJECT_A,
      target: "src/selected.c::selected_target",
      language: "zh",
      expectedRunId: "newer-run",
    });
    expect(invoke.mock.calls.find(([command]) => command === "export_repro")?.[1]).toEqual({
      project: PROJECT_A,
      target: "src/selected.c::selected_target",
      engine: "LibFuzzer",
      lang: "C",
      crash: "newer-crash",
    });
    expect(invoke.mock.calls.find(([command]) => command === "push_to_defectdojo")?.[1]).toEqual({
      project: PROJECT_A,
      target: "src/selected.c::selected_target",
      expectedRunId: "newer-run",
    });
    expect(invoke.mock.calls.find(([command]) => command === "save_report_draft")?.[1]).toMatchObject({
      title: "分类定级报告 — selected_target",
      project: PROJECT_A,
      target: "src/selected.c::selected_target",
      status: "Draft",
      content: "# 中文分类报告",
    });
  });

  it("saves a composed report even when the view was left while it was being written", async () => {
    const selected = {
      ...newer,
      target_symbol: "selected_target",
      target_selector: "src/selected.c::selected_target",
      latest_scoped_actions_allowed: true,
      latest_scoped_action_reason: null,
    };
    localStorage.setItem(FINDING_SELECTION_STORAGE_KEY, JSON.stringify({
      [PROJECT_A]: { findingId: selected.crash.id, runId: selected.crash.run_id },
    }));
    let finish: (markdown: string) => void = () => undefined;
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([selected]);
      if (command === "finding_review") return Promise.resolve(selected);
      if (command === "report_formats") return Promise.resolve(["md"]);
      if (command === "generate_report") return new Promise<string>((resolve) => { finish = resolve; });
      if (command === "save_report_draft") return Promise.resolve({ id: "draft-id" });
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });
    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const compose = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("triage.composeReport"));
    await act(async () => compose?.click());
    // Composing takes a minute or more; the operator opens another view.
    await act(async () => root.render(<Providers><div /></Providers>));
    await act(async () => { finish("# Report"); await Promise.resolve(); });
    await flush();
    // The finished text used to be discarded with the view that asked for it.
    expect(invoke.mock.calls.find(([command]) => command === "save_report_draft")?.[1]).toMatchObject({
      project: PROJECT_A,
      target: "src/selected.c::selected_target",
      status: "Draft",
      content: "# Report",
    });
  });

  it("offers only Markdown export for a browser-composed triage report", async () => {
    const selected = {
      ...newer,
      latest_scoped_actions_allowed: true,
      latest_scoped_action_reason: null,
    };
    localStorage.setItem(FINDING_SELECTION_STORAGE_KEY, JSON.stringify({
      [PROJECT_A]: { findingId: selected.crash.id, runId: selected.crash.run_id },
    }));
    invoke.mockImplementation((command: string) => {
      if (command === "finding_review_queue") return Promise.resolve([selected]);
      if (command === "finding_review") return Promise.resolve(selected);
      // The service may support native-only formats; the browser has no
      // matching export endpoint, so the menu must not offer them.
      if (command === "report_formats") return Promise.resolve(["md", "pdf"]);
      if (command === "generate_report") return Promise.resolve("# Report");
      if (command === "save_report_draft") return Promise.resolve({ id: "draft-id" });
      // Triage also lists binary-only sessions; these projects have none.
      if (command === "binary_sessions") return Promise.resolve([]);
      throw new Error(`unexpected command ${command}`);
    });

    await act(async () => root.render(<Providers><TriageView /></Providers>));
    await flush();
    const compose = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("triage.composeReport"));
    if (!compose) throw new Error(`compose button not found: ${container.textContent}`);
    await act(async () => compose.click());

    // The preview chunk is lazy-loaded; await its overlay as a concrete signal
    // instead of guessing how many ticks the import needs.
    const overlay = await untilOverlay(container);
    const exportTrigger = [...overlay.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("common.export"));
    if (!exportTrigger) throw new Error(`export button not found: ${overlay.textContent}`);
    await act(async () => exportTrigger.click());
    await flush();

    const options = [...overlay.querySelectorAll('[role="option"]')].map((option) => option.textContent);
    expect(options).toContain("Markdown (.md)");
    expect(options.join(" ")).not.toContain("HTML");
    expect(options.join(" ")).not.toContain("PDF");
  });

  it("notifies sibling report listings when the workbench deletes a draft", async () => {
    let deleted = false;
    invoke.mockImplementation((command: string) => {
      if (command === "workbench_dashboard") return Promise.resolve({
        active_project: PROJECT_A,
        active_target: null,
        totals: { projects: 1, targets: 1, harnesses: 1, harnesses_needing_review: 0, runs: 2, active_runs: 0, crashes: 1, crashes_needing_triage: 1, corpus_entries: 0 },
        recent_runs: [], top_targets: [], harness_reviews: [], crash_reviews: [],
        readiness: { state: "active", score: 90, headline: "active", detail: "active", blockers: [], blocker_items: [] },
        next_actions: [], next_action_items: [],
      });
      if (command === "list_report_drafts") return Promise.resolve(deleted ? [] : [draft]);
      if (command === "delete_report_draft") {
        deleted = true;
        return Promise.resolve(undefined);
      }
      if (command === "report_formats") return Promise.resolve(["md", "html"]);
      if (command === "system_status_cmd") return Promise.resolve(null);
      if (command === "effective_auto_revert_policy") return Promise.reject(new Error("unconfigured"));
      return Promise.resolve(null);
    });

    // The Workbench reports tab and the Reports page list the same drafts.
    await act(async () => root.render(
      <Providers>
        <DashboardView />
        <ReportsView />
      </Providers>,
    ));
    await flush();
    expect(container.textContent).toContain("Parser findings");

    const reportsTab = [...container.querySelectorAll<HTMLElement>('[role="tab"]')]
      .find((tab) => tab.textContent?.includes("dashboard.tabReports"));
    if (!reportsTab) throw new Error(`reports tab not found: ${container.textContent}`);
    await act(async () => reportsTab.click());
    await flush();

    const remove = [...container.querySelectorAll("button")]
      .find((button) => button.textContent?.includes("common.delete"));
    if (!remove) throw new Error(`delete button not found: ${container.textContent}`);
    await act(async () => remove.click());
    await flush();

    // The deleting surface reloads itself; the Reports listing must also drop
    // the draft through the data-change event instead of keeping stale rows.
    expect(container.textContent).not.toContain("Parser findings");
  });
});
