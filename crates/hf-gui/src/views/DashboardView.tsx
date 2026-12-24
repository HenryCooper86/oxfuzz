import { ModelBudgetPanel } from "../components/ModelBudgetPanel";
import { engineDisplayName, harnessStatusLabelKey } from "../lib/harnessScope";
import { IssueDraft } from "../components/IssueDraft";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Bug,
  CheckCircle2,
  ChevronRight,
  Copy,
  FileCode,
  FileText,
  FolderOpen,
  GitPullRequest,
  Play,
  RotateCw,
  Save,
  Server,
  ShieldCheck,
  Square,
  Crosshair,
  Trash2,
  Users,
  Wrench,
} from "lucide-react";
import { AutoRevertBadge, type AutoRevertPolicyView } from "../components/AutoRevertBadge";
import { FindingProofCard } from "../components/FindingProofCard";
import { Button, EmptyState, Input, LoadingState, Select, Textarea, ViewHeader } from "../components/ui";
import { useToast } from "../components/ui/toastContext";
import { useConfirm } from "../providers/confirm";
import { getTransport, onDataChanged, emitDataChanged, useDefectDojo, usesHttpBackend } from "../lib";
import { useLeaveGuard } from "../hooks/useLeaveGuard";
import { useUnsavedWork } from "../providers/unsavedWork";
import {
  dashboardActionDestination,
  isDashboardActionInteractive,
} from "../lib/dashboardActions";
import { useProject } from "../providers/project";
import { useFindingSelection } from "../providers/findingSelection";
import { useTarget } from "../providers/target";
import { useI18n, type TParams } from "../i18nContext";
import type {
  CrashReviewItem,
  TriageDisposition,
  DefectDojoStatus,
  IssueExport,
  HarnessReviewItem,
  ReadinessNote,
  ReportDraft,
  SystemStatus,
  WorkbenchDashboard,
  WorkbenchReadiness,
  WorkbenchRun,
  WorkbenchTarget,
  ViewType,
} from "../types";

type TFn = (key: string, params?: TParams) => string;

/**
 * Localize `key`, falling back to `fallback` when the active locale has no entry
 * for it (t() returns the key itself on a miss). This lets English keep the
 * backend's authoritative readiness/next-action prose -- including its correct
 * singular/plural forms -- while Chinese renders from the dictionary by code.
 */
function loc(t: TFn, key: string, fallback: string, params?: TParams): string {
  const out = t(key, params);
  return out === key ? fallback : out;
}

// Dashboard-specific surfaces only. Crashes, harnesses, targets, and knowledge
// each have a canonical standalone view (Artifacts, Harness, Discover,
// Knowledge); the Overview summarizes them with a deep-link there, instead of
// the dashboard re-implementing them as tabs.
type WorkbenchTab =
  | "overview"
  | "reports"
  | "repro"
  | "team"
  | "gitlab"
  | "health";

interface ReportEditorFields {
  title: string;
  project: string;
  target: string;
  status: string;
  content: string;
}

interface ReportEditorState extends ReportEditorFields {
  id: string | null;
  projectEdited: boolean;
  // What the editor was opened with: the saved report, or the blank draft.
  // Null for text that exists nowhere else yet (a generated draft).
  opened: ReportEditorFields | null;
}

const EMPTY_TOTALS = {
  projects: 0,
  targets: 0,
  harnesses: 0,
  harnesses_needing_review: 0,
  runs: 0,
  active_runs: 0,
  crashes: 0,
  crashes_needing_triage: 0,
  corpus_entries: 0,
};

const REPORT_STATUSES = [
  "Draft",
  "Needs Review",
  "Approved",
  "Filed",
  "Fixed",
  "Not Reproducible",
];

function emptyDashboard(project: string | null, target: string | null): WorkbenchDashboard {
  return {
    active_project: project,
    active_target: target,
    totals: EMPTY_TOTALS,
    recent_runs: [],
    top_targets: [],
    harness_reviews: [],
    crash_reviews: [],
    readiness: {
      state: "setup_required",
      score: 0,
      headline: "Discovery needed",
      detail: "Run target discovery before creating harnesses or campaigns.",
      blockers: ["No fuzzing targets discovered."],
      blocker_items: [{ code: "no_targets", count: 0 }],
    },
    next_actions: ["Run target discovery on this project."],
    next_action_items: [{ code: "run_discovery", count: 0 }],
  };
}

// The draft title is persisted with the report and listed in the Reports view,
// so it has to follow the interface language or a Chinese user accumulates a
// list of English titles. This is module scope with no hook available, so the
// caller threads its own `t` in.
function emptyEditor(project: string, target: string, t: TFn): ReportEditorState {
  const fields = {
    title: target ? t("reports.targetDraftTitle", { target }) : t("reports.untitledDraftTitle"),
    project,
    target,
    status: "Draft",
    content: "",
  };
  return { ...fields, id: null, projectEdited: true, opened: fields };
}

export function DashboardView({ onNavigate }: { onNavigate?: (view: ViewType) => void }) {
  const { activeProject } = useProject();
  const { target } = useTarget();
  const { toast } = useToast();
  const confirm = useConfirm();
  const { t, locale } = useI18n();
  const { configured: defectDojoOn } = useDefectDojo();
  const { selectFinding } = useFindingSelection();
  const [tab, setTab] = useState<WorkbenchTab>("overview");
  const [dashboard, setDashboard] = useState<WorkbenchDashboard>(() => emptyDashboard(activeProject, target));
  const [reports, setReports] = useState<ReportDraft[]>([]);
  // The open project and the list on screen, readable by a request that
  // answers after the project changed.
  const openProject = useRef(activeProject);
  openProject.current = activeProject;
  const loadedProject = useRef<string | null>(null);
  const [editor, setEditor] = useState<ReportEditorState>(() => emptyEditor(activeProject, target, t));
  const editorSession = useRef(0);
  const savePending = useRef(false);
  const [savingReport, setSavingReport] = useState(false);
  const [composingReport, setComposingReport] = useState(false);
  // Text in the editor that no saved report holds. It lives only in this
  // view: another report, a blank one, a generated one, another view or
  // another project would replace it, so each of them asks first.
  const unsaved = editorHoldsUnsavedText(editor);
  useUnsavedWork(unsaved);
  // The editor as it is now, for a decision taken after a request returns.
  const latestEditor = useRef(editor);
  useEffect(() => {
    latestEditor.current = editor;
  }, [editor]);
  // A report being written exists only in this request until it reaches the editor.
  useLeaveGuard(composingReport || unsaved);
  const [system, setSystem] = useState<SystemStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [issue, setIssue] = useState<IssueExport | null>(null);
  // The active project's effective auto-revert policy (override or global), for
  // the header badge. Null until loaded or when no project is active.
  const [autoRevert, setAutoRevert] = useState<(AutoRevertPolicyView & { overridden: boolean }) | null>(null);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      if (!activeProject) {
        if (!cancelled) setAutoRevert(null);
        return;
      }
      try {
        const v = await getTransport().invoke<AutoRevertPolicyView & { overridden: boolean }>(
          "effective_auto_revert_policy",
          { project: activeProject },
        );
        if (!cancelled) setAutoRevert(v);
      } catch {
        if (!cancelled) setAutoRevert(null);
      }
    };
    void load();
    const unsub = onDataChanged(() => void load());
    return () => {
      cancelled = true;
      unsub();
    };
  }, [activeProject]);

  const args = useMemo(
    () => ({
      project: activeProject || undefined,
      target: target || undefined,
    }),
    [activeProject, target],
  );

  const loadDashboard = useCallback(async () => {
    try {
      return await getTransport().invoke<WorkbenchDashboard>("workbench_dashboard", args);
    } catch (e) {
      // Don't silently show a zeroed dashboard as if there were no data.
      toast({ title: t("dashboard.failedLoadWorkbench"), description: String(e), variant: "error" });
      return emptyDashboard(activeProject, target);
    }
  }, [activeProject, args, target, toast, t]);

  // The workbench is one project's: its report list, the report it opens
  // first and its count of reports awaiting review are that project's (and
  // the drafts no project owns). The Reports view lists every project's.
  //
  // An answer is shown only while the project it was asked for is still the
  // open one: a slower answer for the project that was left, or the reload
  // after a save that finished there, must not replace this project's list.
  const reloadReports = useCallback(async () => {
    const asked = activeProject;
    const show = (next: ReportDraft[]) => {
      if (openProject.current === asked) setReports(next);
    };
    try {
      const next = await getTransport().invoke<ReportDraft[]>(
        "list_report_drafts",
        asked ? { project: asked } : undefined,
      );
      show(next);
      return next;
    } catch (e) {
      show([]);
      toast({ title: t("dashboard.failedLoadReports"), description: String(e), variant: "error" });
      return [];
    }
  }, [activeProject, toast, t]);

  const reload = useCallback(async () => {
    if (!activeProject) return;
    const asked = activeProject;
    setLoading(true);
    setError(null);
    const [nextDashboard, nextReports, nextSystem] = await Promise.all([
      loadDashboard(),
      reloadReports(),
      getTransport().invoke<SystemStatus>("system_status_cmd").catch(() => null),
    ]);
    // The project changed while this was asked: what came back is the
    // workbench of the one that was left, and the open one loads its own.
    if (openProject.current !== asked) return;
    setDashboard(nextDashboard);
    setSystem(nextSystem);
    if (!editor.content && nextReports.length > 0) {
      showReport(nextReports[0]);
    }
    setLoading(false);
  }, [activeProject, editor.content, loadDashboard, reloadReports]);

  // Keep the latest `reload` reachable from the mount effect without listing it
  // as a dependency. `reload` closes over `editor.content`, so a new identity is
  // produced on every keystroke in the report editor; depending on it here would
  // re-run this effect (re-fetching the whole dashboard + reports + system, and
  // re-subscribing onDataChanged) on each character typed.
  const reloadRef = useRef(reload);
  reloadRef.current = reload;

  useEffect(() => {
    if (!activeProject) return;
    let cancelled = false;
    // After a switch of project the editor still holds what was open in the
    // one that was left. It stays only when it has text that differs from
    // what it was opened with; anything else gives way to this project's
    // first report, or to a blank draft of this project.
    const switched = loadedProject.current !== null && loadedProject.current !== activeProject;
    async function loadInitialDashboard() {
      const [nextDashboard, nextReports, nextSystem] = await Promise.all([
        loadDashboard(),
        reloadReports(),
        getTransport().invoke<SystemStatus>("system_status_cmd").catch(() => null),
      ]);
      if (!cancelled) {
        loadedProject.current = activeProject;
        setDashboard(nextDashboard);
        setSystem(nextSystem);
        setEditor((current) => {
          const givesWay = !current.content || (switched && editorIsAsOpened(current));
          if (!givesWay) return current;
          if (nextReports.length > 0) return editorFromReport(nextReports[0]);
          return switched ? emptyEditor(activeProject, target, t) : current;
        });
        setLoading(false);
      }
    }
    void loadInitialDashboard();
    // Re-fetch when another view clears knowledge / workspace or deletes a
    // project, so the Workbench counts never disagree with what was just wiped.
    const unsubscribe = onDataChanged(() => void reloadRef.current());
    return () => {
      cancelled = true;
      unsubscribe();
    };
    // `loadDashboard` already changes with `target` and `t`, so naming them
    // here adds no run of this effect.
  }, [activeProject, loadDashboard, reloadReports, target, t]);

  function showReport(report: ReportDraft) {
    editorSession.current += 1;
    setEditor(editorFromReport(report));
    setNotice(null);
    setError(null);
  }

  /** True when the editor holds nothing unsaved, or the user drops it. */
  async function mayReplaceEditor(): Promise<boolean> {
    return !editorHoldsUnsavedText(latestEditor.current) || confirm({
      title: t("unsaved.discardTitle"),
      message: t("unsaved.discardMessage"),
      danger: true,
      confirmLabel: t("unsaved.discardConfirm"),
    });
  }

  /** Open a saved report at the user's request; false when they kept their edits. */
  async function selectReport(report: ReportDraft): Promise<boolean> {
    if (!(await mayReplaceEditor())) return false;
    showReport(report);
    return true;
  }

  async function startBlankReport() {
    if (!(await mayReplaceEditor())) return;
    editorSession.current += 1;
    setEditor(emptyEditor(activeProject, target, t));
    setNotice(null);
    setError(null);
    setTab("reports");
  }

  async function generateActiveReport() {
    setNotice(null);
    setError(null);
    if (!activeProject || !target) {
      setError(t("dashboard.selectProjectTarget"));
      setTab("reports");
      return;
    }
    if (!(await mayReplaceEditor())) return;
    const asked = latestEditor.current;
    setComposingReport(true);
    try {
      const content = await getTransport().invoke<string>("generate_report", {
        project: activeProject,
        target,
        language: locale,
      });
      // The editor stays usable while the report is written. Text typed in
      // the meantime was not there when the question above was asked.
      if (latestEditor.current !== asked && !(await mayReplaceEditor())) return;
      editorSession.current += 1;
      setEditor({
        id: null,
        // Persisted with the draft and shown in the Reports list, so it follows
        // the interface language the body was just composed in.
        title: t("reports.targetDraftTitle", { target }),
        project: activeProject,
        projectEdited: true,
        target,
        status: "Draft",
        content,
        opened: null,
      });
      setTab("reports");
      setNotice(t("dashboard.generatedDraft"));
    } catch (e) {
      setError(t("dashboard.reportGenFailed", { error: String(e) }));
      setTab("reports");
    } finally {
      setComposingReport(false);
    }
  }

  async function saveDraft() {
    if (savePending.current) return;
    savePending.current = true;
    setSavingReport(true);
    const snapshot = editor;
    const session = editorSession.current;
    setNotice(null);
    setError(null);
    try {
      const saved = await getTransport().invoke<ReportDraft>("save_report_draft", {
        id: editor.id ?? undefined,
        title: editor.title,
        project: !usesHttpBackend() || !editor.id || editor.projectEdited ? editor.project : undefined,
        target: editor.target || null,
        status: editor.status,
        content: editor.content,
      });
      setEditor((current) => {
        if (editorSession.current !== session || current.id !== snapshot.id) return current;
        return current === snapshot ? editorFromReport(saved) : { ...current, id: saved.id };
      });
      await reloadReports();
      setNotice(t("dashboard.reportSaved"));
    } catch (e) {
      setError(t("dashboard.saveFailed", { error: String(e) }));
    } finally {
      savePending.current = false;
      setSavingReport(false);
    }
  }

  async function deleteDraft(report: ReportDraft) {
    if (!(await confirm({ title: t("dashboard.deleteReportTitle"), message: t("dashboard.deleteReportMessage", { title: report.title }), danger: true, confirmLabel: t("common.delete") }))) return;
    const asked = activeProject;
    setNotice(null);
    setError(null);
    try {
      await getTransport().invoke("delete_report_draft", { id: report.id });
      // The Reports view (and this dashboard's own counters) list the same
      // drafts; tell them the listing changed instead of leaving stale rows.
      emitDataChanged();
      const next = await reloadReports();
      // The list is of the project the delete was asked in; after a switch
      // the open project has loaded its own report.
      if (openProject.current !== asked) return;
      // Only the deleted report leaves the editor: another one open there,
      // with or without unsaved edits, stays.
      setEditor((current) => {
        if (current.id !== report.id) return current;
        editorSession.current += 1;
        return next[0] ? editorFromReport(next[0]) : emptyEditor(activeProject, target, t);
      });
      setNotice(t("dashboard.reportDeleted"));
    } catch (e) {
      setError(t("dashboard.deleteFailed", { error: String(e) }));
    }
  }

  async function exportCrash(crash: CrashReviewItem) {
    setError(null);
    setNotice(null);
    if (!activeProject) {
      setError(t("dashboard.selectProjectForExport"));
      setTab("gitlab");
      return;
    }
    try {
      const draft = await getTransport().invoke<IssueExport>("issue_export", {
        project: activeProject,
        crashId: crash.crash_id,
      });
      setIssue(draft);
      setTab("gitlab");
    } catch (e) {
      setError(t("dashboard.gitlabExportFailed", { error: String(e) }));
      setTab("gitlab");
    }
  }

  function openCrash(crash: CrashReviewItem) {
    selectFinding(crash.crash_id, crash.run_id);
    onNavigate?.("triage");
  }

  if (!activeProject) return <div className="flex flex-col gap-4"><section className="surface-card flex flex-col items-start gap-4 p-6">
    <FolderOpen size={28} className="text-text-secondary" aria-hidden="true" />
    <ViewHeader title={t("setup.emptyTitle")} description={t("setup.emptyHint")} />
    <Button variant="primary" onClick={() => onNavigate?.("workflow")} disabled={!onNavigate}>{t("setup.openWorkflow")}</Button>
  </section></div>;

  const tabs = workbenchTabs(dashboard, t);

  return (
    <div className="flex flex-col gap-4" style={{ animation: "fadeIn 0.2s ease" }}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0" style={{ overflowWrap: "anywhere" }}>
          <ViewHeader
            title={t("dashboard.title")}
            description={activeProject ? `${activeProject}${target ? ` / ${target}` : ""}` : t("dashboard.noActiveProject")}
          />
        </div>
        <div className="flex items-center gap-2">
          {activeProject && autoRevert && (
            <AutoRevertBadge policy={autoRevert} overridden={autoRevert.overridden} showScope />
          )}
          {defectDojoOn && onNavigate && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => onNavigate("defectdojo")}
              title={t("dashboard.openDefectDojo")}
            >
              <ShieldCheck size={14} />
              DefectDojo
            </Button>
          )}
          <Button variant="outline" size="sm" onClick={() => void generateActiveReport()} disabled={!activeProject || !target}>
            <FileText size={14} />
            {t("dashboard.draftReport")}
          </Button>
          <Button variant="outline" size="sm" onClick={() => void reload()} disabled={loading}>
            <RotateCw size={14} />
            {t("common.refresh")}
          </Button>
        </div>
      </div>

      <div
        className="flex flex-wrap gap-1 border-b border-border"
        role="tablist"
        aria-label={t("dashboard.workbenchSections")}
        onKeyDown={(e) => {
          const ids = tabs.map((item) => item.id);
          const idx = ids.indexOf(tab);
          let next = idx;
          if (e.key === "ArrowRight") next = (idx + 1) % ids.length;
          else if (e.key === "ArrowLeft") next = (idx - 1 + ids.length) % ids.length;
          else if (e.key === "Home") next = 0;
          else if (e.key === "End") next = ids.length - 1;
          else return;
          e.preventDefault();
          setTab(ids[next]);
          const btns = e.currentTarget.querySelectorAll<HTMLButtonElement>('[role="tab"]');
          btns[next]?.focus();
        }}
      >
        {tabs.map((item) => (
          <button
            key={item.id}
            role="tab"
            aria-selected={tab === item.id}
            tabIndex={tab === item.id ? 0 : -1}
            onClick={() => setTab(item.id)}
            className="flex items-center gap-2 rounded-t-md border border-b-0 transition-colors"
            style={{
              padding: "7px 10px",
              fontSize: 12,
              background: tab === item.id ? "var(--surface-active)" : "transparent",
              color: tab === item.id ? "var(--text-primary)" : "var(--text-secondary)",
              borderColor: tab === item.id ? "var(--border)" : "transparent",
            }}
          >
            {item.icon}
            <span>{item.label}</span>
            {item.count !== undefined && <span className="text-text-muted">{item.count}</span>}
          </button>
        ))}
      </div>

      {notice && <InlineNotice tone="ok" text={notice} />}
      {error && <InlineNotice tone="error" text={error} />}

      {loading ? (
        <LoadingState label={t("dashboard.loadingWorkbench")} />
      ) : (
        <>
          {tab === "overview" && (
            <OverviewTab
              dashboard={dashboard}
              onExport={exportCrash}
              onOpenCrash={openCrash}
              onNavigate={onNavigate}
            />
          )}
          {tab === "reports" && (
            <ReportStudio
              reports={reports}
              editor={editor}
              saving={savingReport}
              onEditor={setEditor}
              onSelect={(report) => void selectReport(report)}
              onBlank={() => void startBlankReport()}
              onGenerate={() => void generateActiveReport()}
              onSave={() => void saveDraft()}
              onDelete={(report) => void deleteDraft(report)}
            />
          )}
          {tab === "repro" && (
            <ReproCenter
              project={activeProject}
              crashes={dashboard.crash_reviews}
              onOpenTriage={onNavigate ? () => onNavigate("triage") : undefined}
            />
          )}
          {tab === "team" && (
            <TeamReview
              reports={reports}
              crashes={dashboard.crash_reviews}
              harnesses={dashboard.harness_reviews}
              onOpenReport={(r) => {
                void selectReport(r).then((opened) => {
                  if (opened) setTab("reports");
                });
              }}
              onOpenHarnesses={() => onNavigate?.("harness")}
              onOpenCrash={openCrash}
            />
          )}
          {tab === "gitlab" && (
            <GitLabIntegration
              project={activeProject}
              crashes={dashboard.crash_reviews}
              issue={issue}
              onExport={exportCrash}
            />
          )}
          {tab === "health" && (
            <>
              <ModelBudgetPanel />
              <HealthPanel status={system} dashboard={dashboard} />
            </>
          )}
        </>
      )}
    </div>
  );
}

function workbenchTabs(
  dashboard: WorkbenchDashboard,
  t: (key: string) => string,
): { id: WorkbenchTab; label: string; icon: React.ReactNode; count?: number }[] {
  return [
    { id: "overview", label: t("dashboard.tabOverview"), icon: <Activity size={14} /> },
    { id: "reports", label: t("dashboard.tabReports"), icon: <FileText size={14} /> },
    { id: "repro", label: t("dashboard.tabRepro"), icon: <Play size={14} /> },
    { id: "team", label: t("dashboard.tabReview"), icon: <Users size={14} />, count: dashboard.harness_reviews.length + dashboard.crash_reviews.length },
    { id: "gitlab", label: t("dashboard.tabIssues"), icon: <GitPullRequest size={14} /> },
    { id: "health", label: t("dashboard.tabHealth"), icon: <Server size={14} /> },
  ];
}

function OverviewTab({
  dashboard,
  onExport,
  onOpenCrash,
  onNavigate,
}: {
  dashboard: WorkbenchDashboard;
  onExport: (crash: CrashReviewItem) => void;
  onOpenCrash: (crash: CrashReviewItem) => void;
  onNavigate?: (view: ViewType) => void;
}) {
  return (
    <div className="flex flex-col gap-4">
      <NextActions
        actions={dashboard.next_actions}
        items={dashboard.next_action_items}
        onNavigate={onNavigate}
      />
      <div className="dashboard-supporting-band">
        <ReadinessSummary readiness={dashboard.readiness} />
        <MetricGrid dashboard={dashboard} />
      </div>
      <div className="grid gap-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 360px), 1fr))" }}>
        <section className="flex flex-col gap-4 min-w-0">
          <HarnessQueue items={dashboard.harness_reviews} onOpen={onNavigate && (() => onNavigate("harness"))} />
          <RecentRuns runs={dashboard.recent_runs} onOpen={onNavigate && (() => onNavigate("runs"))} />
        </section>
        <section className="flex flex-col gap-4 min-w-0">
          <TopTargets targets={dashboard.top_targets} onOpen={onNavigate && (() => onNavigate("discover"))} />
          <CrashQueue items={dashboard.crash_reviews} onExport={onExport} onOpenCrash={onOpenCrash} onOpen={onNavigate && (() => onNavigate("triage"))} />
        </section>
      </div>
    </div>
  );
}

function ReadinessSummary({ readiness }: { readiness: WorkbenchReadiness }) {
  const { t } = useI18n();
  const isReady = readiness.state === "ready" || readiness.state === "active";
  const tone = isReady ? "ok" : "warn";
  const headline = loc(t, `readiness.state.${readiness.state}.headline`, readiness.headline);
  const detail = loc(t, `readiness.state.${readiness.state}.detail`, readiness.detail);
  const badge = loc(t, `readiness.state.${readiness.state}.badge`, readiness.state.replace(/_/g, " "));
  // Render the localizable notes when present, falling back to the parallel
  // English prose (same order/length) per line for the English locale.
  const blockers = readiness.blocker_items.length
    ? readiness.blocker_items.map((item, i) =>
        loc(t, `readiness.blocker.${item.code}`, readiness.blockers[i] ?? item.code, { n: item.count }),
      )
    : readiness.blockers;
  return (
    <section className="surface-card flex flex-col gap-3" style={{ padding: "var(--space-md)" }}>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <SectionHeader icon={<ShieldCheck size={15} />} title={t("dashboard.operationalReadiness")} />
          <h2 className="mt-2 text-lg font-semibold text-text-primary">{headline}</h2>
          <p className="mt-1 text-sm text-text-secondary">{detail}</p>
        </div>
        <div className="flex items-center gap-2">
          <StatusBadge value={badge} tone={tone} />
          <span className="text-sm font-semibold" style={{ color: isReady ? "var(--success)" : "var(--warning)" }}>
            {readiness.score}%
          </span>
        </div>
      </div>
      <div className="h-2 rounded-sm overflow-hidden" style={{ background: "var(--surface-secondary)" }}>
        <div
          className="h-full"
          style={{
            width: `${Math.max(0, Math.min(100, readiness.score))}%`,
            background: isReady ? "var(--success)" : "var(--warning)",
          }}
        />
      </div>
      {blockers.length > 0 ? (
        <div className="flex flex-col gap-1">
          {blockers.slice(0, 4).map((blocker) => (
            <div key={blocker} className="flex items-start gap-2 text-xs text-text-secondary">
              <AlertTriangle size={13} style={{ color: "var(--warning)", flexShrink: 0, marginTop: 1 }} />
              <span>{blocker}</span>
            </div>
          ))}
        </div>
      ) : (
        <div className="flex items-center gap-2 text-xs text-text-secondary">
          <CheckCircle2 size={13} style={{ color: "var(--success)" }} />
          <span>{t("dashboard.noBlockers")}</span>
        </div>
      )}
    </section>
  );
}

function ReportStudio({
  reports,
  editor,
  saving,
  onEditor,
  onSelect,
  onBlank,
  onGenerate,
  onSave,
  onDelete,
}: {
  reports: ReportDraft[];
  editor: ReportEditorState;
  saving: boolean;
  onEditor: (next: ReportEditorState) => void;
  onSelect: (report: ReportDraft) => void;
  onBlank: () => void;
  onGenerate: () => void;
  onSave: () => void;
  onDelete: (report: ReportDraft) => void;
}) {
  const { t } = useI18n();
  const selectedId = editor.id;
  return (
    <div className="flex flex-wrap gap-4 min-w-0">
      <section className="surface-card flex flex-col gap-3" style={{ padding: "var(--space-md)", minHeight: 520, flex: "1 1 260px", maxWidth: 360, minWidth: 0 }}>
        <SectionHeader icon={<FileText size={15} />} title={t("dashboard.composedReports")} count={reports.length} />
        <div className="flex gap-2">
          <Button variant="outline" size="sm" onClick={onBlank}>
            <FileText size={13} />
            {t("common.new")}
          </Button>
          <Button variant="primary" size="sm" onClick={onGenerate}>
            <Wrench size={13} />
            {t("common.generate")}
          </Button>
        </div>
        {reports.length === 0 ? (
          <EmptyState icon={<FileText size={18} />} hint={t("dashboard.noSavedReports")} />
        ) : (
          <div className="flex flex-col gap-2 overflow-auto">
            {reports.map((report) => (
              <div
                key={report.id}
                className="rounded-md border border-border"
                style={{
                  padding: "var(--space-sm)",
                  background: selectedId === report.id ? "var(--surface-active)" : "var(--surface-secondary)",
                }}
              >
                <button className="w-full text-left" onClick={() => onSelect(report)}>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-sm font-medium truncate">{report.title}</span>
                    <StatusBadge value={report.status} />
                  </div>
                  <div className="text-xs text-text-muted truncate mt-1">
                    {report.target || t("dashboard.projectReport")} · {formatDate(report.updated_at)}
                  </div>
                </button>
                <div className="flex justify-end mt-2">
                  <Button variant="outline" size="sm" onClick={() => onDelete(report)}>
                    <Trash2 size={13} />
                    {t("common.delete")}
                  </Button>
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <section className="surface-card flex flex-col gap-3" style={{ padding: "var(--space-md)", minHeight: 520, flex: "2 1 380px", minWidth: 0 }}>
        <div className="grid gap-3" style={{ gridTemplateColumns: "minmax(0, 1fr) minmax(120px, 180px)" }}>
          <label className="flex flex-col gap-1 min-w-0">
            <span className="text-xs text-text-muted">{t("dashboard.labelTitle")}</span>
            <Input value={editor.title} onChange={(e) => onEditor({ ...editor, title: e.target.value })} />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-xs text-text-muted">{t("dashboard.labelStatus")}</span>
            <Select
              value={editor.status}
              options={REPORT_STATUSES.map((status) => ({ value: status, label: status }))}
              onChange={(status) => onEditor({ ...editor, status })}
            />
          </label>
        </div>
        <div className="grid gap-3" style={{ gridTemplateColumns: "minmax(0, 1fr) minmax(120px, 240px)" }}>
          <label className="flex flex-col gap-1 min-w-0">
            <span className="text-xs text-text-muted">{t("dashboard.labelProject")}</span>
            <Input value={editor.project} onChange={(e) => onEditor({ ...editor, project: e.target.value, projectEdited: true })} mono />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-xs text-text-muted">{t("dashboard.labelTarget")}</span>
            <Input value={editor.target} onChange={(e) => onEditor({ ...editor, target: e.target.value })} mono />
          </label>
        </div>
        <Textarea
          mono
          value={editor.content}
          onChange={(e) => onEditor({ ...editor, content: e.target.value })}
          rows={18}
          placeholder={t("dashboard.reportPlaceholder")}
        />
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs text-text-muted">{t("dashboard.charactersCount", { count: editor.content.length.toLocaleString() })}</span>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={() => copyText(editor.content)} disabled={!editor.content}>
              <Copy size={13} />
              {t("common.copy")}
            </Button>
            <Button variant="primary" size="sm" onClick={onSave} disabled={saving || !editor.content.trim() || !editor.title.trim()}>
              <Save size={13} />
              {t("common.saveDraft")}
            </Button>
          </div>
        </div>
      </section>
    </div>
  );
}

function CrashCard({ crash, onExport, onOpen }: { crash: CrashReviewItem; onExport: () => void; onOpen: () => void }) {
  const { t } = useI18n();
  return (
    <div className="rounded-md border border-border" style={{ padding: "var(--space-md)", background: "var(--surface-secondary)" }}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <div className="text-sm font-semibold truncate">{crash.target_symbol}</div>
          <div className="text-xs text-text-muted mt-1">{crash.kind} · {crash.severity}</div>
        </div>
        <StatusBadge value={t(crash.has_bug_report ? "dashboard.reportReady" : "dashboard.needsReport")} tone={crash.has_bug_report ? "ok" : "warn"} />
      </div>
      <p className="text-xs text-text-secondary mt-3" style={{ minHeight: 34 }}>
        {crash.summary || t("dashboard.noSummary")}
      </p>
      <div className="mt-3">
        <DispositionLine disposition={crash.disposition} />
      </div>
      <div className="mt-3">
        <FindingProofCard proof={crash.proof} />
      </div>
      <div className="flex flex-wrap items-center justify-between gap-2 mt-3">
        <span className="text-xs text-text-muted font-mono">{shortId(crash.crash_id)}</span>
        <div className="flex gap-2">
          <Button variant="ghost" size="sm" onClick={onOpen}><ChevronRight size={13} />{t("dashboard.openFinding")}</Button>
          <Button variant="outline" size="sm" onClick={onExport}><GitPullRequest size={13} />{t("dashboard.gitlabDraft")}</Button>
        </div>
      </div>
    </div>
  );
}


function ReproCenter({
  project,
  crashes,
  onOpenTriage,
}: {
  project: string;
  crashes: CrashReviewItem[];
  onOpenTriage?: () => void;
}) {
  const { t } = useI18n();
  return (
    <section className="surface-card flex flex-col gap-3" style={{ padding: "var(--space-md)" }}>
      <SectionHeader icon={<Play size={15} />} title={t("dashboard.reproCenter")} count={crashes.length} />
      {!project && <InlineNotice tone="warn" text={t("dashboard.reproSelectProject")} />}
      {crashes.length === 0 ? (
        <EmptyState icon={<Play size={18} />} hint={t("dashboard.noReproducers")} />
      ) : (
        <div className="flex flex-col gap-3">
          {crashes.map((crash) => {
            return (
              <div key={crash.crash_id} className="rounded-md border border-border" style={{ padding: "var(--space-md)", background: "var(--surface-secondary)" }}>
                <div className="flex items-center justify-between gap-3">
                  <span className="text-sm font-medium truncate">{crash.target_symbol}</span>
                  <StatusBadge value={t(crash.minimized ? "dashboard.minimized" : "dashboard.rawInput")} />
                </div>
                <p className="text-xs text-text-muted mt-3 m-0">{t("parity.analysis.dashboard.replayPointer")}</p>
                <div className="flex justify-end mt-2">
                  <Button variant="outline" size="sm" onClick={onOpenTriage} disabled={!project || !onOpenTriage}>
                    <Play size={13} />
                    {t("parity.analysis.dashboard.openTriage")}
                  </Button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

function TeamReview({
  reports,
  crashes,
  harnesses,
  onOpenReport,
  onOpenHarnesses,
  onOpenCrash,
}: {
  reports: ReportDraft[];
  crashes: CrashReviewItem[];
  harnesses: HarnessReviewItem[];
  onOpenReport: (report: ReportDraft) => void;
  onOpenHarnesses: () => void;
  onOpenCrash: (crash: CrashReviewItem) => void;
}) {
  const { t } = useI18n();
  const reportNeedsReview = reports.filter((report) => report.status === "Needs Review");
  const harnessNeedsReview = harnesses.filter((item) => item.needs_review);
  const crashNeedsReport = crashes.filter((item) => !item.has_bug_report);
  return (
    <section className="surface-card flex flex-col gap-3 min-w-0" style={{ padding: "var(--space-md)" }}>
      <SectionHeader icon={<Users size={15} />} title={t("dashboard.reviewFlow")} />
      <div className="grid gap-3" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 220px), 1fr))" }}>
        <ReviewLane
          title={t("dashboard.reportsNeedingReview")}
          count={reportNeedsReview.length}
          items={reportNeedsReview.map((r) => ({ label: r.title, onClick: () => onOpenReport(r) }))}
        />
        <ReviewLane
          title={t("dashboard.harnessesNeedingApproval")}
          count={harnessNeedsReview.length}
          items={harnessNeedsReview.map((h) => ({ label: h.target_symbol, onClick: onOpenHarnesses }))}
        />
        <ReviewLane
          title={t("dashboard.crashesNeedingReports")}
          count={crashNeedsReport.length}
          items={crashNeedsReport.map((c) => ({ label: c.target_symbol, onClick: () => onOpenCrash(c) }))}
        />
      </div>
    </section>
  );
}

function ReviewLane({
  title,
  count,
  items,
}: {
  title: string;
  count: number;
  items: { label: string; onClick: () => void }[];
}) {
  const { t } = useI18n();
  return (
    <div className="rounded-md border border-border min-w-0" style={{ padding: "var(--space-md)", background: "var(--surface-secondary)" }}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-sm font-semibold truncate">{title}</span>
        <span className="text-xs text-text-muted shrink-0">{count}</span>
      </div>
      {items.length === 0 ? (
        <p className="text-xs text-text-muted mt-3">{t("dashboard.nothingQueued")}</p>
      ) : (
        <div className="flex flex-col gap-0.5 mt-3">
          {items.slice(0, 6).map((item, i) => (
            <button
              key={`${item.label}:${i}`}
              onClick={item.onClick}
              title={t("dashboard.openItem", { label: item.label })}
              className="flex items-center gap-1.5 text-left text-xs text-text-secondary truncate rounded px-1.5 py-1 -mx-1.5 transition-colors hover:bg-surface-hover hover:text-text-primary"
            >
              <ChevronRight size={11} className="shrink-0 text-text-muted" />
              <span className="truncate">{item.label}</span>
            </button>
          ))}
          {items.length > 6 && (
            <span className="text-xs text-text-muted mt-1">{t("dashboard.moreCount", { count: items.length - 6 })}</span>
          )}
        </div>
      )}
    </div>
  );
}

function GitLabIntegration({
  project,
  crashes,
  issue,
  onExport,
}: {
  project: string;
  crashes: CrashReviewItem[];
  issue: IssueExport | null;
  onExport: (crash: CrashReviewItem) => void;
}) {
  const { t } = useI18n();
  return (
    <div className="flex flex-wrap gap-4 min-w-0">
      <section className="surface-card flex flex-col gap-3" style={{ padding: "var(--space-md)", flex: "1 1 300px", maxWidth: 440, minWidth: 0 }}>
        <SectionHeader icon={<GitPullRequest size={15} />} title={t("dashboard.gitlabExport")} count={crashes.length} />
        {!project && <InlineNotice tone="warn" text={t("dashboard.gitlabSelectProject")} />}
        {crashes.length === 0 ? (
          <EmptyState icon={<GitPullRequest size={18} />} hint={t("dashboard.noCrashesForExport")} />
        ) : (
          <div className="flex flex-col gap-2">
            {crashes.map((crash) => (
              <button
                key={crash.crash_id}
                className="rounded-md border border-border text-left"
                style={{ padding: "var(--space-sm)", background: "var(--surface-secondary)" }}
                onClick={() => onExport(crash)}
              >
                <span className="block text-sm font-medium truncate">{crash.target_symbol}</span>
                <span className="block text-xs text-text-muted truncate">{crash.kind} · {crash.severity}</span>
              </button>
            ))}
          </div>
        )}
      </section>
      <div style={{ flex: "2 1 380px", minWidth: 0 }}>
        {issue ? <IssueDraft draft={issue} project={project} /> : <EmptyState icon={<GitPullRequest size={18} />} hint={t("dashboard.chooseCrashPreview")} />}
      </div>
    </div>
  );
}

function HealthPanel({ status, dashboard }: { status: SystemStatus | null; dashboard: WorkbenchDashboard }) {
  const { t } = useI18n();
  const checks = [
    ["Docker", status?.docker],
    [t("dashboard.sandboxImage"), status?.sandbox_image],
    ["libFuzzer", status?.libfuzzer],
    ["AFL++", status?.aflplusplus],
    ["honggfuzz", status?.honggfuzz],
    ["syzkaller", status?.syzkaller],
    ["Go native fuzzing", status?.go_native],
    ["Atheris", status?.atheris],
    ["Jazzer", status?.jazzer],
    ["Jazzer.js", status?.jazzer_js],
  ] as const;
  return (
    <section className="surface-card flex flex-col gap-4" style={{ padding: "var(--space-md)" }}>
      <SectionHeader icon={<ShieldCheck size={15} />} title={t("dashboard.productionReadiness")} />
      <div className="grid gap-3" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 180px), 1fr))" }}>
        {checks.map(([label, ok]) => (
          <div key={label} className="rounded-md border border-border flex items-center justify-between gap-3" style={{ padding: "var(--space-sm)", background: "var(--surface-secondary)" }}>
            <span className="text-sm">{label}</span>
            <StatusBadge value={ok ? t("dashboard.ready") : t("dashboard.missing")} tone={ok ? "ok" : "warn"} />
          </div>
        ))}
      </div>
      <DefectDojoHealth />
      <div className="grid gap-3" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 220px), 1fr))" }}>
        <ReadinessItem ready={dashboard.totals.targets > 0} label={t("dashboard.targetsDiscovered")} detail={t("dashboard.targetsCount", { count: dashboard.totals.targets })} />
        <ReadinessItem ready={dashboard.totals.harnesses > 0} label={t("dashboard.harnessLibrary")} detail={t("dashboard.harnessesCount", { count: dashboard.totals.harnesses })} />
        <ReadinessItem ready={dashboard.totals.runs > 0} label={t("dashboard.campaignHistory")} detail={t("dashboard.runsCount", { count: dashboard.totals.runs })} />
        <ReadinessItem ready={dashboard.totals.harnesses_needing_review === 0} label={t("dashboard.harnessReviewQueue")} detail={t("dashboard.pendingCount", { count: dashboard.totals.harnesses_needing_review })} />
      </div>
    </section>
  );
}

/** Badge i18n key per DefectDojo lifecycle state; the badge tone is driven separately by whether the state is `ready`. */
const DD_BADGE: Record<DefectDojoStatus["state"], string> = {
  ready: "dashboard.ready",
  starting: "dashboard.ddStarting",
  stopped: "dashboard.ddStopped",
  docker_down: "dashboard.missing",
  not_installed: "dashboard.ddNotInstalled",
  not_configured: "dashboard.ddNotConfigured",
  remote: "dashboard.ddUnreachable",
};

/**
 * DefectDojo's row in Production Readiness. Unlike the engine flags it is a
 * server with a lifecycle, so it gets its own row: what state it is in, why,
 * and -- when it is an instance we manage -- a way to start it from here.
 */
function DefectDojoHealth() {
  const { toast } = useToast();
  const { t } = useI18n();
  const [dd, setDd] = useState<DefectDojoStatus | null>(null);
  const [busy, setBusy] = useState(false);

  const refresh = useCallback(
    () =>
      getTransport()
        .invoke<DefectDojoStatus>("defectdojo_status")
        .then(setDd)
        .catch(() => setDd(null)),
    [],
  );

  useEffect(() => {
    void refresh();
    let unlisten: (() => void) | undefined;
    getTransport()
      .listen<DefectDojoStatus>("defectdojo:status", (e) => setDd(e.payload))
      .then((u) => {
        unlisten = u;
      })
      .catch(() => {});
    return () => unlisten?.();
  }, [refresh]);

  // Keep the row honest while the server boots (it takes ~a minute).
  useEffect(() => {
    if (dd?.state !== "starting") return undefined;
    const id = setInterval(() => void refresh(), 3000);
    return () => clearInterval(id);
  }, [dd?.state, refresh]);

  async function start() {
    setBusy(true);
    try {
      setDd(await getTransport().invoke<DefectDojoStatus>("defectdojo_start"));
    } catch (e) {
      toast({ title: t("dashboard.couldNotStartDD"), description: String(e), variant: "error" });
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  async function stop() {
    setBusy(true);
    try {
      setDd(await getTransport().invoke<DefectDojoStatus>("defectdojo_stop"));
    } catch (e) {
      toast({ title: t("dashboard.couldNotStopDD"), description: String(e), variant: "error" });
      await refresh();
    } finally {
      setBusy(false);
    }
  }

  const state = dd?.state;
  const ready = state === "ready";
  const starting = busy || state === "starting";
  return (
    <div className="rounded-md border border-border flex items-center gap-3" style={{ padding: "var(--space-sm)", background: "var(--surface-secondary)" }}>
      <div className="flex flex-col min-w-0 flex-1">
        <span className="text-sm">DefectDojo</span>
        <span className="block text-xs text-text-muted truncate">
          {dd?.message ?? t("dashboard.checkingDD")}
        </span>
      </div>
      {dd?.managed && !ready && (
        <Button variant="outline" size="sm" onClick={() => void start()} disabled={starting}>
          {starting ? <RotateCw size={13} className="animate-spin" /> : <Play size={13} />}
          {starting ? t("dashboard.starting") : t("common.start")}
        </Button>
      )}
      {dd?.managed && (ready || state === "starting") && (
        <Button variant="outline" size="sm" onClick={() => void stop()} disabled={busy} title={t("dashboard.stopDDStack")}>
          <Square size={13} /> {t("common.stop")}
        </Button>
      )}
      <StatusBadge
        value={t(state ? DD_BADGE[state] : "dashboard.missing")}
        tone={ready ? "ok" : "warn"}
      />
    </div>
  );
}

function ReadinessItem({ ready, label, detail }: { ready: boolean; label: string; detail: string }) {
  return (
    <div className="rounded-md border border-border flex items-center gap-3" style={{ padding: "var(--space-sm)", background: "var(--surface-secondary)" }}>
      <span style={{ color: ready ? "var(--success)" : "var(--text-muted)" }}>
        <CheckCircle2 size={16} />
      </span>
      <span>
        <span className="block text-sm">{label}</span>
        <span className="block text-xs text-text-muted">{detail}</span>
      </span>
    </div>
  );
}

function MetricGrid({ dashboard }: { dashboard: WorkbenchDashboard }) {
  const { t } = useI18n();
  const totals = dashboard.totals;
  return (
    // Flex-wrap, not a grid: tiles on a short last row widen to fill it, so
    // five tiles never leave an empty cell.
    <div className="flex flex-wrap gap-3">
      <Metric icon={<Crosshair size={16} />} label={t("dashboard.metricTargets")} value={totals.targets} />
      <Metric icon={<FileCode size={16} />} label={t("dashboard.metricHarnesses")} value={totals.harnesses} accent={totals.harnesses_needing_review > 0} detail={t("dashboard.reviewCount", { count: totals.harnesses_needing_review })} />
      <Metric icon={<Play size={16} />} label={t("dashboard.metricRuns")} value={totals.runs} detail={t("dashboard.activeCount", { count: totals.active_runs })} />
      <Metric icon={<Bug size={16} />} label={t("dashboard.metricCrashes")} value={totals.crashes} accent={totals.crashes_needing_triage > 0} detail={totals.crashes_needing_triage > 0 ? t("dashboard.crashesToTriage", { n: totals.crashes_needing_triage }) : undefined} />
      <Metric icon={<Activity size={16} />} label={t("dashboard.metricCorpus")} value={totals.corpus_entries} />
    </div>
  );
}

function Metric({ icon, label, value, detail, accent }: { icon: React.ReactNode; label: string; value: number; detail?: string; accent?: boolean }) {
  return (
    <div className="surface-card flex items-center gap-3" style={{ padding: "var(--space-md)", flex: "1 1 140px", minWidth: 0 }}>
      <span className="flex items-center justify-center rounded-md" style={{ width: 32, height: 32, background: accent ? "var(--error-subtle)" : "var(--surface-tertiary)", color: accent ? "var(--error)" : "var(--text-secondary)" }}>
        {icon}
      </span>
      <span className="min-w-0">
        <span className="block text-xs text-text-muted">{label}</span>
        <span className="text-lg font-semibold text-text-primary">{value}</span>
        {detail && <span className="text-xs text-text-muted ml-2">{detail}</span>}
      </span>
    </div>
  );
}

function NextActions({
  actions,
  items,
  onNavigate,
}: {
  actions: string[];
  items: ReadinessNote[];
  onNavigate?: (view: ViewType) => void;
}) {
  const { t } = useI18n();
  // Localize from the parallel notes when present; English falls back to the
  // backend prose line-for-line (correct singular/plural preserved).
  const entries = items.length
    ? items.map((item, i) => ({
        code: item.code,
        label: loc(t, `readiness.action.${item.code}`, actions[i] ?? item.code, { n: item.count }),
      }))
    : actions.map((label) => ({ code: null, label }));
  return (
    <section className="surface-card" style={{ padding: "var(--space-md)" }}>
      <div className="flex items-center justify-between gap-3">
        <SectionHeader icon={<CheckCircle2 size={15} />} title={t("dashboard.attention")} />
      </div>
      <div className="flex flex-col gap-2 mt-3">
        {entries.map((entry) => {
          const destination = entry.code ? dashboardActionDestination(entry.code) : null;
          if (isDashboardActionInteractive(destination, Boolean(onNavigate))) {
            return (
              <button
                key={`${entry.code}-${entry.label}`}
                type="button"
                className="dashboard-action-row"
                aria-label={t("dashboard.openAction", { action: entry.label })}
                onClick={() => onNavigate?.(destination)}
              >
                <span>{entry.label}</span>
                <ChevronRight size={16} aria-hidden="true" />
              </button>
            );
          }
          return (
            <div key={`${entry.code ?? "status"}-${entry.label}`} className="dashboard-action-status">
              <span className="dashboard-action-status-dot" aria-hidden="true" />
              <span>{entry.label}</span>
            </div>
          );
        })}
      </div>
    </section>
  );
}

function HarnessQueue({ items, onOpen }: { items: HarnessReviewItem[]; onOpen?: () => void }) {
  const { t } = useI18n();
  return (
    <section className="surface-card" style={{ padding: "var(--space-md)" }}>
      <SectionHeader icon={<FileCode size={15} />} title={t("dashboard.harnessReview")} count={items.length} action={<ViewAllLink onClick={onOpen} />} />
      {items.length === 0 ? (
        <EmptyState icon={<FileCode size={18} />} hint={t("dashboard.noHarnessesWaiting")} />
      ) : (
        <div className="flex flex-col gap-2 mt-3">
          {items.slice(0, 5).map((item) => (
            <HarnessRow key={item.harness_id} item={item} />
          ))}
        </div>
      )}
    </section>
  );
}

function HarnessRow({ item }: { item: HarnessReviewItem }) {
  const { t } = useI18n();
  const statusKey = harnessStatusLabelKey(item.status, item.smoke_passed);
  return (
    <div className="rounded-md border border-border" style={{ padding: "var(--space-sm)", background: "var(--surface-secondary)" }}>
      <div className="flex items-center justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-medium truncate">{item.target_symbol}</div>
          <div className="text-xs text-text-muted truncate">{engineDisplayName(item.engine)} / {statusKey ? t(statusKey) : item.status}</div>
        </div>
        <StatusBadge value={item.next_action} />
      </div>
    </div>
  );
}

function RecentRuns({ runs, onOpen }: { runs: WorkbenchRun[]; onOpen?: () => void }) {
  const { t } = useI18n();
  return (
    <section className="surface-card" style={{ padding: "var(--space-md)" }}>
      <SectionHeader icon={<Play size={15} />} title={t("dashboard.recentRuns")} count={runs.length} action={<ViewAllLink onClick={onOpen} />} />
      {runs.length === 0 ? (
        <EmptyState icon={<Play size={18} />} hint={t("dashboard.noPersistedRuns")} />
      ) : (
        <div className="flex flex-col gap-1 mt-3">
          {runs.map((run) => (
            <div key={run.id} className="grid items-center gap-2 text-xs" style={{ gridTemplateColumns: "1fr auto auto" }}>
              <span className="truncate text-text-secondary">{engineDisplayName(run.engine)}</span>
              <span className="text-text-muted">{run.status}</span>
              <span style={{ color: run.crash_count > 0 ? "var(--error)" : "var(--text-muted)" }}>{t("dashboard.crashesCount", { count: run.crash_count })}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function TopTargets({ targets, onOpen }: { targets: WorkbenchTarget[]; onOpen?: () => void }) {
  const { t } = useI18n();
  return (
    <section className="surface-card" style={{ padding: "var(--space-md)" }}>
      <SectionHeader icon={<Crosshair size={15} />} title={t("dashboard.topTargets")} count={targets.length} action={<ViewAllLink onClick={onOpen} />} />
      {targets.length === 0 ? (
        <EmptyState icon={<Crosshair size={18} />} hint={t("dashboard.noRankedTargets")} />
      ) : (
        <div className="flex flex-col gap-2 mt-3">
          {targets.slice(0, 6).map((target) => (
            <div key={target.id} className="rounded-md border border-border" style={{ padding: "var(--space-sm)", background: "var(--surface-secondary)" }}>
              <div className="flex items-center justify-between gap-2">
                <span className="text-sm font-medium truncate">{target.symbol}</span>
                <span className="text-xs text-text-muted" title={t("dashboard.scanScoreHint")}>{t("dashboard.scanScore", { score: Math.round(target.fit_score * 100) })}</span>
              </div>
              <p className="text-xs text-text-secondary mt-1" style={{ maxHeight: 38, overflow: "hidden" }}>
                {target.rationale || target.language}
              </p>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function CrashQueue({ items, onExport, onOpenCrash, onOpen }: { items: CrashReviewItem[]; onExport: (crash: CrashReviewItem) => void; onOpenCrash: (crash: CrashReviewItem) => void; onOpen?: () => void }) {
  const { t } = useI18n();
  return (
    <section className="surface-card" style={{ padding: "var(--space-md)" }}>
      <SectionHeader icon={<Bug size={15} />} title={t("dashboard.crashHandoff")} count={items.length} action={<ViewAllLink onClick={onOpen} />} />
      {items.length === 0 ? (
        <EmptyState icon={<Bug size={18} />} hint={t("dashboard.noCrashesForIssueExport")} />
      ) : (
        <div className="flex flex-col gap-2 mt-3">
          {items.slice(0, 5).map((crash) => (
            <CrashCard key={crash.crash_id} crash={crash} onExport={() => onExport(crash)} onOpen={() => onOpenCrash(crash)} />
          ))}
        </div>
      )}
    </section>
  );
}

function SectionHeader({
  icon,
  title,
  count,
  action,
}: {
  icon: React.ReactNode;
  title: string;
  count?: number;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex items-center justify-between gap-2">
      <div className="flex items-center gap-2 text-sm font-semibold">
        <span style={{ color: "var(--accent)", display: "flex" }}>{icon}</span>
        <span>{title}</span>
        {count !== undefined && <span className="text-xs text-text-muted">{count}</span>}
      </div>
      {action}
    </div>
  );
}

/** A subtle "View all ->" deep-link to a section's canonical standalone view. */
function ViewAllLink({ onClick }: { onClick?: () => void }) {
  const { t } = useI18n();
  if (!onClick) return null;
  return (
    <button
      onClick={onClick}
      className="inline-flex items-center gap-0.5 text-xs transition-colors"
      style={{ background: "none", border: "none", cursor: "pointer", color: "var(--text-muted)" }}
      onMouseEnter={(e) => (e.currentTarget.style.color = "var(--accent)")}
      onMouseLeave={(e) => (e.currentTarget.style.color = "var(--text-muted)")}
    >
      {t("common.viewAll")}
      <ChevronRight size={12} />
    </button>
  );
}


/**
 * The service's decision for one crash: where it sits in the attention order,
 * the single next step, and the ceiling on what may be claimed.
 *
 * The claim limit is rendered alongside the ceiling and never on its own
 * hover/expand, because a ceiling shown without its limit invites a reader to
 * treat the gap above it as merely unstated rather than unsupported.
 */
function DispositionLine({ disposition }: { disposition: TriageDisposition }) {
  const { t } = useI18n();
  if (!disposition) return null;
  const label = loc(t, `triage.disposition.${disposition.disposition}`, humanizeCode(disposition.disposition));
  // Nothing to do and everything to do are the two states worth colouring; the
  // rest are ordinary queue positions.
  const tone =
    disposition.disposition === "resolved" || disposition.disposition === "report_ready"
      ? "ok"
      : disposition.disposition === "harness_defect" || disposition.disposition === "runtime_artifact" || disposition.disposition === "input_independent_fault"
        ? undefined
        : "warn";
  return (
    <div className="rounded-md border border-border" style={{ padding: "var(--space-sm)", background: "var(--surface-primary)" }}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-semibold text-text-secondary">
          {loc(t, "triage.nextStep", "Next step")}
        </span>
        <StatusBadge value={label} tone={tone} />
      </div>
      <p className="text-xs text-text-secondary mt-2">{disposition.action_detail}</p>
      <p className="text-xs text-text-muted mt-2">{disposition.claim_limit}</p>
    </div>
  );
}

/** `harness_defect` -> `Harness defect`, for locales with no dictionary entry. */
function humanizeCode(code: string): string {
  const spaced = code.replace(/_/g, " ");
  return spaced.charAt(0).toUpperCase() + spaced.slice(1);
}

function StatusBadge({ value, tone }: { value: string; tone?: "ok" | "warn" }) {
  const lower = value.toLowerCase();
  const ok = tone === "ok" || lower.includes("ready") || lower.includes("approved") || lower.includes("passed") || lower.includes("filed");
  const warn = tone === "warn" || lower.includes("needs") || lower.includes("missing") || lower.includes("draft") || lower.includes("pending");
  return (
    <span
      className="text-xs px-2 py-0.5 rounded-sm"
      style={{
        background: ok ? "var(--success-subtle)" : warn ? "var(--warning-subtle)" : "var(--surface-active)",
        color: ok ? "var(--success)" : warn ? "var(--warning)" : "var(--text-secondary)",
        whiteSpace: "nowrap",
      }}
    >
      {value}
    </span>
  );
}

function InlineNotice({ tone, text }: { tone: "ok" | "warn" | "error"; text: string }) {
  const style =
    tone === "error"
      ? { background: "var(--error-subtle)", color: "var(--error)", border: "1px solid var(--error)" }
      : tone === "warn"
        ? { background: "var(--warning-subtle)", color: "var(--warning)", border: "1px solid color-mix(in srgb, var(--warning) 40%, transparent)" }
        : { background: "var(--success-subtle)", color: "var(--success)", border: "1px solid color-mix(in srgb, var(--success) 40%, transparent)" };
  return (
    <div className="flex items-start gap-2 text-xs rounded-md" style={{ padding: "var(--space-sm)", ...style }}>
      <AlertTriangle size={14} />
      <span>{text}</span>
    </div>
  );
}

function editorFromReport(report: ReportDraft): ReportEditorState {
  const fields = {
    title: report.title,
    project: report.project,
    target: report.target ?? "",
    status: report.status,
    content: report.content,
  };
  return { ...fields, id: report.id, projectEdited: false, opened: fields };
}

/** Whether the editor holds text that no saved report holds. */
function editorHoldsUnsavedText(editor: ReportEditorState): boolean {
  return editor.content !== "" && !editorIsAsOpened(editor);
}

function editorIsAsOpened(editor: ReportEditorState): boolean {
  const opened = editor.opened;
  return opened !== null
    && editor.title === opened.title
    && editor.project === opened.project
    && editor.target === opened.target
    && editor.status === opened.status
    && editor.content === opened.content;
}

function formatDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function shortId(id: string): string {
  return id.slice(0, 8);
}

async function copyText(value: string) {
  await navigator.clipboard?.writeText(value);
}
