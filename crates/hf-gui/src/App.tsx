import { lazy, Suspense, useEffect, useState } from "react";
import type { ViewType } from "./types";
import { Sidebar } from "./components/Sidebar";
import { Header } from "./components/Header";
import { StatusBar } from "./components/StatusBar";
import { RecoveryBanner } from "./components/RecoveryBanner";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { ConfirmProvider } from "./providers/ConfirmContext";
import { UnsavedWorkProvider } from "./providers/UnsavedWorkContext";
import { useConfirmLeave } from "./providers/unsavedWork";
import { TooltipProvider } from "./components/ui/Tooltip";
import { ToastProvider } from "./components/ui/Toast";
import { useToast } from "./components/ui/toastContext";
import { Button, ViewCanvas } from "./components/ui";
import { getTransport } from "./lib";
import { DiagnosticsPanel } from "./components/observation/DiagnosticsPanel";
import { ObservabilityPanel } from "./components/observation/ObservabilityPanel";
import { InfoPanel } from "./components/observation/InfoPanel";
import { SetupWizard } from "./components/wizard/SetupWizard";
import { DashboardView } from "./views/DashboardView";
import { ProjectsView } from "./views/ProjectsView";
import { ArtifactsView } from "./views/ArtifactsView";
import { ReportsView } from "./views/ReportsView";
import { ChangesView } from "./views/ChangesView";
import { DefectDojoView } from "./views/DefectDojoView";
import { CommandPalette } from "./components/CommandPalette";
import { ApprovalPrompt } from "./components/ApprovalPrompt";
import { LoadingState } from "./components/ui/Loading";
import { DiscoveryProvider } from "./providers/DiscoveryContext";
import { ProjectProvider } from "./providers/ProjectContext";
import { useProject } from "./providers/project";
import { PipelineProvider } from "./providers/PipelineContext";
import { PrefsProvider } from "./providers/PrefsContext";
import { usePrefs } from "./providers/prefs";
import { I18nProvider } from "./i18n";
import { useI18n } from "./i18nContext";
import { RunStatusProvider } from "./providers/RunStatusContext";
import { RunOutputProvider } from "./providers/RunOutputContext";
import { TargetProvider } from "./providers/TargetContext";
import { FindingSelectionProvider } from "./providers/FindingSelectionContext";
import { ProgressPanel } from "./components/ProgressPanel";
import { progressPanelScope } from "./lib/progressPanel";
import { isTauriEnvironment, pickFolder } from "./lib";
import { MessageSquare, Crosshair, Play, Bug, Database, Settings, FileCode, FileText, History, Activity, Gauge, Info, FolderOpen, Boxes, ListChecks, Bot, Puzzle, BookOpen, Zap, LayoutDashboard, ScrollText, ShieldCheck, LifeBuoy, CarFront , GitCompare, Cpu} from "lucide-react";

const SettingsView = lazy(() => import("./components/settings/SettingsView").then(module => ({ default: module.SettingsView })));
const WorkflowView = lazy(() => import("./views/WorkflowView").then(module => ({ default: module.WorkflowView })));
const DiscoverView = lazy(() => import("./views/DiscoverView").then(module => ({ default: module.DiscoverView })));
const HarnessView = lazy(() => import("./views/HarnessView").then(module => ({ default: module.HarnessView })));
const RunView = lazy(() => import("./views/RunView").then(module => ({ default: module.RunView })));
const TriageView = lazy(() => import("./views/TriageView").then(module => ({ default: module.TriageView })));
const BinaryView = lazy(() => import("./views/BinaryView").then(module => ({ default: module.BinaryView })));
const CorpusView = lazy(() => import("./views/CorpusView").then(module => ({ default: module.CorpusView })));

const AuditView = lazy(() =>
  import("./views/AuditView").then(({ AuditView: View }) => ({ default: View })),
);

const AutomotiveView = lazy(() =>
  import("./views/AutomotiveView").then(({ AutomotiveView: View }) => ({ default: View })),
);

const HelpView = lazy(() =>
  import("./views/HelpView").then(({ HelpView: View }) => ({ default: View })),
);

// Dashboard is eager for startup. Workflow and its directly accessible stages
// must all be deferred: an eager Workflow import would also load every stage.
const ChatView = lazy(() =>
  import("./views/ChatView").then(({ ChatView: View }) => ({ default: View })),
);

const RunsView = lazy(() =>
  import("./views/RunsView").then(({ RunsView: View }) => ({ default: View })),
);

// Agents, Skills, Knowledge, and Automation share one module, so the four
// dynamic imports resolve to a single chunk.
const AgentsView = lazy(() =>
  import("./views/FeatureViews").then(({ AgentsView: View }) => ({ default: View })),
);

const SkillsView = lazy(() =>
  import("./views/FeatureViews").then(({ SkillsView: View }) => ({ default: View })),
);

const KnowledgeView = lazy(() =>
  import("./views/FeatureViews").then(({ KnowledgeView: View }) => ({ default: View })),
);

const AutomationView = lazy(() =>
  import("./views/FeatureViews").then(({ AutomationView: View }) => ({ default: View })),
);

/** Detect the host OS for platform-conditional window chrome. */
function detectPlatform(): "macos" | "windows" | "linux" | "unknown" {
  if (typeof navigator === "undefined") return "unknown";
  const ua = `${navigator.platform} ${navigator.userAgent}`.toLowerCase();
  if (ua.includes("mac")) return "macos";
  if (ua.includes("win")) return "windows";
  if (ua.includes("linux") || ua.includes("x11")) return "linux";
  return "unknown";
}

function AppInner() {
  const { theme, setTheme } = usePrefs();
  const { t } = useI18n();
  const { activeProject, setActiveProject } = useProject();
  const [findingRun, setFindingRun] = useState<{ project: string; id: string } | null>(null);
  // Returning with a project open lands on the guided workflow, where the next
  // step is; without one, the Dashboard offers its single "open project" action.
  const [activeView, setActiveView] = useState<ViewType>(() => (activeProject ? "workflow" : "dashboard"));
  const [focusedRun, setFocusedRun] = useState<{ project: string; id: string } | null>(null);
  const [settingsReturnView, setSettingsReturnView] = useState<ViewType>("dashboard");
  // Bumping this key remounts ChatView, clearing the conversation for a new target.
  const [chatResetKey, setChatResetKey] = useState(0);

  // Settings is a full-window editor. Preserve the originating workspace so
  // closing it never unexpectedly drops an operator into the chat surface.
  const showView = (view: ViewType) => {
    if (view === "triage") setFindingRun(null);
    if (view === "settings") {
      setSettingsReturnView(activeView === "settings" ? settingsReturnView : activeView);
    }
    setActiveView(view);
  };

  // A view may hold work that exists only in its own state (report text not
  // yet saved). Leaving the view, or the project it shows, drops that work,
  // so both ask first.
  const confirmLeave = useConfirmLeave();
  const navigate = (view: ViewType) => {
    if (view === activeView) {
      showView(view);
      return;
    }
    void confirmLeave().then((leave) => {
      if (leave) showView(view);
    });
  };

  // "New fuzzing target": pick a project folder, make it active, and land on
  // Workflow. Per-target pipeline/target state is retained, so an existing
  // project keeps its progress; a brand-new one starts fresh. Cancelling is a no-op.
  const startNewTarget = async () => {
    const path = await pickFolder();
    if (!path) return;
    if (!(await confirmLeave())) return;
    setActiveProject(path);
    setChatResetKey((k) => k + 1);
    setActiveView("workflow");
  };

  // Switch the active fuzzing target to an existing project. Its per-target
  // pipeline/run state is retained, so its progress reappears as it was left.
  const selectTarget = (path: string) => {
    void confirmLeave().then((leave) => {
      if (!leave) return;
      setActiveProject(path);
      setActiveView("workflow");
    });
  };
  // The setup wizard replaces the whole window, and with it the view that
  // holds the unsaved work.
  const resumeSetup = () => {
    void confirmLeave().then((leave) => {
      if (leave) setSetupDone(false);
    });
  };

  // Ask before the project changes, not after: declining must leave the
  // user where they were, in the project they were in.
  const reviewRecoveredRun = (run: { project: string; run_id: string }) => {
    void confirmLeave().then((leave) => {
      if (!leave) return;
      setActiveProject(run.project);
      setFocusedRun({ project: run.project, id: run.run_id });
      showView("runs");
    });
  };
  const [observationPanel, setObservationPanel] = useState<"diagnostics" | "providers" | "info" | null>(null);
  const showDiag = observationPanel === "diagnostics";
  const showObs = observationPanel === "providers";
  const showInfo = observationPanel === "info";
  const toggleObservation = (panel: "diagnostics" | "providers" | "info") => {
    setProgressOpen(open => ({ ...open, [progressScope]: false }));
    setObservationPanel(current => current === panel ? null : panel);
  };
  // Workflow stages already show progress. Extra panels are opt-in so the
  // active task has the full content width; each scope remembers its toggle.
  const [progressOpen, setProgressOpen] = useState(() => ({
    pipeline: false,
    other: false,
  }));
  const progressScope = progressPanelScope(activeView);
  const showProgress = progressOpen[progressScope] && observationPanel === null;
  const [sidebarOpen, setSidebarOpen] = useState(true);
  const [setupDone, setSetupDone] = useState(() => localStorage.getItem("hf_setup_completed") === "true" || localStorage.getItem("hf_setup_deferred") === "true");
  const [setupDeferred, setSetupDeferred] = useState(() => localStorage.getItem("hf_setup_completed") !== "true" && localStorage.getItem("hf_setup_deferred") === "true");
  const platform = detectPlatform();

  // Bootstrap platform-conditional chrome: expose host (tauri/web) and OS on
  // <html> so CSS can reserve the macOS traffic-light area, enable drag
  // regions, and let the native vibrancy material show through. (The custom
  // decorations class itself is owned by PrefsProvider.)
  useEffect(() => {
    document.documentElement.dataset.host = isTauriEnvironment() ? "tauri" : "web";
    document.documentElement.dataset.platform = detectPlatform();
  }, []);

  if (!setupDone) {
    return <SetupWizard onComplete={outcome => {
      const deferred = outcome === "deferred";
      localStorage.setItem(deferred ? "hf_setup_deferred" : "hf_setup_completed", "true");
      localStorage.removeItem(deferred ? "hf_setup_completed" : "hf_setup_deferred");
      setSetupDeferred(deferred);
      setSetupDone(true);
      setActiveView("workflow");
    }} />;
  }

  // The embedded DefectDojo webview is a full external app; give it the whole
  // content width by hiding the app sidebar and the observation panels while it
  // is active, so DefectDojo's own responsive layout does not collapse into the
  // cramped, overlapping mode. Back out via the DefectDojo toolbar's Back button.
  const defectDojoActive = activeView === "defectdojo";
  const sidebarVisible = sidebarOpen && !defectDojoActive;

  return (
    <TooltipProvider>
        <CampaignCrashToaster />
        <ApprovalPrompt />
        <div className="app-root flex h-full w-full bg-surface-primary text-text-primary">
        {activeView === "settings" ? (
          <ErrorBoundary recoveryAction={{ label: t("settings.back"), onClick: () => setActiveView(settingsReturnView) }}>
          <Suspense fallback={
            <div className="flex-1 p-4">
              <button className="text-sm mb-4" onClick={() => setActiveView(settingsReturnView)}>{t("settings.back")}</button>
              <LoadingState />
            </div>
          }>
          <SettingsView
            onBack={() => setActiveView(settingsReturnView)}
            onRunWizard={() => {
              localStorage.removeItem("hf_setup_completed");
              setSetupDone(false);
            }}
          />
          </Suspense>
          </ErrorBoundary>
        ) : (
          <>
          {sidebarVisible && <Sidebar activeView={activeView} onNavigate={navigate} onNewTarget={startNewTarget} onSelectTarget={selectTarget} />}
          <div className="app-main flex flex-1 flex-col min-w-0">
            <Header
              title={t(`title.${activeView}`)}
              context={activeProject && PROJECT_VIEWS.has(activeView) ? activeProject.split("/").filter(Boolean).pop() : undefined}
              icon={viewIcons[activeView]}
              theme={theme}
              onToggleSidebar={() => setSidebarOpen((o) => !o)}
              reserveLeftInset={!sidebarVisible && platform === "macos"}
              onThemeChange={setTheme}
              actions={
                <>
                  <HeaderToggle active={showProgress} onClick={() => { setObservationPanel(null); setProgressOpen(open => ({ ...open, [progressScope]: !showProgress })); }} icon={<ListChecks size={16} />} label={t("header.progress")} />
                  <HeaderToggle active={showDiag} onClick={() => toggleObservation("diagnostics")} icon={<Activity size={16} />} label={t("header.diagnostics")} />
                  <HeaderToggle active={showObs} onClick={() => toggleObservation("providers")} icon={<Gauge size={16} />} label={t("header.observability")} />
                  <HeaderToggle active={showInfo} onClick={() => toggleObservation("info")} icon={<Info size={16} />} label={t("header.info")} />
                </>
              }
            />
            <div className="flex flex-1 overflow-hidden">
              <main className="flex-1 min-w-0 overflow-hidden flex flex-col">
                {setupDeferred && <div className="flex flex-wrap items-center gap-3 border-b border-border bg-surface-secondary px-4 py-3">
                  <p className="m-0 flex-1 text-sm text-text-secondary">{t("setup.deferred")}</p>
                  <Button variant="outline" size="sm" onClick={resumeSetup}>{t("setup.resume")}</Button>
                </div>}
                <RecoveryBanner onReview={reviewRecoveredRun} />
                <ErrorBoundary resetKey={activeView}>
                <Suspense fallback={<LoadingState />}>
                {activeView === "chat" && (
                  <Suspense fallback={<LoadingState />}>
                    <ChatView key={chatResetKey} />
                  </Suspense>
                )}
                {activeView === "dashboard" && (
                  <ViewCanvas>
                    <DashboardView onNavigate={navigate} />
                  </ViewCanvas>
                )}
                {activeView === "workflow" && (
                  <ViewCanvas>
                    <WorkflowView onNavigate={navigate} />
                  </ViewCanvas>
                )}
                {activeView === "discover" && (
                  <ViewCanvas>
                    <DiscoverView onNavigate={navigate} />
                  </ViewCanvas>
                )}
                {activeView === "harness" && (
                  <ViewCanvas>
                    <HarnessView onNavigate={navigate} />
                  </ViewCanvas>
                )}
                {activeView === "run" && (
                  <ViewCanvas>
                    <RunView onNavigate={navigate} />
                  </ViewCanvas>
                )}
                {activeView === "triage" && (
                  <ViewCanvas>
                    <TriageView onNavigate={navigate} initialRunId={findingRun?.project === activeProject ? findingRun.id : undefined} />
                  </ViewCanvas>
                )}
                {activeView === "corpus" && (
                  <ViewCanvas>
                    <Suspense fallback={<div role="status">{t("common.loading")}</div>}><CorpusView onNavigate={navigate} /></Suspense>
                  </ViewCanvas>
                )}
                {activeView === "binary" && (
                  <ViewCanvas>
                    <Suspense fallback={<div role="status">{t("common.loading")}</div>}><BinaryView /></Suspense>
                  </ViewCanvas>
                )}
                {activeView === "projects" && (
                  <ViewCanvas>
                    <ProjectsView onNavigate={navigate} />
                  </ViewCanvas>
                )}
                {activeView === "artifacts" && (
                  <ViewCanvas>
                    <ArtifactsView />
                  </ViewCanvas>
                )}
                {activeView === "reports" && (
                  <ViewCanvas>
                    <ReportsView onNavigate={navigate} />
                  </ViewCanvas>
                )}
                {activeView === "runs" && (
                  <ViewCanvas>
                    <Suspense fallback={<LoadingState />}>
                      <RunsView onNavigate={navigate} focus={focusedRun} onClearFocus={() => setFocusedRun(null)} onReviewFindings={run => { setActiveProject(run.project_root); navigate("triage"); setFindingRun({ project: run.project_root, id: run.id }); }} />
                    </Suspense>
                  </ViewCanvas>
                )}
                {activeView === "changes" && (
                  <ViewCanvas>
                    <ChangesView />
                  </ViewCanvas>
                )}
                {activeView === "audit" && (
                  <ViewCanvas>
                    <Suspense fallback={<LoadingState />}>
                      <AuditView />
                    </Suspense>
                  </ViewCanvas>
                )}
                {activeView === "agents" && (
                  <ViewCanvas>
                    <Suspense fallback={<LoadingState />}>
                      <AgentsView />
                    </Suspense>
                  </ViewCanvas>
                )}
                {activeView === "skills" && (
                  <ViewCanvas>
                    <Suspense fallback={<LoadingState />}>
                      <SkillsView />
                    </Suspense>
                  </ViewCanvas>
                )}
                {activeView === "knowledge" && (
                  <ViewCanvas>
                    <Suspense fallback={<LoadingState />}>
                      <KnowledgeView />
                    </Suspense>
                  </ViewCanvas>
                )}
                {activeView === "automation" && (
                  <ViewCanvas>
                    <Suspense fallback={<LoadingState />}>
                      <AutomationView />
                    </Suspense>
                  </ViewCanvas>
                )}
                {activeView === "automotive" && (
                  <ViewCanvas>
                    <Suspense fallback={<LoadingState />}>
                      <AutomotiveView />
                    </Suspense>
                  </ViewCanvas>
                )}
                {activeView === "help" && (
                  <ViewCanvas>
                    <Suspense fallback={<LoadingState />}>
                      <HelpView />
                    </Suspense>
                  </ViewCanvas>
                )}
                {activeView === "defectdojo" && <DefectDojoView onBack={() => navigate("dashboard")} />}
                </Suspense>
                </ErrorBoundary>
              </main>

              {/* Observation panels -- hidden while DefectDojo is embedded so it
                  gets the full content width. */}
              {!defectDojoActive && showDiag && <PanelShell><DiagnosticsPanel /></PanelShell>}
              {!defectDojoActive && showObs && <PanelShell><ObservabilityPanel /></PanelShell>}
              {!defectDojoActive && showInfo && <PanelShell><InfoPanel /></PanelShell>}

              {/* Progress sidebar (rightmost) */}
              {!defectDojoActive && showProgress && <ProgressPanel />}
            </div>
            <StatusBar />
          </div>
          </>
        )}
        <CommandPalette onNavigate={navigate} />
        </div>
    </TooltipProvider>
  );
}

interface CampaignCrashNotice {
  target: string;
  crashes: number;
  report_saved: boolean;
  defectdojo_pushed: boolean;
}

/**
 * Toasts when a headless scheduled campaign finds crashes, wherever the user is
 * in the app. Lives inside ToastProvider so it can raise toasts; the backend
 * emits `campaign:crash` after a scheduled run triages a crash.
 */
function CampaignCrashToaster() {
  const { toast } = useToast();
  const { t } = useI18n();
  useEffect(() => {
    let active = true;
    let unlisten: (() => void) | undefined;
    getTransport()
      .listen<CampaignCrashNotice>("campaign:crash", (e) => {
        if (!active) return;
        const p = e.payload;
        const extras = [
          p.report_saved ? t("app.reportSaved") : null,
          p.defectdojo_pushed ? t("app.pushedDefectDojo") : null,
        ].filter(Boolean);
        toast({
          title: t("app.crashToastTitle", { n: p.crashes, target: p.target }),
          description: extras.length
            ? t("app.scheduledCampaignExtras", { extras: extras.join(", ") })
            : t("app.scheduledCampaign"),
          variant: "error",
        });
      })
      .then((u) => {
        if (active) unlisten = u;
        else u();
      })
      .catch(() => {
        // An unavailable notification subscription leaves retained run history usable.
      });
    return () => {
      active = false;
      unlisten?.();
    };
  }, [toast, t]);
  return null;
}

export default function App() {
  return (
    <I18nProvider>
      <PrefsProvider>
        <ProjectProvider>
          <DiscoveryProvider>
          <FindingSelectionProvider>
            <TargetProvider>
            <PipelineProvider>
              <RunStatusProvider>
                <ToastProvider>
                  <RunOutputProvider>
                    <ConfirmProvider>
                      <UnsavedWorkProvider>
                        <AppInner />
                      </UnsavedWorkProvider>
                    </ConfirmProvider>
                  </RunOutputProvider>
                </ToastProvider>
              </RunStatusProvider>
            </PipelineProvider>
            </TargetProvider>
          </FindingSelectionProvider>
        </DiscoveryProvider>
        </ProjectProvider>
      </PrefsProvider>
    </I18nProvider>
  );
}

function PanelShell({ children }: { children: React.ReactNode }) {
  return (
    <div className="hf-side-panel" style={{ width: "clamp(220px, 30vw, 320px)", animation: "fadeIn 0.15s ease" }}>
      {children}
    </div>
  );
}

function HeaderToggle({ active, onClick, icon, label }: { active: boolean; onClick: () => void; icon: React.ReactNode; label: string }) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="hf-toolbar-btn"
      title={label}
      aria-label={label}
      aria-pressed={active}
    >
      {icon}
    </button>
  );
}

/** Views that work on the active project; their header shows it as a breadcrumb. */
const PROJECT_VIEWS = new Set<ViewType>([
  "dashboard", "workflow", "discover", "harness", "run", "triage", "corpus", "binary",
  "runs", "reports", "artifacts", "changes",
]);

// Screen titles are translated at render via `t(\`title.${view}\`)` (see i18n.tsx).

const viewIcons: Record<ViewType, React.ReactNode> = {
  dashboard: <LayoutDashboard size={18} />,
  workflow: <ListChecks size={18} />,
  chat: <MessageSquare size={18} />,
  discover: <Crosshair size={18} />,
  harness: <FileCode size={18} />,
  run: <Play size={18} />,
  triage: <Bug size={18} />,
  corpus: <Database size={18} />,
  binary: <Cpu size={18} />,
  settings: <Settings size={18} />,
  projects: <FolderOpen size={18} />,
  artifacts: <Boxes size={18} />,
  reports: <FileText size={18} />,
  runs: <History size={18} />,
  changes: <GitCompare size={18} />,
  audit: <ScrollText size={18} />,
  agents: <Bot size={18} />,
  skills: <Puzzle size={18} />,
  knowledge: <BookOpen size={18} />,
  automation: <Zap size={18} />,
  automotive: <CarFront size={18} />,
  defectdojo: <ShieldCheck size={18} />,
  help: <LifeBuoy size={18} />,
};
