import * as Dialog from "@radix-ui/react-dialog";
import { TrustReportPanel } from "../components/TrustReportPanel";
import { useCallback, useEffect, useRef, useState } from "react";
import { engineDisplayName } from "../lib/harnessScope";
import { getTransport, isTauriEnvironment, onDataChanged, emitDataChanged } from "../lib";
import { formatInvokeError, formatRunHistoryError } from "../lib/invokeError";
import { useI18n } from "../i18nContext";
import { RunListFilters } from "../components/RunListFilters";
import { RunHealthPanel } from "../components/RunHealthPanel";
import { RunRecordPanel } from "../components/RunRecordPanel";
import { StopRunButton } from "../components/StopRunButton";
import { filterRuns, type RunListFilter } from "../lib/parityDiscovery";
import { useProject } from "../providers/project";
import { useToast } from "../components/ui/toastContext";
import { useConfirm } from "../providers/confirm";
import type { RunHistoryItem, CoverageSample, ViewType } from "../types";
import { ViewHeader, EmptyState, Button, IconButton, Input } from "../components/ui";
import { CoverageCurve } from "../components/CoverageCurve";
import { Play, Bug, Clock, GitCompare, X, Search, Activity, Zap, TrendingUp, LineChart, AlertTriangle, RotateCcw, Trash2 } from "lucide-react";
import { DiffView } from "../components/DiffView";
import { buildRunComparisons } from "../lib/runComparison";
import { RunComparison } from "../components/RunComparison";
import { RunEvidenceSummary } from "../components/RunEvidenceSummary";
import { RetainedHarnessBehavior } from "../components/RetainedHarnessBehavior";
import { RunFunctionCoverage } from "../components/RunFunctionCoverage";
import { ReplayRun } from "../components/ReplayRun";
import { RunCloseoutPanel } from "../components/RunCloseoutPanel";
import { uuid } from "../providers/runOutputValidation";
import type { MorningHealthSummary } from "../lib/transport";

function fmtDuration(secs: number | null): string {
  if (secs == null) return "—";
  if (secs < 60) return `${secs}s`;
  const m = Math.floor(secs / 60);
  const s = secs % 60;
  return s ? `${m}m ${s}s` : `${m}m`;
}

const STATUS_COLOR: Record<string, string> = {
  Done: "var(--success)",
  Running: "var(--accent)",
  Pending: "var(--warning)",
  Cancelled: "var(--text-muted)",
  Failed: "var(--error)",
};

// A history of fuzz runs for the active project, with crash counts and
// durations, plus a two-run compare. Desktop can browse all projects when none
// is selected. Runs are persisted, so the history survives restarts.
type RunsViewProps = { onNavigate?: (view: ViewType) => void; focus?: { project: string; id: string } | null; onClearFocus?: () => void; onReviewFindings?: (run: RunHistoryItem) => void };
export function RunsView(props: RunsViewProps) {
  const { activeProject } = useProject();
  const focusedId = props.focus?.project === activeProject ? props.focus.id : undefined;
  return <ScopedRunsView key={`${activeProject}\0${focusedId ?? ""}`} {...props} focusedId={focusedId} />;
}

function ScopedRunsView({ onNavigate, focusedId, onClearFocus, onReviewFindings }: RunsViewProps & { focusedId?: string }) {
  const { t } = useI18n();
  const { activeProject, setActiveProject } = useProject();
  const [runs, setRuns] = useState<RunHistoryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [filter, setFilter] = useState(focusedId ?? "");
  const [listFilter, setListFilter] = useState<RunListFilter>({ activeOnly: false, limit: null });
  const [expanded, setExpanded] = useState<string | null>(null);
  // Per-run coverage curve cache: undefined = not fetched, "loading", or samples.
  const [series, setSeries] = useState<Record<string, CoverageSample[] | "loading" | { error: string }>>({});
  const { toast } = useToast();
  const confirm = useConfirm();
  // The harness diff modal opened from a coverage-trend change marker.
  const [diff, setDiff] = useState<
    | { from: string; to: string; fromId: string; toId: string; oldText: string; newText: string }
    | "loading"
    | null
  >(null);
  const [reverting, setReverting] = useState(false);
  // One destructive run-history operation at a time: a queued duplicate would
  // re-delete work that already succeeded and report that failure to the user.
  const destructiveInFlight = useRef(false);
  const [deletingRunId, setDeletingRunId] = useState<string | null>(null);
  const [clearingRuns, setClearingRuns] = useState(false);
  const [morning, setMorning] = useState<MorningHealthSummary | null>(null);
  const [morningError, setMorningError] = useState<string | null>(null);
  const [morningLoading, setMorningLoading] = useState(true);
  const requestGeneration = useRef(0);

  const loadCurve = useCallback(async (id: string) => {
    setSeries((s) => ({ ...s, [id]: "loading" }));
    try {
      const samples = await getTransport().invoke<CoverageSample[]>("run_coverage_series", { runId: id });
      setSeries((s) => ({ ...s, [id]: samples }));
    } catch (error) {
      setSeries((s) => ({ ...s, [id]: { error: formatInvokeError(error) } }));
    }
  }, []);
  const toggleCurve = useCallback((id: string) => {
    setExpanded((cur) => (cur === id ? null : id));
    if (series[id] === undefined) void loadCurve(id);
  }, [series, loadCurve]);

  // The web API serves history only for an approved project; the desktop
  // shell may list every project's runs.
  const needsProject = !isTauriEnvironment() && activeProject === "";

  const load = useCallback(async () => {
    const generation = ++requestGeneration.current;
    if (needsProject) {
      setRuns([]);
      setError(null);
      setMorning(null);
      setMorningError(null);
      setLoading(false);
      setMorningLoading(false);
      return;
    }
    setLoading(true);
    setError(null);
    setMorningLoading(true);
    setMorningError(null);
    await Promise.allSettled([
      getTransport().invoke<RunHistoryItem[]>("run_history", { project: activeProject || undefined })
        .then((list) => {
          if (generation === requestGeneration.current) setRuns(list);
        }).catch((error: unknown) => {
          if (generation === requestGeneration.current) { setRuns([]); setError(String(error)); }
        }).finally(() => {
          if (generation === requestGeneration.current) setLoading(false);
        }),
      (activeProject ? getTransport().invoke<MorningHealthSummary>("morning_health_summary", { project: activeProject }) : Promise.resolve(null))
        .then((summary) => {
          if (generation !== requestGeneration.current) return;
          if (summary && (summary.schema_version !== 2 || summary.project_root !== activeProject || ![summary.failed, summary.stalled, summary.interrupted, summary.unprocessed].every((ids) => Array.isArray(ids) && ids.every(uuid)))) throw new Error("Invalid morning health summary");
          setMorning(summary);
        }).catch((error: unknown) => {
          if (generation === requestGeneration.current) { setMorning(null); setMorningError(String(error)); }
        }).finally(() => {
          if (generation === requestGeneration.current) setMorningLoading(false);
        }),
    ]);
  }, [activeProject, needsProject]);

  async function deleteRun(r: RunHistoryItem) {
    if (destructiveInFlight.current) return;
    destructiveInFlight.current = true;
    setDeletingRunId(r.id);
    try {
      if (!(await confirm({ title: t("runs.deleteRunTitle"), message: t("runs.deleteRunMsg", { engine: engineDisplayName(r.engine), n: r.crashes }), danger: true, confirmLabel: t("common.delete") }))) return;
      await getTransport().invoke("delete_run", { runId: r.id });
      setRuns((rs) => rs.filter((x) => x.id !== r.id));
      setSelected((s) => s.filter((id) => id !== r.id));
      emitDataChanged();
    } catch (e) {
      toast({ title: t("runs.deleteFailed"), description: formatRunHistoryError(e), variant: "error" });
    } finally {
      destructiveInFlight.current = false;
      setDeletingRunId(null);
    }
  }

  async function clearAllRuns() {
    if (destructiveInFlight.current) return;
    destructiveInFlight.current = true;
    setClearingRuns(true);
    try {
      // The confirmation must state the exact scope: one project when one is
      // selected, every project only for an unscoped desktop session.
      const scoped = activeProject !== "";
      if (!(await confirm({
        title: scoped ? t("runs.clearProjectTitle") : t("runs.clearTitle"),
        message: scoped ? t("runs.clearProjectMsg", { project: activeProject }) : t("runs.clearMsg"),
        danger: true,
        confirmLabel: t("common.clearAll"),
      }))) return;
      // Both transports scope the clear to the active project; only a desktop
      // session with no project selected asks for an intentional clear of
      // every project. The browser route rejects an unscoped request, so the
      // action is withheld there when no project is active.
      const outcome = await getTransport().invoke<{ cleared: number; kept: unknown[] } | null>("clear_all_runs", { project: activeProject || undefined });
      const kept = outcome?.kept?.length ?? 0;
      // Kept runs stay in the table, so the list is read again rather than emptied.
      if (kept === 0) setRuns([]);
      setSelected([]);
      emitDataChanged();
      toast(kept === 0
        ? { title: t("runs.historyCleared"), variant: "success" }
        : { title: t("runs.historyClearedKept", { cleared: outcome?.cleared ?? 0, kept }), description: t("runs.historyKeptWhy"), variant: "success" });
    } catch (e) {
      toast({ title: t("runs.clearFailed"), description: formatRunHistoryError(e), variant: "error" });
    } finally {
      destructiveInFlight.current = false;
      setClearingRuns(false);
    }
  }

  const invalidateRequests = useCallback(() => { ++requestGeneration.current; }, []);

  useEffect(() => {
    let active = true;
    queueMicrotask(() => { if (active) void load(); });
    const dispose = onDataChanged(() => void load());
    return () => { active = false; invalidateRequests(); dispose(); };
  }, [load, invalidateRequests]);

  const toggle = (id: string) =>
    setSelected((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id].slice(-2),
    );

  const compareRuns = selected
    .map((id) => runs.find((r) => r.id === id))
    .filter((r): r is RunHistoryItem => !!r);

  const q = filter.trim().toLowerCase();
  const matchedRuns = q ? runs.filter((r) => `${r.id} ${r.target ?? ""} ${r.engine} ${r.status}`.toLowerCase().includes(q)) : runs;
  const shownRuns = filterRuns(matchedRuns, listFilter);

  // Chronological (oldest->newest) finished runs with recorded coverage, for the
  // trend charts. Capped so a long history stays readable.
  const trend = runs
    .filter((r) => r.edges != null)
    .slice(0, 24)
    .reverse();

  // Label each distinct harness revision in chronological order of first use,
  // so a coverage jump can be tied to the harness change that produced it.
  const revOrder: string[] = [];
  for (let i = runs.length - 1; i >= 0; i--) {
    const h = runs[i].harness_rev;
    if (h && !revOrder.includes(h)) revOrder.push(h);
  }
  const revLabel = (h: string | null): string | null =>
    h ? t("runs.rev", { n: revOrder.indexOf(h) + 1 }) : null;
  // Compare each bar with the most recent service-approved comparable baseline,
  // even when another target/engine ran in between.
  const { baselineAt, changeAt, regressAt } = buildRunComparisons(trend);
  const anyRevChange = changeAt.some(Boolean);
  const regressedIds = new Set(trend.filter((_, i) => regressAt[i]).map((r) => r.id));
  const regressCount = regressAt.filter(Boolean).length;

  // Open the harness diff between a run and its comparable baseline.
  async function openRevDiff(i: number) {
    const cur = trend[i];
    const prev = trend[baselineAt[i]];
    if (!cur || !prev) return;
    setDiff("loading");
    try {
      const [oldText, newText] = await Promise.all([
        getTransport().invoke<string>("run_harness_source", { runId: prev.id }),
        getTransport().invoke<string>("run_harness_source", { runId: cur.id }),
      ]);
      setDiff({
        from: revLabel(prev.harness_rev) ?? t("runs.previous"),
        to: revLabel(cur.harness_rev) ?? t("runs.current"),
        fromId: prev.id,
        toId: cur.id,
        oldText,
        newText,
      });
    } catch (error) {
      setDiff(null);
      toast({ title: t("runs.diffFailed"), description: formatInvokeError(error), variant: "error" });
    }
  }

  // Revert the target's harness to the revision a given run used (recompiles).
  async function revertTo(runId: string, label: string) {
    if (
      !(await confirm({
        title: t("runs.revertConfirmTitle", { label }),
        message: t("runs.revertConfirmMsg"),
        confirmLabel: t("runs.revertRecompile"),
      }))
    ) {
      return;
    }
    setReverting(true);
    try {
      const res = await getTransport().invoke<{ status: string; message: string }>("revert_harness_from_run", { runId });
      const ok = res?.status === "Compiled";
      toast({
        title: ok ? t("runs.revertedTo", { label }) : t("runs.revertCompileIssue"),
        description: res?.message,
        variant: ok ? "success" : "error",
      });
      setDiff(null);
      emitDataChanged();
    } catch (e) {
      toast({ title: t("runs.revertFailed"), description: String(e), variant: "error" });
    } finally {
      setReverting(false);
    }
  }

  return (
    <div className="flex flex-col gap-4" style={{ animation: "fadeIn 0.2s ease" }}>
      <div className="flex items-center justify-between gap-2 flex-wrap">
        <ViewHeader
          title={t("runs.title")}
          description={t("runs.description")}
        />
        {runs.length > 0 && (isTauriEnvironment() || activeProject !== "") && (
          <Button variant="danger" size="sm" onClick={() => void clearAllRuns()} title={activeProject ? t("runs.clearProjectAllTitle") : t("runs.clearAllTitle")} loading={clearingRuns} disabled={deletingRunId !== null}>
            <Trash2 size={14} />
            {t("common.clearAll")}
          </Button>
        )}
      </div>

      {error && (
        <div className="surface-card flex items-center justify-between gap-3" style={{ padding: "var(--space-sm) var(--space-md)", borderColor: "var(--error)" }}>
          <span className="text-xs min-w-0 truncate" style={{ color: "var(--error)" }}>{t("runs.loadError", { error })}</span>
          <Button variant="outline" size="sm" onClick={() => void load()}>{t("common.retry")}</Button>
        </div>
      )}

      {focusedId && <div role="status" className="surface-card p-3 text-sm break-all">
        {t("recovery.reviewing", { id: focusedId })}
        {!loading && !runs.some(run => run.id === focusedId) && <p>{t("recovery.missing")}</p>}
        <Button onClick={onClearFocus}>{t("recovery.showAll")}</Button>
      </div>}
      {!needsProject && <MorningHealth summary={morning} loading={morningLoading} error={morningError} t={t} onSelect={(id) => { setFilter(id); if (expanded !== id) void toggleCurve(id); }} />}

      <details className="surface-card p-3"><summary className="cursor-pointer text-sm">{t("gui.policySettings")}</summary><AutoRevertPolicyCard project={activeProject} /></details>

      {trend.length >= 2 && (
        <section className="surface-card flex flex-col gap-3 min-w-0" style={{ padding: "var(--space-md)" }}>
          <div className="flex items-center gap-2">
            <TrendingUp size={15} style={{ color: "var(--accent)" }} />
            <span className="text-sm font-semibold">{t("runs.trends")}</span>
            <span className="text-xs text-text-muted">{t("runs.lastNRuns", { n: trend.length })}</span>
          </div>
          <div className="grid gap-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 220px), 1fr))" }}>
            <MiniTrend
              title={t("runs.coverageEdges")}
              icon={<Activity size={13} />}
              runs={trend}
              value={(r) => r.edges}
              color="var(--success)"
              marks={changeAt}
              warn={regressAt}
              onMark={(i) => void openRevDiff(i)}
            />
            <MiniTrend
              title={t("runs.throughput")}
              icon={<Zap size={13} />}
              runs={trend}
              value={(r) => (r.execs === null ? null : Math.round(r.execs))}
              color="var(--accent)"
            />
            <MiniTrend
              title={t("runs.crashes")}
              icon={<Bug size={13} />}
              runs={trend}
              value={(r) => r.crashes}
              color="var(--error)"
            />
          </div>
          {regressCount > 0 && (
            <div
              className="rounded-md flex items-start gap-2 text-xs"
              style={{ padding: "var(--space-sm) var(--space-md)", background: "var(--error-subtle)", border: "1px solid var(--error)" }}
            >
              <AlertTriangle size={14} style={{ color: "var(--error)", flexShrink: 0, marginTop: 1 }} />
              <span style={{ color: "var(--error)" }}>
                {t("runs.regressWarnPre", { n: regressCount })}{" "}
                <span style={{ fontWeight: 600 }}>{t("runs.redTriangle")}</span>{t("runs.regressWarnPost")}
              </span>
            </div>
          )}
          {anyRevChange && (
            <p className="text-xs text-text-muted flex items-center gap-1">
              <span style={{ color: "var(--accent)" }}>▲</span>
              {t("runs.markLegend", { redNote: regressCount > 0 ? t("runs.redDropNote") : "" })}
            </p>
          )}
        </section>
      )}

      {compareRuns.length === 2 && (
        <section className="surface-card flex flex-col gap-3 min-w-0" style={{ padding: "var(--space-md)" }}>
          <div className="flex items-center gap-2">
            <GitCompare size={15} style={{ color: "var(--accent)" }} />
            <span className="text-sm font-semibold">{t("runs.compare")}</span>
            <IconButton size={24} className="ml-auto" onClick={() => setSelected([])} title={t("runs.clearComparison")} aria-label={t("runs.clearComparison")}>
              <X size={14} />
            </IconButton>
          </div>
          <RunComparison baselineId={compareRuns[0].id} resultId={compareRuns[1].id} />
          <div className="grid gap-3" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 200px), 1fr))" }}>
            {compareRuns.map((r, index) => (
              <div key={r.id} className="rounded-md border border-border min-w-0" style={{ padding: "var(--space-md)", background: "var(--surface-secondary)" }}>
                <div className="text-sm font-semibold truncate">{t(index === 0 ? "runs.comparison.baseline" : "runs.comparison.result")} - {engineDisplayName(r.engine)}</div>
                <div className="text-xs text-text-muted mb-2">{r.target ?? t("runs.unknownTarget")} · {new Date(r.started_at).toLocaleString()}</div>
                <CompareRow label={t("runs.status")} value={r.status} />
                <CompareRow label={t("runs.harness")} value={revLabel(r.harness_rev) ?? "—"} />
                <CompareRow label={t("runs.coverageEdges")} value={r.edges != null ? r.edges.toLocaleString() : "—"} />
                <CompareRow label={t("runs.execsPeak")} value={r.execs != null ? Math.round(r.execs).toLocaleString() : t("run.notMeasured")} />
                <CompareRow label={t("runs.totalExecutions")} value={r.execs_total != null ? r.execs_total.toLocaleString() : t("run.notMeasured")} />
                <CompareRow label={t("runs.crashes")} value={String(r.crashes)} />
                <CompareRow label={t("runs.duration")} value={fmtDuration(r.duration_secs)} />
              </div>
            ))}
          </div>
        </section>
      )}

      {loading ? (
        <p className="text-sm text-text-muted">{t("runs.loadingRuns")}</p>
      ) : needsProject ? (
        <EmptyState icon={<Play size={20} />} title={t("workflow.noProjectSelected")} hint={t("runs.chooseProjectHint")} />
      ) : runs.length === 0 ? (
        <EmptyState icon={<Play size={20} />} title={t("runs.emptyTitle")} hint={t("gui.noRunsHint")} action={<Button onClick={() => onNavigate?.("workflow")}>{t("gui.workflowAction")}</Button>} />
      ) : (
        <div className="flex flex-col gap-1.5">
          {runs.length > 4 && (
            <div className="flex items-center gap-2 mb-1">
              <Search size={14} className="text-text-muted shrink-0" />
              <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t("runs.filterPlaceholder")} className="flex-1" />
            </div>
          )}
          <RunListFilters value={listFilter} onChange={setListFilter} />
          {shownRuns.map((r) => {
            const isSel = selected.includes(r.id);
            const isOpen = expanded === r.id;
            const data = series[r.id];
            return (
              <div key={r.id} id={`run-${r.id}`} className="flex flex-col">
                <div
                  className="surface-card flex flex-wrap items-center gap-3 transition-colors"
                  style={{ padding: "var(--space-sm) var(--space-md)", borderColor: isSel || isOpen ? "var(--accent)" : undefined }}
                >
                  <button
                    onClick={() => toggle(r.id)}
                    className="flex flex-wrap items-center gap-x-3 gap-y-1 flex-1 min-w-0 text-left bg-transparent"
                    style={{ border: "none", cursor: "pointer", flexBasis: 280 }}
                    title={t("runs.selectToCompare")}
                  >
                    <Play size={14} style={{ color: "var(--text-muted)", flexShrink: 0 }} />
                    <span className="text-sm font-medium truncate" style={{ minWidth: 90 }}>{engineDisplayName(r.engine)}</span>
                    {r.kind.toLowerCase() === "smoke" && <span className="text-xs shrink-0 text-text-muted">{t("gui.runKindSmoke")}</span>}
                    {r.target && <span className="text-xs text-text-muted truncate hidden md:inline" style={{ maxWidth: 140 }}>{r.target}</span>}
                    <span className="text-xs shrink-0" style={{ color: STATUS_COLOR[r.status] ?? "var(--text-muted)" }}>{r.status}</span>
                    {r.harness_rev && (
                      <span
                        className="text-xs shrink-0 px-1.5 py-0.5 rounded-sm hidden md:inline"
                        style={{ background: "var(--surface-active)", color: "var(--text-muted)" }}
                        title={t("runs.harnessRevTitle", { rev: r.harness_rev })}
                      >
                        {revLabel(r.harness_rev)}
                      </span>
                    )}
                    {regressedIds.has(r.id) && (
                      <span
                        className="text-xs shrink-0 px-1.5 py-0.5 rounded-sm inline-flex items-center gap-1"
                        style={{ background: "var(--error-subtle)", color: "var(--error)" }}
                        title={t("runs.regressedTitle")}
                      >
                        <AlertTriangle size={10} /> {t("runs.regressed")}
                      </span>
                    )}
                    <span className="flex-1" />
                    <span className="text-xs text-text-muted flex items-center gap-1 shrink-0 hidden sm:flex" title={t("runs.peakEdgeTitle")}>
                      <Activity size={12} />
                      {r.edges != null ? r.edges.toLocaleString() : "—"}
                    </span>
                    <span className="text-xs text-text-muted flex items-center gap-1 shrink-0 hidden sm:flex" title={t("runs.peakExecsTitle")}>
                      <Zap size={12} />
                      {r.execs != null ? Math.round(r.execs).toLocaleString() : "—"}
                    </span>
                    {r.execs_total != null && (
                      <span className="text-xs text-text-muted shrink-0 hidden lg:inline" title={t("runs.totalExecutions")}>
                        {t("runs.executionsShort", { n: r.execs_total.toLocaleString() })}
                      </span>
                    )}
                    <span className="text-xs text-text-muted flex items-center gap-1 shrink-0" title={t("runs.crashes")}>
                      <Bug size={12} style={{ color: r.crashes > 0 ? "var(--error)" : "var(--text-muted)" }} />
                      {r.crashes}
                    </span>
                    <span className="text-xs text-text-muted flex items-center gap-1 shrink-0" title={t("runs.duration")}>
                      <Clock size={12} />
                      {fmtDuration(r.duration_secs)}
                    </span>
                    <span className="text-xs text-text-muted shrink-0 hidden sm:inline">{new Date(r.started_at).toLocaleString()}</span>
                  </button>
                  <IconButton
                    size={26}
                    className="shrink-0"
                    style={isOpen ? { color: "var(--accent)" } : undefined}
                    onClick={() => void toggleCurve(r.id)}
                    title={t("runs.coverageCurveTitle")}
                    aria-label={t("runs.toggleCoverageCurve")}
                  >
                    <LineChart size={14} />
                  </IconButton>
                  <IconButton
                    size={26}
                    danger
                    className="shrink-0"
                    disabled={deletingRunId !== null}
                    onClick={() => void deleteRun(r)}
                    title={t("runs.deleteRunTip")}
                    aria-label={t("runs.deleteRunAria")}
                  >
                    <Trash2 size={14} />
                  </IconButton>
                </div>
                {isOpen && (
                  <div className="surface-card mt-1" style={{ padding: "var(--space-md)" }}>
                    <RunEvidenceSummary run={r} onFindings={onReviewFindings ? () => onReviewFindings(r) : undefined} onReport={onNavigate ? () => { setActiveProject(r.project_root); onNavigate("reports"); } : undefined} />
                    <StopRunButton runId={r.id} status={r.status} />
                    <RunRecordPanel runId={r.id} />
                    {r.kind.toLowerCase() === "campaign" && <RunHealthPanel runId={r.id} />}
                    {data === "loading" || data === undefined ? (
                      <p className="text-xs text-text-muted">{t("runs.loadingCurve")}</p>
                    ) : !Array.isArray(data) ? (
                      <div role="alert" className="text-sm text-error">{t("results.curveFailed", { error: data.error })} <Button onClick={() => void loadCurve(r.id)}>{t("common.retry")}</Button></div>
                    ) : data.length === 0 ? (
                      <p className="text-xs text-text-muted">{t("runs.noCoverageSamples")}</p>
                    ) : data.length === 1 ? (
                      <p className="text-xs text-text-muted">{t("results.oneSample", { edges: data[0].edges })}</p>
                    ) : (
                      <CoverageCurve samples={data} />
                    )}
                    <div className="mt-4 border-t border-border pt-3">
                      {r.kind.toLowerCase() === "campaign" && r.ended_at && <><ReplayRun runId={r.id} onNavigate={onNavigate} /><RunFunctionCoverage runId={r.id} /></>}
                      {r.kind.toLowerCase() === "smoke" && r.ended_at && <RetainedHarnessBehavior runId={r.id} project={r.project_root} target={r.target_selector ?? r.target ?? ""} />}
                      <RunCloseoutPanel runId={r.id} runKind={r.kind} runStatus={r.status} />
                      {r.ended_at && <TrustReportPanel runId={r.id} />}
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {runs.length > 0 && (
        <div className="flex items-center gap-2 text-xs text-text-muted">
          <Button variant="outline" size="sm" onClick={() => void load()}>{t("common.refresh")}</Button>
          {selected.length === 1 && <span>{t("runs.selectOneMore")}</span>}
        </div>
      )}

      {/* Radix portals the dialog to the body: .view-scroll's mask makes it a
          containing block, which clipped a fixed overlay to the content panel. */}
      <Dialog.Root open={diff !== null} onOpenChange={(open) => { if (!open) setDiff(null); }}>
        <Dialog.Portal>
          <Dialog.Overlay
            className="fixed inset-0 z-9999"
            style={{ background: "var(--overlay)", backdropFilter: "blur(2px)" }}
          />
          <Dialog.Content
            aria-describedby={undefined}
            className="surface-card fixed z-9999 flex flex-col"
            style={{ width: "min(820px, 94vw)", maxHeight: "86vh", left: "50%", top: "50%", transform: "translate(-50%, -50%)", padding: 0, boxShadow: "var(--shadow-lg)", animation: "dialogContentIn 0.15s ease" }}
          >
            {diff !== null && (<>
            <div className="flex items-center justify-between border-b border-border" style={{ padding: "var(--space-md)" }}>
              <Dialog.Title className="text-sm font-semibold flex items-center gap-2 m-0">
                <GitCompare size={15} style={{ color: "var(--accent)" }} />
                {diff !== "loading" ? t("runs.harnessDiffRange", { from: diff.from, to: diff.to }) : t("runs.harnessDiff")}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button type="button" className="hf-action-btn" title={t("common.close")} aria-label={t("common.close")}>
                  <X size={16} />
                </button>
              </Dialog.Close>
            </div>
            <div className="overflow-auto" style={{ padding: "var(--space-md)" }}>
              {diff === "loading" ? (
                <p className="text-xs text-text-muted">{t("runs.loadingDiff")}</p>
              ) : diff.oldText === diff.newText ? (
                <p className="text-xs text-text-muted">{t("runs.diffIdentical")}</p>
              ) : !diff.oldText && !diff.newText ? (
                <p className="text-xs text-text-muted">{t("runs.diffNoSource")}</p>
              ) : (
                <DiffView oldText={diff.oldText} newText={diff.newText} />
              )}
            </div>
            {diff !== "loading" && (diff.oldText || diff.newText) && (
              <div className="flex items-center justify-end gap-2 border-t border-border" style={{ padding: "var(--space-md)" }}>
                <span className="text-xs text-text-muted mr-auto">{t("runs.restoreEither")}</span>
                {diff.oldText && (
                  <Button variant="primary" size="sm" onClick={() => void revertTo(diff.fromId, diff.from)} loading={reverting} disabled={reverting}>
                    <RotateCcw size={13} /> {t("runs.revertTo", { label: diff.from })}
                  </Button>
                )}
                {diff.newText && diff.newText !== diff.oldText && (
                  <Button variant="outline" size="sm" onClick={() => void revertTo(diff.toId, diff.to)} disabled={reverting}>
                    <RotateCcw size={13} /> {t("runs.restore", { label: diff.to })}
                  </Button>
                )}
              </div>
            )}
            </>)}
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}

function MorningHealth({ summary, loading, error, t, onSelect }: { onSelect: (id: string) => void; summary: MorningHealthSummary | null; loading: boolean; error: string | null; t: (key: string) => string }) {
  if (loading) return <p className="text-sm text-text-muted" role="status">{t("runs.healthLoading")}</p>;
  if (error) return <p className="text-sm" role="alert" style={{ color: "var(--warning)" }}>{t("runs.healthUnavailable")}</p>;
  if (!summary) return <p className="text-sm text-text-muted">{t("runs.healthUnknown")}</p>;
  const groups: Array<[string, string[]]> = [["runs.healthFailed", summary.failed], ["runs.healthStalled", summary.stalled], ["runs.healthInterrupted", summary.interrupted], ["runs.healthUnprocessed", summary.unprocessed]];
  return <section className="surface-card flex flex-col gap-2" style={{ padding: "var(--space-md)" }} aria-label={t("runs.healthTitle")}>
    <span className="text-sm font-semibold">{t("runs.healthTitle")}</span>
    {groups.map(([label, ids]) => <div key={label} className="text-xs"><span className="text-text-muted">{t(label)}: </span>{ids.length === 0 ? t("runs.healthMeasuredZero") : ids.map((id) => <a key={`${label}:${id}`} href={`#run-${id}`} className="mr-1 font-mono no-underline hover:underline" style={{ color: "var(--accent)" }} title={id} onClick={() => onSelect(id)}>{id.slice(0, 8)}</a>)}</div>)}
  </section>;
}

interface ProjectAutoRevert {
  enabled: boolean;
  threshold_pct: number;
  notify_only: boolean;
}

// The auto-revert policy control. Edits either the GLOBAL default (backed by
// oxfuzz.toml, shared with the CLI/service) or a PER-PROJECT override
// (persisted in the store, keyed by project root). A project with an override
// ignores the global policy; clearing it falls back to global.
function AutoRevertPolicyCard({ project }: { project: string }) {
  const { t } = useI18n();
  const { toast } = useToast();
  const [enabled, setEnabled] = useState(false);
  const [threshold, setThreshold] = useState(20);
  const [notifyOnly, setNotifyOnly] = useState(false);
  const [scope, setScope] = useState<"global" | "project">("global");
  const [ready, setReady] = useState(false);
  const [saving, setSaving] = useState(false);

  const hasProject = project.trim() !== "";
  const projectName = hasProject ? project.split("/").filter(Boolean).pop() || project : "";

  const loadGlobal = useCallback(async () => {
    const raw = await getTransport().invoke<string>("read_config", { name: "oxfuzz" });
    const val = await getTransport().invoke<Record<string, unknown>>("config_toml_to_value", { content: raw });
    return {
      enabled: typeof val.auto_revert_enabled === "boolean" ? val.auto_revert_enabled : false,
      threshold: typeof val.auto_revert_threshold_pct === "number" ? val.auto_revert_threshold_pct : 20,
      notifyOnly: typeof val.auto_revert_notify_only === "boolean" ? val.auto_revert_notify_only : false,
    };
  }, []);

  useEffect(() => {
    let cancelled = false;
    const load = async () => {
      setReady(false);
      try {
        const g = await loadGlobal();
        let over: ProjectAutoRevert | null = null;
        if (hasProject) {
          over = await getTransport().invoke<ProjectAutoRevert | null>("project_auto_revert_override", { project });
        }
        if (cancelled) return;
        if (over) {
          setScope("project");
          setEnabled(over.enabled);
          setThreshold(over.threshold_pct);
          setNotifyOnly(over.notify_only);
        } else {
          setScope("global");
          setEnabled(g.enabled);
          setThreshold(g.threshold);
          setNotifyOnly(g.notifyOnly);
        }
      } catch {
        // Keep the safe defaults (off, 20%, apply) if nothing can be read.
      } finally {
        if (!cancelled) setReady(true);
      }
    };
    void load();
    return () => {
      cancelled = true;
    };
  }, [project, hasProject, loadGlobal]);

  // Persist the current values to whichever scope is active.
  const persist = useCallback(
    async (
      next: { enabled: boolean; threshold: number; notifyOnly: boolean },
      toScope: "global" | "project",
    ) => {
      setSaving(true);
      try {
        if (toScope === "project") {
          await getTransport().invoke("set_project_auto_revert_override", {
            project,
            enabled: next.enabled,
            thresholdPct: next.threshold,
            notifyOnly: next.notifyOnly,
          });
        } else {
          const raw = await getTransport().invoke<string>("read_config", { name: "oxfuzz" });
          const val = await getTransport().invoke<Record<string, unknown>>("config_toml_to_value", { content: raw });
          val.auto_revert_enabled = next.enabled;
          val.auto_revert_threshold_pct = next.threshold;
          val.auto_revert_notify_only = next.notifyOnly;
          const toml = await getTransport().invoke<string>("config_value_to_toml", { value: val });
          await getTransport().invoke("write_config", { name: "oxfuzz", content: toml });
        }
        const where = toScope === "project" ? projectName : t("runs.globalDefaultLower");
        toast({
          title: next.enabled
            ? t("runs.armedToast", { where, threshold: next.threshold, notifyOnly: next.notifyOnly ? t("runs.notifyOnlySuffix") : "" })
            : t("runs.disabledToast", { where }),
          variant: "success",
        });
        // Refresh dependent views (Projects overview + Workbench badges). A
        // global change matters too: projects that inherit it show it.
        emitDataChanged();
      } catch (e) {
        toast({ title: t("runs.saveFailed"), description: String(e), variant: "error" });
      } finally {
        setSaving(false);
      }
    },
    [project, projectName, toast, t],
  );

  const toggle = () => {
    const next = !enabled;
    setEnabled(next);
    void persist({ enabled: next, threshold, notifyOnly }, scope);
  };

  const commitThreshold = () => {
    const clamped = Math.min(100, Math.max(1, Math.round(threshold)));
    setThreshold(clamped);
    if (enabled) void persist({ enabled, threshold: clamped, notifyOnly }, scope);
  };

  const toggleNotifyOnly = () => {
    const next = !notifyOnly;
    setNotifyOnly(next);
    if (enabled) void persist({ enabled, threshold, notifyOnly: next }, scope);
  };

  // Start overriding for this project, seeding the override from the values on
  // screen (the current global policy).
  const startOverride = () => {
    setScope("project");
    void persist({ enabled, threshold, notifyOnly }, "project");
  };

  // Drop the override and fall back to the global default.
  const revertToGlobalDefault = async () => {
    setSaving(true);
    try {
      await getTransport().invoke("clear_project_auto_revert_override", { project });
      const g = await loadGlobal();
      setScope("global");
      setEnabled(g.enabled);
      setThreshold(g.threshold);
      setNotifyOnly(g.notifyOnly);
      toast({ title: t("runs.inheritsGlobal", { name: projectName }), variant: "success" });
      emitDataChanged();
    } catch (e) {
      toast({ title: t("runs.clearOverrideFailed"), description: String(e), variant: "error" });
    } finally {
      setSaving(false);
    }
  };

  const perProject = scope === "project";

  return (
    <section className="surface-card flex flex-col gap-2 min-w-0" style={{ padding: "var(--space-md)" }}>
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <div className="flex items-center gap-2 min-w-0">
          <RotateCcw size={15} style={{ color: "var(--accent)", flexShrink: 0 }} />
          <span className="text-sm font-semibold">{t("runs.autoRevertPolicy")}</span>
          <span
            className="text-xs rounded-full"
            style={{
              padding: "1px 8px",
              background: perProject ? "var(--accent-subtle, var(--surface-secondary))" : "var(--surface-secondary)",
              color: perProject ? "var(--accent)" : "var(--text-muted)",
              fontWeight: 600,
            }}
            title={perProject ? t("runs.overridingTitle", { name: projectName }) : t("runs.globalDefaultTitle")}
          >
            {perProject ? t("runs.projectBadge", { name: projectName }) : t("runs.globalDefault")}
          </span>
          <span
            className="text-xs rounded-full"
            style={{
              padding: "1px 8px",
              background: enabled ? "var(--success-subtle, var(--surface-secondary))" : "var(--surface-secondary)",
              color: enabled ? "var(--success)" : "var(--text-muted)",
              fontWeight: 600,
            }}
          >
            {enabled ? t("runs.on") : t("runs.off")}
          </span>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-xs text-text-muted">
            {t("runs.dropGt")}
            <Input
              type="number"
              min={1}
              max={100}
              value={String(threshold)}
              disabled={!ready || saving}
              onChange={(e) => setThreshold(Number(e.target.value))}
              onBlur={commitThreshold}
              style={{ width: 68 }}
              aria-label={t("runs.thresholdAria")}
            />
            %
          </label>
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-label={t("runs.enableAutoRevert")}
            disabled={!ready || saving}
            onClick={toggle}
            className="relative rounded-full transition-colors"
            style={{
              width: 40,
              height: 22,
              background: enabled ? "var(--accent)" : "var(--surface-secondary)",
              border: "1px solid var(--border)",
              cursor: ready && !saving ? "pointer" : "default",
            }}
          >
            <span
              className="absolute rounded-full transition-all"
              style={{
                width: 16,
                height: 16,
                top: 2,
                left: enabled ? 20 : 2,
                background: enabled ? "#fff" : "var(--text-muted)",
              }}
            />
          </button>
        </div>
      </div>
      {enabled && (
        <label
          className="flex items-center gap-2 text-xs"
          style={{ cursor: ready && !saving ? "pointer" : "default", color: "var(--text-secondary)" }}
        >
          <input
            type="checkbox"
            checked={notifyOnly}
            disabled={!ready || saving}
            onChange={toggleNotifyOnly}
            aria-label={t("runs.notifyOnlyAria")}
          />
          {t("runs.notifyOnlyLabel")}
        </label>
      )}
      <div className="flex items-center justify-between gap-3 flex-wrap">
        <p className="text-xs text-text-muted min-w-0" style={{ lineHeight: 1.5 }}>
          {perProject ? (
            <>{t("runs.applyPerProjectPre")}<strong>{projectName}</strong>{t("runs.applyPerProjectPost")}</>
          ) : (
            t("runs.applyGlobal")
          )}{" "}
          {t("runs.dropClause")}{" "}
          {notifyOnly ? t("runs.notifyOutcome") : t("runs.revertOutcome")}{" "}
          {t("runs.comparableNote")}
        </p>
        {hasProject &&
          (perProject ? (
            <Button variant="outline" size="sm" disabled={!ready || saving} onClick={() => void revertToGlobalDefault()}>
              {t("runs.useGlobalDefault")}
            </Button>
          ) : (
            <Button variant="outline" size="sm" disabled={!ready || saving} onClick={startOverride}>
              {t("runs.overrideFor", { name: projectName })}
            </Button>
          ))}
      </div>
    </section>
  );
}

// A compact bar chart of a metric across successive runs (oldest -> newest).
// Absent measurements (value null) are skipped, never coerced to zero: a run
// without an edge count or throughput sample is not a coverage collapse, and
// skipping it must not shift the per-run marks/warns onto other runs.
export function MiniTrend({
  title,
  icon,
  runs,
  value,
  color,
  marks,
  warn,
  onMark,
}: {
  title: string;
  icon: React.ReactNode;
  runs: RunHistoryItem[];
  value: (r: RunHistoryItem) => number | null;
  color: string;
  /** Per-run flag (indexed like `runs`): a harness revision change occurred at this run. */
  marks?: boolean[];
  /** Per-run flag (indexed like `runs`): this run regressed coverage (drop after a harness change). */
  warn?: boolean[];
  /** Clicking a change marker opens the harness diff for that run. */
  onMark?: (index: number) => void;
}) {
  const { t } = useI18n();
  const points = runs
    .map((run, index) => ({ run, index, value: value(run) }))
    .filter((point): point is { run: RunHistoryItem; index: number; value: number } =>
      point.value !== null);
  const values = points.map((point) => point.value);
  const max = Math.max(1, ...values);
  // The headline is the newest run's own value. When that run has none, the
  // tile says so instead of showing zero or an older run's number as current.
  const latest = runs.length > 0 ? value(runs[runs.length - 1]) : null;
  const prev = values[values.length - 2] ?? latest;
  const delta = latest === null || prev === null ? 0 : latest - prev;
  return (
    <div className="rounded-md border border-border min-w-0" style={{ padding: "var(--space-sm) var(--space-md)", background: "var(--surface-secondary)" }}>
      <div className="flex items-center gap-1.5 text-xs text-text-muted">
        {icon}
        <span className="truncate">{title}</span>
      </div>
      <div className="flex items-baseline gap-2 mt-1">
        <span className="text-lg font-semibold" style={{ color: latest === null ? "var(--text-muted)" : color }}>{latest === null ? t("runs.unknownValue") : latest.toLocaleString()}</span>
        {delta !== 0 && (
          <span className="text-xs" style={{ color: delta > 0 ? "var(--success)" : "var(--text-muted)" }}>
            {delta > 0 ? "+" : ""}
            {delta.toLocaleString()} {t("runs.vsPrev")}
          </span>
        )}
      </div>
      <div className="flex items-end gap-0.5 mt-2" style={{ height: 40 }}>
        {points.map((point, bar) => {
          const changed = marks?.[point.index];
          const regressed = warn?.[point.index];
          const markColor = regressed ? "var(--error)" : "var(--accent)";
          const barColor = regressed
            ? "var(--error)"
            : changed
              ? "var(--accent)"
              : bar === points.length - 1
                ? color
                : "var(--border)";
          const barSuffix = regressed ? t("runs.barRegressedSuffix") : changed ? t("runs.barChangedSuffix") : "";
          return (
            <div key={point.index} className="flex flex-col items-center justify-end" style={{ flex: 1, minWidth: 2, height: "100%" }}>
              {changed && onMark ? (
                <button
                  onClick={() => onMark(point.index)}
                  title={regressed ? t("runs.markRegressedTitle") : t("runs.markChangedTitle")}
                  aria-label={t("runs.viewHarnessDiff")}
                  // Padded to a size a pointer can hit; the margin takes the
                  // padding back so the bars keep their place.
                  style={{ boxSizing: "content-box", height: 8, lineHeight: "8px", fontSize: 8, color: markColor, background: "transparent", border: "none", cursor: "pointer", padding: 6, margin: -6, position: "relative" }}
                >
                  ▲
                </button>
              ) : (
                <span style={{ height: 8, lineHeight: "8px", fontSize: 8, color: markColor }}>
                  {changed ? "▲" : ""}
                </span>
              )}
              <div
                title={`${new Date(point.run.started_at).toLocaleString()}: ${point.value.toLocaleString()}${barSuffix}`}
                style={{
                  width: "100%",
                  height: `${Math.max(3, (point.value / max) * 100)}%`,
                  background: barColor,
                  borderRadius: 1,
                }}
              />
            </div>
          );
        })}
      </div>
    </div>
  );
}

function CompareRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-center justify-between gap-2 text-xs py-0.5">
      <span className="text-text-muted">{label}</span>
      <span className="text-text-secondary font-medium truncate">{value}</span>
    </div>
  );
}
