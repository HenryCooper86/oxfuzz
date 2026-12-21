import { scanRun } from "../lib/scanRun";
import { lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { fileRowName, isRedactedPath } from "../lib/publicPaths";
import { groupFindings } from "../lib/findingGroups";
import { IssueDraft } from "../components/IssueDraft";
import { Bug, ChevronDown, ChevronRight, Download, FileText, Share2 } from "lucide-react";
import { Button, Input, SeverityBadge, ViewHeader } from "../components/ui";
import { FaultSources } from "../components/FaultSources";
import { FindingProofCard } from "../components/FindingProofCard";
import { PatchToProofPanel } from "../components/PatchToProofPanel";
import { PathActions } from "../components/PathActions";
import { BisectPanel } from "../components/BisectPanel";
import { HarnessRepairPanel } from "../components/HarnessRepairPanel";
import { TriageParityPanel } from "../components/TriageParityPanel";
import { emitDataChanged, getTransport, isTauriEnvironment } from "../lib";
import { useLeaveGuard } from "../hooks/useLeaveGuard";
import { useI18n } from "../i18nContext";
import { useFindingSelection } from "../providers/findingSelection";
import { usePipeline } from "../providers/pipeline";
import { BinaryTriageSection } from "../components/binary/BinaryTriage";
import { useProject } from "../providers/project";
import { useRunOutput } from "../providers/runOutput";
import { useTarget } from "../providers/target";
import type { ScanProgress, ViewType, RunHistoryItem, Crash, CrashVerdict, FindingReviewFilter, FindingReviewItem, TriageDisposition, IssueExport } from "../types";

const ReportPreview = lazy(() =>
  import("../components/ReportPreview").then((module) => ({ default: module.ReportPreview })),
);

const DISPOSITIONS: TriageDisposition["disposition"][] = [
  "report_ready",
  "reachability_unproven",
  "minimization_pending",
  "input_independent_fault",
  "symbolization_pending",
  "runtime_artifact",
  "harness_defect",
  "resolved",
];

function shortId(id: string): string {
  return id.length > 12 ? id.slice(0, 8) : id;
}

// Same box as the filter inputs beside them, filling its grid cell.
const FILTER_SELECT_CLASS = "w-full min-w-0 px-3 py-1.5 text-12px border border-solid border-[var(--border-strong)] rounded-[var(--radius-md)] bg-[var(--surface-primary)] text-text-primary font-sans";

export function TriageView({ embedded = false, initialRunId, onNavigate }: { embedded?: boolean; initialRunId?: string; onNavigate?: (view: ViewType) => void }) {
  const { activeProject } = useProject();
  return <ScopedTriageView key={`${activeProject}\0${initialRunId ?? ""}`} embedded={embedded} initialRunId={initialRunId} onNavigate={onNavigate} />;
}

function ScopedTriageView({ embedded, initialRunId, onNavigate }: { embedded: boolean; initialRunId?: string; onNavigate?: (view: ViewType) => void }) {
  const { t, locale } = useI18n();
  const { activeProject } = useProject();
  const { markDone, markSkipped } = usePipeline();
  const { lastTarget, lastEngine, summary } = useRunOutput();
  // A scan reads the target's retained run output, so it does not need a run
  // from this page session: fall back to the selected target after a reload,
  // a failed run, or a run the assistant started.
  const { target: selectedTarget } = useTarget();
  const scanTarget = lastTarget || selectedTarget;
  const { selection: savedSelection, selectFinding, clearFinding } = useFindingSelection();
  const [queue, setQueue] = useState<FindingReviewItem[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<FindingReviewItem | null>(null);
  const [queueLoading, setQueueLoading] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [queueError, setQueueError] = useState<string | null>(null);
  const [detailError, setDetailError] = useState<string | null>(null);
  // The remembered finding the service no longer has, until the queue says
  // what to show instead.
  const [goneFindingId, setGoneFindingId] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [dispositionFilter, setDispositionFilter] = useState(initialRunId ? "all" : "open");
  const [originFilter, setOriginFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [runFilter, setRunFilter] = useState(initialRunId ?? "");
  const selection = savedSelection && (!runFilter || savedSelection.runId === runFilter) ? savedSelection : null;
  const [targetFilter, setTargetFilter] = useState("");
  const [reloadVersion, setReloadVersion] = useState(0);
  const [reviewingUsage, setReviewingUsage] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [stoppingScan, setStoppingScan] = useState(false);
  const [scanProgress, setScanProgress] = useState<ScanProgress | null>(null);
  const activeScan = useRef<string | null>(null);
  const [reporting, setReporting] = useState(false);
  const [pushing, setPushing] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [reportMd, setReportMd] = useState<string | null>(null);
  const [verdicts, setVerdicts] = useState<Record<string, CrashVerdict | "loading" | "none">>({});
  const [formats, setFormats] = useState<string[]>(isTauriEnvironment() ? ["md", "html"] : ["md"]);
  const queueRequest = useRef(0);
  const detailRequest = useRef(0);
  const actionRequest = useRef(0);
  const scanRequest = useRef(0);
  const selectionGeneration = useRef(0);
  const mounted = useRef(true);
  const isKernelRun = lastEngine === "syzkaller";

  const [hasRuns, setHasRuns] = useState<boolean | null>(null);
  // Crashes the engine reported for the run a scan will read. They become
  // findings only after a scan, so an empty queue beside a nonzero count needs
  // a scan, not a different filter. Other runs are not counted: the scan does
  // not read them.
  const [retainedCrashes, setRetainedCrashes] = useState(0);
  useEffect(() => {
    let active = true;
    if (!activeProject) return;
    void getTransport().invoke<RunHistoryItem[]>("run_history", { project: activeProject }).then(runs => {
      if (!active || !Array.isArray(runs)) return;
      setHasRuns(runs.length > 0);
      const scanned = scanRun(runs, scanTarget);
      setRetainedCrashes(scanned && Number.isFinite(scanned.crashes) ? scanned.crashes : 0);
    }).catch(() => {
      // Findings remain usable if the optional empty-state history check fails.
      if (active) { setHasRuns(null); setRetainedCrashes(0); }
    });
    return () => { active = false; };
  }, [activeProject, reloadVersion, summary, scanTarget]);

  // Whether the project has any finding at all, asked only when the filtered
  // queue is empty beside retained crashes: resolved findings also empty the
  // default queue, and those crashes were scanned.
  const [totalFindings, setTotalFindings] = useState<number | null>(null);
  const queueEmpty = !queueLoading && !queueError && queue.length === 0;
  useEffect(() => {
    let active = true;
    if (!activeProject || !queueEmpty || retainedCrashes === 0) return;
    const everything: FindingReviewFilter = { disposition: { mode: "all" }, origin: null, severity: null, run_id: null, target_id: null };
    getTransport().invoke<FindingReviewItem[]>("finding_review_queue", { project: activeProject, filter: everything })
      .then(items => { if (active) setTotalFindings(Array.isArray(items) ? items.length : null); })
      .catch(() => { if (active) setTotalFindings(null); });
    return () => { active = false; };
  }, [activeProject, queueEmpty, retainedCrashes, reloadVersion]);
  const unscanned = queueEmpty && retainedCrashes > 0 && totalFindings === 0;

  // The push is offered only where a DefectDojo instance is configured, as on
  // the Reports screen. Unknown configuration keeps it hidden.
  const [defectDojoConfigured, setDefectDojoConfigured] = useState(false);
  useEffect(() => {
    let active = true;
    getTransport().invoke<boolean>("defectdojo_configured")
      .then(configured => { if (active) setDefectDojoConfigured(configured === true); })
      .catch(() => { if (active) setDefectDojoConfigured(false); });
    return () => { active = false; };
  }, []);

  const serviceFilter = useMemo<FindingReviewFilter>(() => ({
    disposition: dispositionFilter.startsWith("only:")
      ? { mode: "only", value: dispositionFilter.slice(5) as TriageDisposition["disposition"] }
      : { mode: dispositionFilter as "open" | "all" },
    origin: originFilter ? originFilter as Crash["origin"] : null,
    severity: severityFilter ? severityFilter as FindingReviewFilter["severity"] : null,
    run_id: runFilter.trim() || null,
    target_id: targetFilter.trim() || null,
  }), [dispositionFilter, originFilter, severityFilter, runFilter, targetFilter]);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      queueRequest.current += 1;
      detailRequest.current += 1;
      actionRequest.current += 1;
      scanRequest.current += 1;
      if (activeScan.current) {
        void getTransport().invoke("cancel_crash_scan", { scanId: activeScan.current }).catch(() => {
          // The view is gone; the service deadline still bounds a failed stop request.
        });
      }
    };
  }, []);

  useEffect(() => {
    // Browser sessions can only download the composed Markdown (the web layer
    // has no report download endpoint), so MD is the only format offered
    // there. Desktop asks the service which formats its exporter supports.
    if (!isTauriEnvironment()) return;
    getTransport().invoke<string[]>("report_formats").then(setFormats).catch(() => setFormats(["md", "html"]));
  }, []);

  useEffect(() => {
    const request = ++queueRequest.current;
    if (!activeProject) return;
    queueMicrotask(() => {
      if (request !== queueRequest.current || !mounted.current) return;
      setQueue([]);
      setQueueLoading(true);
      setQueueError(null);
    });
    getTransport().invoke<FindingReviewItem[]>("finding_review_queue", { project: activeProject, filter: serviceFilter })
      .then((items) => {
        if (request !== queueRequest.current) return;
        setQueue(items);
      })
      .catch((error) => {
        if (request !== queueRequest.current) return;
        setQueue([]);
        setQueueError(String(error));
      })
      .finally(() => {
        if (request === queueRequest.current) setQueueLoading(false);
      });
  }, [activeProject, reloadVersion, serviceFilter]);

  useEffect(() => {
    const request = ++detailRequest.current;
    selectionGeneration.current += 1;
    actionRequest.current += 1;
    queueMicrotask(() => {
      if (request !== detailRequest.current || !mounted.current) return;
      setMessage(null);
      setReportMd(null);
      setVerdicts({});
      setReporting(false);
      setPushing(false);
    });
    if (!activeProject || !selection) {
      return;
    }
    queueMicrotask(() => {
      if (request !== detailRequest.current || !mounted.current) return;
      setSelectedFinding(null);
      setDetailError(null);
      setDetailLoading(true);
    });
    getTransport().invoke<FindingReviewItem>("finding_review", { project: activeProject, findingId: selection.findingId })
      .then((item) => {
        if (request === detailRequest.current) setSelectedFinding(item);
      })
      .catch((error) => {
        if (request !== detailRequest.current) return;
        // A re-scan retires findings it supersedes, so a remembered one can
        // be gone. That is not an error the operator caused: move on to what
        // is retained instead of reporting it. Any other failure is shown.
        if (/finding \S+ (was )?not found/.test(String(error))) setGoneFindingId(selection.findingId);
        else setDetailError(String(error));
      })
      .finally(() => {
        if (request === detailRequest.current) setDetailLoading(false);
      });
  }, [activeProject, selection]);

  // A scan or a full triage rewrites the retained findings in place (their
  // ids are stable), so the open one is fetched again when the queue reloads.
  // This keeps the selection and any message on screen; only the evidence
  // shown for the finding is replaced.
  const reloadedDetail = useRef(reloadVersion);
  useEffect(() => {
    if (reloadedDetail.current === reloadVersion) return;
    reloadedDetail.current = reloadVersion;
    if (!activeProject || !selection) return;
    const request = detailRequest.current;
    getTransport().invoke<FindingReviewItem>("finding_review", { project: activeProject, findingId: selection.findingId })
      .then((item) => {
        if (request === detailRequest.current && mounted.current) setSelectedFinding(item);
      })
      .catch((error) => {
        if (request !== detailRequest.current || !mounted.current) return;
        if (/finding \S+ (was )?not found/.test(String(error))) setGoneFindingId(selection.findingId);
      });
  }, [activeProject, reloadVersion, selection]);

  useEffect(() => {
    if (!goneFindingId || queueLoading) return;
    if (selection?.findingId !== goneFindingId) {
      queueMicrotask(() => setGoneFindingId(null));
      return;
    }
    const next = queue.find((item) => item.crash.id !== goneFindingId);
    queueMicrotask(() => setGoneFindingId(null));
    if (next) selectFinding(next.crash.id, next.crash.run_id);
    else clearFinding();
  }, [goneFindingId, queueLoading, queue, selection, selectFinding, clearFinding]);

  const activeFinding = selectedFinding?.crash.id === selection?.findingId
    ? selectedFinding
    : null;

  const visibleQueue = useMemo(() => {
    const needle = search.trim().toLowerCase();
    if (!needle) return queue;
    return queue.filter((item) => [item.target_symbol, item.crash.summary, item.crash.stack_signature, item.crash.id, item.crash.run_id]
      .some((value) => value.toLowerCase().includes(needle)));
  }, [queue, search]);

  // The same crash seen again (same target and stack signature) is one row.
  const findingGroups = useMemo(() => groupFindings(visibleQueue), [visibleQueue]);

  // Once per project, when its queue first arrives: a restored selection whose
  // bug recurred in the latest run opens on that occurrence, the group's lead.
  // Restoring the older one disabled the latest-run actions (Compose Report,
  // SARIF, DefectDojo) until the newer row was found and clicked. A finding
  // chosen afterwards, historical or not, is left as chosen.
  const restoreCheckedFor = useRef<string | null>(null);
  useEffect(() => {
    if (!activeProject || queueLoading || restoreCheckedFor.current === activeProject) return;
    if (queue.length === 0 || queue.some((item) => item.project_root !== activeProject)) return;
    restoreCheckedFor.current = activeProject;
    if (!selection) return;
    const group = findingGroups.find((candidate) => candidate.members.some((member) => member.crash.id === selection.findingId));
    const lead = group?.representative;
    if (lead && lead.crash.id !== selection.findingId && lead.latest_scoped_actions_allowed) {
      selectFinding(lead.crash.id, lead.crash.run_id);
    }
  }, [activeProject, queueLoading, queue, selection, findingGroups, selectFinding]);
  const [expandedGroups, setExpandedGroups] = useState<ReadonlySet<string>>(() => new Set());

  const triage = useCallback(async () => {
    // One scan at a time: the busy state that disables the scan controls is
    // not rendered yet when a second press lands in the same tick, and two
    // scans of one run can each retain the same crash.
    if (activeScan.current) return;
    const request = ++scanRequest.current;
    const scanId = crypto.randomUUID();
    activeScan.current = scanId;
    let unlisten: (() => void) | undefined;
    const selectedGeneration = selectionGeneration.current;
    setScanning(true);
    setStoppingScan(false);
    // The limits arrive with the first progress event; the notice that names them waits for a reached limit.
    setScanProgress({ scan_id: scanId, run_id: null, phase: "queued", total_inputs: null, input_limit_reached: false, collection_limit: 0, replay_limit: 0, processed_inputs: null, findings: 0, elapsed_secs: 0 });
    setMessage(null);
    try {
      unlisten = await getTransport().listen<ScanProgress>("triage:progress", ({ payload }) => {
        if (mounted.current && activeScan.current === payload.scan_id) setScanProgress(payload);
      });
      if (!mounted.current || request !== scanRequest.current) return;
      const crashes = await getTransport().invoke<Crash[]>("scan_crashes", { project: activeProject || ".", target: scanTarget, scanId });
      if (mounted.current && request === scanRequest.current) {
        setScanProgress(current => current ? { ...current, phase: "completed", findings: crashes.length } : null);
      }
      if (
        !mounted.current
        || request !== scanRequest.current
        || selectedGeneration !== selectionGeneration.current
      ) return;
      if (crashes.length > 0) {
        markDone("triage");
        selectFinding(crashes[0].id, crashes[0].run_id);
      } else {
        markSkipped("triage");
      }
      setReloadVersion((value) => value + 1);
    } catch (error) {
      if (mounted.current && request === scanRequest.current) {
        const cancelled = /(?:^|\b)cancelled$/.test(String(error));
        setScanProgress(current => current ? { ...current, phase: cancelled ? "cancelled" : "failed" } : null);
        if (selectedGeneration === selectionGeneration.current) {
          setMessage(cancelled ? t("triage.scanCancelled") : t("triage.scanFailed", { error: String(error) }));
        }
      }
    } finally {
      unlisten?.();
      if (activeScan.current === scanId) activeScan.current = null;
      if (mounted.current && request === scanRequest.current) {
        setScanning(false);
        setStoppingScan(false);
        setReloadVersion(value => value + 1);
      }
    }
  }, [activeProject, scanTarget, markDone, markSkipped, selectFinding, t]);

  const stopScan = useCallback(async () => {
    const scanId = activeScan.current;
    if (!scanId) return;
    setStoppingScan(true);
    try {
      await getTransport().invoke("cancel_crash_scan", { scanId });
    } catch (error) {
      if (mounted.current && activeScan.current === scanId) {
        setStoppingScan(false);
        setMessage(t("triage.stopScanFailed", { error: String(error) }));
      }
    }
  }, [t]);

  const actionTarget = selection ? activeFinding?.target_selector ?? "" : lastTarget;
  const actionDisplayTarget = selection ? activeFinding?.target_symbol ?? "" : lastTarget;
  const latestActionsAllowed = selection
    ? activeFinding?.latest_scoped_actions_allowed === true
    : Boolean(lastTarget);
  const disabledReason = activeFinding?.latest_scoped_action_reason ?? undefined;
  // A kernel campaign has no target, so the report and SARIF actions stay
  // disabled; their tooltips say so instead of describing what they do.
  const kernelReason = isKernelRun && !selection ? t("triage.kernelNoReport") : undefined;
  const actionsBusy = scanning || reporting || pushing || Object.values(verdicts).includes("loading");
  // A report being written exists only in this request until it is saved.
  useLeaveGuard(reporting);

  const composeReport = useCallback(async () => {
    if (!actionTarget || !latestActionsAllowed) return;
    const request = ++actionRequest.current;
    setReporting(true);
    setMessage(null);
    try {
      const markdown = await getTransport().invoke<string>("generate_report", { project: activeProject || ".", target: actionTarget, language: locale, expectedRunId: activeFinding?.crash.run_id });
      const current = () => request === actionRequest.current && mounted.current;
      if (current()) setReportMd(markdown);
      // Saved whether or not this view is still the one on screen: the text
      // took a model a minute or more to write, and the Reports list is where
      // the operator finds it after opening another view meanwhile.
      await getTransport().invoke("save_report_draft", { title: t("reports.triageDraftTitle", { target: actionDisplayTarget }), project: activeProject || ".", target: actionTarget, status: "Draft", content: markdown });
      emitDataChanged();
      if (!current()) return;
      setMessage(t("triage.reportComposed"));
    } catch (error) {
      if (request === actionRequest.current && mounted.current) setMessage(t("triage.reportFailed", { error: String(error) }));
    } finally {
      if (request === actionRequest.current && mounted.current) setReporting(false);
    }
  }, [actionDisplayTarget, actionTarget, activeFinding, activeProject, latestActionsAllowed, locale, t]);

  const exportReport = useCallback(async (format: string) => {
    if (!actionTarget || !latestActionsAllowed) return;
    try {
      if (isTauriEnvironment()) {
        const saved = await getTransport().invoke<string | null>("export_report", { project: activeProject || ".", target: actionTarget, format, language: locale, expectedRunId: activeFinding?.crash.run_id });
        if (saved && mounted.current) setMessage(t("triage.reportSaved", { format: format.toUpperCase(), path: saved }));
      } else if (format === "md" && reportMd && mounted.current) {
        const url = URL.createObjectURL(new Blob([reportMd], { type: "text/markdown" }));
        const anchor = document.createElement("a");
        anchor.href = url;
        anchor.download = `oxfuzz_report_${actionTarget.replace(/[^a-zA-Z0-9_-]/g, "_")}.md`;
        anchor.click();
        URL.revokeObjectURL(url);
      }
    } catch (error) {
      if (mounted.current) setMessage(t("triage.exportFailed", { error: String(error) }));
    }
  }, [actionTarget, activeFinding, activeProject, latestActionsAllowed, locale, reportMd, t]);

  // SARIF for code-scanning dashboards: the latest run's crashes for the target.
  // Desktop saves through a native dialog; the browser downloads the document.
  const exportSarif = useCallback(async () => {
    if (!actionTarget || !latestActionsAllowed) return;
    try {
      if (isTauriEnvironment()) {
        const saved = await getTransport().invoke<string | null>("export_sarif", { project: activeProject || ".", target: actionTarget });
        if (saved && mounted.current) setMessage(t("triage.sarifSaved", { path: saved }));
      } else {
        const document = await getTransport().invoke<string>("sarif_document", { project: activeProject || ".", target: actionTarget });
        const url = URL.createObjectURL(new Blob([document], { type: "application/sarif+json" }));
        const anchor = window.document.createElement("a");
        anchor.href = url;
        anchor.download = `oxfuzz_${actionTarget.replace(/[^a-zA-Z0-9_-]/g, "_")}.sarif`;
        anchor.click();
        URL.revokeObjectURL(url);
      }
    } catch (error) {
      if (mounted.current) setMessage(t("triage.exportFailed", { error: String(error) }));
    }
  }, [actionTarget, activeProject, latestActionsAllowed, t]);

  const exportRepro = useCallback(async () => {
    if (!activeFinding?.latest_scoped_actions_allowed || !isTauriEnvironment()) return;
    const request = ++actionRequest.current;
    try {
      const saved = await getTransport().invoke<string | null>("export_repro", {
        project: activeProject || ".",
        target: activeFinding.target_selector,
        engine: activeFinding.engine,
        lang: activeFinding.target_language,
        crash: activeFinding.crash.id,
      });
      if (saved && request === actionRequest.current && mounted.current) setMessage(t("triage.reproSaved", { path: saved }));
    } catch (error) {
      if (request === actionRequest.current && mounted.current) setMessage(t("triage.exportFailed", { error: String(error) }));
    }
  }, [activeFinding, activeProject, t]);

  const pushToDefectDojo = useCallback(async () => {
    if (!activeFinding?.latest_scoped_actions_allowed) return;
    const request = ++actionRequest.current;
    setPushing(true);
    try {
      const outcome = await getTransport().invoke<{ findings_pushed: number; findings_held: number }>("push_to_defectdojo", { project: activeProject || ".", target: activeFinding.target_selector, expectedRunId: activeFinding.crash.run_id });
      if (request === actionRequest.current && mounted.current) {
        const pushed = t("triage.pushed", { n: outcome.findings_pushed, reimport: "", where: "" });
        setMessage(outcome.findings_held > 0 ? `${pushed} ${t("triage.pushHeld", { n: outcome.findings_held })}` : pushed);
      }
    } catch (error) {
      if (request === actionRequest.current && mounted.current) setMessage(t("triage.pushFailed", { error: String(error) }));
    } finally {
      if (request === actionRequest.current && mounted.current) setPushing(false);
    }
  }, [activeFinding, activeProject, t]);

  const reviewUsage = useCallback(async (item: FindingReviewItem, accepted: boolean) => {
    const request = ++actionRequest.current;
    setReviewingUsage(true);
    try {
      const updated = await getTransport().invoke<FindingReviewItem>("finding_usage_review", { project: item.project_root, findingId: item.crash.id, accepted });
      if (request === actionRequest.current && mounted.current) {
        setSelectedFinding(updated);
        setReloadVersion((version) => version + 1);
      }
    } catch (error) {
      if (request === actionRequest.current && mounted.current) setMessage(t("triage.usageReviewFailed", { error: String(error) }));
    } finally {
      if (request === actionRequest.current && mounted.current) setReviewingUsage(false);
    }
  }, [t]);

  const verifyCrash = useCallback(async (item: FindingReviewItem) => {
    if (!item.latest_scoped_actions_allowed) return;
    const request = ++actionRequest.current;
    setVerdicts((current) => ({ ...current, [item.crash.id]: "loading" }));
    try {
      const verdict = await getTransport().invoke<CrashVerdict | null>("verify_crash", { project: activeProject || ".", target: item.target_symbol, runId: item.crash.run_id, crashId: item.crash.id });
      if (request === actionRequest.current && mounted.current) setVerdicts((current) => ({ ...current, [item.crash.id]: verdict ?? "none" }));
    } catch {
      if (request === actionRequest.current && mounted.current) setVerdicts((current) => ({ ...current, [item.crash.id]: "none" }));
    }
  }, [activeProject]);

  return (
    <div className="flex flex-col gap-4" style={{ animation: "fadeIn 0.2s ease" }}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        {embedded ? <span /> : <ViewHeader title={t("triage.title")} description={t("triage.description")} />}
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => void composeReport()} disabled={actionsBusy || !actionTarget || !latestActionsAllowed} loading={reporting} title={kernelReason ?? disabledReason ?? t("triage.composeReportTooltip")}>
            {!reporting && <FileText size={14} />}{t(reporting ? "triage.composing" : "triage.composeReport")}
          </Button>
          <Button variant="outline" size="sm" onClick={() => void exportSarif()} disabled={actionsBusy || !actionTarget || !latestActionsAllowed} title={kernelReason ?? disabledReason ?? t("triage.exportSarifTooltip")}>
            <Download size={14} />{t("triage.exportSarif")}
          </Button>
          {activeFinding && defectDojoConfigured && <Button variant="outline" size="sm" onClick={() => void pushToDefectDojo()} disabled={actionsBusy || !latestActionsAllowed} loading={pushing} title={disabledReason ?? t("triage.pushTooltip")}>
            {!pushing && <Share2 size={14} />}{t(pushing ? "triage.pushing" : "triage.pushToDefectDojo")}
          </Button>}
          {activeFinding && isTauriEnvironment() && <Button variant="outline" size="sm" onClick={() => void exportRepro()} disabled={actionsBusy || !latestActionsAllowed} title={disabledReason ?? t("triage.downloadRepro")}>
            <Download size={14} />{t("triage.downloadRepro")}
          </Button>}
          <Button variant="primary" onClick={() => void triage()} disabled={actionsBusy || !scanTarget || isKernelRun} loading={scanning} title={scanTarget ? undefined : t("triage.scanNeedsTarget")}>
            {!scanning && <Bug size={14} />}{t(scanning ? "triage.scanning" : "triage.scanForCrashes")}
          </Button>
          {scanning && <Button variant="outline" onClick={() => void stopScan()} disabled={stoppingScan}>
            {t(stoppingScan ? "triage.stoppingScan" : "triage.stopScan")}
          </Button>}
        </div>
      </div>
      <TriageParityPanel project={activeProject || "."} target={scanTarget} disabled={actionsBusy || isKernelRun} onTriaged={() => setReloadVersion((value) => value + 1)} />
      {message && <div className="text-xs text-text-muted">{message}</div>}
      {disabledReason && <div role="status" className="surface-card text-xs text-text-muted" style={{ padding: "var(--space-sm) var(--space-md)" }}>{disabledReason}</div>}
      <p className="text-xs text-text-secondary">{t("triage.scanScope")}</p>
      {scanProgress?.input_limit_reached && <p className="text-sm text-warning">{t("triage.scanLimitNotice", { collect: scanProgress.collection_limit, replay: scanProgress.replay_limit })}</p>}
      {scanProgress && <div role="status" aria-live="polite" className="flex flex-wrap items-center gap-3 text-sm text-text-secondary">
        <span>{t(scanProgress.phase === "completed" && scanProgress.input_limit_reached ? "triage.scanLimitedComplete" : `triage.scanPhase.${scanProgress.phase}`)}</span>
        <span>{t("triage.scanElapsed", { seconds: scanProgress.elapsed_secs })}</span>
        {scanProgress.total_inputs !== null && <span>{scanProgress.processed_inputs === null
          ? t("triage.scanInputs", { total: scanProgress.total_inputs })
          : t("triage.scanProcessed", { done: scanProgress.processed_inputs, total: scanProgress.total_inputs })}</span>}
        <span>{t("triage.scanFindings", { count: scanProgress.findings })}</span>
      </div>}
      <div className="surface-card grid gap-2" style={{ padding: "var(--space-sm)", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}>
        <Input style={{ gridColumn: "span 2" }} aria-label={t("triage.searchFindings")} value={search} onChange={(event) => setSearch(event.target.value)} placeholder={t("triage.searchFindings")} />
        <select className={FILTER_SELECT_CLASS} aria-label={t("triage.filterDisposition")} value={dispositionFilter} onChange={(event) => setDispositionFilter(event.target.value)}>
          <option value="open">{t("triage.filterOpen")}</option><option value="all">{t("triage.filterAll")}</option>
          {DISPOSITIONS.map((disposition) => <option key={disposition} value={`only:${disposition}`}>{t(`triage.disposition.${disposition}`)}</option>)}
        </select>
        <select className={FILTER_SELECT_CLASS} aria-label={t("triage.filterOrigin")} value={originFilter} onChange={(event) => setOriginFilter(event.target.value)}>
          <option value="">{t("triage.filterAnyOrigin")}</option><option value="target">target</option><option value="unknown">unknown</option><option value="runtime">runtime</option><option value="harness">harness</option>
        </select>
        <select className={FILTER_SELECT_CLASS} aria-label={t("triage.filterSeverity")} value={severityFilter} onChange={(event) => setSeverityFilter(event.target.value)}>
          <option value="">{t("triage.filterAnySeverity")}</option><option value="exploitable">exploitable</option><option value="probably_exploitable">probably exploitable</option><option value="not_exploitable">not exploitable</option><option value="undefined">undefined</option><option value="unavailable">unclassified</option>
        </select>
        <Input aria-label={t("triage.filterRun")} value={runFilter} onChange={(event) => setRunFilter(event.target.value)} placeholder={t("triage.filterRun")} mono />
        <Input aria-label={t("triage.filterTarget")} value={targetFilter} onChange={(event) => setTargetFilter(event.target.value)} placeholder={t("triage.filterTarget")} mono />
      </div>
      {queueError && <div role="alert" className="surface-card text-xs" style={{ padding: "var(--space-sm)", color: "var(--error)" }}>{t("triage.queueFailed", { error: queueError })}</div>}
      {queueLoading && <div role="status" className="text-xs text-text-muted">{t("triage.loadingQueue")}</div>}
      {!queueLoading && !queueError && visibleQueue.length === 0 && <div className="surface-card text-sm text-text-muted" style={{ padding: "var(--space-xl)", textAlign: "center" }}>{hasRuns === false && !runFilter && !targetFilter && !search && !originFilter && !severityFilter ? <>
        <p className="font-medium">{t("gui.noCampaign")}</p><p>{t("gui.noCampaignHint")}</p>
        {onNavigate && <Button onClick={() => onNavigate("workflow")}>{t("gui.workflowAction")}</Button>}
      </> : unscanned ? <>
        <p className="font-medium">{t(retainedCrashes === 1 ? "triage.unscannedOne" : "triage.unscannedMany", { count: retainedCrashes })}</p>
        <p>{t("triage.unscannedHint")}</p>
        <Button variant="primary" onClick={() => void triage()} disabled={actionsBusy || !scanTarget || isKernelRun} loading={scanning}>{t("triage.scanForCrashes")}</Button>
      </> : <><p>{t("gui.noFindingsHint")}</p><Button onClick={() => { setSearch(""); setDispositionFilter("all"); setOriginFilter(""); setSeverityFilter(""); setRunFilter(""); setTargetFilter(""); }}>{t("gui.clearFilters")}</Button></>}</div>}
      {(visibleQueue.length > 0 || selection || detailLoading || detailError) && <div className="flex gap-3" style={{ animation: "slideInUp 0.2s ease" }}>
        <div className="flex flex-col gap-1 flex-1 min-w-0">
          {findingGroups.map((group) => {
            const others = group.members.slice(1);
            const open = expandedGroups.has(group.key);
            const row = (item: FindingReviewItem, compact: boolean) => <button key={item.crash.id} onClick={() => selectFinding(item.crash.id, item.crash.run_id)} className={`surface-card flex items-center gap-2 text-left ${selection?.findingId === item.crash.id ? "border-[var(--border-focus)]" : ""}`} style={{ padding: compact ? "var(--space-xs) var(--space-md)" : "var(--space-sm) var(--space-md)", marginInlineStart: compact ? 24 : 0 }}>
              <Bug size={14} style={{ color: "var(--error)" }} />
              <span className="flex flex-col min-w-0 flex-1">
                <span className="text-xs font-mono truncate">{item.target_symbol} · {shortId(item.crash.id)}</span>
                {!compact && <span className="text-xs text-text-secondary truncate">{item.crash.summary || item.crash.kind}</span>}
                <span className="text-xs text-text-muted font-mono">{shortId(item.crash.run_id)}</span>
              </span>
              <span className="text-xs text-text-muted">{t(`triage.disposition.${item.disposition.disposition}`)}</span><ChevronRight size={14} className="text-text-muted" />
            </button>;
            return <div key={group.key} className="flex flex-col gap-1">
              {row(group.representative, false)}
              {others.length > 0 && <button type="button" className="self-start text-xs text-text-secondary px-2" aria-expanded={open} aria-label={t("triage.showOccurrences")} onClick={() => setExpandedGroups((current) => {
                const next = new Set(current);
                if (next.has(group.key)) next.delete(group.key); else next.add(group.key);
                return next;
              })}>{open ? <ChevronDown size={12} className="inline" /> : <ChevronRight size={12} className="inline" />} {t("triage.occurrences", { n: group.members.length, runs: group.runCount })}</button>}
              {open && others.map((item) => row(item, true))}
            </div>;
          })}
        </div>
        <div className="surface-card flex-1 min-w-0" style={{ padding: "var(--space-md)" }}>
          {detailLoading && <div role="status" className="text-xs text-text-muted">{t("triage.loadingFinding")}</div>}
          {detailError && <div role="alert" className="text-xs" style={{ color: "var(--error)" }}>{t("triage.findingUnavailable", { id: selection?.findingId ?? "", error: detailError })}</div>}
          {activeFinding && <CrashDetail item={activeFinding} verdict={verdicts[activeFinding.crash.id] ?? activeFinding.verdict} onVerify={() => void verifyCrash(activeFinding)} onUsageReview={(accepted) => void reviewUsage(activeFinding, accepted)} reviewingUsage={reviewingUsage} actionBusy={actionsBusy} />}
        </div>
      </div>}
      {reportMd !== null && <Suspense fallback={null}><ReportPreview markdown={reportMd} onClose={() => setReportMd(null)} onExport={(format) => void exportReport(format)} formats={formats} /></Suspense>}
      {isKernelRun && summary && <div className="surface-card text-sm" style={{ padding: "var(--space-md)" }}>{t("triage.kernelReportedPrefix")} {summary.crashes}{t("triage.kernelExplanation")} {t("triage.kernelNoReport")}</div>}
      {activeProject && !embedded && <BinaryTriageSection project={activeProject} />}
    </div>
  );
}

function CrashDetail({ item, verdict, onVerify, onUsageReview, reviewingUsage, actionBusy }: { item: FindingReviewItem; verdict: CrashVerdict | "loading" | "none" | undefined; onVerify: () => void; onUsageReview: (accepted: boolean) => void; reviewingUsage: boolean; actionBusy: boolean }) {
  const { t, locale } = useI18n();
  const { crash } = item;
  // Fix verification is a deliberate next step, not part of reading a crash.
  const [verifyingFix, setVerifyingFix] = useState(false);
  // An issue draft is built on request; nothing is filed until the user chooses to.
  const [issue, setIssue] = useState<IssueExport | null>(null);
  const [issueError, setIssueError] = useState<string | null>(null);
  const [draftingIssue, setDraftingIssue] = useState(false);
  async function draftIssue() {
    setDraftingIssue(true);
    setIssueError(null);
    try {
      setIssue(await getTransport().invoke<IssueExport>("issue_export", { project: item.project_root, crashId: crash.id }));
    } catch (e) {
      setIssueError(String(e));
    } finally {
      setDraftingIssue(false);
    }
  }
  // Order: what broke (plain summary, kind, where), how to confirm it, then the
  // fix workflow and the full evidence record for anyone who needs it.
  return <div className="flex flex-col gap-3">
    <div className="flex items-center gap-2"><span className="text-xs px-2 py-1 rounded-sm font-medium" style={{ background: "var(--error-subtle)", color: "var(--error)" }}>{crash.kind}</span>{crash.casr && <SeverityBadge severity={crash.casr.severity} title={crash.casr.severity_short || crash.casr.severity} />}{isRedactedPath(crash.input_path) && !crash.name ? <span className="flex-1" /> : <span className="text-xs text-text-muted font-mono truncate min-w-0 flex-1" title={crash.input_path}>{fileRowName(crash.name, crash.input_path)}</span>}{!isRedactedPath(crash.input_path) && <PathActions path={crash.input_path} />}</div>
    {crash.bug_report ? <div><p className="text-sm font-medium text-accent m-0">{crash.bug_report.title}</p><p className="text-xs text-text-secondary">{crash.bug_report.summary}</p></div>
      : crash.summary && <p className="text-sm text-text-secondary">{crash.summary}</p>}
    {item.fault_statement && <p data-testid="fault-statement" className="text-sm text-text-primary m-0" style={{ overflowWrap: "anywhere" }}>{item.fault_statement[locale]}</p>}
    <FaultSources excerpts={crash.source_excerpts ?? []} />
    <div className="text-xs text-text-muted font-mono">{item.target_symbol} · {crash.run_id}</div>
    {/* One finding status: where it stands, what to do next, what it does not show yet. */}
    <div data-testid="finding-status" className="rounded-md text-xs flex flex-col gap-0.5" style={{ padding: "var(--space-sm)", background: "var(--surface-secondary)" }}>
      <span className="font-medium text-text-primary">{t(`triage.disposition.${item.disposition.disposition}`)}</span>
      {item.disposition.action_detail && <span className="text-text-secondary">{t("triage.nextStep")}: {item.disposition.action_detail}</span>}
      {item.disposition.claim_limit && <span className="text-text-muted">{item.disposition.claim_limit}</span>}
    </div>
    {item.usage_review !== "not_applicable" && <div data-testid="usage-review" className="rounded-md border border-border text-xs flex flex-col gap-2" style={{ padding: "var(--space-sm)" }}>
      <span className="text-text-secondary">{t(item.usage_review === "held" ? "triage.usageHeldDetail" : "triage.usageReleasedDetail")}</span>
      <div><Button size="sm" variant="outline" loading={reviewingUsage} disabled={actionBusy} onClick={() => onUsageReview(item.usage_review === "held")}>{t(item.usage_review === "held" ? "triage.acceptUsage" : "triage.holdUsage")}</Button></div>
    </div>}
    <HarnessRepairPanel key={`repair:${crash.id}`} item={item} disabled={actionBusy} />
    {crash.casr && <div className="border-t border-border pt-3">
      <div className="flex flex-wrap items-center gap-2 mb-2">
        <SeverityBadge severity={crash.casr.severity} title={crash.casr.severity_short || crash.casr.severity} />
        {crash.casr.severity_short && <span className="text-xs text-text-secondary font-mono">{crash.casr.severity_short}</span>}
        {crash.casr.crashline && <span className="text-xs text-text-muted font-mono">@ {crash.casr.crashline}</span>}
        {crash.casr.cluster != null && <span className="text-xs text-text-muted">{t("triage.cluster", { n: crash.casr.cluster })}</span>}
      </div>
      {crash.casr.stack.length > 0 && <code className="text-xs text-text-secondary block font-mono p-2 rounded-md whitespace-pre-wrap" style={{ background: "var(--surface-code)", overflowWrap: "anywhere" }}>
        {crash.casr.stack.slice(0, 8).join("\n")}
      </code>}
    </div>}
    {crash.stack_signature && <code className="text-xs text-text-secondary block font-mono p-2 rounded-md" style={{ background: "var(--surface-code)", overflowWrap: "anywhere" }}>{crash.stack_signature}</code>}
    <div className="border-t border-border pt-3">
      {verdict === undefined && <Button size="sm" variant="outline" onClick={onVerify} disabled={actionBusy || !item.latest_scoped_actions_allowed} title={item.latest_scoped_action_reason ?? undefined}>{t("triage.verifyCrash")}</Button>}
      {verdict === "loading" && <span className="text-xs text-text-muted">{t("triage.verifying")}</span>}
      {verdict === "none" && <span className="text-xs text-text-muted">{t("triage.noVerdict")}</span>}
      {verdict && verdict !== "loading" && verdict !== "none" && <div className="flex flex-col gap-1 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-text-secondary">{verdict.likely_target_bug ? t("triage.likelyTargetBug") : t("triage.likelyArtifact")}</span>
          <span className="text-text-muted">{t("triage.confidence", { level: verdict.confidence })}</span>
          {verdict.reproduces_deterministically && <span className="text-text-muted">· {t("triage.reproduces")}</span>}
        </div>
        {verdict.broken_precondition && <span className="text-text-secondary">{t("triage.brokenPrecondition", { text: verdict.broken_precondition })}</span>}
        {verdict.reasons.length > 0 && <ul className="text-text-secondary" style={{ paddingLeft: 16, listStyleType: "disc" }}>
          {verdict.reasons.map((reason) => <li key={reason}>{reason}</li>)}
        </ul>}
        <div><Button size="sm" variant="ghost" onClick={onVerify} disabled={actionBusy || !item.latest_scoped_actions_allowed} title={item.latest_scoped_action_reason ?? undefined}>{t("triage.verifyAgain")}</Button></div>
      </div>}
    </div>
    <div className="border-t border-border pt-3 flex flex-col gap-2">
      <div className="flex flex-wrap gap-2">
        {!verifyingFix && <Button size="sm" variant="outline" onClick={() => setVerifyingFix(true)}>{t("triage.verifyFix")}</Button>}
        {!issue && <Button size="sm" variant="outline" onClick={() => void draftIssue()} loading={draftingIssue}>{t("triage.draftIssue")}</Button>}
      </div>
      {issueError && <p role="alert" className="text-xs m-0" style={{ color: "var(--error)" }}>{t("dashboard.gitlabExportFailed", { error: issueError })}</p>}
      {issue && <IssueDraft draft={issue} project={item.project_root} />}
      {verifyingFix && <PatchToProofPanel key={`proof:${crash.id}`} findingId={crash.id} runId={crash.run_id} suggestedFix={crash.bug_report?.suggested_fix ?? null} />}
    </div>
    <BisectPanel key={`bisect:${crash.id}`} project={item.project_root} target={item.target_symbol} crashId={crash.id} />
    <details className="border-t border-border pt-3 text-xs">
      <summary className="cursor-pointer text-text-secondary">{t("triage.evidenceDetails")}</summary>
      <FindingProofCard proof={item.proof} />
    </details>
  </div>;
}
