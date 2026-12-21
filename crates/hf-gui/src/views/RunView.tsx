import "../i18n.parityRun";
import { useState, useEffect, useRef } from "react";
import { engineDisplayName } from "../lib/harnessScope";
import { OtherEngineHarness } from "../components/OtherEngineHarness";
import { formatRunStat } from "../lib/runStats";
import { useI18n } from "../i18nContext";
import { pickFile, getTransport, isTauriEnvironment } from "../lib";
import { useProject } from "../providers/project";
import { usePipeline } from "../providers/pipeline";
import { usePrefs } from "../providers/prefs";
import { rawCrashSignalCount, useRunOutput } from "../providers/runOutput";
import { useTarget } from "../providers/target";
import { Button, Input, Select, ViewHeader } from "../components/ui";
import { SandboxBanner } from "../components/SandboxBanner";
import { RunOutcomeNotice } from "../components/RunEvidenceSummary";
import { RunCompletionActions } from "../components/StageHandoff";
import { ActiveProjectBar } from "../components/ActiveProjectBar";
import { DurationInput } from "../components/ui/DurationInput";
import { CoverageCurve } from "../components/CoverageCurve";
import { formatDuration } from "../lib/duration";
import { Play, Activity, AlertTriangle, FolderOpen, Square, RotateCw, RotateCcw } from "lucide-react";
import type { HarnessReviewItem, ViewType } from "../types";
import { useFuzzingSettings } from "../hooks/useFuzzingSettings";
import { enabledEngineOptions, engineForLanguage } from "../lib/fuzzingSettings";
import { FuzzingPolicyNotice } from "../components/FuzzingPolicyNotice";
import { TargetSelectionRepairNotice } from "../components/TargetSelectionRepairNotice";
import { canonicalHarnessEngine, matchesTargetSelection } from "../lib/harnessScope";
import { projectStorageKey } from "../lib/projectState";
import { DEFAULT_RUN_OPTIONS, buildRunOptions, parseVmCount, runOptionsError, type RunOptionsState } from "../lib/parityRun";
import { RunOptionsFields } from "../components/RunOptionsFields";
import { DictionaryPanel } from "../components/DictionaryPanel";
import { CampaignPanel } from "../components/CampaignPanel";
import { CiGatePanel } from "../components/CiGatePanel";
import { PreflightPanel } from "../components/PreflightPanel";

export function RunView({
  embedded = false,
  onNavigate,
}: {
  embedded?: boolean;
  onNavigate?: (view: ViewType) => void;
}) {
  const { t } = useI18n();
  const { activeProject, setActiveProject } = useProject();
  const { markDone, markSkipped } = usePipeline();
  const { sandboxArch } = usePrefs();
  const {
    target,
    setTarget,
    engine: selectedEngine,
    setEngine,
    compiled,
    lang: targetLang,
    selectionRepair,
    storageError,
    canResetTargetSelections,
    resetTargetSelections,
    retryStorage,
  } = useTarget();
  // Run output (log/stats/summary/running) lives in a shared, always-mounted
  // context, so a run keeps streaming and is preserved when you navigate away.
  const { log, stats: liveStats, coverageSeries = [], summary, running, cancelling, lastEngine, selectedRun, requestState, requestError, healthState, healthEvents = [], loadOlderHealthEvents, runFuzzer, runSyzkaller, cancelRun } = useRunOutput();
  // Campaign health is recorded for campaigns only; a smoke run has none.
  const showsCampaignHealth = selectedRun?.kind.toLowerCase() !== "smoke";
  const { settings: fuzzingSettings, loaded: fuzzingPolicyLoaded, error: fuzzingPolicyError } = useFuzzingSettings();
  // One project for the whole app: the active project (changed through
  // ActiveProjectBar), embedded or not.
  const project = activeProject;
  const [durationOverride, setDurationOverride] = useState<string | null>(null);
  const logRef = useRef<HTMLDivElement>(null);
  const [logOpen, setLogOpen] = useState(false);
  // A language with its own engine (Go, Python, Java, JavaScript, Rust) runs
  // under that engine only, as in the Harness step; C and C++ keep every
  // enabled engine, syzkaller included. Without this the stored selection
  // (libFuzzer by default) ran a Python target against a binary never built.
  const languageEngine = targetLang ? engineForLanguage(targetLang) : null;
  const engineOptions = fuzzingSettings
    ? enabledEngineOptions(
      fuzzingSettings,
      languageEngine ? { language: targetLang } : { includeSyzkaller: true },
    )
    : [];
  const selectionBlocked = selectionRepair !== null || storageError !== null;
  const engine = selectionBlocked
    ? selectedEngine
    : engineOptions.some((option) => option.value === selectedEngine)
      ? selectedEngine
      : (engineOptions.find((option) => option.value === fuzzingSettings?.default_engine)
        ?? engineOptions[0])?.value ?? selectedEngine;
  const duration = durationOverride ?? (fuzzingSettings ? String(fuzzingSettings.default_duration_secs) : "");

  const durationSeconds = Number(duration);
  const validDuration = duration.trim() !== "" && Number.isSafeInteger(durationSeconds)
    && durationSeconds >= 1 && !!fuzzingSettings && durationSeconds <= fuzzingSettings.sandbox.max_duration_secs;

  // Suggest the project's harnessed targets so the standalone Run view isn't a
  // blank free-text field (you can only fuzz a target that has a harness).
  const [targetSuggestions, setTargetSuggestions] = useState<string[]>([]);
  useEffect(() => {
    let cancelled = false;
    // Resolve to [] when there's no project instead of setting state
    // synchronously in the effect body (which would cascade renders).
    const load = project && !selectionBlocked
      ? getTransport().invoke<HarnessReviewItem[]>("harness_review_queue", { project })
      : Promise.resolve<HarnessReviewItem[]>([]);
    load
      .then((items) => {
        if (!cancelled) setTargetSuggestions([...new Set(items.map((i) => i.target_symbol))].sort());
      })
      .catch(() => {
        if (!cancelled) setTargetSuggestions([]);
      });
    return () => {
      cancelled = true;
    };
  }, [project, selectionBlocked]);

  // syzkaller (kernel fuzzing) campaign artifacts.
  const [kernelImage, setKernelImage] = useState("");
  const [diskImage, setDiskImage] = useState("");
  const [sshKey, setSshKey] = useState("");
  const [managerCfg, setManagerCfg] = useState("");
  const [vmCount, setVmCount] = useState("2");
  const [kernelArch, setKernelArch] = useState<string | null>(null);
  const [runOptions, setRunOptions] = useState<RunOptionsState>(DEFAULT_RUN_OPTIONS);

  const isSyz = engine === "syzkaller";
  // A kernel campaign boots VMs on the desktop host; the web server has no route for it.
  const kernelNeedsDesktop = isSyz && !isTauriEnvironment();
  const maxCpus = fuzzingSettings?.sandbox.max_cpus ?? null;
  const runOptionsInvalid = !isSyz && runOptionsError(runOptions, { maxCpus }) !== null;
  const vmCountInvalid = isSyz && parseVmCount(vmCount) === null;
  const hasRunMetrics = liveStats.edges !== null || liveStats.currentExecs !== null || liveStats.meanExecs !== null || liveStats.peakExecs !== null || rawCrashSignalCount(liveStats.rawCrashSignals, summary?.crashes) !== null;

  // Target and engine are sourced directly from the shared validated context,
  // so Harness and Run cannot disagree about a persisted repair state.

  // Keep the live log pinned to the latest line as progress streams in.
  useEffect(() => {
    const el = logRef.current;
    if (el) el.scrollTop = el.scrollHeight;
  }, [log, logOpen]);

  // Whether the target's harness binary actually exists on disk. The shared
  // `compiled` flag is only a localStorage hint and can go stale (e.g. after
  // the workspace is cleared), so the badge is driven from `artifact_summary`,
  // a real on-disk check -- otherwise Run shows "(compiled)" and then dead-ends
  // with "compiled harness not found".
  const [harnessBuilt, setHarnessBuilt] = useState(compiled);
  const [harnessApproved, setHarnessApproved] = useState(compiled);
  // The target's active harness as the service reports it, whatever its engine.
  const [activeReview, setActiveReview] = useState<HarnessReviewItem | null>(null);
  useEffect(() => {
    // syzkaller has no harness binary; the badge is hidden for it anyway.
    if (selectionBlocked || isSyz) return;
    let cancelled = false;
    // Without a target there is no harness to ask the service about.
    const harnessState = target
      ? Promise.all([
        getTransport().invoke<{ harness_built: boolean | null }>("artifact_summary", { project: project ?? "", target }),
        getTransport().invoke<HarnessReviewItem | null>("harness_active_review", { project: project ?? "", target }),
      ])
      : Promise.reject(new Error("no target"));
    harnessState
      .then(([artifacts, item]) => {
        if (!cancelled) {
          setActiveReview(item);
          setHarnessBuilt(Boolean(artifacts.harness_built));
          setHarnessApproved(
            item !== null
            && matchesTargetSelection(item.target_symbol, item.target_selector, target)
            && item.status === "Promoted"
            && canonicalHarnessEngine(item.engine) === canonicalHarnessEngine(engine),
          );
        }
      })
      .catch(() => {
        if (!cancelled) {
          setActiveReview(null);
          setHarnessBuilt(false);
          setHarnessApproved(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [project, target, engine, isSyz, selectionBlocked, summary]);

  async function run() {
    if (selectionBlocked || !validDuration || runOptionsInvalid || vmCountInvalid) return;
    const policy = fuzzingSettings;
    if (!policy) return;
    if (!project) return;
    // Non-kernel engines require a target symbol.
    if (!isSyz && !target) return;
    setActiveProject(project);
    try {
      const outcome = isSyz
        ? await runSyzkaller({
            project,
            arch: kernelArch ?? sandboxArch,
            duration: durationSeconds,
            kernel_image: kernelImage || null,
            disk_image: diskImage || null,
            ssh_key: sshKey || null,
            manager_cfg: managerCfg || null,
            vm_count: parseVmCount(vmCount),
          })
        : await runFuzzer({
            project,
            target,
            engine,
            duration: durationSeconds,
            ...buildRunOptions(runOptions, engine),
          });
      // A run stopped before it found anything did not finish; leave the
      // stages as an error would. A stopped run with crashes still has
      // findings to triage.
      if (outcome.cancelled && outcome.crashes === 0) return;
      markDone("run", project);
      // If the run found no crashes, there is nothing to triage.
      if (outcome.crashes === 0) markSkipped("triage", project);
    } catch {
      // The error is already surfaced in the run output log.
      // `activeEngine` is cleared centrally in RunOutputContext's run paths.
    }
  }

  return (
    <div className="flex flex-col gap-4" style={{ animation: "fadeIn 0.2s ease" }}>
      {!embedded && (
        <>
          <ViewHeader
            title={t("title.run")}
            description={isSyz ? t("run.descSyz") : t("run.descStd")}
          />
          <ActiveProjectBar />
        </>
      )}

      {!isSyz && <SandboxBanner />}

      {!fuzzingSettings && (
        <FuzzingPolicyNotice
          state={fuzzingPolicyLoaded ? "unavailable" : "loading"}
          error={fuzzingPolicyError}
        />
      )}
      {selectionBlocked && (
        <TargetSelectionRepairNotice
          repair={selectionRepair}
          storageError={storageError}
          activeSelectionKey={projectStorageKey(activeProject)}
          engineOptions={engineOptions}
          onSelectEngine={setEngine}
          onSwitchProject={setActiveProject}
          canResetTargetSelections={canResetTargetSelections}
          onResetTargetSelections={resetTargetSelections}
          onRetryStorage={retryStorage}
        />
      )}

      <div className="grid grid-cols-2 gap-3">
        {!isSyz && (
          <div className="flex flex-col gap-1">
            <Label>
              {t("run.targetSymbol")}
              {harnessApproved && harnessBuilt ? (
                <span style={{ color: "var(--success)", marginLeft: "8px" }}>{t("run.approved")}</span>
              ) : harnessBuilt ? (
                <span style={{ color: "var(--warning)", marginLeft: "8px" }}>{t("run.approvalRequired")}</span>
              ) : (
                target && <span style={{ color: "var(--text-muted)", marginLeft: "8px" }}>{t("run.notBuilt")}</span>
              )}
            </Label>
            <Input
              mono
              type="text"
              aria-label={t("run.targetSymbol")}
              list="run-target-suggestions"
              placeholder={targetSuggestions[0] ?? "parse_value"}
              value={target}
              onChange={(e) => setTarget(e.target.value)}
            />
            <datalist id="run-target-suggestions">
              {targetSuggestions.map((s) => (
                <option key={s} value={s} />
              ))}
            </datalist>
          </div>
        )}
        <div className="flex flex-col gap-1">
          <Label>{t("run.engine")}</Label>
          <Select
            ariaLabel={t("run.engine")}
              value={selectionBlocked ? "" : engine}
            onChange={setEngine}
            options={engineOptions}
          />
        </div>
        <div className="flex flex-col gap-1">
          <Label>{t("run.duration")}</Label>
          <DurationInput
            ariaLabel={t("run.duration")}
            invalid={!validDuration && fuzzingPolicyLoaded}
            describedBy={!validDuration ? "run-duration-error" : undefined}
            seconds={duration}
            onChange={setDurationOverride}
          />
        </div>
      </div>

      {isSyz && (
        <div
          className="surface-card flex flex-col gap-3"
          style={{ padding: "var(--space-md)", animation: "slideInUp 0.2s ease" }}
        >
          <div className="flex flex-col gap-1">
            <span className="text-xs font-semibold text-text-primary">{t("run.kernelArtifacts")}</span>
            <span className="text-xs text-text-muted">
              {t("run.kernelArtifactsHint")}
            </span>
          </div>
          <FileField label={t("run.kernelImage")} placeholder="/path/to/bzImage" value={kernelImage}
            onChange={setKernelImage} onPick={() => pickFile(t("run.selectKernelImage")).then((p) => p && setKernelImage(p))} />
          <FileField label={t("run.rootfsImage")} placeholder="/path/to/rootfs.img" value={diskImage}
            onChange={setDiskImage} onPick={() => pickFile(t("run.selectRootfsImage")).then((p) => p && setDiskImage(p))} />
          <FileField label={t("run.sshKey")} placeholder="/path/to/id_rsa" value={sshKey}
            onChange={setSshKey} onPick={() => pickFile(t("run.selectSshKey")).then((p) => p && setSshKey(p))} />
          <FileField label={t("run.managerCfg")} placeholder="/path/to/manager.cfg" value={managerCfg}
            onChange={setManagerCfg} onPick={() => pickFile(t("run.selectManagerCfg")).then((p) => p && setManagerCfg(p))} />
          <div className="flex flex-col gap-1">
            <Label>{t("run.vmCount")}</Label>
            <div style={{ maxWidth: "160px" }}>
              <Input
                type="number"
                min={1}
                aria-label={t("run.vmCount")}
                value={vmCount}
                onChange={(e) => setVmCount(e.target.value)}
                aria-invalid={vmCountInvalid || undefined}
                aria-describedby={vmCountInvalid ? "run-vmcount-error" : undefined}
              />
            </div>
            {vmCountInvalid && <p id="run-vmcount-error" role="alert" className="text-xs text-error">{t("run.vmCountInvalid")}</p>}
          </div>
          <div className="flex flex-col gap-1" style={{ maxWidth: "260px" }}>
            <Label>{t("run.kernelArch")}</Label>
            <Select
              ariaLabel={t("run.kernelArch")}
              value={kernelArch ?? sandboxArch}
              onChange={setKernelArch}
              options={[
                { value: "linux/arm64", label: "arm64 (linux/arm64)" },
                { value: "linux/amd64", label: "amd64 (linux/amd64)" },
              ]}
            />
            <span className="text-xs text-text-muted">{t("run.kernelArchHelp")}</span>
          </div>
        </div>
      )}

      {!isSyz && (
        <div className="surface-card" style={{ padding: "var(--space-md)" }}>
          <RunOptionsFields
            value={runOptions}
            onChange={setRunOptions}
            engine={engine}
            maxCpus={maxCpus}
            disabled={running}
          />
        </div>
      )}

      {!validDuration && fuzzingSettings && <p id="run-duration-error" role="alert" className="text-sm text-error">{t("run.invalidDuration", { max: formatDuration(fuzzingSettings.sandbox.max_duration_secs) })}</p>}
      {fuzzingSettings && project && <section className="surface-card p-3 text-sm" aria-label={t("run.approvalTitle")}>
        <p className="font-semibold">{t("run.approvalTitle")}</p>
        <p className="break-all">{[project, isSyz ? t("run.kernelArtifacts") : target].filter(Boolean).join(" · ")} · <span className="whitespace-nowrap">{engineDisplayName(engine)}</span></p>
        <p>{validDuration ? formatDuration(durationSeconds) : t("run.invalidBudget")} · {fuzzingSettings.sandbox.max_mem_mb} MiB · {fuzzingSettings.sandbox.max_cpus} CPU</p>
        <p>{t(isSyz ? "run.approvalKernel" : "run.approvalDetail")}</p>
      </section>}
      {kernelNeedsDesktop && <p role="note" className="text-xs m-0" style={{ color: "var(--warning)" }}>{t("run.kernelDesktopOnly")}</p>}
      <div className="flex items-center gap-2">
        <Button
          variant="primary"
          className="self-start"
          onClick={run}
          disabled={kernelNeedsDesktop || selectionBlocked || !validDuration || runOptionsInvalid || vmCountInvalid || !fuzzingSettings || running || !project || (!isSyz && (!target || !harnessBuilt || !harnessApproved))}
          loading={running}
        >
          {!running && <Play size={14} />}
          {running ? t("run.running") : isSyz ? t("run.launchCampaign") : t("run.runFuzzer")}
        </Button>

        {/* Stop is offered for any in-flight run. Web mode cancels the exact
            service-owned run id; desktop mode signals its active local run. */}
        {running && (
          <Button
            variant="danger"
            className="self-start"
            onClick={() => void cancelRun()}
            loading={cancelling}
            title={t("run.cancelTitle")}
          >
            {!cancelling && <Square size={14} />}
            {cancelling ? t("run.stopping") : t("common.stop")}
          </Button>
        )}
      </div>

      {/* No target for this project yet (e.g. opened Run straight from Projects):
          the run button is disabled, so point the user at where to get one. */}
      {!isSyz && !target && project && !running && (
        <div className="surface-card text-sm" style={{ padding: "var(--space-md)", borderLeft: "3px solid var(--warning)" }}>
          {t("run.noTargetSelected")}
          {onNavigate ? (
            <>
              {" "}
              <button
                onClick={() => onNavigate("harness")}
                className="underline"
                style={{ background: "none", border: "none", color: "var(--accent)", cursor: "pointer", padding: 0 }}
              >
                {t("run.discoverFirst")}
              </button>
              .
            </>
          ) : (
            <>{" "}{t("run.discoverFirstHint")}</>
          )}
        </div>
      )}

      {!isSyz && target && project && !running && (
        <OtherEngineHarness item={activeReview} target={target} engine={engine} onSwitch={setEngine} />
      )}

      {!isSyz && target && project && !running && (!harnessBuilt || !harnessApproved) && (
        <div className="surface-card text-sm" style={{ padding: "var(--space-md)", borderLeft: "3px solid var(--warning)" }}>
          {!harnessBuilt
            ? t("run.harnessMissing")
            : t("run.harnessNotApproved")}
          {onNavigate ? (
            <>
              {" "}
              <button
                onClick={() => onNavigate("harness")}
                className="underline"
                style={{ background: "none", border: "none", color: "var(--accent)", cursor: "pointer", padding: 0 }}
              >
                {t("run.openHarnessQual")}
              </button>
              .
            </>
          ) : (
            <>{" "}{t("run.openHarnessHint")}</>
          )}
        </div>
      )}

      {requestState === "pending" && <p role="status" className="text-sm text-text-muted">{t("run.requestPending")}</p>}
      {requestError && <p role="alert" data-run-request-error className="text-sm" style={{ color: "var(--error)" }}>{requestError}</p>}
      {selectedRun && <p className="text-xs text-text-muted">{selectedRun.target ?? selectedRun.run_id} · {selectedRun.engine} · {selectedRun.kind} · {selectedRun.status}</p>}

      {/* Service snapshots describe the selected run independently of launch controls. */}
      {(selectedRun || hasRunMetrics) && lastEngine !== "syzkaller" && (
        <div
          className="grid gap-3"
          style={{ animation: "slideInUp 0.2s ease", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}
        >
          <StatCard icon={<Activity size={16} />} label={t("run.edgesCovered")} value={liveStats.edges ?? summary?.edges ?? null} color="var(--success)" />
          <StatCard icon={<AlertTriangle size={16} />} label={t("run.rawCrashSignals")} value={rawCrashSignalCount(liveStats.rawCrashSignals, summary?.crashes)} color="var(--error)" />
          <StatCard icon={<Play size={16} />} label={t("run.currentExecs")} value={liveStats.currentExecs} color="var(--accent)" />
          <StatCard icon={<Play size={16} />} label={t("run.meanExecs")} value={liveStats.meanExecs} color="var(--accent)" />
          <StatCard icon={<Play size={16} />} label={t("run.execsPeak")} value={liveStats.peakExecs ?? (running ? null : summary?.execs ?? null)} color="var(--accent)" />
        </div>
      )}

      {/* Coverage over time from service telemetry, live while the run streams. */}
      {coverageSeries.length >= 2 && <section className="surface-card" style={{ padding: "var(--space-md)", animation: "slideInUp 0.2s ease" }}>
        <CoverageCurve samples={coverageSeries} />
      </section>}

      {summary && (
        <div
          className="grid gap-3"
          style={{ animation: "slideInUp 0.2s ease", gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}
        >
          {lastEngine === "syzkaller" && <StatCard icon={<Activity size={16} />} label={t("run.coverage")} value={summary.edges} color="var(--success)" />}
          <StatCard icon={<AlertTriangle size={16} />} label={t("run.retainedCrashes")} value={summary.crashes} color="var(--error)" />
          <StatCard icon={<Play size={16} />} label={t("run.totalExecutions")} value={summary.executions} color="var(--accent)" />
          {lastEngine === "syzkaller" && <StatCard icon={<Play size={16} />} label={t("run.execsPeak")} value={summary.execs} color="var(--accent)" />}
        </div>
      )}

      {summary && !running && <section className="surface-card p-3 flex flex-col gap-2">
        <RunOutcomeNotice crashes={summary.crashes} stoppedAtFirstCrash={summary.stoppedAtFirstCrash} />
        {onNavigate && <RunCompletionActions crashes={summary.crashes} onNavigate={onNavigate} />}
      </section>}

      {summary && !running && summary.stagnation && (
        <div
          className="surface-card flex items-center gap-3"
          style={{
            padding: "var(--space-md)",
            borderLeft: "3px solid var(--warning, var(--accent))",
            animation: "slideInUp 0.2s ease",
          }}
        >
          <AlertTriangle size={18} style={{ color: "var(--warning, var(--accent))", flexShrink: 0 }} />
          <div className="flex-1">
            <div className="text-sm" style={{ fontWeight: 600 }}>
              {t("run.coverageStalled")}
            </div>
            <div className="text-xs text-text-secondary" style={{ lineHeight: 1.5 }}>
              {t(stagnationHint(summary.stagnation))}
            </div>
          </div>
          {summary.stagnation === "new_harness" && onNavigate && (
            <Button variant="outline" size="sm" onClick={() => onNavigate("harness")}>
              <RotateCw size={14} /> {t("run.regenerateHarness")}
            </Button>
          )}
        </div>
      )}

      {summary && !running && summary.autoRevert && (
        <div
          className="surface-card flex items-center gap-3"
          style={{
            padding: "var(--space-md)",
            borderLeft: `3px solid ${summary.autoRevert.reverted ? "var(--accent)" : "var(--warning, var(--accent))"}`,
            animation: "slideInUp 0.2s ease",
          }}
        >
          {summary.autoRevert.reverted ? (
            <RotateCcw size={18} style={{ color: "var(--accent)", flexShrink: 0 }} />
          ) : (
            <AlertTriangle size={18} style={{ color: "var(--warning, var(--accent))", flexShrink: 0 }} />
          )}
          <div className="flex-1">
            <div className="text-sm" style={{ fontWeight: 600 }}>
              {summary.autoRevert.reverted ? t("run.autoReverted") : t("run.coverageRegression")}
            </div>
            <div className="text-xs text-text-secondary" style={{ lineHeight: 1.5 }}>
              {t("run.autoRevertDrop", {
                pct: summary.autoRevert.drop_pct.toFixed(1),
                regressed: summary.autoRevert.regressed_edges,
                previous: summary.autoRevert.previous_edges,
              })}
              {" "}
              {summary.autoRevert.reverted ? (
                <>
                  {t("run.autoRevertRestoredPre")}
                  <code>{summary.autoRevert.to_rev.slice(0, 8)}</code>
                  {t("run.autoRevertRestoredPost")}
                </>
              ) : (
                <>
                  {t("run.autoRevertNotifyPre")}
                  <code>{summary.autoRevert.to_rev.slice(0, 8)}</code>
                  {t("run.autoRevertNotifyMid")}
                  <strong>{t("run.notEmphasis")}</strong>
                  {t("run.autoRevertNotifyPost")}
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {showsCampaignHealth && (healthEvents.length > 0 || healthState?.loading || healthState?.error || healthState?.hasOlder) && (
        <section className="flex flex-col gap-2" aria-label={t("run.healthHistory")}>
          <span className="text-sm font-semibold">{t("run.healthHistory")}</span>
          {healthState?.loading && <p role="status" className="text-xs">{t("run.healthLoading")}</p>}
          {healthState?.error && <p role="alert" className="text-xs">{t("run.healthUnavailable")}: {t(healthState.error)}</p>}
          {healthEvents.map((event) => <div key={event.id} className="text-xs" style={{ color: event.severity === "error" ? "var(--error)" : "var(--warning)" }}>{event.condition}: {event.detail}</div>)}
          {loadOlderHealthEvents && healthState?.hasOlder && <Button disabled={healthState.loading} variant="ghost" size="sm" onClick={() => void loadOlderHealthEvents()}>{t("run.loadOlderHealth")}</Button>}
        </section>
      )}

      {project && fuzzingSettings && (
        <div className="flex flex-col gap-3">
          <PreflightPanel engine={engine} durationSecs={validDuration ? durationSeconds : null} />
          {!isSyz && <DictionaryPanel project={project} target={target} />}
          {!isSyz && (
            <CampaignPanel
              project={project}
              target={target}
              engine={engine}
              lang={targetLang}
              defaultDurationSecs={fuzzingSettings.default_duration_secs}
              maxDurationSecs={fuzzingSettings.sandbox.max_duration_secs}
              disabled={selectionBlocked || running}
            />
          )}
          {!isSyz && (
            <CiGatePanel
              project={project}
              target={target}
              engine={engine}
              maxDurationSecs={fuzzingSettings.sandbox.max_duration_secs}
              disabled={selectionBlocked || running}
            />
          )}
        </div>
      )}

      {log.length > 0 && (
        <details onToggle={(event) => setLogOpen(event.currentTarget.open)}>
          <summary className="text-sm cursor-pointer">{t("run.engineOutput")}</summary>
          {logOpen && <div
          ref={logRef}
          className="max-h-64 overflow-auto"
          style={{ padding: "var(--space-md)", fontFamily: "var(--font-mono)" }}
        >
          {log.map((line, i) => (
            <div key={i} className="text-xs text-text-secondary" style={{ lineHeight: 1.6 }}>
              {line}
            </div>
          ))}
          </div>}
        </details>
      )}
    </div>
  );
}


/** Translation key for the user-facing guidance on a backend
 *  coverage-stagnation proposal. */
function stagnationHint(proposal: string): string {
  switch (proposal) {
    case "new_harness":
      return "run.stallNewHarness";
    case "custom_mutator":
      return "run.stallCustomMutator";
    case "stop":
      return "run.stallStop";
    default:
      return "run.stallDefault";
  }
}

function Label({ children }: { children: React.ReactNode }) {
  return (
    <label className="text-xs text-text-muted uppercase" style={{ letterSpacing: "0.05em", fontWeight: 600 }}>
      {children}
    </label>
  );
}

function FileField({
  label,
  placeholder,
  value,
  onChange,
  onPick,
}: {
  label: string;
  placeholder: string;
  value: string;
  onChange: (v: string) => void;
  onPick: () => void;
}) {
  const { t } = useI18n();
  return (
    <div className="flex flex-col gap-1">
      <Label>{label}</Label>
      <div className="flex gap-1">
        <Input
          mono
          type="text"
          placeholder={placeholder}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          className="flex-1"
        />
        <Button
          variant="outline"
          size="sm"
          onClick={onPick}
          title={t("run.browseFile")}
        >
          <FolderOpen size={14} />
        </Button>
      </div>
    </div>
  );
}

function StatCard({ icon, label, value, color }: { icon: React.ReactNode; label: string; value: number | null; color: string }) {
  const { t } = useI18n();
  return (
    <div className="flex items-center gap-3" style={{ padding: "var(--space-sm)", borderLeft: "1px solid var(--border)" }}>
      <div style={{ color }}>{icon}</div>
      <div className="flex flex-col">
        <span className="text-xs text-text-muted uppercase" style={{ letterSpacing: "0.05em", fontWeight: 600 }}>
          {label}
        </span>
        <span className="text-lg font-semibold" style={{ color }}>
        {value === null ? t("run.unknown") : formatRunStat(value)}
        </span>
      </div>
    </div>
  );
}
