import { useState, useEffect, useRef, useCallback, lazy, Suspense } from "react";
import { onHarnessReplaced } from "../lib/events";
import { useI18n } from "../i18nContext";
import { getTransport } from "../lib";
import { useProject } from "../providers/project";
import { usePipeline } from "../providers/pipeline";
import { useDiscoveryInventory } from "../providers/discovery";
import { useTarget } from "../providers/target";
import type { TargetInventory, HarnessReviewItem, ViewType } from "../types";
import { Button, Select, ViewHeader, EmptyState } from "../components/ui";
import { ActiveProjectBar } from "../components/ActiveProjectBar";
import { SandboxBanner } from "../components/SandboxBanner";
const BuildDoctorPanel = lazy(() => import("../components/BuildDoctorPanel").then((module) => ({ default: module.BuildDoctorPanel })));
import { HarnessBehaviorEvidence, type HarnessBehaviorReport } from "../components/HarnessBehaviorEvidence";
import { RetainedHarnessBehavior } from "../components/RetainedHarnessBehavior";
import { ManagedMutatorPanel } from "../components/ManagedMutatorPanel";
import { HarnessApprovalEvidence } from "../components/HarnessApprovalEvidence";
import { ErrorDetails } from "../components/ErrorDetails";
import { invokeFailure, type InvokeFailure } from "../lib/invokeError";
import { HarnessTournamentPanel } from "../components/HarnessTournamentPanel";
import { OracleStudioPanel } from "../components/OracleStudioPanel";
import {
  Crosshair, Loader2, FileCode, Terminal, Database,
  CheckCircle2, XCircle, Sparkles, Archive, GitCompare, AlertTriangle,
} from "lucide-react";
import { HarnessReadyCard } from "../components/StageHandoff";
import { lineDiff } from "../lib/diff";
import { harnessTargetOptions } from "../lib/targetScore";
import { OtherEngineHarness } from "../components/OtherEngineHarness";
import { useFuzzingSettings } from "../hooks/useFuzzingSettings";
import { enabledEngineOptions, fuzzingActionsEnabled } from "../lib/fuzzingSettings";
import { FuzzingPolicyNotice } from "../components/FuzzingPolicyNotice";
import { TargetSelectionRepairNotice } from "../components/TargetSelectionRepairNotice";
import { projectStorageKey } from "../lib/projectState";
import { WorkOrderPanel } from "../components/WorkOrderPanel";
import { HarnessOptionsPanel } from "../components/HarnessOptionsPanel";
import { HarnessRevisionActions } from "../components/HarnessRevisionActions";
import { buildOptionsFor, DEFAULT_HARNESS_OPTIONS, needsSmokeOptions, type HarnessOptions } from "../lib/parityHarness";
import { harnessReviewMatchesScope, candidateTargetSelector, matchesTargetSelection, engineDisplayName, harnessStatusLabelKey } from "../lib/harnessScope";

/** Which generator wrote a draft. Under `auto` a provider outage substitutes
 *  the template, and the two harnesses are materially different. */
type DraftGenerator = "llm" | "heuristic" | "shipped";

/** Which generator the backend may use. Mirrors `hf_service::AiPolicy`. */
type AiPolicy = "auto" | "require" | "off";

interface HarnessResult {
  source: string;
  target: string;
  engine: string;
  build_cmd: { compiler: string; args: string[] };
  status: string;
  generator?: DraftGenerator;
}

interface CompileResult {
  status: string;
  message: string;
}

/** Deterministic self-verification verdict attached to a smoke result. */
interface HarnessVerdict {
  level: "pass" | "suspect" | "fail";
  reasons: string[];
}

interface SmokeResult {
  status: string;
  duration_secs: number;
  execs_per_sec: number;
  crashes: number;
  passed: boolean;
  /** Present when the service ran its verification pass; absent on local errors. */
  verdict?: HarnessVerdict;
  behavior?: HarnessBehaviorReport;
  error?: string;
}

interface PromotionResult {
  status: string;
  harness_id: string;
  message: string;
}

interface ExternalPromotionSelection {
  harnessId: string;
  project: string;
  target: string;
  language: string;
  engine: string;
}

interface SeedResult {
  seeds: { name: string; size: number; sha256: string }[];
}

type StepStatus = "idle" | "loading" | "done" | "error";

export function HarnessView({
  embedded = false,
  stepPrefix,
  onNavigate,
  onApproved,
}: {
  embedded?: boolean;
  onNavigate?: (view: ViewType) => void;
  /** Called after a person approves the selected harness (one-click fuzzing listens). */
  onApproved?: (scope: { project: string; target: string; engine: string }) => void;
  // When embedded in the Fuzzing Workflow, the outer stage owns the top-level
  // numbering (harness is step 2), so these internal steps render as sub-steps
  // ("2.1"..."2.5") instead of a competing 1-5 that collides with the outer 3/4.
  stepPrefix?: string;
}) {
  const { t } = useI18n();
  const { activeProject, recentProjects, setActiveProject, addRecent } = useProject();
  const { markDone } = usePipeline();
  const {
    target: selectedTarget,
    setTarget: setSelectedTarget,
    engine: selectedEngine,
    setEngine,
    lang,
    setLang,
    setCompiled,
    selectionRepair,
    storageError,
    canResetTargetSelections,
    resetTargetSelections,
    retryStorage,
  } = useTarget();
  const { settings: fuzzingSettings, loaded: fuzzingPolicyLoaded, error: fuzzingPolicyError } = useFuzzingSettings();
  const fuzzingEnabled = fuzzingActionsEnabled(fuzzingSettings);
  const engineOptions = fuzzingSettings
    ? enabledEngineOptions(fuzzingSettings, { language: lang })
    : [];
  const selectionBlocked = selectionRepair !== null || storageError !== null;
  const engine = selectionBlocked
    ? selectedEngine
    : engineOptions.some((option) => option.value === selectedEngine)
      ? selectedEngine
      : (engineOptions.find((option) => option.value === fuzzingSettings?.default_engine)
        ?? engineOptions[0])?.value ?? selectedEngine;
  // One project for the whole app: the active project (changed through
  // ActiveProjectBar), embedded or not.
  const project = activeProject;
  const [buildAdmission, setBuildAdmission] = useState<{ project: string; blocked: boolean } | null>(null);
  const onBuildAdmission = useCallback((owner: string, blocked: boolean) => setBuildAdmission({ project: owner, blocked }), []);
  const buildBlocked = buildAdmission?.project === project ? buildAdmission.blocked : Boolean(project);
  const [inventory, setInventory] = useState<TargetInventory | null>(null);
  const [harness, setHarness] = useState<HarnessResult | null>(null);
  const [aiPolicy, setAiPolicy] = useState<AiPolicy>("auto");
  const [harnessOptions, setHarnessOptions] = useState<HarnessOptions>(DEFAULT_HARNESS_OPTIONS);
  const [prevSource, setPrevSource] = useState<string | null>(null);
  const [showDiff, setShowDiff] = useState(false);
  const [compileResult, setCompileResult] = useState<CompileResult | null>(null);
  const [smokeResult, setSmokeResult] = useState<SmokeResult | null>(null);
  const [promotionResult, setPromotionResult] = useState<PromotionResult | null>(null);
  const [seeds, setSeeds] = useState<SeedResult["seeds"] | null>(null);
  // A harness already persisted for the selected target (e.g. built in the
  // Fuzzing Workflow). Hydrated from the store so this view reflects work done
  // elsewhere, not just what was generated in this component instance.
  const [existing, setExisting] = useState<HarnessReviewItem | null>(null);
  // The target's active harness as the service reports it, whatever its engine.
  const [activeReview, setActiveReview] = useState<HarnessReviewItem | null>(null);
  const [reviewRefresh, setReviewRefresh] = useState(0);
  const [externalPromotion, setExternalPromotion] = useState<ExternalPromotionSelection | null>(null);
  const [discoverError, setDiscoverError] = useState<string | null>(null);

  const [harnessStatus, setHarnessStatus] = useState<StepStatus>("idle");
  const [compileStatus, setCompileStatus] = useState<StepStatus>("idle");
  const [smokeStatus, setSmokeStatus] = useState<StepStatus>("idle");
  const [promotionStatus, setPromotionStatus] = useState<StepStatus>("idle");
  const [seedStatus, setSeedStatus] = useState<StepStatus>("idle");
  // Error text for the two steps that don't carry a result object, so a failure
  // shows *why* instead of just a red circle.
  const [harnessError, setHarnessError] = useState<string | null>(null);
  const [seedError, setSeedError] = useState<string | null>(null);
  // A rejected action is shown as its plain reason; its full text, with the
  // classification words and the command-line remediation, is kept per step
  // and offered below the reason.
  const [failures, setFailures] = useState<Partial<Record<FailureStep, InvokeFailure>>>({});
  const recordFailure = (step: FailureStep, error: unknown): string => {
    const failure = invokeFailure(error);
    setFailures((current) => ({ ...current, [step]: failure }));
    return failure.message;
  };
  // The full text belongs to the reason on screen: a result that came later,
  // or from a completed action, has none.
  const failureDetail = (step: FailureStep, shown: string | null | undefined): string | null => {
    const failure = failures[step];
    return failure && failure.message === shown ? failure.detail : null;
  };
  const scopeKey = JSON.stringify([activeProject, project, selectedTarget, engine, lang, selectionBlocked]);
  const [requestScope, setRequestScope] = useState({ key: scopeKey, project, lang });
  const currentScope = useRef(requestScope);
  // Refs are synced in effects, never during render; reads happen only in
  // async callbacks after commit, so effect timing preserves the semantics.
  useEffect(() => {
    currentScope.current = requestScope;
  }, [requestScope]);
  const mounted = useRef(true);
  const draftGeneration = useRef(0);
  const canUseExisting = harness === null && harnessStatus === "idle";
  const existingStatusKey = existing ? harnessStatusLabelKey(existing.status, existing.smoke_passed) : null;
  const qualificationBusy = compileStatus === "loading" || smokeStatus === "loading" || promotionStatus === "loading";

  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  // Clear local evidence before rendering controls for a different selection.
  // A new object also invalidates requests when the user switches away and back.
  if (requestScope.key !== scopeKey) {
    setRequestScope({ key: scopeKey, project, lang });
    if (requestScope.project !== project || requestScope.lang !== lang) {
      setInventory(null);
      setDiscoverError(null);
    }
    setHarness(null);
    setExisting(null);
    setPrevSource(null);
    setShowDiff(false);
    setCompileResult(null);
    setSmokeResult(null);
    setPromotionResult(null);
    setSeeds(null);
    setHarnessStatus("idle");
    setCompileStatus("idle");
    setSmokeStatus("idle");
    setPromotionStatus("idle");
    setSeedStatus("idle");
    setHarnessError(null);
    setSeedError(null);
  }

  // A new revision of this target's harness was retained by another path (a
  // mutator import, the one-click flow). Drop the local draft and its step
  // results so the panel shows, and the person reviews, the retained revision.
  const showRetainedRevision = useCallback(() => {
    draftGeneration.current += 1;
    setHarness(null);
    setPrevSource(null);
    setShowDiff(false);
    setHarnessStatus("idle");
    setHarnessError(null);
    setCompileResult(null);
    setCompileStatus("done");
    setSmokeResult(null);
    setSmokeStatus("idle");
    setPromotionResult(null);
    setPromotionStatus("idle");
    setCompiled(false);
    setReviewRefresh((value) => value + 1);
  }, [setCompiled]);

  useEffect(() => onHarnessReplaced((scope) => {
    if (scope.project === project && scope.target === selectedTarget && scope.engine === engine) {
      showRetainedRevision();
    }
  }), [project, selectedTarget, engine, showRetainedRevision]);

  function buildArgumentFor() {
    const build = buildOptionsFor(harnessOptions, engine);
    return build ? { build } : {};
  }

  function isCurrentScope() {
    return mounted.current && currentScope.current === requestScope;
  }

  function isCurrentDraft(generation: number) {
    return isCurrentScope() && draftGeneration.current === generation;
  }

  const { snapshot: discovery, save: saveDiscovery } = useDiscoveryInventory(project, lang);
  const selectedTargetRef = useRef(selectedTarget);
  useEffect(() => {
    selectedTargetRef.current = selectedTarget;
  }, [selectedTarget]);
  // Retain admission across hydration retries; late replies cannot restore a removed project.
  const registrationRef = useRef<{ project: string; wasInRecents: boolean }>({
    project,
    wasInRecents: recentProjects.includes(project),
  });
  useEffect(() => {
    if (registrationRef.current.project !== project) {
      registrationRef.current = { project, wasInRecents: recentProjects.includes(project) };
    } else if (recentProjects.includes(project)) {
      registrationRef.current.wasInRecents = true;
    }
  }, [project, recentProjects]);

  // Auto-run discover when project is set.
  useEffect(() => {
    if (!project || selectionBlocked) return;
    let cancelled = false;
    (discovery ? Promise.resolve(discovery.inventory) : getTransport().invoke<TargetInventory>("discover", { project, lang }))
      .then((inv) => {
        if (cancelled) return;
        setDiscoverError(null);
        setInventory(inv);
        if (!discovery) saveDiscovery({ inventory: inv, semgrep: null });
        const selectedMatches = inv.candidates.filter(candidate =>
          matchesTargetSelection(candidate.symbol, candidateTargetSelector(candidate), selectedTargetRef.current),
        );
        if (inv.candidates.length > 0 && selectedMatches.length !== 1) {
          const best = [...inv.candidates].sort((a, b) => b.fit_score - a.fit_score)[0];
          const duplicate = inv.candidates.filter(candidate => candidate.symbol === best.symbol).length > 1;
          setSelectedTarget(duplicate ? candidateTargetSelector(best) : best.symbol);
        }
      })
      .catch((e) => {
        // Don't leave the view silently blank -- tell the user discovery failed.
        if (!cancelled) setDiscoverError(recordFailure("discover", e));
      });
    return () => { cancelled = true; };
  }, [project, lang, selectionBlocked, setSelectedTarget, discovery, saveDiscovery]);

  // Hydrate any harness already persisted for the selected target so a harness
  // built elsewhere (e.g. in the Fuzzing Workflow) is visible here too. The
  // review item carries only a source preview, so we surface it as an "existing
  // harness" banner rather than loading it as editable source.
  useEffect(() => {
    let cancelled = false;
    const generation = draftGeneration.current;
    const registration = registrationRef.current;
    (async () => {
      if (selectionBlocked || !project || !selectedTarget || qualificationBusy || harnessStatus === "loading"
        || (harness !== null && compileStatus !== "done" && !externalPromotion)) {
        if (!cancelled) {
          setExisting(null);
          setActiveReview(null);
        }
        return;
      }
      try {
        const item = await getTransport().invoke<HarnessReviewItem | null>("harness_active_review", {
          project,
          target: selectedTarget,
        });
        if (cancelled || generation !== draftGeneration.current) return;
        setActiveReview(item);
        // No harness in the workspace yet: the ordinary state before a first compile.
        if (!item) {
          setExisting(null);
          return;
        }
        const promotedId = externalPromotion
          && externalPromotion.project === project
          && externalPromotion.target === selectedTarget
          && externalPromotion.language === lang
          && externalPromotion.engine === engine
          ? externalPromotion.harnessId
          : null;
        const match = harnessReviewMatchesScope(item, selectedTarget, lang, engine)
          && (!promotedId || item.harness_id === promotedId) ? item : null;
        setExisting(match);
        if (canUseExisting) {
          const promoted = match?.status === "Promoted";
          setCompiled(promoted);
          if (promoted) setPromotionStatus("done");
          if (match?.smoke_passed) setSmokeStatus("done");
          // Reflect an already-qualified harness (built in a prior session) in
          // the pipeline so the Progress panel / Workflow don't show it as unfinished.
          if (match && !registration.wasInRecents) {
            registration.wasInRecents = true;
            addRecent(project);
          }
          if (match?.smoke_passed) {
            markDone("harness", project);
            markDone("compile", project);
            markDone("smoke", project);
          }
          if (promoted) markDone("approve", project);
        }
      } catch {
        if (!cancelled && generation === draftGeneration.current) {
          setExisting(null);
          setActiveReview(null);
        }
      }
    })();
    return () => { cancelled = true; };
  }, [project, selectedTarget, lang, engine, harness, canUseExisting, selectionBlocked, setCompiled, markDone, addRecent, reviewRefresh, externalPromotion, qualificationBusy, harnessStatus, compileStatus]);

  async function generateHarness(target: string): Promise<{ draft: HarnessResult; generation: number } | null> {
    if (!isCurrentScope() || !fuzzingSettings || selectionBlocked || buildBlocked) return null;
    const generation = ++draftGeneration.current;
    addRecent(project);
    const prior = harness?.source ?? null;
    setExternalPromotion(null);
    setHarnessStatus("loading");
    setHarnessError(null);
    setCompileStatus("idle");
    setSmokeStatus("idle");
    setPromotionStatus("idle");
    setSeedStatus("idle");
    setHarness(null);
    setCompileResult(null);
    setSmokeResult(null);
    setPromotionResult(null);
    setSeeds(null);
    setCompiled(false);
    setShowDiff(false);
    const buildArgument = buildArgumentFor();
    try {
      const result = await getTransport().invoke<HarnessResult>("harness_draft", {
        project, target, engine, lang, ai: aiPolicy,
        ...buildArgument,
      });
      if (!isCurrentDraft(generation)) return null;
      setHarness(result);
      // Keep the prior revision so the user can see what regeneration changed.
      setPrevSource(prior && prior !== result.source ? prior : null);
      setHarnessStatus("done");
      markDone("harness", project);
      return { draft: result, generation };
    } catch (e) {
      if (!isCurrentDraft(generation)) return null;
      setHarnessError(recordFailure("harness", e));
      setHarnessStatus("error");
      return null;
    }
  }

  // Accepts the source explicitly so "Generate All" can compile the harness it
  // just produced without waiting for the `harness` state to settle (the old
  // setTimeout read a stale null and silently skipped compilation).
  async function compileHarness(source?: string): Promise<boolean> {
    if (!isCurrentScope() || !fuzzingSettings || selectionBlocked || qualificationBusy) return false;
    const src = source ?? harness?.source;
    if (!src) return false;
    const generation = draftGeneration.current;
    addRecent(project);
    setCompileStatus("loading");
    setCompileResult(null);
    setSmokeStatus("idle");
    setSmokeResult(null);
    setPromotionStatus("idle");
    setPromotionResult(null);
    setCompiled(false);
    try {
      const result = await getTransport().invoke<CompileResult>("harness_compile", {
        source: src, project, engine, target: selectedTarget, lang,
        ...buildArgumentFor(),
      });
      if (!isCurrentDraft(generation)) return false;
      setCompileResult(result);
      const compiled = result.status === "Compiled";
      setCompileStatus(compiled ? "done" : "error");
      if (compiled) {
        markDone("compile", project);
        setCompiled(false);
      }
      return compiled;
    } catch (e) {
      if (!isCurrentDraft(generation)) return false;
      setCompileResult({ status: "Failed", message: recordFailure("compile", e) });
      setCompileStatus("error");
      return false;
    }
  }

  async function smokeHarness(): Promise<boolean> {
    if (!isCurrentScope() || !fuzzingSettings || selectionBlocked || qualificationBusy) return false;
    const generation = draftGeneration.current;
    addRecent(project);
    setSmokeStatus("loading");
    setSmokeResult(null);
    setPromotionStatus("idle");
    setPromotionResult(null);
    setCompiled(false);
    try {
      const result = needsSmokeOptions(harnessOptions)
        ? await getTransport().invoke<SmokeResult>("harness_smoke_with_options", {
          project, target: selectedTarget, engine, lang,
          repairs: harnessOptions.repairs, skipModelReview: harnessOptions.skipModelReview, ai: aiPolicy,
        })
        : await getTransport().invoke<SmokeResult>("harness_smoke", {
          project, target: selectedTarget, engine, lang,
        });
      if (!isCurrentDraft(generation)) return false;
      setSmokeResult(result);
      // The smoke step is complete once it has run, whether it passed or
      // surfaced crashes (the latter is handled at the approval step).
      markDone("smoke", project);
      setSmokeStatus(result.status === "SmokePassed" ? "done" : "error");
      return result.passed;
    } catch (error) {
      if (!isCurrentDraft(generation)) return false;
      const message = recordFailure("smoke", error);
      // The smoke step owns its error; fabricating a compile failure here
      // blamed build problems on a compile step that never ran.
      setSmokeResult({ status: "Failed", duration_secs: 0, execs_per_sec: 0, crashes: 0, passed: false, error: message });
      setSmokeStatus("error");
      return false;
    }
  }

  async function promoteHarness(): Promise<boolean> {
    if (!isCurrentScope() || !fuzzingSettings || selectionBlocked || qualificationBusy || !existing) return false;
    const generation = draftGeneration.current;
    addRecent(project);
    setPromotionStatus("loading");
    try {
      const result = await getTransport().invoke<PromotionResult>("harness_promote", {
        project, target: selectedTarget, engine,
      });
      if (!isCurrentDraft(generation)) return false;
      setPromotionResult(result);
      const promoted = result.status === "Promoted";
      if (promoted) {
        markDone("approve", project);
        onApproved?.({ project, target: selectedTarget, engine });
      }
      setPromotionStatus(promoted ? "done" : "error");
      setCompiled(promoted);
      return promoted;
    } catch (error) {
      if (!isCurrentDraft(generation)) return false;
      setPromotionResult({ status: "Failed", harness_id: "", message: recordFailure("promote", error) });
      setPromotionStatus("error");
      setCompiled(false);
      return false;
    }
  }

  async function promoteWithFindings(): Promise<boolean> {
    if (!isCurrentScope() || !fuzzingSettings || selectionBlocked || qualificationBusy || !existing) return false;
    const generation = draftGeneration.current;
    addRecent(project);
    setPromotionStatus("loading");
    try {
      const result = await getTransport().invoke<PromotionResult>("harness_promote_with_findings", {
        project, target: selectedTarget, engine,
      });
      if (!isCurrentDraft(generation)) return false;
      setPromotionResult(result);
      const promoted = result.status === "Promoted";
      if (promoted) {
        markDone("approve", project);
        onApproved?.({ project, target: selectedTarget, engine });
      }
      setPromotionStatus(promoted ? "done" : "error");
      setCompiled(promoted);
      return promoted;
    } catch (error) {
      if (!isCurrentDraft(generation)) return false;
      setPromotionResult({ status: "Failed", harness_id: "", message: recordFailure("promote", error) });
      setPromotionStatus("error");
      return false;
    }
  }

  async function generateSeeds() {
    if (!isCurrentScope() || !fuzzingSettings || selectionBlocked) return;
    const generation = draftGeneration.current;
    addRecent(project);
    setSeedStatus("loading");
    setSeedError(null);
    try {
      const result = await getTransport().invoke<SeedResult>("generate_seeds", { project, target: selectedTarget });
      if (!isCurrentDraft(generation)) return;
      setSeeds(result.seeds);
      setSeedStatus("done");
      markDone("seeds", project);
    } catch (e) {
      if (!isCurrentDraft(generation)) return;
      setSeedError(recordFailure("seeds", e));
      setSeedStatus("error");
    }
  }

  async function runAll() {
    if (selectionBlocked || !selectedTarget || qualificationBusy) return;
    const built = await generateHarness(selectedTarget);
    if (!built || !isCurrentDraft(built.generation)) return;
    const compiled = await compileHarness(built.draft.source);
    if (!compiled || !isCurrentDraft(built.generation)) return;
    await smokeHarness();
    if (!isCurrentDraft(built.generation)) return;
    await generateSeeds();
  }

  // Approval gating: a clean smoke run (or an existing smoke-passed harness) can
  // be approved for campaigns directly; a smoke run that surfaced crashes can
  // only be approved WITH known findings.
  // A smoke run from this view wins; otherwise the retained one counts, so a
  // crash found elsewhere (the one-click flow) still offers known-findings
  // approval. The server re-checks the retained run when approving.
  const smokeCrashes = smokeResult
    ? smokeResult.crashes
    : canUseExisting && existing ? existing.smoke_crashes : 0;
  const smokeCrashed = smokeCrashes > 0;
  const cleanApprovable = Boolean(smokeResult?.passed || (!smokeResult && canUseExisting && existing?.smoke_passed));

  // A qualified revision waits for exactly one decision, so it is shown with
  // the source it decides about instead of below the build controls.
  const awaitsApproval = Boolean(existing && canUseExisting)
    && promotionStatus !== "done" && (cleanApprovable || smokeCrashed);

  /* Step 5: Human approval, the last step and the only one a person must decide. When smoke surfaced a crash the clean
     "Approve for Campaigns" path is gated -- but the actionable path is
     to approve WITH the known finding. Make that the primary (enabled)
     button so the step doesn't read as "stuck" behind a disabled one. */
  const approvalStep = (
          <Step
            number={5}
            prefix={stepPrefix}
            title={t("harness.stepApproveTitle")}
            icon={<CheckCircle2 size={16} />}
            status={promotionStatus}
            primary={awaitsApproval}
            actionLabel={smokeCrashed ? t("harness.approveWithFindings") : t("harness.approveForCampaigns")}
            actionClick={smokeCrashed ? promoteWithFindings : promoteHarness}
            disabled={
              selectionBlocked ||
              !fuzzingSettings ||
              qualificationBusy ||
              !existing ||
              promotionStatus === "done" ||
              (smokeCrashed ? false : !cleanApprovable)
            }
          >
            <p className="mt-2 text-xs text-text-secondary">
              {t("harness.approvalBinds")}
            </p>
            {/* Everything the approval decision attests to, in one glance:
                review verdict, digest binding, lint findings, smoke stats. */}
            {existing && promotionStatus !== "done" && (
              <div className="mt-2">
                <HarnessApprovalEvidence item={existing} />
              </div>
            )}
            {smokeCrashed && promotionStatus !== "done" && (
              <p className="mt-1 text-xs" style={{ color: "var(--warning)" }}>
                {t("harness.approveFindingsNotice", { n: smokeCrashes })}
              </p>
            )}
            {promotionResult && (
              <div className="mt-2 flex items-center gap-2 text-xs">
                {promotionResult.status === "Promoted" ? (
                  <CheckCircle2 size={14} style={{ color: "var(--success)" }} />
                ) : (
                  <XCircle size={14} style={{ color: "var(--error)" }} />
                )}
                <span style={{ color: promotionResult.status === "Promoted" ? "var(--success)" : "var(--error)" }}>
                  {promotionResult.message}
                </span>
              </div>
            )}
            {promotionResult && <ErrorDetails besideIcon detail={failureDetail("promote", promotionResult.message)} />}
          </Step>
  );
  return (
    <div className="flex flex-col gap-4" style={{ animation: "fadeIn 0.2s ease" }}>
      <SandboxBanner />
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
      {!embedded && (
        <>
          <ViewHeader
            title={t("title.harness")}
            description={t("harness.description")}
          />

          <ActiveProjectBar />
        </>
      )}

      {discoverError && (
        <div
          className="surface-card text-xs"
          style={{ padding: "var(--space-sm) var(--space-md)", color: "var(--error)", borderColor: "var(--error)" }}
        >
          {t("harness.discoveryFailed", { error: discoverError })}
          <ErrorDetails detail={failureDetail("discover", discoverError)} />
        </div>
      )}

      {!selectionBlocked && !harness && (
        <OtherEngineHarness item={activeReview} target={selectedTarget} engine={engine} onSwitch={setEngine} />
      )}

      {/* An existing harness for this target (e.g. built in the Fuzzing Workflow),
          surfaced so this view reflects work done elsewhere. Hidden once a fresh
          harness is generated in this session. */}
      {existing && canUseExisting && (
        <div className="surface-card" style={{ padding: "var(--space-md)", animation: "slideInUp 0.2s ease" }}>
          <div className="flex items-center gap-2">
            <Archive size={16} className="text-text-muted" />
            <span className="text-sm font-medium text-text-primary flex-1">
              {t("harness.existingHarnessFor")} <code style={{ color: "var(--accent)", fontFamily: "var(--font-mono)" }}>{existing.target_symbol}</code>
            </span>
            <span
              className="text-xs px-2 py-0.5 rounded-sm"
              style={{ background: "var(--surface-active)", border: "1px solid var(--border)" }}
            >
              {engineDisplayName(existing.engine)} · {existingStatusKey ? t(existingStatusKey) : existing.status}
            </span>
          </div>
          {(existing.source ?? existing.source_preview) && (
            <pre
              aria-label={t("parityHarness.reviewSource")}
              tabIndex={0}
              className="text-xs p-3 mt-2 rounded-md overflow-auto max-h-80"
              style={{ background: "var(--surface-code)", border: "1px solid var(--border)", fontFamily: "var(--font-mono)", lineHeight: 1.5, color: "var(--text-secondary)" }}
            >
              {existing.source ?? existing.source_preview}
            </pre>
          )}
          {existing.project_harness && (
            <>
              <p className="text-xs text-text-secondary mt-2 mb-1">{t("parityHarness.startsProjectHarness", { file: existing.project_harness.file })}</p>
              <pre
                aria-label={existing.project_harness.file}
                tabIndex={0}
                className="text-xs p-3 rounded-md overflow-auto max-h-80"
                style={{ background: "var(--surface-code)", border: "1px solid var(--border)", fontFamily: "var(--font-mono)", lineHeight: 1.5, color: "var(--text-secondary)" }}
              >
                {existing.project_harness.source}
              </pre>
            </>
          )}
          {/* Before approval the Approve step shows this evidence; show it here only once approved. */}
          {promotionStatus === "done" && (
            <div className="mt-2">
              <HarnessApprovalEvidence item={existing} />
            </div>
          )}
          <p className="text-xs text-text-muted mt-2">
            {t(promotionStatus === "done" ? "harness.generatedPreviously" : "harness.existingNeedsApproval")}
          </p>
          <ManagedMutatorPanel key={`${project}:${selectedTarget}:${engine}:${existing.harness_id}:${reviewRefresh}:${smokeStatus}:${promotionStatus}`} project={project} target={selectedTarget} engine={engine} lang={lang}
            harnessId={existing.harness_id} disabled={selectionBlocked || buildBlocked || qualificationBusy}
            onImported={showRetainedRevision} />
        </div>
      )}
      {awaitsApproval && approvalStep}

      <p className="text-sm text-text-secondary">{t("gui.harnessIntro")}</p>
      {buildBlocked && <p role="status" className="text-sm">{t("gui.buildBlocked")}</p>}

      {/* Target + Engine selection. The qualified target symbol is by far the
          longest value, so it owns a full row and truncates; the remaining
          controls wrap as a row below it at narrow panel widths. */}
      {inventory && inventory.candidates.length > 0 && (
        <div className="flex flex-col gap-3">
          <div className="flex flex-col gap-1 min-w-0">
            <label className="text-xs text-text-muted uppercase" style={{ fontWeight: 600, letterSpacing: "0.05em" }}>{t("harness.target")}</label>
            <Select
              mono
              ariaLabel={t("harness.target")}
              value={selectedTarget}
              onChange={(v) => {
                setSelectedTarget(v);
                setExternalPromotion(null);
                setCompiled(false);
              }}
              options={harnessTargetOptions(
                inventory.candidates,
                selectedTarget,
                discovery?.ranked?.assessments ?? [],
                new Map(discovery?.semgrep?.inventory.overlay_state === "current"
                  ? discovery.semgrep.inventory.candidates.map((candidate) => [candidate.id, candidate.effective_score] as const)
                  : []),
                (source) => t(`discover.scoreSource.${source}`),
              )}
            />
          </div>
          <div className="flex flex-wrap gap-3 items-end">
            <div className="flex flex-col gap-1 w-40 min-w-0">
              <label className="text-xs text-text-muted uppercase" style={{ fontWeight: 600, letterSpacing: "0.05em" }}>{t("harness.engine")}</label>
              <Select
                ariaLabel={t("harness.engine")}
                value={selectionBlocked ? "" : engine}
                onChange={(v) => setEngine(v)}
                options={engineOptions}
              />
            </div>
            <div className="flex flex-col gap-1 w-56 min-w-0">
              <label className="text-xs text-text-muted uppercase" style={{ fontWeight: 600, letterSpacing: "0.05em" }}>{t("harness.generator")}</label>
              <Select
                ariaLabel={t("harness.generator")}
                value={aiPolicy}
                onChange={(v) => setAiPolicy(v as AiPolicy)}
                options={[
                  { value: "auto", label: t("harness.generatorAuto") },
                  { value: "require", label: t("harness.generatorRequire") },
                  { value: "off", label: t("harness.generatorOff") },
                ]}
              />
            </div>
            <div className="flex flex-col gap-1 w-32 min-w-0">
              <label className="text-xs text-text-muted uppercase" style={{ fontWeight: 600, letterSpacing: "0.05em" }}>{t("harness.language")}</label>
              <Select
                ariaLabel={t("harness.language")}
                value={lang}
                onChange={(v) => {
                  setLang(v);
                  if (selectionBlocked) return;
                  const supported = fuzzingSettings
                    ? enabledEngineOptions(fuzzingSettings, { language: v })
                    : [];
                  if (!supported.some((option) => option.value === engine) && supported[0]) {
                    setEngine(supported[0].value);
                  }
                }}
                options={[
                  { value: "c", label: "C" },
                  { value: "cpp", label: "C++" },
                  { value: "rust", label: "Rust" },
                  { value: "go", label: "Go" },
                  { value: "python", label: "Python" },
                  { value: "java", label: "Java" },
                  { value: "javascript", label: "JavaScript" },
                ]}
              />
            </div>
            <Button
              variant="primary"
              onClick={runAll}
              disabled={buildBlocked || selectionBlocked || !selectedTarget || engineOptions.length === 0 || harnessStatus === "loading" || qualificationBusy}
              title={t("harness.buildSmokeTitle")}
            >
              <Sparkles size={14} />
              {t("harness.buildSmokeTest")}
            </Button>
          </div>
        </div>
      )}

      {selectedTarget && (
        <HarnessOptionsPanel value={harnessOptions} onChange={setHarnessOptions} engine={engine}
          disabled={selectionBlocked || buildBlocked || qualificationBusy} />
      )}
      {selectedTarget && (
        <HarnessRevisionActions key={`${project}:${selectedTarget}:${engine}:${lang}`} project={project} target={selectedTarget} engine={engine} lang={lang}
          ai={aiPolicy} repairs={harnessOptions.repairs} disabled={selectionBlocked || buildBlocked || qualificationBusy}
          onChanged={showRetainedRevision} />
      )}

      {/* Step pipeline */}
      {selectedTarget && (
        <div className="flex flex-col gap-3">
          {/* Step 1: Harness source */}
          <Step
            number={1}
            prefix={stepPrefix}
            title={t("harness.stepGenerateTitle")}
            errorText={harnessError}
            errorDetail={failureDetail("harness", harnessError)}
            icon={<FileCode size={16} />}
            status={harnessStatus}
            actionLabel={t("common.generate")}
            actionClick={() => generateHarness(selectedTarget)}
            disabled={buildBlocked || selectionBlocked || !fuzzingEnabled}
          >
            {harness && (
              <div className="mt-2">
                {/* Which generator actually answered. Under `auto` a provider
                    outage substitutes the template, and the template writes a
                    signature-driven call and nothing else -- so a reader must
                    not have to guess which one they are looking at. */}
                {harness.generator && (
                  <div className="mb-1.5 text-11px text-text-muted">
                    {harness.generator === "shipped"
                      ? t("parityHarness.shippedSource")
                      : harness.generator === "llm"
                      ? t("harness.wroteByLlm")
                      : t("harness.wroteByHeuristic")}
                  </div>
                )}
                {prevSource && (
                  <div className="flex items-center justify-end mb-1.5">
                    <Button
                      variant="outline"
                      size="sm"
                      onClick={() => setShowDiff((d) => !d)}
                      title={t("harness.diffTitle")}
                    >
                      <GitCompare size={12} />
                      {showDiff ? t("harness.hideDiff") : t("harness.diffVsPrevious")}
                    </Button>
                  </div>
                )}
                <div
                  className="rounded-md overflow-auto max-h-64"
                  style={{ background: "var(--surface-code)", border: "1px solid var(--border)" }}
                >
                  {showDiff && prevSource ? (
                    <pre className="text-xs p-3" style={{ fontFamily: "var(--font-mono)", lineHeight: 1.5 }}>
                      {lineDiff(prevSource, harness.source).map((d, i) => (
                        <div
                          key={i}
                          style={{
                            background: d.type === "add" ? "var(--success-subtle)" : d.type === "del" ? "var(--error-subtle)" : "transparent",
                            color: d.type === "add" ? "var(--success)" : d.type === "del" ? "var(--error)" : "var(--text-secondary)",
                            whiteSpace: "pre-wrap",
                          }}
                        >
                          {d.type === "add" ? "+ " : d.type === "del" ? "- " : "  "}
                          {d.text}
                        </div>
                      ))}
                    </pre>
                  ) : (
                    <pre className="text-xs p-3" style={{ fontFamily: "var(--font-mono)", lineHeight: 1.5, color: "var(--text-secondary)" }}>
                      {harness.source}
                    </pre>
                  )}
                </div>
                <div className="flex gap-2 mt-2 text-xs text-text-muted">
                  <span>{t("harness.compilerLabel")}: <code style={{ color: "var(--accent)" }}>{harness.build_cmd.compiler}</code></span>
                  <span>{t("harness.flagsLabel")}: <code style={{ color: "var(--text-secondary)" }}>{harness.build_cmd.args.join(" ")}</code></span>
                </div>
              </div>
            )}
          </Step>

          {/* Step 2: Compile */}
          <Step
            number={2}
            prefix={stepPrefix}
            title={t("harness.stepCompileTitle")}
            icon={<Terminal size={16} />}
            status={compileStatus}
            actionLabel={t("harness.compile")}
            actionClick={() => compileHarness()}
            disabled={selectionBlocked || !fuzzingSettings || !harness || qualificationBusy}
          >
            {compileResult && (
              <div className="mt-2 flex items-center gap-2 text-xs">
                {compileResult.status === "Compiled" ? (
                  <CheckCircle2 size={14} style={{ color: "var(--success)" }} />
                ) : (
                  <XCircle size={14} style={{ color: "var(--error)" }} />
                )}
                <span style={{ color: compileResult.status === "Compiled" ? "var(--success)" : "var(--error)" }}>
                  {compileResult.message}
                </span>
              </div>
            )}
            {compileResult && <ErrorDetails besideIcon detail={failureDetail("compile", compileResult.message)} />}
          </Step>

          {/* Step 3: Smoke qualification */}
          <Step
            number={3}
            prefix={stepPrefix}
            title={t("harness.stepSmokeTitle")}
            icon={<Crosshair size={16} />}
            status={smokeStatus}
            actionLabel={t("harness.runSmokeTest")}
            actionClick={smokeHarness}
            disabled={selectionBlocked || !fuzzingSettings || qualificationBusy || (compileStatus !== "done" && (!canUseExisting || (existing?.status !== "Compiled" && existing?.status !== "SmokePassed")))}
          >
            {!smokeResult && canUseExisting && existing && <RetainedHarnessBehavior
              runId={existing.smoke_run_id ?? null} project={existing.project_root} target={selectedTarget}
              sourceSha={existing.source_sha256} binarySha={existing.binary_sha256}
            />}
            {smokeResult && (
              <div className="mt-2 text-xs">
                <div className="flex items-center gap-2">
                  {smokeResult.passed ? (
                    <CheckCircle2 size={14} style={{ color: "var(--success)" }} />
                  ) : (
                    <XCircle size={14} style={{ color: "var(--error)" }} />
                  )}
                  <span style={{ color: smokeResult.passed ? "var(--success)" : "var(--error)" }}>
                    {smokeResult.error
                      ? t("harness.smokeFailed", { error: smokeResult.error })
                      : smokeResult.passed
                      ? t("harness.smokeClean", { rate: Math.round(smokeResult.execs_per_sec).toLocaleString() })
                      : t("harness.smokeCrashes", { n: smokeResult.crashes })}
                  </span>
                </div>
                <ErrorDetails besideIcon detail={failureDetail("smoke", smokeResult.error)} />
                {/* A "suspect" verdict is the hollow pass: the smoke reported
                    passed=true yet a signal (near-zero execs) says the harness
                    never drove the target. Surface it so a hollow pass is not
                    approved for a full campaign on the strength of the green check. */}
                {smokeResult.behavior && <HarnessBehaviorEvidence report={smokeResult.behavior} />}
                {smokeResult.verdict?.level === "suspect" && (
                  <div className="mt-1 flex items-start gap-2" style={{ color: "var(--warning)" }}>
                    <AlertTriangle size={14} style={{ marginTop: 1, flexShrink: 0 }} />
                    <span>{smokeResult.verdict.reasons.join("; ")}</span>
                  </div>
                )}
              </div>
            )}
          </Step>

          {/* Step 4: Generate Seeds (part of Build & Smoke-Test) */}
          <Step
            number={4}
            prefix={stepPrefix}
            title={t("harness.stepSeedsTitle")}
            errorText={seedError}
            errorDetail={failureDetail("seeds", seedError)}
            icon={<Database size={16} />}
            status={seedStatus}
            actionLabel={t("harness.generateSeeds")}
            actionClick={generateSeeds}
            disabled={selectionBlocked || !fuzzingSettings}
          >
            {seeds && (
              <div className="mt-2">
                <div className="text-xs text-text-secondary mb-1">{t("harness.seedsGenerated", { n: seeds.length, target: selectedTarget })}</div>
                <div className="flex flex-wrap gap-1">
                  {seeds.map((s, i) => (
                    <span
                      key={i}
                      className="text-xs px-2 py-1 rounded-sm"
                      style={{ background: "var(--surface-code)", border: "1px solid var(--border)", fontFamily: "var(--font-mono)" }}
                    >
                      {s.name} <span className="text-text-muted">({s.size}b)</span>
                    </span>
                  ))}
                </div>
              </div>
            )}
          </Step>

          {!awaitsApproval && approvalStep}

          {/* Step 6: Ready to fuzz */}
          {promotionStatus === "done" && seedStatus === "done" && (
            <HarnessReadyCard target={selectedTarget} engine={engine} onNavigate={onNavigate} />
          )}
        </div>
      )}

      {/* Empty state */}
      {!inventory && !project && (
        <EmptyState
          icon={<Crosshair size={20} />}
          hint={t("harness.emptyHint")}
        />
      )}
      <details className="surface-card p-3" open={buildBlocked || undefined}>
        <summary className="cursor-pointer text-sm font-medium">{t("gui.advanced")}</summary>
        <div className="mt-3 flex flex-col gap-4">
      {project && <Suspense fallback={<p role="status">{t("buildDoctor.pending")}</p>}><BuildDoctorPanel project={project} onGenerationBlocked={onBuildAdmission} /></Suspense>}      {project && selectedTarget && !selectionBlocked && (
        <WorkOrderPanel
          project={project}
          target={selectedTarget}
          language={lang}
          engine={engine}
          onPromoted={(harnessId, targetSelector) => {
            draftGeneration.current += 1;
            setSelectedTarget(targetSelector);
            setExternalPromotion({ harnessId, project, target: targetSelector, language: lang, engine });
            setHarness(null);
            setPrevSource(null);
            setShowDiff(false);
            setCompileResult(null);
            setSmokeResult(null);
            setPromotionResult({
              status: "Promoted",
              harness_id: harnessId,
              message: t("harness.externalPromotionComplete"),
            });
            setHarnessStatus("idle");
            setCompileStatus("done");
            setSmokeStatus("done");
            setPromotionStatus("done");
            setReviewRefresh((value) => value + 1);
            setCompiled(true);
            markDone("approve", project);
          }}
        />
      )}

            {/* Evaluating several candidates is a choice about the compile step,
                so it sits alongside it rather than in its own view. */}
            {project && selectedTarget && (
              <div className="mt-3">
                <HarnessTournamentPanel
                  project={project}
                  target={selectedTarget}
                  engine={engine}
                  lang={lang}
                />
              </div>
            )}
            {/* An oracle is an alternative harness for the same target, so it
                belongs with the other harness choices. */}
            {selectedTarget && (
              <div className="mt-3">
                <OracleStudioPanel target={selectedTarget} />
              </div>
            )}
        </div>
      </details>

    </div>
  );
}

/** The actions of this view whose rejection is shown with its full text. */
type FailureStep = "discover" | "harness" | "compile" | "smoke" | "promote" | "seeds";

function Step({
  number, prefix, title, icon, status, actionLabel, actionClick, disabled, errorText, errorDetail, primary, children,
}: {
  number: number; prefix?: string; primary?: boolean; title: string; icon: React.ReactNode; status: StepStatus;
  actionLabel: string; actionClick: () => void; disabled?: boolean; errorText?: string | null; errorDetail?: string | null; children?: React.ReactNode;
}) {
  const colors: Record<StepStatus, string> = {
    idle: "var(--text-muted)",
    loading: "var(--warning)",
    done: "var(--success)",
    error: "var(--error)",
  };
  return (
    <div
      className="surface-card"
      style={{ padding: "var(--space-md)" }}
    >
      <div className="flex items-center gap-3">
        <div
          className="flex items-center justify-center rounded-full shrink-0"
          style={{
            width: "28px", height: "28px",
            background: status === "done" ? "var(--success-subtle)" : "var(--surface-active)",
            border: `1px solid ${colors[status]}`,
            color: colors[status],
            fontSize: "12px", fontWeight: 600,
          }}
        >
          {status === "loading" ? <Loader2 size={14} className="animate-spin" /> :
           status === "done" ? <CheckCircle2 size={14} /> :
           status === "error" ? <XCircle size={14} /> :
           prefix ? `${prefix}.${number}` : number}
        </div>
        <span className="flex items-center gap-2 text-sm font-medium text-text-primary flex-1">
          {icon}
          {title}
        </span>
        <Button
          variant={primary ? "primary" : "outline"}
          size="sm"
          onClick={actionClick}
          disabled={disabled}
          loading={status === "loading"}
        >
          {actionLabel}
        </Button>
      </div>
      {errorText && (
        <div className="mt-2 flex items-start gap-2 text-xs">
          <XCircle size={14} style={{ color: "var(--error)", flexShrink: 0, marginTop: 1 }} />
          <span className="font-mono" style={{ color: "var(--error)", wordBreak: "break-word" }}>{errorText}</span>
        </div>
      )}
      {errorText && <ErrorDetails besideIcon detail={errorDetail} />}
      {children}
    </div>
  );
}
