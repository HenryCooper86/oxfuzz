import { useCallback, useEffect, useRef, useState } from "react";
import { emitHarnessReplaced } from "../lib/events";
import { Check, LoaderCircle, Rocket, X } from "lucide-react";
import { getTransport } from "../lib";
import { isTauriEnvironment } from "../lib/transport";
import { useI18n } from "../i18nContext";
import { useProject } from "../providers/project";
import { useTarget } from "../providers/target";
import { usePipeline } from "../providers/pipeline";
import { useRunOutput } from "../providers/runOutput";
import { useFuzzingSettings } from "../hooks/useFuzzingSettings";
import { formatDuration } from "../lib/duration";
import { formatInvokeError, plainInvokeError } from "../lib/invokeError";
import { canonicalHarnessEngine, engineDisplayName } from "../lib/harnessScope";
import { engineForLanguage, userspaceEnginesFor } from "../lib/fuzzingSettings";
import { Button } from "./ui";

/** The harness scope an approval or a run applies to. */
export interface HarnessScope {
  project: string;
  target: string;
  engine: string;
}

/** Lets the Workflow tell this component that a harness was approved. */
export interface OneClickApi {
  approved: (scope: HarnessScope) => void;
}

interface FuzzPrepared {
  target: string;
  lang: string;
  engine: string;
  harness_reused: boolean;
  /** Crashes the smoke test of a fresh revision retained; absent on older servers. */
  smoke_crashes?: number;
}

/** One `fuzz:stage` event: a stage boundary, or a step inside the harness stage. */
interface StageEvent {
  stage: string;
  target: string | null;
  /** Absent before a target is picked, and on older servers. */
  engine?: string | null;
  reused: boolean;
  step?:
    | { kind: "drafting" }
    | { kind: "compiling"; attempt: number }
    | { kind: "compile_failed"; attempt: number }
    | { kind: "repairing"; repair: number; max: number };
}

type StepStatus = "running" | "done" | "failed";

/** One row of the preparation progress list. */
interface StepRow {
  key: string;
  label: string;
  params: Record<string, string | number>;
  startedAt: number;
  endedAt?: number;
  status: StepStatus;
}

/** Build output lines kept on screen; older lines scroll away. */
const MAX_LOG_LINES = 400;

/** End the running row, if any, with `status`. */
function closeRunning(rows: StepRow[], status: StepStatus, at: number): StepRow[] {
  return rows.map(row => row.status === "running" ? { ...row, status, endedAt: at } : row);
}

/** Apply one stage event to the progress rows. */
function applyStage(rows: StepRow[], event: StageEvent, at: number): StepRow[] {
  const target = event.target ?? "";
  const start = (key: string, label: string, params: Record<string, string | number> = {}) =>
    [...closeRunning(rows, "done", at), { key, label, params, startedAt: at, status: "running" as const }];
  const step = event.step;
  if (step?.kind === "drafting") return start("draft", "oneClick.step.draft", { target });
  if (step?.kind === "compiling") return start(`compile-${step.attempt}`, "oneClick.step.compile", { attempt: step.attempt });
  if (step?.kind === "compile_failed") return closeRunning(rows, "failed", at);
  if (step?.kind === "repairing") return start(`repair-${step.repair}`, "oneClick.step.repair", { repair: step.repair, max: step.max });
  if (event.stage === "discover") return start("discover", "oneClick.step.discover");
  if (event.stage === "harness" && event.reused) return start("reuse", "oneClick.step.reuse", { target });
  if (event.stage === "smoke") return start("smoke", "oneClick.step.smoke");
  return rows;
}

/** Elapsed milliseconds as "12s" or "1m 05s". */
function formatElapsed(ms: number): string {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  if (seconds < 60) return `${seconds}s`;
  return `${Math.floor(seconds / 60)}m ${String(seconds % 60).padStart(2, "0")}s`;
}

type Phase =
  | { kind: "idle" }
  | { kind: "preparing" }
  | { kind: "awaitingApproval"; scope: HarnessScope; smokeCrashes: number }
  | { kind: "ready"; scope: HarnessScope }
  | { kind: "started"; scope: HarnessScope }
  | { kind: "error"; message: string; detail: string };

const LANGS: Record<string, string> = { c: "c", cpp: "cpp", "c++": "cpp", rust: "rust", go: "go", python: "python", java: "java", javascript: "javascript", js: "javascript" };

/** Languages the one-click flow can be pinned to. */
const PINNABLE_LANGUAGES = [
  { value: "c", label: "C" },
  { value: "cpp", label: "C++" },
  { value: "rust", label: "Rust" },
  { value: "go", label: "Go" },
  { value: "python", label: "Python" },
  { value: "java", label: "Java" },
  { value: "javascript", label: "JavaScript" },
] as const;

/** Session-storage key of the harness this tab prepared and is waiting to see approved. */
const PENDING_APPROVAL_KEY = "oxfuzz.oneClick.awaitingApproval";

/**
 * The approval this tab was waiting for before a reload, when it belongs to
 * `project`. The banner promises a run on approval; without this a reload
 * kept the promise on screen and dropped the run.
 */
function pendingApproval(project: string | null): Phase {
  try {
    const stored: unknown = JSON.parse(sessionStorage.getItem(PENDING_APPROVAL_KEY) ?? "null");
    if (stored && typeof stored === "object") {
      const { scope, smokeCrashes } = stored as { scope?: Partial<HarnessScope>; smokeCrashes?: unknown };
      if (scope && project && scope.project === project && typeof scope.target === "string" && typeof scope.engine === "string") {
        return {
          kind: "awaitingApproval",
          scope: { project, target: scope.target, engine: scope.engine },
          smokeCrashes: typeof smokeCrashes === "number" ? smokeCrashes : 0,
        };
      }
    }
  } catch {
    // Unreadable storage or a malformed entry: start idle.
  }
  return { kind: "idle" };
}

/**
 * "Fuzz this project": prepare a target and harness in one click, then stop
 * for the person to approve the harness. The click carries only the smoke-test
 * consent; a run starts after the matching approval, or from an explicit
 * "Start run" when the target already had an approved harness.
 */
export function OneClickFuzz(props: {
  onOpen: (section: "harness" | "run") => void;
  apiRef?: (api: OneClickApi | null) => void;
}) {
  // What one project prepared says nothing about the next one opened.
  const { activeProject } = useProject();
  return <OneClickSession key={activeProject ?? ""} {...props} />;
}

function OneClickSession({ onOpen, apiRef }: {
  onOpen: (section: "harness" | "run") => void;
  apiRef?: (api: OneClickApi | null) => void;
}) {
  const { t } = useI18n();
  const { activeProject } = useProject();
  const { setTarget, setEngine, setLang } = useTarget();
  const { markDone, markSkipped } = usePipeline();
  const { runFuzzer } = useRunOutput();
  const { settings } = useFuzzingSettings();
  const [phase, setPhase] = useState<Phase>(() => pendingApproval(activeProject));
  const [steps, setSteps] = useState<StepRow[]>([]);
  const [log, setLog] = useState<string[]>([]);
  const [logOpen, setLogOpen] = useState(false);
  const [language, setLanguage] = useState("");
  const [fresh, setFresh] = useState(false);
  const [sanitizer, setSanitizer] = useState("");
  const [engineChoice, setEngineChoice] = useState("");
  const [cmplog, setCmplog] = useState(false);
  const [skipModelReview, setSkipModelReview] = useState(false);
  const [now, setNow] = useState(() => Date.now());
  const logRef = useRef<HTMLPreElement>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const duration = settings?.default_duration_secs ?? 0;
  const durationText = formatDuration(duration);

  const startRun = useCallback(async (scope: HarnessScope) => {
    if (!settings) return;
    setPhase({ kind: "started", scope });
    onOpen("run");
    try {
      const outcome = await runFuzzer({ ...scope, duration: settings.default_duration_secs });
      // The same bookkeeping as a run started from the Run step.
      if (outcome.cancelled && outcome.crashes === 0) return;
      markDone("run", scope.project);
      if (outcome.crashes === 0) markSkipped("triage", scope.project);
    } catch (error) {
      setPhase({ kind: "error", message: plainInvokeError(error), detail: formatInvokeError(error) });
    }
  }, [markDone, markSkipped, onOpen, runFuzzer, settings]);

  // Keep the latest phase reachable from the stable approval callback.
  const phaseRef = useRef(phase);
  useEffect(() => { phaseRef.current = phase; }, [phase]);
  // A harness waiting for approval outlives a reload of the page; every
  // later phase ends the wait.
  useEffect(() => {
    try {
      if (phase.kind === "awaitingApproval") {
        sessionStorage.setItem(PENDING_APPROVAL_KEY, JSON.stringify({ scope: phase.scope, smokeCrashes: phase.smokeCrashes }));
      } else if (phase.kind !== "idle") {
        sessionStorage.removeItem(PENDING_APPROVAL_KEY);
      }
    } catch {
      // Storage is unavailable: the wait then lasts only as long as the page.
    }
  }, [phase]);
  useEffect(() => {
    apiRef?.({
      approved: (scope) => {
        const current = phaseRef.current;
        if (current.kind !== "awaitingApproval") return;
        const pending = current.scope;
        if (pending.project === scope.project && pending.target === scope.target && canonicalHarnessEngine(pending.engine) === canonicalHarnessEngine(scope.engine)) {
          void startRun(pending);
        }
      },
    });
    return () => apiRef?.(null);
  }, [apiRef, startRun]);

  // Running rows show a live elapsed time.
  const busy = phase.kind === "preparing";
  useEffect(() => {
    if (!busy) return undefined;
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [busy]);

  // A language with its own engine decides it; otherwise the person may.
  const languageEngine = engineForLanguage(language);
  const requestEngine = languageEngine ?? engineChoice;
  const cmplogUsable = requestEngine === "afl++";

  // Keep the newest build output in view.
  useEffect(() => {
    const element = logRef.current;
    if (element) element.scrollTop = element.scrollHeight;
  }, [log, logOpen]);

  async function prepare() {
    if (!activeProject || !settings) return;
    const project = activeProject;
    setPhase({ kind: "preparing" });
    setSteps([]);
    setLog([]);
    setLogOpen(false);
    const unlisten: (() => void)[] = [];
    // The target whose compiled revision reached its smoke test. That revision
    // is retained whatever the smoke test finds.
    let smokeTested: { target: string; engine: string } | null = null;
    try {
      unlisten.push(await getTransport().listen<StageEvent>("fuzz:stage", (event) => {
        const { stage, target, engine } = event.payload;
        if (stage === "smoke" && target && engine) smokeTested = { target, engine };
        const at = Date.now();
        setSteps(rows => applyStage(rows, event.payload, at));
        setNow(at);
      }));
      unlisten.push(await getTransport().listen<{ line: string }>("fuzz:log", (event) => {
        setLog(lines => [...lines, event.payload.line].slice(-MAX_LOG_LINES));
      }));
    } catch {
      // Without events the panel shows a generic "Preparing" line.
    }
    try {
      // Untouched choices send nothing: the service then picks the engine
      // that drives the project's main language.
      const request: Record<string, unknown> = { project };
      if (requestEngine) request.engine = requestEngine;
      if (language) request.lang = language;
      if (fresh) request.fresh = true;
      // Like `oxfuzz fuzz --sanitizer/--cmplog/--no-llm-review`; untouched
      // controls send nothing, so the configured defaults apply.
      const build: Record<string, unknown> = {};
      if (sanitizer) build.sanitizer = sanitizer;
      if (cmplogUsable && cmplog) build.cmplog = true;
      if (Object.keys(build).length > 0) request.build = build;
      if (skipModelReview) request.skipModelReview = true;
      const prepared = await getTransport().invoke<FuzzPrepared>("fuzz_prepare", request);
      // Another project was opened meanwhile; its selection is not ours to set.
      if (!mounted.current) return;
      const engine = canonicalHarnessEngine(prepared.engine) || prepared.engine;
      const scope = { project, target: prepared.target, engine };
      setTarget(prepared.target);
      setEngine(engine);
      const lang = LANGS[prepared.lang.toLowerCase()];
      if (lang) setLang(lang);
      markDone("discover", project);
      setSteps(rows => closeRunning(rows, "done", Date.now()));
      if (prepared.harness_reused) {
        setPhase({ kind: "ready", scope });
      } else {
        emitHarnessReplaced(scope);
        setPhase({ kind: "awaitingApproval", scope, smokeCrashes: prepared.smoke_crashes ?? 0 });
        onOpen("harness");
      }
    } catch (error) {
      if (!mounted.current) return;
      setSteps(rows => closeRunning(rows, "failed", Date.now()));
      setLogOpen(true);
      setPhase({ kind: "error", message: plainInvokeError(error), detail: formatInvokeError(error) });
      if (smokeTested) {
        // A crash-bearing revision can still be approved with known findings;
        // put it in front of the person instead of an older local draft.
        const { target, engine } = smokeTested;
        setTarget(target);
        setEngine(engine);
        emitHarnessReplaced({ project, target, engine });
        onOpen("harness");
      }
    } finally {
      unlisten.forEach(stop => stop());
    }
  }

  const showSteps = (busy || phase.kind === "error") && steps.length > 0;
  return (
    <section className="surface-card flex flex-col gap-2" style={{ padding: "12px 14px", borderLeft: "3px solid var(--accent)" }}>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-xs text-text-secondary m-0 flex-1 min-w-[240px]">{t("oneClick.hint", { duration: durationText })}</p>
        {phase.kind !== "awaitingApproval" && phase.kind !== "ready" && (
          <Button variant="primary" size="sm" onClick={() => void prepare()} disabled={!activeProject || !settings || busy} loading={busy}>
            {!busy && <Rocket size={13} />}{t("oneClick.title")}
          </Button>
        )}
      </div>
      {phase.kind !== "awaitingApproval" && phase.kind !== "ready" && (
        <details className="text-xs">
        <summary className="cursor-pointer text-text-secondary">{t("parity.lang.options")}</summary>
        <div className="flex flex-wrap items-center gap-3 mt-2">
          <label className="flex items-center gap-2">
            <span className="text-text-secondary">{t("parity.lang.language")}</span>
            <select
              aria-label={t("parity.lang.language")}
              value={language}
              disabled={busy}
              onChange={(event) => setLanguage(event.target.value)}
              className="rounded-md border border-border bg-transparent px-2 py-1 text-xs"
            >
              <option value="">{t("parity.lang.auto")}</option>
              {PINNABLE_LANGUAGES.map((option) => {
                const engine = engineForLanguage(option.value);
                const usable = engine === null || (settings?.enabled_engines?.includes(engine) ?? false);
                return (
                  <option key={option.value} value={option.value} disabled={!usable}>
                    {usable ? option.label : t("parity.lang.engineDisabled", { language: option.label, engine: engineDisplayName(engine ?? "") })}
                  </option>
                );
              })}
            </select>
          </label>
          {languageEngine === null && (
            <label className="flex items-center gap-2">
              <span className="text-text-secondary">{t("parity.lang.engine")}</span>
              <select
                aria-label={t("parity.lang.engine")}
                value={engineChoice}
                disabled={busy}
                onChange={(event) => setEngineChoice(event.target.value)}
                className="rounded-md border border-border bg-transparent px-2 py-1 text-xs"
              >
                <option value="">{t("parity.lang.engineAuto")}</option>
                {userspaceEnginesFor(language, settings?.enabled_engines ?? []).map((engine) => (
                  <option key={engine} value={engine}>{engineDisplayName(engine)}</option>
                ))}
              </select>
            </label>
          )}
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={fresh} disabled={busy} onChange={(event) => setFresh(event.target.checked)} />
            <span>{t("parity.lang.fresh")}</span>
          </label>
          <label className="flex items-center gap-2">
            <span className="text-text-secondary">{t("parity.lang.sanitizer")}</span>
            <select
              aria-label={t("parity.lang.sanitizer")}
              value={sanitizer}
              disabled={busy}
              onChange={(event) => setSanitizer(event.target.value)}
              className="rounded-md border border-border bg-transparent px-2 py-1 text-xs"
            >
              <option value="">{t("parity.lang.sanitizerDefault")}</option>
              {["address", "undefined", "thread", "memory"].map((name) => <option key={name} value={name}>{name}</option>)}
            </select>
          </label>
          {cmplogUsable && (
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={cmplog} disabled={busy} onChange={(event) => setCmplog(event.target.checked)} />
              <span>{t("parity.lang.cmplog")}</span>
            </label>
          )}
          {/* The server refuses the opt-out; it is granted only on the machine running oxfuzz. */}
          {isTauriEnvironment() && (
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={skipModelReview} disabled={busy} onChange={(event) => setSkipModelReview(event.target.checked)} />
              <span>{t("parity.lang.skipModelReview")}</span>
            </label>
          )}
        </div>
        </details>
      )}
      {busy && steps.length === 0 && <p role="status" className="text-xs m-0">{t("oneClick.preparing")}</p>}
      {showSteps && (
        <ol role="status" aria-label={t("oneClick.progress")} className="m-0 p-0 list-none flex flex-col gap-1 text-xs">
          {steps.map(row => (
            <li key={row.key} data-step-status={row.status} className="flex items-center gap-2">
              {row.status === "running" && <LoaderCircle aria-hidden size={13} className="animate-spin shrink-0" style={{ color: "var(--accent)" }} />}
              {row.status === "done" && <Check aria-hidden size={13} className="shrink-0" style={{ color: "var(--success)" }} />}
              {row.status === "failed" && <X aria-hidden size={13} className="shrink-0" style={{ color: "var(--error)" }} />}
              <span className={row.status === "running" ? "flex-1" : "flex-1 text-text-secondary"}>{t(row.label, row.params)}</span>
              <span className="tabular-nums text-text-secondary">{formatElapsed((row.endedAt ?? now) - row.startedAt)}</span>
            </li>
          ))}
        </ol>
      )}
      {log.length > 0 && (
        <details open={logOpen} onToggle={(event) => setLogOpen(event.currentTarget.open)} className="text-xs">
          <summary className="cursor-pointer text-text-secondary">{log.length === 1 ? t("oneClick.logOne") : t("oneClick.logMany", { count: log.length })}</summary>
          <pre ref={logRef} className="m-0 mt-1 p-2 overflow-auto font-mono whitespace-pre-wrap break-all" style={{ maxHeight: 220, background: "var(--surface-code)", borderRadius: 6 }}>{log.join("\n")}</pre>
        </details>
      )}
      {phase.kind === "awaitingApproval" && phase.smokeCrashes === 0 && <p role="status" className="text-xs m-0">{t("oneClick.awaitingApproval", { target: phase.scope.target, duration: durationText })}</p>}
      {phase.kind === "awaitingApproval" && phase.smokeCrashes > 0 && (
        <p role="status" className="text-xs m-0">
          {t(phase.smokeCrashes === 1 ? "oneClick.smokeFoundOne" : "oneClick.smokeFoundMany", { target: phase.scope.target, count: phase.smokeCrashes, duration: durationText })}
        </p>
      )}
      {phase.kind === "ready" && (
        <div className="flex flex-wrap items-center gap-2">
          <p role="status" className="text-xs m-0">{t("oneClick.reused", { target: phase.scope.target })}</p>
          <Button variant="primary" size="sm" onClick={() => void startRun(phase.scope)}>{t("oneClick.startRun", { duration: durationText })}</Button>
        </div>
      )}
      {phase.kind === "started" && <p role="status" className="text-xs m-0">{t("oneClick.started", { target: phase.scope.target, duration: durationText })}</p>}
      {phase.kind === "error" && (
        <>
          <p role="alert" className="text-xs m-0" style={{ color: "var(--error)" }}>{t("oneClick.failed", { error: phase.message })}</p>
          {phase.detail !== phase.message && (
            <details className="text-xs">
              <summary className="cursor-pointer text-text-secondary">{t("parity.lang.errorDetails")}</summary>
              <p className="m-0 mt-1 font-mono whitespace-pre-wrap break-words">{phase.detail}</p>
            </details>
          )}
        </>
      )}
    </section>
  );
}
