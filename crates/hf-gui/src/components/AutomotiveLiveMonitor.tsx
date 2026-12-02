import "../i18n.parityDiscovery";
import { useState } from "react";
import { Radio, ShieldAlert } from "lucide-react";
import { useI18n } from "../i18nContext";
import {
  liveMonitorAutomotive,
  type AutomotiveProtocol,
  type AutomotiveSettings,
  type AutomotiveSimulatorOutcome,
} from "../lib/automotive";
import { useToast } from "./ui/toastContext";
import { AutomotiveSimulatorEnded } from "./AutomotiveSimulator";
import { Badge, Button, Input, Select } from "./ui";

interface AutomotiveLiveMonitorProps {
  projectRoot: string;
  settings: AutomotiveSettings;
  protocol: AutomotiveProtocol;
  simulatorPath: string;
  onOperation: () => void;
}

/**
 * Trigger a bounded, read-only live capture on an allowlisted virtual CAN
 * interface. The result is retained as a capture-analysis operation and appears
 * in the operation history; physical-bench live capture is not offered here.
 */
export function AutomotiveLiveMonitor({
  projectRoot,
  settings,
  protocol,
  simulatorPath,
  onOperation,
}: AutomotiveLiveMonitorProps) {
  const { t } = useI18n();
  const { toast } = useToast();
  const interfaces = settings.virtual_interfaces;
  const [iface, setIface] = useState(interfaces[0] ?? "vcan0");
  const [busy, setBusy] = useState(false);
  // The interface whose last capture saw no traffic, shown beside the button.
  const [quietInterface, setQuietInterface] = useState<string | null>(null);
  // Empty: the service listens for its default window.
  const [windowText, setWindowText] = useState("");
  const [ended, setEnded] = useState<AutomotiveSimulatorOutcome | null>(null);
  const allowed =
    settings.enabled && settings.allowed_modes.includes("virtual_can") && interfaces.length > 0;
  const ready = allowed && simulatorPath !== "";
  const windowSecs = windowText.trim() === "" ? undefined : Number(windowText);
  const windowInvalid =
    windowSecs !== undefined && (!Number.isSafeInteger(windowSecs) || windowSecs < 1);

  async function start() {
    if (!ready || busy || windowInvalid) return;
    setBusy(true);
    setQuietInterface(null);
    setEnded(null);
    try {
      const outcome = await liveMonitorAutomotive({
        projectRoot,
        interface: iface,
        protocol,
        simulatorPath,
        windowSecs,
      });
      setEnded(outcome.simulator ?? null);
      toast({
        title: t("automotive.live.started"),
        description: t("automotive.evidenceRetained", { path: outcome.artifact_dir }),
        variant: "success",
      });
      onOperation();
    } catch (reason) {
      // The sidecar reports an empty bus as an error because it has no
      // transcript to retain. To the operator it is an answer, not a fault.
      const quiet = String(reason).includes("captured no frames");
      setQuietInterface(quiet ? iface : null);
      if (quiet) {
        toast({
          title: t("automotive.live.quiet", { interface: iface }),
          description: t("automotive.live.quietHint"),
        });
        onOperation();
      } else {
        toast({
          title: t("automotive.live.failed"),
          description: String(reason),
          variant: "error",
        });
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="surface-card flex flex-col gap-3" style={{ padding: "var(--space-md)" }}>
      <div className="flex items-center gap-2">
        <Radio size={17} className="text-accent" />
        <h2 className="text-sm font-semibold">{t("automotive.live.title")}</h2>
        <Badge variant="warning">{t("automotive.live.virtualOnly")}</Badge>
      </div>
      <p className="text-12px text-text-secondary">{t("automotive.live.description")}</p>
      <div className="flex flex-wrap items-center gap-2">
        <Select
          value={iface}
          onChange={setIface}
          options={interfaces.map((name) => ({ value: name, label: name }))}
          disabled={!ready}
          className="min-w-32"
        />
        <Input
          type="number"
          min={1}
          className="w-40"
          aria-label={t("parityDiscovery.automotive.window")}
          placeholder={t("parityDiscovery.automotive.window")}
          aria-invalid={windowInvalid}
          value={windowText}
          disabled={!ready || busy}
          onChange={(event) => setWindowText(event.target.value)}
        />
        <Button variant="primary" loading={busy} disabled={!ready || busy || windowInvalid} onClick={() => void start()}>
          {t("automotive.live.start")}
        </Button>
      </div>
      {quietInterface && (
        <p role="status" className="text-12px text-text-secondary" data-live-quiet>
          {t("automotive.live.quiet", { interface: quietInterface })}. {t("automotive.live.quietHint")}
        </p>
      )}
      <AutomotiveSimulatorEnded outcome={ended} />
      {!ready && (
        <div className="flex items-start gap-2 text-11px text-text-muted">
          <ShieldAlert size={14} className="shrink-0 text-warning" />
          <span>{t(allowed ? "automotive.simulator.needed" : "automotive.live.gated")}</span>
        </div>
      )}
    </section>
  );
}
