import "../i18n.parityDiscovery";
import { useEffect, useRef, useState } from "react";
import { Activity } from "lucide-react";
import { useI18n } from "../i18nContext";
import { getTransport } from "../lib";
import { formatInvokeError } from "../lib/invokeError";
import type { CampaignHealthEvent } from "../lib/transport";
import { Button } from "./ui";

interface RunHealthReport {
  plateau_check: { state: "unavailable"; reason: string } | { state: "evaluated"; window: number };
  events: CampaignHealthEvent[];
}

/** The current health assessment of one run (`oxfuzz health --run`). Reads only. */
export function RunHealthPanel({ runId }: { runId: string }) {
  const { t } = useI18n();
  const [report, setReport] = useState<RunHealthReport | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  async function check() {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const value = await getTransport().invoke<RunHealthReport>("campaign_health_report", { runId });
      if (mounted.current) setReport(value);
    } catch (cause) {
      if (mounted.current) setError(formatInvokeError(cause));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  const plateau = report?.plateau_check;
  return (
    <section className="mt-3 flex flex-col gap-2 text-xs" aria-label={t("parityDiscovery.runs.health")}>
      <div>
        <Button variant="outline" size="sm" onClick={() => void check()} loading={busy} disabled={busy}>
          {!busy && <Activity size={13} />}{t("parityDiscovery.runs.health")}
        </Button>
      </div>
      {error && <p role="alert" className="m-0" style={{ color: "var(--error)" }}>{t("parityDiscovery.runs.healthFailed", { error })}</p>}
      {report && plateau && (
        <div role="status" className="flex flex-col gap-1">
          <p className="m-0">{plateau.state === "evaluated"
            ? t("parityDiscovery.runs.plateauJudged", { n: plateau.window })
            : t("parityDiscovery.runs.plateauNotJudged", { reason: plateau.reason })}</p>
          {report.events.length === 0
            ? <p className="m-0">{t("parityDiscovery.runs.healthNone")}</p>
            : report.events.map((event) => (
              <p key={event.dedup_key ?? event.condition} className="m-0" style={{ color: event.severity === "error" ? "var(--error)" : "var(--warning)" }}>
                {event.condition}: {event.detail}
              </p>
            ))}
        </div>
      )}
    </section>
  );
}
