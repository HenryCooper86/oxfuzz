import "../i18n.parityDiscovery";
import { useEffect, useRef, useState } from "react";
import { Square } from "lucide-react";
import { useI18n } from "../i18nContext";
import { emitDataChanged, getTransport } from "../lib";
import { formatInvokeError } from "../lib/invokeError";
import { useConfirm } from "../providers/confirm";
import { Button } from "./ui";
import { useToast } from "./ui/toastContext";

const ACTIVE = new Set(["running", "pending"]);

/** Stops any active run, whoever started it (`oxfuzz runs stop`). */
export function StopRunButton({ runId, status }: { runId: string; status: string }) {
  const { t } = useI18n();
  const confirm = useConfirm();
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  const [requested, setRequested] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);

  if (!ACTIVE.has(status.toLowerCase())) return null;

  async function stop() {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      const approved = await confirm({
        title: t("parityDiscovery.runs.stopTitle"),
        message: t("parityDiscovery.runs.stopMessage"),
        confirmLabel: t("parityDiscovery.runs.stop"),
        danger: true,
      });
      if (!approved) return;
      const accepted = await getTransport().invoke<number>("cancel_run", { runId });
      // The row refreshes to a finished status, which removes this control, so
      // the outcome is announced outside it.
      if (accepted > 0) toast({ title: t("parityDiscovery.runs.stopRequested"), variant: "success" });
      else toast({ title: t("parityDiscovery.runs.stopInactive") });
      if (mounted.current) setRequested(accepted > 0);
      emitDataChanged();
    } catch (cause) {
      if (mounted.current) setError(t("parityDiscovery.runs.stopFailed", { error: formatInvokeError(cause) }));
    } finally {
      if (mounted.current) setBusy(false);
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2 mt-2 text-xs">
      <Button variant="danger" size="sm" onClick={() => void stop()} loading={busy} disabled={busy || requested}>
        {!busy && <Square size={13} />}{t("parityDiscovery.runs.stop")}
      </Button>
      {error && <p role="alert" className="m-0" style={{ color: "var(--error)" }}>{error}</p>}
    </div>
  );
}
