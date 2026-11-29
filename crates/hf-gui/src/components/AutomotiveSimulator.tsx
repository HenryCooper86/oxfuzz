import { Cpu } from "lucide-react";
import { useI18n } from "../i18nContext";
import { pickFile } from "../lib";
import type { AutomotiveSimulatorOutcome } from "../lib/automotive";
import { Badge, Button, Input } from "./ui";

interface AutomotiveSimulatorProps {
  path: string;
  onChange: (path: string) => void;
}

/**
 * The program that answers on the private virtual CAN bus. The live monitor,
 * the UDS scan and any replay that expects a frame run against it; without one
 * the bus is empty, so those panels stay disabled.
 */
export function AutomotiveSimulator({ path, onChange }: AutomotiveSimulatorProps) {
  const { t } = useI18n();
  return (
    <section className="surface-card flex flex-col gap-3" style={{ padding: "var(--space-md)" }}>
      <div className="flex items-center gap-2">
        <Cpu size={17} className="text-accent" />
        <h2 className="text-sm font-semibold">{t("automotive.simulator.title")}</h2>
        <Badge variant="warning">{t("automotive.simulator.untrusted")}</Badge>
      </div>
      <p className="text-12px text-text-secondary">{t("automotive.simulator.description")}</p>
      <div className="flex flex-wrap items-end gap-2">
        <label className="flex min-w-0 flex-1 flex-col gap-1 text-11px text-text-muted">
          {t("automotive.simulator.path")}
          <Input
            mono
            value={path}
            onChange={(event) => onChange(event.target.value)}
            placeholder="tools/ecu.py"
          />
        </label>
        <Button
          variant="outline"
          onClick={() =>
            void pickFile(t("automotive.simulator.select")).then((picked) => {
              if (picked) onChange(picked);
            })
          }
        >
          {t("automotive.simulator.select")}
        </Button>
      </div>
      <p className="text-11px text-text-muted">{t("automotive.simulator.contract")}</p>
    </section>
  );
}

/** Says that a simulator ended while the operation was still using it. */
export function AutomotiveSimulatorEnded({
  outcome,
}: {
  outcome: AutomotiveSimulatorOutcome | null | undefined;
}) {
  const { t } = useI18n();
  if (!outcome || outcome.exit_code === null) return null;
  return (
    <div role="alert" className="flex flex-col gap-1 text-12px text-warning">
      <span>{t("automotive.simulator.ended", { code: outcome.exit_code })}</span>
      {outcome.output_tail && (
        <pre className="max-h-40 overflow-auto rounded-md border border-border bg-surface-primary p-2 text-11px text-text-secondary">
          {outcome.output_tail}
        </pre>
      )}
    </div>
  );
}
