import "../i18n.parityHarness";
import { useI18n } from "../i18nContext";
import { engineDisplayName, otherHarnessEngine } from "../lib/harnessScope";
import type { HarnessReviewItem } from "../types";

/** Says which engine the target's harness was built for and offers to select it. */
export function OtherEngineHarness({ item, target, engine, onSwitch }: {
  item: HarnessReviewItem | null;
  target: string;
  engine: string;
  onSwitch: (engine: string) => void;
}) {
  const { t } = useI18n();
  const built = otherHarnessEngine(item, target, engine);
  if (!item || !built) return null;
  const name = engineDisplayName(built);
  return (
    <div role="status" className="surface-card text-sm flex flex-wrap items-center gap-2" style={{ padding: "var(--space-md)", borderLeft: "3px solid var(--accent)" }}>
      <span className="flex-1 min-w-0">
        {t(item.status === "Promoted" ? "parityHarness.otherEngineApproved" : "parityHarness.otherEngineBuilt", { engine: name, selected: engineDisplayName(engine) })}
      </span>
      <button
        type="button"
        onClick={() => onSwitch(built)}
        className="underline"
        style={{ background: "none", border: "none", color: "var(--accent)", cursor: "pointer", padding: 0 }}
      >
        {t("parityHarness.switchToEngine", { engine: name })}
      </button>
    </div>
  );
}
