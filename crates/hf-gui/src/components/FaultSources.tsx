import { useI18n } from "../i18nContext";
import type { SourceExcerpt } from "../types";

const EXCERPT_LABELS = { access: "triage.sourceAccess", allocation: "triage.sourceAllocation", free: "triage.sourceFree" } as const;

/** The project's own source at each point of a fault, with the named line marked. */
export function FaultSources({ excerpts }: { excerpts: SourceExcerpt[] }) {
  const { t } = useI18n();
  return <>{excerpts.map((excerpt) => <div key={`${excerpt.site}:${excerpt.file}:${excerpt.line}`} data-testid="fault-source">
    <div className="text-xs text-text-muted mb-1">{t(EXCERPT_LABELS[excerpt.site])} <span className="font-mono">{excerpt.file}:{excerpt.line}</span></div>
    <pre className="text-xs text-text-secondary font-mono p-2 rounded-md m-0" style={{ background: "var(--surface-code)", whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
      {excerpt.text.split("\n").map((text, index) => {
        const line = excerpt.first_line + index;
        const named = line === excerpt.line;
        return <div key={line} aria-current={named ? "location" : undefined} style={named ? { background: "var(--error-subtle)" } : undefined}>{String(line).padStart(5)}  {text}</div>;
      })}
    </pre>
  </div>)}</>;
}
