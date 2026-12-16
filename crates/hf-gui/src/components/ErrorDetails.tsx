import { useI18n } from "../i18nContext";

/**
 * The full text of a failure, folded away below its plain reason. It keeps
 * what the reason leaves out: the service's classification words and the
 * remediation, which names command-line flags. Renders nothing when the
 * reason already is the full text.
 */
/** A 14px status icon and the gap after it: where a reason beside one starts. */
const BESIDE_ICON_INSET = 22;

export function ErrorDetails({ detail, besideIcon }: {
  detail: string | null | undefined;
  /** The reason above starts after a status icon; line the full text up with it. */
  besideIcon?: boolean;
}) {
  const { t } = useI18n();
  if (!detail) return null;
  return (
    <details className="text-xs" style={besideIcon ? { marginLeft: BESIDE_ICON_INSET } : undefined}>
      <summary className="cursor-pointer text-text-secondary">{t("parity.lang.errorDetails")}</summary>
      <p className="m-0 mt-1 font-mono whitespace-pre-wrap break-words">{detail}</p>
    </details>
  );
}
