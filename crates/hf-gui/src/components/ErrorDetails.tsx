import { useI18n } from "../i18nContext";

/**
 * The full text of a failure, folded away below its plain reason. It keeps
 * what the reason leaves out: the service's classification words and the
 * remediation, which names command-line flags. Renders nothing when the
 * reason already is the full text.
 */
export function ErrorDetails({ detail }: { detail: string | null | undefined }) {
  const { t } = useI18n();
  if (!detail) return null;
  return (
    <details className="text-xs">
      <summary className="cursor-pointer text-text-secondary">{t("parity.lang.errorDetails")}</summary>
      <p className="m-0 mt-1 font-mono whitespace-pre-wrap break-words">{detail}</p>
    </details>
  );
}
