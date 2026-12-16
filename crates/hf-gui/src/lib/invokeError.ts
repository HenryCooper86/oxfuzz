export function formatInvokeError(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (error !== null && typeof error === "object") {
    const value = error as Record<string, unknown>;
    const code = typeof value.code === "string" ? value.code : null;
    const message = typeof value.message === "string"
      ? value.message
      : typeof value.error === "string"
        ? value.error
        : null;
    if (code && message) return `${code}: ${message}`;
    if (message) return message;
    if (code) return code;
  }
  return String(error);
}

/** The classification words the service puts before a reason, and the stage it names. */
const ERROR_LEAD = /^(?:(?:Error|validation error|harness error|sandbox error|engine error|provider error|storage error|internal(?: error)?): |fuzz (?:discover|harness|smoke|promote|campaign) failed: )/;

/**
 * The reason of a failure in plain words: without the stacked classification
 * prefixes, and without the trailing remediation, which names command-line
 * flags. The full text stays available from `formatInvokeError`.
 */
export function plainInvokeError(error: unknown): string {
  let reason = formatInvokeError(error).split("; remediation: ")[0].trim();
  while (ERROR_LEAD.test(reason)) reason = reason.replace(ERROR_LEAD, "");
  if (!reason) return formatInvokeError(error);
  // A reason may begin with a file or symbol name, which keeps its spelling.
  return /^[a-z]+[\s:,]/.test(reason) ? reason[0].toUpperCase() + reason.slice(1) : reason;
}

/** A failure as a view shows it: the plain reason, and the full text when the reason left something out. */
export interface InvokeFailure {
  message: string;
  detail: string | null;
}

/**
 * The first line of a reason. A build tool's output runs over many lines, and
 * a view shows a reason as one paragraph. Output that began on a new line
 * leaves a first line ending in a colon, which takes the next line too.
 */
function firstLine(reason: string): string {
  const lines = reason.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  if (lines.length < 2) return reason;
  return lines[0].endsWith(":") ? `${lines[0]} ${lines[1]}` : lines[0];
}

export function invokeFailure(error: unknown): InvokeFailure {
  const message = firstLine(plainInvokeError(error));
  const full = formatInvokeError(error);
  // The reason may differ from the full text by its capital letter alone.
  const same = full.toLowerCase() === message.toLowerCase();
  return { message, detail: same ? null : full };
}

export function formatRunHistoryError(error: unknown): string {
  return String(error);
}
