const SECRET_HEADER_NAMES = new Set([
  "api-key",
  "authorization",
  "authentication",
  "proxy-authorization",
  "x-api-key",
  "x-auth-token",
]);

/** Return whether an HTTP header value normally carries authentication material. */
export function isSecretHeaderName(name: string): boolean {
  const normalized = name.trim().toLowerCase();
  return SECRET_HEADER_NAMES.has(normalized)
    || normalized.endsWith("-api-key")
    || normalized.endsWith("-auth-token");
}
