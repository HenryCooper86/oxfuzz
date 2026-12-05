import { describe, expect, it } from "vitest";
import { isSecretHeaderName } from "../lib/secretFields";

describe("secret field detection", () => {
  it("masks standard and vendor-specific authentication headers", () => {
    expect(isSecretHeaderName("Authorization")).toBe(true);
    expect(isSecretHeaderName("Proxy-Authorization")).toBe(true);
    expect(isSecretHeaderName("X-API-Key")).toBe(true);
    expect(isSecretHeaderName("api-key")).toBe(true);
    expect(isSecretHeaderName("Content-Type")).toBe(false);
    expect(isSecretHeaderName("X-Request-ID")).toBe(false);
  });
});
