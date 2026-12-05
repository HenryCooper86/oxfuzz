import { describe, expect, it } from "vitest";
import { createHttpTransport } from "../lib/httpTransport";

describe("web-mode run options", () => {
  it.each(["harness_draft", "harness_compile"])("sends the %s build options unchanged", async (command) => {
    const bodies: unknown[] = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify({}), { status: 200 });
    }) as typeof fetch;
    try {
      const build = { sanitizer: "undefined", cmplog: true, persistent: true };
      await createHttpTransport().invoke(command, { project: "/p", target: "t", engine: "afl++", build });
      expect(bodies).toEqual([{ project: "/p", target: "t", engine: "afl++", build }]);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });

  it("sends the Run view options as top-level REST fields", async () => {
    const bodies: unknown[] = [];
    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (_url: RequestInfo | URL, init?: RequestInit) => {
      bodies.push(JSON.parse(String(init?.body)));
      return new Response(JSON.stringify({ error: "refused" }), {
        status: 400,
        headers: { "content-type": "application/json" },
      });
    }) as typeof fetch;
    try {
      const transport = createHttpTransport();
      await expect(transport.invoke("run_fuzzer", {
        project: "/tmp/project",
        target: "parse_entry",
        engine: "afl++",
        duration: 60,
        seed: "18446744073709551615",
        options: {
          cpus: 2,
          timeoutMs: 500,
          resume: true,
          sanitizer: "address",
          cmplog: true,
          ai: "off",
        },
      })).rejects.toThrow();
      expect(bodies).toEqual([{
        project: "/tmp/project",
        target: "parse_entry",
        engine: "afl++",
        duration_secs: 60,
        seed: "18446744073709551615",
        cpus: 2,
        timeout_ms: 500,
        resume: true,
        sanitizer: "address",
        cmplog: true,
        ai: "off",
      }]);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
