import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repo = fileURLToPath(new URL("../..", import.meta.url));

const buildKit = () => {
  const out = mkdtempSync(join(tmpdir(), "oxfuzz-kit-test-"));
  try {
    const archive = execFileSync("bash", ["website/package-sandbox.sh", out], {
      cwd: repo,
      env: { ...process.env, OXFUZZ_KIT_REF: "HEAD" },
      encoding: "utf8",
    }).trim();
    const entries = execFileSync("tar", ["-tzf", archive], { encoding: "utf8" })
      .split("\n")
      .filter(Boolean)
      .map((entry) => entry.replace(/^[^/]+\//, ""));
    const readme = execFileSync("tar", ["-xzOf", archive, "--include=*/README.md"], {
      encoding: "utf8",
    });
    return { entries, readme };
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
};

test("the sandbox kit carries the sidecar build recipe but no built image", () => {
  const { entries, readme } = buildKit();
  for (const path of [
    "scripts/build-scapy-sidecar.sh",
    "sidecars/scapy_automotive/Dockerfile",
    "sidecars/scapy_automotive/LICENSE-DISTRIBUTION.md",
    "sidecars/scapy_automotive/pyproject.toml",
    "sidecars/scapy_automotive/README.md",
    "sidecars/scapy_automotive/requirements.txt",
    "sidecars/scapy_automotive/requirements-can.txt",
    "sidecars/scapy_automotive/src/oxfuzz_scapy_automotive/__main__.py",
  ])
    assert.ok(entries.includes(path), `kit is missing ${path}`);
  assert.ok(
    !entries.some((entry) => entry.startsWith("sidecars/scapy_automotive/tests/")),
    "the sidecar's test suite is not needed to build the image",
  );
  assert.ok(!entries.some((entry) => entry.endsWith(".tar")), "no image archive");
  assert.match(readme, /\.\/scripts\/build-scapy-sidecar\.sh/);
  assert.match(readme, /GPL-2\.0/);
  assert.match(readme, /LICENSE-DISTRIBUTION\.md/);
});

test("the kit README names the version the kit is packaged for", () => {
  const readme = readFileSync(join(repo, "website/sandbox-kit-README.md"), "utf8");
  assert.match(readme, /^# oxfuzz \d+\.\d+\.\d+ sandbox build kit$/m);
});
