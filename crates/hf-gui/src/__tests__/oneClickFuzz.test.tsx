// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { OneClickFuzz, type OneClickApi } from "../components/OneClickFuzz";
import { I18nProvider } from "../i18n";
import { onHarnessReplaced } from "../lib/events";

// One-click fuzzing stops at the human approval: preparation carries only the
// smoke-test consent, and a run starts only after that exact harness is approved.
const mocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  project: "/proj",
  stage: undefined as undefined | ((payload: unknown) => void),
  log: undefined as undefined | ((payload: unknown) => void),
  runFuzzer: vi.fn(async () => ({ crashes: 0, cancelled: false })),
  setTarget: vi.fn(), setEngine: vi.fn(), setLang: vi.fn(), markDone: vi.fn(), markSkipped: vi.fn(),
}));
vi.mock("../lib", () => ({
  getTransport: () => ({
    invoke: mocks.invoke,
    listen: async (event: string, handler: (e: { payload: unknown }) => void) => {
      if (event === "fuzz:stage") mocks.stage = payload => handler({ payload });
      if (event === "fuzz:log") mocks.log = payload => handler({ payload });
      return () => {
        if (event === "fuzz:stage") mocks.stage = undefined;
        if (event === "fuzz:log") mocks.log = undefined;
      };
    },
  }),
}));
vi.mock("../providers/project", () => ({ useProject: () => ({ activeProject: mocks.project }) }));
vi.mock("../providers/target", () => ({ useTarget: () => ({ setTarget: mocks.setTarget, setEngine: mocks.setEngine, setLang: mocks.setLang }) }));
vi.mock("../providers/pipeline", () => ({ usePipeline: () => ({ markDone: mocks.markDone, markSkipped: mocks.markSkipped }) }));
vi.mock("../providers/runOutput", () => ({ useRunOutput: () => ({ runFuzzer: mocks.runFuzzer }) }));
vi.mock("../hooks/useFuzzingSettings", () => ({ useFuzzingSettings: () => ({ settings: { default_engine: "libfuzzer", default_duration_secs: 600 } }) }));

let host: HTMLDivElement; let root: Root; let api: OneClickApi | null; const open = vi.fn();
const flush = async () => act(async () => { for (let i = 0; i < 6; i++) await Promise.resolve(); });
const button = (label: string) => [...host.querySelectorAll("button")].find(b => b.textContent?.trim() === label);
beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  for (const fn of [mocks.invoke, mocks.runFuzzer, mocks.setTarget, mocks.setEngine, mocks.setLang, mocks.markDone, mocks.markSkipped, open]) fn.mockClear();
  api = null;
  sessionStorage.clear();
  mocks.project = "/proj";
  host = document.createElement("div"); document.body.append(host); root = createRoot(host);
  await act(async () => root.render(<I18nProvider><OneClickFuzz onOpen={open} apiRef={(value) => { api = value; }} /></I18nProvider>));
});
afterEach(async () => { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("prepares, stops at approval, and starts one run only after that harness is approved", async () => {
  let finish!: (value: unknown) => void;
  const replaced: unknown[] = [];
  const stopListening = onHarnessReplaced(scope => replaced.push(scope));
  mocks.invoke.mockImplementation((command: string) => command === "fuzz_prepare" ? new Promise(resolve => { finish = resolve; }) : Promise.resolve(null));
  expect(host.textContent).toContain("10 min");
  await act(async () => button("Fuzz this project")!.click());
  expect(mocks.invoke).toHaveBeenCalledWith("fuzz_prepare", { project: "/proj" });
  await act(async () => mocks.stage!({ stage: "smoke", target: "parse_number", engine: "libfuzzer", reused: false }));
  expect(host.textContent).toContain("Smoke-test the harness in the sandbox");
  await act(async () => finish({ target: "parse_number", lang: "C", engine: "libfuzzer", harness_reused: false, repairs_used: 0, smoke_repairs: 0 }));
  await flush();
  expect(mocks.setTarget).toHaveBeenCalledWith("parse_number");
  expect(mocks.setLang).toHaveBeenCalledWith("c");
  expect(mocks.markDone).toHaveBeenCalledWith("discover", "/proj");
  expect(open).toHaveBeenCalledWith("harness");
  // The Harness view may still hold an older draft for this target; it is told
  // which scope now has a new revision so the review shows what was built.
  expect(replaced).toEqual([{ project: "/proj", target: "parse_number", engine: "libfuzzer" }]);
  stopListening();
  expect(host.textContent).toContain("approve it to start a 10 min run");
  expect(mocks.runFuzzer).not.toHaveBeenCalled();

  // Approval of a different target does nothing.
  await act(async () => api!.approved({ project: "/proj", target: "other", engine: "libfuzzer" }));
  expect(mocks.runFuzzer).not.toHaveBeenCalled();
  await act(async () => api!.approved({ project: "/proj", target: "parse_number", engine: "libfuzzer" }));
  await flush();
  expect(mocks.runFuzzer).toHaveBeenCalledWith({ project: "/proj", target: "parse_number", engine: "libfuzzer", duration: 600 });
  expect(open).toHaveBeenCalledWith("run");
  expect(host.textContent).toContain("Started a 10 min run of parse_number");
  // The run this action started completes the Run stage, as a run started
  // from the Run step does; a crash-free run leaves nothing to triage.
  expect(mocks.markDone).toHaveBeenCalledWith("run", "/proj");
  expect(mocks.markSkipped).toHaveBeenCalledWith("triage", "/proj");
});

it("still starts the run when the page was reloaded before the approval", async () => {
  mocks.invoke.mockResolvedValue({ target: "parse_number", lang: "C", engine: "libfuzzer", harness_reused: false, repairs_used: 0, smoke_repairs: 0 });
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  expect(host.textContent).toContain("approve it to start a 10 min run");
  // A reload: the component starts over, the tab's session storage stays.
  // It used to come back idle, so the promised run never started.
  await act(async () => root.unmount());
  root = createRoot(host);
  await act(async () => root.render(<I18nProvider><OneClickFuzz onOpen={open} apiRef={(value) => { api = value; }} /></I18nProvider>));
  expect(host.textContent).toContain("approve it to start a 10 min run");
  expect(mocks.runFuzzer).not.toHaveBeenCalled();
  await act(async () => api!.approved({ project: "/proj", target: "parse_number", engine: "libfuzzer" }));
  await flush();
  expect(mocks.runFuzzer).toHaveBeenCalledWith({ project: "/proj", target: "parse_number", engine: "libfuzzer", duration: 600 });
  // Once started, a later reload does not wait for an approval again.
  await act(async () => root.unmount());
  root = createRoot(host);
  await act(async () => root.render(<I18nProvider><OneClickFuzz onOpen={open} apiRef={(value) => { api = value; }} /></I18nProvider>));
  expect(host.textContent).not.toContain("approve it to start a 10 min run");
});

it("does not carry a pending approval over to another project", async () => {
  mocks.invoke.mockResolvedValue({ target: "parse_number", lang: "C", engine: "libfuzzer", harness_reused: false, repairs_used: 0, smoke_repairs: 0 });
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  mocks.project = "/other";
  await act(async () => root.unmount());
  root = createRoot(host);
  await act(async () => root.render(<I18nProvider><OneClickFuzz onOpen={open} apiRef={(value) => { api = value; }} /></I18nProvider>));
  expect(host.textContent).not.toContain("approve it to start a 10 min run");
});

it("asks before running when the target already had an approved harness", async () => {
  mocks.invoke.mockResolvedValue({ target: "parse_number", lang: "Cpp", engine: "afl++", harness_reused: true, repairs_used: 0, smoke_repairs: 0 });
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  expect(mocks.setLang).toHaveBeenCalledWith("cpp");
  expect(host.textContent).toContain("parse_number already has an approved harness");
  expect(mocks.runFuzzer).not.toHaveBeenCalled();
  await act(async () => button("Start a 10 min run")!.click());
  await flush();
  expect(mocks.runFuzzer).toHaveBeenCalledWith({ project: "/proj", target: "parse_number", engine: "afl++", duration: 600 });
});

it("presents a crash found by the smoke test as a finding to review, not as a failure", async () => {
  const replaced: unknown[] = [];
  const stopListening = onHarnessReplaced(scope => replaced.push(scope));
  mocks.invoke.mockResolvedValue({ target: "parse_number", lang: "C", engine: "libfuzzer", harness_reused: false, repairs_used: 0, smoke_repairs: 0, smoke_crashes: 2 });
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  stopListening();
  // The compiled revision and its crash evidence are retained; approving it
  // with known findings is the person's decision, so the review must show it.
  expect(replaced).toEqual([{ project: "/proj", target: "parse_number", engine: "libfuzzer" }]);
  expect(open).toHaveBeenCalledWith("harness");
  expect(host.textContent).toContain("smoke test of parse_number already found 2 crashing inputs");
  expect(host.textContent).toContain("Approve with Known Findings");
  expect(host.textContent).not.toContain("Could not prepare the project");
  expect(host.querySelector('[data-step-status="failed"]')).toBeNull();
  expect(mocks.runFuzzer).not.toHaveBeenCalled();
  // The known-findings approval is still an approval of that exact scope.
  await act(async () => api!.approved({ project: "/proj", target: "parse_number", engine: "libfuzzer" }));
  await flush();
  expect(mocks.runFuzzer).toHaveBeenCalledWith({ project: "/proj", target: "parse_number", engine: "libfuzzer", duration: 600 });
});

it("shows the built revision for review when preparation fails after its smoke test ran", async () => {
  let fail!: (error: Error) => void;
  const replaced: unknown[] = [];
  const stopListening = onHarnessReplaced(scope => replaced.push(scope));
  mocks.invoke.mockImplementation((command: string) => command === "fuzz_prepare" ? new Promise((_resolve, reject) => { fail = reject; }) : Promise.resolve(null));
  await act(async () => button("Fuzz this project")!.click());
  await act(async () => mocks.stage!({ stage: "smoke", target: "parse_number", engine: "libfuzzer", reused: false }));
  await act(async () => fail(new Error("fuzz smoke failed for 'parse_number': no fuzzer activity")));
  await flush();
  stopListening();
  expect(replaced).toEqual([{ project: "/proj", target: "parse_number", engine: "libfuzzer" }]);
  expect(mocks.setTarget).toHaveBeenCalledWith("parse_number");
  expect(open).toHaveBeenCalledWith("harness");
  expect(host.textContent).toContain("no fuzzer activity");
});

it("leaves the harness review alone when preparation fails before a build", async () => {
  const replaced: unknown[] = [];
  const stopListening = onHarnessReplaced(scope => replaced.push(scope));
  mocks.invoke.mockRejectedValue(new Error("no provider configured"));
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  stopListening();
  expect(replaced).toEqual([]);
  expect(open).not.toHaveBeenCalled();
});

it("shows a preparation failure", async () => {
  mocks.invoke.mockRejectedValue(new Error("fuzz smoke failed for 'parse': hollow pass"));
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  expect(host.textContent).toContain("hollow pass");
  expect(button("Fuzz this project")).toBeTruthy();
});

const step = (target: string, value: Record<string, unknown>) => ({ stage: "harness", target, reused: false, step: value });
const rows = () => [...host.querySelectorAll("[data-step-status]")].map(row => `${row.getAttribute("data-step-status")}: ${row.textContent}`);

it("lists each preparation step with its time and streams the build log", async () => {
  let now = 0;
  vi.spyOn(Date, "now").mockImplementation(() => now);
  mocks.invoke.mockImplementation(() => new Promise(() => {}));
  await act(async () => button("Fuzz this project")!.click());
  await act(async () => mocks.stage!({ stage: "discover", target: null, reused: false }));
  now = 2_000;
  await act(async () => mocks.stage!({ stage: "harness", target: "parse_number", reused: false }));
  await act(async () => mocks.stage!(step("parse_number", { kind: "drafting" })));
  now = 30_000;
  await act(async () => mocks.stage!(step("parse_number", { kind: "compiling", attempt: 1 })));
  await act(async () => mocks.log!({ line: "harness.c:4:1: error: unknown type name 'uint8_t'" }));
  now = 35_000;
  await act(async () => mocks.stage!(step("parse_number", { kind: "compile_failed", attempt: 1 })));
  await act(async () => mocks.stage!(step("parse_number", { kind: "repairing", repair: 1, max: 2 })));
  now = 95_000;
  await act(async () => mocks.stage!(step("parse_number", { kind: "compiling", attempt: 2 })));

  expect(rows()).toEqual([
    "done: Find the most promising target2s",
    "done: Draft a harness for parse_number28s",
    "failed: Compile attempt 15s",
    "done: Repair 1 of 2 from the compiler output1m 00s",
    "running: Compile attempt 20s",
  ]);
  const log = host.querySelector("pre")?.closest("details");
  expect(log?.open).toBe(false);
  expect(log?.textContent).toContain("Build log (1 line)");
  expect(log?.textContent).toContain("unknown type name 'uint8_t'");
});

it("keeps the steps and opens the build log when preparation fails", async () => {
  let fail!: (error: unknown) => void;
  mocks.invoke.mockImplementation(() => new Promise((_, reject) => { fail = reject; }));
  await act(async () => button("Fuzz this project")!.click());
  await act(async () => mocks.stage!(step("main", { kind: "compiling", attempt: 1 })));
  await act(async () => mocks.log!({ line: "multiple definition of `main'" }));
  await act(async () => fail(new Error("harness for 'main' failed to build")));
  await flush();

  expect(rows()).toEqual(["failed: Compile attempt 10s"]);
  expect(host.querySelector("pre")?.closest("details")?.open).toBe(true);
  expect(host.textContent).toContain("multiple definition of `main'");
  expect(host.textContent).toContain("failed to build");
});

const render = async () => act(async () => root.render(<I18nProvider><OneClickFuzz onOpen={open} apiRef={(value) => { api = value; }} /></I18nProvider>));

it("starts fresh for another project instead of showing the last one's result", async () => {
  mocks.invoke.mockResolvedValue({ target: "output", lang: "C", engine: "libfuzzer", harness_reused: false, repairs_used: 0, smoke_repairs: 0, smoke_crashes: 1 });
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  expect(host.textContent).toContain("already found 1 crash");
  expect(button("Fuzz this project")).toBeUndefined();

  mocks.project = "/other";
  await render();
  expect(host.textContent).not.toContain("already found 1 crash");
  expect(button("Fuzz this project")).toBeTruthy();
});

it("leaves another project's selection alone when an earlier preparation finishes", async () => {
  let finish!: (value: unknown) => void;
  mocks.invoke.mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  await act(async () => button("Fuzz this project")!.click());
  mocks.project = "/other";
  await render();
  await act(async () => finish({ target: "output", lang: "C", engine: "libfuzzer", harness_reused: false, repairs_used: 0, smoke_repairs: 0 }));
  await flush();
  expect(mocks.setTarget).not.toHaveBeenCalled();
  expect(mocks.markDone).not.toHaveBeenCalled();
  expect(open).not.toHaveBeenCalled();
});

it("leaves the Run and Triage stages alone when the run was stopped before finding anything", async () => {
  mocks.invoke.mockResolvedValue({ target: "parse_number", lang: "C", engine: "libfuzzer", harness_reused: false, repairs_used: 0, smoke_repairs: 0 });
  mocks.runFuzzer.mockResolvedValueOnce({ crashes: 0, cancelled: true });
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  await act(async () => api!.approved({ project: "/proj", target: "parse_number", engine: "libfuzzer" }));
  await flush();
  expect(mocks.runFuzzer).toHaveBeenCalled();
  expect(mocks.markDone).not.toHaveBeenCalledWith("run", "/proj");
  expect(mocks.markSkipped).not.toHaveBeenCalledWith("triage", "/proj");
});

it("still leads on to triage when a stopped run had already found crashes", async () => {
  mocks.invoke.mockResolvedValue({ target: "parse_number", lang: "C", engine: "libfuzzer", harness_reused: false, repairs_used: 0, smoke_repairs: 0 });
  mocks.runFuzzer.mockResolvedValueOnce({ crashes: 2, cancelled: true });
  await act(async () => button("Fuzz this project")!.click());
  await flush();
  await act(async () => api!.approved({ project: "/proj", target: "parse_number", engine: "libfuzzer" }));
  await flush();
  expect(mocks.markDone).toHaveBeenCalledWith("run", "/proj");
  expect(mocks.markSkipped).not.toHaveBeenCalledWith("triage", "/proj");
});
