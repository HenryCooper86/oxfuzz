// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import App from "../App";
import { useUnsavedWork } from "../providers/unsavedWork";

// Every way out of a view that holds unsaved work asks first, and declining
// leaves the user where they were.

vi.mock("../lib", async () => ({
  ...await vi.importActual("../lib"),
  getTransport: () => ({ invoke: async () => [], listen: async () => () => {} }),
}));
vi.mock("../components/Sidebar", () => ({ Sidebar: () => null }));
vi.mock("../components/Header", () => ({ Header: () => null }));
vi.mock("../components/StatusBar", () => ({ StatusBar: () => null }));
vi.mock("../components/CommandPalette", () => ({ CommandPalette: () => null }));
vi.mock("../components/ProgressPanel", () => ({ ProgressPanel: () => null }));
vi.mock("../components/RecoveryBanner", () => ({
  RecoveryBanner: ({ onReview }: { onReview: (run: { project: string; run_id: string }) => void }) => (
    <button onClick={() => onReview({ project: "/other-project", run_id: "run-1" })}>Review run</button>
  ),
}));
vi.mock("../views/DashboardView", () => ({
  DashboardView: function Dashboard() {
    useUnsavedWork(true);
    return <p>Dashboard with unsaved text</p>;
  },
}));

let host: HTMLDivElement;
let root: Root;

async function click(label: string) {
  const button = [...document.querySelectorAll("button")].find(item => item.textContent === label);
  expect(button, `${label}: ${document.body.textContent}`).toBeTruthy();
  await act(async () => button!.click());
}

beforeEach(async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  localStorage.clear();
  // Setup was put off, so its banner is on every view.
  localStorage.setItem("hf_setup_deferred", "true");
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
  await act(async () => root.render(<App />));
  expect(host.textContent).toContain("Dashboard with unsaved text");
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  localStorage.clear();
  vi.unstubAllGlobals();
});

it("asks before the setup wizard replaces a view with unsaved work", async () => {
  await click("Finish setup");
  expect(document.body.textContent).toContain("Discard unsaved edits?");
  await click("Cancel");
  expect(host.textContent).toContain("Dashboard with unsaved text");
  expect(host.textContent).not.toContain("AI connection");

  await click("Finish setup");
  await click("Discard");
  expect(host.textContent).toContain("AI connection");
});

it("stays in the project when a recovered run is not reviewed after all", async () => {
  await click("Review run");
  expect(document.body.textContent).toContain("Discard unsaved edits?");
  await click("Cancel");
  expect(host.textContent).toContain("Dashboard with unsaved text");
  expect(localStorage.getItem("hf_active_project")).not.toBe("/other-project");

  await click("Review run");
  await click("Discard");
  expect(localStorage.getItem("hf_active_project")).toBe("/other-project");
  expect(host.textContent).not.toContain("Dashboard with unsaved text");
});
