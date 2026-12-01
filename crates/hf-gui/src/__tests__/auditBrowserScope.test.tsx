// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ProjectContext } from "../providers/project";
import { AuditView } from "../views/AuditView";

const io = vi.hoisted(() => ({ invoke: vi.fn(), desktop: false }));
vi.mock("../lib", async () => ({
  ...await vi.importActual("../lib"),
  getTransport: () => ({ invoke: io.invoke }),
  isTauriEnvironment: () => io.desktop,
}));

let host: HTMLDivElement;
let root: Root;
async function render(project: string) {
  await act(async () => root.render(<I18nProvider><ProjectContext.Provider value={{
    activeProject: project, recentProjects: [], setActiveProject: () => {}, addRecent: () => {}, removeRecent: () => {}, deleteProjectData: async () => {},
  }}><AuditView /></ProjectContext.Provider></I18nProvider>));
}
const revertRequests = () => io.invoke.mock.calls.filter(([command]) => command === "auto_revert_events");
beforeEach(() => {
  Element.prototype.scrollIntoView = vi.fn();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); localStorage.clear();
  host = document.createElement("div"); document.body.append(host); root = createRoot(host);
  io.invoke.mockReset(); io.invoke.mockImplementation(async () => []); io.desktop = false;
});
afterEach(async () => { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); });

it("reads reverts for one project in the browser, where the server requires it", async () => {
  await render("");
  expect(revertRequests()).toEqual([]);
  await render("/proj");
  expect(revertRequests().at(-1)?.[1]).toEqual({ project: "/proj", limit: 200 });
  expect(host.textContent).not.toContain("All projects");
});

it("still reads every project's reverts in the desktop app", async () => {
  io.desktop = true;
  await render("");
  expect(revertRequests().at(-1)?.[1]).toEqual({ project: undefined, limit: 200 });
});
