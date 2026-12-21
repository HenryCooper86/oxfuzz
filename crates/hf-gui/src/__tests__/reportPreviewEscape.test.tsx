// @vitest-environment jsdom
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { I18nProvider } from "../i18n";
import { ReportPreview } from "../components/ReportPreview";

vi.mock("../components/Mermaid", () => ({ Mermaid: () => null }));

let host: HTMLDivElement; let root: Root;
beforeEach(() => { vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); host = document.createElement("div"); document.body.append(host); root = createRoot(host); });
afterEach(async () => { await act(async () => root.unmount()); host.remove(); vi.unstubAllGlobals(); });

it("closes the report preview on Escape", async () => {
  const onClose = vi.fn();
  await act(async () => root.render(<I18nProvider><ReportPreview markdown="# Report" onClose={onClose} onExport={() => {}} formats={["md"]} /></I18nProvider>));
  expect(document.body.querySelector('[role="dialog"]')).not.toBeNull();
  await act(async () => { document.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true })); });
  expect(onClose).toHaveBeenCalledTimes(1);
});

// The views render inside the main panel, whose stacking order is below the
// floating sidebar: a preview mounted there had its left edge painted over.
it("mounts the report preview on the document body, outside the view that opened it", async () => {
  await act(async () => root.render(<I18nProvider><ReportPreview markdown="# Report" onClose={() => {}} onExport={() => {}} formats={["md"]} /></I18nProvider>));
  const dialog = document.body.querySelector('[role="dialog"]');
  expect(dialog).not.toBeNull();
  expect(host.contains(dialog)).toBe(false);
  expect(dialog?.parentElement?.parentElement).toBe(document.body);
});

it("removes the report preview from the document body when it closes", async () => {
  await act(async () => root.render(<I18nProvider><ReportPreview markdown="# Report" onClose={() => {}} onExport={() => {}} formats={["md"]} /></I18nProvider>));
  await act(async () => root.render(<I18nProvider><span /></I18nProvider>));
  expect(document.body.querySelector('[role="dialog"]')).toBeNull();
});

// A full-screen layer under the export menu took the first click on anything
// else in the preview: Copy only closed the menu. A press outside the menu
// closes it and still reaches what was pressed.
it("closes the export menu on a press outside it without a layer that takes the click", async () => {
  await act(async () => root.render(<I18nProvider><ReportPreview markdown="# Report" onClose={() => {}} onExport={() => {}} formats={["md", "html"]} /></I18nProvider>));
  const exportButton = document.body.querySelector<HTMLButtonElement>('[aria-haspopup="listbox"]')!;
  await act(async () => exportButton.click());
  const menu = document.body.querySelector('[role="listbox"]');
  expect(menu).not.toBeNull();
  const covering = [...document.body.querySelectorAll<HTMLElement>(".fixed.inset-0")].filter((el) => el.getAttribute("role") !== "dialog" && !el.querySelector('[role="dialog"]') && !el.contains(menu));
  expect(covering.map((el) => el.outerHTML.slice(0, 80))).toEqual([]);
  const body = document.body.querySelector('[role="dialog"] .markdown-body')!;
  await act(async () => { body.dispatchEvent(new Event("pointerdown", { bubbles: true })); });
  expect(document.body.querySelector('[role="listbox"]')).toBeNull();
});
