// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { act, useState } from "react";
import { createRoot } from "react-dom/client";
import { expect, it, vi } from "vitest";
import { useListboxNav } from "../hooks/useListboxNav";

function Menu() {
  const [open, setOpen] = useState(false);
  const { triggerRef, menuRef } = useListboxNav(open, () => setOpen(false));
  return (
    <div>
      <button ref={triggerRef} onClick={() => setOpen((o) => !o)}>trigger</button>
      {open && <div ref={menuRef} role="listbox"><button role="option" aria-selected>one</button></div>}
      <button id="elsewhere">elsewhere</button>
    </div>
  );
}

const press = (el: Element) => el.dispatchEvent(new MouseEvent("pointerdown", { bubbles: true }));

it("closes on a press outside without a full-screen catcher, and keeps its own presses", async () => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const host = document.createElement("div");
  document.body.append(host);
  const root = createRoot(host);
  try {
    await act(async () => root.render(<Menu />));
    await act(async () => host.querySelector<HTMLButtonElement>("button")!.click());
    expect(host.querySelector('[role="listbox"]')).not.toBeNull();
    await act(async () => press(host.querySelector('[role="option"]')!));
    expect(host.querySelector('[role="listbox"]')).not.toBeNull();
    await act(async () => press(host.querySelector("#elsewhere")!));
    expect(host.querySelector('[role="listbox"]')).toBeNull();
  } finally {
    await act(async () => root.unmount());
    host.remove();
    vi.unstubAllGlobals();
  }
});

it("no longer puts a click-catcher over the sidebar behind the chat menus", () => {
  const chat = readFileSync(resolve(__dirname, "../views/ChatView.tsx"), "utf8");
  expect(chat).not.toContain('className="fixed inset-0" style={{ zIndex: 40 }}');
});

it("keeps the approval prompt above every other overlay", () => {
  const prompt = readFileSync(resolve(__dirname, "../components/ApprovalPrompt.tsx"), "utf8");
  expect(prompt).toContain("zIndex: 10000");
});
