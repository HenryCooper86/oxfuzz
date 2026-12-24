// @vitest-environment jsdom
import { act, useEffect } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { I18nContext } from "../i18nContext";
import { ConfirmContext, type ConfirmOptions } from "../providers/confirm";
import { UnsavedWorkProvider } from "../providers/UnsavedWorkContext";
import { useConfirmLeave, useUnsavedWork } from "../providers/unsavedWork";

let host: HTMLDivElement;
let root: Root;
let asked: ConfirmOptions[];
let answer: boolean;
let leave: () => Promise<boolean>;

function Holder({ unsaved }: { unsaved: boolean }) {
  useUnsavedWork(unsaved);
  return null;
}

function Probe() {
  const confirmLeave = useConfirmLeave();
  useEffect(() => {
    leave = confirmLeave;
  }, [confirmLeave]);
  return null;
}

async function render(holders: boolean[]) {
  await act(async () => root.render(
    <I18nContext.Provider value={{ locale: "en", setLocale: () => {}, t: key => key }}>
      <ConfirmContext.Provider value={(options) => { asked.push(options); return Promise.resolve(answer); }}>
        <UnsavedWorkProvider>
          {holders.map((unsaved, index) => <Holder key={index} unsaved={unsaved} />)}
          <Probe />
        </UnsavedWorkProvider>
      </ConfirmContext.Provider>
    </I18nContext.Provider>,
  ));
}

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  asked = [];
  answer = false;
  host = document.createElement("div");
  document.body.append(host);
  root = createRoot(host);
});

afterEach(async () => {
  await act(async () => root.unmount());
  host.remove();
  vi.unstubAllGlobals();
});

it("lets a view be left without a question when nothing unsaved is held", async () => {
  await render([false]);
  expect(await leave()).toBe(true);
  expect(asked).toEqual([]);
});

it("asks once before unsaved work is left, and reports the answer", async () => {
  await render([true, true]);
  expect(await leave()).toBe(false);
  answer = true;
  expect(await leave()).toBe(true);
  expect(asked.map(options => options.title)).toEqual(["unsaved.discardTitle", "unsaved.discardTitle"]);
  expect(asked[0].danger).toBe(true);
});

it("stops asking when the work is saved or its view is gone", async () => {
  await render([true]);
  await render([false]);
  expect(await leave()).toBe(true);
  await render([true]);
  await render([]);
  expect(await leave()).toBe(true);
  expect(asked).toEqual([]);
});

it("lets a view be left when no provider is mounted", async () => {
  await act(async () => root.render(<><Holder unsaved /><Probe /></>));
  expect(await leave()).toBe(true);
});
