// @vitest-environment jsdom

import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { I18nContext } from "../i18nContext";
import { IntegrationsTab } from "../components/settings/IntegrationsTab";
import { defectDojoDraftFromPublic, type DefectDojoPublicConfig } from "../lib/integrationSettings";

const mocks = vi.hoisted(() => ({ desktop: false }));

vi.mock("../lib", () => ({
  getTransport: () => ({ invoke: vi.fn() }),
  isTauriEnvironment: () => mocks.desktop,
}));

(globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

const i18n = { locale: "en" as const, setLocale: () => undefined, t: (key: string) => key };

const dojoPublic: DefectDojoPublicConfig = {
  url: "https://dojo.example.test",
  api_token_configured: true,
  api_token_env_configured: false,
  verify_tls: true,
  product_name: null,
  product_type_name: null,
  engagement_name: null,
  auto_create: true,
  reimport: true,
  lifecycle: {
    autostart: false,
    compose_project: { configured: false, value: null },
    compose_files_configured: true,
    startup_timeout_secs: null,
  },
};

describe("DefectDojo compose files in the settings tab", () => {
  let container: HTMLDivElement;
  let root: Root;

  beforeEach(() => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
  });

  afterEach(() => {
    act(() => root.unmount());
    container.remove();
  });

  function composeFilesItem() {
    const item = Array.from(container.querySelectorAll(".settings-item")).find(
      (element) => element.textContent?.startsWith("settings.integrations.composeFiles"),
    );
    expect(item).toBeTruthy();
    return item!;
  }

  function render() {
    act(() => {
      root.render(
        <I18nContext.Provider value={i18n}>
          <IntegrationsTab value={defectDojoDraftFromPublic(dojoPublic)} onChange={() => undefined} />
        </I18nContext.Provider>,
      );
    });
  }

  it("shows them read-only in the browser, where the server refuses a change", () => {
    mocks.desktop = false;
    render();
    const item = composeFilesItem();
    expect(item.textContent).toContain("settings.integrations.composeFilesDesktopOnly");
    expect(item.textContent).toContain("settings.protected.configured");
    expect(item.querySelectorAll("button")).toHaveLength(0);
  });

  it("shows the compose project read-only in the browser as well", () => {
    mocks.desktop = false;
    render();
    const item = Array.from(container.querySelectorAll(".settings-item")).find(
      (element) => element.textContent?.startsWith("settings.integrations.composeProject"),
    );
    expect(item).toBeTruthy();
    expect(item!.textContent).toContain("settings.integrations.composeProjectDesktopOnly");
    expect(item!.querySelectorAll("button")).toHaveLength(0);
    expect(item!.querySelectorAll("input")).toHaveLength(0);
  });

  it("keeps them editable in the desktop app", () => {
    mocks.desktop = true;
    render();
    const item = composeFilesItem();
    expect(item.textContent).not.toContain("settings.integrations.composeFilesDesktopOnly");
    const buttons = Array.from(item.querySelectorAll("button")).map((button) => button.textContent);
    expect(buttons).toContain("settings.protected.replace");
  });
});
