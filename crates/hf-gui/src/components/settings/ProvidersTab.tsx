// ---------------------------------------------------------------------------
// ProvidersTab -- provider list + per-provider detail form (mirrors y-agent).
// Controlled: the parsed provider pool (Provider[]) is owned by the SettingsView
// orchestrator and passed via props. The single global "Save Changes" button in
// the header persists it (via set_providers) -- this tab has no Save button.
// ---------------------------------------------------------------------------

import { useState } from "react";
import {
  Plus, Copy, ChevronUp, ChevronDown, X, Eye, EyeOff, CheckCircle2, XCircle, Trash2,
} from "lucide-react";
import { ProviderBrandIcon } from "../common/ProviderBrandIcon";
import { Button } from "../ui/Button";
import { Input } from "../ui/Input";
import { Select } from "../ui/Select";
import { Switch } from "../ui/Switch";
import { SettingsGroup, SettingsItem } from "../ui/SettingsGroup";
import { getTransport } from "../../lib";
import { useI18n } from "../../i18nContext";
import { isSecretHeaderName } from "../../lib/secretFields";
import { normalizeProvider, usesNumCtx, type Provider } from "./providerTypes";
import { applyProviderPreset, providerPreset, providerPresetId, PROVIDER_OPTIONS } from "../../lib/providerPresets";

export type { Provider } from "./providerTypes";


const PROMPT_BASED = ["openai-compat", "custom", "ollama", "ollama-cloud"];


export function ProvidersTab({
  value,
  onChange,
}: {
  value: Provider[];
  onChange: (next: Provider[]) => void;
}) {
  const { t } = useI18n();
  const providers = value;
  const [active, setActive] = useState(0);

  function update(i: number, patch: Partial<Provider>) {
    onChange(providers.map((p, idx) => (idx === i ? { ...p, ...patch } : p)));
  }
  function add() {
    onChange([...providers, normalizeProvider({})]);
    setActive(providers.length);
  }
  function duplicate() {
    const s = providers[active];
    if (!s) return;
    const next = [...providers];
    next.splice(active + 1, 0, { ...s, id: `${s.id}-copy` });
    onChange(next);
    setActive(active + 1);
  }
  function remove(i: number) {
    onChange(providers.filter((_, idx) => idx !== i));
    setActive((a) => Math.max(0, a > i ? a - 1 : Math.min(a, providers.length - 2)));
  }
  function moveUp() {
    if (active <= 0) return;
    const n = [...providers];
    [n[active - 1], n[active]] = [n[active], n[active - 1]];
    onChange(n);
    setActive(active - 1);
  }
  function moveDown() {
    if (active >= providers.length - 1) return;
    const n = [...providers];
    [n[active], n[active + 1]] = [n[active + 1], n[active]];
    onChange(n);
    setActive(active + 1);
  }

  const cur = providers[active];

  return (
    <div className="flex flex-col">
      <div className="flex gap-5">
        {/* Provider list */}
        <div style={{ width: "210px", flexShrink: 0 }}>
          <div className="flex items-center gap-1" style={{ marginBottom: "8px" }}>
            <Button variant="ghost" size="sm" onClick={add}>
              <Plus size={13} /> {t("common.add")}
            </Button>
            <Button variant="icon" size="sm" onClick={duplicate} disabled={providers.length === 0} title={t("common.duplicate")} aria-label={t("common.duplicate")}>
              <Copy size={14} />
            </Button>
            <Button variant="icon" size="sm" onClick={moveUp} disabled={active <= 0} title={t("settings.providers.moveUp")} aria-label={t("settings.providers.moveUp")}>
              <ChevronUp size={14} />
            </Button>
            <Button
              variant="icon"
              size="sm"
              onClick={moveDown}
              disabled={active >= providers.length - 1}
              title={t("settings.providers.moveDown")}
              aria-label={t("settings.providers.moveDown")}
            >
              <ChevronDown size={14} />
            </Button>
          </div>
          <div className="flex flex-col gap-1">
            {providers.map((p, i) => (
              <button
                key={i}
                onClick={() => setActive(i)}
                className="group flex items-center gap-2 rounded-md text-left transition-all duration-150 outline-none"
                style={{
                  padding: "8px 10px",
                  border: `1px solid ${active === i ? "var(--border)" : "transparent"}`,
                  background: active === i ? "var(--surface-active)" : "transparent",
                  cursor: "pointer",
                }}
              >
                <span
                  className="inline-flex items-center justify-center shrink-0"
                  style={{ width: "16px", height: "16px", color: p.enabled ? "var(--text-primary)" : "var(--text-muted)" }}
                >
                  <ProviderBrandIcon type={p.icon || p.provider_type} size={15} />
                </span>
                <span
                  className="text-xs font-mono flex-1 truncate"
                  style={{ opacity: p.enabled ? 1 : 0.5, color: "var(--text-primary)" }}
                >
                  {p.id || t("settings.providers.providerN", { n: i + 1 })}
                </span>
                <span
                  role="button"
                  tabIndex={0}
                  title={t("common.remove")}
                  onClick={(e) => {
                    e.stopPropagation();
                    remove(i);
                  }}
                  className="text-text-muted opacity-0 group-hover:opacity-100 hover:text-[var(--error)] transition-all"
                  style={{ display: "inline-flex" }}
                >
                  <X size={12} />
                </span>
              </button>
            ))}
            {providers.length === 0 && (
              <div className="text-xs text-text-muted" style={{ padding: "8px 10px" }}>
                {t("settings.providers.empty")}
              </div>
            )}
          </div>
        </div>

        {/* Detail form */}
        <div className="flex-1 min-w-0">
          {cur ? (
            <ProviderForm provider={cur} onChange={(patch) => update(active, patch)} />
          ) : (
            <div className="text-text-muted text-sm">{t("settings.providers.noneSelected")}</div>
          )}
        </div>
      </div>
    </div>
  );
}

// Inline key-value editor for custom HTTP headers.
function HeadersEditor({
  headers,
  onChange,
}: {
  headers: Record<string, string>;
  onChange: (next: Record<string, string>) => void;
}) {
  const { t } = useI18n();
  const entries = Object.entries(headers ?? {});

  function setKey(oldKey: string, newKey: string) {
    const next: Record<string, string> = {};
    for (const [k, v] of entries) next[k === oldKey ? newKey : k] = v;
    onChange(next);
  }
  function setVal(key: string, val: string) {
    onChange({ ...headers, [key]: val });
  }
  function removeKey(key: string) {
    const next = { ...headers };
    delete next[key];
    onChange(next);
  }
  function addRow() {
    onChange({ ...headers, "": "" });
  }

  return (
    <div className="flex flex-col gap-1.5">
      {entries.map(([k, v], i) => (
        <div key={i} className="flex items-center gap-1.5">
          <Input aria-label={t("settings.providers.headerName")} className="w-[150px]" value={k} onChange={(e) => setKey(k, e.target.value)} placeholder={t("settings.providers.headerName")} mono />
          <Input
            aria-label={t("settings.providers.headerValue")}
            autoComplete={isSecretHeaderName(k) ? "new-password" : undefined}
            className="w-[180px]"
            type={isSecretHeaderName(k) ? "password" : "text"}
            value={v}
            onChange={(e) => setVal(k, e.target.value)}
            placeholder={t("settings.providers.headerValue")}
            spellCheck={isSecretHeaderName(k) ? false : undefined}
            mono
          />
          <Button variant="icon" size="sm" onClick={() => removeKey(k)} title={t("settings.providers.removeHeader")} aria-label={t("settings.providers.removeHeader")}>
            <Trash2 size={13} />
          </Button>
        </div>
      ))}
      <div>
        <Button variant="ghost" size="sm" onClick={addRow}>
          <Plus size={12} /> {t("settings.providers.addHeader")}
        </Button>
      </div>
    </div>
  );
}

function ProviderForm({ provider, onChange }: { provider: Provider; onChange: (patch: Partial<Provider>) => void }) {
  const { t } = useI18n();
  const [showKey, setShowKey] = useState(false);
  const [testing, setTesting] = useState(false);
  // One probe result bound to the provider snapshot it was started with. The
  // form derives visibility from the *current* provider reference, so a reply
  // (or prior result) that targeted an edited provider is never shown — with no
  // ref or effect, and no timing window for a stale "Connected" to linger.
  const [probe, setProbe] = useState<{ provider: Provider; ok: boolean; msg: string } | null>(null);

  async function test() {
    const snapshot = provider;
    setTesting(true);
    setProbe(null);
    try {
      const msg = await getTransport().invoke<string>("provider_test", { provider: snapshot });
      setProbe({ provider: snapshot, ok: true, msg });
    } catch (e) {
      setProbe({ provider: snapshot, ok: false, msg: String(e) });
    } finally {
      setTesting(false);
    }
  }

  const visibleProbe = probe && probe.provider === provider ? probe : null;
  const testOk = visibleProbe?.ok ?? null;
  const testMsg = visibleProbe?.msg ?? "";

  const effectiveMode = provider.tool_calling_mode || (PROMPT_BASED.includes(provider.provider_type) ? "prompt_based" : "native");
  const isNative = effectiveMode === "native";
  const isAzure = provider.provider_type === "azure";
  const selection = providerPresetId(provider);
  const preset = providerPreset(selection);
  const numOrNull = (s: string): number | null => (s.trim() === "" ? null : Number(s));

  return (
    <div className="flex flex-col">
      <SettingsGroup title={t("settings.providers.identity")}>
        <SettingsItem title={t("settings.providers.enabled")}>
          <div className="flex items-center gap-2">
            <Switch checked={provider.enabled} onChange={(v) => onChange({ enabled: v })} />
            <span className="text-xs" style={{ color: provider.enabled ? "var(--success)" : "var(--text-muted)" }}>
              {provider.enabled ? t("settings.providers.enabled") : t("settings.providers.disabled")}
            </span>
          </div>
        </SettingsItem>
        <SettingsItem title={t("settings.providers.id")}>
          <Input className="w-[260px]" value={provider.id} onChange={(e) => onChange({ id: e.target.value })} placeholder="e.g. openai-main" mono />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.providerType")}>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center justify-center shrink-0" style={{ width: "18px", height: "18px", color: "var(--text-primary)" }}>
              <ProviderBrandIcon type={provider.icon || provider.provider_type} size={17} />
            </span>
            <Select ariaLabel={t("settings.providers.providerType")} value={selection} onChange={(v) => onChange(applyProviderPreset(provider, v))} options={PROVIDER_OPTIONS} className="w-[230px]" />
          </div>
        </SettingsItem>
        <SettingsItem title={t("settings.providers.icon")} description={t("settings.providers.iconDesc")}>
          <Input className="w-[200px]" value={provider.icon ?? ""} onChange={(e) => onChange({ icon: e.target.value || null })} placeholder={t("settings.providers.autoFromType")} mono />
        </SettingsItem>
      </SettingsGroup>
      {preset.helpKey && <p className="mt-0 mb-4 text-sm text-text-secondary">{t(preset.helpKey)}</p>}

      <SettingsGroup title={t("settings.providers.toolCalling")}>
        <SettingsItem
          title={t("settings.providers.toolCallingMode")}
          description={provider.tool_calling_mode ? t("settings.providers.manuallySet") : t("settings.providers.autoDetected", { mode: PROMPT_BASED.includes(provider.provider_type) ? "prompt_based" : "native" })}
        >
          <div className="flex items-center gap-2">
            <Switch checked={isNative} onChange={(v) => onChange({ tool_calling_mode: v ? "native" : "prompt_based" })} />
            <span className="text-xs" style={{ color: isNative ? "var(--accent)" : "var(--text-muted)" }}>
              {isNative ? t("settings.providers.native") : t("settings.providers.promptBased")}
            </span>
          </div>
        </SettingsItem>
      </SettingsGroup>

      <SettingsGroup title={t("settings.providers.connection")}>
        <SettingsItem title={t("settings.providers.modelId")}>
          <Input aria-label={t("settings.providers.modelId")} className="w-[260px]" value={provider.model} onChange={(e) => onChange({ model: e.target.value })} placeholder="e.g. gpt-4o" mono />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.baseUrl")}>
          <Input aria-label={t("settings.providers.baseUrl")} className="w-[260px]" value={provider.base_url ?? ""} onChange={(e) => onChange({ base_url: e.target.value || null })} placeholder={preset.baseUrl || (isAzure ? "https://{resource}.openai.azure.com/openai" : "e.g. https://api.example.ai/v1")} mono />
        </SettingsItem>
        <SettingsItem
          title={t("settings.providers.apiKey")}
          description={provider.api_key_configured && !provider.api_key ? t("settings.providers.hiddenValuePreserved") : undefined}
        >
          <div className="relative w-[260px]">
            <Input aria-label={t("settings.providers.apiKey")} autoComplete="new-password" className="pr-8" type={showKey ? "text" : "password"} value={provider.api_key ?? ""} onChange={(e) => onChange({ api_key: e.target.value || null })} placeholder={provider.api_key_configured && !provider.api_key ? t("settings.providers.configuredUnchanged") : t("settings.providers.directKeyOptional")} spellCheck={false} />
            <button
              type="button"
              onClick={() => setShowKey((s) => !s)}
              title={showKey ? t("settings.providers.hide") : t("settings.providers.reveal")}
              aria-label={showKey ? t("settings.providers.hide") : t("settings.providers.reveal")}
              className="absolute right-2 top-1/2 -translate-y-1/2 text-text-muted hover:text-text-primary transition-colors"
              style={{ background: "transparent", border: "none", cursor: "pointer", display: "inline-flex" }}
            >
              {showKey ? <EyeOff size={14} /> : <Eye size={14} />}
            </button>
          </div>
        </SettingsItem>
        <SettingsItem
          title={t("settings.providers.apiKeyEnv")}
          description={provider.api_key_env_configured && !provider.api_key_env ? t("settings.providers.hiddenValuePreserved") : undefined}
        >
          <Input aria-label={t("settings.providers.apiKeyEnv")} className="w-[260px]" value={provider.api_key_env ?? ""} onChange={(e) => onChange({ api_key_env: e.target.value || null })} placeholder={provider.api_key_env_configured && !provider.api_key_env ? t("settings.providers.configuredUnchanged") : "e.g. OPENAI_API_KEY"} mono />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.httpProtocol")}>
          <Select
            value={provider.http_protocol}
            onChange={(v) => onChange({ http_protocol: v as "http1" | "http2" })}
            options={[
              { value: "http1", label: "HTTP/1.1" },
              { value: "http2", label: "HTTP/2" },
            ]}
            className="w-[140px]"
          />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.testConnection")} description={testMsg || undefined}>
          <div className="flex items-center gap-2">
            {testOk === true && <CheckCircle2 size={15} style={{ color: "var(--success)" }} />}
            {testOk === false && <XCircle size={15} style={{ color: "var(--error)" }} />}
            <Button variant="outline" size="sm" onClick={test} loading={testing}>
              {testing ? t("settings.providers.testing") : t("settings.providers.testConnection")}
            </Button>
          </div>
        </SettingsItem>
      </SettingsGroup>

      {isAzure && (
        <SettingsGroup title="Azure">
          <SettingsItem title={t("settings.providers.resourceName")}>
            <Input className="w-[260px]" value={provider.azure_resource_name ?? ""} onChange={(e) => onChange({ azure_resource_name: e.target.value || null })} placeholder="myresource" mono />
          </SettingsItem>
          <SettingsItem title={t("settings.providers.apiVersion")}>
            <Input className="w-[200px]" value={provider.azure_api_version ?? ""} onChange={(e) => onChange({ azure_api_version: e.target.value || null })} placeholder="2024-10-21" mono />
          </SettingsItem>
          <SettingsItem title={t("settings.providers.deploymentUrls")} description={t("settings.providers.deploymentUrlsDesc")}>
            <Switch checked={provider.azure_use_deployment_urls ?? false} onChange={(v) => onChange({ azure_use_deployment_urls: v })} />
          </SettingsItem>
          <SettingsItem title={t("settings.providers.authMode")}>
            <Select
              value={provider.azure_auth_mode ?? "api_key"}
              onChange={(v) => onChange({ azure_auth_mode: v })}
              options={[
                { value: "api_key", label: t("settings.providers.apiKey") },
                { value: "bearer", label: "Bearer (Entra ID)" },
              ]}
              className="w-[180px]"
            />
          </SettingsItem>
        </SettingsGroup>
      )}

      <SettingsGroup title={t("settings.providers.httpHeaders")}>
        <SettingsItem
          title={t("settings.providers.customHeaders")}
          description={provider.headers_configured && Object.keys(provider.headers).length === 0
            ? t("settings.providers.hiddenHeadersPreserved")
            : t("settings.providers.customHeadersDesc")}
        >
          <HeadersEditor headers={provider.headers} onChange={(h) => onChange({ headers: h })} />
        </SettingsItem>
      </SettingsGroup>

      <SettingsGroup title={t("settings.providers.parameters")}>
        <SettingsItem title={t("settings.providers.tags")}>
          <Input
            className="w-[260px]"
            value={provider.tags.join(", ")}
            onChange={(e) => onChange({ tags: e.target.value.split(",").map((s) => s.trim()).filter(Boolean) })}
            placeholder="general, reasoning, code"
            mono
          />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.capabilities")} description="text, vision, image_generation">
          <Input
            className="w-[260px]"
            value={provider.capabilities.join(", ")}
            onChange={(e) => onChange({ capabilities: e.target.value.split(",").map((s) => s.trim()).filter(Boolean) })}
            placeholder="text"
            mono
          />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.maxConcurrency")}>
          <Input className="w-[100px]" type="number" min={1} value={provider.max_concurrency} onChange={(e) => onChange({ max_concurrency: Number(e.target.value) || 1 })} />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.contextWindow")}>
          <Input className="w-[120px]" type="number" min={1} value={provider.context_window} onChange={(e) => onChange({ context_window: Number(e.target.value) || 128000 })} />
        </SettingsItem>
        {usesNumCtx(provider.provider_type) && (
          <SettingsItem title={t("settings.providers.numCtx")} description={t("settings.providers.numCtxDesc")}>
            <Input aria-label={t("settings.providers.numCtx")} className="w-[120px]" type="number" min={1} value={provider.num_ctx ?? ""} onChange={(e) => onChange({ num_ctx: numOrNull(e.target.value) })} placeholder={t("settings.providers.default")} />
          </SettingsItem>
        )}
        <SettingsItem title={t("settings.providers.temperature")} description={t("settings.providers.temperatureDesc")}>
          <Input className="w-[100px]" type="number" value={provider.temperature ?? ""} onChange={(e) => onChange({ temperature: numOrNull(e.target.value) })} placeholder={t("settings.providers.default")} />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.topP")} description={t("settings.providers.topPDesc")}>
          <Input className="w-[100px]" type="number" value={provider.top_p ?? ""} onChange={(e) => onChange({ top_p: numOrNull(e.target.value) })} placeholder={t("settings.providers.default")} />
        </SettingsItem>
        <SettingsItem title="max_completion_tokens" description={t("settings.providers.maxCompletionTokensDesc")}>
          <Switch checked={provider.use_max_completion_tokens ?? false} onChange={(v) => onChange({ use_max_completion_tokens: v })} />
        </SettingsItem>
      </SettingsGroup>

      <SettingsGroup title={t("settings.providers.cost")}>
        <SettingsItem title={t("settings.providers.costInput")}>
          <Input className="w-[120px]" type="number" min={0} step="0.0001" value={provider.cost_per_1k_input} onChange={(e) => onChange({ cost_per_1k_input: Number(e.target.value) || 0 })} />
        </SettingsItem>
        <SettingsItem title={t("settings.providers.costOutput")}>
          <Input className="w-[120px]" type="number" min={0} step="0.0001" value={provider.cost_per_1k_output} onChange={(e) => onChange({ cost_per_1k_output: Number(e.target.value) || 0 })} />
        </SettingsItem>
      </SettingsGroup>
    </div>
  );
}
