// Observability panel -- live system state (providers, agent pool, memory).
//
// Ported from y-agent's panel, re-typed to oxfuzz's `system_snapshot` command:
// per-provider health + usage (concurrency, requests/errors, tokens, cost),
// the agent pool, and runtime memory counters. Polls every 5s. Rendered inside
// the app's PanelShell (which supplies the title/close chrome).

import { useCallback, useState } from "react";
import { Server, Bot, ChevronDown, ChevronRight } from "lucide-react";
import { usePolledResource } from "../../hooks/usePolledResource";
import { Button } from "../ui/Button";
import { getTransport } from "../../lib";
import { formatCost } from "../../lib/cost";
import { useI18n } from "../../i18nContext";
import "./ObservabilityPanel.css";

interface ProviderSnapshot {
  id: string;
  model: string;
  tags: string[];
  is_frozen: boolean;
  active_requests: number;
  max_concurrency: number;
  total_requests: number;
  total_errors: number;
  error_rate: number;
  total_input_tokens: number;
  total_output_tokens: number;
  estimated_cost_usd: number;
}
interface AgentInstanceSnapshot {
  instance_id: string;
  agent_name: string;
  state: string;
}
interface AgentPoolSnapshot {
  active_instances: number;
  registered_definitions: number;
  total_instances: number;
  instances: AgentInstanceSnapshot[];
}
interface MemorySnapshot {
  pending_runs: number;
  interrupted_runs: number;
  llm_calls: number;
  targets: number;
  crashes: number;
}
interface SystemSnapshot {
  providers: ProviderSnapshot[];
  agents: AgentPoolSnapshot;
  memory: MemorySnapshot;
}

const n = (v: number) => v.toLocaleString();

function ProviderCard({ p, onThawed }: { p: ProviderSnapshot; onThawed: () => void }) {
  const { t } = useI18n();
  const [thawing, setThawing] = useState(false);
  const [thawError, setThawError] = useState<string | null>(null);
  async function thaw() {
    setThawing(true);
    setThawError(null);
    try {
      await getTransport().invoke("thaw_provider", { providerId: p.id });
      onThawed();
    } catch (e) {
      setThawError(t("obs.thawFailed", { id: p.id, error: String(e) }));
    } finally {
      setThawing(false);
    }
  }
  const pct = p.max_concurrency > 0 ? (p.active_requests / p.max_concurrency) * 100 : 0;
  const fillClass = pct >= 100 ? "full" : pct >= 75 ? "high" : "";
  return (
    <div className="obs-provider-card">
      <div className="obs-provider-identity">
        <div className="obs-provider-icon">
          <Server size={12} />
        </div>
        <span className="obs-provider-name">{p.id}</span>
        <span className="obs-provider-model">{p.model}</span>
        <span className={`obs-badge ${p.is_frozen ? "obs-badge-frozen" : "obs-badge-healthy"}`}>
          {p.is_frozen ? t("obs.frozen") : t("obs.available")}
        </span>
        {p.is_frozen && (
          <Button size="sm" variant="outline" onClick={() => void thaw()} loading={thawing} disabled={thawing}>
            {t("obs.thaw")}
          </Button>
        )}
      </div>
      {thawError && <div role="alert" className="obs-no-items" style={{ color: "var(--error)" }}>{thawError}</div>}

      {p.tags.length > 0 && (
        <div className="obs-tags">
          {p.tags.map((tag) => (
            <span key={tag} className="obs-tag">{tag}</span>
          ))}
        </div>
      )}

      <div className="obs-concurrency">
        <div className="obs-concurrency-label">
          <span className="obs-concurrency-text">{t("obs.concurrency")}</span>
          <span className="obs-concurrency-text">{p.active_requests} / {p.max_concurrency}</span>
        </div>
        <div className="obs-concurrency-bar">
          <div className={`obs-concurrency-fill ${fillClass}`} style={{ width: `${Math.min(pct, 100)}%` }} />
        </div>
      </div>

      <div className="obs-metrics">
        <Metric label={t("obs.requests")} value={n(p.total_requests)} />
        <Metric label={t("obs.errors")} value={n(p.total_errors)} />
        <Metric label={t("obs.errRate")} value={`${(p.error_rate * 100).toFixed(1)}%`} />
        <Metric label={t("obs.inTokens")} value={n(p.total_input_tokens)} />
        <Metric label={t("obs.outTokens")} value={n(p.total_output_tokens)} />
        <Metric label={t("obs.cost")} value={formatCost(p.estimated_cost_usd, p.total_input_tokens + p.total_output_tokens) ?? t("diag.notPriced")} />
      </div>
    </div>
  );
}

function Metric({ label, value }: { label: string; value: string }) {
  return (
    <div className="obs-metric">
      <span className="obs-metric-label">{label}</span>
      <span className="obs-metric-value">{value}</span>
    </div>
  );
}

function Section({
  title,
  count,
  open,
  onToggle,
  children,
}: {
  title: string;
  count?: number;
  open: boolean;
  onToggle: () => void;
  children: React.ReactNode;
}) {
  return (
    <div className="obs-section">
      <button
        type="button"
        className="obs-section-header"
        onClick={onToggle}
        aria-expanded={open}
        style={{ width: "100%", background: "none", border: "none", font: "inherit", color: "inherit", textAlign: "left" }}
      >
        <span className="obs-section-chevron">{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</span>
        <span className="obs-section-title">{title}</span>
        {count !== undefined && <span className="obs-section-count">{count}</span>}
      </button>
      {open && children}
    </div>
  );
}

export function ObservabilityPanel() {
  const { t } = useI18n();
  const load = useCallback(() => getTransport().invoke<SystemSnapshot>("system_snapshot"), []);
  const { data: snap, error, reload } = usePolledResource(load);
  const [providersOpen, setProvidersOpen] = useState(true);
  const [agentsOpen, setAgentsOpen] = useState(true);
  const [memoryOpen, setMemoryOpen] = useState(false);

  const providerCount = snap?.providers.length ?? 0;
  const activeAgents = snap?.agents.active_instances ?? 0;
  const definitions = snap?.agents.registered_definitions;

  return (
    <div className="obs-panel">
      {/* Summary bar */}
      <div className="obs-summary">
        <div className="obs-summary-item">
          <span className="obs-summary-value">{snap ? providerCount : "—"}</span>
          <span className="obs-summary-label">{t("obs.providers")}</span>
        </div>
        <div className="obs-summary-item">
          <span className="obs-summary-value">{snap ? activeAgents : "—"}</span>
          <span className="obs-summary-label">{t("obs.agents")}</span>
        </div>
        <div className="obs-summary-item">
          <span className="obs-summary-value">{definitions ?? "—"}</span>
          <span className="obs-summary-label">{t("obs.definitions")}</span>
        </div>
      </div>

      <div className="obs-content">
        {!snap ? (
          <div className="obs-empty">
            <Server size={24} className="obs-empty-icon" />
            <p className="obs-empty-text">
              {error ? t("obs.loadFailed", { error }) : t("obs.loadingSystem")}
            </p>
            {error && <Button onClick={() => void reload()}>{t("common.retry")}</Button>}
          </div>
        ) : (
          <>
            {error && <p className="obs-no-items" role="alert">{t("obs.loadFailed", { error })}</p>}
            <p className="obs-no-items">{t("obs.poolLifetime")}</p>
            <Section title={t("obs.providerPool")} count={providerCount} open={providersOpen} onToggle={() => setProvidersOpen(!providersOpen)}>
              {snap.providers.length === 0 ? (
                <div className="obs-no-items">{t("obs.noProvider")}</div>
              ) : (
                snap.providers.map((p) => <ProviderCard key={p.id} p={p} onThawed={() => void reload()} />)
              )}
            </Section>

            <Section title={t("obs.agentPool")} count={snap.agents.total_instances} open={agentsOpen} onToggle={() => setAgentsOpen(!agentsOpen)}>
              {snap.agents.instances.length === 0 ? (
                <div className="obs-no-items">
                  {t("obs.noActiveAgents", { count: definitions ?? 0 })}
                </div>
              ) : (
                snap.agents.instances.map((a) => (
                  <div key={a.instance_id} className="obs-agent-card">
                    <div className="obs-agent-header">
                      <div className="obs-agent-icon">
                        <Bot size={12} />
                      </div>
                      <span className="obs-agent-name">{a.agent_name}</span>
                      <span className="obs-agent-state">{a.state}</span>
                    </div>
                  </div>
                ))
              )}
            </Section>

            <Section title={t("obs.stateCounters")} open={memoryOpen} onToggle={() => setMemoryOpen(!memoryOpen)}>
              <div className="obs-provider-card">
                <div className="obs-metrics">
                  <Metric label={t("obs.pendingRuns")} value={n(snap.memory.pending_runs)} />
                  <Metric label={t("obs.interruptedRuns")} value={n(snap.memory.interrupted_runs)} />
                  <Metric label={t("obs.llmCalls")} value={n(snap.memory.llm_calls)} />
                  <Metric label={t("obs.targets")} value={n(snap.memory.targets)} />
                  <Metric label={t("obs.crashes")} value={n(snap.memory.crashes)} />
                </div>
              </div>
            </Section>
          </>
        )}
      </div>
    </div>
  );
}
