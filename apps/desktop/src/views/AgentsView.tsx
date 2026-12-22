import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Plug,
  RefreshCw,
  RotateCcw,
  Save,
  Search,
  TerminalSquare,
  Wrench,
} from "lucide-react";
import type { HardwareReport_Serialize } from "../bindings";
import IssuesAgentsTab from "../components/IssuesAgentsTab";
import { RiskConfirmModal, type RiskConfirmImpactItem } from "../components/RiskConfirmModal";
import { translate, useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { formatHumanErrorText } from "../utils/errorHumanizer";

interface AgentAdapterItem {
  agent_id?: string;
  id?: string;
  display_name?: string;
  name?: string;
  detected?: boolean;
  status?: string;
}

interface CliToolItem {
  tool_id: string;
  display_name: string;
  binary_name: string;
  installed: boolean;
  resolved_path?: string | null;
  version?: string | null;
  purpose: string;
  install_hint: string;
}

interface AgentConfigDto {
  agent_id: string;
  mcp_enabled: boolean;
  mcp_extra_servers_json: string;
  acp_enabled: boolean;
  acp_endpoint_or_args: string;
  quota_failover_accounts: string[];
  enabled_plugins: string[];
}

export interface AgentConfigFormSnapshot {
  mcpEnabled: boolean;
  mcpExtraJson: string;
  acpEnabled: boolean;
  acpArgs: string;
  failoverAccounts: string;
  pluginsCsv: string;
}

export const EMPTY_AGENT_CONFIG_FORM: AgentConfigFormSnapshot = {
  mcpEnabled: false,
  mcpExtraJson: "",
  acpEnabled: false,
  acpArgs: "",
  failoverAccounts: "",
  pluginsCsv: "",
};

/**
 * C06: Compute human-readable diff items between loaded snapshot and pending save.
 */
export function diffAgentConfigForm(
  baseline: AgentConfigFormSnapshot,
  current: AgentConfigFormSnapshot,
  lang: "zh" | "en"
): RiskConfirmImpactItem[] {
  const emptyVal = translate(lang, "agentsCfgDiffEmptyVal");
  const items: RiskConfirmImpactItem[] = [];
  if (baseline.mcpEnabled !== current.mcpEnabled) {
    items.push({
      label: translate(lang, "agentsCfgDiffStdioMcp"),
      value: `${String(baseline.mcpEnabled)} → ${String(current.mcpEnabled)}`,
    });
  }
  if (baseline.acpEnabled !== current.acpEnabled) {
    items.push({
      label: translate(lang, "agentsCfgDiffAcpEnabled"),
      value: `${String(baseline.acpEnabled)} → ${String(current.acpEnabled)}`,
    });
  }
  if (baseline.acpArgs.trim() !== current.acpArgs.trim()) {
    items.push({
      label: translate(lang, "agentsCfgDiffAcpArgs"),
      value: `${baseline.acpArgs.trim() || emptyVal} → ${current.acpArgs.trim() || emptyVal}`,
    });
  }
  if (baseline.failoverAccounts.trim() !== current.failoverAccounts.trim()) {
    items.push({
      label: translate(lang, "agentsCfgDiffFailover"),
      value: `${baseline.failoverAccounts.trim() || emptyVal} → ${current.failoverAccounts.trim() || emptyVal}`,
    });
  }
  if (baseline.pluginsCsv.trim() !== current.pluginsCsv.trim()) {
    items.push({
      label: translate(lang, "agentsCfgDiffPlugins"),
      value: `${baseline.pluginsCsv.trim() || emptyVal} → ${current.pluginsCsv.trim() || emptyVal}`,
    });
  }
  if ((baseline.mcpExtraJson.trim() || "{}") !== (current.mcpExtraJson.trim() || "{}")) {
    items.push({
      label: translate(lang, "agentsCfgDiffExtraMcpJson"),
      value: translate(lang, "agentsCfgDiffJsonUpdated"),
    });
  }
  return items;
}

interface Props {
  projectDir?: string;
  refreshToken: number;
  tools?: readonly HardwareReport_Serialize["tools"][number][];
  probingTools?: boolean;
  onProbeTools?: () => void;
}

export default function AgentsView({
  projectDir = "",
  refreshToken,
  tools = [],
  probingTools = false,
  onProbeTools,
}: Props) {
  const { t, lang } = useI18n();
  const [adapters, setAdapters] = useState<AgentAdapterItem[]>([]);
  const [cliTools, setCliTools] = useState<CliToolItem[]>([]);
  const [agentSearch, setAgentSearch] = useState("");
  const [selectedAgent, setSelectedAgent] = useState("claude-code");

  // U08: Empty initial state (zero fake defaults like "--acp", "primary,backup-pro", "superpowers,code-review")
  const [mcpEnabled, setMcpEnabled] = useState(false);
  const [mcpExtraJson, setMcpExtraJson] = useState("");
  const [acpEnabled, setAcpEnabled] = useState(false);
  const [acpArgs, setAcpArgs] = useState("");
  const [failoverAccounts, setFailoverAccounts] = useState("");
  const [pluginsCsv, setPluginsCsv] = useState("");

  // C06: Switch-safety, monotonic request sequence guard, and explicit config load state
  const [configLoading, setConfigLoading] = useState(false);
  const [configState, setConfigState] = useState<
    "loading" | "configured" | "unconfigured" | "error"
  >("unconfigured");
  const [configError, setConfigError] = useState<string | null>(null);
  const [loadedSnapshot, setLoadedSnapshot] =
    useState<AgentConfigFormSnapshot>(EMPTY_AGENT_CONFIG_FORM);
  const [saveConfirmOpen, setSaveConfirmOpen] = useState(false);
  const configReqSeqRef = useRef(0);

  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setBusy(true);
    try {
      const [aRes, tRes] = await Promise.all([
        dispatch(null, { command: "agent_scan" }),
        dispatch(null, { command: "agent_tools_probe" }),
      ]);
      if (aRes.ok && aRes.data) {
        const list = Array.isArray((aRes.data as Record<string, unknown>).adapters)
          ? ((aRes.data as { adapters: AgentAdapterItem[] }).adapters)
          : Array.isArray(aRes.data)
            ? (aRes.data as AgentAdapterItem[])
            : [];
        setAdapters(list);
      }
      if (tRes.ok && tRes.data && Array.isArray((tRes.data as Record<string, unknown>).tools)) {
        setCliTools((tRes.data as { tools: CliToolItem[] }).tools);
      }
    } finally {
      setBusy(false);
    }
  }, []);

  const loadAgentConfig = useCallback(
    async (agentId: string) => {
      const seq = ++configReqSeqRef.current;
      // C06: Immediately reset/clear form fields and lock Save on agent/workspace switch!
      setConfigLoading(true);
      setConfigState("loading");
      setConfigError(null);
      setSaveError(null);
      setNotice(null);
      setMcpEnabled(EMPTY_AGENT_CONFIG_FORM.mcpEnabled);
      setMcpExtraJson(EMPTY_AGENT_CONFIG_FORM.mcpExtraJson);
      setAcpEnabled(EMPTY_AGENT_CONFIG_FORM.acpEnabled);
      setAcpArgs(EMPTY_AGENT_CONFIG_FORM.acpArgs);
      setFailoverAccounts(EMPTY_AGENT_CONFIG_FORM.failoverAccounts);
      setPluginsCsv(EMPTY_AGENT_CONFIG_FORM.pluginsCsv);
      setLoadedSnapshot(EMPTY_AGENT_CONFIG_FORM);

      try {
        const res = await dispatch(null, {
          command: "agent_config_get",
          params: { agent_id: agentId },
        });
        // Ignore stale responses if the user already switched agents or workspace!
        if (seq !== configReqSeqRef.current) return;

        if (!res.ok) {
          setConfigState("error");
          setConfigError(formatHumanErrorText(res.error, lang));
          return;
        }
        const cfg = (res.data as { config?: AgentConfigDto | null } | null)?.config ?? null;
        if (cfg) {
          const nextSnap: AgentConfigFormSnapshot = {
            mcpEnabled: Boolean(cfg.mcp_enabled),
            mcpExtraJson:
              cfg.mcp_extra_servers_json && cfg.mcp_extra_servers_json.trim() !== "{}"
                ? cfg.mcp_extra_servers_json
                : "",
            acpEnabled: Boolean(cfg.acp_enabled),
            acpArgs: cfg.acp_endpoint_or_args || "",
            failoverAccounts: (cfg.quota_failover_accounts || []).join(","),
            pluginsCsv: (cfg.enabled_plugins || []).join(","),
          };
          setMcpEnabled(nextSnap.mcpEnabled);
          setMcpExtraJson(nextSnap.mcpExtraJson);
          setAcpEnabled(nextSnap.acpEnabled);
          setAcpArgs(nextSnap.acpArgs);
          setFailoverAccounts(nextSnap.failoverAccounts);
          setPluginsCsv(nextSnap.pluginsCsv);
          setLoadedSnapshot(nextSnap);
          setConfigState("configured");
        } else {
          setLoadedSnapshot(EMPTY_AGENT_CONFIG_FORM);
          setConfigState("unconfigured");
        }
      } catch (err) {
        if (seq !== configReqSeqRef.current) return;
        setConfigState("error");
        setConfigError(formatHumanErrorText(String(err), lang));
      } finally {
        if (seq === configReqSeqRef.current) {
          setConfigLoading(false);
        }
      }
    },
    [lang]
  );

  useEffect(() => {
    void loadData();
  }, [loadData, refreshToken]);

  useEffect(() => {
    void loadAgentConfig(selectedAgent);
    return () => {
      configReqSeqRef.current += 1;
    };
  }, [loadAgentConfig, selectedAgent, refreshToken]);

  const currentForm: AgentConfigFormSnapshot = useMemo(
    () => ({
      mcpEnabled,
      mcpExtraJson,
      acpEnabled,
      acpArgs,
      failoverAccounts,
      pluginsCsv,
    }),
    [mcpEnabled, mcpExtraJson, acpEnabled, acpArgs, failoverAccounts, pluginsCsv]
  );

  const pendingDiffItems = useMemo(
    () => diffAgentConfigForm(loadedSnapshot, currentForm, lang),
    [loadedSnapshot, currentForm, lang]
  );

  const executeSaveConfig = async () => {
    if (configLoading || configState === "error") return;
    const rawJson = mcpExtraJson.trim();
    if (rawJson) {
      try {
        JSON.parse(rawJson);
      } catch {
        setSaveError(t("agentsCfgInvalidJsonErr"));
        return;
      }
    }

    setBusy(true);
    setNotice(null);
    setSaveError(null);
    try {
      const res = await dispatch(null, {
        command: "agent_config_save",
        params: {
          agent_id: selectedAgent,
          mcp_enabled: mcpEnabled,
          mcp_extra_servers_json: rawJson || "{}",
          acp_enabled: acpEnabled,
          acp_endpoint_or_args: acpArgs.trim(),
          quota_failover_accounts: failoverAccounts
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
          enabled_plugins: pluginsCsv
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        },
      });
      if (!res.ok) {
        setSaveError(formatHumanErrorText(res.error, lang));
      } else {
        setLoadedSnapshot(currentForm);
        setConfigState("configured");
        setNotice(
          t("agentsCfgSavedForAgentMsg", {
            agent: selectedAgent,
            detail: t("v2AgentConfigSavedMsg"),
          })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  // C06: Search filters ONLY adapter/tool names/IDs/purpose — NEVER account credentials or config bodies!
  const searchKw = agentSearch.trim().toLowerCase();
  const filteredAdapters = adapters.filter((ag) => {
    if (!searchKw) return true;
    const id = (ag.agent_id ?? ag.id ?? "").toLowerCase();
    const label = (ag.display_name ?? ag.name ?? "").toLowerCase();
    return id.includes(searchKw) || label.includes(searchKw);
  });
  const filteredCliTools = cliTools.filter((tool) => {
    if (!searchKw) return true;
    return (
      tool.tool_id.toLowerCase().includes(searchKw) ||
      tool.display_name.toLowerCase().includes(searchKw) ||
      tool.binary_name.toLowerCase().includes(searchKw) ||
      tool.purpose.toLowerCase().includes(searchKw)
    );
  });

  const canSave = !busy && !configLoading && configState !== "error";

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="agents-workbench">
      <TipBanner id="agents-workbench">{t("tipAgentsWorkbench")}</TipBanner>

      <Panel>
        <PanelHeader
          title={t("v2AgentDetectedTitle")}
          desc={t("v2AgentDetectedDesc")}
          action={
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-ink-400" />
                <input
                  type="text"
                  data-testid="agents-search-input"
                  value={agentSearch}
                  onChange={(e) => setAgentSearch(e.target.value)}
                  placeholder={t("agentsSearchPlaceholder")}
                  className="w-56 rounded-lg border border-ink-200 bg-white py-1 pl-8 pr-2.5 text-xs"
                />
              </div>
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() => void loadData()}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
                <span>{t("v2RefreshBtn")}</span>
              </Button>
            </div>
          }
        />
        <div className="grid gap-2.5 px-4 py-4 sm:grid-cols-2 lg:grid-cols-3">
          {filteredAdapters.map((ag) => {
            const id = ag.agent_id ?? ag.id ?? "claude-code";
            const label = ag.display_name ?? ag.name ?? id;
            const isReady =
              ag.detected === true ||
              ag.status === "connected_healthy" ||
              ag.status === "detected_not_configured";
            return (
              <button
                key={id}
                type="button"
                data-testid={`agent-adapter-card-${id}`}
                onClick={() => setSelectedAgent(id)}
                className={`flex items-start justify-between rounded-xl border p-3 text-left text-xs transition ${
                  selectedAgent === id
                    ? "border-accent bg-accent-soft"
                    : "border-ink-200 bg-white hover:bg-ink-50"
                }`}
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-1.5 font-semibold text-ink-900">
                    <Bot className="h-4 w-4 text-accent" />
                    <span>{label}</span>
                  </div>
                  <div className="font-mono text-[11px] text-ink-500">{id}</div>
                </div>
                <Badge tone={isReady ? "good" : "neutral"}>
                  {isReady ? t("v2InstalledBadge") : t("v2NotDetectedBadge")}
                </Badge>
              </button>
            );
          })}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={t("v2AgentCliToolsTitle")}
          desc={t("v2AgentCliToolsDesc")}
        />
        <div className="grid gap-2.5 px-4 py-4 sm:grid-cols-2 lg:grid-cols-3">
          {filteredCliTools.map((tool) => (
            <div
              key={tool.tool_id}
              className="space-y-1 rounded-xl border border-ink-200 bg-ink-50/50 p-3 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="inline-flex items-center gap-1.5 font-semibold text-ink-900">
                  <Wrench className="h-3.5 w-3.5 text-ink-600" />
                  {tool.display_name}
                </span>
                <Badge tone={tool.installed ? "good" : "warn"}>
                  {tool.installed ? (
                    <>
                      <CheckCircle2 className="h-3 w-3" />
                      <span>{t("v2ReadyBadge")}</span>
                    </>
                  ) : (
                    <span>{t("v2MissingBadge")}</span>
                  )}
                </Badge>
              </div>
              <p className="text-[11px] text-ink-600">{tool.purpose}</p>
              <div className="truncate font-mono text-[10px] text-ink-500">
                {tool.installed
                  ? `${tool.version ?? tool.binary_name} (${tool.resolved_path ?? ""})`
                  : tool.install_hint}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={
            <div className="flex flex-wrap items-center gap-2">
              <span>{t("v2AgentMcpAcpTitle", { agent: selectedAgent })}</span>
              <span data-testid="agent-config-status-badge" data-config-state={configState}>
                <Badge
                  tone={
                    configState === "configured"
                      ? "good"
                      : configState === "error"
                        ? "danger"
                        : configState === "loading"
                          ? "accent"
                          : "neutral"
                  }
                >
                  {configState === "loading"
                    ? t("agentsCfgStatusLoading")
                    : configState === "configured"
                      ? t("agentsCfgStatusConfigured")
                      : configState === "error"
                        ? t("agentsCfgStatusError")
                        : t("agentsCfgStatusUnconfigured")}
                </Badge>
              </span>
            </div>
          }
          desc={t("v2AgentMcpAcpDesc")}
          action={
            <Button
              size="sm"
              data-testid="agent-config-save-btn"
              disabled={!canSave}
              onClick={() => setSaveConfirmOpen(true)}
            >
              <Save className="h-3.5 w-3.5" />
              <span>{t("v2SaveConfigBtn")}</span>
            </Button>
          }
        />

        {configState === "error" && (
          <div
            data-testid="agent-config-error-banner"
            role="alert"
            className="mx-4 mt-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
          >
            <div className="flex items-start gap-2">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
              <span>
                {configError ?? t("agentsCfgLoadErrFallback")}
              </span>
            </div>
            <Button
              size="sm"
              variant="secondary"
              data-testid="agent-config-retry-btn"
              onClick={() => void loadAgentConfig(selectedAgent)}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              <span>{t("agentsCfgRetryLoadBtn")}</span>
            </Button>
          </div>
        )}

        <div className="grid gap-3 px-4 py-4 md:grid-cols-2">
          <Field label={t("v2AgentTargetSelectLabel")}>
            <select
              data-testid="agent-target-select"
              value={selectedAgent}
              onChange={(e) => setSelectedAgent(e.target.value)}
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              <option value="claude-code">Claude Code</option>
              <option value="codex">OpenAI Codex CLI</option>
              <option value="gemini-cli">Google Gemini CLI</option>
              <option value="cursor">Cursor</option>
              <option value="windsurf">Windsurf</option>
              <option value="cline">Cline</option>
            </select>
          </Field>

          <Field label={t("v2AgentAcpArgsLabel")}>
            <div className="flex items-center gap-2">
              <input
                type="checkbox"
                disabled={configLoading}
                checked={acpEnabled}
                onChange={(e) => setAcpEnabled(e.target.checked)}
              />
              <input
                type="text"
                data-testid="agent-acp-args-input"
                disabled={configLoading}
                value={acpArgs}
                onChange={(e) => setAcpArgs(e.target.value)}
                placeholder="--acp"
                className="flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
              />
            </div>
          </Field>

          <Field label={t("v2AgentFailoverAccountsLabel")}>
            <input
              type="text"
              data-testid="agent-failover-accounts-input"
              disabled={configLoading}
              value={failoverAccounts}
              onChange={(e) => setFailoverAccounts(e.target.value)}
              placeholder="primary,backup-pro"
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
            />
          </Field>

          <Field label={t("v2AgentPluginsCsvLabel")}>
            <div className="flex items-center gap-2">
              <Plug className="h-4 w-4 text-ink-400" />
              <input
                type="text"
                data-testid="agent-plugins-csv-input"
                disabled={configLoading}
                value={pluginsCsv}
                onChange={(e) => setPluginsCsv(e.target.value)}
                placeholder="superpowers,code-review"
                className="flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
              />
            </div>
          </Field>

          <div className="md:col-span-2">
            <Field label={t("v2AgentExtraMcpJsonLabel")}>
              <div className="space-y-1.5">
                <label className="inline-flex items-center gap-2 text-xs text-ink-700">
                  <input
                    type="checkbox"
                    disabled={configLoading}
                    checked={mcpEnabled}
                    onChange={(e) => setMcpEnabled(e.target.checked)}
                  />
                  <TerminalSquare className="h-3.5 w-3.5 text-accent" />
                  <span>{t("v2AgentEnableStdioMcpLabel")}</span>
                </label>
                <textarea
                  rows={3}
                  data-testid="agent-extra-mcp-json-input"
                  disabled={configLoading}
                  value={mcpExtraJson}
                  onChange={(e) => setMcpExtraJson(e.target.value)}
                  placeholder='{"custom-mcp": {"command": "npx", "args": []}}'
                  className="w-full rounded-lg border border-ink-200 p-2.5 font-mono text-xs"
                />
              </div>
            </Field>
          </div>
        </div>

        {/* C06: Inline target agent + diff summary before saving */}
        <div
          data-testid="agent-config-diff-summary"
          className="mx-4 mb-3 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-ink-200 bg-ink-50/70 px-3 py-2 text-[11px] text-ink-700"
        >
          <span>
            {t("agentsCfgSaveTargetLabel")}
            <code className="font-mono font-semibold text-ink-900">{selectedAgent}</code>
          </span>
          <span>
            {pendingDiffItems.length === 0
              ? t("agentsCfgNoUnsavedChanges")
              : t("agentsCfgPendingChangesSummary", {
                  count: pendingDiffItems.length,
                  fields: pendingDiffItems.map((d) => d.label).join(t("agentsCfgListSep")),
                })}
          </span>
        </div>

        {saveError && (
          <div
            role="alert"
            className="mx-4 mb-4 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-900"
          >
            {saveError}
          </div>
        )}

        {notice && (
          <div className="mx-4 mb-4 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
            {notice}
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title={t("agentsToolsTitle")}
          desc={t("agentsToolsDesc")}
          action={
            onProbeTools ? (
              <Button size="sm" variant="secondary" disabled={probingTools} onClick={onProbeTools}>
                {t("agentsToolsRefresh")}
              </Button>
            ) : undefined
          }
        />
        <div className="p-4 text-xs" aria-live="polite" aria-busy={probingTools}>
          {probingTools ? (
            <p>{t("agentsToolsProbing")}</p>
          ) : tools.length === 0 ? (
            <p data-testid="agents-tools-unavailable">{t("agentsToolsUnavailable")}</p>
          ) : (
            <ul className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {tools.map(({ name, installed }) => (
                <li key={name} className="flex items-center justify-between rounded border border-ink-100 px-2 py-1">
                  <code>{name}</code>
                  <Badge tone={installed ? "good" : "neutral"}>
                    {t(installed ? "agentsToolsPresent" : "agentsToolsMissing")}
                  </Badge>
                </li>
              ))}
            </ul>
          )}
        </div>
      </Panel>

      <IssuesAgentsTab
        projectDir={projectDir}
        refreshToken={refreshToken}
        sections={["agents", "runs"]}
      />

      <RiskConfirmModal
        open={saveConfirmOpen}
        risk="low"
        title={t("agentsCfgSaveConfirmTitle", { agent: selectedAgent })}
        summary={t("agentsCfgSaveConfirmSummary", { agent: selectedAgent })}
        impacts={[
          { label: t("agentsCfgSaveConfirmTargetLabel"), value: selectedAgent },
          ...(pendingDiffItems.length > 0
            ? pendingDiffItems
            : [
                {
                  label: t("agentsCfgSaveConfirmChangesLabel"),
                  value: t("agentsCfgSaveConfirmIdempotentVal"),
                },
              ]),
        ]}
        confirmLabel={t("v2SaveConfigBtn")}
        cancelLabel={t("cancelBtn")}
        busy={busy}
        onCancel={() => setSaveConfirmOpen(false)}
        onConfirm={async () => {
          setSaveConfirmOpen(false);
          await executeSaveConfig();
        }}
      />
    </div>
  );
}
