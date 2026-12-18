import { useCallback, useEffect, useState } from "react";
import {
  Bot,
  CheckCircle2,
  Plug,
  RefreshCw,
  Save,
  TerminalSquare,
  Wrench,
} from "lucide-react";
import type { HardwareReport_Serialize } from "../bindings";
import IssuesAgentsTab from "../components/IssuesAgentsTab";
import { useI18n } from "../i18n";
import { dispatch } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";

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
  const { t } = useI18n();
  const [adapters, setAdapters] = useState<AgentAdapterItem[]>([]);
  const [cliTools, setCliTools] = useState<CliToolItem[]>([]);
  const [selectedAgent, setSelectedAgent] = useState("claude-code");
  const [mcpEnabled, setMcpEnabled] = useState(true);
  const [mcpExtraJson, setMcpExtraJson] = useState("{}");
  const [acpEnabled, setAcpEnabled] = useState(true);
  const [acpArgs, setAcpArgs] = useState("--acp");
  const [failoverAccounts, setFailoverAccounts] = useState("primary,backup-pro");
  const [pluginsCsv, setPluginsCsv] = useState("superpowers,code-review");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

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

  const loadAgentConfig = useCallback(async (agentId: string) => {
    const res = await dispatch(null, {
      command: "agent_config_get",
      params: { agent_id: agentId },
    });
    if (res.ok && res.data && (res.data as { config?: AgentConfigDto | null }).config) {
      const cfg = (res.data as { config: AgentConfigDto }).config;
      setMcpEnabled(cfg.mcp_enabled);
      setMcpExtraJson(cfg.mcp_extra_servers_json || "{}");
      setAcpEnabled(cfg.acp_enabled);
      setAcpArgs(cfg.acp_endpoint_or_args || "--acp");
      setFailoverAccounts((cfg.quota_failover_accounts || []).join(","));
      setPluginsCsv((cfg.enabled_plugins || []).join(","));
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData, refreshToken]);

  useEffect(() => {
    void loadAgentConfig(selectedAgent);
  }, [loadAgentConfig, selectedAgent]);

  const handleSaveConfig = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "agent_config_save",
        params: {
          agent_id: selectedAgent,
          mcp_enabled: mcpEnabled,
          mcp_extra_servers_json: mcpExtraJson,
          acp_enabled: acpEnabled,
          acp_endpoint_or_args: acpArgs,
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
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setNotice(t("v2AgentConfigSavedMsg"));
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="agents-workbench">
      <TipBanner id="agents-workbench">{t("tipAgentsWorkbench")}</TipBanner>

      <Panel>
        <PanelHeader
          title={t("v2AgentDetectedTitle")}
          desc={t("v2AgentDetectedDesc")}
          action={
            <Button
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={() => void loadData()}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${busy ? "animate-spin" : ""}`} />
              <span>{t("v2RefreshBtn")}</span>
            </Button>
          }
        />
        <div className="grid gap-2.5 px-4 py-4 sm:grid-cols-2 lg:grid-cols-3">
          {adapters.map((ag) => {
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
          {cliTools.map((tool) => (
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
          title={t("v2AgentMcpAcpTitle", { agent: selectedAgent })}
          desc={t("v2AgentMcpAcpDesc")}
          action={
            <Button size="sm" disabled={busy} onClick={() => void handleSaveConfig()}>
              <Save className="h-3.5 w-3.5" />
              <span>{t("v2SaveConfigBtn")}</span>
            </Button>
          }
        />
        <div className="grid gap-3 px-4 py-4 md:grid-cols-2">
          <Field label={t("v2AgentTargetSelectLabel")}>
            <select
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
                checked={acpEnabled}
                onChange={(e) => setAcpEnabled(e.target.checked)}
              />
              <input
                type="text"
                value={acpArgs}
                onChange={(e) => setAcpArgs(e.target.value)}
                className="flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
              />
            </div>
          </Field>

          <Field label={t("v2AgentFailoverAccountsLabel")}>
            <input
              type="text"
              value={failoverAccounts}
              onChange={(e) => setFailoverAccounts(e.target.value)}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
            />
          </Field>

          <Field label={t("v2AgentPluginsCsvLabel")}>
            <div className="flex items-center gap-2">
              <Plug className="h-4 w-4 text-ink-400" />
              <input
                type="text"
                value={pluginsCsv}
                onChange={(e) => setPluginsCsv(e.target.value)}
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
                    checked={mcpEnabled}
                    onChange={(e) => setMcpEnabled(e.target.checked)}
                  />
                  <TerminalSquare className="h-3.5 w-3.5 text-accent" />
                  <span>{t("v2AgentEnableStdioMcpLabel")}</span>
                </label>
                <textarea
                  rows={3}
                  value={mcpExtraJson}
                  onChange={(e) => setMcpExtraJson(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 p-2.5 font-mono text-xs"
                />
              </div>
            </Field>
          </div>
        </div>

        {notice && (
          <div className="mx-4 mb-4 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 text-xs text-ink-800">
            {notice}
          </div>
        )}
      </Panel>

      {tools.length > 0 && (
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
      )}

      <IssuesAgentsTab
        projectDir={projectDir}
        refreshToken={refreshToken}
        sections={["agents", "runs"]}
      />
    </div>
  );
}
