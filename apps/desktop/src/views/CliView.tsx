import { useMemo, useState } from "react";
import { Play, Terminal } from "lucide-react";
import type { CommandRequest_Deserialize } from "../bindings";
import { useI18n, type MessageKey } from "../i18n";
import { dispatch } from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";

interface CliEntry {
  id: string;
  group: string;
  command: string;
  summaryKey: MessageKey;
  level: "L0" | "L1" | "L2" | "L3";
}

const ENTRIES: CliEntry[] = [
  { id: "doctor", group: "host", command: "wpmmcc-dev doctor --json", summaryKey: "cliCmdDoctor", level: "L0" },
  { id: "hw-profile", group: "host", command: "wpmmcc-dev hw profile", summaryKey: "cliCmdHwProfile", level: "L0" },
  { id: "fit-get", group: "host", command: "wpmmcc-dev hw fit-policy-get", summaryKey: "cliCmdFitPolicy", level: "L0" },
  { id: "fit-eval", group: "host", command: "wpmmcc-dev hw fit-evaluate --intent env_up", summaryKey: "cliCmdFitEval", level: "L0" },
  { id: "server-list", group: "server", command: "wpmmcc-dev server list --json", summaryKey: "cliCmdServerList", level: "L0" },
  { id: "container-list", group: "container", command: "wpmmcc-dev container list --json", summaryKey: "cliCmdContainerList", level: "L0" },
  { id: "oss-search", group: "oss", command: "wpmmcc-dev oss search --query agent --json", summaryKey: "cliCmdOssSearch", level: "L0" },
  { id: "skill-cat", group: "skill", command: "wpmmcc-dev skill catalog", summaryKey: "cliCmdSkillCatalog", level: "L0" },
  { id: "skill-imp", group: "skill", command: "wpmmcc-dev skill import --skill-id wpmmcc-workflow --scope user", summaryKey: "cliCmdSkillImport", level: "L1" },
  { id: "project-tpl", group: "project-template", command: "wpmmcc-dev project-template list --json", summaryKey: "cliCmdProjectTpl", level: "L0" },
  { id: "ade", group: "ade", command: "wpmmcc-dev ade list --json", summaryKey: "cliCmdAde", level: "L0" },
  { id: "agents", group: "agent", command: "wpmmcc-dev agent-tools --json", summaryKey: "cliCmdAgents", level: "L0" },
  { id: "integrations", group: "integrations", command: "wpmmcc-dev integrations mock --action status --json", summaryKey: "cliCmdIntegrations", level: "L0" },
  { id: "template", group: "template", command: "wpmmcc-dev template official-list", summaryKey: "cliCmdTemplate", level: "L0" },
  { id: "env", group: "env", command: "wpmmcc-dev env status", summaryKey: "cliCmdEnv", level: "L0" },
  { id: "runtime", group: "runtime", command: "wpmmcc-dev runtime catalog", summaryKey: "cliCmdRuntime", level: "L0" },
];

const PRESETS: ReadonlyArray<{
  id: string;
  cliText: string;
  req: CommandRequest_Deserialize;
}> = [
  { id: "doctor", cliText: "wpmmcc-dev doctor --json", req: { command: "hw_doctor" } },
  { id: "agentTools", cliText: "wpmmcc-dev agent-tools --json", req: { command: "agent_tools_probe" } },
  { id: "containers", cliText: "wpmmcc-dev container list --json", req: { command: "container_list", params: {} } },
  { id: "servers", cliText: "wpmmcc-dev server list --json", req: { command: "server_list" } },
  {
    id: "ossSearch",
    cliText: "wpmmcc-dev oss search --query redis --json",
    req: { command: "oss_catalog_search", params: { query: "redis", page: 1, page_size: 5 } },
  },
  {
    id: "skillSearch",
    cliText: "wpmmcc-dev skill search --query review --json",
    req: { command: "skill_catalog_search", params: { query: "review", page: 1, page_size: 5 } },
  },
  { id: "projects", cliText: "wpmmcc-dev projects list --json", req: { command: "project_list" } },
  { id: "schemas", cliText: "wpmmcc-dev schemas export --json", req: { command: "schemas_export" } },
];

export default function CliView({ projectDir = "" }: { projectDir?: string }) {
  const { t } = useI18n();
  const [q, setQ] = useState("");
  const [copied, setCopied] = useState<string | null>(null);
  const [selectedCmd, setSelectedCmd] = useState(PRESETS[0].cliText);
  const [rawReqJson, setRawReqJson] = useState(() => JSON.stringify(PRESETS[0].req, null, 2));
  const [output, setOutput] = useState<string>("");
  const [busy, setBusy] = useState(false);

  const filtered = useMemo(() => {
    const needle = q.trim().toLowerCase();
    if (!needle) return ENTRIES;
    return ENTRIES.filter(
      (e) =>
        e.command.toLowerCase().includes(needle) ||
        e.group.includes(needle) ||
        e.id.includes(needle)
    );
  }, [q]);

  const copy = async (cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(cmd);
      window.setTimeout(() => setCopied(null), 1500);
    } catch {
      /* ignore */
    }
  };

  const runPreset = async (preset: (typeof PRESETS)[number]) => {
    setSelectedCmd(preset.cliText);
    setRawReqJson(JSON.stringify(preset.req, null, 2));
    setBusy(true);
    try {
      const res = await dispatch(projectDir || null, preset.req);
      setOutput(JSON.stringify(res, null, 2));
    } finally {
      setBusy(false);
    }
  };

  const runCustomJson = async () => {
    setBusy(true);
    try {
      const parsed = JSON.parse(rawReqJson) as CommandRequest_Deserialize;
      const res = await dispatch(projectDir || null, parsed);
      setOutput(JSON.stringify(res, null, 2));
    } catch (err) {
      setOutput(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="cli-workbench">
      <TipBanner id="cli-workbench">{t("tipCliWorkbench")}</TipBanner>

      <Panel>
        <PanelHeader
          title={t("v2CliRunnerTitle")}
          desc={t("v2CliRunnerDesc")}
          action={<Badge tone="good">MCP v2.1 · 11 stdio tools · 0 L3</Badge>}
        />
        <div className="space-y-3 px-4 py-4">
          <div className="flex flex-wrap gap-2">
            {PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => void runPreset(p)}
                className="rounded-lg border border-ink-200 bg-ink-50 px-2.5 py-1.5 font-mono text-[11px] text-ink-800 hover:bg-ink-100"
              >
                {p.cliText}
              </button>
            ))}
          </div>

          <div className="rounded-xl border border-ink-200 bg-ink-950 p-3 font-mono text-xs text-emerald-300">
            <div className="flex items-center gap-2">
              <Terminal className="h-4 w-4 text-emerald-400" />
              <span>{`$ ${selectedCmd}`}</span>
            </div>
          </div>

          <textarea
            rows={4}
            value={rawReqJson}
            onChange={(e) => setRawReqJson(e.target.value)}
            className="w-full rounded-lg border border-ink-200 p-2.5 font-mono text-xs"
          />

          <div className="flex justify-end">
            <Button size="sm" disabled={busy} onClick={() => void runCustomJson()}>
              <Play className="h-3.5 w-3.5" />
              <span>{t("v2CliRunBtn")}</span>
            </Button>
          </div>

          {output && (
            <pre className="max-h-80 overflow-auto rounded-xl border border-ink-200 bg-ink-950 p-3.5 font-mono text-[11px] text-ink-100">
              {output}
            </pre>
          )}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Terminal className="h-3.5 w-3.5" />
              {t("shellGlobalCli")}
            </span>
          }
          desc={t("shellGlobalCliDesc")}
        />
        <div className="space-y-3 px-4 py-3">
          <p className="text-xs text-ink-600">{t("cliWorkbenchIntro")}</p>
          <input
            data-testid="cli-search"
            className="w-full rounded border border-ink-200 bg-white px-3 py-2 text-sm"
            placeholder={t("cliSearchPlaceholder")}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </div>
      </Panel>

      <div className="space-y-2" data-testid="cli-command-list">
        {filtered.map((entry) => (
          <Panel key={entry.id}>
            <div className="flex flex-col gap-2 px-4 py-3 sm:flex-row sm:items-center sm:justify-between">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <code className="truncate text-xs text-ink-900">{entry.command}</code>
                  <span className="rounded bg-ink-100 px-1.5 py-0.5 text-[10px] text-ink-500">
                    {entry.level}
                  </span>
                </div>
                <p className="text-xs text-ink-600">{t(entry.summaryKey)}</p>
              </div>
              <button
                type="button"
                className="shrink-0 rounded border border-ink-200 px-2.5 py-1 text-xs hover:bg-ink-50"
                data-testid={`cli-copy-${entry.id}`}
                onClick={() => void copy(entry.command)}
              >
                {copied === entry.command ? t("cliCopied") : t("cliCopy")}
              </button>
            </div>
          </Panel>
        ))}
      </div>
    </div>
  );
}
