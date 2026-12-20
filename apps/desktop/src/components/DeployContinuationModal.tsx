import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  ClipboardCheck,
  Play,
  RefreshCw,
  Rocket,
  ShieldCheck,
  Terminal,
  X,
} from "lucide-react";
import { useI18n } from "../i18n";
import { dispatch, type AgentAdapterDto } from "../services/bridge";
import ConfirmL3Modal from "./ConfirmL3Modal";

export interface DeployContinuationTicket {
  task_id: string;
  completed_steps: string[];
  stuck_step: string;
  redacted_log_summary: string;
  acceptance_criteria: string[];
  repo_url: string;
  target_host_id: string;
  worktree_path?: string | null;
  assignment_id?: string | null;
  app_name?: string | null;
  host_port?: number | null;
}

export interface DeployContinuationModalProps {
  open: boolean;
  ticket: DeployContinuationTicket | null;
  workspaceId: string;
  autoHandedOffAgent?: string | null;
  onClose: () => void;
  onAppCreated?: (result: unknown) => void;
}

interface AdeStatusSnapshot {
  assignment_id?: string;
  status?: string;
  worktree_path?: string | null;
  assigned_agent_id?: string;
  interactions?: string[];
  last_run_logs?: string[];
}

interface TemplateTaskSnapshot {
  task_id?: string;
  status?: string;
  workspace_path?: string | null;
  synthesized_compose_path?: string | null;
  progress_logs?: string[];
}

const FALLBACK_AGENT_IDS = ["claude", "codex", "gemini", "opencode", "factory-droid", "antigravity"];

function deriveDefaultAppName(ticket: DeployContinuationTicket | null): string {
  if (!ticket) return "git-app";
  if (ticket.app_name && ticket.app_name.trim()) return ticket.app_name.trim();
  const lastSeg = ticket.repo_url.split("/").filter(Boolean).pop() ?? "git-app";
  return lastSeg.replace(/\.git$/i, "") || "git-app";
}

export default function DeployContinuationModal({
  open,
  ticket,
  workspaceId,
  autoHandedOffAgent = null,
  onClose,
  onAppCreated,
}: DeployContinuationModalProps) {
  const { t } = useI18n();
  const [adapters, setAdapters] = useState<AgentAdapterDto[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<string>("claude");
  const [appName, setAppName] = useState<string>("");
  const [hostPort, setHostPort] = useState<string>("8080");
  const [composeYaml, setComposeYaml] = useState<string>("");
  const [worktreePath, setWorktreePath] = useState<string>("");
  const [busy, setBusy] = useState<boolean>(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [adeSnap, setAdeSnap] = useState<AdeStatusSnapshot | null>(null);
  const [tplSnap, setTplSnap] = useState<TemplateTaskSnapshot | null>(null);
  const [verifyResult, setVerifyResult] = useState<{
    verified: boolean;
    compose_path?: string;
    l3_request_id?: string;
  } | null>(null);
  const [confirmL3Open, setConfirmL3Open] = useState<boolean>(false);

  const refreshTaskStatus = useCallback(async () => {
    if (!ticket) return;
    const [adeRes, tplRes] = await Promise.all([
      dispatch(null, {
        command: "ade_task_list",
        params: { filter_project_id: null },
      }).catch(() => null),
      dispatch(null, { command: "template_task_list" }).catch(() => null),
    ]);
    if (adeRes?.ok && adeRes.data && typeof adeRes.data === "object") {
      const list = ((adeRes.data as { assignments?: Array<Record<string, unknown>> }).assignments) ?? [];
      const hit = list.find(
        (a) =>
          a.assignment_id === ticket.assignment_id ||
          a.item_id === ticket.task_id ||
          (a.continuation_ticket &&
            typeof a.continuation_ticket === "object" &&
            (a.continuation_ticket as { task_id?: string }).task_id === ticket.task_id)
      );
      if (hit) {
        setAdeSnap(hit as AdeStatusSnapshot);
        if (typeof hit.worktree_path === "string" && hit.worktree_path.trim()) {
          setWorktreePath((prev) => prev || (hit.worktree_path as string));
        }
      }
    }
    if (tplRes?.ok && tplRes.data && typeof tplRes.data === "object") {
      const tasks = ((tplRes.data as { tasks?: Array<Record<string, unknown>> }).tasks) ?? [];
      const hit = tasks.find((row) => row.task_id === ticket.task_id);
      if (hit) {
        setTplSnap(hit as TemplateTaskSnapshot);
        if (typeof hit.workspace_path === "string" && hit.workspace_path.trim()) {
          setWorktreePath((prev) => prev || (hit.workspace_path as string));
        }
      }
    }
  }, [ticket]);

  useEffect(() => {
    if (!open || !ticket) return;
    setAppName(deriveDefaultAppName(ticket));
    setHostPort(String(ticket.host_port ?? 8080));
    setWorktreePath(ticket.worktree_path ?? "");
    setComposeYaml("");
    setNotice(null);
    setError(null);
    setVerifyResult(null);
    setConfirmL3Open(false);
    setAdeSnap(null);
    setTplSnap(null);

    let cancelled = false;
    void dispatch(null, { command: "agent_scan" }).then((res) => {
      if (cancelled || !res.ok || !res.data) return;
      const raw = Array.isArray(res.data)
        ? (res.data as AgentAdapterDto[])
        : ((res.data as { adapters?: AgentAdapterDto[] })?.adapters ?? []);
      const list = raw.filter((a) => a.id !== "wpmmcc-mock-agent");
      setAdapters(list);
      const preferred =
        (autoHandedOffAgent && list.find((a) => a.id === autoHandedOffAgent)?.id) ||
        list.find(
          (a) =>
            a.status === "connected_healthy" ||
            a.status === "connected_needs_update" ||
            a.status === "installed_not_connected"
        )?.id ||
        list[0]?.id;
      if (preferred) setSelectedAgent(preferred);
    });
    void refreshTaskStatus();
    return () => {
      cancelled = true;
    };
  }, [open, ticket, autoHandedOffAgent, refreshTaskStatus]);

  const awaitingRecipeSubmission = Boolean(
    open &&
      ticket &&
      !verifyResult?.verified &&
      adeSnap?.status !== "review_needed" &&
      tplSnap?.status !== "waiting_rules" &&
      !tplSnap?.synthesized_compose_path
  );

  useEffect(() => {
    if (!awaitingRecipeSubmission) return;
    const timer = window.setInterval(() => {
      void refreshTaskStatus();
    }, 3000);
    return () => window.clearInterval(timer);
  }, [awaitingRecipeSubmission, refreshTaskStatus]);

  if (!open || !ticket) return null;

  const usableAdapters = adapters.length > 0
    ? adapters
    : FALLBACK_AGENT_IDS.map((id) => ({
        id,
        name: id,
        region: "global",
        status: "available",
        install_mode: "cli",
        config_path: null,
        guided_snippet: null,
      }));

  const isRecipeVerified = Boolean(
    verifyResult?.verified ||
      adeSnap?.status === "review_needed" ||
      tplSnap?.status === "waiting_rules" ||
      tplSnap?.synthesized_compose_path
  );

  const handleLaunchHeadless = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "task_agent_launch",
        params: {
          task_id: ticket.task_id,
          assignment_id: ticket.assignment_id ?? adeSnap?.assignment_id ?? null,
          agent_id: selectedAgent,
          worktree_path: worktreePath.trim() || null,
          prompt: null,
          bound_skill_ids: [],
        },
      });
      if (!res.ok) {
        setError(`${res.error?.code ?? "AGENT_LAUNCH_FAILED"}: ${res.error?.message ?? ""}`);
        return;
      }
      setNotice(`task.agent.launch -> ${selectedAgent} (${ticket.task_id})`);
      await refreshTaskStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleAssignMcp = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "template_task_upsert",
        params: {
          task_id: ticket.task_id,
          repo_name: appName.trim() || deriveDefaultAppName(ticket),
          git_url: ticket.repo_url,
          container_id: null,
          assigned_agent_id: selectedAgent,
          status: "pending",
          rules_text: `Fix deploy at stuck_step=${ticket.stuck_step} and submit via deploy_recipe_submit`,
          requirements_text: ticket.acceptance_criteria.join("\n"),
          progress_note: `MCP claim assigned to ${selectedAgent}`,
        },
      });
      if (!res.ok) {
        setError(`${res.error?.code ?? "MCP_ASSIGN_FAILED"}: ${res.error?.message ?? ""}`);
        return;
      }
      setNotice(
        `MCP queue ready: task_id=${ticket.task_id} · agent=${selectedAgent} (ade_task_list / ade_task_claim / deploy_recipe_submit)`
      );
      await refreshTaskStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyRedeploy = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await refreshTaskStatus();
      const res = await dispatch(null, {
        command: "deploy_recipe_submit",
        params: {
          task_id: ticket.task_id,
          worktree_path: worktreePath.trim() || null,
          compose_yaml: composeYaml.trim() || null,
          dockerfile: null,
          run_json: null,
          summary: "Desktop redeploy verification",
        },
      });
      if (!res.ok || !res.data) {
        setVerifyResult(null);
        setError(`${res.error?.code ?? "REDEPLOY_VERIFY_FAILED"}: ${res.error?.message ?? ""}`);
        return;
      }
      const d = res.data as {
        verified?: boolean;
        compose_path?: string;
        l3_request_id?: string;
      };
      setVerifyResult({
        verified: Boolean(d.verified),
        compose_path: d.compose_path,
        l3_request_id: d.l3_request_id,
      });
      setNotice(
        `verified=${String(Boolean(d.verified))} · compose=${d.compose_path ?? "-"} · l3=${d.l3_request_id ?? "-"}`
      );
      await refreshTaskStatus();
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmCreateApp = async () => {
    const cleanName = appName.trim();
    const portNum = Number.parseInt(hostPort.trim(), 10);
    if (!cleanName || !Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      setConfirmL3Open(false);
      setError("INVALID_PARAMS: valid app name and port (1..65535) required");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const res = await dispatch(null, {
        command: "deploy_continuation_confirm_app",
        params: {
          workspace_id: workspaceId,
          task_id: ticket.task_id,
          app_name: cleanName,
          target_host_id: ticket.target_host_id || "local",
          host_port: portNum,
          worktree_path: worktreePath.trim() || null,
          compose_yaml: composeYaml.trim() || null,
        },
      });
      if (!res.ok) {
        setConfirmL3Open(false);
        setError(`${res.error?.code ?? "CONFIRM_APP_FAILED"}: ${res.error?.message ?? ""}`);
        return;
      }
      setConfirmL3Open(false);
      onAppCreated?.(res.data);
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div
        data-testid="deploy-continuation-modal"
        className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs"
        role="dialog"
        aria-modal="true"
      >
        <div className="flex max-h-[90vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-slate-200 bg-white shadow-2xl">
          <div className="flex items-start justify-between gap-3 border-b border-slate-100 px-5 py-4">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-amber-100 text-amber-700">
                <AlertTriangle className="h-5 w-5" />
              </div>
              <div>
                <div className="font-mono text-[11px] font-semibold text-amber-700">
                  {ticket.task_id}
                  {ticket.assignment_id ? ` · ${ticket.assignment_id}` : ""}
                </div>
                <h3 className="text-base font-bold text-slate-900">
                  {t("deployContModalTitle")}
                </h3>
              </div>
            </div>
            <button
              type="button"
              onClick={onClose}
              disabled={busy}
              aria-label={t("close")}
              className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <div className="min-h-0 flex-1 space-y-3 overflow-y-auto px-5 py-4 text-xs">
            <p className="leading-relaxed text-slate-600">{t("deployContModalDesc")}</p>

            {autoHandedOffAgent && (
              <div
                data-testid="deploy-cont-auto-handoff-banner"
                className="flex items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50 px-3 py-2 text-emerald-900"
              >
                <Bot className="h-4 w-4 shrink-0 text-emerald-700" />
                <span className="font-mono text-[11px]">
                  Auto-handoff -&gt; {autoHandedOffAgent}
                </span>
              </div>
            )}

            <div className="grid gap-2 rounded-xl border border-slate-200 bg-slate-50 p-3 sm:grid-cols-2">
              <div>
                <div className="text-[11px] font-semibold text-slate-500">
                  {t("deployContRepoLabel")}
                </div>
                <div className="mt-0.5 break-all font-mono text-[11px] text-slate-900">
                  {ticket.repo_url}
                </div>
              </div>
              <div>
                <div className="text-[11px] font-semibold text-slate-500">
                  {t("deployContHostLabel")}
                </div>
                <div className="mt-0.5 font-mono text-[11px] text-slate-900">
                  {ticket.target_host_id}
                  {ticket.host_port ? `:${ticket.host_port}` : ""}
                </div>
              </div>
              <div className="sm:col-span-2">
                <div className="text-[11px] font-semibold text-slate-500">
                  {t("deployContStuckStep")}
                </div>
                <div className="mt-0.5 inline-block rounded bg-rose-100 px-2 py-0.5 font-mono text-[11px] font-semibold text-rose-800">
                  {ticket.stuck_step}
                </div>
              </div>
            </div>

            {ticket.completed_steps.length > 0 && (
              <div>
                <div className="mb-1 text-[11px] font-semibold text-slate-600">
                  {t("deployContCompletedSteps")}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {ticket.completed_steps.map((step, idx) => (
                    <span
                      key={`${step}-${idx}`}
                      className="inline-flex items-center gap-1 rounded-md border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[11px] text-emerald-800"
                    >
                      <CheckCircle2 className="h-3 w-3" />
                      {step}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div>
              <div className="mb-1 text-[11px] font-semibold text-slate-600">
                {t("deployContLogSummary")}
              </div>
              <pre
                data-testid="deploy-cont-log-summary"
                className="max-h-36 overflow-auto whitespace-pre-wrap break-words rounded-xl border border-slate-200 bg-slate-900 p-3 font-mono text-[11px] text-slate-100"
              >
                {ticket.redacted_log_summary || "-"}
              </pre>
            </div>

            {ticket.acceptance_criteria.length > 0 && (
              <div>
                <div className="mb-1 text-[11px] font-semibold text-slate-600">
                  {t("deployContAcceptance")}
                </div>
                <ul className="list-disc space-y-0.5 pl-5 text-[11px] text-slate-700">
                  {ticket.acceptance_criteria.map((item, idx) => (
                    <li key={idx}>{item}</li>
                  ))}
                </ul>
              </div>
            )}

            <div className="grid gap-2.5 rounded-xl border border-slate-200 p-3 sm:grid-cols-3">
              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-600">
                  {t("deployContSelectAgentLabel")}
                </label>
                <select
                  data-testid="deploy-cont-agent-select"
                  value={selectedAgent}
                  onChange={(e) => setSelectedAgent(e.target.value)}
                  disabled={busy}
                  className="w-full rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs"
                >
                  {usableAdapters.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.id})
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-600">
                  {t("fadeAppsNamePlaceholder")}
                </label>
                <input
                  data-testid="deploy-cont-app-name-input"
                  type="text"
                  value={appName}
                  onChange={(e) => setAppName(e.target.value)}
                  disabled={busy}
                  className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 text-xs"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-medium text-slate-600">
                  {t("fadeAppsPortPlaceholder")}
                </label>
                <input
                  data-testid="deploy-cont-port-input"
                  type="number"
                  min={1}
                  max={65535}
                  value={hostPort}
                  onChange={(e) => setHostPort(e.target.value)}
                  disabled={busy}
                  className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
              <div className="sm:col-span-3">
                <label className="mb-1 block text-[11px] font-medium text-slate-600">
                  Worktree Path (optional)
                </label>
                <input
                  data-testid="deploy-cont-worktree-input"
                  type="text"
                  value={worktreePath}
                  onChange={(e) => setWorktreePath(e.target.value)}
                  disabled={busy}
                  placeholder=".wpmmcc-dev/worktrees/..."
                  className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-xs"
                />
              </div>
              <div className="sm:col-span-3">
                <label className="mb-1 block text-[11px] font-medium text-slate-600">
                  docker-compose.yml (optional override for redeploy verify)
                </label>
                <textarea
                  data-testid="deploy-cont-compose-input"
                  rows={3}
                  value={composeYaml}
                  onChange={(e) => setComposeYaml(e.target.value)}
                  disabled={busy}
                  placeholder="services: ..."
                  className="w-full rounded-lg border border-slate-200 px-2.5 py-1.5 font-mono text-[11px]"
                />
              </div>
            </div>

            {(adeSnap || tplSnap || verifyResult) && (
              <div
                data-testid="deploy-cont-verify-status"
                className="space-y-1 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-[11px] text-slate-700"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    ADE={adeSnap?.status ?? "-"} · Task={tplSnap?.status ?? "-"} · Verified=
                    {String(isRecipeVerified)}
                  </span>
                  <button
                    type="button"
                    onClick={() => void refreshTaskStatus()}
                    disabled={busy}
                    className="inline-flex items-center gap-1 rounded border border-slate-200 bg-white px-2 py-0.5 text-[10px] hover:bg-slate-100"
                  >
                    <RefreshCw className="h-3 w-3" />
                    <span>{t("refreshBtn")}</span>
                  </button>
                </div>
                {(verifyResult?.compose_path || tplSnap?.synthesized_compose_path) && (
                  <div className="break-all text-emerald-800">
                    compose={verifyResult?.compose_path ?? tplSnap?.synthesized_compose_path}
                  </div>
                )}
              </div>
            )}

            {notice && (
              <div
                data-testid="deploy-cont-notice"
                className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 font-mono text-[11px] text-emerald-900"
              >
                {notice}
              </div>
            )}

            {error && (
              <div
                data-testid="deploy-cont-error"
                className="rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 font-mono text-[11px] text-rose-800"
              >
                {error}
              </div>
            )}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-100 bg-slate-50 px-5 py-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                data-testid="deploy-cont-launch-headless-btn"
                disabled={busy}
                onClick={() => void handleLaunchHeadless()}
                className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900 px-3 py-1.5 font-semibold text-white hover:bg-slate-800 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                <span>{t("deployContLaunchHeadlessBtn")}</span>
              </button>
              <button
                type="button"
                data-testid="deploy-cont-assign-mcp-btn"
                disabled={busy}
                onClick={() => void handleAssignMcp()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-medium text-slate-800 hover:bg-slate-100 disabled:opacity-50"
              >
                <Terminal className="h-3.5 w-3.5" />
                <span>{t("deployContAssignMcpBtn")}</span>
              </button>
              <button
                type="button"
                data-testid="deploy-cont-verify-redeploy-btn"
                disabled={busy}
                onClick={() => void handleVerifyRedeploy()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-300 bg-sky-50 px-3 py-1.5 font-semibold text-sky-900 hover:bg-sky-100 disabled:opacity-50"
              >
                <ClipboardCheck className="h-3.5 w-3.5" />
                <span>{t("deployContVerifyRedeployBtn")}</span>
              </button>
              <button
                type="button"
                data-testid="deploy-cont-open-tasks-btn"
                onClick={() => {
                  if (typeof window !== "undefined") {
                    window.dispatchEvent(
                      new CustomEvent("wpmmcc:navigate-global", {
                        detail: { view: "tasks", focusId: ticket.task_id },
                      })
                    );
                  }
                  onClose();
                }}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-medium text-slate-700 hover:bg-slate-100"
              >
                <span>{t("deployContOpenTasksBtn")}</span>
              </button>
            </div>

            <button
              type="button"
              data-testid="deploy-cont-confirm-create-app-btn"
              disabled={busy || !isRecipeVerified}
              onClick={() => setConfirmL3Open(true)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3.5 py-1.5 font-semibold text-white hover:bg-emerald-700 disabled:opacity-50"
            >
              {isRecipeVerified ? (
                <ShieldCheck className="h-3.5 w-3.5" />
              ) : (
                <Rocket className="h-3.5 w-3.5" />
              )}
              <span>{t("deployContConfirmCreateAppBtn")}</span>
            </button>
          </div>
        </div>
      </div>

      <ConfirmL3Modal
        open={confirmL3Open}
        title={t("deployContConfirmCreateAppTitle")}
        description={t("deployContConfirmCreateAppDesc")}
        targetSummary={`workspace=${workspaceId} · app=${appName.trim()} · host=${ticket.target_host_id}:${hostPort} · task=${ticket.task_id}`}
        confirmLabel={t("deployContConfirmCreateAppBtn")}
        busy={busy}
        onCancel={() => setConfirmL3Open(false)}
        onConfirm={() => void handleConfirmCreateApp()}
      />
    </>
  );
}
