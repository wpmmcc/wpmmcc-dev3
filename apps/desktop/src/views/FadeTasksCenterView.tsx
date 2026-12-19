import { useCallback, useEffect, useState } from "react";
import {
  Bot,
  ExternalLink,
  KanbanSquare,
  ListChecks,
  Play,
  RotateCcw,
  ShieldCheck,
  Terminal,
  Wrench,
  XCircle,
} from "lucide-react";
import DeployContinuationModal, {
  type DeployContinuationTicket,
} from "../components/DeployContinuationModal";

export interface ProjectKanbanSummaryItem {
  project_id: string;
  project_name: string;
  project_dir: string;
  card_id: string;
  title: string;
  column: string;
  assigned_agent_id?: string | null;
  updated_at: string;
}
import {
  fetchFadeTasks,
  type FadeQueuedTaskDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n, type MessageKey } from "../i18n";
import { dispatch, type AgentAdapterDto, type IndexedProjectDto } from "../services/bridge";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";
import TemplateInstallTasksView from "./TemplateInstallTasksView";

type ExtendedFadeQueuedTaskDto = FadeQueuedTaskDto & {
  task_category?: string | null;
};

interface AdeProtocolAssignmentDto {
  assignment_id: string;
  scope_kind?: string;
  target_id?: string;
  lifecycle_mode?: string;
  item_kind: string;
  task_category?: string | null;
  item_id: string;
  title: string;
  assigned_agent_id: string;
  worktree_path?: string | null;
  status: string;
  followup_rounds?: number;
  last_health_snapshot?: string | null;
  linked_fade_task_id?: string | null;
  continuation_ticket?: DeployContinuationTicket | null;
}

type TasksCenterTab = "ops" | "ade" | "kanban";

const TASK_CATEGORY_KEYS: Record<string, MessageKey> = {
  deploy_continuation: "tasksCategoryDeployContinuation",
  container_ops: "tasksCategoryContainerOps",
  app_ops: "tasksCategoryAppOps",
  workflow_trigger: "tasksCategoryWorkflowTrigger",
  backup_anomaly: "tasksCategoryBackupAnomaly",
  revocation_cleanup: "tasksCategoryRevocationCleanup",
  agent_probe: "tasksCategoryAgentProbe",
};

const OPS_CATEGORY_FILTERS = [
  "all",
  "deploy_continuation",
  "container_ops",
  "app_ops",
  "workflow_trigger",
  "backup_anomaly",
  "revocation_cleanup",
] as const;

type OpsCategoryFilter = (typeof OPS_CATEGORY_FILTERS)[number];

const FALLBACK_AGENTS = ["claude", "codex", "gemini", "opencode"];

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  refreshToken: number;
  projects?: readonly IndexedProjectDto[];
  installTaskPrefill?: {
    repository?: string;
    projectDir?: string;
    serviceId?: string;
  } | null;
  onOpenBoard?: (dir: string) => void;
  onOpenContinuation?: (ticket: DeployContinuationTicket) => void;
}

export default function FadeTasksCenterView({
  activeWorkspace,
  refreshToken,
  projects = [],
  installTaskPrefill = null,
  onOpenBoard = () => {},
  onOpenContinuation,
}: Props) {
  const { t } = useI18n();
  const [activeTab, setActiveTab] = useState<TasksCenterTab>("ops");
  const [opsFilter, setOpsFilter] = useState<OpsCategoryFilter>("all");
  const [tasks, setTasks] = useState<ExtendedFadeQueuedTaskDto[]>([]);
  const [adeAssignments, setAdeAssignments] = useState<AdeProtocolAssignmentDto[]>([]);
  const [kanbanItems, setKanbanItems] = useState<ProjectKanbanSummaryItem[]>([]);
  const [adapters, setAdapters] = useState<AgentAdapterDto[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<string>("claude");
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [noticeBanner, setNoticeBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [localContinuationTicket, setLocalContinuationTicket] =
    useState<DeployContinuationTicket | null>(null);

  const openContinuation = (ticket: DeployContinuationTicket) => {
    if (onOpenContinuation) {
      onOpenContinuation(ticket);
    } else {
      setLocalContinuationTicket(ticket);
    }
  };

  const loadTasks = useCallback(async () => {
    try {
      setErrorBanner(null);
      const [list, adeRes, kanbanRes, agentRes] = await Promise.all([
        fetchFadeTasks(activeWorkspace.workspace_id),
        dispatch(null, {
          command: "ade_task_list",
          params: { filter_project_id: null },
        }),
        dispatch(null, {
          command: "fade_task_project_kanban_summary",
          params: { workspace_id: activeWorkspace.workspace_id },
        }).catch(() => null),
        dispatch(null, { command: "agent_scan" }).catch(() => null),
      ]);
      setTasks(list as ExtendedFadeQueuedTaskDto[]);
      if (adeRes.ok && adeRes.data) {
        const items =
          ((adeRes.data as { assignments?: AdeProtocolAssignmentDto[] }).assignments) ?? [];
        setAdeAssignments(items);
      }
      if (kanbanRes?.ok && kanbanRes.data && typeof kanbanRes.data === "object") {
        const items =
          ((kanbanRes.data as { items?: ProjectKanbanSummaryItem[] }).items) ?? [];
        setKanbanItems(Array.isArray(items) ? items : []);
      } else {
        setKanbanItems([]);
      }
      if (agentRes?.ok && Array.isArray(agentRes.data)) {
        const listAgents = (agentRes.data as AgentAdapterDto[]).filter(
          (a) => a.id !== "wpmmcc-mock-agent"
        );
        setAdapters(listAgents);
        const preferred =
          listAgents.find(
            (a) =>
              a.status === "connected_healthy" ||
              a.status === "connected_needs_update" ||
              a.status === "installed_not_connected"
          )?.id ?? listAgents[0]?.id;
        if (preferred) setSelectedAgent(preferred);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? "");
      setErrorBanner(msg);
    }
  }, [activeWorkspace.workspace_id]);

  useEffect(() => {
    void loadTasks();
  }, [loadTasks, refreshToken]);

  const handleEnqueueFormalTask = async () => {
    setBusy(true);
    setErrorBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_task_queue_manage",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          action: "enqueue_and_run",
          task_id: null,
          task_kind: "dev_agent_probe",
          target_asset_id: null,
          title: t("fadeTasksRunFormalGitBtn"),
          execution_mode: "formal",
          external_agent_bin: "git",
        },
      });
      await loadTasks();
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "TASK_ENQUEUE_FAILED"}: ${res.error?.message ?? ""}`);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleTaskAction = async (
    taskId: string,
    action: "cancel" | "retry" | "recover"
  ) => {
    setBusy(true);
    setErrorBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_task_queue_manage",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          action,
          task_id: taskId,
          task_kind: null,
          target_asset_id: null,
          title: null,
          execution_mode: null,
          external_agent_bin: null,
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "TASK_ACTION_FAILED"}: ${res.error?.message ?? ""}`);
      }
      await loadTasks();
    } finally {
      setBusy(false);
    }
  };

  const handleLaunchHeadless = async (ade: AdeProtocolAssignmentDto) => {
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const agentId = selectedAgent || ade.assigned_agent_id || "claude";
      const res = await dispatch(null, {
        command: "task_agent_launch",
        params: {
          task_id: ade.item_id,
          assignment_id: ade.assignment_id,
          agent_id: agentId,
          worktree_path: ade.worktree_path ?? null,
          prompt: null,
          bound_skill_ids: [],
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "AGENT_LAUNCH_FAILED"}: ${res.error?.message ?? ""}`);
      } else {
        setNoticeBanner(`task.agent.launch -> ${agentId} (${ade.assignment_id})`);
      }
      await loadTasks();
    } finally {
      setBusy(false);
    }
  };

  const handleAssignMcpClaim = async (ade: AdeProtocolAssignmentDto) => {
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const agentId = selectedAgent || ade.assigned_agent_id || "claude";
      const res = await dispatch(null, {
        command: "ade_task_claim",
        params: {
          assignment_id: ade.assignment_id,
          agent_id: agentId,
          note: "Marked ready for MCP claim from Task Center",
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "ADE_CLAIM_FAILED"}: ${res.error?.message ?? ""}`);
      } else {
        setNoticeBanner(
          `MCP claim ready: assignment=${ade.assignment_id} · agent=${agentId} (ade_task_list / ade_task_claim)`
        );
      }
      await loadTasks();
    } finally {
      setBusy(false);
    }
  };

  const handleTriggerNextFollowup = async (assignmentId: string) => {
    setBusy(true);
    setErrorBanner(null);
    try {
      const res = await dispatch(null, {
        command: "ade_task_execute",
        params: {
          assignment_id: assignmentId,
          simulate_quota_failover: false,
          bound_skill_ids: null,
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "ADE_EXEC_FAILED"}: ${res.error?.message ?? ""}`);
      }
      await loadTasks();
    } finally {
      setBusy(false);
    }
  };

  const handleResolveFollowup = async (assignmentId: string) => {
    setBusy(true);
    setErrorBanner(null);
    try {
      const res = await dispatch(null, {
        command: "ade_task_review",
        params: {
          assignment_id: assignmentId,
          decision: "resolve_followup",
          reviewer_note: "Resolved from Unified Task Center",
          line_comments: [],
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "ADE_REVIEW_FAILED"}: ${res.error?.message ?? ""}`);
      }
      await loadTasks();
    } finally {
      setBusy(false);
    }
  };

  const resolveTaskCategory = (raw?: string | null, fallbackKind?: string): string => {
    if (raw && raw in TASK_CATEGORY_KEYS) return raw;
    if (fallbackKind === "deploy_continuation") return "deploy_continuation";
    if (fallbackKind === "backup" || fallbackKind === "restore") return "backup_anomaly";
    if (fallbackKind === "revocation_cleanup") return "revocation_cleanup";
    if (fallbackKind === "deploy") return "app_ops";
    if (fallbackKind === "dev_agent_probe") return "agent_probe";
    return "container_ops";
  };

  const filteredOpsTasks =
    opsFilter === "all"
      ? tasks
      : tasks.filter((task) => resolveTaskCategory(task.task_category, task.task_kind) === opsFilter);

  const usableAdapters =
    adapters.length > 0
      ? adapters
      : FALLBACK_AGENTS.map((id) => ({
          id,
          name: id,
          region: "global",
          status: "available",
          install_mode: "cli",
          config_path: null,
          guided_snippet: null,
        }));

  return (
    <div data-testid="fade-tasks-workbench" className="space-y-4">
      <div className="flex flex-wrap gap-1.5" data-testid="fade-tasks-tabs">
        <Button
          size="sm"
          data-testid="fade-tasks-tab-ops"
          variant={activeTab === "ops" ? "primary" : "secondary"}
          onClick={() => setActiveTab("ops")}
        >
          <ListChecks className="h-3.5 w-3.5" />
          <span>
            {t("tasksCenterTabOps")} ({tasks.length})
          </span>
        </Button>
        <Button
          size="sm"
          data-testid="fade-tasks-tab-ade"
          variant={activeTab === "ade" ? "primary" : "secondary"}
          onClick={() => setActiveTab("ade")}
        >
          <Bot className="h-3.5 w-3.5" />
          <span>
            {t("tasksCenterTabAde")} ({adeAssignments.length})
          </span>
        </Button>
        <Button
          size="sm"
          data-testid="fade-tasks-tab-kanban"
          variant={activeTab === "kanban" ? "primary" : "secondary"}
          onClick={() => setActiveTab("kanban")}
        >
          <KanbanSquare className="h-3.5 w-3.5" />
          <span>
            {t("tasksCenterTabKanban")} ({kanbanItems.length})
          </span>
        </Button>
      </div>

      {noticeBanner && (
        <div
          data-testid="fade-tasks-notice-banner"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 font-mono text-xs text-emerald-900"
        >
          {noticeBanner}
        </div>
      )}

      {errorBanner && (
        <div
          data-testid="fade-tasks-error-banner"
          className="rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 font-mono text-xs text-rose-800"
        >
          {errorBanner}
        </div>
      )}

      {activeTab === "ops" && (
        <>
          <Panel>
            <PanelHeader
              title={t("fadeTasksTitle")}
              desc={t("fadeTasksSubtitle")}
              action={
                <Button
                  size="sm"
                  data-testid="fade-tasks-run-formal-btn"
                  disabled={busy}
                  onClick={() => void handleEnqueueFormalTask()}
                >
                  <Play className="h-3.5 w-3.5" />
                  <span>{t("fadeTasksRunFormalGitBtn")}</span>
                </Button>
              }
            />

            <div className="flex flex-wrap gap-1.5 border-b border-ink-100 px-4 py-2.5">
              {OPS_CATEGORY_FILTERS.map((cat) => (
                <Button
                  key={cat}
                  size="sm"
                  data-testid={`fade-tasks-ops-filter-${cat}`}
                  variant={opsFilter === cat ? "primary" : "secondary"}
                  onClick={() => setOpsFilter(cat)}
                >
                  <span>
                    {cat === "all" ? t("fadeAppTypeAll") : t(TASK_CATEGORY_KEYS[cat])}
                  </span>
                </Button>
              ))}
            </div>

            {filteredOpsTasks.length === 0 ? (
              <div
                data-testid="fade-tasks-empty"
                className="flex items-center gap-2.5 px-4 py-6 text-xs text-ink-500"
              >
                <ListChecks className="h-4 w-4 text-ink-400" />
                <span>{t("fadeTasksEmpty")}</span>
              </div>
            ) : (
              <div className="divide-y divide-ink-100">
                {filteredOpsTasks.map((task) => {
                  const isFailed =
                    task.status === "failed" || task.status === "aborted_by_revocation";
                  const isRunning = task.status === "queued" || task.status === "running";
                  const cat = resolveTaskCategory(task.task_category, task.task_kind);
                  const linkedAde = adeAssignments.find(
                    (a) =>
                      a.linked_fade_task_id === task.task_id ||
                      a.item_id === task.task_id ||
                      a.continuation_ticket?.task_id === task.task_id
                  );
                  return (
                    <div
                      key={task.task_id}
                      data-testid={`fade-task-row-${task.task_id}`}
                      className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                    >
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-ink-900">{task.title}</span>
                          <Badge tone={isFailed ? "warn" : task.status === "succeeded" ? "good" : "neutral"}>
                            {task.status === "tool_available"
                              ? t("fadeTasksToolAvailable")
                              : `${task.status} (${task.progress_pct}%)`}
                          </Badge>
                          <Badge tone="accent">{t(TASK_CATEGORY_KEYS[cat])}</Badge>
                          <Badge tone="neutral">{task.execution_mode}</Badge>
                          <span className="font-mono text-[11px] text-ink-500">{task.task_kind}</span>
                        </div>
                        <div className="font-mono text-[11px] text-ink-500">
                          {`task_id=${task.task_id} · ws=${task.pinned_workspace_id} · member=${task.pinned_member_id ?? "local"} · device=${task.pinned_device_id} · asset=${task.pinned_target_asset_id} · policy=v${task.pinned_policy_version}`}
                        </div>
                        {task.result_summary && (
                          <div className="font-mono text-[11px] text-emerald-800">
                            {task.result_summary}
                          </div>
                        )}
                        {(task.error_code || task.error_message) && (
                          <div
                            data-testid={`fade-task-error-${task.task_id}`}
                            className="font-mono text-[11px] text-rose-700"
                          >
                            {`${task.error_code ?? "ERROR"}: ${task.error_message ?? ""}`}
                          </div>
                        )}
                      </div>

                      <div className="flex flex-wrap items-center gap-1.5">
                        {linkedAde?.continuation_ticket && (
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-task-open-cont-${task.task_id}`}
                            onClick={() => openContinuation(linkedAde.continuation_ticket!)}
                          >
                            <Wrench className="h-3 w-3" />
                            <span>{t("deployContModalTitle")}</span>
                          </Button>
                        )}
                        {task.status === "failed" && task.task_kind !== "dev_agent_probe" && (
                          <>
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={busy}
                              onClick={() => void handleTaskAction(task.task_id, "retry")}
                            >
                              <RotateCcw className="h-3 w-3" />
                              <span>{t("fadeTasksRetryBtn")}</span>
                            </Button>
                            <Button
                              size="sm"
                              variant="secondary"
                              disabled={busy}
                              onClick={() => void handleTaskAction(task.task_id, "recover")}
                            >
                              <ShieldCheck className="h-3 w-3" />
                              <span>{t("fadeTasksRecoverBtn")}</span>
                            </Button>
                          </>
                        )}
                        {isRunning && (
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={busy}
                            onClick={() => void handleTaskAction(task.task_id, "cancel")}
                          >
                            <XCircle className="h-3 w-3" />
                            <span>{t("fadeTasksCancelBtn")}</span>
                          </Button>
                        )}
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </Panel>

          <TemplateInstallTasksView
            key={`${installTaskPrefill?.repository ?? ""}:${installTaskPrefill?.projectDir ?? ""}:${installTaskPrefill?.serviceId ?? ""}`}
            projects={projects}
            initialRepository={installTaskPrefill?.repository}
            initialProjectDir={installTaskPrefill?.projectDir}
            failedServiceId={installTaskPrefill?.serviceId}
            missingCompose={Boolean(installTaskPrefill?.projectDir && !installTaskPrefill?.serviceId)}
            onOpenBoard={onOpenBoard}
            onOpenContinuation={openContinuation}
          />
        </>
      )}

      {activeTab === "ade" && (
        <Panel>
          <PanelHeader
            title={t("fadeAdePanelTitle")}
            desc={t("fadeAdePanelDesc")}
            action={
              <div className="flex items-center gap-2 text-xs">
                <label className="text-ink-600">{t("deployContSelectAgentLabel")}</label>
                <select
                  data-testid="fade-ade-agent-select"
                  value={selectedAgent}
                  onChange={(e) => setSelectedAgent(e.target.value)}
                  className="rounded-lg border border-ink-200 bg-white px-2.5 py-1 text-xs"
                >
                  {usableAdapters.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.id})
                    </option>
                  ))}
                </select>
              </div>
            }
          />
          {adeAssignments.length === 0 ? (
            <div className="px-4 py-6 text-xs text-ink-500">{t("fadeAdeEmpty")}</div>
          ) : (
            <div data-testid="fade-ade-protocol-tasks-panel" className="divide-y divide-ink-100">
              {adeAssignments.map((ade) => {
                const isStateless = ade.lifecycle_mode === "stateless_followup";
                const isResolved = ade.status === "resolved";
                const cat = resolveTaskCategory(ade.task_category, ade.item_kind);
                return (
                  <div
                    key={ade.assignment_id}
                    data-testid={`fade-ade-row-${ade.assignment_id}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-ink-900">{ade.title}</span>
                        <Badge tone="accent">{ade.scope_kind ?? "project"}</Badge>
                        <Badge tone="neutral">{t(TASK_CATEGORY_KEYS[cat])}</Badge>
                        <Badge tone={isStateless ? "good" : "neutral"}>
                          {ade.lifecycle_mode ?? "stateful_worktree"}
                        </Badge>
                        <Badge tone={isResolved ? "neutral" : "good"}>{ade.status}</Badge>
                        <Badge tone="neutral">
                          {t("fadeAdeRoundsBadge", { count: ade.followup_rounds ?? 0 })}
                        </Badge>
                      </div>
                      <div className="font-mono text-[11px] text-ink-500">
                        {`ade_id=${ade.assignment_id} · target=${ade.target_id ?? "-"} · item=${ade.item_id} (${ade.item_kind}) · agent=${ade.assigned_agent_id} · fade_task=${ade.linked_fade_task_id ?? "-"}`}
                      </div>
                      {ade.last_health_snapshot && (
                        <div className="font-mono text-[11px] text-emerald-800">
                          {ade.last_health_snapshot}
                        </div>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {!isResolved && (
                        <>
                          <Button
                            size="sm"
                            data-testid={`fade-ade-launch-headless-${ade.assignment_id}`}
                            disabled={busy}
                            onClick={() => void handleLaunchHeadless(ade)}
                          >
                            <Play className="h-3 w-3" />
                            <span>{t("deployContLaunchHeadlessBtn")}</span>
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            data-testid={`fade-ade-assign-mcp-${ade.assignment_id}`}
                            disabled={busy}
                            onClick={() => void handleAssignMcpClaim(ade)}
                          >
                            <Terminal className="h-3 w-3" />
                            <span>{t("deployContAssignMcpBtn")}</span>
                          </Button>
                        </>
                      )}
                      {ade.continuation_ticket && (
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`fade-ade-open-cont-${ade.assignment_id}`}
                          onClick={() => openContinuation(ade.continuation_ticket!)}
                        >
                          <Wrench className="h-3 w-3" />
                          <span>{t("deployContModalTitle")}</span>
                        </Button>
                      )}
                      {isStateless && !isResolved && (
                        <>
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={busy}
                            onClick={() => void handleTriggerNextFollowup(ade.assignment_id)}
                          >
                            <Play className="h-3 w-3" />
                            <span>{t("fadeAdeTriggerNextRoundBtn")}</span>
                          </Button>
                          <Button
                            size="sm"
                            variant="secondary"
                            disabled={busy}
                            onClick={() => void handleResolveFollowup(ade.assignment_id)}
                          >
                            <ShieldCheck className="h-3 w-3" />
                            <span>{t("fadeAdeResolveFollowupBtn")}</span>
                          </Button>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </Panel>
      )}

      {activeTab === "kanban" && (
        <Panel data-testid="fade-tasks-kanban-summary-panel">
          <PanelHeader
            title={t("tasksCenterTabKanban")}
            desc={t("tasksCenterKanbanReadOnlyHint")}
            action={
              <Button size="sm" variant="secondary" onClick={() => void loadTasks()}>
                <span>{t("refreshBtn")}</span>
              </Button>
            }
          />
          {kanbanItems.length === 0 ? (
            <div
              data-testid="fade-tasks-kanban-empty"
              className="flex items-center gap-2.5 px-4 py-6 text-xs text-ink-500"
            >
              <KanbanSquare className="h-4 w-4 text-ink-400" />
              <span>{t("tasksCenterEmptyKanban")}</span>
            </div>
          ) : (
            <div className="divide-y divide-ink-100">
              {kanbanItems.map((item) => (
                <div
                  key={`${item.project_id}:${item.card_id}`}
                  data-testid={`fade-kanban-summary-row-${item.card_id}`}
                  className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-ink-900">{item.title}</span>
                      <Badge tone="accent">{item.project_name}</Badge>
                      <Badge tone={item.column === "done" ? "good" : "neutral"}>
                        {item.column}
                      </Badge>
                      {item.assigned_agent_id && (
                        <Badge tone="neutral">{item.assigned_agent_id}</Badge>
                      )}
                    </div>
                    <div className="font-mono text-[11px] text-ink-500">
                      {`card=${item.card_id} · project=${item.project_id} · dir=${item.project_dir} · updated=${item.updated_at}`}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid={`fade-kanban-open-board-${item.card_id}`}
                    onClick={() => onOpenBoard(item.project_dir)}
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    <span>{t("tasksCenterOpenBoardBtn")}</span>
                  </Button>
                </div>
              ))}
            </div>
          )}
        </Panel>
      )}

      {!onOpenContinuation && (
        <DeployContinuationModal
          open={localContinuationTicket !== null}
          ticket={localContinuationTicket}
          workspaceId={activeWorkspace.workspace_id}
          onClose={() => setLocalContinuationTicket(null)}
          onAppCreated={() => void loadTasks()}
        />
      )}
    </div>
  );
}
