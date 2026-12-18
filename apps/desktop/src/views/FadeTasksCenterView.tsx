import { useCallback, useEffect, useState } from "react";
import { ListChecks, Play, RotateCcw, ShieldCheck, XCircle } from "lucide-react";
import {
  fetchFadeTasks,
  type FadeQueuedTaskDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n } from "../i18n";
import { dispatch, type IndexedProjectDto } from "../services/bridge";
import { Badge, Button, Panel, PanelHeader } from "../shell/primitives";
import TemplateInstallTasksView from "./TemplateInstallTasksView";

interface AdeProtocolAssignmentDto {
  assignment_id: string;
  scope_kind?: string;
  target_id?: string;
  lifecycle_mode?: string;
  item_kind: string;
  item_id: string;
  title: string;
  assigned_agent_id: string;
  status: string;
  followup_rounds?: number;
  last_health_snapshot?: string | null;
  linked_fade_task_id?: string | null;
}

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
}

export default function FadeTasksCenterView({
  activeWorkspace,
  refreshToken,
  projects = [],
  installTaskPrefill = null,
  onOpenBoard = () => {},
}: Props) {
  const { t } = useI18n();
  const [tasks, setTasks] = useState<FadeQueuedTaskDto[]>([]);
  const [adeAssignments, setAdeAssignments] = useState<AdeProtocolAssignmentDto[]>([]);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadTasks = useCallback(async () => {
    try {
      setErrorBanner(null);
      const [list, adeRes] = await Promise.all([
        fetchFadeTasks(activeWorkspace.workspace_id),
        dispatch(null, {
          command: "ade_task_list",
          params: { filter_project_id: null },
        }),
      ]);
      setTasks(list);
      if (adeRes.ok && adeRes.data) {
        const items =
          ((adeRes.data as { assignments?: AdeProtocolAssignmentDto[] }).assignments) ?? [];
        setAdeAssignments(items);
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

  return (
    <div data-testid="fade-tasks-workbench" className="space-y-4">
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

        {errorBanner && (
          <div
            data-testid="fade-tasks-error-banner"
            className="mx-4 my-3 rounded-xl border border-rose-200 bg-rose-50 px-3.5 py-2.5 font-mono text-xs text-rose-800"
          >
            {errorBanner}
          </div>
        )}

        {tasks.length === 0 ? (
          <div
            data-testid="fade-tasks-empty"
            className="flex items-center gap-2.5 px-4 py-6 text-xs text-ink-500"
          >
            <ListChecks className="h-4 w-4 text-ink-400" />
            <span>{t("fadeTasksEmpty")}</span>
          </div>
        ) : (
          <div className="divide-y divide-ink-100">
            {tasks.map((task) => {
              const isFailed =
                task.status === "failed" || task.status === "aborted_by_revocation";
              const isRunning = task.status === "queued" || task.status === "running";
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
                        {task.status === "tool_available" ? t("fadeTasksToolAvailable") : `${task.status} (${task.progress_pct}%)`}
                      </Badge>
                      <Badge tone="accent">{task.execution_mode}</Badge>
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

                  <div className="flex items-center gap-1.5">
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

      <Panel>
        <PanelHeader title={t("fadeAdePanelTitle")} desc={t("fadeAdePanelDesc")} />
        {adeAssignments.length === 0 ? (
          <div className="px-4 py-6 text-xs text-ink-500">{t("fadeAdeEmpty")}</div>
        ) : (
          <div data-testid="fade-ade-protocol-tasks-panel" className="divide-y divide-ink-100">
            {adeAssignments.map((ade) => {
              const isStateless = ade.lifecycle_mode === "stateless_followup";
              const isResolved = ade.status === "resolved";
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
                  <div className="flex items-center gap-1.5">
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

      <TemplateInstallTasksView
        key={`${installTaskPrefill?.repository ?? ""}:${installTaskPrefill?.projectDir ?? ""}:${installTaskPrefill?.serviceId ?? ""}`}
        projects={projects}
        initialRepository={installTaskPrefill?.repository}
        initialProjectDir={installTaskPrefill?.projectDir}
        failedServiceId={installTaskPrefill?.serviceId}
        missingCompose={Boolean(installTaskPrefill?.projectDir && !installTaskPrefill?.serviceId)}
        onOpenBoard={onOpenBoard}
      />
    </div>
  );
}
