import { useEffect, useRef, useState } from "react";
import type { DeployContinuationTicket } from "../components/DeployContinuationModal";
import { useI18n, type MessageKey } from "../i18n";
import { dispatch, type AgentAdapterDto, type BoardCardDto, type IndexedProjectDto } from "../services/bridge";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import { installTaskNote, isInstallTask, visibleBoardNote } from "../utils/installTaskNotes";
import { normalizeGitHubRepository } from "../utils/githubRepository";

interface TemplateInstallTaskDto {
  task_id: string;
  repo_name: string;
  git_url: string;
  assigned_agent_id: string;
  status: string;
  continuation_ticket?: DeployContinuationTicket | null;
  updated_at?: string;
}

const COLUMN_LABELS: Record<BoardCardDto["column"], MessageKey> = {
  todo: "boardColTodo",
  doing: "boardColDoing",
  testing: "boardColTesting",
  done: "boardColDone",
};

export default function TemplateInstallTasksView({
  projects,
  initialRepository = "",
  initialProjectDir = "",
  failedServiceId,
  missingCompose = false,
  onOpenBoard,
  onOpenContinuation,
}: {
  projects: readonly IndexedProjectDto[];
  initialRepository?: string;
  initialProjectDir?: string;
  failedServiceId?: string;
  missingCompose?: boolean;
  onOpenBoard: (dir: string) => void;
  onOpenContinuation?: (ticket: DeployContinuationTicket) => void;
}) {
  const { t } = useI18n();
  const [repository, setRepository] = useState(initialRepository);
  const [projectDir, setProjectDir] = useState(initialProjectDir);
  const [requirements, setRequirements] = useState("");
  const [adapters, setAdapters] = useState<AgentAdapterDto[]>([]);
  const [scanStatus, setScanStatus] = useState<"loading" | "ready" | "failed">("loading");
  const [agentId, setAgentId] = useState("");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [savedDir, setSavedDir] = useState<string | null>(null);
  const [reload, setReload] = useState(0);
  const [listing, setListing] = useState<{
    dir: string;
    cards: BoardCardDto[] | null;
  } | null>(null);
  const [continuationTasks, setContinuationTasks] = useState<TemplateInstallTaskDto[]>([]);
  const [launchFeedback, setLaunchFeedback] = useState<string | null>(null);
  const savingRef = useRef(false);
  const editedRepository = useRef(false);
  const availableProjects = projects.filter((project) => project.exists_on_disk);
  const projectAvailable = availableProjects.some((project) => project.root_path === projectDir);
  const currentListing = listing?.dir === projectDir ? listing : null;
  const contextNote = projectDir !== initialProjectDir ? null
    : failedServiceId ? t("templatesInstallTaskService", { service: failedServiceId })
    : missingCompose ? t("envGitHubInstallNoCompose") : null;

  useEffect(() => {
    let cancelled = false;
    void dispatch(null, { command: "agent_scan" }).then((result) => {
      if (cancelled) return;
      if (!result.ok || !Array.isArray(result.data)) {
        setScanStatus("failed");
        return;
      }
      setAdapters((result.data as AgentAdapterDto[]).filter((adapter) =>
        adapter.status === "connected_healthy" || adapter.status === "connected_needs_update"
        || adapter.status === "installed_not_connected" || adapter.status === "guided_manual_ready"
      ));
      setScanStatus("ready");
    }).catch(() => {
      if (!cancelled) setScanStatus("failed");
    });
    return () => { cancelled = true; };
  }, []);

  useEffect(() => {
    if (initialRepository || !projectAvailable || projectDir !== initialProjectDir) return;
    let cancelled = false;
    void dispatch(projectDir, {
      command: "project_git_remote_get",
      params: { name: "origin" },
    }).then((result) => {
      if (cancelled || editedRepository.current || !result.ok) return;
      const data = result.data as { url?: unknown } | null;
      const url = typeof data?.url === "string" ? normalizeGitHubRepository(data.url) : null;
      if (url) setRepository(url);
    }).catch(() => {
      // Repositories with no readable GitHub origin can still be entered manually.
    });
    return () => { cancelled = true; };
  }, [initialRepository, initialProjectDir, projectAvailable, projectDir]);

  useEffect(() => {
    setListing(null);
    if (!projectAvailable) return;
    let cancelled = false;
    void dispatch(projectDir, { command: "board_list" }).then((result) => {
      if (cancelled) return;
      const data = result.data as { cards?: BoardCardDto[] } | null;
      setListing({
        dir: projectDir,
        cards: result.ok && Array.isArray(data?.cards)
          ? data.cards.filter((card) => isInstallTask(card.note))
          : null,
      });
    }).catch(() => {
      if (!cancelled) setListing({ dir: projectDir, cards: null });
    });
    return () => { cancelled = true; };
  }, [projectAvailable, projectDir, reload]);

  useEffect(() => {
    let cancelled = false;
    void dispatch(null, { command: "template_task_list" })
      .then((res) => {
        if (cancelled || !res.ok || !res.data || typeof res.data !== "object") return;
        const tasks = (res.data as { tasks?: TemplateInstallTaskDto[] }).tasks;
        setContinuationTasks(Array.isArray(tasks) ? tasks : []);
      })
      .catch(() => {
        if (!cancelled) setContinuationTasks([]);
      });
    return () => {
      cancelled = true;
    };
  }, [reload]);

  const handleLaunchContinuationHeadless = async (task: TemplateInstallTaskDto) => {
    const chosenAgent = agentId || task.assigned_agent_id || adapters[0]?.id || "claude";
    setLaunchFeedback(null);
    const res = await dispatch(null, {
      command: "task_agent_launch",
      params: {
        task_id: task.task_id,
        assignment_id: task.continuation_ticket?.assignment_id ?? null,
        agent_id: chosenAgent,
        worktree_path: task.continuation_ticket?.worktree_path ?? null,
        prompt: null,
        bound_skill_ids: [],
      },
    });
    if (!res.ok) {
      setError(`${res.error?.code ?? "AGENT_LAUNCH_FAILED"}: ${res.error?.message ?? ""}`);
      return;
    }
    setLaunchFeedback(`task.agent.launch -> ${chosenAgent} (${task.task_id})`);
    setReload((v) => v + 1);
  };

  async function saveTask() {
    if (savingRef.current || !projectAvailable || !requirements.trim()) return;
    setError(null);
    setSavedDir(null);
    const url = normalizeGitHubRepository(repository);
    if (!url) {
      setError(t("templatesOpenSourceInvalid"));
      return;
    }
    savingRef.current = true;
    setSaving(true);
    try {
      const owner = adapters.find((adapter) => adapter.id === agentId);
      const result = await dispatch(projectDir, {
        command: "board_upsert",
        params: {
          card_id: null,
          title: t("templatesInstallTaskTitle", { repository: url.slice("https://github.com/".length, -4) }),
          column: "todo",
          note: installTaskNote([
            t("templatesInstallTaskRepository", { repository: url }),
            contextNote,
            owner ? t("templatesInstallTaskAgentNote", { agent: owner.name }) : null,
            t("templatesInstallTaskRequirements"),
            requirements.trim(),
          ].filter((line) => line !== null)),
        },
      });
      if (!result.ok) {
        setError(result.error?.message ?? t("boardCreateCardFail"));
        return;
      }
      if (!(result.data as BoardCardDto | null)?.card_id) {
        setError(t("templatesInstallTaskUnconfirmed"));
        return;
      }
      setSavedDir(projectDir);
      setRequirements("");
      setReload((value) => value + 1);
    } catch {
      setError(t("boardCreateCardFail"));
    } finally {
      savingRef.current = false;
      setSaving(false);
    }
  }

  return (
    <div className="mx-auto max-w-6xl">
      <Panel>
        <PanelHeader title={t("templatesSectionTasks")} desc={t("templatesInstallTaskDesc")} />
        <form className="space-y-3 p-4" onSubmit={(event) => { event.preventDefault(); void saveTask(); }}>
          <fieldset disabled={saving} className="space-y-3">
            {contextNote && <p className="text-sm">{contextNote}</p>}
            <Field label={t("wizardGitUrl")}>
              <input aria-label={t("wizardGitUrl")} type="url" value={repository} onChange={(event) => {
                editedRepository.current = true;
                setRepository(event.target.value);
                setSavedDir(null);
                setError(null);
              }} required className="w-full rounded border px-3 py-2 text-sm" />
            </Field>
            <Field label={t("containersChooseProject")}>
              <select aria-label={t("containersChooseProject")} value={projectAvailable ? projectDir : ""} onChange={(event) => {
                setProjectDir(event.target.value);
                setSavedDir(null);
                setError(null);
              }} required className="w-full rounded border px-3 py-2 text-sm">
                <option value="" disabled>{t(availableProjects.length ? "containersChooseProject" : "containersNoIndexedProject")}</option>
                {availableProjects.map((project) => <option key={project.project_id} value={project.root_path}>{project.name}</option>)}
              </select>
            </Field>
            <Field label={t("templatesInstallTaskAgent")}>
              <select aria-label={t("templatesInstallTaskAgent")} value={agentId} onChange={(event) => setAgentId(event.target.value)} className="w-full rounded border px-3 py-2 text-sm">
                <option value="">{t("templatesInstallTaskUnassigned")}</option>
                {adapters.map((adapter) => <option key={adapter.id} value={adapter.id}>{adapter.name}</option>)}
              </select>
              {scanStatus !== "ready" ? (
                <p role="status" className="text-xs text-ink-600">
                  {t(scanStatus === "loading" ? "templatesInstallTaskScanning" : "templatesInstallTaskScanFailed")}
                </p>
              ) : adapters.length === 0 && (
                <p role="status" className="text-xs text-ink-600">{t("templatesInstallTaskNoAgent")}</p>
              )}
            </Field>
            <Field label={t("templatesInstallTaskRequirements")}>
              <textarea aria-label={t("templatesInstallTaskRequirements")} value={requirements} onChange={(event) => {
                setRequirements(event.target.value);
                setSavedDir(null);
                setError(null);
              }} rows={4} maxLength={8000} required className="w-full rounded border px-3 py-2 text-sm" />
            </Field>
            <Button type="submit" disabled={!projectAvailable || !repository.trim() || !requirements.trim()}>
              {t("templatesInstallTaskSave")}
            </Button>
          </fieldset>
          {error && <p role="alert" className="text-sm text-red-700">{error}</p>}
          {savedDir && <p role="status" className="text-sm">{t("templatesInstallTaskSaved")}</p>}
          {projectAvailable && (
            <Button size="sm" variant="secondary" onClick={() => onOpenBoard(projectDir)}>
              {t("navBoard")}
            </Button>
          )}
        </form>
      </Panel>
      {continuationTasks.length > 0 && (
        <Panel className="mt-4" data-testid="template-install-continuation-tasks">
          <PanelHeader
            title={t("v2InstallTaskListTitle")}
            desc={t("v2InstallTaskListDesc")}
            action={
              <Button size="sm" variant="secondary" onClick={() => setReload((value) => value + 1)}>
                {t("shellRefreshBtn")}
              </Button>
            }
          />
          {launchFeedback && (
            <div className="mx-4 mt-3 rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 font-mono text-xs text-emerald-900">
              {launchFeedback}
            </div>
          )}
          <ul className="divide-y">
            {continuationTasks.map((task) => (
              <li
                key={task.task_id}
                data-testid={`install-continuation-row-${task.task_id}`}
                className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-ink-900">{task.repo_name}</span>
                    <Badge tone={task.status === "completed" ? "good" : "warn"}>
                      {task.status}
                    </Badge>
                    {task.continuation_ticket && (
                      <Badge tone="danger">{task.continuation_ticket.stuck_step}</Badge>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-ink-500">
                    {`task_id=${task.task_id} · url=${task.git_url} · agent=${task.assigned_agent_id}`}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    size="sm"
                    onClick={() => void handleLaunchContinuationHeadless(task)}
                  >
                    {t("deployContLaunchHeadlessBtn")}
                  </Button>
                  {task.continuation_ticket && onOpenContinuation && (
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => onOpenContinuation(task.continuation_ticket!)}
                    >
                      {t("deployContModalTitle")}
                    </Button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </Panel>
      )}
      {projectAvailable && (
        <Panel className="mt-4">
          <PanelHeader
            title={t("templatesInstallTaskList")}
            action={<Button size="sm" variant="secondary" onClick={() => setReload((value) => value + 1)}>{t("shellRefreshBtn")}</Button>}
          />
          {!currentListing ? (
            <p className="p-4 text-sm" role="status">{t("templatesInstallTaskListLoading")}</p>
          ) : !currentListing.cards ? (
            <p className="p-4 text-sm" role="alert">{t("templatesInstallTaskListFailed")}</p>
          ) : currentListing.cards.length === 0 ? (
            <p className="p-4 text-sm">{t("templatesInstallTaskListEmpty")}</p>
          ) : (
            <ul className="divide-y">
              {currentListing.cards.map((card) => (
                <li key={card.card_id} className="space-y-1 px-4 py-3">
                  <div className="flex flex-wrap items-center gap-2 text-sm">
                    <span className="font-medium">{card.title}</span>
                    <span className="rounded-full bg-ink-100 px-2 py-0.5 text-xs">{t(COLUMN_LABELS[card.column])}</span>
                  </div>
                  {card.note && <p className="whitespace-pre-wrap break-words text-xs text-ink-600">{visibleBoardNote(card.note)}</p>}
                </li>
              ))}
            </ul>
          )}
        </Panel>
      )}
    </div>
  );
}
