import { useCallback, useEffect, useState } from "react";
import {
  Bot,
  CheckCircle2,
  ClipboardList,
  FolderPlus,
  GitBranch,
  Package,
  Search,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import WorkspaceSafetyTab from "../components/WorkspaceSafetyTab";
import SkillsView from "./SkillsView";
import {
  getPrimaryCategoryGroup,
  resolveCategoryLabelKeys,
  TEMPLATE_CATEGORY_TAXONOMY,
} from "../utils/templateTaxonomy";
import { useI18n } from "../i18n";
import {
  dispatch,
  type CloudTemplateItemDto,
  type IndexedProjectDto,
  type OfficialTemplateSummaryDto,
  type ProfileRuntimeInfo,
  type WizardTemplatePrefill,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import type { ManagedContainerDto } from "./ContainersView";

export type TemplateSubTab = "oss" | "tasks" | "skills" | "projectTemplates";

interface OssItem {
  id: number;
  cat: string;
  name: string;
  url: string;
  lang: string;
  stars: number;
  desc: string;
  tier: string;
}

interface ProbeDto {
  repo_name: string;
  probe_tier: string;
  recommended_preset: string;
  detected_port: number;
  passed_security_preflight: boolean;
  requires_agent_assist: boolean;
  summary_note: string;
}

interface InstallTaskDto {
  task_id: string;
  repo_name: string;
  git_url: string;
  container_id?: string | null;
  assigned_agent_id: string;
  status: string;
  rules_text: string;
  requirements_text: string;
  task_doc_path: string;
  progress_logs: string[];
  updated_at: string;
}

interface SkillItem {
  id: string;
  slug: string;
  name: string;
  kind: string;
  category_name: string;
  publisher: string;
  description: string;
  install_cmd: string;
}

interface Props {
  projectDir: string;
  projects?: readonly IndexedProjectDto[];
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  initialSubTab?: TemplateSubTab;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  onOpenWizard: () => void;
  onUseTemplateInWizard?: (prefill: WizardTemplatePrefill) => void;
  onNavigateToSafety?: () => void;
}

export default function TemplatesView({
  projectDir,
  projects = [],
  refreshToken,
  profileInfo,
  initialSubTab = "oss",
  onSelectProjectDir,
  onProjectsChanged,
  onOpenWizard,
  onUseTemplateInWizard,
}: Props) {
  const { t } = useI18n();
  const [subTab, setSubTab] = useState<TemplateSubTab>(initialSubTab);
  const hasProjectDir = Boolean(projectDir.trim());
  const [selectedPrimaryCat, setSelectedPrimaryCat] = useState<string>("all");
  const [selectedSubCat, setSelectedSubCat] = useState<string>("all");
  const [officialTemplates, setOfficialTemplates] = useState<OfficialTemplateSummaryDto[]>([]);
  const [cloudTemplates, setCloudTemplates] = useState<CloudTemplateItemDto[]>([]);

  useEffect(() => {
    void (async () => {
      const offRes = await dispatch(null, { command: "template_catalog_official" });
      if (offRes.ok && offRes.data && Array.isArray((offRes.data as { templates?: unknown[] }).templates)) {
        setOfficialTemplates((offRes.data as { templates: OfficialTemplateSummaryDto[] }).templates);
      }
      const cldRes = await dispatch(null, {
        command: "cloud_templates_list",
        params: { api_base_url: null, category: null, profile: null },
      });
      if (cldRes.ok && cldRes.data && Array.isArray((cldRes.data as { items?: unknown[] }).items)) {
        setCloudTemplates((cldRes.data as { items: CloudTemplateItemDto[] }).items);
      }
    })();
  }, [refreshToken]);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // 1. Open-Source Projects state
  const [ossQuery, setOssQuery] = useState("");
  const [ossTotal, setOssTotal] = useState(0);
  const [ossItems, setOssItems] = useState<OssItem[]>([]);
  const [customGitUrl, setCustomGitUrl] = useState("https://github.com/NousResearch/hermes-agent");
  const [probeResult, setProbeResult] = useState<ProbeDto | null>(null);
  const [containers, setContainers] = useState<ManagedContainerDto[]>([]);
  const [selectedContainerId, setSelectedContainerId] = useState("__auto__");
  const [autoPreset, setAutoPreset] = useState("python-ai");
  const [delegateAgentId, setDelegateAgentId] = useState("claude-code");

  // 2. Agent Install Tasks state
  const [tasks, setTasks] = useState<InstallTaskDto[]>([]);
  const [editingTask, setEditingTask] = useState<InstallTaskDto | null>(null);
  const [taskRules, setTaskRules] = useState("");
  const [taskReqs, setTaskReqs] = useState("");
  const [taskStatus, setTaskStatus] = useState("in_progress");
  const [taskNote, setTaskNote] = useState("");

  // 3. Skills Catalog state
  const [skillQuery, setSkillQuery] = useState("");
  const [skillTotal, setSkillTotal] = useState(0);
  const [skillItems, setSkillItems] = useState<SkillItem[]>([]);
  const [mountAgent, setMountAgent] = useState("claude-code");

  // 4. Paid Project Templates state
  const [exportSourceDir, setExportSourceDir] = useState(projectDir);
  const [tplName, setTplName] = useState("enterprise-starter");
  const [tplVersion, setTplVersion] = useState("1.0.0");
  const [includeDocs, setIncludeDocs] = useState(true);
  const [includeTasks, setIncludeTasks] = useState(true);
  const [lastExportPath, setLastExportPath] = useState("");
  const [restoreArchivePath, setRestoreArchivePath] = useState("");
  const [restoreDestDir, setRestoreDestDir] = useState("");
  const [restoreProjName, setRestoreProjName] = useState("restored-from-template");

  const loadOss = useCallback(async (q: string) => {
    const res = await dispatch(null, {
      command: "oss_catalog_search",
      params: { query: q || null, category: null, page: 1, page_size: 12 },
    });
    if (res.ok && res.data) {
      const d = res.data as { total: number; items: OssItem[] };
      setOssTotal(d.total ?? 0);
      setOssItems(d.items ?? []);
    }
  }, []);

  const loadContainersAndTasks = useCallback(async () => {
    const [cRes, tRes] = await Promise.all([
      dispatch(null, { command: "container_list", params: {} }),
      dispatch(null, { command: "template_task_list" }),
    ]);
    if (cRes.ok && cRes.data) {
      setContainers(((cRes.data as { containers?: ManagedContainerDto[] }).containers) ?? []);
    }
    if (tRes.ok && tRes.data) {
      setTasks(((tRes.data as { tasks?: InstallTaskDto[] }).tasks) ?? []);
    }
  }, []);

  const loadSkills = useCallback(async (q: string) => {
    const res = await dispatch(null, {
      command: "skill_catalog_search",
      params: { query: q || null, category_id: null, kind: null, page: 1, page_size: 12 },
    });
    if (res.ok && res.data) {
      const d = res.data as { total: number; items: SkillItem[] };
      setSkillTotal(d.total ?? 0);
      setSkillItems(d.items ?? []);
    }
  }, []);

  useEffect(() => {
    void loadOss("");
    void loadContainersAndTasks();
    void loadSkills("");
  }, [loadOss, loadContainersAndTasks, loadSkills, refreshToken]);

  useEffect(() => {
    if (projectDir && !exportSourceDir) {
      setExportSourceDir(projectDir);
    } else if (!exportSourceDir && projects[0]) {
      setExportSourceDir(projects[0].root_path);
    }
  }, [projectDir, projects, exportSourceDir]);

  const handleProbeRepo = async (url: string) => {
    setCustomGitUrl(url);
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "oss_repo_probe",
        params: { git_url_or_path: url },
      });
      if (res.ok && res.data) {
        const rep = res.data as ProbeDto;
        setProbeResult(rep);
        setAutoPreset(rep.recommended_preset || "node-ts");
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleInstallOss = async (delegateToAgent: boolean) => {
    if (!customGitUrl.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const autoCreate = selectedContainerId === "__auto__";
      const res = await dispatch(null, {
        command: "oss_repo_install",
        params: {
          repo_name: probeResult?.repo_name ?? "",
          git_url: customGitUrl.trim(),
          container_id: autoCreate ? null : selectedContainerId,
          auto_create_container: autoCreate,
          target_kind: "local",
          server_id: null,
          base_preset: autoPreset,
          fallback_agent_id: delegateAgentId,
          force_agent_assist: delegateToAgent,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        await loadContainersAndTasks();
        if (delegateToAgent) {
          setNotice(t("v2OssDelegatedToAgentMsg"));
          setSubTab("tasks");
        } else {
          setNotice(t("v2OssInstalledMsg"));
        }
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSelectTaskForEdit = (task: InstallTaskDto) => {
    setEditingTask(task);
    setTaskRules(task.rules_text);
    setTaskReqs(task.requirements_text);
    setTaskStatus(task.status);
    setTaskNote("");
  };

  const handleSaveTaskUpdate = async () => {
    if (!editingTask) return;
    setBusy(true);
    try {
      const res = await dispatch(null, {
        command: "template_task_upsert",
        params: {
          task_id: editingTask.task_id,
          repo_name: editingTask.repo_name,
          git_url: editingTask.git_url,
          container_id: editingTask.container_id ?? null,
          assigned_agent_id: editingTask.assigned_agent_id,
          status: taskStatus,
          rules_text: taskRules,
          requirements_text: taskReqs,
          progress_note: taskNote || null,
        },
      });
      if (res.ok) {
        setNotice(t("v2InstallTaskUpdatedMsg"));
        await loadContainersAndTasks();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExecuteInstallTask = async (taskId: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "template_task_execute",
        params: {
          task_id: taskId,
          simulate_quota_failover: false,
        },
      });
      if (res.ok && res.data) {
        const d = res.data as { account_used?: string; task?: typeof editingTask };
        setNotice(
          t("v2InstallTaskExecutedMsg", {
            account: d.account_used ?? editingTask?.assigned_agent_id ?? "agent",
          })
        );
        if (d.task) {
          setEditingTask(d.task);
          setTaskStatus(d.task.status);
        }
        await loadContainersAndTasks();
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyMountSkill = async (skillId: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "skill_verify_and_mount",
        params: {
          skill_id: skillId,
          target_agents: [mountAgent],
          inline_content_override: null,
        },
      });
      if (res.ok && res.data) {
        const v = res.data as { can_publish: boolean; lifecycle_state: string };
        setNotice(
          v.can_publish
            ? t("v2SkillMountedOkMsg", { agent: mountAgent })
            : t("v2SkillBlockedMsg", { state: v.lifecycle_state })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleExportProjectTemplate = async () => {
    if (!exportSourceDir.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(exportSourceDir, {
        command: "project_template_export",
        params: {
          target_project_dir: exportSourceDir.trim(),
          output_path: "",
          template_name: tplName.trim() || "project-template",
          version: tplVersion.trim() || "1.0.0",
          include_docs_and_specs: includeDocs,
          include_task_and_board_config: includeTasks,
          description: null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else if (res.data) {
        const rep = res.data as { archive_path: string; files_packed: number };
        setLastExportPath(rep.archive_path);
        setRestoreArchivePath(rep.archive_path);
        setNotice(
          t("v2ProjectTemplateExportedMsg", {
            files: rep.files_packed,
            path: rep.archive_path,
          })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreProjectTemplate = async () => {
    if (!restoreArchivePath.trim() || !restoreDestDir.trim()) return;
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "project_template_restore",
        params: {
          archive_path: restoreArchivePath.trim(),
          dest_dir: restoreDestDir.trim(),
          new_project_name: restoreProjName.trim() || null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setNotice(t("v2ProjectTemplateRestoredMsg"));
        onProjectsChanged();
        onSelectProjectDir(restoreDestDir.trim());
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div data-testid="templates-view" className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="templates">{t("tipTemplates")}</TipBanner>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap gap-1.5">
          <Button
            size="sm"
            variant={subTab === "oss" ? "primary" : "secondary"}
            data-testid="templates-tab-oss" onClick={() => setSubTab("oss")}
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>{t("v2TplTabOss", { count: ossTotal })}</span>
          </Button>
          <Button
            size="sm"
            variant={subTab === "tasks" ? "primary" : "secondary"}
            data-testid="templates-tab-tasks" onClick={() => setSubTab("tasks")}
          >
            <ClipboardList className="h-3.5 w-3.5" />
            <span>{t("v2TplTabTasks", { count: tasks.length })}</span>
          </Button>
          <Button
            size="sm"
            variant={subTab === "skills" ? "primary" : "secondary"}
            data-testid="templates-tab-skills" onClick={() => setSubTab("skills")}
          >
            <Sparkles className="h-3.5 w-3.5" />
            <span>{t("v2TplTabSkills", { count: skillTotal })}</span>
          </Button>
          <Button
            size="sm"
            variant={subTab === "projectTemplates" ? "primary" : "secondary"}
            data-testid="templates-tab-project-templates" onClick={() => setSubTab("projectTemplates")}
          >
            <Package className="h-3.5 w-3.5" />
            <span>{t("v2TplTabProjectTpl")}</span>
          </Button>
        </div>

        <Button size="sm" variant="secondary" onClick={onOpenWizard}>
          <FolderPlus className="h-3.5 w-3.5" />
          <span>{t("shellCtaOpenWizard")}</span>
        </Button>
      </div>

      {notice && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900">
          {notice}
        </div>
      )}

      {/* Sub-tab 1: Open-Source Projects Auto-Probe & Container Install */}
      {subTab === "oss" && (
        <>
          <Panel>
            <PanelHeader
              title={t("v2OssProbePanelTitle")}
              desc={t("v2OssProbePanelDesc")}
            />
            <div className="space-y-3 px-4 py-4">
              <div className="flex flex-wrap gap-2">
                <input
                  type="text"
                  value={customGitUrl}
                  onChange={(e) => setCustomGitUrl(e.target.value)}
                  className="min-w-[260px] flex-1 rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => void handleProbeRepo(customGitUrl)}
                >
                  <Search className="h-3.5 w-3.5" />
                  <span>{t("v2ProbeRepoBtn")}</span>
                </Button>
              </div>

              <div className="grid gap-3 md:grid-cols-3">
                <Field label={t("v2TargetContainerSelectLabel")}>
                  <select
                    value={selectedContainerId}
                    onChange={(e) => setSelectedContainerId(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="__auto__">{t("v2AutoCreateContainerOpt")}</option>
                    {containers.map((c) => (
                      <option key={c.container_id} value={c.container_id}>
                        {c.name} ({c.target_kind} · {c.host_port})
                      </option>
                    ))}
                  </select>
                </Field>

                <Field label={t("v2ContainerBasePresetLabel")}>
                  <select
                    value={autoPreset}
                    onChange={(e) => setAutoPreset(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="node-ts">Node.js 22 + TypeScript</option>
                    <option value="python-ai">Python 3.12 + uv AI</option>
                    <option value="web-fullstack">Web + Postgres + Redis</option>
                    <option value="rust-go">Rust + Go</option>
                    <option value="php-caddy">PHP 8.3 + Caddy</option>
                    <option value="clean-linux">Clean Debian 12</option>
                  </select>
                </Field>

                <Field label={t("v2AssignAgentFallbackLabel")}>
                  <select
                    value={delegateAgentId}
                    onChange={(e) => setDelegateAgentId(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="claude-code">Claude Code</option>
                    <option value="codex">OpenAI Codex</option>
                    <option value="gemini-cli">Gemini CLI</option>
                    <option value="cursor">Cursor</option>
                  </select>
                </Field>
              </div>

              {probeResult && (
                <div className="rounded-xl border border-ink-200 bg-ink-50 p-3 text-xs space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-ink-900">{probeResult.repo_name}</span>
                    <Badge tone="good">{probeResult.probe_tier}</Badge>
                    <Badge tone={probeResult.passed_security_preflight ? "good" : "warn"}>
                      {probeResult.passed_security_preflight
                        ? t("v2SecPreflightPassBadge")
                        : t("v2SecPreflightWarnBadge")}
                    </Badge>
                  </div>
                  <p className="text-ink-600">{probeResult.summary_note}</p>
                </div>
              )}

              <div className="flex flex-wrap justify-end gap-2">
                <Button
                  size="sm"
                  variant="secondary"
                  disabled={busy}
                  onClick={() => void handleInstallOss(true)}
                >
                  <Bot className="h-3.5 w-3.5" />
                  <span>{t("v2AssignAgentInstallBtn")}</span>
                </Button>
                <Button
                  size="sm"
                  disabled={busy}
                  onClick={() => void handleInstallOss(false)}
                >
                  <CheckCircle2 className="h-3.5 w-3.5" />
                  <span>{t("v2AutoProbeInstallBtn")}</span>
                </Button>
              </div>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2OssCatalogTitle")}
              desc={t("v2OssCatalogDesc", { total: ossTotal })}
              action={
                <div className="flex items-center gap-2">
                  <input
                    type="text"
                    value={ossQuery}
                    onChange={(e) => setOssQuery(e.target.value)}
                    placeholder={t("v2SearchPlaceholder")}
                    className="rounded-lg border border-ink-200 px-2.5 py-1 text-xs"
                  />
                  <Button size="sm" variant="secondary" onClick={() => void loadOss(ossQuery)}>
                    <Search className="h-3.5 w-3.5" />
                  </Button>
                </div>
              }
            />
            <div className="grid gap-2.5 px-4 py-4 md:grid-cols-2">
              {ossItems.map((it) => (
                <div
                  key={it.id}
                  className="flex flex-col justify-between rounded-xl border border-ink-200 p-3 text-xs space-y-2"
                >
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-ink-900">{it.name}</span>
                      <Badge tone="neutral">{`${it.tier} · ★ ${it.stars}`}</Badge>
                    </div>
                    <div className="text-[11px] text-ink-500">{`${it.cat} · ${it.lang}`}</div>
                    <p className="line-clamp-2 text-[11px] text-ink-600">{it.desc}</p>
                  </div>
                  <div className="flex justify-end gap-1.5">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => void handleProbeRepo(it.url)}
                    >
                      <span>{t("v2SelectAndProbeBtn")}</span>
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </Panel>
        </>
      )}

      {/* Sub-tab 2: Agent-Assisted Install Tasks */}
      {subTab === "tasks" && (
        <div className="grid gap-4 lg:grid-cols-12">
          <div className="lg:col-span-5">
            <Panel>
              <PanelHeader
                title={t("v2InstallTaskListTitle")}
                desc={t("v2InstallTaskListDesc")}
              />
              <div className="divide-y divide-ink-100">
                {tasks.length === 0 ? (
                  <div className="px-4 py-8 text-center text-xs text-ink-500">
                    {t("v2InstallTaskEmptyHint")}
                  </div>
                ) : (
                  tasks.map((tk) => (
                    <button
                      key={tk.task_id}
                      type="button"
                      onClick={() => handleSelectTaskForEdit(tk)}
                      className={`w-full px-4 py-3 text-left text-xs transition ${
                        editingTask?.task_id === tk.task_id ? "bg-accent-soft" : "hover:bg-ink-50"
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-semibold text-ink-900">{tk.repo_name}</span>
                        <Badge tone={tk.status === "completed" ? "good" : "warn"}>
                          {tk.status}
                        </Badge>
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-ink-500">
                        {`${tk.assigned_agent_id} · ${tk.container_id ?? "-"}`}
                      </div>
                    </button>
                  ))
                )}
              </div>
            </Panel>
          </div>

          <div className="lg:col-span-7">
            <Panel>
              <PanelHeader
                title={t("v2InstallTaskDetailTitle")}
                desc={t("v2InstallTaskDetailDesc")}
              />
              {!editingTask ? (
                <div className="px-4 py-8 text-center text-xs text-ink-500">
                  {t("v2SelectInstallTaskHint")}
                </div>
              ) : (
                <div className="space-y-3 px-4 py-4 text-xs">
                  <div className="rounded-lg border border-ink-200 bg-ink-50 p-2.5 font-mono text-[11px] text-ink-700">
                    {`${t("v2TaskDocPathLabel")}: ${editingTask.task_doc_path}`}
                  </div>
                  <Field label={t("v2TaskStatusLabel")}>
                    <select
                      value={taskStatus}
                      onChange={(e) => setTaskStatus(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="pending">pending</option>
                      <option value="in_progress">in_progress</option>
                      <option value="waiting_rules">waiting_rules</option>
                      <option value="completed">completed</option>
                    </select>
                  </Field>
                  <Field label={t("v2TaskRulesLabel")}>
                    <textarea
                      rows={3}
                      value={taskRules}
                      onChange={(e) => setTaskRules(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 p-2 text-xs"
                    />
                  </Field>
                  <Field label={t("v2TaskReqsLabel")}>
                    <textarea
                      rows={3}
                      value={taskReqs}
                      onChange={(e) => setTaskReqs(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 p-2 text-xs"
                    />
                  </Field>
                  <Field label={t("v2TaskFollowUpNoteLabel")}>
                    <input
                      type="text"
                      value={taskNote}
                      onChange={(e) => setTaskNote(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                    />
                  </Field>
                  <div className="flex flex-wrap justify-end gap-2">
                    {editingTask.status !== "completed" && (
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={() => void handleExecuteInstallTask(editingTask.task_id)}
                      >
                        <span>{t("v2RunInstallTaskBtn")}</span>
                      </Button>
                    )}
                    <Button size="sm" disabled={busy} onClick={() => void handleSaveTaskUpdate()}>
                      <span>{t("v2SaveTaskDocBtn")}</span>
                    </Button>
                  </div>
                  {editingTask.progress_logs.length > 0 && (
                    <div className="max-h-36 space-y-1 overflow-auto rounded-lg border border-ink-200 bg-ink-50 p-2.5 font-mono text-[11px] text-ink-700">
                      {editingTask.progress_logs.map((lg, i) => (
                        <div key={`${editingTask.task_id}-log-${i}`}>{lg}</div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </Panel>
          </div>
        </div>
      )}

      {/* Sub-tab 3: 7,917 Skills / MCP / Plugins Catalog */}
      {subTab === "skills" && (
        <div className="space-y-4">
          <SkillsView projectDir={projectDir} refreshToken={refreshToken} />
          <Panel>
          <PanelHeader
            title={t("v2SkillCatalogTitle")}
            desc={t("v2SkillCatalogDesc", { total: skillTotal })}
            action={
              <div className="flex items-center gap-2">
                <select
                  value={mountAgent}
                  onChange={(e) => setMountAgent(e.target.value)}
                  className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                >
                  <option value="claude-code">Claude Code</option>
                  <option value="codex">Codex CLI</option>
                  <option value="gemini-cli">Gemini CLI</option>
                  <option value="cursor">Cursor</option>
                </select>
                <input
                  type="text"
                  value={skillQuery}
                  onChange={(e) => setSkillQuery(e.target.value)}
                  placeholder={t("v2SearchPlaceholder")}
                  className="rounded-lg border border-ink-200 px-2.5 py-1 text-xs"
                />
                <Button size="sm" variant="secondary" onClick={() => void loadSkills(skillQuery)}>
                  <Search className="h-3.5 w-3.5" />
                </Button>
              </div>
            }
          />
          <div className="grid gap-2.5 px-4 py-4 md:grid-cols-2">
            {skillItems.map((sk) => (
              <div
                key={sk.id}
                className="flex flex-col justify-between rounded-xl border border-ink-200 p-3 text-xs space-y-2"
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-ink-900">{sk.name}</span>
                    <Badge tone="good">{sk.kind}</Badge>
                  </div>
                  <div className="text-[11px] text-ink-500">
                    {`${sk.publisher} · ${sk.category_name}`}
                  </div>
                  <p className="line-clamp-2 text-[11px] text-ink-600">{sk.description}</p>
                </div>
                <div className="flex items-center justify-between pt-1">
                  <span className="truncate font-mono text-[10px] text-ink-400">
                    {sk.install_cmd}
                  </span>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => void handleVerifyMountSkill(sk.id)}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{t("v2VerifyAndMountBtn")}</span>
                  </Button>
                </div>
              </div>
            ))}
          </div>
        </Panel>
        </div>
      )}

      {/* Sub-tab 4: Paid Project Templates (Code + Selectable Docs & Task-Board Configs) */}
      {subTab === "projectTemplates" && (
        <>
          <Panel>
            <PanelHeader
              title={t("v2ProjectTplTitle")}
              desc={t("v2ProjectTplDesc")}
              action={<Badge tone="warn">{t("v2PaidFeatureBadge")}</Badge>}
            />
            <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
              <Field label={t("v2SourceProjectDirLabel")}>
                <input
                  type="text"
                  value={exportSourceDir}
                  onChange={(e) => setExportSourceDir(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2TemplateNameLabel")}>
                <input
                  type="text"
                  value={tplName}
                  onChange={(e) => setTplName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("v2TemplateVersionLabel")}>
                <input
                  type="text"
                  value={tplVersion}
                  onChange={(e) => setTplVersion(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>

              <div className="md:col-span-3 flex flex-wrap gap-4 pt-1 text-xs text-ink-800">
                <label className="inline-flex items-center gap-2 font-medium">
                  <input
                    type="checkbox"
                    checked={includeDocs}
                    onChange={(e) => setIncludeDocs(e.target.checked)}
                  />
                  <span>{t("v2IncludeDocsToggleLabel")}</span>
                </label>
                <label className="inline-flex items-center gap-2 font-medium">
                  <input
                    type="checkbox"
                    checked={includeTasks}
                    onChange={(e) => setIncludeTasks(e.target.checked)}
                  />
                  <span>{t("v2IncludeTasksToggleLabel")}</span>
                </label>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3">
              <span className="font-mono text-[11px] text-ink-500">
                {lastExportPath || t("v2ProjectTplHint")}
              </span>
              <Button
                size="sm"
                disabled={busy}
                onClick={() => void handleExportProjectTemplate()}
              >
                <Package className="h-3.5 w-3.5" />
                <span>{t("v2ExportProjectTplBtn")}</span>
              </Button>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2RestoreProjectTplTitle")}
              desc={t("v2RestoreProjectTplDesc")}
            />
            <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
              <Field label={t("v2TplArchivePathLabel")}>
                <input
                  type="text"
                  value={restoreArchivePath}
                  onChange={(e) => setRestoreArchivePath(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2RestoreDestDirLabel")}>
                <input
                  type="text"
                  value={restoreDestDir}
                  onChange={(e) => setRestoreDestDir(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2RestoreNewNameLabel")}>
                <input
                  type="text"
                  value={restoreProjName}
                  onChange={(e) => setRestoreProjName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
            </div>
            <div className="flex justify-end border-t border-ink-100 px-4 py-3">
              <Button
                size="sm"
                variant="secondary"
                disabled={busy}
                onClick={() => void handleRestoreProjectTemplate()}
              >
                <span>{t("v2RestoreProjectTplBtn")}</span>
              </Button>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2ProjectTplMarketSectionTitle")}
              desc={t("v2ProjectTplMarketSectionDesc")}
              action={
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="templates-import-local-btn"
                    onClick={onOpenWizard}
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                    <span>{t("templatesImportLocalInWizardBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="templates-import-git-btn"
                    onClick={() => setSubTab("oss")}
                  >
                    <GitBranch className="h-3.5 w-3.5" />
                    <span>{t("templatesImportGitInWizardBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="space-y-3 px-4 py-4">
              <div className="flex flex-wrap gap-1.5">
                <button
                  type="button"
                  data-testid="tpl-l1-filter-all"
                  onClick={() => {
                    setSelectedPrimaryCat("all");
                    setSelectedSubCat("all");
                  }}
                  className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                    selectedPrimaryCat === "all"
                      ? "bg-ink-900 text-white"
                      : "bg-ink-100 text-ink-700 hover:bg-ink-200"
                  }`}
                >
                  {t("templatesSubCategoryAll")}
                </button>
                {TEMPLATE_CATEGORY_TAXONOMY.map((grp) => (
                  <button
                    key={grp.id}
                    type="button"
                    data-testid={`tpl-l1-filter-${grp.id}`}
                    onClick={() => {
                      setSelectedPrimaryCat(grp.id);
                      setSelectedSubCat("all");
                    }}
                    className={`rounded-full px-3 py-1 text-xs font-medium transition ${
                      selectedPrimaryCat === grp.id
                        ? "bg-ink-900 text-white"
                        : "bg-ink-100 text-ink-700 hover:bg-ink-200"
                    }`}
                  >
                    {t(grp.labelKey)}
                  </button>
                ))}
              </div>

              {selectedPrimaryCat !== "all" && (
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {(getPrimaryCategoryGroup(selectedPrimaryCat)?.subcategories ?? []).map((sub) => (
                    <button
                      key={sub.id}
                      type="button"
                      data-testid={`tpl-l2-filter-${sub.id}`}
                      onClick={() => setSelectedSubCat(sub.id)}
                      className={`rounded-lg border px-2.5 py-1 text-[11px] transition ${
                        selectedSubCat === sub.id
                          ? "border-accent bg-accent-soft font-semibold text-ink-900"
                          : "border-ink-200 bg-white text-ink-600 hover:bg-ink-50"
                      }`}
                    >
                      {t(sub.labelKey)}
                    </button>
                  ))}
                </div>
              )}

              {officialTemplates.length > 0 && (
                <div className="grid gap-3 pt-2 md:grid-cols-2 lg:grid-cols-3">
                  {officialTemplates
                    .filter((item) => {
                      const cat = resolveCategoryLabelKeys(item.primary_category, item.category);
                      if (selectedPrimaryCat !== "all" && cat.primaryId !== selectedPrimaryCat) {
                        return false;
                      }
                      if (selectedSubCat !== "all" && cat.subId !== selectedSubCat) {
                        return false;
                      }
                      return true;
                    })
                    .map((item) => {
                      const cat = resolveCategoryLabelKeys(item.primary_category, item.category);
                      return (
                        <div
                          key={item.template_id}
                          className="flex flex-col justify-between rounded-xl border border-ink-200 bg-white p-3.5 text-xs shadow-xs"
                        >
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-ink-900">{item.name}</span>
                              <Badge tone="neutral">{item.version}</Badge>
                            </div>
                            <p className="text-[11px] text-ink-600">{item.description}</p>
                          </div>
                          <div className="mt-3 pt-2 border-t border-ink-100">
                            <Button
                              size="sm"
                              className="w-full"
                              data-testid={`use-template-wizard-${item.template_id}`}
                              onClick={() => {
                                if (onUseTemplateInWizard) {
                                  onUseTemplateInWizard({
                                    mode: "official",
                                    profile: item.profile,
                                    primaryCategory: item.primary_category ?? cat.primaryId,
                                    category: item.category ?? cat.subId,
                                    officialTemplateId: item.template_id,
                                  });
                                } else {
                                  onOpenWizard();
                                }
                              }}
                            >
                              <FolderPlus className="h-3.5 w-3.5" />
                              <span>{t("templatesUseInWizardBtn")}</span>
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                </div>
              )}

              {cloudTemplates.length > 0 && (
                <div className="grid gap-3 pt-2 md:grid-cols-2 lg:grid-cols-3">
                  {cloudTemplates
                    .filter((tpl) => {
                      const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
                      if (selectedPrimaryCat !== "all" && cat.primaryId !== selectedPrimaryCat) {
                        return false;
                      }
                      if (selectedSubCat !== "all" && cat.subId !== selectedSubCat) {
                        return false;
                      }
                      return true;
                    })
                    .map((tpl) => {
                      const cat = resolveCategoryLabelKeys(tpl.primary_category, tpl.category);
                      return (
                        <div
                          key={tpl.id}
                          className="flex flex-col justify-between rounded-xl border border-sky-200 bg-sky-50/40 p-3.5 text-xs"
                        >
                          <div className="space-y-1">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-semibold text-ink-900">{tpl.name}</span>
                              <Badge tone="good">{tpl.latest_version}</Badge>
                            </div>
                            <p className="text-[11px] text-ink-600">{tpl.description}</p>
                          </div>
                          <div className="mt-3 pt-2 border-t border-sky-100">
                            <Button
                              size="sm"
                              className="w-full"
                              data-testid={`use-cloud-template-wizard-${tpl.id}`}
                              onClick={() => {
                                if (onUseTemplateInWizard) {
                                  onUseTemplateInWizard({
                                    mode: "cloud",
                                    profile: tpl.profile,
                                    primaryCategory: tpl.primary_category ?? cat.primaryId,
                                    category: tpl.category ?? cat.subId,
                                    cloudTemplateId: tpl.id,
                                    cloudTemplateItem: tpl,
                                  });
                                } else {
                                  onOpenWizard();
                                }
                              }}
                            >
                              <FolderPlus className="h-3.5 w-3.5" />
                              <span>{t("templatesUseInWizardBtn")}</span>
                            </Button>
                          </div>
                        </div>
                      );
                    })}
                </div>
              )}
            </div>
          </Panel>

          {hasProjectDir ? (
            <WorkspaceSafetyTab
              sections={["templates"]}
              projectDir={projectDir}
              refreshToken={refreshToken}
              profileInfo={profileInfo}
              onSelectProjectDir={onSelectProjectDir}
              onProjectsChanged={onProjectsChanged}
            />
          ) : (
            <TipBanner id="templates-project-hint">{t("templatesProjectHint")}</TipBanner>
          )}
        </>
      )}
    </div>
  );
}
