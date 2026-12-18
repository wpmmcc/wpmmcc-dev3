import { useCallback, useEffect, useState } from "react";
import {
  Container,
  Globe,
  Play,
  Plus,
  RefreshCw,
  Server,
  ShieldCheck,
  Square,
  Trash2,
} from "lucide-react";
import type { HardwareReport_Serialize } from "../bindings";
import { useI18n } from "../i18n";
import {
  dispatch,
  type IndexedProjectDto,
  type RunningServiceSummaryDto,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, EmptyHint, Field, Panel, PanelHeader } from "../shell/primitives";
import { ComposeAddresses, ComposeStatus } from "./ComposeRuntime";

export interface BasePresetDto {
  preset_id: string;
  name: string;
  base_image: string;
  default_port: number;
  stack_summary: string;
  sidecars: string[];
}

export interface RemoteServerDto {
  server_id: string;
  name: string;
  host: string;
  port: number;
  ssh_user: string;
  runtime_kind: string;
  status: string;
}

export interface ManagedContainerDto {
  container_id: string;
  name: string;
  target_kind: string;
  server_id?: string | null;
  server_name?: string | null;
  base_preset: string;
  image: string;
  binding_kind: string;
  git_url?: string | null;
  project_id?: string | null;
  project_dir?: string | null;
  app_id?: string | null;
  deployment_id?: string | null;
  env_stage?: string | null;
  host_port: number;
  container_port: number;
  status: string;
  runtime_driver: string;
  tunnel_domain?: string | null;
  created_at: string;
}

interface Props {
  projects?: readonly IndexedProjectDto[];
  refreshToken?: number;
  dockerStatus?: HardwareReport_Serialize["docker_status"] | null;
  onCreateProject?: () => void;
  onOpenEngineSettings?: () => void;
  onOpenServers?: () => void;
  onGoServers?: () => void;
  runningServices?: readonly RunningServiceSummaryDto[];
  stoppingServices?: boolean;
  servicesNotice?: string | null;
  servicesError?: string | null;
  onStopAllServices?: () => void;
  onSelectProjectDir?: (dir: string) => void;
}

export default function ContainersView({
  projects = [],
  refreshToken = 0,
  dockerStatus = null,
  onCreateProject,
  onOpenEngineSettings,
  onOpenServers,
  onGoServers,
  runningServices = [],
  stoppingServices = false,
  servicesNotice = null,
  servicesError = null,
  onStopAllServices = () => {},
  onSelectProjectDir = () => {},
}: Props) {
  const { t } = useI18n();
  const openServers = onOpenServers ?? onGoServers;
  const availableProjects = projects.filter((project) => project.exists_on_disk);
  const engineStatus = !dockerStatus
    ? "runtimeUnknown"
    : dockerStatus.daemon_reachable
      ? "dockerStatusReadyBadge"
      : dockerStatus.cli_available
        ? "dockerStatusStoppedBadge"
        : "dockerStatusMissingBadge";
  const [presets, setPresets] = useState<BasePresetDto[]>([]);
  const [servers, setServers] = useState<RemoteServerDto[]>([]);
  const [containers, setContainers] = useState<ManagedContainerDto[]>([]);
  const [loading, setLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);

  const [name, setName] = useState("app-dev-ctr");
  const [targetKind, setTargetKind] = useState<"local" | "remote">("local");
  const [serverId, setServerId] = useState("");
  const [basePreset, setBasePreset] = useState("node-ts");
  const [bindingKind, setBindingKind] = useState<"project_env" | "git_repo">("project_env");
  const [selectedProjectId, setSelectedProjectId] = useState("");
  const [envStage, setEnvStage] = useState<"dev" | "test" | "prod">("dev");
  const [gitUrl, setGitUrl] = useState("https://github.com/vercel/next.js");

  const loadAll = useCallback(async () => {
    setLoading(true);
    try {
      const [pRes, sRes, cRes] = await Promise.all([
        dispatch(null, { command: "container_presets_list" }),
        dispatch(null, { command: "server_list" }),
        dispatch(null, { command: "container_list", params: {} }),
      ]);
      if (pRes.ok && pRes.data && Array.isArray((pRes.data as Record<string, unknown>).presets)) {
        setPresets((pRes.data as { presets: BasePresetDto[] }).presets);
      }
      if (sRes.ok && sRes.data && Array.isArray((sRes.data as Record<string, unknown>).servers)) {
        const list = (sRes.data as { servers: RemoteServerDto[] }).servers;
        setServers(list);
        if (!serverId && list[0]) {
          setServerId(list[0].server_id);
        }
      }
      if (cRes.ok && cRes.data && Array.isArray((cRes.data as Record<string, unknown>).containers)) {
        setContainers((cRes.data as { containers: ManagedContainerDto[] }).containers);
      }
    } finally {
      setLoading(false);
    }
  }, [serverId]);

  useEffect(() => {
    void loadAll();
  }, [loadAll, refreshToken]);

  useEffect(() => {
    if (!selectedProjectId && projects[0]) {
      setSelectedProjectId(projects[0].project_id);
    }
  }, [projects, selectedProjectId]);

  const handleCreate = async () => {
    if (!name.trim()) return;
    setBusy(true);
    setFeedback(null);
    try {
      const proj = projects.find((p) => p.project_id === selectedProjectId);
      const res = await dispatch(null, {
        command: "container_create",
        params: {
          name: name.trim(),
          target_kind: targetKind,
          server_id: targetKind === "remote" ? serverId || null : null,
          base_preset: basePreset,
          binding_kind: bindingKind,
          git_url: bindingKind === "git_repo" ? gitUrl.trim() : null,
          project_id:
            bindingKind === "project_env"
              ? (proj?.project_id ?? (selectedProjectId || null))
              : null,
          project_dir: bindingKind === "project_env" ? (proj?.root_path ?? null) : null,
          env_stage: bindingKind === "project_env" ? envStage : null,
          host_port: null,
          container_port: null,
          compose_yaml: null,
        },
      });
      if (!res.ok) {
        setFeedback(res.error?.message ?? t("v2OpFailed"));
      } else {
        setFeedback(t("v2ContainerCreatedMsg"));
        await loadAll();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleAction = async (containerId: string, action: string) => {
    setBusy(true);
    try {
      await dispatch(null, {
        command: "container_action",
        params: { container_id: containerId, action },
      });
      await loadAll();
    } finally {
      setBusy(false);
    }
  };

  const handleContainerAgentOps = async (c: ManagedContainerDto) => {
    setBusy(true);
    setFeedback(null);
    try {
      const assignRes = await dispatch(null, {
        command: "ade_task_assign",
        params: {
          scope_kind: "container",
          target_project_dir: null,
          app_id: c.app_id ?? null,
          deployment_id: c.deployment_id ?? null,
          lifecycle_mode: "stateless_followup",
          item_kind: "container_ops",
          item_id: `CTR-OPS-${c.container_id}`,
          title: `${c.name} Runtime Inspection`,
          assigned_agent_id: "claude-code",
          container_id: c.container_id,
          env_stage: c.env_stage ?? "prod",
          execution_rules:
            "Inspect container port health, runtime driver status, and non-privileged security posture.",
          status: null,
          follow_up_message: null,
        },
      });
      if (!assignRes.ok || !assignRes.data) {
        setFeedback(assignRes.error?.message ?? "ADE assign failed");
        return;
      }
      const aid =
        (
          assignRes.data as {
            assignment?: { assignment_id?: string };
          }
        ).assignment?.assignment_id ?? "";
      if (!aid) return;
      const execRes = await dispatch(null, {
        command: "ade_task_execute",
        params: {
          assignment_id: aid,
          simulate_quota_failover: false,
          bound_skill_ids: null,
        },
      });
      if (execRes.ok) {
        const round = ((execRes.data ?? {}) as { round?: number }).round ?? 1;
        setFeedback(t("v2ContainerAgentOpsDone", { round }));
      } else {
        setFeedback(execRes.error?.message ?? "ADE execute failed");
      }
    } finally {
      setBusy(false);
    }
  };

  const handleStopAll = () => {
    if (!window.confirm(t("containersStopAllConfirm"))) return;
    onStopAllServices();
  };

  return (
    <div className="mx-auto max-w-6xl space-y-4" data-testid="containers-workbench">
      <TipBanner id="containers">{t("tipContainers")}</TipBanner>

      <Panel>
        <PanelHeader
          title={t("containersManageEnvsTitle")}
          desc={t("containersManageEnvsDesc")}
          action={
            <Badge tone={dockerStatus?.daemon_reachable ? "good" : "neutral"}>
              {t(engineStatus)}
            </Badge>
          }
        />
        <div className="flex flex-wrap items-center gap-2 p-4">
          {availableProjects.length > 0 ? (
            <label className="flex items-center gap-2 text-xs">
              {t("containersOpenProjectEnv")}
              <select
                value=""
                onChange={(event) => {
                  if (event.target.value) onSelectProjectDir(event.target.value);
                }}
                className="max-w-64 rounded-md border border-ink-200 px-2 py-1"
              >
                <option value="" disabled>{t("containersChooseProject")}</option>
                {availableProjects.map((project) => (
                  <option key={project.project_id} value={project.root_path}>
                    {project.name}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <p className="text-xs text-ink-600">{t("containersNoIndexedProject")}</p>
          )}
          {onCreateProject && (
            <Button size="sm" onClick={onCreateProject}>
              {t("containersCreateProject")}
            </Button>
          )}
          {onOpenEngineSettings && (
            <Button size="sm" variant="secondary" onClick={onOpenEngineSettings}>
              {t("machineTabDocker")}
            </Button>
          )}
          {openServers && (
            <Button size="sm" variant="secondary" onClick={openServers}>
              {t("containersOpenRemoteTargets")}
            </Button>
          )}
        </div>
      </Panel>
      <p className="px-1 text-[11px] text-slate-600" data-testid="containers-demo-hint">
        {t("containersStopDemoHint")}
      </p>

      <Panel>
        <PanelHeader
          title={t("v2ContainersTitle")}
          desc={t("v2ContainersDesc")}
          action={
            <div className="flex items-center gap-2">
              {openServers && (
                <Button size="sm" variant="secondary" onClick={openServers}>
                  <Server className="h-3.5 w-3.5" />
                  <span>{t("v2ManageRemoteServersBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                variant="secondary"
                disabled={loading}
                onClick={() => void loadAll()}
              >
                <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
                <span>{t("v2RefreshBtn")}</span>
              </Button>
            </div>
          }
        />
        <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
          <Field label={t("v2ContainerNameLabel")}>
            <input
              type="text"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
            />
          </Field>

          <Field label={t("v2ContainerHostKindLabel")}>
            <select
              value={targetKind}
              onChange={(e) => setTargetKind(e.target.value === "remote" ? "remote" : "local")}
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              <option value="local">{t("v2ContainerLocalOpt")}</option>
              <option value="remote">{t("v2ContainerRemoteOpt")}</option>
            </select>
          </Field>

          {targetKind === "remote" ? (
            <Field label={t("v2ContainerRemoteServerLabel")}>
              <select
                value={serverId}
                onChange={(e) => setServerId(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                {servers.length === 0 && <option value="">{t("v2NoServersConfigured")}</option>}
                {servers.map((s) => (
                  <option key={s.server_id} value={s.server_id}>
                    {s.name} ({s.host}:{s.port})
                  </option>
                ))}
              </select>
            </Field>
          ) : (
            <Field label={t("v2ContainerBasePresetLabel")}>
              <select
                value={basePreset}
                onChange={(e) => setBasePreset(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                {presets.map((p) => (
                  <option key={p.preset_id} value={p.preset_id}>
                    {p.name}
                  </option>
                ))}
                {presets.length === 0 && (
                  <>
                    <option value="node-ts">Node.js 22 + TypeScript</option>
                    <option value="python-ai">Python 3.12 + AI</option>
                    <option value="rust-sys">Rust Toolchain</option>
                    <option value="go-cloud">Go 1.23 Cloud</option>
                    <option value="fullstack-pg-redis">Fullstack + PG + Redis</option>
                    <option value="java-spring">Java 21 LTS</option>
                  </>
                )}
              </select>
            </Field>
          )}

          {targetKind === "remote" && (
            <Field label={t("v2ContainerBasePresetLabel")}>
              <select
                value={basePreset}
                onChange={(e) => setBasePreset(e.target.value)}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                {presets.map((p) => (
                  <option key={p.preset_id} value={p.preset_id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </Field>
          )}

          <Field label={t("v2ContainerBindingKindLabel")}>
            <select
              value={bindingKind}
              onChange={(e) =>
                setBindingKind(e.target.value === "git_repo" ? "git_repo" : "project_env")
              }
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              <option value="project_env">{t("v2BindProjectEnvOpt")}</option>
              <option value="git_repo">{t("v2BindGitRepoOpt")}</option>
            </select>
          </Field>

          {bindingKind === "project_env" ? (
            <>
              <Field label={t("v2TargetProjectLabel")}>
                <select
                  value={selectedProjectId}
                  onChange={(e) => setSelectedProjectId(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="proj_default">{t("v2DefaultWorkspaceOpt")}</option>
                  {projects.map((p) => (
                    <option key={p.project_id} value={p.project_id}>
                      {p.name}
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("v2EnvStageLabel")}>
                <select
                  value={envStage}
                  onChange={(e) => setEnvStage(e.target.value as "dev" | "test" | "prod")}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="dev">{t("v2EnvStageDev")}</option>
                  <option value="test">{t("v2EnvStageTest")}</option>
                  <option value="prod">{t("v2EnvStageProd")}</option>
                </select>
              </Field>
            </>
          ) : (
            <Field label={t("v2GitRepoUrlLabel")}>
              <input
                type="text"
                value={gitUrl}
                onChange={(e) => setGitUrl(e.target.value)}
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
              />
            </Field>
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-ink-100 px-4 py-3">
          <div className="flex items-center gap-1.5 text-xs text-ink-600">
            <ShieldCheck className="h-4 w-4 text-emerald-600" />
            <span>{t("v2ContainerSecurityHint")}</span>
          </div>
          <Button size="sm" disabled={busy} onClick={() => void handleCreate()}>
            <Plus className="h-3.5 w-3.5" />
            <span>{t("v2CreateContainerBtn")}</span>
          </Button>
        </div>

        {feedback && (
          <div className="mx-4 mb-4 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 text-xs text-ink-800">
            {feedback}
          </div>
        )}
      </Panel>

      <Panel>
        <PanelHeader
          title={t("v2ContainerListTitle")}
          desc={t("v2ContainerListDesc", { count: containers.length })}
        />
        <div className="divide-y divide-ink-100">
          {containers.length === 0 ? (
            <div className="px-4 py-6 text-center text-xs text-ink-500">
              {t("v2ContainerEmptyHint")}
            </div>
          ) : (
            containers.map((c) => (
              <div
                key={c.container_id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
              >
                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Container className="h-4 w-4 text-accent" />
                    <span className="font-semibold text-ink-900">{c.name}</span>
                    <Badge tone={c.status === "running" ? "good" : "neutral"}>
                      {c.status}
                    </Badge>
                    <Badge tone={c.target_kind === "remote" ? "warn" : "neutral"}>
                      {c.target_kind === "remote"
                        ? `${t("v2ContainerRemoteBadge")}: ${c.server_name ?? c.server_id ?? "-"}`
                        : t("v2ContainerLocalBadge")}
                    </Badge>
                    {c.binding_kind === "app_deployment" && (
                      <Badge tone="accent">{`${t("v2BindAppDeployBadge")}: ${c.app_id ?? "-"}`}</Badge>
                    )}
                    {c.env_stage && (
                      <Badge tone="neutral">{`${t("v2EnvBadgePrefix")}: ${c.env_stage}`}</Badge>
                    )}
                    {c.tunnel_domain && (
                      <Badge tone="good">
                        <Globe className="h-3 w-3" />
                        <span>{`https://${c.tunnel_domain}`}</span>
                      </Badge>
                    )}
                  </div>
                  <div className="font-mono text-[11px] text-ink-500">
                    {`${c.image} · ${c.host_port}:${c.container_port} · ${
                      c.binding_kind === "git_repo"
                        ? c.git_url ?? "-"
                        : c.project_id ?? "-"
                    }`}
                  </div>
                </div>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid={`container-agent-ops-btn-${c.container_id}`}
                    disabled={busy}
                    onClick={() => void handleContainerAgentOps(c)}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{t("v2ContainerAgentOpsBtn")}</span>
                  </Button>
                  {c.status !== "running" ? (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void handleAction(c.container_id, "start")}
                    >
                      <Play className="h-3.5 w-3.5" />
                      <span>{t("v2StartBtn")}</span>
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void handleAction(c.container_id, "stop")}
                    >
                      <Square className="h-3.5 w-3.5" />
                      <span>{t("v2StopBtn")}</span>
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => void handleAction(c.container_id, "remove")}
                  >
                    <Trash2 className="h-3.5 w-3.5" />
                  </Button>
                </div>
              </div>
            ))
          )}
        </div>
      </Panel>

      <Panel>
        <PanelHeader
          title={
            <span className="inline-flex items-center gap-1.5">
              <Container className="h-3.5 w-3.5" />
              {t("shellRunningServicesTitle")}
            </span>
          }
          desc={t("shellGlobalContainersDesc")}
          action={
            <Button
              data-testid="containers-stop-all-btn"
              size="sm"
              variant="danger"
              disabled={runningServices.length === 0 || stoppingServices}
              onClick={handleStopAll}
            >
              <Square className="h-3.5 w-3.5" />
              <span>
                {stoppingServices
                  ? t("runningServicesStopping")
                  : t("runningServicesStopAllBtn")}
              </span>
            </Button>
          }
        />
        <div data-testid="containers-running-services" className="space-y-2 p-4">
          {servicesError && (
            <div
              role="alert"
              className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900"
            >
              {servicesError}
            </div>
          )}
          {servicesNotice && (
            <div className="rounded-lg border border-emerald-200 bg-emerald-50 px-3 py-2 text-xs text-emerald-900">
              {servicesNotice}
            </div>
          )}
          {runningServices.length === 0 ? (
            <EmptyHint>
              {t(servicesError ? "runtimeUnknown" : "shellRunningServicesEmpty")}
            </EmptyHint>
          ) : (
            <div className="divide-y divide-ink-100 rounded-xl border border-ink-100">
              {runningServices.map((svc) => {
                const ownership = (svc.ownership_kind ?? "project").toLowerCase();
                const isDemo = ownership === "demo";
                return (
                  <div
                    key={`${svc.project_id}:${svc.worktree_id ?? ""}:${svc.service_id}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-xs"
                    data-testid={`containers-svc-${svc.service_id}`}
                    data-ownership={isDemo ? "demo" : "project"}
                  >
                    <div className="flex flex-wrap items-center gap-2 font-medium text-ink-900">
                      <span
                        className={`rounded-full px-1.5 py-0.5 text-[10px] font-semibold ${
                          isDemo
                            ? "bg-amber-100 text-amber-900"
                            : "bg-sky-100 text-sky-900"
                        }`}
                        data-testid={
                          isDemo ? "containers-badge-demo" : "containers-badge-project"
                        }
                      >
                        {isDemo
                          ? t("containersOwnershipDemo")
                          : t("containersOwnershipProject")}
                      </span>
                      <button
                        type="button"
                        className="truncate text-left hover:underline"
                        onClick={() => {
                          const dir = (svc as { project_dir?: string }).project_dir;
                          if (dir?.trim()) onSelectProjectDir(dir.trim());
                        }}
                      >
                        {svc.project_name}
                      </button>
                      <span className="text-[10px] font-normal text-ink-500">
                        {t("containersEnvLabel")}:{" "}
                        {svc.environment_label ??
                          svc.worktree_id ??
                          (isDemo ? "demo" : "default")}
                      </span>
                      {svc.worktree_id && <code>{svc.worktree_id}</code>}
                      <span className="text-ink-400">/</span>
                      <code className="text-ink-700">{svc.service_id}</code>
                      {svc.compose && <ComposeStatus runtime={svc.compose} />}
                    </div>
                    <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-ink-500">
                      {svc.compose ? (
                        <ComposeAddresses runtime={svc.compose} />
                      ) : (
                        svc.port !== null && <span>:{svc.port}</span>
                      )}
                      {svc.pid !== null && <span>PID {svc.pid}</span>}
                      {svc.preview_proxy_url && <span>{svc.preview_proxy_url}</span>}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </Panel>
    </div>
  );
}
