import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  ArrowUpCircle,
  Code2,
  Database,
  ExternalLink,
  KeyRound,
  LayoutGrid,
  Link2,
  Play,
  Plus,
  RotateCcw,
  Search,
  Square,
  Trash2,
  Workflow,
  X,
} from "lucide-react";
import type {
  AppDataConnectionSpec_Serialize,
  AppShortcutSpec_Serialize,
  FadeAppType,
  WorkflowNodeDescriptor_Serialize,
} from "../bindings";

export interface McpPlatformCatalogItemDto {
  platform_id: string;
  region: string;
  display_name: string;
  transport_priority: string;
  remote_mcp_url?: string | null;
  oauth_pkce_supported: boolean;
  container_image?: string | null;
  auth_kind: string;
  capabilities: string[];
}

interface McpPlatformCatalogListResponseDto {
  total: number;
  items: McpPlatformCatalogItemDto[];
  sync_source: string;
}

interface OAuthPkceStartRespDto {
  state: string;
  code_challenge: string;
  code_challenge_method: string;
  authorize_url: string;
  redirect_uri: string;
  expires_at: string;
}

interface SimulationModeState {
  enabled: boolean;
  mock_service_url?: string | null;
}
import {
  fetchFadeApps,
  fetchFadeTemplateCatalog,
  type FadeAppBackupRecordDto,
  type FadeAppTargetDto,
  type FadeAppUninstallPreviewDto,
  type FadeApplicationDto,
  type FadeDeploymentDto,
  type FadeEvaluatedTemplateDto,
  type FadeReleaseDto,
  type FadeRetainedAppDataDto,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";
import { useI18n, type MessageKey } from "../i18n";
import {
  dispatch,
  hasUiBridge,
  isTauriRuntime,
  openExternalUrl,
} from "../services/bridge";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";

type TypedFadeApplicationDto = FadeApplicationDto & {
  app_type?: FadeAppType;
  shortcut_spec?: AppShortcutSpec_Serialize | null;
  data_connection_spec?: AppDataConnectionSpec_Serialize | null;
  workflow_node_capable?: boolean;
  workflow_node_descriptor?: WorkflowNodeDescriptor_Serialize | null;
};

type AppTypeFilter = "all" | FadeAppType;

const APP_TYPE_LABEL_KEYS: Record<FadeAppType, MessageKey> = {
  container_service: "fadeAppTypeContainerService",
  shortcut: "fadeAppTypeShortcut",
  data_connection: "fadeAppTypeDataConnection",
  project_output: "fadeAppTypeProjectOutput",
};

function resolveAppType(app: TypedFadeApplicationDto): FadeAppType {
  if (
    app.app_type === "container_service" ||
    app.app_type === "shortcut" ||
    app.app_type === "data_connection" ||
    app.app_type === "project_output"
  ) {
    return app.app_type;
  }
  if (app.origin_kind === "shortcut") return "shortcut";
  if (app.origin_kind === "data_connection") return "data_connection";
  if (app.origin_kind === "project_release" && !app.source_template_id && app.has_source_code) {
    return "project_output";
  }
  return "container_service";
}

function notifyVaultIfRequired(code?: string | null) {
  if (
    (code === "VAULT_LOCKED" || code === "KEYRING_UNAVAILABLE") &&
    typeof window !== "undefined"
  ) {
    window.dispatchEvent(new CustomEvent("wpmmcc:vault-action-required", { detail: { code } }));
  }
}

interface Props {
  activeWorkspace: FadeWorkspaceDto;
  refreshToken: number;
  prefillTemplateId?: string | null;
  onClearPrefillTemplate?: () => void;
  onProjectsChanged: () => void;
  onOpenProjectDir: (dir: string) => void;
  initialRetainedAppData?: FadeRetainedAppDataDto[];
  initialMcpPlatforms?: McpPlatformCatalogItemDto[];
  initialSimulationMode?: SimulationModeState;
}

const localTemplates = new Set(["tpl_official_wordpress_site", "tpl_official_n8n_workflows"]);

export function FadeRetainedAppDataSection({ items }: { items: FadeRetainedAppDataDto[] }) {
  const { t } = useI18n();
  if (items.length === 0) return null;
  return (
    <Panel data-testid="fade-apps-retained-data-panel" className="p-4 space-y-3">
      <PanelHeader
        title={t("fadeAppsRetainedTitle")}
        action={<Badge tone="warn">{items.length}</Badge>}
      />
      <p
        data-testid="fade-apps-retained-data-notice"
        className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-900"
      >
        {t("fadeAppsRetainedNotice")}
      </p>
      <div className="space-y-2">
        {items.map((item) => (
          <div
            key={`${item.app_id}-${item.deployment_id}`}
            data-testid={`fade-retained-app-${item.deployment_id}`}
            className="rounded-lg border border-ink-200/80 bg-ink-50/50 px-3 py-2.5 text-xs text-ink-700 space-y-1"
          >
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-ink-900">{item.app_name}</span>
              <Badge tone="neutral">
                {t("fadeAppsRetainedVersion")}: v{item.release_version}
              </Badge>
            </div>
            <div className="font-mono text-[11px] text-ink-600 break-all">
              {t("fadeAppsRetainedVolumes")}: {item.volume_names.join(", ") || "-"}
            </div>
            <div className="text-[11px] text-ink-500">
              {t("fadeAppsRetainedAt")}: {item.retained_at}
            </div>
          </div>
        ))}
      </div>
    </Panel>
  );
}

export default function FadeAppsCenterView({
  activeWorkspace,
  refreshToken,
  prefillTemplateId = null,
  onClearPrefillTemplate,
  onProjectsChanged,
  onOpenProjectDir,
  initialRetainedAppData = [],
  initialMcpPlatforms = [],
  initialSimulationMode,
}: Props) {
  const { t } = useI18n();
  const [apps, setApps] = useState<TypedFadeApplicationDto[]>([]);
  const [typeFilter, setTypeFilter] = useState<AppTypeFilter>("all");
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [dcCatalogOpen, setDcCatalogOpen] = useState(false);
  const [registerType, setRegisterType] = useState<"shortcut" | "data_connection">("shortcut");
  const [regAppName, setRegAppName] = useState("");
  const [shortcutTargetKind, setShortcutTargetKind] = useState<"local_binary" | "external_url" | "system_app">("external_url");
  const [shortcutTarget, setShortcutTarget] = useState("");
  const [shortcutArgs, setShortcutArgs] = useState("");
  const [dcPlatformId, setDcPlatformId] = useState("github");
  const [dcTransportKind, setDcTransportKind] = useState<"official_remote_http" | "self_hosted_container" | "org_mcp_gateway">("official_remote_http");
  const [dcAuthMode, setDcAuthMode] = useState<"oauth2_pkce" | "bearer_token" | "api_key" | "org_gateway">("bearer_token");
  const [dcCredentialRef, setDcCredentialRef] = useState("");
  const [dcGrantedScopes, setDcGrantedScopes] = useState<"read_only" | "read_write">("read_only");
  const [dcSourceScope, setDcSourceScope] = useState<"personal" | "org_gateway">("personal");
  const [dcEndpointUrl, setDcEndpointUrl] = useState("");

  // Phase 2B: 39-Platform MCP Data Connections & Simulation Mode state
  const [mcpPlatforms, setMcpPlatforms] = useState<McpPlatformCatalogItemDto[]>(
    () => initialMcpPlatforms
  );
  const [mcpRegionFilter, setMcpRegionFilter] = useState<"all" | "cn" | "global">("all");
  const [mcpSearch, setMcpSearch] = useState("");
  const [simMode, setSimMode] = useState<SimulationModeState>(
    () => initialSimulationMode ?? { enabled: false, mock_service_url: null }
  );

  // Connect Platform modal state (`data_connection_connect`)
  const [connectModalPlatform, setConnectModalPlatform] =
    useState<McpPlatformCatalogItemDto | null>(null);
  const [connectAppName, setConnectAppName] = useState("");
  const [connectTransport, setConnectTransport] = useState<
    "official_remote_http" | "self_hosted_container" | "org_mcp_gateway"
  >("official_remote_http");
  const [connectAuthMode, setConnectAuthMode] = useState<
    "oauth2_pkce" | "bearer_token" | "api_key" | "org_gateway"
  >("oauth2_pkce");
  const [connectEndpointUrl, setConnectEndpointUrl] = useState("");
  const [connectSecret, setConnectSecret] = useState("");
  const [connectContainerImage, setConnectContainerImage] = useState("");
  const [connectTargetHost, setConnectTargetHost] = useState("local");
  const [connectOrgConnId, setConnectOrgConnId] = useState("");
  const [connectScope, setConnectScope] = useState<"read_only" | "read_write">("read_only");
  const [pkceStart, setPkceStart] = useState<OAuthPkceStartRespDto | null>(null);
  const [pkceCode, setPkceCode] = useState("");

  // Grant DataConnection modal state (`data_connection_grant`)
  const [grantModalApp, setGrantModalApp] = useState<TypedFadeApplicationDto | null>(null);
  const [grantSubjectType, setGrantSubjectType] = useState<"agent" | "project" | "workflow">(
    "agent"
  );
  const [grantSubjectId, setGrantSubjectId] = useState("claude");
  const [grantAccessMode, setGrantAccessMode] = useState<"read_only" | "read_write">("read_only");
  const [grantAllowedTools, setGrantAllowedTools] = useState("");
  const [releases, setReleases] = useState<FadeReleaseDto[]>([]);
  const [deployments, setDeployments] = useState<FadeDeploymentDto[]>([]);
  const [backups, setBackups] = useState<FadeAppBackupRecordDto[]>([]);
  const [retainedAppData, setRetainedAppData] = useState<FadeRetainedAppDataDto[]>(initialRetainedAppData);
  const [catalogTemplates, setCatalogTemplates] = useState<FadeEvaluatedTemplateDto[]>([]);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [noticeBanner, setNoticeBanner] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Direct install form (`F04-02`)
  const [templateId, setTemplateId] = useState(
    prefillTemplateId || "tpl_official_wordpress_site"
  );
  const [appName, setAppName] = useState("Portal App");
  const [trialConfirmed, setTrialConfirmed] = useState(false);
  const [hostPort, setHostPort] = useState("18890");
  const [targets, setTargets] = useState<FadeAppTargetDto[]>([]);
  const [targetsUnavailable, setTargetsUnavailable] = useState(false);
  const [installHost, setInstallHost] = useState("local");
  const [restoreHost, setRestoreHost] = useState("local");
  const [restorePort, setRestorePort] = useState("");
  const [moveHost, setMoveHost] = useState("");
  const requestVersion = useRef(0);
  const installDriver = installHost === "local" ? "docker_compose" : "remote_ssh_compose";

  // Uninstall impact preview (`F04-05`)
  const [uninstallPreview, setUninstallPreview] = useState<FadeAppUninstallPreviewDto | null>(null);

  useEffect(() => {
    if (prefillTemplateId && prefillTemplateId.trim()) {
      setTemplateId(prefillTemplateId.trim());
      onClearPrefillTemplate?.();
    }
  }, [prefillTemplateId, onClearPrefillTemplate]);

  const loadApps = useCallback(async () => {
    const version = ++requestVersion.current;
    try {
      setErrorBanner(null);
      const [rep, cat] = await Promise.all([
        fetchFadeApps(activeWorkspace.workspace_id),
        fetchFadeTemplateCatalog(activeWorkspace.workspace_id, "app_template").catch(() => []),
      ]);
      if (version !== requestVersion.current) return;
      setTargets(rep.remote_targets);
      setTargetsUnavailable(!rep.remote_targets_available);
      setApps(rep.applications);
      setReleases(rep.releases);
      setDeployments(rep.deployments);
      setBackups(rep.backups);
      setRetainedAppData(rep.retained_app_data);
      setCatalogTemplates(cat.filter((c) => localTemplates.has(c.entry.template_id)));
    } catch (err) {
      if (version !== requestVersion.current) return;
      setTargets([]);
      setTargetsUnavailable(true);
      setApps([]);
      setReleases([]);
      setDeployments([]);
      setBackups([]);
      setRetainedAppData([]);
      setUninstallPreview(null);
      setCatalogTemplates([]);
      const msg = err instanceof Error ? err.message : String(err ?? "");
      setErrorBanner(msg);
    }
  }, [activeWorkspace.workspace_id]);

  useEffect(() => {
    void loadApps();
    return () => { requestVersion.current += 1; };
  }, [loadApps, refreshToken]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onSimChanged = (ev: Event) => {
      const detail = (ev as CustomEvent<SimulationModeState | undefined>).detail;
      if (detail && typeof detail.enabled === "boolean") {
        setSimMode(detail);
      }
    };
    window.addEventListener("wpmmcc:simulation-mode-changed", onSimChanged);

    let cancelled = false;
    if (isTauriRuntime() || hasUiBridge()) {
      void Promise.all([
        dispatch(null, {
          command: "mcp_platforms_catalog_list",
          params: { api_base_url: null, region: null, query: null },
        }).catch(() => null),
        initialSimulationMode
          ? Promise.resolve(null)
          : dispatch(null, { command: "simulation_mode_get" }).catch(() => null),
      ]).then(([platRes, simRes]) => {
        if (cancelled) return;
        if (platRes?.ok && platRes.data && typeof platRes.data === "object") {
          const d = platRes.data as McpPlatformCatalogListResponseDto;
          if (Array.isArray(d.items)) {
            setMcpPlatforms(d.items);
          }
        }
        if (simRes?.ok && simRes.data && typeof simRes.data === "object") {
          const d = simRes.data as SimulationModeState;
          if (typeof d.enabled === "boolean") {
            setSimMode(d);
          }
        }
      });
    }

    return () => {
      cancelled = true;
      window.removeEventListener("wpmmcc:simulation-mode-changed", onSimChanged);
    };
  }, [refreshToken, initialSimulationMode]);

  const selected = catalogTemplates.find((c) => c.entry.template_id === templateId);
  const selectedTemplateTier = selected?.effective_maturity ?? "T0";
  const available = (host: string) => host === "local" || targets.some((target) => target.target_id === host);
  const canInstall = available(installHost) &&
    (selectedTemplateTier === "T2" ? trialConfirmed : !!selected?.allows_verified_one_click);
  useEffect(() => setTrialConfirmed(false), [activeWorkspace.workspace_id, templateId, selected?.entry.version, installHost]);

  const confirmTarget = (action: string, app: string, host: string, port: number) => {
    if (host === "local") return true;
    const target = targets.find((item) => item.target_id === host);
    if (!target) {
      setErrorBanner(t("fadeAppsNoTargets"));
      return false;
    }
    const prompt = action === "migrate" ? "fadeAppsConfirmMove" :
      action === "rollback" ? "fadeAppsConfirmRollback" : "fadeAppsConfirmRemote";
    return window.confirm(t(prompt, {
      action, app, host, port, workspace: activeWorkspace.workspace_id, tier: target.env_tier,
    }));
  };

  const hostOptions = (host: string) => (
    <>
      <option value="local">local</option>
      {!available(host) && <option disabled value={host}>{host} ({t("fadeAppsNoTargets")})</option>}
      {targets.map((item) => (
        <option key={item.target_id} value={item.target_id}>{item.target_id} ({item.env_tier})</option>
      ))}
    </>
  );

  const handleDirectInstall = async () => {
    if (!canInstall) return;
    const portNum = Number(hostPort);
    if (!appName.trim() || !Number.isInteger(portNum) || portNum <= 0 || portNum > 65535) {
      setErrorBanner("INVALID_PARAMS: valid application name and port (1..65535) required");
      return;
    }
    if (!confirmTarget("install", appName.trim(), installHost, portNum)) return;
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_install_direct",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          template_id: templateId.trim(),
          app_name: appName.trim(),
          target_host_id: installHost,
          host_port: portNum,
          driver_kind: installDriver,
          allow_try_install_t2: selectedTemplateTier === "T2" && trialConfirmed,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        setErrorBanner(`${res.error?.code ?? "INSTALL_FAILED"}: ${res.error?.message ?? ""}`);
      } else {
        setNoticeBanner(`${appName.trim()} -> ${installHost}:${portNum} (${selectedTemplateTier})`);
        await loadApps();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRegisterTypedApp = async () => {
    const cleanName = regAppName.trim();
    if (!cleanName) {
      setErrorBanner("INVALID_PARAMS: app name required");
      return;
    }
    if (registerType === "shortcut" && !shortcutTarget.trim()) {
      setErrorBanner("INVALID_PARAMS: shortcut target required");
      return;
    }
    if (registerType === "data_connection" && !dcPlatformId.trim()) {
      setErrorBanner("INVALID_PARAMS: platform_id required");
      return;
    }
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const parsedArgs = shortcutArgs
        .split(/\s+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await dispatch(null, {
        command: "fade_app_register_typed",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          app_name: cleanName,
          app_type: registerType,
          shortcut_spec:
            registerType === "shortcut"
              ? {
                  target_kind: shortcutTargetKind,
                  target: shortcutTarget.trim(),
                  args: parsedArgs,
                  working_dir: null,
                  open_in_browser: shortcutTargetKind === "external_url",
                  icon: null,
                }
              : null,
          data_connection_spec:
            registerType === "data_connection"
              ? {
                  platform_id: dcPlatformId.trim(),
                  transport_kind: dcTransportKind,
                  credential_ref: dcCredentialRef.trim() || null,
                  auth_mode: dcAuthMode,
                  granted_scopes: dcGrantedScopes,
                  source_scope: dcSourceScope,
                  endpoint_url: dcEndpointUrl.trim() || null,
                  container_id: null,
                  org_connection_id: null,
                }
              : null,
          target_host_id: null,
          host_port: null,
          source_template_id: null,
          source_project_id: null,
          workflow_node_descriptor: null,
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        setErrorBanner(`${res.error?.code ?? "REGISTER_APP_FAILED"}: ${res.error?.message ?? ""}`);
        return;
      }
      setRegAppName("");
      setShortcutTarget("");
      setShortcutArgs("");
      setDcCredentialRef("");
      setDcEndpointUrl("");
      setDrawerOpen(false);
      setNoticeBanner(`${cleanName} (${registerType})`);
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const handleDeployAction = async (
    action: string,
    appId: string,
    opts?: {
      deploymentId?: string | null;
      releaseId?: string | null;
      backupId?: string | null;
    }
  ) => {
    const matches = deployments.filter((dep) => dep.app_id === appId &&
      (!opts?.deploymentId || opts.deploymentId === dep.deployment_id));
    const dep = matches.length === 1 ? matches[0] : undefined;
    const restoring = action === "restore";
    const host = restoring ? restoreHost : action === "migrate" ? moveHost : dep?.target_host_id;
    const port = restoring ? Number(restorePort) : dep?.host_port;
    if (restoring && (!available(restoreHost) || !port || !Number.isInteger(port) || port < 1 || port > 65535 ||
      deployments.some((item) => item.target_host_id === host && item.host_port === port))) {
      setErrorBanner(t("fadeAppsRestoreInvalid"));
      return;
    }
    if (!["probe_health", "uninstall_preview"].includes(action)) {
      if (!host || !port) {
        setErrorBanner("INVALID_PARAMS: deployment_id");
        return;
      }
      if (!confirmTarget(action, appId, host, port)) return;
    }
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "fade_app_deploy_manage",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          action,
          app_id: appId,
          deployment_id: restoring ? null : dep?.deployment_id ?? opts?.deploymentId ?? null,
          release_id: opts?.releaseId ?? null,
          target_host_id: host ?? null,
          host_port: restoring ? port ?? null : null,
          driver_kind: null,
          backup_id: opts?.backupId ?? null,
          delete_volumes: false,
          delete_project: false,
          is_emergency_recovery: false,
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "DEPLOY_ACTION_FAILED"}: ${res.error?.message ?? ""}`);
        return;
      }
      if (action === "uninstall_preview" && res.data && typeof res.data === "object") {
        const preview = (res.data as { uninstall_preview?: FadeAppUninstallPreviewDto })
          .uninstall_preview;
        if (preview) {
          setUninstallPreview(preview);
        }
      } else if (action === "uninstall") {
        setUninstallPreview(null);
      } else {
        setNoticeBanner(`${action}: app=${appId}`);
      }
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const handleConvertToProject = async (app: FadeApplicationDto) => {
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const displayName = app.name || app.envelope.display_name;
      const res = await dispatch(null, {
        command: "fade_app_convert_to_project",
        params: {
          workspace_id: activeWorkspace.workspace_id,
          app_id: app.app_id,
          new_project_name: `${displayName}-dev`,
        },
      });
      if (!res.ok) {
        setErrorBanner(`${res.error?.code ?? "Q08_DENIED"}: ${res.error?.message ?? ""}`);
        return;
      }
      onProjectsChanged();
      const dataObj = (res.data ?? {}) as {
        project_root?: string;
        project?: { project_dir?: string };
      };
      const createdDir = dataObj.project_root || dataObj.project?.project_dir || "";
      if (createdDir) {
        onOpenProjectDir(createdDir);
      } else {
        await loadApps();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleStatelessAgentFollowup = async (
    app: FadeApplicationDto,
    dep: FadeDeploymentDto
  ) => {
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const assignRes = await dispatch(null, {
        command: "ade_task_assign",
        params: {
          scope_kind: "application",
          target_project_dir: null,
          app_id: app.app_id,
          deployment_id: dep.deployment_id,
          lifecycle_mode: "stateless_followup",
          item_kind: "app_business_monitor",
          item_id: `APP-MON-${app.app_id}`,
          title: `${app.name} Runtime Business Follow-up`,
          assigned_agent_id: "claude-code",
          container_id: dep.container_id ?? null,
          env_stage: "prod",
          execution_rules:
            "Monitor live HTTP /health endpoint and paired container state without mutating source repositories.",
          status: null,
          follow_up_message: null,
        },
      });
      if (!assignRes.ok || !assignRes.data) {
        setErrorBanner(
          `${assignRes.error?.code ?? "ADE_ASSIGN_FAILED"}: ${assignRes.error?.message ?? ""}`
        );
        return;
      }
      const assignmentId =
        (
          assignRes.data as {
            assignment?: { assignment_id?: string };
          }
        ).assignment?.assignment_id ?? "";
      if (!assignmentId) return;
      const execRes = await dispatch(null, {
        command: "ade_task_execute",
        params: {
          assignment_id: assignmentId,
          simulate_quota_failover: false,
          bound_skill_ids: null,
        },
      });
      if (!execRes.ok) {
        setErrorBanner(
          `${execRes.error?.code ?? "ADE_EXEC_FAILED"}: ${execRes.error?.message ?? ""}`
        );
        return;
      }
      const payload = (execRes.data ?? {}) as {
        round?: number;
        assignment?: { last_health_snapshot?: string | null };
      };
      setNoticeBanner(
        t("fadeAppsAgentFollowupDone", {
          round: payload.round ?? 1,
          summary: payload.assignment?.last_health_snapshot ?? "ok",
        })
      );
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const openConnectPlatformModal = (platform: McpPlatformCatalogItemDto) => {
    setConnectModalPlatform(platform);
    setConnectAppName(platform.display_name);
    const defaultTransport =
      platform.transport_priority === "self_hosted_container"
        ? "self_hosted_container"
        : "official_remote_http";
    setConnectTransport(defaultTransport);
    const defaultAuth =
      platform.auth_kind === "oauth2_pkce"
        ? "oauth2_pkce"
        : platform.auth_kind === "api_key" || platform.auth_kind === "app_credentials"
          ? "api_key"
          : "bearer_token";
    setConnectAuthMode(defaultAuth);
    setConnectEndpointUrl(platform.remote_mcp_url ?? "");
    setConnectContainerImage(platform.container_image ?? "");
    setConnectSecret("");
    setConnectTargetHost("local");
    setConnectOrgConnId("");
    setConnectScope("read_only");
    setPkceStart(null);
    setPkceCode("");
  };

  const handleStartOAuthPkce = async () => {
    if (!connectModalPlatform) return;
    setBusy(true);
    setErrorBanner(null);
    try {
      const res = await dispatch(null, {
        command: "data_connection_connect",
        params: {
          req: {
            workspace_id: activeWorkspace.workspace_id,
            platform_id: connectModalPlatform.platform_id,
            app_name: connectAppName.trim() || connectModalPlatform.display_name,
            transport_kind: connectTransport,
            auth_mode: "oauth2_pkce",
            endpoint_url: connectEndpointUrl.trim() || null,
            token_or_secret: null,
            oauth_code: null,
            oauth_state: null,
            oauth_code_verifier: null,
            target_host_id: connectTargetHost,
            container_image: connectContainerImage.trim() || null,
            org_connection_id: null,
            granted_scopes: connectScope,
          },
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        setErrorBanner(
          t("dataConnConnectFailed", { message: res.error?.message ?? "" })
        );
        return;
      }
      const d = (res.data ?? {}) as { pkce_start?: OAuthPkceStartRespDto };
      if (d.pkce_start) {
        setPkceStart(d.pkce_start);
        if (d.pkce_start.authorize_url && isTauriRuntime()) {
          void openExternalUrl(d.pkce_start.authorize_url).catch(() => {});
        }
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSubmitConnectPlatform = async () => {
    if (!connectModalPlatform) return;
    const cleanName = connectAppName.trim() || connectModalPlatform.display_name;
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const res = await dispatch(null, {
        command: "data_connection_connect",
        params: {
          req: {
            workspace_id: activeWorkspace.workspace_id,
            platform_id: connectModalPlatform.platform_id,
            app_name: cleanName,
            transport_kind: connectTransport,
            auth_mode: connectAuthMode,
            endpoint_url: connectEndpointUrl.trim() || null,
            token_or_secret: connectSecret.trim() || null,
            oauth_code: connectAuthMode === "oauth2_pkce" ? pkceCode.trim() || null : null,
            oauth_state: connectAuthMode === "oauth2_pkce" ? pkceStart?.state ?? null : null,
            oauth_code_verifier: null,
            target_host_id:
              connectTransport === "self_hosted_container" ? connectTargetHost : null,
            container_image:
              connectTransport === "self_hosted_container"
                ? connectContainerImage.trim() || null
                : null,
            org_connection_id:
              connectTransport === "org_mcp_gateway" || connectAuthMode === "org_gateway"
                ? connectOrgConnId.trim() || null
                : null,
            granted_scopes: connectScope,
          },
        },
      });
      if (!res.ok) {
        notifyVaultIfRequired(res.error?.code);
        setErrorBanner(
          t("dataConnConnectFailed", { message: res.error?.message ?? "" })
        );
        return;
      }
      const d = (res.data ?? {}) as { pkce_start?: OAuthPkceStartRespDto; status?: string };
      if (d.status === "awaiting_oauth_callback" && d.pkce_start) {
        setPkceStart(d.pkce_start);
        return;
      }
      setConnectModalPlatform(null);
      setNoticeBanner(t("dataConnConnectOk", { name: cleanName }));
      await loadApps();
    } finally {
      setBusy(false);
    }
  };

  const openGrantModal = (app: TypedFadeApplicationDto) => {
    setGrantModalApp(app);
    setGrantSubjectType("agent");
    setGrantSubjectId("claude");
    const appScope = app.data_connection_spec?.granted_scopes === "read_write" ? "read_write" : "read_only";
    setGrantAccessMode(appScope === "read_only" ? "read_only" : "read_only");
    setGrantAllowedTools("");
  };

  const handleSubmitDataConnectionGrant = async () => {
    if (!grantModalApp) return;
    const cleanSubjectId = grantSubjectId.trim();
    if (!cleanSubjectId) return;
    setBusy(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const allowedTools = grantAllowedTools
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await dispatch(null, {
        command: "data_connection_grant",
        params: {
          req: {
            workspace_id: activeWorkspace.workspace_id,
            app_id: grantModalApp.app_id,
            subject_type: grantSubjectType,
            subject_id: cleanSubjectId,
            access_mode: grantAccessMode,
            allowed_tools: allowedTools,
          },
        },
      });
      if (!res.ok) {
        setErrorBanner(
          t("dataConnGrantFailed", { message: res.error?.message ?? "" })
        );
        return;
      }
      setNoticeBanner(
        t("dataConnGrantOk", {
          subjectType: grantSubjectType,
          subjectId: cleanSubjectId,
          accessMode: grantAccessMode,
        })
      );
      setGrantModalApp(null);
    } finally {
      setBusy(false);
    }
  };

  const filteredMcpPlatforms = mcpPlatforms.filter((p) => {
    if (mcpRegionFilter !== "all" && p.region !== mcpRegionFilter) return false;
    const kw = mcpSearch.trim().toLowerCase();
    if (!kw) return true;
    return (
      p.platform_id.toLowerCase().includes(kw) ||
      p.display_name.toLowerCase().includes(kw) ||
      p.capabilities.some((c) => c.toLowerCase().includes(kw))
    );
  });

  const cnMcpCount = mcpPlatforms.filter((p) => p.region === "cn").length;
  const globalMcpCount = mcpPlatforms.filter((p) => p.region === "global").length;

  const templateOptions =
    catalogTemplates.length > 0
      ? catalogTemplates.map((c) => ({
          id: c.entry.template_id,
          label: `${c.entry.name} (${c.effective_maturity})`,
        }))
      : [{ id: templateId, label: templateId }];

  const filteredApps =
    typeFilter === "all" ? apps : apps.filter((app) => resolveAppType(app) === typeFilter);
  const typeCounts: Record<AppTypeFilter, number> = {
    all: apps.length,
    container_service: apps.filter((a) => resolveAppType(a) === "container_service").length,
    shortcut: apps.filter((a) => resolveAppType(a) === "shortcut").length,
    data_connection: apps.filter((a) => resolveAppType(a) === "data_connection").length,
    project_output: apps.filter((a) => resolveAppType(a) === "project_output").length,
  };

  return (
    <div data-testid="fade-apps-workbench" className="space-y-4">
      {simMode.enabled && (
        <div
          data-testid="fade-apps-sim-mode-banner"
          className="flex flex-wrap items-center justify-between gap-2 rounded-xl border-2 border-amber-400 bg-amber-50 px-4 py-2 text-xs text-amber-950"
        >
          <div className="flex items-center gap-2 font-semibold">
            <AlertTriangle className="h-4 w-4 shrink-0 text-amber-700" />
            <span className="rounded bg-amber-600 px-1.5 py-0.5 text-[10px] font-bold text-white">
              {t("simModeBadge")}
            </span>
            <span>{t("simModeBannerText")}</span>
          </div>
          {simMode.mock_service_url && (
            <span className="font-mono text-[11px] text-amber-900">
              {simMode.mock_service_url}
            </span>
          )}
        </div>
      )}

      <Panel>
        <PanelHeader
          title={t("fadeAppsTitle")}
          desc={t("fadeAppsSubtitle")}
          action={
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-apps-dc-catalog-toggle-btn"
                onClick={() => setDcCatalogOpen((prev) => !prev)}
              >
                <Database className="h-3.5 w-3.5" />
                <span>{t("dataConnConnectBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                data-testid="fade-apps-register-typed-toggle-btn"
                onClick={() => setDrawerOpen((prev) => !prev)}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("fadeAppRegisterTypedBtn")}</span>
              </Button>
            </div>
          }
        />
        <div className="space-y-3 px-4 py-4">
          <div className="text-xs font-semibold text-ink-800">{t("fadeAppsDirectInstallTitle")}</div>
          <div className="grid gap-2.5 md:grid-cols-5">
            <select
              data-testid="fade-apps-template-select"
              value={templateId}
              onChange={(e) => setTemplateId(e.target.value)}
              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              {templateOptions.map((opt) => (
                <option key={opt.id} value={opt.id}>
                  {opt.label}
                </option>
              ))}
            </select>
            <input
              data-testid="fade-apps-name-input"
              type="text"
              value={appName}
              onChange={(e) => setAppName(e.target.value)}
              placeholder={t("fadeAppsNamePlaceholder")}
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 text-xs"
            />
            <select
              data-testid="fade-apps-host-input"
              aria-label={t("fadeAppsTarget")}
              value={installHost}
              disabled={busy}
              onChange={(e) => setInstallHost(e.target.value)}
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
            >
              {hostOptions(installHost)}
            </select>
            <input
              data-testid="fade-apps-port-input"
              type="number"
              value={hostPort}
              onChange={(e) => setHostPort(e.target.value)}
              placeholder={t("fadeAppsPortPlaceholder")}
              className="rounded-lg border border-ink-200 px-2.5 py-1.5 font-mono text-xs"
            />
            <select
              data-testid="fade-apps-driver-select"
              value={installDriver}
              disabled
              className="rounded-lg border border-ink-200 bg-white px-2.5 py-1.5 font-mono text-xs"
            >
              <option value={installDriver}>{installDriver}</option>
            </select>
          </div>
          {targetsUnavailable && <p role="status" className="text-xs text-ink-700">{t("fadeAppsNoTargets")}</p>}
          {backups.some((backup) => backup.format_version === 1) && (
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <label>{t("fadeAppsRestoreBtn")} · {t("fadeAppsTarget")}
                <select data-testid="fade-apps-restore-host" disabled={busy} value={restoreHost}
                  className="ml-2 rounded-lg border border-ink-200 px-2 py-1.5"
                  onChange={(event) => setRestoreHost(event.target.value)}>
                  {hostOptions(restoreHost)}
                </select>
              </label>
              <label>{t("fadeAppsRestorePort")}
                <input data-testid="fade-apps-restore-port" type="number" min={1} max={65535}
                  className="ml-2 rounded-lg border border-ink-200 px-2 py-1.5"
                  disabled={busy} value={restorePort} onChange={(event) => setRestorePort(event.target.value)} />
              </label>
            </div>
          )}
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[11px] text-ink-500">
              {`workspace=${activeWorkspace.workspace_id} · tier=${selectedTemplateTier}`}
            </span>
            {selectedTemplateTier === "T2" && (
              <label className="text-xs text-ink-700">
                <input type="checkbox" checked={trialConfirmed} onChange={(e) => setTrialConfirmed(e.target.checked)} />
                {t("fadeAppsTryUnverified")}
              </label>
            )}
            <Button
              size="sm"
              data-testid="fade-apps-direct-install-btn"
              disabled={busy || !canInstall}
              onClick={() => void handleDirectInstall()}
            >
              <Play className="h-3.5 w-3.5" />
              <span>{t("fadeAppsDirectInstallBtn")}</span>
            </Button>
          </div>
        </div>
      </Panel>

      {drawerOpen && (
        <Panel data-testid="fade-apps-register-drawer">
          <PanelHeader
            title={t("fadeAppCreateDrawerTitle")}
            action={
              <Button size="sm" variant="secondary" onClick={() => setDrawerOpen(false)}>
                <span>{t("close")}</span>
              </Button>
            }
          />
          <div className="space-y-3 px-4 py-4 text-xs">
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                data-testid="fade-apps-drawer-type-shortcut"
                variant={registerType === "shortcut" ? "primary" : "secondary"}
                onClick={() => setRegisterType("shortcut")}
              >
                <Link2 className="h-3.5 w-3.5" />
                <span>{t("fadeAppTypeShortcut")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="fade-apps-drawer-type-data-connection"
                variant={registerType === "data_connection" ? "primary" : "secondary"}
                onClick={() => setRegisterType("data_connection")}
              >
                <Database className="h-3.5 w-3.5" />
                <span>{t("fadeAppTypeDataConnection")}</span>
              </Button>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <Field label={t("fadeAppsNamePlaceholder")}>
                <input
                  data-testid="fade-apps-typed-name-input"
                  type="text"
                  value={regAppName}
                  onChange={(e) => setRegAppName(e.target.value)}
                  placeholder={t("fadeAppsNamePlaceholder")}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>

              {registerType === "shortcut" ? (
                <>
                  <Field label={t("fadeAppShortcutTargetKindLabel")}>
                    <select
                      data-testid="fade-apps-shortcut-kind-select"
                      value={shortcutTargetKind}
                      onChange={(e) =>
                        setShortcutTargetKind(
                          e.target.value as "local_binary" | "external_url" | "system_app"
                        )
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="external_url">external_url</option>
                      <option value="local_binary">local_binary</option>
                      <option value="system_app">system_app</option>
                    </select>
                  </Field>
                  <Field label={t("fadeAppShortcutTargetLabel")}>
                    <input
                      data-testid="fade-apps-shortcut-target-input"
                      type="text"
                      value={shortcutTarget}
                      onChange={(e) => setShortcutTarget(e.target.value)}
                      placeholder="https://... or /Applications/..."
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                  <Field label={t("fadeAppShortcutArgsLabel")}>
                    <input
                      data-testid="fade-apps-shortcut-args-input"
                      type="text"
                      value={shortcutArgs}
                      onChange={(e) => setShortcutArgs(e.target.value)}
                      placeholder="--profile work"
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                </>
              ) : (
                <>
                  <Field label={t("fadeAppDataPlatformLabel")}>
                    {mcpPlatforms.length > 0 ? (
                      <select
                        data-testid="fade-apps-dc-platform-input"
                        value={dcPlatformId}
                        onChange={(e) => {
                          const pid = e.target.value;
                          setDcPlatformId(pid);
                          const match = mcpPlatforms.find((p) => p.platform_id === pid);
                          if (match) {
                            if (match.remote_mcp_url) setDcEndpointUrl(match.remote_mcp_url);
                            if (
                              match.transport_priority === "official_remote_http" ||
                              match.transport_priority === "self_hosted_container"
                            ) {
                              setDcTransportKind(match.transport_priority);
                            }
                          }
                        }}
                        className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                      >
                        {mcpPlatforms.map((p) => (
                          <option key={p.platform_id} value={p.platform_id}>
                            {p.display_name} ({p.platform_id} · {p.region})
                          </option>
                        ))}
                      </select>
                    ) : (
                      <input
                        data-testid="fade-apps-dc-platform-input"
                        type="text"
                        value={dcPlatformId}
                        onChange={(e) => setDcPlatformId(e.target.value)}
                        placeholder="github / feishu / notion"
                        className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                      />
                    )}
                  </Field>
                  <Field label={t("fadeAppDataTransportLabel")}>
                    <select
                      data-testid="fade-apps-dc-transport-select"
                      value={dcTransportKind}
                      onChange={(e) =>
                        setDcTransportKind(
                          e.target.value as
                            | "official_remote_http"
                            | "self_hosted_container"
                            | "org_mcp_gateway"
                        )
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="official_remote_http">official_remote_http</option>
                      <option value="self_hosted_container">self_hosted_container</option>
                      <option value="org_mcp_gateway">org_mcp_gateway</option>
                    </select>
                  </Field>
                  <Field label={t("fadeAppDataAuthModeLabel")}>
                    <select
                      data-testid="fade-apps-dc-auth-select"
                      value={dcAuthMode}
                      onChange={(e) =>
                        setDcAuthMode(
                          e.target.value as
                            | "oauth2_pkce"
                            | "bearer_token"
                            | "api_key"
                            | "org_gateway"
                        )
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="bearer_token">bearer_token</option>
                      <option value="oauth2_pkce">oauth2_pkce</option>
                      <option value="api_key">api_key</option>
                      <option value="org_gateway">org_gateway</option>
                    </select>
                  </Field>
                  <Field label="Scope">
                    <select
                      data-testid="fade-apps-dc-scope-select"
                      value={dcGrantedScopes}
                      onChange={(e) =>
                        setDcGrantedScopes(e.target.value as "read_only" | "read_write")
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="read_only">{t("fadeAppDataScopeReadOnly")}</option>
                      <option value="read_write">{t("fadeAppDataScopeReadWrite")}</option>
                    </select>
                  </Field>
                  <Field label="Source">
                    <select
                      data-testid="fade-apps-dc-source-select"
                      value={dcSourceScope}
                      onChange={(e) =>
                        setDcSourceScope(e.target.value as "personal" | "org_gateway")
                      }
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                    >
                      <option value="personal">{t("fadeAppSourcePersonalBadge")}</option>
                      <option value="org_gateway">{t("fadeAppSourceOrgGatewayBadge")}</option>
                    </select>
                  </Field>
                  <Field label="Credential Ref">
                    <input
                      data-testid="fade-apps-dc-cred-input"
                      type="text"
                      value={dcCredentialRef}
                      onChange={(e) => setDcCredentialRef(e.target.value)}
                      placeholder="vault://mcp/github"
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                  <Field label="Endpoint URL">
                    <input
                      data-testid="fade-apps-dc-endpoint-input"
                      type="text"
                      value={dcEndpointUrl}
                      onChange={(e) => setDcEndpointUrl(e.target.value)}
                      placeholder="https://mcp.example.com/sse"
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                </>
              )}
            </div>

            <div className="flex justify-end gap-2">
              {registerType === "data_connection" && (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    const matched = mcpPlatforms.find((p) => p.platform_id === dcPlatformId);
                    if (matched) {
                      openConnectPlatformModal(matched);
                    } else {
                      setDcCatalogOpen(true);
                    }
                  }}
                >
                  <Database className="h-3.5 w-3.5" />
                  <span>{t("dataConnConnectBtn")}</span>
                </Button>
              )}
              <Button
                size="sm"
                data-testid="fade-apps-register-typed-submit-btn"
                disabled={busy}
                onClick={() => void handleRegisterTypedApp()}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>{t("fadeAppRegisterTypedBtn")}</span>
              </Button>
            </div>
          </div>
        </Panel>
      )}

      {(dcCatalogOpen || typeFilter === "data_connection") && (
        <Panel data-testid="data-connections-catalog-panel">
          <PanelHeader
            title={t("dataConnCatalogTitle")}
            desc={t("dataConnCatalogSubtitle")}
            action={
              <div className="flex flex-wrap items-center gap-1.5">
                <Button
                  size="sm"
                  data-testid="dc-region-all"
                  variant={mcpRegionFilter === "all" ? "primary" : "secondary"}
                  onClick={() => setMcpRegionFilter("all")}
                >
                  <span>{`${t("dataConnRegionAll")} (${mcpPlatforms.length})`}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="dc-region-cn"
                  variant={mcpRegionFilter === "cn" ? "primary" : "secondary"}
                  onClick={() => setMcpRegionFilter("cn")}
                >
                  <span>{`${t("dataConnRegionCn")} (${cnMcpCount})`}</span>
                </Button>
                <Button
                  size="sm"
                  data-testid="dc-region-global"
                  variant={mcpRegionFilter === "global" ? "primary" : "secondary"}
                  onClick={() => setMcpRegionFilter("global")}
                >
                  <span>{`${t("dataConnRegionGlobal")} (${globalMcpCount})`}</span>
                </Button>
                <div className="relative">
                  <Search className="pointer-events-none absolute left-2 top-1.5 h-3.5 w-3.5 text-ink-400" />
                  <input
                    type="text"
                    data-testid="dc-platform-search-input"
                    value={mcpSearch}
                    onChange={(e) => setMcpSearch(e.target.value)}
                    placeholder={t("v2SearchPlaceholder")}
                    className="w-40 rounded-lg border border-ink-200 py-1 pl-7 pr-2.5 text-xs"
                  />
                </div>
              </div>
            }
          />
          <div className="grid gap-2.5 px-4 py-4 md:grid-cols-2 lg:grid-cols-3">
            {filteredMcpPlatforms.map((plat) => {
              const isRemoteHttp = plat.transport_priority === "official_remote_http";
              return (
                <div
                  key={plat.platform_id}
                  data-testid={`dc-platform-card-${plat.platform_id}`}
                  className="flex flex-col justify-between gap-2 rounded-xl border border-ink-200 bg-white p-3 text-xs"
                >
                  <div className="space-y-1.5">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-semibold text-ink-900">{plat.display_name}</div>
                        <div className="font-mono text-[10px] text-ink-500">
                          {`${plat.platform_id} · ${plat.region.toUpperCase()}`}
                        </div>
                      </div>
                      <Badge tone={isRemoteHttp ? "good" : "neutral"}>
                        {isRemoteHttp
                          ? t("dataConnTransportRemoteHttp")
                          : t("dataConnTransportContainer")}
                      </Badge>
                    </div>
                    <div className="flex flex-wrap gap-1">
                      <Badge tone="accent">
                        {plat.auth_kind === "oauth2_pkce"
                          ? t("dataConnAuthOAuthPkce")
                          : plat.auth_kind === "bearer_token"
                            ? t("dataConnAuthBearerToken")
                            : t("dataConnAuthApiKey")}
                      </Badge>
                      {plat.capabilities.slice(0, 4).map((cap) => (
                        <span
                          key={cap}
                          className="rounded bg-ink-100 px-1.5 py-0.5 font-mono text-[10px] text-ink-600"
                        >
                          {cap}
                        </span>
                      ))}
                    </div>
                  </div>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid={`dc-platform-connect-${plat.platform_id}`}
                    disabled={busy}
                    onClick={() => openConnectPlatformModal(plat)}
                  >
                    <Database className="h-3.5 w-3.5" />
                    <span>{t("dataConnConnectBtn")}</span>
                  </Button>
                </div>
              );
            })}
          </div>
        </Panel>
      )}

      <div
        data-testid="fade-apps-type-filter-tabs"
        className="flex flex-wrap gap-1.5"
      >
        {(
          [
            ["all", "fadeAppTypeAll"],
            ["container_service", "fadeAppTypeContainerService"],
            ["shortcut", "fadeAppTypeShortcut"],
            ["data_connection", "fadeAppTypeDataConnection"],
            ["project_output", "fadeAppTypeProjectOutput"],
          ] as const
        ).map(([filterKey, labelKey]) => (
          <Button
            key={filterKey}
            size="sm"
            data-testid={`fade-apps-filter-${filterKey}`}
            variant={typeFilter === filterKey ? "primary" : "secondary"}
            onClick={() => setTypeFilter(filterKey)}
          >
            <span>
              {t(labelKey)} ({typeCounts[filterKey]})
            </span>
          </Button>
        ))}
      </div>

      {errorBanner && (
        <div
          data-testid="fade-apps-error-banner"
          className="rounded-xl border border-rose-200 bg-rose-50 px-4 py-2.5 font-mono text-xs text-rose-800"
        >
          {errorBanner}
        </div>
      )}

      {noticeBanner && (
        <div
          data-testid="fade-apps-notice-banner"
          className="rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-2.5 font-mono text-xs text-emerald-900"
        >
          {noticeBanner}
        </div>
      )}

      {uninstallPreview && (
        <div
          data-testid="fade-apps-uninstall-preview"
          className="space-y-2 rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950"
        >
          <div className="font-semibold">{uninstallPreview.impact_summary}</div>
          <div className="font-mono text-[11px]">
            {`retained_project=${uninstallPreview.retained_source_project_id ?? "none"} · retained_volumes=${uninstallPreview.retained_data_volume_ids.join(",") || "none"} · released_ports=${uninstallPreview.host_ports_to_release.join(",") || "none"}`}
          </div>
          <div className="flex gap-2">
            <Button
              size="sm"
              data-testid="fade-apps-confirm-uninstall-btn"
              disabled={busy}
              onClick={() => void handleDeployAction("uninstall", uninstallPreview.app_id)}
            >
              <Trash2 className="h-3.5 w-3.5" />
              <span>{t("fadeAppsConfirmUninstallBtn")}</span>
            </Button>
            <Button size="sm" variant="secondary" onClick={() => setUninstallPreview(null)}>
              <span>{t("close")}</span>
            </Button>
          </div>
        </div>
      )}

      {filteredApps.length === 0 ? (
        <Panel>
          <div
            data-testid="fade-apps-empty"
            className="flex items-center gap-2.5 px-4 py-6 text-xs text-ink-500"
          >
            <LayoutGrid className="h-4 w-4 text-ink-400" />
            <span>{t("fadeAppsEmpty")}</span>
          </div>
        </Panel>
      ) : (
        <div className="space-y-3">
          {filteredApps.map((app) => {
            const appType = resolveAppType(app);
            const appReleases = releases.filter((r) => r.app_id === app.app_id);
            const appDeployments = deployments.filter((d) => d.app_id === app.app_id);
            const appBackups = backups.filter((b) => b.app_id === app.app_id);
            const latestRel = appReleases[appReleases.length - 1] ?? null;
            const latestBak = [...appBackups].reverse().find((backup) => backup.format_version === 1);
            const isWorkflowCapable = app.workflow_node_capable !== false;
            return (
              <Panel key={app.app_id}>
                <div
                  data-testid={`fade-app-card-${app.app_id}`}
                  className="space-y-3 px-4 py-3.5 text-xs"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 font-semibold text-ink-900">
                        <span>{app.name || app.envelope.display_name}</span>
                        <span data-testid={`fade-app-type-badge-${app.app_id}`}>
                          <Badge tone="accent">
                            {t(APP_TYPE_LABEL_KEYS[appType])}
                          </Badge>
                        </span>
                        <Badge tone="neutral">{app.origin_kind}</Badge>
                        {isWorkflowCapable && (
                          <span data-testid={`fade-app-workflow-badge-${app.app_id}`}>
                            <Badge tone="good">
                              <span className="inline-flex items-center gap-1">
                                <Workflow className="h-3 w-3" />
                                {t("fadeAppWorkflowNodeCapableBadge")}
                              </span>
                            </Badge>
                          </span>
                        )}
                        {appType === "data_connection" && app.data_connection_spec && (
                          <span data-testid={`fade-app-dc-source-badge-${app.app_id}`}>
                            <Badge
                              tone={
                                app.data_connection_spec.source_scope === "org_gateway"
                                  ? "warn"
                                  : "good"
                              }
                            >
                              {app.data_connection_spec.source_scope === "org_gateway"
                                ? t("dataConnSourceOrgGatewayBadge")
                                : t("dataConnSourcePersonalBadge")}
                            </Badge>
                          </span>
                        )}
                        <span className="font-mono text-[11px] text-ink-500">
                          {app.license_spdx}
                        </span>
                      </div>
                      <div className="font-mono text-[11px] text-ink-500">
                        {`app_id=${app.app_id} · type=${appType} · releases=${appReleases.length} · backups=${appBackups.length} · source=${String(app.has_source_code)}`}
                        {app.workflow_node_descriptor
                          ? ` · node=${app.workflow_node_descriptor.invocation_kind}`
                          : ""}
                      </div>
                      {appType === "shortcut" && app.shortcut_spec && (
                        <div className="font-mono text-[11px] text-ink-700">
                          {`${app.shortcut_spec.target_kind}: ${app.shortcut_spec.target}${
                            app.shortcut_spec.args?.length
                              ? ` ${app.shortcut_spec.args.join(" ")}`
                              : ""
                          }`}
                        </div>
                      )}
                      {appType === "data_connection" && app.data_connection_spec && (
                        <div className="font-mono text-[11px] text-ink-700">
                          {`platform=${app.data_connection_spec.platform_id} · transport=${app.data_connection_spec.transport_kind} · auth=${app.data_connection_spec.auth_mode} · scope=${app.data_connection_spec.granted_scopes}${
                            app.data_connection_spec.credential_ref
                              ? ` · ref=${app.data_connection_spec.credential_ref}`
                              : ""
                          }`}
                        </div>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      {appType === "data_connection" && (
                        <Button
                          size="sm"
                          variant="secondary"
                          data-testid={`fade-app-dc-grant-btn-${app.app_id}`}
                          disabled={busy}
                          onClick={() => openGrantModal(app)}
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          <span>{t("dataConnGrantBtn")}</span>
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="secondary"
                        disabled={busy}
                        onClick={() => void handleDeployAction("backup", app.app_id)}
                      >
                        <Archive className="h-3.5 w-3.5" />
                        <span>{t("fadeAppsBackupBtn")}</span>
                      </Button>
                      {latestBak && (
                        <Button
                          size="sm"
                          variant="secondary"
                          disabled={busy}
                          onClick={() =>
                            void handleDeployAction("restore", app.app_id, {
                              backupId: latestBak.backup_id,
                            })
                          }
                        >
                          <RotateCcw className="h-3.5 w-3.5" />
                          <span>{t("fadeAppsRestoreBtn")}</span>
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`fade-app-convert-btn-${app.app_id}`}
                        disabled={busy}
                        onClick={() => void handleConvertToProject(app)}
                      >
                        <Code2 className="h-3.5 w-3.5" />
                        <span>{t("fadeAppsConvertDevBtn")}</span>
                      </Button>
                      <Button
                        size="sm"
                        variant="secondary"
                        data-testid={`fade-app-uninstall-preview-btn-${app.app_id}`}
                        disabled={busy}
                        onClick={() => void handleDeployAction("uninstall_preview", app.app_id)}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        <span>{t("fadeAppsUninstallPreviewBtn")}</span>
                      </Button>
                    </div>
                  </div>

                  {appDeployments.length > 0 && (
                    <div className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-ink-50/50">
                      {appDeployments.map((dep) => {
                        const runtimeUp = dep.runtime_state === "runtime_running";
                        const healthy = dep.business_health_state === "business_healthy";
                        const url = dep.access_url ?? `http://127.0.0.1:${dep.host_port}`;
                        const canUpgrade =
                          latestRel !== null && latestRel.release_id !== dep.release_id &&
                          !latestRel.source_checkpoint_id;
                        return (
                          <div
                            key={dep.deployment_id}
                            data-testid={`fade-deployment-${dep.deployment_id}`}
                            className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5"
                          >
                            <div className="space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono font-medium text-ink-900">
                                  {`${dep.target_host_id} -> ${url}`}
                                </span>
                                <Badge tone={runtimeUp ? "good" : "warn"}>
                                  {runtimeUp
                                    ? t("fadeAppsRuntimeRunning")
                                    : t("fadeAppsRuntimeStopped")}
                                </Badge>
                                <Badge tone={healthy ? "good" : "warn"}>
                                  {healthy
                                    ? t("fadeAppsHealthHealthy")
                                    : t("fadeAppsHealthUnhealthy")}
                                </Badge>
                                {dep.container_id && (
                                  <Badge tone="accent">
                                    {`${t("fadeAppsBoundContainerPrefix")}: ${dep.container_id}`}
                                  </Badge>
                                )}
                              </div>
                              <div className="font-mono text-[11px] text-ink-500">
                                {`release=${dep.release_id} · driver=${dep.driver_kind} · pid=${dep.runtime_pid ?? "-"} · volumes=${dep.attached_volume_ids.join(",") || "none"}`}
                              </div>
                              {dep.last_error && (
                                <div className="font-mono text-[11px] text-rose-700">
                                  {dep.last_error}
                                </div>
                              )}
                            </div>

                            <div className="flex flex-wrap items-center gap-1.5">
                              <a
                                href={url}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 rounded-lg border border-ink-200 bg-white px-2 py-1 font-mono text-[11px] text-ink-700 hover:bg-ink-100"
                              >
                                <ExternalLink className="h-3 w-3" />
                                <span>HTTP</span>
                              </a>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busy}
                                onClick={() =>
                                  void handleDeployAction(
                                    runtimeUp ? "stop" : "start",
                                    app.app_id,
                                    { deploymentId: dep.deployment_id }
                                  )
                                }
                              >
                                {runtimeUp ? (
                                  <Square className="h-3 w-3" />
                                ) : (
                                  <Play className="h-3 w-3" />
                                )}
                                <span>
                                  {runtimeUp ? t("fadeAppsStopBtn") : t("fadeAppsStartBtn")}
                                </span>
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                disabled={busy}
                                onClick={() =>
                                  void handleDeployAction("probe_health", app.app_id, {
                                    deploymentId: dep.deployment_id,
                                  })
                                }
                              >
                                <Activity className="h-3 w-3" />
                                <span>{t("fadeAppsProbeBtn")}</span>
                              </Button>
                              <Button
                                size="sm"
                                variant="secondary"
                                data-testid={`fade-app-agent-followup-btn-${dep.deployment_id}`}
                                disabled={busy}
                                onClick={() => void handleStatelessAgentFollowup(app, dep)}
                              >
                                <Activity className="h-3 w-3" />
                                <span>{t("fadeAppsAgentFollowupBtn")}</span>
                              </Button>
                              {dep.target_host_id === "local" && runtimeUp && targets.length > 0 && (
                                <>
                                  <select
                                    data-testid={`fade-move-host-${dep.deployment_id}`}
                                    aria-label={t("fadeAppsMigrateBtn")}
                                    value={targets.some((target) => target.target_id === moveHost) ? moveHost : ""}
                                    onChange={(event) => setMoveHost(event.target.value)}
                                    disabled={busy}
                                    className="rounded-lg border border-ink-200 bg-white px-2 py-1 text-xs"
                                  >
                                    <option value="">{t("fadeAppsTarget")}</option>
                                    {targets.map((target) => (
                                      <option key={target.target_id} value={target.target_id}>
                                        {target.target_id} ({target.env_tier})
                                      </option>
                                    ))}
                                  </select>
                                  <Button size="sm" variant="secondary"
                                    disabled={busy || !healthy || !moveHost || !available(moveHost)}
                                    onClick={() => void handleDeployAction("migrate", app.app_id, { deploymentId: dep.deployment_id })}>
                                    {t("fadeAppsMigrateBtn")}
                                  </Button>
                                </>
                              )}
                              {canUpgrade && latestRel && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={busy}
                                  onClick={() =>
                                    void handleDeployAction("upgrade", app.app_id, {
                                      deploymentId: dep.deployment_id,
                                      releaseId: latestRel.release_id,
                                    })
                                  }
                                >
                                  <ArrowUpCircle className="h-3 w-3" />
                                  <span>{t("fadeAppsUpgradeBtn")}</span>
                                </Button>
                              )}
                              {dep.previous_release_id && (
                                <Button
                                  size="sm"
                                  variant="secondary"
                                  disabled={busy}
                                  onClick={() =>
                                    void handleDeployAction("rollback", app.app_id, {
                                      deploymentId: dep.deployment_id,
                                    })
                                  }
                                >
                                  <RotateCcw className="h-3 w-3" />
                                  <span>{t("fadeAppsRollbackBtn")}</span>
                                </Button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              </Panel>
            );
          })}
        </div>
      )}
      <FadeRetainedAppDataSection items={retainedAppData} />

      {/* Connect 39-Platform MCP Data Connection Modal */}
      {connectModalPlatform && (
        <div
          data-testid="data-connection-connect-modal"
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
        >
          <div className="w-full max-w-lg space-y-3.5 rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-ink-900">
                  {t("dataConnConnectModalTitle", {
                    platform: connectModalPlatform.display_name,
                  })}
                </h3>
                <div className="mt-0.5 font-mono text-[10px] text-ink-500">
                  {`${connectModalPlatform.platform_id} · ${connectModalPlatform.region.toUpperCase()}`}
                </div>
              </div>
              <button
                type="button"
                aria-label={t("close")}
                onClick={() => setConnectModalPlatform(null)}
                className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="grid gap-3 md:grid-cols-2">
              <Field label={t("fadeAppsNamePlaceholder")}>
                <input
                  type="text"
                  data-testid="dc-connect-app-name-input"
                  value={connectAppName}
                  onChange={(e) => setConnectAppName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>

              <Field label={t("fadeAppDataTransportLabel")}>
                <select
                  data-testid="dc-connect-transport-select"
                  value={connectTransport}
                  onChange={(e) => {
                    const next = e.target.value as
                      | "official_remote_http"
                      | "self_hosted_container"
                      | "org_mcp_gateway";
                    setConnectTransport(next);
                    if (next === "org_mcp_gateway") {
                      setConnectAuthMode("org_gateway");
                    }
                  }}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="official_remote_http">
                    {t("dataConnTransportRemoteHttp")}
                  </option>
                  <option value="self_hosted_container">
                    {t("dataConnTransportContainer")}
                  </option>
                  {activeWorkspace.workspace_type === "organization" && (
                    <option value="org_mcp_gateway">
                      {t("dataConnTransportOrgGateway")}
                    </option>
                  )}
                </select>
              </Field>

              <Field label={t("fadeAppDataAuthModeLabel")}>
                <select
                  data-testid="dc-connect-auth-select"
                  value={connectAuthMode}
                  onChange={(e) =>
                    setConnectAuthMode(
                      e.target.value as
                        | "oauth2_pkce"
                        | "bearer_token"
                        | "api_key"
                        | "org_gateway"
                    )
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="oauth2_pkce">{t("dataConnAuthOAuthPkce")}</option>
                  <option value="bearer_token">{t("dataConnAuthBearerToken")}</option>
                  <option value="api_key">{t("dataConnAuthApiKey")}</option>
                  {activeWorkspace.workspace_type === "organization" && (
                    <option value="org_gateway">{t("dataConnAuthOrgGateway")}</option>
                  )}
                </select>
              </Field>

              <Field label={t("dataConnGrantAccessModeLabel")}>
                <select
                  data-testid="dc-connect-scope-select"
                  value={connectScope}
                  onChange={(e) =>
                    setConnectScope(e.target.value as "read_only" | "read_write")
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="read_only">{t("fadeAppDataScopeReadOnly")}</option>
                  <option value="read_write">{t("fadeAppDataScopeReadWrite")}</option>
                </select>
              </Field>
            </div>

            {connectTransport !== "org_mcp_gateway" && (
              <Field label={t("dataConnEndpointLabel")}>
                <input
                  type="text"
                  data-testid="dc-connect-endpoint-input"
                  value={connectEndpointUrl}
                  onChange={(e) => setConnectEndpointUrl(e.target.value)}
                  placeholder="https://mcp.example.com/mcp"
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            )}

            {connectTransport === "self_hosted_container" && (
              <div className="grid gap-3 md:grid-cols-2">
                <Field label={t("fadeAppsTarget")}>
                  <select
                    data-testid="dc-connect-host-select"
                    value={connectTargetHost}
                    onChange={(e) => setConnectTargetHost(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                  >
                    {hostOptions(connectTargetHost)}
                  </select>
                </Field>
                <Field label="Container Image">
                  <input
                    type="text"
                    data-testid="dc-connect-image-input"
                    value={connectContainerImage}
                    onChange={(e) => setConnectContainerImage(e.target.value)}
                    placeholder="ghcr.io/wpmmcc-mcp/...:1.0.0"
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
            )}

            {connectTransport === "org_mcp_gateway" || connectAuthMode === "org_gateway" ? (
              <Field label="Org Connection ID">
                <input
                  type="text"
                  data-testid="dc-connect-org-conn-input"
                  value={connectOrgConnId}
                  onChange={(e) => setConnectOrgConnId(e.target.value)}
                  placeholder="omcp_..."
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            ) : connectAuthMode === "oauth2_pkce" ? (
              <div className="space-y-2 rounded-xl border border-ink-200 bg-ink-50 p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="dc-connect-pkce-start-btn"
                    disabled={busy}
                    onClick={() => void handleStartOAuthPkce()}
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    <span>{t("dataConnOAuthPkceStartBtn")}</span>
                  </Button>
                  {pkceStart && (
                    <span className="font-mono text-[10px] text-emerald-700">
                      {`state=${pkceStart.state}`}
                    </span>
                  )}
                </div>
                {pkceStart && (
                  <div className="break-all rounded bg-white p-2 font-mono text-[10px] text-ink-600">
                    {pkceStart.authorize_url}
                  </div>
                )}
                <Field label={t("dataConnOAuthPkceCodeLabel")}>
                  <input
                    type="text"
                    data-testid="dc-connect-pkce-code-input"
                    value={pkceCode}
                    onChange={(e) => setPkceCode(e.target.value)}
                    placeholder="auth_code_..."
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
            ) : (
              <Field label={t("dataConnSecretLabel")}>
                <input
                  type="password"
                  data-testid="dc-connect-secret-input"
                  value={connectSecret}
                  onChange={(e) => setConnectSecret(e.target.value)}
                  placeholder="sk-... / token..."
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setConnectModalPlatform(null)}
              >
                <span>{t("cancelBtn")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="dc-connect-submit-btn"
                disabled={busy}
                onClick={() => void handleSubmitConnectPlatform()}
              >
                <Database className="h-3.5 w-3.5" />
                <span>{t("dataConnConnectBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      {/* Grant Data Connection to Agent / Project / Workflow Modal */}
      {grantModalApp && (
        <div
          data-testid="data-connection-grant-modal"
          role="dialog"
          aria-modal="true"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
        >
          <div className="w-full max-w-md space-y-3.5 rounded-2xl border border-ink-200 bg-white p-5 text-xs shadow-2xl">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-ink-900">
                  {t("dataConnGrantModalTitle", {
                    name: grantModalApp.name || grantModalApp.envelope.display_name,
                  })}
                </h3>
                <div className="mt-0.5 font-mono text-[10px] text-ink-500">
                  {grantModalApp.app_id}
                </div>
              </div>
              <button
                type="button"
                aria-label={t("close")}
                onClick={() => setGrantModalApp(null)}
                className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <Field label={t("dataConnGrantSubjectTypeLabel")}>
              <select
                data-testid="dc-grant-subject-type-select"
                value={grantSubjectType}
                onChange={(e) =>
                  setGrantSubjectType(e.target.value as "agent" | "project" | "workflow")
                }
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                <option value="agent">{t("dataConnGrantSubjectAgent")}</option>
                <option value="project">{t("dataConnGrantSubjectProject")}</option>
                <option value="workflow">{t("dataConnGrantSubjectWorkflow")}</option>
              </select>
            </Field>

            <Field label={t("dataConnGrantSubjectIdLabel")}>
              <input
                type="text"
                data-testid="dc-grant-subject-id-input"
                value={grantSubjectId}
                onChange={(e) => setGrantSubjectId(e.target.value)}
                placeholder="claude / proj_123 / wf_123"
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
              />
            </Field>

            <Field label={t("dataConnGrantAccessModeLabel")}>
              <select
                data-testid="dc-grant-access-mode-select"
                value={grantAccessMode}
                onChange={(e) =>
                  setGrantAccessMode(e.target.value as "read_only" | "read_write")
                }
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
              >
                <option value="read_only">{t("fadeAppDataScopeReadOnly")}</option>
                <option
                  value="read_write"
                  disabled={grantModalApp.data_connection_spec?.granted_scopes === "read_only"}
                >
                  {t("fadeAppDataScopeReadWrite")}
                </option>
              </select>
            </Field>

            <Field label={t("dataConnGrantAllowedToolsLabel")}>
              <input
                type="text"
                data-testid="dc-grant-allowed-tools-input"
                value={grantAllowedTools}
                onChange={(e) => setGrantAllowedTools(e.target.value)}
                placeholder="issues_list, repos_get"
                className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
              />
            </Field>

            <div className="flex justify-end gap-2 pt-1">
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setGrantModalApp(null)}
              >
                <span>{t("cancelBtn")}</span>
              </Button>
              <Button
                size="sm"
                data-testid="dc-grant-submit-btn"
                disabled={busy || !grantSubjectId.trim()}
                onClick={() => void handleSubmitDataConnectionGrant()}
              >
                <KeyRound className="h-3.5 w-3.5" />
                <span>{t("dataConnGrantSaveBtn")}</span>
              </Button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
