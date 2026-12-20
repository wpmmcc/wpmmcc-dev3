import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  Bot,
  CheckCircle2,
  Cloud,
  Cpu,
  Download,
  FolderOpen,
  GitBranch,
  Globe,
  HardDrive,
  KeyRound,
  Link2Off,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  Settings,
  ShieldCheck,
  Square,
  Terminal,
  Unlock,
} from "lucide-react";
import type { BackupProviderKind, HardwareReport_Serialize } from "../bindings";
import ConfirmL3Modal from "../components/ConfirmL3Modal";
import {
  PERSONAL_WORKSPACE_ID,
  fetchFadeWorkspaces,
  type FadeWorkspaceDto,
} from "../controllers/fadeWorkspaceController";

interface SimulationModeState {
  enabled: boolean;
  mock_service_url?: string | null;
}
import VaultUnlockModal, {
  type VaultModalMode,
  type VaultStatusDto,
} from "../components/VaultUnlockModal";
import WorkspaceSafetyTab from "../components/WorkspaceSafetyTab";
import { useI18n } from "../i18n";
import {
  dispatch,
  pickDirectory,
  probeFadeOrgInfo,
  type AgentAdapterDto,
  type DiagnosticBundleReportDto,
  type FadeOrgInfoProbeDto,
  type OwnerStatusDto,
  type ProfileRuntimeInfo,
  type RunningServiceSummaryDto,
  type SetupCheckReportDto,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import CliView from "./CliView";
import MachineView, { type MachineSubTab } from "./MachineView";

export type SettingsTier = "preferences" | "localBackup" | "advancedDiag";
export type SettingsTab =
  | SettingsTier
  | "localEnv"
  | "storageBackup"
  | "tunnel"
  | "gitAuth"
  | "system"
  | "advancedCli";

interface BackupRecordDto {
  backup_id: string;
  scope: string;
  project_name?: string | null;
  storage_target: string;
  archive_path: string;
  size_bytes: number;
  sync_status: string;
  created_at: string;
}

interface TunnelRouteDto {
  route_id: string;
  project_id: string;
  env_stage: string;
  public_hostname: string;
  local_target_url: string;
  status: string;
}

interface TunnelRoute2dDto {
  route_id: string;
  workspace_id: string;
  tunnel_mode: string;
  target_host_id: string;
  tunnel_domain: string;
  local_target_url: string;
  remote_bind_port?: number | null;
  caddy_https_enabled?: boolean;
  enabled: boolean;
  status: string;
  updated_at: string;
}

interface BackupPlanRecordDto {
  plan_id: string;
  workspace_id: string;
  name: string;
  scope: string;
  target_id?: string | null;
  project_dir?: string | null;
  target_provider: BackupProviderKind;
  addressing_style: string;
  endpoint: string;
  bucket_or_root: string;
  region: string;
  prefix: string;
  schedule_cron?: string | null;
  retention_count: number;
  encrypt: boolean;
  enabled: boolean;
  ownership_scope: string;
  last_run_at?: string | null;
  last_backup_id?: string | null;
  created_at: string;
  updated_at: string;
}

interface RemoteHostBriefDto {
  server_id: string;
  name: string;
  host?: string;
}

export const OPTIN_INSTALL_TELEMETRY_KEY = "wpmmcc.optin_install_telemetry";
export const OPTIN_TELEMETRY_QUEUE_KEY = "wpmmcc.optin_telemetry_queue";

export interface TelemetryStorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

/** D04: Strictly default OFF; permanently false in Organization workspaces. */
export function readOptInInstallTelemetryPreference(
  storage?: TelemetryStorageLike | null,
  isOrgWorkspace = false
): boolean {
  if (isOrgWorkspace) return false;
  const store =
    storage ?? (typeof window !== "undefined" ? window.localStorage : null);
  if (!store) return false;
  try {
    return store.getItem(OPTIN_INSTALL_TELEMETRY_KEY) === "1";
  } catch {
    return false;
  }
}

/** D04: Persist `"0" | "1"` in Personal workspace; disabling or org workspace immediately clears pending queue. */
export function writeOptInInstallTelemetryPreference(
  enabled: boolean,
  storage?: TelemetryStorageLike | null,
  isOrgWorkspace = false
): boolean {
  const store =
    storage ?? (typeof window !== "undefined" ? window.localStorage : null);
  const effective = isOrgWorkspace ? false : Boolean(enabled);
  if (store) {
    try {
      if (!isOrgWorkspace) {
        store.setItem(OPTIN_INSTALL_TELEMETRY_KEY, effective ? "1" : "0");
      }
      if (!effective) {
        store.removeItem(OPTIN_TELEMETRY_QUEUE_KEY);
      }
    } catch {
      // Ignore restricted storage environments.
    }
  }
  return effective;
}

const RFC1123_DOMAIN_RE =
  /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/;

function isValidRfc1123Domain(raw: string): boolean {
  const clean = raw.trim().toLowerCase();
  return clean.length > 0 && clean.length <= 253 && RFC1123_DOMAIN_RE.test(clean);
}

const BACKUP_PROVIDER_DEFAULTS: Record<
  BackupProviderKind,
  { addressing: string; region: string; endpointHint: string }
> = {
  oss: { addressing: "virtual_hosted", region: "cn-hangzhou", endpointHint: "https://oss-cn-hangzhou.aliyuncs.com" },
  cos: { addressing: "virtual_hosted", region: "ap-guangzhou", endpointHint: "https://cos.ap-guangzhou.myqcloud.com" },
  obs: { addressing: "virtual_hosted", region: "cn-north-4", endpointHint: "https://obs.cn-north-4.myhuaweicloud.com" },
  r2: { addressing: "path_style", region: "auto", endpointHint: "https://<account_id>.r2.cloudflarestorage.com" },
  s3: { addressing: "virtual_hosted", region: "us-east-1", endpointHint: "https://s3.us-east-1.amazonaws.com" },
  minio: { addressing: "path_style", region: "us-east-1", endpointHint: "http://127.0.0.1:9000" },
  webdav: { addressing: "webdav", region: "webdav", endpointHint: "https://dav.example.com/remote.php/dav/files/user" },
};

const GIT_DEFAULT_BASE_URLS: Record<string, string> = {
  github: "https://api.github.com",
  gitlab: "https://gitlab.com/api/v4",
  gitee: "https://gitee.com/api/v5",
  gitea: "https://gitea.com/api/v1",
  org_gitea: "http://127.0.0.1:3000/api/v1",
};

interface MockSuiteStatusDto {
  running: boolean;
  port: number;
  base_url: string;
  r2_endpoint: string;
  r2_bucket: string;
  oss_endpoint: string;
  oss_bucket: string;
  cf_tunnel_api: string;
  git_api_base: string;
  stored_objects_count: number;
  registered_tunnels_count: number;
}

interface IntegrationProbeItemDto {
  target: string;
  ok: boolean;
  endpoint: string;
  protocol: string;
  latency_ms: number;
  detail: string;
}

interface Props {
  projectDir?: string;
  refreshToken: number;
  profileInfo: ProfileRuntimeInfo | null;
  hwReport?: HardwareReport_Serialize | null;
  runningServices?: readonly RunningServiceSummaryDto[];
  setupCheck?: SetupCheckReportDto | null;
  setupCheckLoading?: boolean;
  mirrorProbing?: boolean;
  machineTab?: MachineSubTab;
  onMachineTabChange?: (tab: MachineSubTab) => void;
  onRefreshSetupCheck?: () => void;
  onProbeMirrors?: () => void;
  onNavigateSetupAction?: (action: string) => void;
  activeSettingsTab?: SettingsTab;
  onSettingsTabChange?: (tab: SettingsTab) => void;
  stoppingServices?: boolean;
  servicesNotice?: string | null;
  servicesError?: string | null;
  onStopAllServices?: () => void;
  onProfileChanged?: () => void;
  ownerStatus: OwnerStatusDto | null;
  ownerActionBusy: boolean;
  diagBusy: boolean;
  diagReport: DiagnosticBundleReportDto | null;
  onRestartOwner: (safeMode: boolean) => void;
  onExportDiagnostics: () => void;
  onSelectProjectDir: (dir: string) => void;
  onProjectsChanged: () => void;
  renderDiagSummary?: (report: DiagnosticBundleReportDto) => ReactNode;
  vaultStatus?: VaultStatusDto | null;
  onVaultStatusChanged?: (next: VaultStatusDto) => void;
  activeWorkspace?: FadeWorkspaceDto | null;
}

export default function SettingsView({
  projectDir = "",
  refreshToken,
  profileInfo,
  hwReport = null,
  runningServices = [],
  setupCheck = null,
  setupCheckLoading = false,
  mirrorProbing = false,
  machineTab = "hardware",
  onMachineTabChange,
  onRefreshSetupCheck,
  onProbeMirrors,
  onNavigateSetupAction,
  activeSettingsTab,
  onSettingsTabChange,
  stoppingServices = false,
  servicesNotice = null,
  servicesError = null,
  onStopAllServices = () => {},
  onProfileChanged = () => {},
  ownerStatus,
  ownerActionBusy,
  diagBusy,
  diagReport,
  onRestartOwner,
  onExportDiagnostics,
  onSelectProjectDir,
  onProjectsChanged,
  renderDiagSummary,
  vaultStatus: externalVaultStatus,
  onVaultStatusChanged,
  activeWorkspace: externalWorkspace,
}: Props) {
  const { locale, setLocale, t } = useI18n();
  const [internalTab, setInternalTab] = useState<SettingsTab>("preferences");
  const [internalMachineTab, setInternalMachineTab] = useState<MachineSubTab>("hardware");
  const tab = activeSettingsTab ?? internalTab;
  const setTab = (next: SettingsTab) => {
    setInternalTab(next);
    onSettingsTabChange?.(next);
  };
  const activeTier: SettingsTier =
    tab === "preferences" || tab === "system"
      ? "preferences"
      : tab === "localBackup" || tab === "localEnv" || tab === "storageBackup"
        ? "localBackup"
        : "advancedDiag";
  const [localBackupSub, setLocalBackupSub] = useState<"vaultBackup" | "localEnv">("vaultBackup");
  const [advancedSub, setAdvancedSub] = useState<"diag" | "tunnel" | "gitAuth" | "advancedCli">(
    "diag"
  );
  const effectiveLocalBackupSub: "vaultBackup" | "localEnv" =
    tab === "localEnv" ? "localEnv" : tab === "storageBackup" ? "vaultBackup" : localBackupSub;
  const effectiveAdvancedSub: "diag" | "tunnel" | "gitAuth" | "advancedCli" =
    tab === "tunnel"
      ? "tunnel"
      : tab === "gitAuth"
        ? "gitAuth"
        : tab === "advancedCli"
          ? "advancedCli"
          : advancedSub;
  const currentMachineTab = onMachineTabChange ? machineTab : internalMachineTab;
  const handleMachineTab = (next: MachineSubTab) => {
    setInternalMachineTab(next);
    onMachineTabChange?.(next);
  };
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Simulation Mode & Standalone Mock Container state (Phase 2B-M4)
  const [simEnabled, setSimEnabled] = useState(false);
  const [simMockUrl, setSimMockUrl] = useState("http://127.0.0.1:18977");
  const [mockStatus, setMockStatus] = useState<MockSuiteStatusDto | null>(null);
  const [probes, setProbes] = useState<IntegrationProbeItemDto[]>([]);

  // OSS & R2 state
  const [ossProvider, setOssProvider] = useState("aliyun_oss");
  const [ossEndpoint, setOssEndpoint] = useState("https://oss-cn-hangzhou.aliyuncs.com");
  const [ossBucket, setOssBucket] = useState("");
  const [ossAk, setOssAk] = useState("");
  const [ossSk, setOssSk] = useState("");
  const [r2AccountId, setR2AccountId] = useState("");
  const [r2Endpoint, setR2Endpoint] = useState("");
  const [r2Bucket, setR2Bucket] = useState("");
  const [r2Ak, setR2Ak] = useState("");
  const [r2Sk, setR2Sk] = useState("");
  const [backups, setBackups] = useState<BackupRecordDto[]>([]);

  // Cloudflare Tunnel state
  const [cfZone, setCfZone] = useState("dev-tunnel.example.com");
  const [cfTunnelName, setCfTunnelName] = useState("wpmmcc-edge");
  const [cfToken, setCfToken] = useState("");
  const [routeProjId, setRouteProjId] = useState("proj_default");
  const [routeStage, setRouteStage] = useState("dev");
  const [routeSubdomain, setRouteSubdomain] = useState("app-dev");
  const [routeLocalUrl, setRouteLocalUrl] = useState("http://127.0.0.1:3000");
  const [routes, setRoutes] = useState<TunnelRouteDto[]>([]);

  // Git Hosting Auth state
  const [gitPlatform, setGitPlatform] = useState("github");
  const [gitBaseUrl, setGitBaseUrl] = useState("https://api.github.com");
  const [gitUsername, setGitUsername] = useState("");
  const [gitToken, setGitToken] = useState("");

  // Phase 2A: Deploy Failure Auto-Handoff & Personal Vault state
  const [autoHandoffDeployFailure, setAutoHandoffDeployFailure] = useState(false);
  const [defaultHandoffAgentId, setDefaultHandoffAgentId] = useState("claude");
  const [agentAdapters, setAgentAdapters] = useState<AgentAdapterDto[]>([]);
  const [internalVaultStatus, setInternalVaultStatus] = useState<VaultStatusDto | null>(null);
  const [vaultModalOpen, setVaultModalOpen] = useState(false);
  const [vaultModalMode, setVaultModalMode] = useState<VaultModalMode>("unlock");
  const [vaultErrorCode, setVaultErrorCode] = useState<string | null>(null);
  const [pendingVaultOp, setPendingVaultOp] = useState<{
    label: string;
    action: () => void | Promise<void>;
  } | null>(null);

  // Phase 2D: Workspace & Remote Hosts context
  const [detectedWorkspace, setDetectedWorkspace] = useState<FadeWorkspaceDto | null>(null);
  const [remoteHosts, setRemoteHosts] = useState<RemoteHostBriefDto[]>([]);
  const effectiveWorkspace = externalWorkspace ?? detectedWorkspace;
  const activeWorkspaceId = effectiveWorkspace?.workspace_id ?? PERSONAL_WORKSPACE_ID;
  const isOrgWorkspace = effectiveWorkspace?.workspace_type === "organization";

  // D04: Personal opt-in install/first-launch telemetry (strictly default OFF; permanently disabled in Org workspaces)
  const [optInInstallTelemetry, setOptInInstallTelemetry] = useState<boolean>(() =>
    readOptInInstallTelemetryPreference(undefined, isOrgWorkspace)
  );

  useEffect(() => {
    if (isOrgWorkspace) {
      setOptInInstallTelemetry(false);
      setPlanStorageMode((prev) => (prev === "personal" ? prev : "org_escrow"));
      setGitOpPlatform((prev) => (prev === "github" ? "org_gitea" : prev));
    } else {
      setOptInInstallTelemetry(readOptInInstallTelemetryPreference(undefined, false));
      setPlanStorageMode("personal");
      setOrgMemberBackupEnabled(null);
    }
  }, [isOrgWorkspace]);

  const handleToggleOptInTelemetry = (nextEnabled: boolean) => {
    const effective = writeOptInInstallTelemetryPreference(
      nextEnabled,
      undefined,
      isOrgWorkspace
    );
    setOptInInstallTelemetry(effective);
    setNotice(
      effective
        ? t("settingsOptInTelemetryEnabledNotice")
        : t("settingsOptInTelemetryDisabledNotice")
    );
  };

  // Phase 2D: Tunnel & Loopback Caddy state
  const [tunnelMode2d, setTunnelMode2d] = useState<"cf_tunnel" | "ssh_reverse_caddy">("cf_tunnel");
  const [tunnelHost2d, setTunnelHost2d] = useState("local");
  const [tunnelDomain2d, setTunnelDomain2d] = useState("app.example.com");
  const [tunnelLocalUrl2d, setTunnelLocalUrl2d] = useState("http://127.0.0.1:8080");
  const [tunnelRemotePort2d, setTunnelRemotePort2d] = useState("18080");
  const [tunnelHttps2d, setTunnelHttps2d] = useState(true);
  const [reverseRoutes, setReverseRoutes] = useState<TunnelRoute2dDto[]>([]);
  const [caddyConfirmOpen, setCaddyConfirmOpen] = useState(false);

  // Phase 2D: Encrypted Backup Plans (OSS/COS/OBS/R2/S3/MinIO/WebDAV + WPMBAK1)
  const [backupPlans, setBackupPlans] = useState<BackupPlanRecordDto[]>([]);
  const [planStorageMode, setPlanStorageMode] = useState<"org_escrow" | "personal">(() =>
    isOrgWorkspace ? "org_escrow" : "personal"
  );
  const [orgMemberBackupEnabled, setOrgMemberBackupEnabled] = useState<boolean | null>(null);
  const [restorePassphrase, setRestorePassphrase] = useState("");
  const [restoreTargetDir, setRestoreTargetDir] = useState("");
  const [planName, setPlanName] = useState("nightly-encrypted-backup");
  const [planScope, setPlanScope] = useState<"project" | "application" | "workspace">("project");
  const [planProvider, setPlanProvider] = useState<BackupProviderKind>("s3");
  const [planAddressing, setPlanAddressing] = useState("virtual_hosted");
  const [planEndpoint, setPlanEndpoint] = useState("https://s3.us-east-1.amazonaws.com");
  const [planBucket, setPlanBucket] = useState("");
  const [planRegion, setPlanRegion] = useState("us-east-1");
  const [planAk, setPlanAk] = useState("");
  const [planSk, setPlanSk] = useState("");
  const [planCron, setPlanCron] = useState("0 2 * * *");
  const [planRetention, setPlanRetention] = useState(7);
  const [planEncrypt, setPlanEncrypt] = useState(true);
  const [planPassphrase, setPlanPassphrase] = useState("");

  // Phase 2D: Git Operations & Org Self-Hosted MIT Gitea Deployment
  const [gitOpPlatform, setGitOpPlatform] = useState("github");
  const [gitRepoId, setGitRepoId] = useState("");
  const [gitRepoUrl, setGitRepoUrl] = useState("");
  const [gitLocalDir, setGitLocalDir] = useState(projectDir);
  const [gitBranch, setGitBranch] = useState("feature/work");
  const [gitTargetBranch, setGitTargetBranch] = useState("main");
  const [gitPrId, setGitPrId] = useState("");
  const [gitPrTitle, setGitPrTitle] = useState("");
  const [gitPrDesc, setGitPrDesc] = useState("");
  const [gitUpstreamPrNum, setGitUpstreamPrNum] = useState("");
  const [gitExecuteMerge, setGitExecuteMerge] = useState(true);
  const [gitSourceHeadSha, setGitSourceHeadSha] = useState("");
  const [gitDiffSha256, setGitDiffSha256] = useState("");
  const [orgGitRepos, setOrgGitRepos] = useState<
    Array<{
      repo_id: string;
      name?: string;
      clone_url?: string;
      default_branch?: string;
    }>
  >([]);
  const [gitRepoManualMode, setGitRepoManualMode] = useState(false);
  const [gitMergeRequests, setGitMergeRequests] = useState<
    Array<{
      mr_id?: string;
      pr_id?: string;
      repo_id?: string;
      title?: string;
      source_branch?: string;
      target_branch?: string;
      status?: string;
      upstream_pr_number?: number | null;
      source_head_sha?: string | null;
      diff_sha256?: string | null;
    }>
  >([]);
  const [gitOpOutput, setGitOpOutput] = useState<string | null>(null);
  const [gitMergeConfirmOpen, setGitMergeConfirmOpen] = useState(false);

  const [giteaTargetHost, setGiteaTargetHost] = useState("local");
  const [giteaContainerName, setGiteaContainerName] = useState("wpmmcc-org-gitea");
  const [giteaHttpPort, setGiteaHttpPort] = useState(3000);
  const [giteaSshPort, setGiteaSshPort] = useState(2222);
  const [giteaRootUrl, setGiteaRootUrl] = useState("http://127.0.0.1:3000");
  const [giteaAdminUser, setGiteaAdminUser] = useState("gitadmin");
  const [giteaDeployConfirmOpen, setGiteaDeployConfirmOpen] = useState(false);

  const effectiveVaultStatus = externalVaultStatus ?? internalVaultStatus;
  const onVaultStatusChangedRef = useRef(onVaultStatusChanged);
  onVaultStatusChangedRef.current = onVaultStatusChanged;

  const maybeOpenVaultModal = (
    code?: string | null,
    resumeContext?: { label: string; action: () => void | Promise<void> }
  ) => {
    if (code === "VAULT_LOCKED" || code === "KEYRING_UNAVAILABLE") {
      setVaultErrorCode(code);
      setVaultModalMode(code === "KEYRING_UNAVAILABLE" ? "set_password" : "unlock");
      if (resumeContext) {
        setPendingVaultOp(resumeContext);
      }
      setVaultModalOpen(true);
      if (typeof window !== "undefined") {
        window.dispatchEvent(
          new CustomEvent("wpmmcc:vault-action-required", {
            detail: {
              code,
              resumeLabel: resumeContext?.label,
              resumeAction: resumeContext?.action,
            },
          })
        );
      }
      return true;
    }
    return false;
  };

  const loadIntegrations = useCallback(async () => {
    const wsReport = externalWorkspace ? null : await fetchFadeWorkspaces().catch(() => null);
    const resolvedWs =
      externalWorkspace ??
      wsReport?.workspaces.find((w) => w.workspace_id === wsReport.active_workspace_id) ??
      null;
    if (wsReport && resolvedWs) {
      setDetectedWorkspace(resolvedWs);
    }
    const wsId = resolvedWs?.workspace_id ?? PERSONAL_WORKSPACE_ID;

    const [iRes, bRes, rRes, mRes, sRes, vRes, aRes, bpRes, srvRes, tgtRes] = await Promise.all([
      dispatch(null, { command: "integrations_get" }),
      dispatch(null, { command: "backup_list" }),
      dispatch(null, { command: "tunnel_route_list" }),
      dispatch(null, {
        command: "mock_services_control",
        params: { action: "status", port: null, auto_bind_integrations: false },
      }).catch(() => null),
      dispatch(null, { command: "simulation_mode_get" }).catch(() => null),
      dispatch(null, { command: "vault_status" }).catch(() => null),
      dispatch(null, { command: "agent_scan" }).catch(() => null),
      dispatch(null, { command: "backup_plan_list", params: { workspace_id: wsId } }).catch(() => null),
      dispatch(null, { command: "server_list" }).catch(() => null),
      dispatch(null, { command: "remote_target_list" }).catch(() => null),
    ]);
    if (iRes.ok && iRes.data) {
      const d = iRes.data as {
        oss?: { provider: string; endpoint: string; bucket: string; access_key_id: string };
        r2?: { account_id: string; endpoint: string; bucket: string; access_key_id: string };
        cf_tunnel?: { zone_domain: string; tunnel_name: string };
        git_platforms?: Array<{ platform: string; base_url: string; username: string }>;
        auto_handoff_deploy_failure?: boolean;
        default_handoff_agent_id?: string | null;
      };
      if (d.oss) {
        setOssProvider(d.oss.provider || "aliyun_oss");
        if (d.oss.endpoint) setOssEndpoint(d.oss.endpoint);
        setOssBucket(d.oss.bucket || "");
        setOssAk(d.oss.access_key_id || "");
      }
      if (d.r2) {
        setR2AccountId(d.r2.account_id || "");
        setR2Endpoint(d.r2.endpoint || "");
        setR2Bucket(d.r2.bucket || "");
        setR2Ak(d.r2.access_key_id || "");
      }
      if (d.cf_tunnel) {
        if (d.cf_tunnel.zone_domain) setCfZone(d.cf_tunnel.zone_domain);
        if (d.cf_tunnel.tunnel_name) setCfTunnelName(d.cf_tunnel.tunnel_name);
      }
      if (d.git_platforms && d.git_platforms.length > 0) {
        const gh = d.git_platforms.find((g) => g.platform === gitPlatform) ?? d.git_platforms[0];
        if (gh.base_url) setGitBaseUrl(gh.base_url);
        if (gh.username) setGitUsername(gh.username);
      }
      setAutoHandoffDeployFailure(Boolean(d.auto_handoff_deploy_failure));
      if (typeof d.default_handoff_agent_id === "string" && d.default_handoff_agent_id.trim()) {
        setDefaultHandoffAgentId(d.default_handoff_agent_id.trim());
      }
    }
    if (bRes.ok && bRes.data) {
      setBackups(((bRes.data as { backups?: BackupRecordDto[] }).backups) ?? []);
    }
    if (rRes.ok && rRes.data && typeof rRes.data === "object") {
      const rData = rRes.data as {
        routes?: TunnelRouteDto[];
        routes_2d?: TunnelRoute2dDto[];
      };
      setRoutes(rData.routes ?? []);
      if (Array.isArray(rData.routes_2d)) {
        setReverseRoutes(rData.routes_2d);
      }
    }
    if (mRes?.ok && mRes.data) {
      setMockStatus(mRes.data as MockSuiteStatusDto);
    }
    if (sRes?.ok && sRes.data && typeof sRes.data === "object") {
      const sim = sRes.data as SimulationModeState;
      setSimEnabled(Boolean(sim.enabled));
      if (sim.mock_service_url && sim.mock_service_url.trim()) {
        setSimMockUrl(sim.mock_service_url.trim());
      }
    }
    if (vRes?.ok && vRes.data && typeof vRes.data === "object") {
      const vst = vRes.data as VaultStatusDto;
      setInternalVaultStatus(vst);
      onVaultStatusChangedRef.current?.(vst);
    }
    if (aRes?.ok && aRes.data) {
      const rawAdapters = Array.isArray(aRes.data)
        ? (aRes.data as AgentAdapterDto[])
        : ((aRes.data as { adapters?: AgentAdapterDto[] })?.adapters ?? []);
      setAgentAdapters(rawAdapters.filter((a) => a.id !== "wpmmcc-mock-agent"));
    }
    if (bpRes?.ok && bpRes.data && typeof bpRes.data === "object") {
      setBackupPlans(((bpRes.data as { plans?: BackupPlanRecordDto[] }).plans) ?? []);
    }
    if (resolvedWs?.workspace_type === "organization" && resolvedWs.org_server_url) {
      const orgProbeRes = await probeFadeOrgInfo(resolvedWs.org_server_url).catch(() => null);
      if (orgProbeRes?.ok && orgProbeRes.data && typeof orgProbeRes.data === "object") {
        const info = orgProbeRes.data as FadeOrgInfoProbeDto;
        if (typeof info.member_backup_enabled === "boolean") {
          setOrgMemberBackupEnabled(info.member_backup_enabled);
        }
      }
      const repoRes = await dispatch(null, {
        command: "git_repo_operate",
        params: {
          req: {
            workspace_id: wsId,
            action: "repo_list",
            platform: "org_gitea",
          },
        },
      }).catch(() => null);
      if (repoRes?.ok && repoRes.data && typeof repoRes.data === "object") {
        const repos = (
          repoRes.data as {
            repos?: Array<{
              repo_id: string;
              name?: string;
              clone_url?: string;
              default_branch?: string;
            }>;
          }
        ).repos;
        if (Array.isArray(repos)) {
          setOrgGitRepos(repos);
          if (repos[0]) {
            setGitRepoId((prev) => prev || repos[0].repo_id);
            setGitRepoUrl((prev) => prev || repos[0].clone_url || "");
          }
        }
      }
    }
    const hosts: RemoteHostBriefDto[] = [];
    if (srvRes?.ok && srvRes.data && typeof srvRes.data === "object") {
      const list = (srvRes.data as { servers?: RemoteHostBriefDto[] }).servers ?? [];
      for (const s of list) {
        if (s?.server_id && !hosts.some((h) => h.server_id === s.server_id)) {
          hosts.push(s);
        }
      }
    }
    if (tgtRes?.ok && tgtRes.data && typeof tgtRes.data === "object") {
      const list =
        (tgtRes.data as { targets?: Array<{ target_id: string; display_name: string; host: string }> })
          .targets ?? [];
      for (const tgt of list) {
        if (tgt?.target_id && !hosts.some((h) => h.server_id === tgt.target_id)) {
          hosts.push({
            server_id: tgt.target_id,
            name: tgt.display_name || tgt.target_id,
            host: tgt.host,
          });
        }
      }
    }
    setRemoteHosts(hosts);
  }, [gitPlatform, externalWorkspace]);

  useEffect(() => {
    void loadIntegrations();
  }, [loadIntegrations, refreshToken]);

  useEffect(() => {
    if (typeof window === "undefined") return;
    const onSimChanged = (ev: Event) => {
      const detail = (ev as CustomEvent<SimulationModeState | undefined>).detail;
      if (detail && typeof detail.enabled === "boolean") {
        setSimEnabled(detail.enabled);
        if (detail.mock_service_url) {
          setSimMockUrl(detail.mock_service_url);
        }
      }
    };
    window.addEventListener("wpmmcc:simulation-mode-changed", onSimChanged);
    return () => window.removeEventListener("wpmmcc:simulation-mode-changed", onSimChanged);
  }, []);

  const handleSaveSimulationMode = async (overrideEnabled?: boolean) => {
    const nextEnabled = overrideEnabled ?? simEnabled;
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "simulation_mode_set",
        params: {
          enabled: nextEnabled,
          mock_service_url: simMockUrl.trim() || null,
        },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        const nextState = res.data as SimulationModeState;
        setSimEnabled(Boolean(nextState.enabled));
        if (nextState.mock_service_url) {
          setSimMockUrl(nextState.mock_service_url);
        }
        if (typeof window !== "undefined") {
          window.dispatchEvent(
            new CustomEvent("wpmmcc:simulation-mode-changed", { detail: nextState })
          );
        }
        setNotice(t("simModeSavedOk"));
        await loadIntegrations();
      } else {
        setNotice(
          t("simModeSaveFailed", { message: res.error?.message ?? t("v2OpFailed") })
        );
      }
    } finally {
      setBusy(false);
    }
  };

  const handleControlMockSuite = async (action: "start" | "stop") => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "mock_services_control",
        params: {
          action,
          port: null,
          auto_bind_integrations: action === "start",
        },
      });
      if (res.ok && res.data) {
        const st = res.data as MockSuiteStatusDto;
        setMockStatus(st);
        setNotice(
          action === "start"
            ? t("v2MockStartedMsg", { port: st.port })
            : t("v2MockStoppedMsg")
        );
        await loadIntegrations();
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyIntegrations = async (target: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "integration_verify",
        params: { target },
      });
      if (res.ok && res.data) {
        const d = res.data as {
          all_ok?: boolean;
          results?: IntegrationProbeItemDto[];
        };
        const items = d.results ?? [];
        setProbes(items);
        setNotice(
          d.all_ok
            ? t("v2MockVerifyPassedMsg", { count: items.length })
            : t("v2MockVerifyFailedMsg")
        );
        await loadIntegrations();
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSaveStorageAuth = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "integrations_save",
        params: {
          input: {
            oss_provider: ossProvider,
            oss_endpoint: ossEndpoint,
            oss_bucket: ossBucket,
            oss_access_key_id: ossAk,
            oss_secret_key: ossSk || null,
            r2_account_id: r2AccountId,
            r2_endpoint: r2Endpoint,
            r2_bucket: r2Bucket,
            r2_access_key_id: r2Ak,
            r2_secret_key: r2Sk || null,
          },
        },
      });
      if (!res.ok) {
        maybeOpenVaultModal(res.error?.code, {
          label: t("v2OssR2PanelTitle"),
          action: () => void handleSaveStorageAuth(),
        });
      }
      setNotice(res.ok ? t("v2SettingsSavedMsg") : (res.error?.message ?? t("v2OpFailed")));
      setOssSk("");
      setR2Sk("");
      await loadIntegrations();
    } finally {
      setBusy(false);
    }
  };

  const handleTriggerBackup = async (scope: "project" | "application", target: "r2" | "oss") => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(projectDir || null, {
        command: "backup_create",
        params: {
          scope,
          target_project_dir: scope === "project" ? projectDir || null : null,
          storage_target: target,
          note: null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setNotice(t("v2BackupCompletedMsg"));
        await loadIntegrations();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRestoreBackup = async (backup: BackupRecordDto) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(projectDir || null, {
        command: "backup_restore",
        params: {
          backup_id: backup.backup_id,
          target_dir:
            restoreTargetDir.trim() ||
            (backup.scope === "project" ? projectDir || null : null),
          prefer_remote_download: true,
          passphrase: restorePassphrase.trim() || null,
        },
      });
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else if (res.data) {
        const rep = (
          res.data as {
            report?: { backup_id: string; restored_files_count: number };
          }
        ).report;
        setNotice(
          t("v2BackupRestoredMsg", {
            id: rep?.backup_id ?? backup.backup_id,
            files: rep?.restored_files_count ?? 0,
          })
        );
        onProjectsChanged();
        await loadIntegrations();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSaveTunnelAndBind = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const saveCfRes = await dispatch(null, {
        command: "integrations_save",
        params: {
          input: {
            cf_tunnel_enabled: true,
            cf_tunnel_zone_domain: cfZone,
            cf_tunnel_name: cfTunnelName,
            cf_tunnel_token: cfToken || null,
          },
        },
      });
      if (!saveCfRes.ok) {
        maybeOpenVaultModal(saveCfRes.error?.code);
        setNotice(saveCfRes.error?.message ?? t("v2OpFailed"));
        return;
      }
      const res = await dispatch(null, {
        command: "tunnel_route_bind",
        params: {
          route_id: null,
          project_id: routeProjId,
          env_stage: routeStage,
          container_id: null,
          subdomain_or_hostname: routeSubdomain,
          local_target_url: routeLocalUrl,
          enabled: true,
        },
      });
      setCfToken("");
      setNotice(res.ok ? t("v2TunnelBoundMsg") : (res.error?.message ?? t("v2OpFailed")));
      await loadIntegrations();
    } finally {
      setBusy(false);
    }
  };

  const handleSaveGitAuth = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "integrations_save",
        params: {
          input: {
            git_platform: gitPlatform,
            git_base_url: gitBaseUrl,
            git_username: gitUsername,
            git_token: gitToken || null,
          },
        },
      });
      if (!res.ok) {
        maybeOpenVaultModal(res.error?.code, {
          label: t("v2GitAuthPanelTitle"),
          action: () => void handleSaveGitAuth(),
        });
      }
      setGitToken("");
      setNotice(res.ok ? t("v2SettingsSavedMsg") : (res.error?.message ?? t("v2OpFailed")));
      await loadIntegrations();
    } finally {
      setBusy(false);
    }
  };

  const handleSaveBackupPlan = async () => {
    if (!planName.trim()) return;
    const useOrgEscrow = isOrgWorkspace && planStorageMode === "org_escrow";
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(projectDir || null, {
        command: "backup_plan_upsert",
        params: {
          req: {
            plan_id: null,
            workspace_id: activeWorkspaceId,
            name: planName.trim(),
            scope: planScope,
            target_id: null,
            project_dir: planScope === "project" ? projectDir.trim() || null : null,
            target_provider: planProvider,
            addressing_style: planAddressing.trim() || null,
            endpoint: useOrgEscrow ? null : planEndpoint.trim() || null,
            bucket_or_root: useOrgEscrow ? null : planBucket.trim() || null,
            region: useOrgEscrow ? null : planRegion.trim() || null,
            prefix: "wpmmcc-backups",
            access_key_or_user: useOrgEscrow ? null : planAk.trim() || null,
            secret_key_or_password: useOrgEscrow ? null : planSk || null,
            encryption_passphrase: planPassphrase || null,
            schedule_cron: planCron.trim() || null,
            retention_count: Number.isFinite(planRetention) && planRetention > 0 ? planRetention : 7,
            encrypt: planEncrypt,
            enabled: true,
            storage_mode: isOrgWorkspace ? planStorageMode : "personal",
          },
        },
      });
      if (!res.ok) {
        maybeOpenVaultModal(res.error?.code);
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setPlanSk("");
        setPlanPassphrase("");
        setNotice(t("backupPlanSavedOk", { name: planName.trim() }));
        await loadIntegrations();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleRunBackupPlan = async (plan: BackupPlanRecordDto) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(plan.project_dir || projectDir || null, {
        command: "backup_plan_run",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            plan_id: plan.plan_id,
            note: null,
            encryption_passphrase: planPassphrase || null,
          },
        },
      });
      if (!res.ok) {
        maybeOpenVaultModal(res.error?.code);
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        const d = (res.data ?? {}) as { backup?: { backup_id?: string } };
        setPlanPassphrase("");
        setNotice(t("backupPlanRunOk", { id: d.backup?.backup_id ?? plan.plan_id }));
        await loadIntegrations();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleReverseBind2d = async () => {
    const cleanDomain = tunnelDomain2d.trim().toLowerCase();
    if (!isValidRfc1123Domain(cleanDomain)) {
      setNotice(t("tunnelInvalidDomainErr"));
      return;
    }
    setBusy(true);
    setNotice(null);
    try {
      const parsedPort = Number.parseInt(tunnelRemotePort2d.trim(), 10);
      const res = await dispatch(null, {
        command: "tunnel_reverse_bind",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            target_host_id: tunnelHost2d.trim() || "local",
            tunnel_domain: cleanDomain,
            local_target_url: tunnelLocalUrl2d.trim(),
            remote_bind_port:
              tunnelMode2d === "ssh_reverse_caddy" && Number.isFinite(parsedPort) && parsedPort > 0
                ? parsedPort
                : null,
            container_id: null,
            project_id: routeProjId.trim() || null,
            tunnel_mode: tunnelMode2d,
            enable_https: tunnelHttps2d,
            enabled: true,
          },
        },
      });
      if (!res.ok) {
        maybeOpenVaultModal(res.error?.code);
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        const d = (res.data ?? {}) as { route?: TunnelRoute2dDto };
        if (d.route) {
          setReverseRoutes((prev) => [
            d.route!,
            ...prev.filter((item) => item.route_id !== d.route!.route_id),
          ]);
        }
        setNotice(t("tunnelBindOk", { domain: cleanDomain }));
        await loadIntegrations();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleUnbindTunnelRoute = async (routeId: string) => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "tunnel_reverse_unbind",
        params: {
          workspace_id: activeWorkspaceId,
          route_id: routeId,
        },
      });
      if (!res.ok) {
        maybeOpenVaultModal(res.error?.code);
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setReverseRoutes((prev) => prev.filter((item) => item.route_id !== routeId));
        setRoutes((prev) => prev.filter((item) => item.route_id !== routeId));
        setNotice(t("extTunnelUnboundOkMsg", { id: routeId }));
        await loadIntegrations();
      }
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmDeployCaddy = async () => {
    const cleanDomain = tunnelDomain2d.trim().toLowerCase();
    if (!isValidRfc1123Domain(cleanDomain)) {
      setCaddyConfirmOpen(false);
      setNotice(t("tunnelInvalidDomainErr"));
      return;
    }
    const host = tunnelHost2d.trim() || "local";
    const parsedPort = Number.parseInt(tunnelRemotePort2d.trim(), 10);
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "tunnel_caddy_deploy",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            target_host_id: host,
            admin_listen_addr: "127.0.0.1:2019",
            image: "caddy:2-alpine",
            domains: [cleanDomain],
            upstream_port: Number.isFinite(parsedPort) && parsedPort > 0 ? parsedPort : 8080,
            enable_https: tunnelHttps2d,
          },
        },
      });
      setCaddyConfirmOpen(false);
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setNotice(t("tunnelCaddyDeployOk", { host }));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleGitOperate = async (
    action:
      | "repo_list"
      | "clone"
      | "fetch"
      | "push"
      | "branch_list"
      | "pr_create"
      | "pr_list"
      | "pr_merge"
  ) => {
    setBusy(true);
    setNotice(null);
    try {
      const parsedPrNum = Number.parseInt(gitUpstreamPrNum.trim(), 10);
      const upstreamNum =
        Number.isInteger(parsedPrNum) && parsedPrNum > 0 ? parsedPrNum : null;
      const res = await dispatch(gitLocalDir.trim() || projectDir || null, {
        command: "git_repo_operate",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            action,
            repo_id: gitRepoId.trim() || null,
            repo_url: gitRepoUrl.trim() || null,
            local_dir: gitLocalDir.trim() || null,
            platform: gitOpPlatform,
            branch: gitBranch.trim() || null,
            target_branch: gitTargetBranch.trim() || null,
            pr_id: gitPrId.trim() || null,
            pr_title: gitPrTitle.trim() || null,
            pr_description: gitPrDesc.trim() || null,
            worktree_card_id: null,
            upstream_pr_number: upstreamNum,
            execute_merge: action === "pr_merge" ? gitExecuteMerge : null,
            source_head_sha: gitSourceHeadSha.trim() || null,
            expected_source_commit_sha:
              action === "pr_merge" && gitSourceHeadSha.trim()
                ? gitSourceHeadSha.trim()
                : null,
            expected_diff_sha256:
              action === "pr_merge" && gitDiffSha256.trim()
                ? gitDiffSha256.trim()
                : null,
          },
        },
      });
      if (!res.ok) {
        maybeOpenVaultModal(res.error?.code);
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        const d = (res.data ?? {}) as {
          repos?: Array<{
            repo_id: string;
            name?: string;
            clone_url?: string;
            default_branch?: string;
          }>;
          merge_requests?: Array<{
            mr_id?: string;
            pr_id?: string;
            repo_id?: string;
            title?: string;
            source_branch?: string;
            target_branch?: string;
            status?: string;
            upstream_pr_number?: number | null;
            source_head_sha?: string | null;
            diff_sha256?: string | null;
          }>;
          pull_requests?: Array<{
            mr_id?: string;
            pr_id?: string;
            repo_id?: string;
            title?: string;
            source_branch?: string;
            target_branch?: string;
            status?: string;
            upstream_pr_number?: number | null;
            source_head_sha?: string | null;
            diff_sha256?: string | null;
          }>;
        };
        if (action === "repo_list" && Array.isArray(d.repos)) {
          setOrgGitRepos(d.repos);
          if (d.repos[0] && !gitRepoId.trim()) {
            setGitRepoId(d.repos[0].repo_id);
            setGitRepoUrl(d.repos[0].clone_url ?? "");
          }
        }
        if (action === "pr_list") {
          const list = Array.isArray(d.merge_requests)
            ? d.merge_requests
            : Array.isArray(d.pull_requests)
              ? d.pull_requests
              : [];
          setGitMergeRequests(list);
        }
        setNotice(t("gitOpOk", { action }));
        setGitOpOutput(JSON.stringify(res.data ?? { ok: true }, null, 2));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmDeployOrgGitea = async () => {
    const host = giteaTargetHost.trim() || "local";
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "git_org_gitea_deploy",
        params: {
          req: {
            workspace_id: activeWorkspaceId,
            target_host_id: host,
            container_name: giteaContainerName.trim() || "wpmmcc-org-gitea",
            image: "gitea/gitea:1.22.6",
            http_port: giteaHttpPort > 0 ? giteaHttpPort : 3000,
            ssh_port: giteaSshPort > 0 ? giteaSshPort : 2222,
            root_url: giteaRootUrl.trim() || null,
            admin_username: giteaAdminUser.trim() || null,
          },
        },
      });
      setGiteaDeployConfirmOpen(false);
      if (!res.ok) {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      } else {
        setNotice(t("gitOrgGiteaDeployedOk", { host }));
        setGitOpOutput(JSON.stringify(res.data ?? { deployed: true }, null, 2));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleSaveAutoHandoff = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, {
        command: "integrations_save",
        params: {
          input: {
            auto_handoff_deploy_failure: autoHandoffDeployFailure,
            default_handoff_agent_id: defaultHandoffAgentId.trim() || "",
          },
        },
      });
      if (!res.ok) {
        maybeOpenVaultModal(res.error?.code);
      } else if (typeof window !== "undefined") {
        const d =
          res.data && typeof res.data === "object"
            ? (res.data as {
                auto_handoff_deploy_failure?: boolean;
                default_handoff_agent_id?: string | null;
              })
            : null;
        window.dispatchEvent(
          new CustomEvent("wpmmcc:integrations-updated", {
            detail: {
              auto_handoff_deploy_failure:
                d?.auto_handoff_deploy_failure ?? autoHandoffDeployFailure,
              default_handoff_agent_id:
                d?.default_handoff_agent_id ?? (defaultHandoffAgentId.trim() || null),
            },
          })
        );
      }
      setNotice(res.ok ? t("v2SettingsSavedMsg") : (res.error?.message ?? t("v2OpFailed")));
      await loadIntegrations();
    } finally {
      setBusy(false);
    }
  };

  const handleVaultLock = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const res = await dispatch(null, { command: "vault_lock" });
      if (res.ok && res.data && typeof res.data === "object") {
        const vst = res.data as VaultStatusDto;
        setInternalVaultStatus(vst);
        onVaultStatusChangedRef.current?.(vst);
        setNotice(`${t("vaultStatusLabel")}: ${t("vaultStatusLocked")}`);
      } else {
        setNotice(res.error?.message ?? t("v2OpFailed"));
      }
    } finally {
      setBusy(false);
    }
  };

  const renderMockSuiteBar = () => (
    <Panel data-testid="settings-simulation-mode-panel">
      <PanelHeader
        title={t("simModeSettingsTitle")}
        desc={t("simModeSettingsDesc")}
        action={
          <div className="flex flex-wrap items-center gap-1.5">
            {simEnabled && (
              <Badge tone="warn">
                <span className="inline-flex items-center gap-1">
                  <AlertTriangle className="h-3 w-3" />
                  {t("simModeBadge")}
                </span>
              </Badge>
            )}
            <Badge tone={mockStatus?.running ? "good" : "neutral"}>
              {mockStatus?.running
                ? t("v2MockStatusRunning", {
                    port: mockStatus.port,
                    objects: mockStatus.stored_objects_count,
                    tunnels: mockStatus.registered_tunnels_count,
                  })
                : t("v2MockStatusStopped")}
            </Badge>
            <Button
              size="sm"
              data-testid="settings-mock-container-start-btn"
              disabled={busy}
              onClick={() => void handleControlMockSuite("start")}
            >
              <Play className="h-3.5 w-3.5" />
              <span>{t("simModeMockContainerStartBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="secondary"
              data-testid="settings-mock-container-stop-btn"
              disabled={busy}
              onClick={() => void handleControlMockSuite("stop")}
            >
              <Square className="h-3.5 w-3.5" />
              <span>{t("simModeMockContainerStopBtn")}</span>
            </Button>
            <Button
              size="sm"
              variant="secondary"
              disabled={busy}
              onClick={() => void handleVerifyIntegrations("all")}
            >
              <Activity className="h-3.5 w-3.5" />
              <span>{t("v2MockVerifyAllBtn")}</span>
            </Button>
          </div>
        }
      />
      <div className="grid gap-3 border-t border-ink-100 px-4 py-3 text-xs md:grid-cols-12 md:items-end">
        <label className="md:col-span-4 flex cursor-pointer items-center gap-2.5 rounded-xl border border-amber-200 bg-amber-50/70 px-3 py-2">
          <input
            type="checkbox"
            data-testid="settings-sim-mode-toggle"
            checked={simEnabled}
            onChange={(e) => {
              const checked = e.target.checked;
              setSimEnabled(checked);
              void handleSaveSimulationMode(checked);
            }}
          />
          <span className="font-semibold text-amber-950">{t("simModeToggleLabel")}</span>
        </label>
        <div className="md:col-span-6">
          <Field label={t("simModeMockUrlLabel")}>
            <input
              type="text"
              data-testid="settings-sim-mode-url-input"
              value={simMockUrl}
              onChange={(e) => setSimMockUrl(e.target.value)}
              placeholder="http://127.0.0.1:18977"
              className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
            />
          </Field>
        </div>
        <div className="md:col-span-2 flex justify-end">
          <Button
            size="sm"
            data-testid="settings-sim-mode-save-btn"
            disabled={busy}
            onClick={() => void handleSaveSimulationMode()}
          >
            <Save className="h-3.5 w-3.5" />
            <span>{t("v2SaveConfigBtn")}</span>
          </Button>
        </div>
      </div>
      {probes.length > 0 && (
        <div className="divide-y divide-ink-100 border-t border-ink-100">
          {probes.map((p) => (
            <div
              key={`${p.target}-${p.endpoint}`}
              className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 text-xs"
            >
              <div className="space-y-0.5">
                <div className="font-semibold text-ink-900">
                  {`${p.target.toUpperCase()} · ${p.protocol} (${p.latency_ms} ms)`}
                </div>
                <div className="font-mono text-[11px] text-ink-600">{p.detail}</div>
              </div>
              <Badge tone={p.ok ? "good" : "warn"}>{p.ok ? "OK" : "FAIL"}</Badge>
            </div>
          ))}
        </div>
      )}
    </Panel>
  );

  const handleResetTips = () => {
    try {
      if (typeof window !== "undefined" && window.localStorage) {
        const keys: string[] = [];
        for (let i = 0; i < window.localStorage.length; i += 1) {
          const k = window.localStorage.key(i);
          if (k && k.startsWith("wpmmcc.tip.")) {
            keys.push(k);
          }
        }
        for (const k of keys) {
          window.localStorage.removeItem(k);
        }
      }
    } catch {
      // ignore storage errors
    }
    setNotice(t("settingsTipsRestoredMsg"));
  };

  const renderLanguagePanel = () => (
    <Panel data-testid="settings-preferences-lang-panel">
      <PanelHeader title={t("shellSettingsLangTitle")} desc={t("shellSettingsLangDesc")} />
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-4">
        <div className="flex flex-wrap gap-2">
          <Button
            size="sm"
            variant={locale === "zh" ? "primary" : "secondary"}
            onClick={() => setLocale("zh")}
          >
            {t("shellLangZh")}
          </Button>
          <Button
            size="sm"
            variant={locale === "en" ? "primary" : "secondary"}
            onClick={() => setLocale("en")}
          >
            {t("shellLangEn")}
          </Button>
        </div>
        <Button size="sm" variant="secondary" onClick={handleResetTips}>
          <RotateCcw className="h-3.5 w-3.5" />
          <span>{t("settingsResetTipsBtn")}</span>
        </Button>
      </div>
    </Panel>
  );

  const renderAutoHandoffPanel = () => (
    <Panel data-testid="settings-auto-handoff-panel">
      <PanelHeader
        title={t("settingsAutoHandoffLabel")}
        desc={t("settingsAutoHandoffDesc")}
        action={
          <Button
            size="sm"
            data-testid="settings-auto-handoff-save-btn"
            disabled={busy}
            onClick={() => void handleSaveAutoHandoff()}
          >
            <Save className="h-3.5 w-3.5" />
            <span>{t("v2SaveConfigBtn")}</span>
          </Button>
        }
      />
      <div className="grid gap-3 px-4 py-4 md:grid-cols-2 text-xs">
        <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-ink-200 bg-ink-50/60 px-3 py-2.5">
          <input
            data-testid="settings-auto-handoff-checkbox"
            type="checkbox"
            checked={autoHandoffDeployFailure}
            onChange={(e) => setAutoHandoffDeployFailure(e.target.checked)}
          />
          <span className="font-medium text-ink-900">{t("settingsAutoHandoffLabel")}</span>
        </label>
        <Field label={t("settingsDefaultHandoffAgentLabel")}>
          <div className="flex items-center gap-2">
            <Bot className="h-4 w-4 shrink-0 text-ink-500" />
            <select
              data-testid="settings-default-handoff-agent-select"
              value={defaultHandoffAgentId}
              onChange={(e) => setDefaultHandoffAgentId(e.target.value)}
              className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
            >
              {(agentAdapters.length > 0
                ? agentAdapters
                : [
                    { id: "claude", name: "Claude Code" },
                    { id: "codex", name: "Codex CLI" },
                    { id: "gemini", name: "Gemini CLI" },
                    { id: "opencode", name: "OpenCode" },
                    { id: "factory-droid", name: "Factory Droid" },
                    { id: "antigravity", name: "Antigravity" },
                  ]
              ).map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.id})
                </option>
              ))}
            </select>
          </div>
        </Field>
      </div>
    </Panel>
  );

  const renderVaultPanel = () => (
    <Panel data-testid="settings-vault-panel">
      <PanelHeader
        title={t("vaultStatusLabel")}
        desc={t("vaultSetPasswordDesc")}
        action={
          <div className="flex flex-wrap gap-2">
            {effectiveVaultStatus && !effectiveVaultStatus.unlocked && (
              <Button
                size="sm"
                data-testid="settings-vault-unlock-btn"
                disabled={busy}
                onClick={() => {
                  setVaultErrorCode(null);
                  setPendingVaultOp(null);
                  setVaultModalMode("unlock");
                  setVaultModalOpen(true);
                }}
              >
                <Unlock className="h-3.5 w-3.5" />
                <span>{t("vaultUnlockBtn")}</span>
              </Button>
            )}
            {effectiveVaultStatus?.unlocked &&
              effectiveVaultStatus.backend === "profile_file_vault" && (
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="settings-vault-lock-btn"
                  disabled={busy}
                  onClick={() => void handleVaultLock()}
                >
                  <Lock className="h-3.5 w-3.5" />
                  <span>{t("vaultLockBtn")}</span>
                </Button>
              )}
            <Button
              size="sm"
              variant="secondary"
              data-testid="settings-vault-set-password-btn"
              disabled={busy}
              onClick={() => {
                setVaultErrorCode(null);
                setPendingVaultOp(null);
                setVaultModalMode("set_password");
                setVaultModalOpen(true);
              }}
            >
              <KeyRound className="h-3.5 w-3.5" />
              <span>{t("vaultSetPasswordBtn")}</span>
            </Button>
          </div>
        }
      />
      <div className="flex flex-wrap items-center gap-3 px-4 py-4 text-xs text-ink-700">
        <Badge tone={effectiveVaultStatus?.unlocked ? "good" : "warn"}>
          {effectiveVaultStatus?.unlocked
            ? t("vaultStatusUnlocked")
            : t("vaultStatusLocked")}
        </Badge>
        <span className="font-mono text-[11px] text-ink-600">
          {`backend=${effectiveVaultStatus?.backend ?? "os_keyring"} · schema=v${effectiveVaultStatus?.schema_version ?? 1} · idle_lock=${effectiveVaultStatus?.idle_lock_secs ?? 900}s`}
        </span>
      </div>
    </Panel>
  );

  const renderOptInTelemetryPanel = () => (
    <Panel data-testid="settings-optin-telemetry-panel">
      <PanelHeader
        title={t("settingsOptInTelemetryTitle")}
        desc={t("settingsOptInTelemetryDesc")}
        action={
          <Badge tone={isOrgWorkspace ? "warn" : optInInstallTelemetry ? "accent" : "neutral"}>
            {isOrgWorkspace
              ? t("settingsOptInTelemetryOrgLocked")
              : optInInstallTelemetry
                ? t("settingsOptInTelemetryBadgeOn")
                : t("settingsOptInTelemetryBadgeOff")}
          </Badge>
        }
      />
      <div className="space-y-3 px-4 py-4 text-xs">
        {isOrgWorkspace ? (
          <div
            data-testid="settings-optin-telemetry-org-locked"
            className="space-y-1.5 rounded-xl border border-amber-200 bg-amber-50/80 px-3.5 py-3 text-amber-950"
          >
            <label className="flex cursor-not-allowed items-center gap-2.5 font-semibold text-amber-900">
              <input
                type="checkbox"
                data-testid="settings-optin-telemetry-toggle"
                checked={false}
                disabled
                readOnly
              />
              <Lock className="h-3.5 w-3.5 shrink-0 text-amber-700" />
              <span>{t("settingsOptInTelemetryOrgLocked")}</span>
            </label>
            <p className="text-[11px] leading-relaxed text-amber-900">
              {t("settingsOptInTelemetryOrgLockedDesc")}
            </p>
          </div>
        ) : (
          <label className="flex cursor-pointer items-center gap-2.5 rounded-xl border border-ink-200 bg-ink-50/60 px-3.5 py-2.5">
            <input
              type="checkbox"
              data-testid="settings-optin-telemetry-toggle"
              checked={optInInstallTelemetry}
              onChange={(e) => handleToggleOptInTelemetry(e.target.checked)}
            />
            <span className="font-medium text-ink-900">
              {t("settingsOptInTelemetryToggleLabel")}
            </span>
          </label>
        )}
        <p className="text-[11px] leading-relaxed text-ink-600">
          {t("settingsOptInTelemetryScopeNote")}
        </p>
      </div>
    </Panel>
  );

  const renderDiagnosticsAndOwnerPanels = () => (
    <>
      <Panel data-testid="settings-diagnostics-panel">
        <PanelHeader
          title={t("shellSettingsDataTitle")}
          desc={t("shellSettingsDataDesc")}
          action={
            <Button
              size="sm"
              variant="secondary"
              disabled={diagBusy}
              onClick={onExportDiagnostics}
            >
              <Download className="h-3.5 w-3.5" />
              <span>{diagBusy ? t("exportingDiagnostics") : t("exportDiagnostics")}</span>
            </Button>
          }
        />
        <div className="space-y-3 px-4 py-4">
          <Field label={t("shellSettingsDataDirLabel")}>
            <div className="rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-xs text-ink-700">
              {profileInfo?.data_dir ?? "-"}
            </div>
          </Field>
          <Field label={t("shellSettingsRuntimesDirLabel")}>
            <div className="rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 font-mono text-xs text-ink-700">
              {profileInfo?.runtimes_dir ?? "-"}
            </div>
          </Field>
          {diagReport && renderDiagSummary && renderDiagSummary(diagReport)}
        </div>
      </Panel>

      <Panel data-testid="settings-owner-panel">
        <PanelHeader
          title={t("shellSettingsOwnerTitle")}
          desc={t("shellSettingsOwnerDesc")}
          action={
            <div className="flex gap-2">
              <Button
                size="sm"
                variant="secondary"
                disabled={ownerActionBusy}
                onClick={() => onRestartOwner(false)}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                <span>{t("shellSettingsRestartOwnerBtn")}</span>
              </Button>
              <Button
                size="sm"
                variant="secondary"
                disabled={ownerActionBusy}
                onClick={() => onRestartOwner(true)}
              >
                <span>{t("ownerRestartSafeBtn")}</span>
              </Button>
            </div>
          }
        />
        <div className="flex flex-wrap items-center gap-3 px-4 py-4 text-xs text-ink-700">
          <Badge tone={ownerStatus?.state === "ready" ? "good" : "warn"}>
            {ownerStatus?.state ?? "unknown"}
          </Badge>
          {ownerStatus && (
            <>
              <span>
                {t("ownerSupervisorRestartsMeta", {
                  count: ownerStatus.recent_restarts,
                  max: ownerStatus.max_restarts_per_window,
                })}
              </span>
              {ownerStatus.safe_mode && <Badge tone="warn">Safe Mode</Badge>}
              {ownerStatus.last_error && (
                <span className="font-mono text-rose-700">{ownerStatus.last_error}</span>
              )}
            </>
          )}
        </div>
      </Panel>
    </>
  );

  const showLocalEnvContent =
    (activeTier === "localBackup" && effectiveLocalBackupSub === "localEnv");
  const showBackupContent =
    (activeTier === "localBackup" && effectiveLocalBackupSub === "vaultBackup");
  const showTunnelContent =
    (activeTier === "advancedDiag" && effectiveAdvancedSub === "tunnel");
  const showGitContent =
    (activeTier === "advancedDiag" && effectiveAdvancedSub === "gitAuth");
  const showAdvancedDiagMain =
    (activeTier === "advancedDiag" && effectiveAdvancedSub === "diag");
  const showAdvancedCliContent =
    (activeTier === "advancedDiag" && effectiveAdvancedSub === "advancedCli");

  return (
    <div data-testid="settings-view" className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="settings">{t("tipSettings")}</TipBanner>

      {/* U13: 3-Tier Top Settings Layering */}
      <div
        data-testid="settings-tier-tabs"
        className="flex flex-wrap items-center gap-2 rounded-xl border border-ink-200 bg-white p-2"
      >
        <Button
          size="sm"
          data-testid="settings-tier-preferences"
          variant={activeTier === "preferences" ? "primary" : "secondary"}
          onClick={() => setTab("preferences")}
        >
          <Settings className="h-3.5 w-3.5" />
          <span>{t("settingsTierPreferences")}</span>
        </Button>
        <Button
          size="sm"
          data-testid="settings-tier-local-backup"
          variant={activeTier === "localBackup" ? "primary" : "secondary"}
          onClick={() => {
            setLocalBackupSub("vaultBackup");
            setTab("localBackup");
          }}
        >
          <HardDrive className="h-3.5 w-3.5" />
          <span>{t("settingsTierLocalBackup")}</span>
        </Button>
        <Button
          size="sm"
          data-testid="settings-tier-advanced-diag"
          variant={activeTier === "advancedDiag" ? "primary" : "secondary"}
          onClick={() => {
            setAdvancedSub("diag");
            setTab("advancedDiag");
          }}
        >
          <Activity className="h-3.5 w-3.5" />
          <span>{t("settingsTierAdvancedDiag")}</span>
        </Button>
      </div>

      {/* Tier 2 Sub-Navigation */}
      {activeTier === "localBackup" && (
        <div
          data-testid="settings-tier-local-subtabs"
          className="flex flex-wrap gap-1.5"
        >
          <Button
            size="sm"
            data-testid="settings-subtab-vault-backup"
            variant={effectiveLocalBackupSub === "vaultBackup" ? "primary" : "secondary"}
            onClick={() => {
              setLocalBackupSub("vaultBackup");
              setTab("localBackup");
            }}
          >
            <Cloud className="h-3.5 w-3.5" />
            <span>{t("settingsTierSubVaultBackup")}</span>
          </Button>
          <Button
            size="sm"
            data-testid="settings-subtab-local-env"
            variant={effectiveLocalBackupSub === "localEnv" ? "primary" : "secondary"}
            onClick={() => {
              setLocalBackupSub("localEnv");
              setTab("localEnv");
            }}
          >
            <Cpu className="h-3.5 w-3.5" />
            <span>{t("settingsTierSubLocalEnv")}</span>
          </Button>
        </div>
      )}

      {/* Tier 3 Sub-Navigation */}
      {activeTier === "advancedDiag" && (
        <div
          data-testid="settings-tier-advanced-subtabs"
          className="flex flex-wrap gap-1.5"
        >
          <Button
            size="sm"
            data-testid="settings-subtab-diagnostics"
            variant={effectiveAdvancedSub === "diag" ? "primary" : "secondary"}
            onClick={() => {
              setAdvancedSub("diag");
              setTab("advancedDiag");
            }}
          >
            <Activity className="h-3.5 w-3.5" />
            <span>{t("settingsTierSubDiagnostics")}</span>
          </Button>
          <Button
            size="sm"
            data-testid="settings-subtab-tunnel"
            variant={effectiveAdvancedSub === "tunnel" ? "primary" : "secondary"}
            onClick={() => {
              setAdvancedSub("tunnel");
              setTab("tunnel");
            }}
          >
            <Globe className="h-3.5 w-3.5" />
            <span>{t("settingsTierSubTunnel")}</span>
          </Button>
          <Button
            size="sm"
            data-testid="settings-subtab-git"
            variant={effectiveAdvancedSub === "gitAuth" ? "primary" : "secondary"}
            onClick={() => {
              setAdvancedSub("gitAuth");
              setTab("gitAuth");
            }}
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>{t("settingsTierSubGit")}</span>
          </Button>
          <Button
            size="sm"
            data-testid="settings-tab-advanced-cli"
            variant={effectiveAdvancedSub === "advancedCli" ? "primary" : "secondary"}
            onClick={() => {
              setAdvancedSub("advancedCli");
              setTab("advancedCli");
            }}
          >
            <Terminal className="h-3.5 w-3.5" />
            <span>{t("fadeSettingsAdvancedToolsTab")}</span>
          </Button>
        </div>
      )}

      {notice && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900">
          {notice}
        </div>
      )}

      {/* Tier 1: Preferences (Language, Tips, Auto-Handoff, Privacy-First Opt-In Telemetry; ZERO Simulation Mode) */}
      {tab === "preferences" && (
        <>
          {renderLanguagePanel()}
          {renderAutoHandoffPanel()}
          {renderOptInTelemetryPanel()}
        </>
      )}

      {/* Legacy `system` view (Preserves Phase 2A tests; ZERO Simulation Mode) */}
      {tab === "system" && (
        <>
          {renderLanguagePanel()}
          <WorkspaceSafetyTab
            sections={["updater"]}
            projectDir=""
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
          />
          {renderVaultPanel()}
          {renderAutoHandoffPanel()}
          {renderDiagnosticsAndOwnerPanels()}
        </>
      )}

      {/* Tier 2 Sub: Local Host Environment & Runtimes */}
      {showLocalEnvContent && (
        <div className="space-y-3">
          <div className="flex flex-wrap gap-1.5 rounded-xl border border-ink-200 bg-white p-2">
            {(
              [
                ["hardware", "v2MachineSubTabHardware"],
                ["capacity", "v2MachineSubTabCapacity"],
                ["docker", "v2MachineSubTabDocker"],
                ["catalog", "v2MachineSubTabCatalog"],
                ["runtimes", "v2MachineSubTabRuntimes"],
              ] as const
            ).map(([subId, labelKey]) => (
              <Button
                key={subId}
                size="sm"
                data-testid={`machine-tab-${subId}`}
                variant={currentMachineTab === subId ? "primary" : "secondary"}
                onClick={() => handleMachineTab(subId)}
              >
                <span>{t(labelKey)}</span>
              </Button>
            ))}
          </div>
          <MachineView
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            hwReport={hwReport}
            setupCheck={setupCheck}
            setupCheckLoading={setupCheckLoading}
            mirrorProbing={mirrorProbing}
            activeTab={currentMachineTab}
            onTabChange={handleMachineTab}
            onRefreshSetupCheck={onRefreshSetupCheck}
            onProbeMirrors={onProbeMirrors}
            onNavigateSetupAction={onNavigateSetupAction}
            runningServices={runningServices}
            stoppingServices={stoppingServices}
            servicesNotice={servicesNotice}
            servicesError={servicesError}
            onStopAllServices={onStopAllServices}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
            onProfileChanged={onProfileChanged}
          />
        </div>
      )}

      {/* Tier 2 Sub: Vault, Encrypted Backup Plans, OSS/R2, & Updater (NO repeated Simulation Mode!) */}
      {showBackupContent && (
        <>
          {renderVaultPanel()}

          <WorkspaceSafetyTab
            sections={["updater"]}
            projectDir=""
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
          />

          <Panel data-testid="settings-backup-plans-panel">
            <PanelHeader
              title={
                <span className="inline-flex items-center gap-1.5">
                  <HardDrive className="h-3.5 w-3.5" />
                  <span>{t("backupPlanTitle")}</span>
                </span>
              }
              desc={t("backupPlanSubtitle")}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone="good">
                    <span data-testid="backup-plan-wpmbak1-badge" className="inline-flex items-center gap-1">
                      <ShieldCheck className="h-3 w-3" />
                      WPMBAK1 · ChaCha20-Poly1305
                    </span>
                  </Badge>
                  <Badge tone={isOrgWorkspace ? "warn" : "accent"}>
                    <span data-testid="backup-plan-ownership-badge">
                      {isOrgWorkspace
                        ? t("backupPlanOrgOwnershipBadge")
                        : t("backupPlanPersonalBadge")}
                    </span>
                  </Badge>
                  <Button
                    size="sm"
                    data-testid="backup-plan-save-btn"
                    disabled={busy || !planName.trim()}
                    onClick={() => void handleSaveBackupPlan()}
                  >
                    <Save className="h-3.5 w-3.5" />
                    <span>{t("backupPlanCreateBtn")}</span>
                  </Button>
                </div>
              }
            />
            {isOrgWorkspace && (
              <div
                data-testid="backup-org-storage-mode-bar"
                className="flex flex-wrap items-center justify-between gap-2 border-b border-ink-100 bg-amber-50/50 px-4 py-3 text-xs"
              >
                <div className="space-y-1">
                  <div className="font-semibold text-ink-900">
                    {t("backupStorageModeLabel")}
                  </div>
                  <div data-testid="backup-org-member-enabled-status">
                    <Badge tone={orgMemberBackupEnabled !== false ? "good" : "warn"}>
                      {orgMemberBackupEnabled === false
                        ? t("backupOrgMemberDisabledBadge")
                        : t("backupOrgMemberEnabledBadge")}
                    </Badge>
                  </div>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <Button
                    size="sm"
                    data-testid="backup-storage-mode-org-escrow"
                    variant={planStorageMode === "org_escrow" ? "primary" : "secondary"}
                    onClick={() => setPlanStorageMode("org_escrow")}
                  >
                    <span>{t("backupStorageModeOrgEscrow")}</span>
                  </Button>
                  <Button
                    size="sm"
                    data-testid="backup-storage-mode-personal"
                    variant={planStorageMode === "personal" ? "primary" : "secondary"}
                    onClick={() => setPlanStorageMode("personal")}
                  >
                    <span>{t("backupStorageModePersonal")}</span>
                  </Button>
                </div>
              </div>
            )}
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
              <Field label={t("backupPlanNameLabel")}>
                <input
                  type="text"
                  data-testid="backup-plan-name-input"
                  value={planName}
                  onChange={(e) => setPlanName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("backupPlanProviderLabel")}>
                <select
                  data-testid="backup-plan-provider-select"
                  value={planProvider}
                  onChange={(e) => {
                    const next = e.target.value as BackupProviderKind;
                    setPlanProvider(next);
                    const def = BACKUP_PROVIDER_DEFAULTS[next];
                    if (def) {
                      setPlanAddressing(def.addressing);
                      setPlanRegion(def.region);
                      setPlanEndpoint(def.endpointHint);
                    }
                  }}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="oss">{t("backupProviderOss")}</option>
                  <option value="cos">{t("backupProviderCos")}</option>
                  <option value="obs">{t("backupProviderObs")}</option>
                  <option value="r2">{t("backupProviderR2")}</option>
                  <option value="s3">{t("backupProviderS3")}</option>
                  <option value="minio">{t("backupProviderMinio")}</option>
                  <option value="webdav">{t("backupProviderWebdav")}</option>
                </select>
              </Field>
              <Field label={t("backupPlanAddressingLabel")}>
                <select
                  data-testid="backup-plan-addressing-select"
                  value={planAddressing}
                  onChange={(e) => setPlanAddressing(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                >
                  <option value="virtual_hosted">virtual_hosted</option>
                  <option value="path_style">path_style</option>
                  <option value="webdav">webdav</option>
                </select>
              </Field>
              <Field label={t("backupPlanEndpointLabel")}>
                <input
                  type="text"
                  data-testid="backup-plan-endpoint-input"
                  value={planEndpoint}
                  onChange={(e) => setPlanEndpoint(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanBucketLabel")}>
                <input
                  type="text"
                  data-testid="backup-plan-bucket-input"
                  value={planBucket}
                  onChange={(e) => setPlanBucket(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanRegionLabel")}>
                <input
                  type="text"
                  data-testid="backup-plan-region-input"
                  value={planRegion}
                  onChange={(e) => setPlanRegion(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsBackupScopeLabel")}>
                <select
                  data-testid="backup-plan-scope-select"
                  value={planScope}
                  onChange={(e) =>
                    setPlanScope(e.target.value as "project" | "application" | "workspace")
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                >
                  <option value="project">project</option>
                  <option value="application">application</option>
                  <option value="workspace">workspace</option>
                </select>
              </Field>
              {!(isOrgWorkspace && planStorageMode === "org_escrow") && (
                <>
                  <Field label={t("settingsBackupAkLabel")}>
                    <input
                      type="text"
                      data-testid="backup-plan-ak-input"
                      value={planAk}
                      onChange={(e) => setPlanAk(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                  <Field label={t("settingsBackupSkLabel")}>
                    <input
                      type="password"
                      data-testid="backup-plan-sk-input"
                      value={planSk}
                      onChange={(e) => setPlanSk(e.target.value)}
                      className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                    />
                  </Field>
                </>
              )}
              <Field label={t("backupPlanCronLabel")}>
                <input
                  type="text"
                  data-testid="backup-plan-cron-input"
                  value={planCron}
                  onChange={(e) => setPlanCron(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanRetentionLabel")}>
                <input
                  type="number"
                  min={1}
                  data-testid="backup-plan-retention-input"
                  value={planRetention}
                  onChange={(e) => setPlanRetention(Number.parseInt(e.target.value, 10) || 1)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("backupPlanPassphraseLabel")}>
                <input
                  type="password"
                  data-testid="backup-plan-passphrase-input"
                  value={planPassphrase}
                  onChange={(e) => setPlanPassphrase(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <div className="md:col-span-3">
                <label className="inline-flex cursor-pointer items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50/70 px-3 py-2">
                  <input
                    type="checkbox"
                    data-testid="backup-plan-encrypt-checkbox"
                    checked={planEncrypt}
                    onChange={(e) => setPlanEncrypt(e.target.checked)}
                  />
                  <Lock className="h-3.5 w-3.5 text-emerald-700" />
                  <span className="font-semibold text-emerald-950">
                    {t("backupPlanEncryptLabel")}
                  </span>
                </label>
              </div>
            </div>

            <div className="divide-y divide-ink-100 border-t border-ink-100">
              {backupPlans.length === 0 ? (
                <div className="px-4 py-4 text-xs text-ink-500">{t("backupPlanEmpty")}</div>
              ) : (
                backupPlans.map((p) => (
                  <div
                    key={p.plan_id}
                    data-testid={`backup-plan-row-${p.plan_id}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                  >
                    <div className="space-y-0.5">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-ink-900">{p.name}</span>
                        <Badge tone="neutral">{p.target_provider.toUpperCase()}</Badge>
                        {p.encrypt && <Badge tone="good">WPMBAK1</Badge>}
                        <Badge tone={p.ownership_scope === "org_escrowed" ? "warn" : "accent"}>
                          {p.ownership_scope === "org_escrowed"
                            ? t("backupPlanOrgOwnershipBadge")
                            : t("backupPlanPersonalBadge")}
                        </Badge>
                      </div>
                      <div className="font-mono text-[11px] text-ink-500">
                        {`${p.scope} · ${p.endpoint} / ${p.bucket_or_root || "-"} · retention=${p.retention_count}${p.schedule_cron ? ` · cron=${p.schedule_cron}` : ""}`}
                      </div>
                    </div>
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid={`backup-plan-run-${p.plan_id}`}
                      disabled={busy}
                      onClick={() => void handleRunBackupPlan(p)}
                    >
                      <Play className="h-3.5 w-3.5" />
                      <span>{t("backupPlanRunBtn")}</span>
                    </Button>
                  </div>
                ))
              )}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2OssR2PanelTitle")}
              desc={t("v2OssR2PanelDesc")}
              action={
                <Button size="sm" disabled={busy} onClick={() => void handleSaveStorageAuth()}>
                  <Save className="h-3.5 w-3.5" />
                  <span>{t("v2SaveConfigBtn")}</span>
                </Button>
              }
            />
            <div className="grid gap-4 px-4 py-4 md:grid-cols-2">
              <div className="space-y-3 rounded-xl border border-ink-200 p-3">
                <div className="text-xs font-semibold text-ink-900">{t("v2OssSectionTitle")}</div>
                <Field label={t("v2OssProviderLabel")}>
                  <select
                    value={ossProvider}
                    onChange={(e) => setOssProvider(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                  >
                    <option value="aliyun_oss">Alibaba Cloud OSS</option>
                    <option value="tencent_cos">Tencent Cloud COS</option>
                    <option value="aws_s3">AWS S3</option>
                    <option value="minio">MinIO / S3 Compatible</option>
                  </select>
                </Field>
                <Field label="Endpoint">
                  <input
                    type="text"
                    value={ossEndpoint}
                    onChange={(e) => setOssEndpoint(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
                <Field label="Bucket">
                  <input
                    type="text"
                    value={ossBucket}
                    onChange={(e) => setOssBucket(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
                <Field label="Access Key ID">
                  <input
                    type="text"
                    value={ossAk}
                    onChange={(e) => setOssAk(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
                <Field label="Secret Access Key">
                  <input
                    type="password"
                    value={ossSk}
                    onChange={(e) => setOssSk(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>

              <div className="space-y-3 rounded-xl border border-ink-200 p-3">
                <div className="text-xs font-semibold text-ink-900">{t("v2R2SectionTitle")}</div>
                <Field label="Cloudflare Account ID">
                  <input
                    type="text"
                    value={r2AccountId}
                    onChange={(e) => setR2AccountId(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
                <Field label="R2 S3 Endpoint">
                  <input
                    type="text"
                    value={r2Endpoint}
                    onChange={(e) => setR2Endpoint(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
                <Field label="R2 Bucket">
                  <input
                    type="text"
                    value={r2Bucket}
                    onChange={(e) => setR2Bucket(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
                <Field label="R2 Access Key ID">
                  <input
                    type="text"
                    value={r2Ak}
                    onChange={(e) => setR2Ak(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
                <Field label="R2 Secret Access Key">
                  <input
                    type="password"
                    value={r2Sk}
                    onChange={(e) => setR2Sk(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2BackupCenterTitle")}
              desc={t("v2BackupCenterDesc")}
              action={
                <div className="flex flex-wrap gap-1.5">
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => void handleTriggerBackup("project", "r2")}
                  >
                    <Archive className="h-3.5 w-3.5" />
                    <span>{t("v2BackupProjectR2Btn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={busy}
                    onClick={() => void handleTriggerBackup("project", "oss")}
                  >
                    <span>{t("v2BackupProjectOssBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    disabled={busy}
                    onClick={() => void handleTriggerBackup("application", "r2")}
                  >
                    <span>{t("v2BackupAppBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="grid gap-2.5 border-b border-ink-100 bg-ink-50/40 px-4 py-3 text-xs md:grid-cols-2">
              <input
                type="password"
                data-testid="backup-restore-passphrase-input"
                value={restorePassphrase}
                onChange={(e) => setRestorePassphrase(e.target.value)}
                placeholder={t("backupRestorePassphrasePlaceholder")}
                className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
              />
              <div className="flex gap-2">
                <input
                  type="text"
                  data-testid="backup-restore-target-dir-input"
                  value={restoreTargetDir}
                  onChange={(e) => setRestoreTargetDir(e.target.value)}
                  placeholder={t("backupRestoreTargetDirPlaceholder")}
                  className="flex-1 rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                />
                <Button
                  size="sm"
                  variant="secondary"
                  data-testid="backup-restore-pick-dir-btn"
                  onClick={() =>
                    void pickDirectory().then((picked) => {
                      if (picked) setRestoreTargetDir(picked);
                    })
                  }
                >
                  <FolderOpen className="h-3.5 w-3.5" />
                  <span>{t("backupRestorePickDirBtn")}</span>
                </Button>
              </div>
            </div>
            <div className="divide-y divide-ink-100">
              {backups.map((b) => (
                <div
                  key={b.backup_id}
                  className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 text-xs"
                >
                  <div>
                    <span className="font-semibold text-ink-900">
                      {`${b.scope} · ${b.project_name ?? b.backup_id}`}
                    </span>
                    <div className="font-mono text-[11px] text-ink-500">{b.archive_path}</div>
                  </div>
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge tone="good">{`${b.storage_target} · ${b.sync_status}`}</Badge>
                    <Button
                      size="sm"
                      variant="secondary"
                      disabled={busy}
                      onClick={() => void handleRestoreBackup(b)}
                    >
                      <RotateCcw className="h-3 w-3" />
                      <span>{t("v2BackupRestoreBtn")}</span>
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </Panel>

          {tab === "storageBackup" && (
            <details
              data-testid="settings-sim-mode-legacy-bridge"
              className="rounded-xl border border-ink-200 bg-ink-50/60 px-3 py-2 text-xs text-ink-600"
            >
              <summary className="cursor-pointer font-medium select-none">
                {t("settingsSimModeLegacyCollapseLabel")}
              </summary>
              <div className="mt-3">{renderMockSuiteBar()}</div>
            </details>
          )}
        </>
      )}

      {/* Tier 3 Sub: Tunnel & Loopback Caddy (NO repeated Simulation Mode!) */}
      {showTunnelContent && (
        <>
          <Panel data-testid="settings-tunnel-2d-panel">
            <PanelHeader
              title={t("tunnelTitle")}
              desc={t("tunnelSubtitle")}
              action={
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge tone={tunnelMode2d === "cf_tunnel" ? "accent" : "good"}>
                    {tunnelMode2d === "cf_tunnel"
                      ? t("tunnelModeCf")
                      : t("tunnelModeSshCaddy")}
                  </Badge>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="settings-tunnel-caddy-deploy-btn"
                    disabled={busy || !isValidRfc1123Domain(tunnelDomain2d)}
                    onClick={() => setCaddyConfirmOpen(true)}
                  >
                    <ShieldCheck className="h-3.5 w-3.5" />
                    <span>{t("tunnelCaddyDeployBtn")}</span>
                  </Button>
                  <Button
                    size="sm"
                    data-testid="settings-tunnel-reverse-bind-btn"
                    disabled={busy}
                    onClick={() => void handleReverseBind2d()}
                  >
                    <Globe className="h-3.5 w-3.5" />
                    <span>{t("tunnelReverseBindBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
              <Field label={t("tunnelModeLabel")}>
                <select
                  data-testid="tunnel-mode-select"
                  value={tunnelMode2d}
                  onChange={(e) =>
                    setTunnelMode2d(e.target.value as "cf_tunnel" | "ssh_reverse_caddy")
                  }
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="cf_tunnel">{t("tunnelModeCf")}</option>
                  <option value="ssh_reverse_caddy">{t("tunnelModeSshCaddy")}</option>
                </select>
              </Field>
              <Field label={t("tunnelHostLabel")}>
                <select
                  data-testid="tunnel-host-select"
                  value={tunnelHost2d}
                  onChange={(e) => setTunnelHost2d(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                >
                  <option value="local">local</option>
                  {remoteHosts.map((h) => (
                    <option key={h.server_id} value={h.server_id}>
                      {h.name} ({h.server_id})
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("tunnelDomainLabel")}>
                <input
                  type="text"
                  data-testid="tunnel-domain-input"
                  value={tunnelDomain2d}
                  onChange={(e) => setTunnelDomain2d(e.target.value)}
                  placeholder={t("tunnelDomainPlaceholder")}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("tunnelLocalTargetLabel")}>
                <input
                  type="text"
                  data-testid="tunnel-local-target-input"
                  value={tunnelLocalUrl2d}
                  onChange={(e) => setTunnelLocalUrl2d(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("tunnelRemotePortLabel")}>
                <input
                  type="text"
                  data-testid="tunnel-remote-port-input"
                  value={tunnelRemotePort2d}
                  onChange={(e) => setTunnelRemotePort2d(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <div className="flex items-end">
                <label className="flex w-full cursor-pointer items-center gap-2 rounded-xl border border-ink-200 bg-ink-50/70 px-3 py-2">
                  <input
                    type="checkbox"
                    data-testid="tunnel-enable-https-checkbox"
                    checked={tunnelHttps2d}
                    onChange={(e) => setTunnelHttps2d(e.target.checked)}
                  />
                  <span className="font-medium text-ink-900">{t("tunnelEnableHttpsLabel")}</span>
                </label>
              </div>
              {tunnelDomain2d.trim() && !isValidRfc1123Domain(tunnelDomain2d) && (
                <div
                  data-testid="tunnel-invalid-domain-warning"
                  className="md:col-span-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-1.5 text-rose-800"
                >
                  {t("tunnelInvalidDomainErr")}
                </div>
              )}
            </div>
            <div className="divide-y divide-ink-100 border-t border-ink-100">
              {reverseRoutes.length === 0 ? (
                <div className="px-4 py-3 text-xs text-ink-500">{t("tunnelEmptyRoutes")}</div>
              ) : (
                reverseRoutes.map((r) => (
                  <div
                    key={r.route_id}
                    data-testid={`tunnel-2d-route-${r.route_id}`}
                    className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-xs"
                  >
                    <span className="font-mono text-ink-800">
                      {`${r.tunnel_mode} · https://${r.tunnel_domain} -> ${r.local_target_url} (host=${r.target_host_id}${r.remote_bind_port ? `:${r.remote_bind_port}` : ""})`}
                    </span>
                    <div className="flex items-center gap-2">
                      <Badge tone={r.status === "active" ? "good" : "warn"}>{r.status}</Badge>
                      <Button
                        size="sm"
                        variant="danger"
                        data-testid={`settings-tunnel-unbind-btn-${r.route_id}`}
                        disabled={busy}
                        onClick={() => void handleUnbindTunnelRoute(r.route_id)}
                      >
                        <Link2Off className="h-3 w-3" />
                        <span>{t("extTunnelUnbindBtn")}</span>
                      </Button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title={t("v2TunnelPanelTitle")}
              desc={t("v2TunnelPanelDesc")}
              action={
                <Button size="sm" disabled={busy} onClick={() => void handleSaveTunnelAndBind()}>
                  <Globe className="h-3.5 w-3.5" />
                  <span>{t("v2BindTunnelDomainBtn")}</span>
                </Button>
              }
            />
            <div className="grid gap-3 px-4 py-4 md:grid-cols-3">
              <Field label={t("v2TunnelZoneLabel")}>
                <input
                  type="text"
                  value={cfZone}
                  onChange={(e) => setCfZone(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2TunnelNameLabel")}>
                <input
                  type="text"
                  value={cfTunnelName}
                  onChange={(e) => setCfTunnelName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label="Cloudflare Tunnel Token">
                <input
                  type="password"
                  value={cfToken}
                  onChange={(e) => setCfToken(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2TargetProjectLabel")}>
                <input
                  type="text"
                  value={routeProjId}
                  onChange={(e) => setRouteProjId(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("v2EnvStageLabel")}>
                <select
                  value={routeStage}
                  onChange={(e) => setRouteStage(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="dev">{t("v2EnvStageDev")}</option>
                  <option value="test">{t("v2EnvStageTest")}</option>
                  <option value="prod">{t("v2EnvStageProd")}</option>
                </select>
              </Field>
              <Field label={t("v2TunnelSubdomainLabel")}>
                <input
                  type="text"
                  value={routeSubdomain}
                  onChange={(e) => setRouteSubdomain(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <div className="md:col-span-3">
                <Field label={t("v2TunnelUpstreamUrlLabel")}>
                  <input
                    type="text"
                    value={routeLocalUrl}
                    onChange={(e) => setRouteLocalUrl(e.target.value)}
                    className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                  />
                </Field>
              </div>
            </div>

            <div className="divide-y divide-ink-100 border-t border-ink-100">
              {routes.map((r) => (
                <div
                  key={r.route_id}
                  className="flex items-center justify-between px-4 py-2.5 text-xs"
                >
                  <span className="font-mono text-ink-800">
                    {`https://${r.public_hostname} -> ${r.local_target_url} (${r.project_id} / ${r.env_stage})`}
                  </span>
                  <div className="flex items-center gap-2">
                    <Badge tone="good">{r.status}</Badge>
                    <Button
                      size="sm"
                      variant="danger"
                      data-testid={`settings-tunnel-unbind-btn-${r.route_id}`}
                      disabled={busy}
                      onClick={() => void handleUnbindTunnelRoute(r.route_id)}
                    >
                      <Link2Off className="h-3 w-3" />
                      <span>{t("extTunnelUnbindBtn")}</span>
                    </Button>
                  </div>
                </div>
              ))}
            </div>
          </Panel>
        </>
      )}

      {/* Tier 3 Sub: Git Hosting Auth & Self-Hosted Org Gitea (NO repeated Simulation Mode!) */}
      {showGitContent && (
        <>
          <Panel>
            <PanelHeader
              title={t("gitPersonalBindTitle")}
              desc={t("v2GitAuthPanelDesc")}
              action={
                <Button size="sm" disabled={busy} onClick={() => void handleSaveGitAuth()}>
                  <Save className="h-3.5 w-3.5" />
                  <span>{t("v2SaveConfigBtn")}</span>
                </Button>
              }
            />
            <div className="grid gap-3 px-4 py-4 md:grid-cols-2">
              <Field label={t("v2GitPlatformSelectLabel")}>
                <select
                  data-testid="settings-git-platform-select"
                  value={gitPlatform}
                  onChange={(e) => {
                    const next = e.target.value;
                    setGitPlatform(next);
                    if (GIT_DEFAULT_BASE_URLS[next]) {
                      setGitBaseUrl(GIT_DEFAULT_BASE_URLS[next]);
                    }
                  }}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="github">{t("gitPlatformGithub")}</option>
                  <option value="gitlab">{t("gitPlatformGitlab")}</option>
                  <option value="gitee">{t("gitPlatformGitee")}</option>
                  <option value="gitea">{t("gitPlatformGitea")}</option>
                </select>
              </Field>
              <Field label={t("settingsGitApiUrlLabel")}>
                <input
                  type="text"
                  value={gitBaseUrl}
                  onChange={(e) => setGitBaseUrl(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGitUsernameLabel")}>
                <input
                  type="text"
                  value={gitUsername}
                  onChange={(e) => setGitUsername(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("settingsGitTokenLabel")}>
                <input
                  type="password"
                  value={gitToken}
                  onChange={(e) => setGitToken(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>
          </Panel>

          <div
            data-testid="settings-git-project-code-notice"
            className="rounded-xl border border-sky-200 bg-sky-50/80 px-4 py-3 text-xs text-sky-950"
          >
            <div className="font-semibold">{t("settingsGitMoveNoticeTitle")}</div>
            <p className="mt-1 text-[11px] text-sky-900">{t("settingsGitMoveNoticeDesc")}</p>
          </div>

          <Panel data-testid="settings-git-ops-panel">
            <PanelHeader
              title={t("gitTitle")}
              desc={t("gitSubtitle")}
              action={
                <div className="flex flex-wrap gap-1.5">
                  {(isOrgWorkspace || gitOpPlatform === "org_gitea") && (
                    <Button
                      size="sm"
                      variant="secondary"
                      data-testid="git-op-repo-list-btn"
                      disabled={busy}
                      onClick={() => void handleGitOperate("repo_list")}
                    >
                      <RefreshCw className="h-3 w-3" />
                      <span>{t("gitOrgLoadReposBtn")}</span>
                    </Button>
                  )}
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="git-op-clone-btn"
                    disabled={busy}
                    onClick={() => void handleGitOperate("clone")}
                  >
                    <span>{t("gitActionClone")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="git-op-fetch-btn"
                    disabled={busy}
                    onClick={() => void handleGitOperate("fetch")}
                  >
                    <span>{t("gitActionFetch")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="git-op-push-btn"
                    disabled={busy}
                    onClick={() => void handleGitOperate("push")}
                  >
                    <span>{t("gitActionPush")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="git-op-pr-create-btn"
                    disabled={busy}
                    onClick={() => void handleGitOperate("pr_create")}
                  >
                    <span>{t("gitActionPrCreate")}</span>
                  </Button>
                  <Button
                    size="sm"
                    variant="secondary"
                    data-testid="git-op-pr-list-btn"
                    disabled={busy}
                    onClick={() => void handleGitOperate("pr_list")}
                  >
                    <span>{t("gitActionPrList")}</span>
                  </Button>
                  <Button
                    size="sm"
                    data-testid="git-op-pr-merge-btn"
                    disabled={busy || !gitPrId.trim()}
                    onClick={() => setGitMergeConfirmOpen(true)}
                  >
                    <CheckCircle2 className="h-3.5 w-3.5" />
                    <span>{t("gitMergeApproveBtn")}</span>
                  </Button>
                </div>
              }
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
              <Field label={t("v2GitPlatformSelectLabel")}>
                <select
                  data-testid="git-op-platform-select"
                  value={gitOpPlatform}
                  onChange={(e) => setGitOpPlatform(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="github">{t("gitPlatformGithub")}</option>
                  <option value="gitlab">{t("gitPlatformGitlab")}</option>
                  <option value="gitee">{t("gitPlatformGitee")}</option>
                  <option value="gitea">{t("gitPlatformGitea")}</option>
                  <option value="org_gitea">{t("gitPlatformOrgGitea")}</option>
                </select>
              </Field>
              {(isOrgWorkspace || gitOpPlatform === "org_gitea") && orgGitRepos.length > 0 && (
                <div className="md:col-span-3">
                  <Field label={t("gitOrgRepoSelectLabel")}>
                    <select
                      data-testid="git-org-repo-select"
                      value={
                        !gitRepoManualMode && orgGitRepos.some((r) => r.repo_id === gitRepoId)
                          ? gitRepoId
                          : "__manual__"
                      }
                      onChange={(e) => {
                        if (e.target.value === "__manual__") {
                          setGitRepoManualMode(true);
                        } else {
                          setGitRepoManualMode(false);
                          const hit = orgGitRepos.find((r) => r.repo_id === e.target.value);
                          if (hit) {
                            setGitRepoId(hit.repo_id);
                            if (hit.clone_url) setGitRepoUrl(hit.clone_url);
                            if (hit.default_branch) setGitTargetBranch(hit.default_branch);
                          }
                        }
                      }}
                      className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                    >
                      {orgGitRepos.map((repo) => (
                        <option key={repo.repo_id} value={repo.repo_id}>
                          {`${repo.name || repo.repo_id} (${repo.repo_id})`}
                        </option>
                      ))}
                      <option value="__manual__">{t("gitOrgRepoManualOpt")}</option>
                    </select>
                  </Field>
                </div>
              )}
              <Field label={t("settingsGitRepoIdLabel")}>
                <input
                  type="text"
                  data-testid="git-op-repo-id-input"
                  value={gitRepoId}
                  onChange={(e) => setGitRepoId(e.target.value)}
                  placeholder="owner/repo"
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGitRepoUrlLabel")}>
                <input
                  type="text"
                  data-testid="git-op-repo-url-input"
                  value={gitRepoUrl}
                  onChange={(e) => setGitRepoUrl(e.target.value)}
                  placeholder="https://github.com/owner/repo.git"
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGitLocalDirLabel")}>
                <input
                  type="text"
                  data-testid="git-op-local-dir-input"
                  value={gitLocalDir}
                  onChange={(e) => setGitLocalDir(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGitSourceBranchLabel")}>
                <input
                  type="text"
                  data-testid="git-op-branch-input"
                  value={gitBranch}
                  onChange={(e) => setGitBranch(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGitTargetBranchLabel")}>
                <input
                  type="text"
                  data-testid="git-op-target-branch-input"
                  value={gitTargetBranch}
                  onChange={(e) => setGitTargetBranch(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGitPrIdLabel")}>
                <input
                  type="text"
                  data-testid="git-op-pr-id-input"
                  value={gitPrId}
                  onChange={(e) => setGitPrId(e.target.value)}
                  placeholder="mr_101"
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGitPrTitleLabel")}>
                <input
                  type="text"
                  data-testid="git-op-pr-title-input"
                  value={gitPrTitle}
                  onChange={(e) => setGitPrTitle(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("settingsGitPrDescLabel")}>
                <input
                  type="text"
                  data-testid="git-op-pr-desc-input"
                  value={gitPrDesc}
                  onChange={(e) => setGitPrDesc(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label={t("gitUpstreamPrNumLabel")}>
                <input
                  type="number"
                  min={1}
                  data-testid="git-op-upstream-pr-number-input"
                  value={gitUpstreamPrNum}
                  onChange={(e) => setGitUpstreamPrNum(e.target.value)}
                  placeholder="42"
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <div className="md:col-span-2 flex items-end">
                <label className="inline-flex w-full cursor-pointer items-center gap-2 rounded-xl border border-emerald-200 bg-emerald-50/60 px-3 py-2">
                  <input
                    type="checkbox"
                    data-testid="git-op-execute-merge-checkbox"
                    checked={gitExecuteMerge}
                    onChange={(e) => setGitExecuteMerge(e.target.checked)}
                  />
                  <span className="font-medium text-emerald-950">
                    {t("gitExecuteUpstreamMergeLabel")}
                  </span>
                </label>
              </div>
            </div>

            {gitMergeRequests.length > 0 && (
              <div
                data-testid="git-mr-table"
                className="mx-4 mb-4 overflow-x-auto rounded-xl border border-ink-200"
              >
                <div className="border-b border-ink-100 bg-ink-50/60 px-3 py-2 text-xs font-semibold text-ink-900">
                  {t("gitMrTableTitle")} ({gitMergeRequests.length})
                </div>
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-ink-100 text-[11px] text-ink-500">
                      <th className="px-3 py-1.5">ID</th>
                      <th className="px-3 py-1.5">{t("settingsGitPrTitleLabel")}</th>
                      <th className="px-3 py-1.5">{t("settingsGitSourceBranchLabel")}</th>
                      <th className="px-3 py-1.5">Status</th>
                      <th className="px-3 py-1.5">Upstream #</th>
                    </tr>
                  </thead>
                  <tbody>
                    {gitMergeRequests.map((mr, idx) => {
                      const mrId = mr.mr_id || mr.pr_id || `mr_${idx}`;
                      return (
                        <tr
                          key={mrId}
                          data-testid={`git-mr-row-${mrId}`}
                          onClick={() => {
                            setGitPrId(mrId);
                            if (mr.repo_id) setGitRepoId(mr.repo_id);
                            if (mr.source_branch) setGitBranch(mr.source_branch);
                            if (mr.target_branch) setGitTargetBranch(mr.target_branch);
                            if (mr.title) setGitPrTitle(mr.title);
                            if (mr.upstream_pr_number) {
                              setGitUpstreamPrNum(String(mr.upstream_pr_number));
                            }
                            setGitSourceHeadSha(mr.source_head_sha ?? "");
                            setGitDiffSha256(mr.diff_sha256 ?? "");
                          }}
                          className="cursor-pointer border-b border-ink-50 hover:bg-ink-50/80"
                        >
                          <td className="px-3 py-2 font-mono">{mrId}</td>
                          <td className="px-3 py-2 font-medium text-ink-900">{mr.title ?? "-"}</td>
                          <td className="px-3 py-2 font-mono text-[11px] text-ink-600">
                            {`${mr.source_branch ?? "-"} -> ${mr.target_branch ?? "-"}`}
                          </td>
                          <td className="px-3 py-2">
                            <Badge tone={mr.status === "merged" || mr.status === "merged_verified" ? "good" : "neutral"}>
                              {mr.status ?? "open"}
                            </Badge>
                          </td>
                          <td className="px-3 py-2 font-mono">
                            {mr.upstream_pr_number != null ? `#${mr.upstream_pr_number}` : "-"}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
            {gitOpOutput && (
              <pre
                data-testid="git-op-output-preview"
                className="mx-4 mb-4 max-h-48 overflow-auto rounded-xl border border-ink-200 bg-ink-50 p-3 font-mono text-[11px] text-ink-800"
              >
                {gitOpOutput}
              </pre>
            )}
          </Panel>

          <Panel data-testid="settings-org-gitea-deploy-panel">
            <PanelHeader
              title={t("gitPlatformOrgGitea")}
              desc={t("gitOrgRepoTitle")}
              action={
                <Button
                  size="sm"
                  data-testid="settings-org-gitea-deploy-btn"
                  disabled={busy}
                  onClick={() => setGiteaDeployConfirmOpen(true)}
                >
                  <GitBranch className="h-3.5 w-3.5" />
                  <span>{t("gitOrgGiteaDeployBtn")}</span>
                </Button>
              }
            />
            <div className="grid gap-3 px-4 py-4 text-xs md:grid-cols-3">
              <Field label={t("tunnelHostLabel")}>
                <select
                  data-testid="gitea-target-host-select"
                  value={giteaTargetHost}
                  onChange={(e) => setGiteaTargetHost(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-mono text-xs"
                >
                  <option value="local">local</option>
                  {remoteHosts.map((h) => (
                    <option key={h.server_id} value={h.server_id}>
                      {h.name} ({h.server_id})
                    </option>
                  ))}
                </select>
              </Field>
              <Field label={t("settingsGiteaContainerNameLabel")}>
                <input
                  type="text"
                  data-testid="gitea-container-name-input"
                  value={giteaContainerName}
                  onChange={(e) => setGiteaContainerName(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGiteaImageLabel")}>
                <input
                  type="text"
                  readOnly
                  value="gitea/gitea:1.22.6"
                  className="w-full rounded-lg border border-ink-200 bg-ink-50 px-3 py-1.5 font-mono text-xs text-ink-600"
                />
              </Field>
              <Field label={t("settingsGiteaHttpPortLabel")}>
                <input
                  type="number"
                  value={giteaHttpPort}
                  onChange={(e) => setGiteaHttpPort(Number.parseInt(e.target.value, 10) || 3000)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGiteaSshPortLabel")}>
                <input
                  type="number"
                  value={giteaSshPort}
                  onChange={(e) => setGiteaSshPort(Number.parseInt(e.target.value, 10) || 2222)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGiteaRootUrlLabel")}>
                <input
                  type="text"
                  value={giteaRootUrl}
                  onChange={(e) => setGiteaRootUrl(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label={t("settingsGiteaAdminUserLabel")}>
                <input
                  type="text"
                  value={giteaAdminUser}
                  onChange={(e) => setGiteaAdminUser(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>
          </Panel>
        </>
      )}

      {/* Tier 3 Sub: Advanced Diagnostics, Owner Kernel, & Simulation Mode (ONLY home of Simulation Mode!) */}
      {showAdvancedDiagMain && (
        <>
          {renderDiagnosticsAndOwnerPanels()}
          {renderMockSuiteBar()}
        </>
      )}

      {showAdvancedCliContent && <CliView projectDir={projectDir} />}

      <VaultUnlockModal
        open={vaultModalOpen}
        initialMode={vaultModalMode}
        vaultStatus={effectiveVaultStatus}
        errorCode={vaultErrorCode}
        pendingOperationLabel={pendingVaultOp?.label ?? null}
        onResumePendingOperation={
          pendingVaultOp
            ? async () => {
                const op = pendingVaultOp;
                setPendingVaultOp(null);
                await op.action();
              }
            : undefined
        }
        onClose={() => {
          setPendingVaultOp(null);
          setVaultModalOpen(false);
        }}
        onSuccess={(nextStatus) => {
          setInternalVaultStatus(nextStatus);
          onVaultStatusChangedRef.current?.(nextStatus);
          setNotice(`${t("vaultStatusLabel")}: ${nextStatus.unlocked ? t("vaultStatusUnlocked") : t("vaultStatusLocked")}`);
          void loadIntegrations();
        }}
      />

      <ConfirmL3Modal
        open={caddyConfirmOpen}
        title={t("tunnelCaddyConfirmTitle")}
        description={t("tunnelCaddyConfirmDesc", { host: tunnelHost2d.trim() || "local" })}
        targetSummary={`${tunnelHost2d.trim() || "local"} · 127.0.0.1:2019 · ${tunnelDomain2d.trim().toLowerCase()}`}
        busy={busy}
        onCancel={() => setCaddyConfirmOpen(false)}
        onConfirm={() => void handleConfirmDeployCaddy()}
      />

      <ConfirmL3Modal
        open={gitMergeConfirmOpen}
        title={t("gitMergeConfirmTitle", { id: gitPrId.trim() || "-" })}
        description={t("gitMergeConfirmDesc", {
          source: gitBranch.trim() || "feature",
          target: gitTargetBranch.trim() || "main",
        })}
        targetSummary={`${gitOpPlatform} · ${gitRepoId.trim() || gitRepoUrl.trim() || "-"} · #${gitPrId.trim()}`}
        busy={busy}
        onCancel={() => setGitMergeConfirmOpen(false)}
        onConfirm={() => {
          setGitMergeConfirmOpen(false);
          void handleGitOperate("pr_merge");
        }}
      />

      <ConfirmL3Modal
        open={giteaDeployConfirmOpen}
        title={t("gitOrgGiteaConfirmTitle")}
        description={t("gitOrgGiteaConfirmDesc", { host: giteaTargetHost.trim() || "local" })}
        targetSummary={`${giteaTargetHost.trim() || "local"} · ${giteaContainerName} (gitea/gitea:1.22.6) · :${giteaHttpPort}`}
        busy={busy}
        onCancel={() => setGiteaDeployConfirmOpen(false)}
        onConfirm={() => void handleConfirmDeployOrgGitea()}
      />
    </div>
  );
}
