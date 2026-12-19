import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import {
  Activity,
  AlertTriangle,
  Archive,
  Bot,
  Cloud,
  Cpu,
  Download,
  GitBranch,
  Globe,
  KeyRound,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  Save,
  Settings,
  Square,
  Terminal,
  Unlock,
} from "lucide-react";
import type { HardwareReport_Serialize } from "../bindings";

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
  type AgentAdapterDto,
  type DiagnosticBundleReportDto,
  type OwnerStatusDto,
  type ProfileRuntimeInfo,
  type RunningServiceSummaryDto,
  type SetupCheckReportDto,
} from "../services/bridge";
import TipBanner from "../shell/TipBanner";
import { Badge, Button, Field, Panel, PanelHeader } from "../shell/primitives";
import CliView from "./CliView";
import MachineView, { type MachineSubTab } from "./MachineView";

export type SettingsTab = "localEnv" | "storageBackup" | "tunnel" | "gitAuth" | "system" | "advancedCli";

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
}: Props) {
  const { locale, setLocale, t } = useI18n();
  const [internalTab, setInternalTab] = useState<SettingsTab>("localEnv");
  const [internalMachineTab, setInternalMachineTab] = useState<MachineSubTab>("hardware");
  const tab = activeSettingsTab ?? internalTab;
  const setTab = (next: SettingsTab) => {
    setInternalTab(next);
    onSettingsTabChange?.(next);
  };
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

  const effectiveVaultStatus = externalVaultStatus ?? internalVaultStatus;
  const onVaultStatusChangedRef = useRef(onVaultStatusChanged);
  onVaultStatusChangedRef.current = onVaultStatusChanged;

  const maybeOpenVaultModal = (code?: string | null) => {
    if (code === "VAULT_LOCKED" || code === "KEYRING_UNAVAILABLE") {
      setVaultErrorCode(code);
      setVaultModalMode(code === "KEYRING_UNAVAILABLE" ? "set_password" : "unlock");
      setVaultModalOpen(true);
      if (typeof window !== "undefined") {
        window.dispatchEvent(new CustomEvent("wpmmcc:vault-action-required", { detail: { code } }));
      }
      return true;
    }
    return false;
  };

  const loadIntegrations = useCallback(async () => {
    const [iRes, bRes, rRes, mRes, sRes, vRes, aRes] = await Promise.all([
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
    if (rRes.ok && rRes.data) {
      setRoutes(((rRes.data as { routes?: TunnelRouteDto[] }).routes) ?? []);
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
    if (aRes?.ok && Array.isArray(aRes.data)) {
      setAgentAdapters(
        (aRes.data as AgentAdapterDto[]).filter((a) => a.id !== "wpmmcc-mock-agent")
      );
    }
  }, [gitPlatform]);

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
        maybeOpenVaultModal(res.error?.code);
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
          target_dir: backup.scope === "project" ? projectDir || null : null,
          prefer_remote_download: true,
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
        maybeOpenVaultModal(res.error?.code);
      }
      setGitToken("");
      setNotice(res.ok ? t("v2SettingsSavedMsg") : (res.error?.message ?? t("v2OpFailed")));
      await loadIntegrations();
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

  return (
    <div data-testid="settings-view" className="mx-auto max-w-6xl space-y-4">
      <TipBanner id="settings">{t("tipSettings")}</TipBanner>

      <div className="flex flex-wrap gap-1.5">
        <Button
          size="sm"
          variant={tab === "localEnv" ? "primary" : "secondary"}
          onClick={() => setTab("localEnv")}
        >
          <Cpu className="h-3.5 w-3.5" />
          <span>{t("v2SettingsTabLocalEnv")}</span>
        </Button>
        <Button
          size="sm"
          variant={tab === "storageBackup" ? "primary" : "secondary"}
          onClick={() => setTab("storageBackup")}
        >
          <Cloud className="h-3.5 w-3.5" />
          <span>{t("v2SettingsTabOssR2")}</span>
        </Button>
        <Button
          size="sm"
          variant={tab === "tunnel" ? "primary" : "secondary"}
          onClick={() => setTab("tunnel")}
        >
          <Globe className="h-3.5 w-3.5" />
          <span>{t("v2SettingsTabTunnel")}</span>
        </Button>
        <Button
          size="sm"
          variant={tab === "gitAuth" ? "primary" : "secondary"}
          onClick={() => setTab("gitAuth")}
        >
          <GitBranch className="h-3.5 w-3.5" />
          <span>{t("v2SettingsTabGit")}</span>
        </Button>
        <Button
          size="sm"
          variant={tab === "system" ? "primary" : "secondary"}
          onClick={() => setTab("system")}
        >
          <Settings className="h-3.5 w-3.5" />
          <span>{t("v2SettingsTabSystem")}</span>
        </Button>
        <Button
          size="sm"
          data-testid="settings-tab-advanced-cli"
          variant={tab === "advancedCli" ? "primary" : "secondary"}
          onClick={() => setTab("advancedCli")}
        >
          <Terminal className="h-3.5 w-3.5" />
          <span>{t("fadeSettingsAdvancedToolsTab")}</span>
        </Button>
      </div>

      {notice && (
        <div className="rounded-xl border border-emerald-200 bg-emerald-50 px-3.5 py-2.5 text-xs text-emerald-900">
          {notice}
        </div>
      )}

      {/* Tab 1: Local Host Environment & Runtimes (Moved into Settings!) */}
      {tab === "localEnv" && (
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

      {/* Tab 2: Major OSS & Cloudflare R2 Auth + Project & Application Backup */}
      {tab === "storageBackup" && (
        <>
          {renderMockSuiteBar()}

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
        </>
      )}

      {/* Tab 3: Cloudflare Tunnel External Domain Proxy for Project Environments */}
      {tab === "tunnel" && (
        <>
          {renderMockSuiteBar()}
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
                  <Badge tone="good">{r.status}</Badge>
                </div>
              ))}
            </div>
          </Panel>
        </>
      )}

      {/* Tab 4: Git Hosting Platform Authorization */}
      {tab === "gitAuth" && (
        <>
          {renderMockSuiteBar()}
          <Panel>
            <PanelHeader
              title={t("v2GitAuthPanelTitle")}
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
                  value={gitPlatform}
                  onChange={(e) => setGitPlatform(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 bg-white px-3 py-1.5 text-xs"
                >
                  <option value="github">GitHub</option>
                  <option value="gitlab">GitLab</option>
                  <option value="gitee">Gitee</option>
                  <option value="forgejo">Forgejo / Gitea</option>
                </select>
              </Field>
              <Field label="API / Server URL">
                <input
                  type="text"
                  value={gitBaseUrl}
                  onChange={(e) => setGitBaseUrl(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
              <Field label="Username">
                <input
                  type="text"
                  value={gitUsername}
                  onChange={(e) => setGitUsername(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 text-xs"
                />
              </Field>
              <Field label="Personal Access Token">
                <input
                  type="password"
                  value={gitToken}
                  onChange={(e) => setGitToken(e.target.value)}
                  className="w-full rounded-lg border border-ink-200 px-3 py-1.5 font-mono text-xs"
                />
              </Field>
            </div>
          </Panel>
        </>
      )}

      {/* Tab 5: System Language, Updater & Owner Kernel */}
      {tab === "system" && (
        <>
          {renderMockSuiteBar()}

          <Panel>
            <PanelHeader title={t("shellSettingsLangTitle")} desc={t("shellSettingsLangDesc")} />
            <div className="flex flex-wrap gap-2 px-4 py-4">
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
          </Panel>

          <WorkspaceSafetyTab
            sections={["updater"]}
            projectDir=""
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            onSelectProjectDir={onSelectProjectDir}
            onProjectsChanged={onProjectsChanged}
          />

          <Panel>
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

          <Panel>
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
      )}
      {tab === "advancedCli" && <CliView projectDir={projectDir} />}

      <VaultUnlockModal
        open={vaultModalOpen}
        initialMode={vaultModalMode}
        vaultStatus={effectiveVaultStatus}
        errorCode={vaultErrorCode}
        onClose={() => setVaultModalOpen(false)}
        onSuccess={(nextStatus) => {
          setInternalVaultStatus(nextStatus);
          onVaultStatusChangedRef.current?.(nextStatus);
          setNotice(`${t("vaultStatusLabel")}: ${nextStatus.unlocked ? t("vaultStatusUnlocked") : t("vaultStatusLocked")}`);
          void loadIntegrations();
        }}
      />
    </div>
  );
}
