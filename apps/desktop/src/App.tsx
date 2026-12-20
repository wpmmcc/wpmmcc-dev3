import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, Copy, Lock, ShieldAlert, X } from "lucide-react";
import type { HardwareReport_Serialize } from "./bindings";
import { useI18n } from "./i18n";
import {
  acceptFadeOrgInviteAndConnect,
  dispatch,
  exportFallbackDiagnostics,
  extractErrorCode,
  formatBusEventDetail,
  getOwnerHandshake,
  getOwnerStatus,
  getProfileInfo,
  hasLocalBridgeRuntime,
  isOfficialCloudApiUrl,
  listPendingL3CliRequests,
  pickDirectory,
  probeFadeOrgInfo,
  restartOwner,
  runHardwareDoctor,
  subscribeBusEvents,
  subscribeCloudAuthCallback,
  subscribeDeeplinkAuth,
  subscribeOwnerStatus,
  syncMirrorPresetFromBackend,
  syncOfficialRegistry,
  unwatchProject,
  watchProject,
  type BusEvent,
  type CloudSessionInfoDto,
  type DiagnosticBundleReportDto,
  type FadeOrgInfoProbeDto,
  type IndexedProjectDto,
  type OwnerStatusDto,
  type ProfileRuntimeInfo,
  type RunningServiceSummaryDto,
  type SearchHitDto,
  type SetupCheckReportDto,
  type WizardTemplatePrefill,
  type WorkspaceObjectSearchReportDto,
  type WorkspaceSearchHitDto,
} from "./services/bridge";
import OverviewTab from "./components/OverviewTab";
import ConfirmL3Modal from "./components/ConfirmL3Modal";
import VaultUnlockModal, {
  type VaultModalMode,
  type VaultStatusDto,
} from "./components/VaultUnlockModal";
import DeployContinuationModal, {
  type DeployContinuationTicket,
} from "./components/DeployContinuationModal";
import {
  type GlobalViewId,
  type PaletteItem,
  type ProjectViewId,
  type ShellLocation,
} from "./shell/navigation";
import AppChrome, { type LocalEngineHealthState } from "./shell/AppChrome";
import GlobalSidePanel from "./shell/GlobalSidePanel";
import ProjectMenuRail from "./shell/ProjectMenuRail";
import TopBar, {
  type TopBarSearchScope,
  type TopBarSearchStatus,
} from "./shell/TopBar";
import CommandPalette from "./shell/CommandPalette";
import {
  formatHumanErrorText,
  humanizeError,
  type HumanizedError,
} from "./utils/errorHumanizer";
import HomeView from "./views/HomeView";
import TemplatesView from "./views/TemplatesView";
import type { MachineSubTab } from "./views/MachineView";
import ContainersView from "./views/ContainersView";
import ServersView from "./views/ServersView";
import AgentsView from "./views/AgentsView";
import CliView from "./views/CliView";
import AccountView from "./views/AccountView";
import SettingsView, { type SettingsTab } from "./views/SettingsView";
import ProjectViews from "./views/ProjectViews";
import FadeAppsCenterView from "./views/FadeAppsCenterView";
import FadeOrgAdminView from "./views/FadeOrgAdminView";
import FadeTasksCenterView from "./views/FadeTasksCenterView";
import WorkflowsView from "./views/WorkflowsView";
import {
  PERSONAL_WORKSPACE_ID,
  WorkspaceEpochTracker,
  connectFadeOrgWorkspace,
  createDefaultPersonalWorkspace,
  disconnectFadeWorkspace,
  fetchFadeTasks,
  fetchFadeWorkspaces,
  filterAlertsForWorkspace,
  filterProjectsForWorkspace,
  filterSearchHitsForWorkspace,
  resolveWorkspaceStatusBannerKey,
  switchFadeWorkspace,
  syncFadeRevocation,
  type FadeAssetEnvelopeDto,
  type FadeOrgMemberGrantDto,
  type FadeWorkspaceAlertDto,
  type FadeWorkspaceDto,
} from "./controllers/fadeWorkspaceController";
import { deriveFolderBasename, joinOsPath, normalizeProjectPath } from "./utils/paths";

const PURE_READ_COMMAND_IDS = new Set([
  "hw.doctor",
  "hw.setup_check",
  "host.profile.get",
  "host.fit.policy.get",
  "host.fit.evaluate",
  "skill.catalog",
  "runtime.mirror_race",
  "adapter.scan",
  "brief.get",
  "spec.get",
  "decision.list",
  "board.list",
  "issue.list",
  "vcs.checkpoint.status",
  "vcs.checkpoint.restore_preview",
  "release.preflight",
  "release.export.manifest",
  "deploy.history.list",
  "project.list",
  "project.search",
  "change.delta.list",
  "secret.list_keys",
  "template.preview",
  "cloud.session.status",
  "cloud.invitation.list",
  "p2p.identity",
  "p2p.env_check",
  "p2p.sync.diff",
  "runtime.catalog.list",
  "template.catalog.official",
  "hw.serial.list",
  "hw.serial.read",
  "worktree.list",
  "cloud.templates.list",
  "cloud.template.preview",
  "cloud.shared_projects.list",
  "p2p.sync.inbox",
  "audit.log.list",
  "agent.run.list",
  "env.services.running",
  "agent.adapter.preview",
  "schemas.export",
  "container.capabilities.list",
  "container.images.list",
  "container.rules.synthesize",
  "server.list",
  "container.presets.list",
  "container.list",
  "oss.catalog.search",
  "oss.repo.probe",
  "template.task.list",
  "skill.catalog.search",
  "agent.tools.probe",
  "agent.config.get",
  "integrations.get",
  "tunnel.route.list",
  "backup.list",
  "ade.task.list",
  "fade.workspace.list",
  "fade.app.list",
  "fade.template.catalog",
  "fade.task.list",
  "vault.status",
  "fade.task.project_kanban_summary",
  "data_connection.list",
  "workflow.list",
  "workflow.get",
  "workflow.inspect",
  "workflow.run.status",
  "workflow.byo_model.list",
  "workspace.object_search",
  "project.doc.read",
  "project.doc.list",
]);

export interface PendingCloudAuthConfirm {
  apiUrl: string;
  code: string | null;
  codeVerifier: string | null;
  email: string;
  token: string;
  source: "loopback" | "deeplink_code" | "deeplink_legacy";
  allowCustomApiUrl: boolean;
  existingAccountEmail: string | null;
}

export function shouldRefreshOnBusEvent(evt: BusEvent): boolean {
  if (evt.resync_required || evt.event === "bus.resync_required") {
    return true;
  }
  if (evt.event === "operation.started" || evt.event === "e2e.native.ping") {
    return false;
  }
  if (
    evt.event === "operation.completed" ||
    evt.event === "operation.failed" ||
    evt.event === "operation.cancelled" ||
    evt.event === "operation.unknown"
  ) {
    const detailObj =
      evt.detail && typeof evt.detail === "object" && !Array.isArray(evt.detail)
        ? (evt.detail as Record<string, unknown>)
        : null;
    const commandId =
      detailObj && typeof detailObj.command_id === "string"
        ? detailObj.command_id.trim()
        : "";
    // Project refresh loads environment status again. Its terminal event must not feed that loop.
    if (commandId === "env.control" && detailObj?.env_action === "status") {
      return false;
    }
    return evt.event === "operation.unknown" || !PURE_READ_COMMAND_IDS.has(commandId);
  }
  return true;
}

export function handleBusEvent(
  evt: BusEvent,
  actions: {
    setLastBusEvent: (value: string) => void;
    loadProjects: () => void;
    bumpRefreshToken: () => void;
    refreshProfileInfo?: () => void;
    loadRunningServices?: () => void;
    onDeployContinuationSuggested?: (ticket: DeployContinuationTicket) => void;
  }
): void {
  const detailText = formatBusEventDetail(evt.detail);
  actions.setLastBusEvent(detailText ? `${evt.event}: ${detailText}` : evt.event);
  if (
    evt.event === "deploy.continuation_suggested" &&
    evt.detail &&
    typeof evt.detail === "object" &&
    "task_id" in evt.detail
  ) {
    actions.onDeployContinuationSuggested?.(evt.detail as DeployContinuationTicket);
  }
  if (
    evt.event === "hw.storage_migrated" ||
    evt.event === "hw.docker.assisted" ||
    evt.event === "container.images.pruned" ||
    evt.event === "runtime.installed" ||
    evt.event === "registry.refreshed" ||
    evt.event === "mirror.preset_changed"
  ) {
    actions.refreshProfileInfo?.();
  }
  if (!shouldRefreshOnBusEvent(evt)) {
    return;
  }
  actions.loadProjects();
  actions.loadRunningServices?.();
  actions.bumpRefreshToken();
}

export type ViewId = ProjectViewId;

export function DiagnosticsExportSummary({
  report,
}: {
  report: DiagnosticBundleReportDto;
}) {
  const { t } = useI18n();
  const hasShellLogs = report.files_included.includes("profile-logs.txt");
  return (
    <div
      data-testid="diag-export-summary"
      className="space-y-1 rounded-lg border border-emerald-200 bg-white p-2 text-[10px] text-slate-700"
    >
      <div className="font-semibold text-emerald-900">{t("diagExportSummaryTitle")}</div>
      <div className="break-all">
        <span className="text-slate-500">{t("diagExportArchivePath")}: </span>
        <code className="font-mono text-slate-800">{report.output_path}</code>
      </div>
      <div className="flex flex-wrap gap-x-2 gap-y-0.5">
        <span>
          {t("diagExportArchiveSize")}:{" "}
          <strong className="font-mono">{report.archive_bytes} B</strong>
        </span>
        <span>
          {t("diagExportFilesCount")}:{" "}
          <strong className="font-mono">{report.files_included.length}</strong>
        </span>
        <span>
          {t("diagExportRedactedCount")}:{" "}
          <strong className="font-mono">{report.redacted_entries}</strong>
        </span>
      </div>
      <div
        data-testid="diag-shell-log-badge"
        className={`inline-block rounded px-1.5 py-0.5 font-medium ${
          hasShellLogs ? "bg-emerald-50 text-emerald-800" : "bg-slate-100 text-slate-600"
        }`}
      >
        {hasShellLogs ? t("diagExportShellLogIncluded") : t("diagExportShellLogMissing")}
      </div>
    </div>
  );
}

export default function App() {
  const { locale, toggleLocale, t } = useI18n();
  const [location, setLocation] = useState<ShellLocation>({ kind: "global", view: "home" });
  const [wizardOpen, setWizardOpen] = useState(false);
  const [wizardPrefill, setWizardPrefill] = useState<WizardTemplatePrefill | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [l3PendingCount, setL3PendingCount] = useState(0);
  const [projectL3PendingCount, setProjectL3PendingCount] = useState(0);
  const [cloudLoggedIn, setCloudLoggedIn] = useState(false);
  const [openIssuesCount, setOpenIssuesCount] = useState(0);
  const [projectDir, setProjectDir] = useState<string>("");
  const [profileInfo, setProfileInfo] = useState<ProfileRuntimeInfo | null>(null);
  const [hwReport, setHwReport] = useState<HardwareReport_Serialize | null>(null);
  const [setupCheck, setSetupCheck] = useState<SetupCheckReportDto | null>(null);
  const [setupCheckLoading, setSetupCheckLoading] = useState(false);
  const [mirrorProbing, setMirrorProbing] = useState(false);
  const [machineTab, setMachineTab] = useState<MachineSubTab>("hardware");
  const [settingsTab, setSettingsTab] = useState<SettingsTab>("preferences");
  const [installTask, setInstallTask] = useState<{
    repository?: string;
    projectDir?: string;
    serviceId?: string;
  }>({});
  const [projects, setProjects] = useState<IndexedProjectDto[]>([]);
  const [refreshToken, setRefreshToken] = useState(0);
  const [searchQuery, setSearchQuery] = useState("");
  const [searchScope, setSearchScope] = useState<TopBarSearchScope>("workspace");
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchStatus, setSearchStatus] = useState<TopBarSearchStatus>("idle");
  const [searchError, setSearchError] = useState<string | null>(null);
  const [workspaceSearchResult, setWorkspaceSearchResult] =
    useState<WorkspaceObjectSearchReportDto | null>(null);
  const [searchHits, setSearchHits] = useState<SearchHitDto[] | null>(null);
  const [searchAttempted, setSearchAttempted] = useState(false);
  const searchRequestSeqRef = useRef(0);
  const [lastBusEvent, setLastBusEvent] = useState<string | null>(null);
  const [ownerError, setOwnerError] = useState<string | null>(null);
  const [ownerStatus, setOwnerStatus] = useState<OwnerStatusDto | null>(null);
  const [engineHealthState, setEngineHealthState] = useState<LocalEngineHealthState>(() =>
    hasLocalBridgeRuntime() ? "checking" : "preview"
  );
  const [engineHealthDetail, setEngineHealthDetail] = useState<string | null>(null);
  const [lastHealthCheckedAt, setLastHealthCheckedAt] = useState<string | null>(null);
  const [restartingOwner, setRestartingOwner] = useState(false);
  const [exportingFallbackDiag, setExportingFallbackDiag] = useState(false);
  const [runningServices, setRunningServices] = useState<RunningServiceSummaryDto[]>([]);
  const [stoppingAllServices, setStoppingAllServices] = useState(false);
  const [servicesNotice, setServicesNotice] = useState<string | null>(null);
  const [servicesError, setServicesError] = useState<string | null>(null);
  const [pendingAuthConfirm, setPendingAuthConfirm] = useState<PendingCloudAuthConfirm | null>(null);
  const [authNonOfficialConfirmed, setAuthNonOfficialConfirmed] = useState(false);
  const [authConfirmBusy, setAuthConfirmBusy] = useState(false);
  const [authConfirmError, setAuthConfirmError] = useState<string | null>(null);
  const [trustModalOpen, setTrustModalOpen] = useState(false);
  const [trustBusy, setTrustBusy] = useState(false);
  const [diagMessage, setDiagMessage] = useState<string | null>(null);
  const [diagReport, setDiagReport] = useState<DiagnosticBundleReportDto | null>(null);
  const [exportingDiag, setExportingDiag] = useState(false);
  const [reindexing, setReindexing] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<IndexedProjectDto | null>(null);
  const [deleteModalOpen, setDeleteModalOpen] = useState(false);
  const [purgeFiles, setPurgeFiles] = useState(false);
  const [deleteVolumes, setDeleteVolumes] = useState(false);
  const [deletingProject, setDeletingProject] = useState(false);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const epochTrackerRef = useRef(new WorkspaceEpochTracker());
  const workspaceRequest = useRef(0);
  const currentWorkspaces = useRef<FadeWorkspaceDto[]>([]);
  const projectRequest = useRef(0);
  const [fadeWorkspaces, setFadeWorkspaces] = useState<FadeWorkspaceDto[]>(() => [
    createDefaultPersonalWorkspace(),
  ]);
  const [activeWorkspaceId, setActiveWorkspaceId] = useState<string>(PERSONAL_WORKSPACE_ID);
  const [fadeMemberGrants, setFadeMemberGrants] = useState<Record<string, FadeOrgMemberGrantDto>>(
    {}
  );
  const [fadeAssetEnvelopes, setFadeAssetEnvelopes] = useState<FadeAssetEnvelopeDto[]>([]);
  const [fadeWorkspaceAlerts, setFadeWorkspaceAlerts] = useState<FadeWorkspaceAlertDto[]>([]);
  const [fadeWorkspaceTaskCount, setFadeWorkspaceTaskCount] = useState<number>(0);
  const [connectOrgModalOpen, setConnectOrgModalOpen] = useState(false);
  const [connectOrgMode, setConnectOrgMode] = useState<"invite" | "login">("login");
  const [connectOrgUrl, setConnectOrgUrl] = useState("");
  const [connectOrgInviteCode, setConnectOrgInviteCode] = useState("");
  const [connectOrgDisplayName, setConnectOrgDisplayName] = useState("");
  const [connectOrgLogin, setConnectOrgLogin] = useState("");
  const [connectOrgPassword, setConnectOrgPassword] = useState("");
  const [connectOrgProbing, setConnectOrgProbing] = useState(false);
  const [probedOrgInfo, setProbedOrgInfo] = useState<FadeOrgInfoProbeDto | null>(null);
  const [connectOrgBusy, setConnectOrgBusy] = useState(false);
  const [connectOrgError, setConnectOrgError] = useState<HumanizedError | null>(null);
  const [connectOrgCopiedDetail, setConnectOrgCopiedDetail] = useState(false);
  const [appsPrefillTemplateId, setAppsPrefillTemplateId] = useState<string | null>(null);
  const [focusedWorkspaceObjectId, setFocusedWorkspaceObjectId] = useState<string | null>(null);
  const [vaultStatus, setVaultStatus] = useState<VaultStatusDto | null>(null);
  const handleVaultStatusChanged = useCallback((st: VaultStatusDto) => {
    setVaultStatus(st);
  }, []);
  const [vaultModalOpen, setVaultModalOpen] = useState(false);
  const [vaultModalMode, setVaultModalMode] = useState<VaultModalMode>("unlock");
  const [vaultModalErrorCode, setVaultModalErrorCode] = useState<string | null>(null);
  const [pendingVaultResume, setPendingVaultResume] = useState<{
    label: string;
    action: () => void | Promise<void>;
  } | null>(null);
  const [vaultResumePrompt, setVaultResumePrompt] = useState<{
    label: string;
    action: () => void | Promise<void>;
  } | null>(null);
  const vaultDismissedRef = useRef(false);
  const [continuationTicket, setContinuationTicket] =
    useState<DeployContinuationTicket | null>(null);
  const [continuationModalOpen, setContinuationModalOpen] = useState(false);
  const [autoHandedOffAgent, setAutoHandedOffAgent] = useState<string | null>(null);
  const autoHandoffConfigRef = useRef<{ enabled: boolean; agentId: string | null }>({
    enabled: false,
    agentId: null,
  });

  void reindexing;
  void loading;

  const activeFadeWorkspace =
    fadeWorkspaces.find((w) => w.workspace_id === activeWorkspaceId) ??
    fadeWorkspaces[0] ??
    createDefaultPersonalWorkspace();
  const isOrgWorkspace = activeFadeWorkspace.workspace_type === "organization";
  const activeMemberGrant = fadeMemberGrants[activeFadeWorkspace.workspace_id] ?? null;
  const workspaceProjects = activeFadeWorkspace.workspace_id === activeWorkspaceId &&
    ["active_online", "offline_lease_valid"].includes(activeFadeWorkspace.connection_state)
    ? filterProjectsForWorkspace(
    projects,
    activeFadeWorkspace.workspace_id,
    fadeAssetEnvelopes
  ) : [];
  const workspaceSearchHits = searchHits
    ? filterSearchHitsForWorkspace(searchHits, workspaceProjects)
    : null;
  const workspaceAlerts = filterAlertsForWorkspace(
    fadeWorkspaceAlerts,
    activeFadeWorkspace.workspace_id
  );
  const workspaceStatusBannerKey = resolveWorkspaceStatusBannerKey(activeFadeWorkspace);

  const normalizedProjectDir = normalizeProjectPath(projectDir);
  const activeProject = normalizedProjectDir
    ? workspaceProjects.find((p) => normalizeProjectPath(p.root_path) === normalizedProjectDir) ??
      null
    : null;
  const projectToDelete = deleteTarget ?? activeProject;

  const openProjectDir = (dir: string, view: ProjectViewId = "overview") => {
    setProjectDir(dir);
    setSearchHits(null);
    setSearchAttempted(false);
    setLocation({ kind: "project", view });
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    let cancelled = false;
    const loadShellBadges = async () => {
      try {
        const [reqs, sesRes] = await Promise.all([
          listPendingL3CliRequests().catch(() => []),
          dispatch(null, { command: "cloud_session_status" }).catch(() => null),
        ]);
        if (cancelled) return;
        const allReqs = Array.isArray(reqs) ? reqs : [];
        setL3PendingCount(allReqs.length);
        if (projectDir.trim()) {
          const norm = normalizeProjectPath(projectDir);
          // Match WorkspaceSafetyTab: include requests with empty project_dir
          // so the project rail badge covers the same queue the safety view shows.
          setProjectL3PendingCount(
            allReqs.filter((r) => {
              const dir = typeof r.project_dir === "string" ? r.project_dir.trim() : "";
              if (!dir) return true;
              return normalizeProjectPath(dir) === norm;
            }).length
          );
        } else {
          setProjectL3PendingCount(0);
        }
        if (sesRes && sesRes.ok && sesRes.data && typeof sesRes.data === "object") {
          setCloudLoggedIn(Boolean((sesRes.data as CloudSessionInfoDto).logged_in));
        }
        if (projectDir.trim()) {
          const issRes = await dispatch(projectDir, {
            command: "issue_list",
            params: {},
          }).catch(() => null);
          if (cancelled) return;
          if (issRes && issRes.ok && issRes.data && typeof issRes.data === "object" && "issues" in issRes.data) {
            const list = (issRes.data as { issues: Array<{ status: string }> }).issues;
            setOpenIssuesCount(
              Array.isArray(list) ? list.filter((i) => i.status !== "closed").length : 0
            );
          } else {
            setOpenIssuesCount(0);
          }
        } else {
          setOpenIssuesCount(0);
        }
      } catch {
        // ignore transient badge poll errors
      }
    };
    void loadShellBadges();
    return () => {
      cancelled = true;
    };
  }, [projectDir, refreshToken]);

  const loadSetupCheck = async (probeMirrors = false) => {
    if (probeMirrors) {
      setMirrorProbing(true);
    } else {
      setSetupCheckLoading(true);
    }
    try {
      const res = await dispatch(null, {
        command: "hw_setup_check",
        params: { probe_mirrors: probeMirrors },
      });
      if (res.ok && res.data && typeof res.data === "object") {
        setSetupCheck(res.data as SetupCheckReportDto);
      }
    } catch {
      // ignore transient setup check failure
    } finally {
      if (probeMirrors) {
        setMirrorProbing(false);
      } else {
        setSetupCheckLoading(false);
      }
    }
  };

  const navigateSetupAction = (action: string) => {
    if (action === "agents") {
      setLocation({ kind: "global", view: "agents" });
      return;
    }
    const tab = action.split(":")[1];
    setSettingsTab("localEnv");
    setMachineTab(tab === "docker" || tab === "catalog" || tab === "runtimes" ? tab : "hardware");
    setLocation({ kind: "global", view: "settings" });
  };

  const loadVaultAndHandoffSettings = async () => {
    try {
      const [vRes, iRes] = await Promise.all([
        dispatch(null, { command: "vault_status" }).catch(() => null),
        dispatch(null, { command: "integrations_get" }).catch(() => null),
      ]);
      if (vRes?.ok && vRes.data && typeof vRes.data === "object") {
        const st = vRes.data as VaultStatusDto;
        setVaultStatus(st);
        if (st.backend === "profile_file_vault" && !st.unlocked && !vaultDismissedRef.current) {
          setVaultModalErrorCode("VAULT_LOCKED");
          setVaultModalMode(st.master_password_configured ? "unlock" : "set_password");
          setVaultModalOpen(true);
        }
      } else if (
        vRes &&
        !vRes.ok &&
        (vRes.error?.code === "KEYRING_UNAVAILABLE" || vRes.error?.code === "VAULT_LOCKED")
      ) {
        setVaultModalErrorCode(vRes.error.code);
        setVaultModalMode(vRes.error.code === "KEYRING_UNAVAILABLE" ? "set_password" : "unlock");
        if (!vaultDismissedRef.current) {
          setVaultModalOpen(true);
        }
      }
      if (iRes?.ok && iRes.data && typeof iRes.data === "object") {
        const d = iRes.data as {
          auto_handoff_deploy_failure?: boolean;
          default_handoff_agent_id?: string | null;
        };
        autoHandoffConfigRef.current = {
          enabled: Boolean(d.auto_handoff_deploy_failure),
          agentId: d.default_handoff_agent_id ?? null,
        };
      }
    } catch {
      // ignore transient errors
    }
  };

  const refreshProfileInfo = async () => {
    try {
      const [fresh, freshHw] = await Promise.allSettled([
        getProfileInfo(),
        runHardwareDoctor(),
        loadSetupCheck(false),
        loadVaultAndHandoffSettings(),
      ]);
      if (fresh.status === "fulfilled") {
        setProfileInfo(fresh.value);
      }
      if (freshHw.status === "fulfilled" && freshHw.value) {
        setHwReport(freshHw.value);
      }
    } catch {
      // ignore transient errors
    }
  };

  const clearWorkspaceProjects = () => {
    projectRequest.current += 1;
    searchRequestSeqRef.current += 1;
    setProjects([]);
    setRunningServices([]);
    setFadeAssetEnvelopes([]);
    setSearchQuery("");
    setSearchOpen(false);
    setSearchStatus("idle");
    setSearchError(null);
    setWorkspaceSearchResult(null);
    setSearchHits(null);
    setSearchAttempted(false);
    setAppsPrefillTemplateId(null);
    setInstallTask({});
    setProjectDir("");
    setDeleteTarget(null);
    setDeleteModalOpen(false);
    setFadeWorkspaceTaskCount(0);
  };

  const loadFadeWorkspaceState = async () => {
    const request = ++workspaceRequest.current;
    const initial = epochTrackerRef.current.capture();
    const current = () => request === workspaceRequest.current && epochTrackerRef.current.accepts(initial);
    try {
      const rep = await fetchFadeWorkspaces();
      if (!current()) return;
      if (!rep?.active_workspace_id || !rep.workspaces?.some((w) => w.workspace_id === rep.active_workspace_id)) {
        clearWorkspaceProjects();
        return;
      }
      if (initial.workspaceId !== rep.active_workspace_id) {
        clearWorkspaceProjects();
        epochTrackerRef.current.switchTo(rep.active_workspace_id);
        setLocation((prev) => prev.kind === "project" ? { kind: "global", view: "projects" } : prev);
      }
      setFadeWorkspaces(rep.workspaces);
      currentWorkspaces.current = rep.workspaces;
      setActiveWorkspaceId(rep.active_workspace_id);
      setFadeMemberGrants(rep.member_grants ?? {});
      setFadeAssetEnvelopes(rep.assets ?? []);
      const tok = epochTrackerRef.current.capture();
      const [tasks] = await Promise.all([
        fetchFadeTasks(tok.workspaceId).catch(() => []),
        loadProjects(rep.assets ?? []),
        loadRunningServices(),
      ]);
      if (request === workspaceRequest.current && epochTrackerRef.current.accepts(tok)) {
        setFadeWorkspaceTaskCount(tasks.length);
      }
    } catch {
      if (current()) clearWorkspaceProjects();
    }
  };

  const handleSwitchFadeWorkspace = async (nextWorkspaceId: string) => {
    const tok = epochTrackerRef.current.switchTo(nextWorkspaceId);
    setActiveWorkspaceId(tok.workspaceId);
    clearWorkspaceProjects();
    const targetWs = fadeWorkspaces.find((w) => w.workspace_id === tok.workspaceId);
    if (
      (!targetWs || targetWs.workspace_type !== "organization") &&
      location.kind === "global" &&
      location.view === "org_admin"
    ) {
      setLocation({ kind: "global", view: "home" });
    } else if (location.kind === "project") {
      setLocation({ kind: "global", view: "projects" });
    }
    await switchFadeWorkspace(tok.workspaceId).catch(() => null);
    if (!epochTrackerRef.current.accepts(tok)) return;
    await loadFadeWorkspaceState();
    setRefreshToken((n) => n + 1);
  };

  const normalizedConnectOrgUrl = connectOrgUrl.trim().replace(/\/+$/, "");
  const verifiedOrgForCurrentUrl =
    probedOrgInfo && probedOrgInfo.org_server_url.replace(/\/+$/, "") === normalizedConnectOrgUrl
      ? probedOrgInfo
      : null;

  const handleProbeOrgInfo = async (): Promise<FadeOrgInfoProbeDto | null> => {
    if (!normalizedConnectOrgUrl) {
      setConnectOrgError(
        humanizeError(
          {
            code: "INVALID_PARAMS",
            message: t("fadeWsOrgUrlPlaceholder"),
          },
          locale
        )
      );
      return null;
    }
    setConnectOrgProbing(true);
    setConnectOrgError(null);
    try {
      const res = await probeFadeOrgInfo(normalizedConnectOrgUrl);
      if (!res.ok || !res.data || typeof res.data !== "object") {
        setProbedOrgInfo(null);
        setConnectOrgError(
          humanizeError(
            res.error ?? { code: "ENV_UNAVAILABLE", message: "" },
            locale
          )
        );
        return null;
      }
      const info = res.data as FadeOrgInfoProbeDto;
      setProbedOrgInfo(info);
      return info;
    } finally {
      setConnectOrgProbing(false);
    }
  };

  const handleConnectOrgSubmit = async () => {
    if (connectOrgMode === "invite") {
      if (!normalizedConnectOrgUrl) {
        setConnectOrgError(
          humanizeError(
            { code: "INVALID_PARAMS", message: t("fadeWsInviteMissingFields") },
            locale
          )
        );
        return;
      }
      // Step 1: Ensure invited member verifies org identity + public key fingerprint first
      if (!verifiedOrgForCurrentUrl) {
        const probed = await handleProbeOrgInfo();
        if (probed) {
          setConnectOrgError(
            humanizeError(
              { code: "INVALID_PARAMS", message: t("fadeWsProbeFirstRequired") },
              locale
            )
          );
        }
        return;
      }
      if (!connectOrgInviteCode.trim() || !connectOrgLogin.trim() || connectOrgPassword.length < 8) {
        setConnectOrgError(
          humanizeError(
            { code: "INVALID_PARAMS", message: t("fadeWsInviteMissingFields") },
            locale
          )
        );
        return;
      }
      setConnectOrgBusy(true);
      setConnectOrgError(null);
      try {
        const res = await acceptFadeOrgInviteAndConnect({
          orgServerUrl: normalizedConnectOrgUrl,
          inviteCode: connectOrgInviteCode,
          loginHandle: connectOrgLogin,
          displayName: connectOrgDisplayName.trim() || null,
          password: connectOrgPassword,
        });
        if (!res.ok) {
          setConnectOrgError(
            humanizeError(
              res.error ?? { code: "ORG_AUTH_DENIED", message: "" },
              locale
            )
          );
          return;
        }
        setConnectOrgPassword("");
        setConnectOrgInviteCode("");
        setConnectOrgDisplayName("");
        setProbedOrgInfo(null);
        setConnectOrgModalOpen(false);
        await loadFadeWorkspaceState();
        setRefreshToken((n) => n + 1);
      } finally {
        setConnectOrgBusy(false);
      }
      return;
    }

    if (!normalizedConnectOrgUrl || !connectOrgLogin.trim() || !connectOrgPassword) {
      setConnectOrgError(
        humanizeError(
          {
            code: "INVALID_PARAMS",
            message: `${t("fadeWsOrgUrlPlaceholder")} / ${t("fadeWsLoginHandlePlaceholder")} / ${t("fadeWsPasswordPlaceholder")}`,
          },
          locale
        )
      );
      return;
    }
    setConnectOrgBusy(true);
    setConnectOrgError(null);
    try {
      const res = await connectFadeOrgWorkspace({
        orgServerUrl: normalizedConnectOrgUrl,
        loginHandle: connectOrgLogin,
        password: connectOrgPassword,
      });
      if (!res.ok) {
        setConnectOrgError(
          humanizeError(
            res.error ?? { code: "ORG_AUTH_DENIED", message: "" },
            locale
          )
        );
        return;
      }
      setConnectOrgPassword("");
      setProbedOrgInfo(null);
      setConnectOrgModalOpen(false);
      await loadFadeWorkspaceState();
      setRefreshToken((n) => n + 1);
    } finally {
      setConnectOrgBusy(false);
    }
  };

  const handleDisconnectOrgWorkspace = async (
    workspaceId: string,
    mode: "disconnect" | "leave_org"
  ) => {
    const res = await disconnectFadeWorkspace(workspaceId, mode);
    if (res.ok) {
      setFadeWorkspaceAlerts((prev) => [
        ...prev,
        {
          alert_id: `alert_${Date.now()}`,
          workspace_id: PERSONAL_WORKSPACE_ID,
          severity: "info",
          message: `${mode}: ${workspaceId}`,
          created_at: new Date().toISOString(),
        },
      ]);
      await handleSwitchFadeWorkspace(PERSONAL_WORKSPACE_ID);
    } else {
      setDiagMessage(formatHumanErrorText(res.error ?? "DISCONNECT_FAILED", locale));
    }
  };

  const loadProjects = async (knownAssets?: FadeAssetEnvelopeDto[]) => {
    const request = ++projectRequest.current;
    const tok = epochTrackerRef.current.capture();
    const [res, report] = await Promise.all([
      dispatch(null, { command: "project_list" }).catch(() => null),
      knownAssets ? null : fetchFadeWorkspaces().catch(() => null),
    ]);
    if (request !== projectRequest.current || !epochTrackerRef.current.accepts(tok)) return;
    const assets = knownAssets ?? (report?.active_workspace_id === tok.workspaceId ? report.assets : null);
    const list = res?.ok ? (res.data as { projects?: IndexedProjectDto[] } | null)?.projects : null;
    setFadeAssetEnvelopes(assets ?? []);
    setProjects(Array.isArray(list) && assets ? filterProjectsForWorkspace(list, tok.workspaceId, assets) : []);
  };

  const loadRunningServices = async () => {
    const tok = epochTrackerRef.current.capture();
    const res = await dispatch(null, { command: "running_services_list" });
    if (!epochTrackerRef.current.accepts(tok)) return;
    if (res.ok && res.data && typeof res.data === "object" && "services" in res.data) {
      const list = (res.data as { services: RunningServiceSummaryDto[] }).services;
      setRunningServices(Array.isArray(list) ? list : []);
      setServicesError(res.advisory_warnings?.map((w) => w.message).join("; ") || null);
    } else {
      setServicesError(res.error?.message ?? t("ownerErrorBannerPrefix"));
    }
  };

  const openCloudAuthConfirmation = async (
    next: Omit<PendingCloudAuthConfirm, "existingAccountEmail">
  ) => {
    let existingEmail: string | null = null;
    try {
      const sesRes = await dispatch(null, { command: "cloud_session_status" });
      if (sesRes.ok && sesRes.data && typeof sesRes.data === "object") {
        const ses = sesRes.data as CloudSessionInfoDto;
        if (ses.logged_in && ses.email) {
          existingEmail = ses.email;
        }
      }
    } catch {
      // ignore when owner is unavailable
    }
    setAuthConfirmError(null);
    setAuthNonOfficialConfirmed(
      isOfficialCloudApiUrl(next.apiUrl) || (next.source === "loopback" && next.allowCustomApiUrl)
    );
    setPendingAuthConfirm({
      ...next,
      existingAccountEmail: existingEmail,
    });
  };

  const loadDiagnostics = async () => {
    setLoading(true);
    const localBridgeAvailable = hasLocalBridgeRuntime();
    if (!localBridgeAvailable) {
      setEngineHealthState("preview");
      setEngineHealthDetail(t("shellStatusEnginePreviewDetail"));
      setLastHealthCheckedAt(new Date().toISOString());
    } else {
      setEngineHealthState("checking");
    }
    try {
      const [pInfoRes, ownerStatusRes, hwRes, handshakeRes] = await Promise.allSettled([
        getProfileInfo(),
        getOwnerStatus(),
        runHardwareDoctor(),
        getOwnerHandshake(),
        loadSetupCheck(false),
        loadFadeWorkspaceState(),
        loadVaultAndHandoffSettings(),
      ]);
      const checkedAt = new Date().toISOString();
      setLastHealthCheckedAt(checkedAt);

      if (pInfoRes.status === "fulfilled") {
        setProfileInfo(pInfoRes.value);
      }
      const nextOwnerStatus =
        ownerStatusRes.status === "fulfilled" ? ownerStatusRes.value : null;
      if (nextOwnerStatus) {
        setOwnerStatus(nextOwnerStatus);
      }
      setHwReport(hwRes.status === "fulfilled" ? hwRes.value : null);

      if (!localBridgeAvailable) {
        setOwnerError(null);
        setEngineHealthState("preview");
        setEngineHealthDetail(t("shellStatusEnginePreviewDetail"));
      } else if (handshakeRes.status === "fulfilled") {
        setOwnerError(null);
        if (nextOwnerStatus?.state === "error") {
          setEngineHealthState("unavailable");
          setEngineHealthDetail(nextOwnerStatus.last_error ?? nextOwnerStatus.state);
        } else if (
          nextOwnerStatus?.state === "recovering" ||
          nextOwnerStatus?.safe_mode
        ) {
          setEngineHealthState("degraded");
          setEngineHealthDetail(
            nextOwnerStatus.last_error ??
              (nextOwnerStatus.safe_mode ? "safe_mode" : nextOwnerStatus.state)
          );
        } else {
          setEngineHealthState("ready");
          setEngineHealthDetail(
            `protocol v${handshakeRes.value.protocol_version} · pid ${handshakeRes.value.pid}`
          );
        }
      } else {
        const err = handshakeRes.reason;
        const code = extractErrorCode(err);
        const msg = err instanceof Error ? err.message : String(err ?? "");
        const human = formatHumanErrorText(
          { code: code ?? "ENV_UNAVAILABLE", message: msg },
          locale
        );
        setOwnerError(human);
        setEngineHealthState(
          code === "OWNER_UNAVAILABLE" || code === "ENV_UNAVAILABLE"
            ? "unavailable"
            : "degraded"
        );
        setEngineHealthDetail(msg || code || "unavailable");
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadDiagnostics();
    let unlistenBus: (() => void) | undefined;
    let unlistenDeep: (() => void) | undefined;
    let unlistenCloudCb: (() => void) | undefined;
    let unlistenOwner: (() => void) | undefined;

    void subscribeBusEvents((evt) => {
      handleBusEvent(evt, {
        setLastBusEvent,
        loadProjects: () => {
          void loadProjects();
        },
        bumpRefreshToken: () => setRefreshToken((n) => n + 1),
        refreshProfileInfo: () => {
          void refreshProfileInfo();
        },
        loadRunningServices: () => {
          void loadRunningServices();
        },
        onDeployContinuationSuggested: (ticket) => {
          setContinuationTicket(ticket);
          const cfg = autoHandoffConfigRef.current;
          if (cfg.enabled && cfg.agentId) {
            setAutoHandedOffAgent(cfg.agentId);
            setDiagMessage(`${t("deployContModalTitle")}: ${ticket.task_id} -> ${cfg.agentId}`);
          } else {
            setAutoHandedOffAgent(null);
          }
          setContinuationModalOpen(true);
        },
      });
    }).then((fn) => {
      unlistenBus = fn;
    });

    const onVaultActionRequired = (ev: Event) => {
      const detail = (
        ev as CustomEvent<{
          code?: string;
          resumeLabel?: string;
          resumeAction?: () => void | Promise<void>;
        }>
      ).detail;
      const code = detail?.code ?? "VAULT_LOCKED";
      vaultDismissedRef.current = false;
      if (detail?.resumeLabel && typeof detail.resumeAction === "function") {
        setPendingVaultResume({
          label: detail.resumeLabel,
          action: detail.resumeAction,
        });
      }
      setVaultModalErrorCode(code);
      setVaultModalMode(code === "KEYRING_UNAVAILABLE" ? "set_password" : "unlock");
      setVaultModalOpen(true);
    };
    const onDeployContinuationOpen = (ev: Event) => {
      const ticket = (ev as CustomEvent<DeployContinuationTicket>).detail;
      if (ticket && ticket.task_id) {
        setContinuationTicket(ticket);
        setAutoHandedOffAgent(null);
        setContinuationModalOpen(true);
      }
    };
    const onIntegrationsUpdated = (ev: Event) => {
      const detail = (
        ev as CustomEvent<{
          auto_handoff_deploy_failure?: boolean;
          default_handoff_agent_id?: string | null;
        }>
      ).detail;
      if (detail) {
        autoHandoffConfigRef.current = {
          enabled: Boolean(detail.auto_handoff_deploy_failure),
          agentId: detail.default_handoff_agent_id ?? null,
        };
      }
    };
    const validGlobalViews = new Set<GlobalViewId>([
      "home",
      "projects",
      "apps",
      "templates",
      "workflows",
      "agents",
      "containers",
      "servers",
      "org_admin",
      "tasks",
      "settings",
      "account",
      "cli",
    ]);
    const onNavigateGlobal = (ev: Event) => {
      const detail = (
        ev as CustomEvent<{ view?: GlobalViewId; focusId?: string | null }>
      ).detail;
      const nextView = detail?.view;
      if (nextView && validGlobalViews.has(nextView)) {
        const fid = detail?.focusId?.trim() || null;
        setFocusedWorkspaceObjectId(fid);
        setContinuationModalOpen(false);
        setLocation({ kind: "global", view: nextView });
        if (fid) {
          window.setTimeout(() => {
            window.dispatchEvent(
              new CustomEvent("wpmmcc:focus-workspace-object", {
                detail: { stableId: fid, view: nextView },
              })
            );
          }, 0);
        }
      }
    };
    window.addEventListener("wpmmcc:vault-action-required", onVaultActionRequired);
    window.addEventListener("wpmmcc:deploy-continuation-open", onDeployContinuationOpen);
    window.addEventListener("wpmmcc:integrations-updated", onIntegrationsUpdated);
    window.addEventListener("wpmmcc:navigate-global", onNavigateGlobal);

    // K30 / B5: NEVER auto-login silently! Always open ConfirmL3Modal showing target api_url.
    void subscribeCloudAuthCallback((payload) => {
      void openCloudAuthConfirmation({
        apiUrl: payload.api_url,
        code: payload.code,
        codeVerifier: payload.code_verifier,
        email: "",
        token: "",
        source: "loopback",
        allowCustomApiUrl: payload.allow_custom_api_url,
      });
    }).then((fn) => {
      unlistenCloudCb = fn;
    });

    void subscribeDeeplinkAuth((payload) => {
      const hasCode = Boolean(payload.code && payload.code.trim());
      if (!hasCode) {
        setDiagReport(null);
        setDiagMessage(t("cloudAuthLegacyTokenWarn"));
        return;
      }
      void openCloudAuthConfirmation({
        apiUrl: payload.api_url,
        code: (payload.code ?? "").trim(),
        codeVerifier: null,
        email: payload.email ?? "",
        token: "",
        source: "deeplink_code",
        allowCustomApiUrl: false,
      });
    }).then((fn) => {
      unlistenDeep = fn;
    });

    void subscribeOwnerStatus((status) => {
      setOwnerStatus(status);
      setLastHealthCheckedAt(new Date().toISOString());
      if (!hasLocalBridgeRuntime()) {
        setEngineHealthState("preview");
        return;
      }
      if (status.state === "ready" && !status.safe_mode) {
        setOwnerError(null);
        setEngineHealthState("ready");
        setEngineHealthDetail(null);
      } else if (status.state === "error") {
        setEngineHealthState("unavailable");
        setEngineHealthDetail(status.last_error ?? status.state);
        if (status.last_error) {
          setOwnerError(
            formatHumanErrorText(
              { code: "ENV_UNAVAILABLE", message: status.last_error },
              locale
            )
          );
        }
      } else if (status.state === "recovering" || status.safe_mode) {
        setEngineHealthState("degraded");
        setEngineHealthDetail(status.last_error ?? (status.safe_mode ? "safe_mode" : status.state));
      }
    }).then((fn) => {
      unlistenOwner = fn;
    });

    void syncMirrorPresetFromBackend();
    const refreshOnReconnect = async () => {
      const spaces = currentWorkspaces.current.filter((ws) => ws.workspace_type === "organization");
      for (const ws of spaces) {
        await syncFadeRevocation(ws.workspace_id).catch(() => null);
      }
      await loadFadeWorkspaceState();
    };
    window.addEventListener("online", refreshOnReconnect);
    const policyTimer = window.setInterval(() => {
      if (currentWorkspaces.current.some((ws) => ws.workspace_type === "organization")) {
        void loadFadeWorkspaceState();
      }
    }, 30000);
    const bgSyncTimer = window.setTimeout(() => {
      void syncOfficialRegistry(null, false)
        .then((res) => {
          if (res?.ok && res.data && typeof res.data === "object") {
            const updated = (res.data as { updated_assets?: unknown[] }).updated_assets;
            if (Array.isArray(updated) && updated.length > 0) {
              void refreshProfileInfo();
              setRefreshToken((n) => n + 1);
            }
          }
        })
        .catch(() => {});
    }, 2500);

    return () => {
      window.clearTimeout(bgSyncTimer);
      window.clearInterval(policyTimer);
      window.removeEventListener("online", refreshOnReconnect);
      window.removeEventListener("wpmmcc:vault-action-required", onVaultActionRequired);
      window.removeEventListener("wpmmcc:deploy-continuation-open", onDeployContinuationOpen);
      window.removeEventListener("wpmmcc:integrations-updated", onIntegrationsUpdated);
      window.removeEventListener("wpmmcc:navigate-global", onNavigateGlobal);
      workspaceRequest.current += 1;
      projectRequest.current += 1;
      if (unlistenBus) unlistenBus();
      if (unlistenDeep) unlistenDeep();
      if (unlistenCloudCb) unlistenCloudCb();
      if (unlistenOwner) unlistenOwner();
    };
  }, []);

  useEffect(() => {
    if (projectDir.trim()) {
      void watchProject(projectDir);
    } else {
      void unwatchProject(null);
    }
  }, [projectDir]);

  const handleRestartOwner = async (safeMode: boolean) => {
    setRestartingOwner(true);
    try {
      const nextStatus = await restartOwner(safeMode);
      setOwnerStatus(nextStatus);
      setOwnerError(null);
      setDiagReport(null);
      setDiagMessage(t("ownerRestartSuccess", { safeMode: String(safeMode) }));
      await loadDiagnostics();
      setRefreshToken((n) => n + 1);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? "");
      setDiagReport(null);
      setDiagMessage(t("ownerRestartFailed", { message: msg }));
      try {
        setOwnerStatus(await getOwnerStatus());
      } catch {
        // ignore
      }
    } finally {
      setRestartingOwner(false);
    }
  };

  const handleExportFallbackDiagnostics = async () => {
    setExportingFallbackDiag(true);
    try {
      const outPath = await exportFallbackDiagnostics();
      setDiagReport(null);
      setDiagMessage(t("ownerFallbackDiagDone", { path: outPath }));
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err ?? "");
      setDiagReport(null);
      setDiagMessage(t("ownerFallbackDiagFailed", { message: msg }));
    } finally {
      setExportingFallbackDiag(false);
    }
  };

  const handleStopAllRunningServices = async () => {
    setStoppingAllServices(true);
    setServicesNotice(null);
    try {
      const res = await dispatch(null, { command: "running_services_stop_all" });
      if (res.ok) {
        setDiagReport(null);
        setServicesNotice(t("runningServicesStoppedMsg"));
        setDiagMessage(t("runningServicesStoppedMsg"));
      }
      await loadRunningServices();
      if (!res.ok) {
        const message = res.error?.message ?? t("ownerErrorBannerPrefix");
        setServicesError(message);
        setDiagMessage(message);
      }
      setRefreshToken((n) => n + 1);
    } finally {
      setStoppingAllServices(false);
    }
  };

  const handleConfirmTrustProject = async () => {
    if (!activeProject) return;
    setTrustBusy(true);
    try {
      const res = await dispatch(projectDir.trim() || null, {
        command: "project_set_exec_trusted",
        params: {
          project_id: activeProject.project_id,
          trusted: true,
          // IMP-06-NARROW: human trust confirm also releases quarantined auto-run hooks.
          release_quarantine: true,
        },
      });
      if (res.ok) {
        setTrustModalOpen(false);
        setDiagReport(null);
        setDiagMessage(t("trustProjectDone", { name: activeProject.name }));
        await loadProjects();
        setRefreshToken((n) => n + 1);
      } else {
        setDiagMessage(t("trustProjectFailed", { message: res.error?.message ?? "" }));
      }
    } finally {
      setTrustBusy(false);
    }
  };

  const handleConfirmCloudAuth = async () => {
    if (!pendingAuthConfirm) return;
    const isNonOfficial = !isOfficialCloudApiUrl(pendingAuthConfirm.apiUrl);
    if (isNonOfficial && !authNonOfficialConfirmed) {
      return;
    }
    setAuthConfirmBusy(true);
    setAuthConfirmError(null);
    try {
      if (!pendingAuthConfirm.code) {
        setAuthConfirmError(t("cloudAuthLegacyTokenWarn"));
        return;
      }
      const res = await dispatch(null, {
        command: "cloud_auth_exchange_code",
        params: {
          api_base_url: pendingAuthConfirm.apiUrl,
          code: pendingAuthConfirm.code,
          code_verifier: pendingAuthConfirm.codeVerifier,
          device_name: "wpmmcc-desktop",
          allow_custom_api_url: isNonOfficial,
        },
      });
      if (res.ok) {
        const dataEmail =
          res.data &&
          typeof res.data === "object" &&
          "email" in res.data &&
          typeof (res.data as { email?: unknown }).email === "string"
            ? (res.data as { email: string }).email
            : "";
        const resolvedEmail: string =
          dataEmail || pendingAuthConfirm.email || pendingAuthConfirm.apiUrl;
        setPendingAuthConfirm(null);
        setAuthConfirmError(null);
        setDiagReport(null);
        setDiagMessage(t("cloudAuthExchangedOk", { email: resolvedEmail }));
        setRefreshToken((n) => n + 1);
        setLocation({ kind: "global", view: "account" });
      } else {
        setAuthConfirmError(
          t("cloudAuthExchangedFailed", { message: res.error?.message ?? "" })
        );
      }
    } finally {
      setAuthConfirmBusy(false);
    }
  };

  const handleOpenExistingLocalDirectory = async (
    rawTargetDir: string,
    view: ProjectViewId = "overview"
  ) => {
    const target = rawTargetDir.trim();
    if (!target) return;
    const statusRes = await dispatch(target, {
      command: "brief_get",
      params: { include_standards: false, include_open_issues: false },
    }).catch(() => null);
    const missingProject =
      statusRes !== null &&
      !statusRes.ok &&
      (statusRes.error?.code === "PROJECT_NOT_FOUND" ||
        String(statusRes.error?.message ?? "").includes("wpmmcc.json"));
    if (missingProject) {
      const derivedName = deriveFolderBasename(target);
      const initRes = await dispatch(null, {
        command: "project_init",
        params: {
          dir: target,
          name: derivedName,
          profile: "web",
          overwrite: true,
        },
      });
      if (!initRes.ok) {
        setDiagReport(null);
        setDiagMessage(formatHumanErrorText(initRes.error ?? "PROJECT_NOT_FOUND", locale));
        return;
      }
      setDiagReport(null);
      setDiagMessage(t("wizardImportExistingAutoInitDone", { dest: target }));
      await loadProjects();
    } else if (statusRes?.ok) {
      await dispatch(target, { command: "project_reindex" }).catch(() => null);
      await loadProjects();
    }
    openProjectDir(target, view);
  };

  const handleBrowseProject = async () => {
    const picked = await pickDirectory();
    if (picked) {
      await handleOpenExistingLocalDirectory(picked, "overview");
    }
  };

  const handleReindexProjects = async (targetDirOverride?: string) => {
    const targetDir = (targetDirOverride ?? projectDir).trim();
    const targetProj = targetDir
      ? workspaceProjects.find((p) => normalizeProjectPath(p.root_path) === normalizeProjectPath(targetDir)) ?? activeProject
      : activeProject;
    setReindexing(true);
    try {
      const res = await dispatch(targetDir || null, {
        command: "project_reindex",
      });
      await loadProjects();
      if (res.ok) {
        setDiagReport(null);
        const suffix = targetProj ? `: ${targetProj.name}` : "";
        setDiagMessage(`${t("reindexProjectsDone")}${suffix}`);
      } else {
        setDiagReport(null);
        setDiagMessage(res.error?.message ?? t("diagReindexFailed"));
      }
    } finally {
      setReindexing(false);
    }
  };

  const handleOpenDeleteModal = (proj?: IndexedProjectDto) => {
    const target = proj ?? activeProject;
    if (!target) return;
    setDeleteTarget(target);
    setPurgeFiles(false);
    setDeleteVolumes(false);
    setDeleteError(null);
    setDeleteModalOpen(true);
  };

  const handleConfirmDeleteProject = async () => {
    if (!projectToDelete) return;
    setDeletingProject(true);
    setDeleteError(null);
    try {
      const targetName = projectToDelete.name;
      const targetPath = projectToDelete.root_path;
      const shouldPurge = purgeFiles;
      const shouldDeleteVolumes = deleteVolumes;
      const res = await dispatch(targetPath, {
        command: "project_delete",
        params: {
          project_id: projectToDelete.project_id,
          purge_files: shouldPurge,
          delete_volumes: shouldDeleteVolumes,
        },
      });
      if (res.ok) {
        const deletedCurrent =
          normalizeProjectPath(targetPath) === normalizeProjectPath(projectDir);
        if (deletedCurrent) {
          setProjectDir("");
          setLocation({ kind: "global", view: "home" });
        }
        setDeleteTarget(null);
        setDeleteModalOpen(false);
        setPurgeFiles(false);
        setDeleteVolumes(false);
        await loadProjects();
        setDiagReport(null);
        setDiagMessage(`${t("deleteProjectDone")}: ${targetName}`);
      } else {
        const msg = res.error?.message ?? t("diagDeleteFailed");
        setDeleteError(msg);
        setDiagReport(null);
        setDiagMessage(msg);
      }
    } finally {
      setDeletingProject(false);
    }
  };

  const handleExportDiagnostics = async () => {
    setExportingDiag(true);
    try {
      const logsDir = profileInfo?.logs_dir ?? joinOsPath(profileInfo?.data_dir ?? "~/.wpmmcc-dev", "logs");
      const outPath = joinOsPath(logsDir, `wpmmcc-diagnostics-${Date.now()}.tar.gz`);
      const res = await dispatch(projectDir.trim() || null, {
        command: "diagnostics_export",
        params: { output_path: outPath },
      });
      if (res.ok && res.data) {
        const rep = res.data as DiagnosticBundleReportDto;
        setDiagReport(rep);
        setDiagMessage(
          t("diagExportSummaryMsg", {
            files: rep.files_included.length,
            redacted: rep.redacted_entries,
            path: rep.output_path,
          })
        );
      } else {
        setDiagReport(null);
        setDiagMessage(res.error?.message ?? t("diagExportFailed"));
      }
    } finally {
      setExportingDiag(false);
    }
  };

  const handleSearch = async (overrideScope?: TopBarSearchScope) => {
    const q = searchQuery.trim();
    const effectiveScope = overrideScope ?? searchScope;
    if (!q) {
      setSearchOpen(false);
      setSearchStatus("idle");
      setSearchError(null);
      setWorkspaceSearchResult(null);
      setSearchHits(null);
      setSearchAttempted(false);
      return;
    }
    const reqSeq = ++searchRequestSeqRef.current;
    const tok = epochTrackerRef.current.capture();
    setSearchOpen(true);
    setSearchStatus("loading");
    setSearchError(null);

    if (effectiveScope === "workspace") {
      try {
        const res = await dispatch(null, {
          command: "workspace_object_search",
          params: {
            workspace_id: tok.workspaceId,
            query: q,
            types: null,
            limit: 15,
          },
        });
        if (
          reqSeq !== searchRequestSeqRef.current ||
          !epochTrackerRef.current.accepts(tok)
        ) {
          return;
        }
        if (res.ok && res.data && typeof res.data === "object") {
          const report = res.data as WorkspaceObjectSearchReportDto;
          setWorkspaceSearchResult({
            workspace_id: report.workspace_id ?? tok.workspaceId,
            query: report.query ?? q,
            total_hits: typeof report.total_hits === "number" ? report.total_hits : 0,
            groups: Array.isArray(report.groups) ? report.groups : [],
            degraded_sources: Array.isArray(report.degraded_sources)
              ? report.degraded_sources
              : [],
          });
          setSearchStatus("ready");
        } else {
          setWorkspaceSearchResult(null);
          setSearchError(formatHumanErrorText(res.error ?? "ENV_UNAVAILABLE", locale));
          setSearchStatus("error");
        }
      } catch (err) {
        if (
          reqSeq !== searchRequestSeqRef.current ||
          !epochTrackerRef.current.accepts(tok)
        ) {
          return;
        }
        setWorkspaceSearchResult(null);
        setSearchError(
          formatHumanErrorText(
            err instanceof Error ? err.message : String(err ?? ""),
            locale
          )
        );
        setSearchStatus("error");
      }
      return;
    }

    setSearchAttempted(true);
    try {
      const res = await dispatch(projectDir.trim() || null, {
        command: "project_search",
        params: { query: q },
      });
      if (
        reqSeq !== searchRequestSeqRef.current ||
        !epochTrackerRef.current.accepts(tok)
      ) {
        return;
      }
      if (res.ok && res.data && typeof res.data === "object" && "hits" in res.data) {
        setSearchHits((res.data as { hits: SearchHitDto[] }).hits);
        setSearchStatus("ready");
      } else if (!res.ok) {
        setSearchHits([]);
        setSearchError(formatHumanErrorText(res.error ?? "ENV_UNAVAILABLE", locale));
        setSearchStatus("error");
      } else {
        setSearchHits([]);
        setSearchStatus("ready");
      }
    } catch (err) {
      if (
        reqSeq !== searchRequestSeqRef.current ||
        !epochTrackerRef.current.accepts(tok)
      ) {
        return;
      }
      setSearchHits([]);
      setSearchError(
        formatHumanErrorText(err instanceof Error ? err.message : String(err ?? ""), locale)
      );
      setSearchStatus("error");
    }
  };

  const handleSelectWorkspaceSearchHit = (hit: WorkspaceSearchHitDto) => {
    setSearchOpen(false);
    setFocusedWorkspaceObjectId(hit.stable_id);
    let targetGlobalView: GlobalViewId | null = null;
    switch (hit.object_type) {
      case "project": {
        const matched = workspaceProjects.find(
          (p) => p.project_id === hit.stable_id || p.name === hit.display_name
        );
        if (matched?.root_path) {
          openProjectDir(matched.root_path, "overview");
        } else {
          targetGlobalView = "projects";
          setLocation({ kind: "global", view: "projects" });
        }
        break;
      }
      case "application":
        targetGlobalView = "apps";
        setLocation({ kind: "global", view: "apps" });
        break;
      case "container":
        targetGlobalView = "containers";
        setLocation({ kind: "global", view: "containers" });
        break;
      case "template":
        targetGlobalView = "templates";
        setLocation({ kind: "global", view: "templates" });
        break;
      case "agent":
        targetGlobalView = "agents";
        setLocation({ kind: "global", view: "agents" });
        break;
      case "server":
        targetGlobalView = "servers";
        setLocation({ kind: "global", view: "servers" });
        break;
      case "task":
        targetGlobalView = "tasks";
        setLocation({ kind: "global", view: "tasks" });
        break;
      case "workflow":
        targetGlobalView = "workflows";
        setLocation({ kind: "global", view: "workflows" });
        break;
    }
    if (typeof window !== "undefined") {
      const emitFocus = () => {
        window.dispatchEvent(
          new CustomEvent("wpmmcc:focus-workspace-object", {
            detail: {
              stableId: hit.stable_id,
              objectType: hit.object_type,
              view: targetGlobalView,
            },
          })
        );
      };
      emitFocus();
      window.setTimeout(emitFocus, 0);
    }
  };

  const handleSelectProjectSearchHit = (hit: SearchHitDto) => {
    setSearchOpen(false);
    if (!projectDir.trim()) return;
    if (hit.kind === "issue") {
      setLocation({ kind: "project", view: "issues" });
    } else if (hit.kind === "board_card" || hit.kind === "card") {
      setLocation({ kind: "project", view: "board" });
    } else {
      setLocation({ kind: "project", view: "overview" });
    }
  };

  const handleExecutePaletteItem = (item: PaletteItem) => {
    switch (item.action.kind) {
      case "global":
        setLocation({ kind: "global", view: item.action.view });
        break;
      case "project_view":
        setLocation({ kind: "project", view: item.action.view });
        break;
      case "select_project":
        openProjectDir(item.action.projectDir, "overview");
        break;
      case "open_wizard":
        setWizardOpen(true);
        break;
      case "refresh_doctor":
        void loadDiagnostics();
        break;
      case "toggle_locale":
        toggleLocale();
        break;
    }
  };

  const ownerDegraded = Boolean(
    ownerError ||
      (ownerStatus &&
        (ownerStatus.state === "error" ||
          ownerStatus.state === "recovering" ||
          ownerStatus.safe_mode))
  );
  const ownerStatusReason = ownerError ?? ownerStatus?.last_error ?? ownerStatus?.state ?? null;

  return (
    <>
      <AppChrome
        activeGlobal={location.kind === "global" ? location.view : null}
        inProjectWorkspace={location.kind === "project"}
        isOrgWorkspace={isOrgWorkspace}
        l3PendingCount={l3PendingCount}
        openIssuesCount={openIssuesCount}
        cloudLoggedIn={cloudLoggedIn}
        runningServicesCount={runningServices.length}
        ownerDegraded={ownerDegraded}
        ownerStatusReason={ownerStatusReason}
        engineHealthState={engineHealthState}
        engineHealthDetail={engineHealthDetail}
        lastHealthCheckedAt={lastHealthCheckedAt}
        profileLabel={profileInfo?.profile_name ?? ""}
        lastBusEvent={lastBusEvent}
        onSelectGlobal={(view: GlobalViewId) => setLocation({ kind: "global", view })}
        onOpenHealthDiagnostics={() => {
          setSettingsTab("advancedDiag");
          setLocation({ kind: "global", view: "settings" });
        }}
        onOpenL3Queue={() => {
          if (location.kind === "project" && projectDir.trim()) {
            setLocation({ kind: "project", view: "safety" });
            return;
          }
          setLocation({ kind: "global", view: "home" });
        }}
        onToggleRunningServices={() => setLocation({ kind: "global", view: "containers" })}
        onToggleLocale={toggleLocale}
        sidePanel={
          location.kind === "global" ? (
            <GlobalSidePanel
              activeGlobal={location.view}
              isOrgWorkspace={isOrgWorkspace}
              projects={workspaceProjects}
              activeProjectDir={projectDir}
              onSelectGlobal={(view) => setLocation({ kind: "global", view })}
              onSelectProject={(dir) => openProjectDir(dir, "overview")}
              onOpenWizard={() => setWizardOpen(true)}
              onAddExisting={() => void handleBrowseProject()}
              onRefresh={() => void loadDiagnostics()}
              onReindexProject={(dir) => void handleReindexProjects(dir)}
              onDeleteProject={(proj) => handleOpenDeleteModal(proj)}
            />
          ) : (
            <ProjectMenuRail
              activeProject={activeProject}
              projectDir={projectDir}
              projects={workspaceProjects}
              activeView={location.view}
              openIssuesCount={openIssuesCount}
              l3PendingCount={projectL3PendingCount}
              runningServicesCount={
                activeProject
                  ? runningServices.filter((s) => s.project_id === activeProject.project_id)
                      .length
                  : 0
              }
              onBackToHome={() => setLocation({ kind: "global", view: "home" })}
              onSelectProject={(dir) => openProjectDir(dir, "overview")}
              onSelectView={(view) => setLocation({ kind: "project", view })}
              onReindexProject={(dir) => void handleReindexProjects(dir)}
              onDeleteProject={(proj) => handleOpenDeleteModal(proj)}
            />
          )
        }
        topBar={
          <TopBar
            location={location}
            activeProject={activeProject}
            projectDir={projectDir}
            searchQuery={searchQuery}
            onSearchQueryChange={(q) => {
              setSearchQuery(q);
              if (!q.trim()) {
                searchRequestSeqRef.current += 1;
                setSearchOpen(false);
                setSearchStatus("idle");
                setSearchError(null);
                setWorkspaceSearchResult(null);
                setSearchHits(null);
                setSearchAttempted(false);
              }
            }}
            onSearch={(overrideScope) => void handleSearch(overrideScope)}
            searchScope={searchScope}
            onSearchScopeChange={setSearchScope}
            searchOpen={searchOpen}
            onSearchOpenChange={setSearchOpen}
            searchStatus={searchStatus}
            searchError={searchError}
            workspaceSearchResult={workspaceSearchResult}
            projectSearchHits={workspaceSearchHits ?? []}
            onSelectWorkspaceSearchHit={handleSelectWorkspaceSearchHit}
            onSelectProjectSearchHit={handleSelectProjectSearchHit}
            onOpenTimeMachine={() => setLocation({ kind: "project", view: "safety" })}
            onNavigateProjectView={(view) => setLocation({ kind: "project", view })}
            onOpenWizard={() => setWizardOpen(true)}
            onRefreshDoctor={() => void loadDiagnostics()}
            onOpenPalette={() => setPaletteOpen(true)}
            workspaces={fadeWorkspaces}
            activeWorkspace={activeFadeWorkspace}
            workspaceAlerts={workspaceAlerts}
            workspaceTaskCount={fadeWorkspaceTaskCount}
            onSwitchWorkspace={(wsId) => void handleSwitchFadeWorkspace(wsId)}
            onOpenConnectOrgModal={() => {
              setConnectOrgError(null);
              setConnectOrgModalOpen(true);
            }}
            onDisconnectWorkspace={(wsId, mode) => void handleDisconnectOrgWorkspace(wsId, mode)}
            onOpenTasksCenter={() => setLocation({ kind: "global", view: "tasks" })}
            onOpenAccountView={() => setLocation({ kind: "global", view: "account" })}
          />
        }
        topBanners={
          <>
        {vaultResumePrompt && (
          <div
            data-testid="vault-resume-banner"
            className="flex flex-wrap items-center justify-between gap-2 border-b border-emerald-300 bg-emerald-50 px-6 py-2 text-xs text-emerald-950"
          >
            <div className="flex items-center gap-2 font-medium">
              <CheckCircle2 className="h-4 w-4 shrink-0 text-emerald-600" />
              <span>
                {t("vaultUnlockedResumePrompt", { action: vaultResumePrompt.label })}
              </span>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                data-testid="vault-resume-dismiss-btn"
                onClick={() => setVaultResumePrompt(null)}
                className="rounded-lg border border-emerald-300 bg-white px-2.5 py-1 text-[11px] font-medium text-emerald-900 hover:bg-emerald-100"
              >
                {t("vaultResumeDismissBtn")}
              </button>
              <button
                type="button"
                data-testid="vault-resume-confirm-btn"
                onClick={() => {
                  const op = vaultResumePrompt;
                  setVaultResumePrompt(null);
                  void op.action();
                }}
                className="rounded-lg bg-emerald-600 px-3 py-1 text-[11px] font-semibold text-white hover:bg-emerald-700"
              >
                {t("vaultResumeConfirmBtn")}
              </button>
            </div>
          </div>
        )}
        {workspaceStatusBannerKey && (
          <div
            data-testid="fade-workspace-status-banner"
            className="flex items-center gap-2 border-b border-amber-300 bg-amber-50 px-6 py-2 text-xs font-medium text-amber-950"
          >
            <ShieldAlert className="h-4 w-4 shrink-0 text-amber-700" />
            <span>{t(workspaceStatusBannerKey)}</span>
          </div>
        )}

        {vaultStatus && !vaultStatus.unlocked && (
          <div
            data-testid="vault-locked-banner"
            className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-300 bg-amber-50 px-6 py-2 text-xs text-amber-950"
          >
            <div className="flex items-center gap-2 font-medium">
              <Lock className="h-4 w-4 shrink-0 text-amber-700" />
              <span>
                {t("vaultStatusLabel")}: {t("vaultStatusLocked")}
                {vaultModalErrorCode === "KEYRING_UNAVAILABLE"
                  ? ` — ${t("vaultKeyringUnavailableHint")}`
                  : ""}
              </span>
            </div>
            <button
              type="button"
              data-testid="vault-banner-unlock-btn"
              onClick={() => {
                setVaultModalMode(
                  vaultStatus.master_password_configured ? "unlock" : "set_password"
                );
                setVaultModalOpen(true);
              }}
              className="rounded-lg bg-slate-900 px-3 py-1 text-[11px] font-semibold text-white hover:bg-slate-800"
            >
              {vaultStatus.master_password_configured
                ? t("vaultUnlockBtn")
                : t("vaultSetPasswordBtn")}
            </button>
          </div>
        )}

        {/* A5: Owner Supervisor Banner (error / recovering / safe_mode / ownerError) */}
        {(ownerError ||
          (ownerStatus &&
            (ownerStatus.state === "error" ||
              ownerStatus.state === "recovering" ||
              ownerStatus.safe_mode))) && (
          <div
            data-testid="owner-supervisor-banner"
            className={`flex flex-wrap items-center justify-between gap-2 border-b px-6 py-2.5 text-xs ${
              ownerStatus?.state === "error" || ownerError
                ? "border-rose-200 bg-rose-50 text-rose-900"
                : "border-amber-200 bg-amber-50 text-amber-950"
            }`}
          >
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex flex-wrap items-center gap-2 font-semibold">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>
                  {ownerStatus?.state === "error"
                    ? t("ownerSupervisorErrorTitle")
                    : ownerStatus?.state === "recovering"
                      ? t("ownerSupervisorRecoveringTitle")
                      : ownerStatus?.safe_mode
                        ? t("ownerSupervisorSafeModeTitle")
                        : ownerError}
                </span>
                {ownerStatus && (
                  <span className="rounded bg-white/80 px-1.5 py-0.5 font-mono text-[10px]">
                    {t("ownerSupervisorRestartsMeta", {
                      count: ownerStatus.recent_restarts,
                      max: ownerStatus.max_restarts_per_window,
                    })}
                  </span>
                )}
              </div>
              {(ownerStatus?.last_error || ownerError) && (
                <div data-testid="owner-error-banner" className="break-all text-[11px] opacity-90">
                  {ownerStatus?.last_error ?? ownerError}
                </div>
              )}
            </div>
            <div className="flex shrink-0 flex-wrap items-center gap-1.5">
              <button
                type="button"
                data-testid="owner-restart-btn"
                disabled={restartingOwner}
                onClick={() => void handleRestartOwner(false)}
                className="rounded-lg bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-slate-800 disabled:opacity-50"
              >
                {restartingOwner ? t("ownerRestartingEllipsis") : t("ownerRestartBtn")}
              </button>
              <button
                type="button"
                data-testid="owner-restart-safe-btn"
                disabled={restartingOwner}
                onClick={() => void handleRestartOwner(true)}
                className="rounded-lg border border-amber-400 bg-white px-2.5 py-1 text-[11px] font-medium text-amber-900 hover:bg-amber-100 disabled:opacity-50"
              >
                {t("ownerRestartSafeBtn")}
              </button>
              <button
                type="button"
                data-testid="owner-fallback-diag-btn"
                disabled={exportingFallbackDiag}
                onClick={() => void handleExportFallbackDiagnostics()}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-700 hover:bg-slate-100 disabled:opacity-50"
              >
                {t("ownerFallbackDiagBtn")}
              </button>
            </div>
          </div>
        )}

        {/* B3: Untrusted External-Origin Project Banner */}
        {location.kind === "project" && activeProject && activeProject.exec_trusted_by_human === false && (
          <div
            data-testid="untrusted-project-banner"
            className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-300 bg-amber-50 px-6 py-2.5 text-xs text-amber-950"
          >
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex items-center gap-1.5 font-semibold text-amber-900">
                <ShieldAlert className="h-4 w-4 shrink-0 text-amber-600" />
                <span>{t("untrustedProjectBannerTitle")}</span>
              </div>
              <p className="text-[11px] text-amber-900">
                {t("untrustedProjectBannerDesc", {
                  origin: activeProject.origin ?? "external",
                })}
              </p>
            </div>
            <button
              type="button"
              data-testid="trust-project-btn"
              onClick={() => setTrustModalOpen(true)}
              className="shrink-0 rounded-lg bg-amber-600 px-3 py-1.5 text-[11px] font-semibold text-white hover:bg-amber-700"
            >
              {t("trustProjectBtn")}
            </button>
          </div>
        )}

        {diagMessage && (
          <div
            data-testid="diag-message"
            className="flex items-center justify-between gap-2 border-b border-emerald-200 bg-emerald-50/90 px-4 py-1.5 text-xs text-emerald-900"
          >
            <span className="truncate">{diagMessage}</span>
            <button
              type="button"
              onClick={() => setDiagMessage(null)}
              aria-label={t("close")}
              className="rounded p-0.5 text-emerald-700 hover:bg-emerald-100"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
          </>
        }
      >
        {location.kind === "global" ? (
          <>
            {(location.view === "home" || location.view === "projects") && (
              <HomeView
                key={`${activeFadeWorkspace.workspace_id}:${location.view}`}
                mode={location.view === "projects" ? "projects" : "workbench"}
                activeWorkspace={activeFadeWorkspace}
                projects={workspaceProjects}
                hasActiveProject={Boolean(projectDir.trim())}
                searchHits={workspaceSearchHits ?? []}
                searchAttempted={searchAttempted}
                setupCheck={setupCheck}
                setupCheckLoading={setupCheckLoading}
                mirrorProbing={mirrorProbing}
                onRefreshSetupCheck={() => void loadSetupCheck(false)}
                onProbeMirrors={() => void loadSetupCheck(true)}
                onNavigateSetupAction={navigateSetupAction}
                onClearSearch={() => {
                  setSearchHits(null);
                  setSearchAttempted(false);
                }}
                onOpenProject={(dir) => openProjectDir(dir, "overview")}
                onOpenProjectDelivery={(dir) => openProjectDir(dir, "delivery")}
                onOpenWizard={() => setWizardOpen(true)}
                onOpenGitImport={() => {
                  setWizardPrefill({ mode: "git" });
                  setWizardOpen(true);
                }}
                onOpenConnectOrgModal={() => {
                  setConnectOrgError(null);
                  setConnectOrgModalOpen(true);
                }}
                onAddExisting={() => void handleBrowseProject()}
                onGoGlobal={(view) => setLocation({ kind: "global", view })}
                onOpenProjectSafety={() => setLocation({ kind: "project", view: "safety" })}
              />
            )}

            {location.view === "apps" && (
              <FadeAppsCenterView
                key={activeFadeWorkspace.workspace_id}
                activeWorkspace={activeFadeWorkspace}
                refreshToken={refreshToken}
                prefillTemplateId={appsPrefillTemplateId}
                onClearPrefillTemplate={() => setAppsPrefillTemplateId(null)}
                onProjectsChanged={() => void loadProjects()}
                onOpenProjectDir={(dir) => openProjectDir(dir, "overview")}
                projects={workspaceProjects}
                focusId={focusedWorkspaceObjectId}
              />
            )}

            {location.view === "org_admin" && (
              <FadeOrgAdminView
                key={activeFadeWorkspace.workspace_id}
                activeWorkspace={activeFadeWorkspace}
                memberGrant={activeMemberGrant}
                onWorkspaceChanged={() => void loadFadeWorkspaceState()}
              />
            )}

            {location.view === "tasks" && (
              <FadeTasksCenterView
                key={activeFadeWorkspace.workspace_id}
                activeWorkspace={activeFadeWorkspace}
                refreshToken={refreshToken}
                projects={workspaceProjects}
                installTaskPrefill={installTask}
                onOpenBoard={(dir) => openProjectDir(dir, "board")}
                onOpenContinuation={(ticket) => {
                  setContinuationTicket(ticket);
                  setAutoHandedOffAgent(null);
                  setContinuationModalOpen(true);
                }}
              />
            )}

            {location.view === "templates" && (
              <TemplatesView
                key={activeFadeWorkspace.workspace_id}
                activeWorkspace={activeFadeWorkspace}
                onInstallTemplateToApps={(tplId) => {
                  setAppsPrefillTemplateId(tplId);
                  setLocation({ kind: "global", view: "apps" });
                }}
                projectDir={projectDir}
                projects={workspaceProjects}
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                onSelectProjectDir={(dir) => openProjectDir(dir, "overview")}
                onProjectsChanged={() => void loadProjects()}
                onOpenWizard={() => {
                  setWizardPrefill(null);
                  setWizardOpen(true);
                }}
                onUseTemplateInWizard={(prefill) => {
                  setWizardPrefill(prefill);
                  setWizardOpen(true);
                }}
                onUseGitHubRepository={(gitUrl) => {
                  setWizardPrefill({ mode: "git", gitUrl, openEnvironment: true });
                  setWizardOpen(true);
                }}
                onNavigateToSafety={() => {
                  if (projectDir.trim()) {
                    setLocation({ kind: "project", view: "safety" });
                  }
                }}
              />
            )}

            {location.view === "workflows" && (
              <WorkflowsView
                key={activeFadeWorkspace.workspace_id}
                activeWorkspace={activeFadeWorkspace}
                refreshToken={refreshToken}
                focusId={focusedWorkspaceObjectId}
              />
            )}

            {location.view === "containers" && (
              <ContainersView
                key={activeFadeWorkspace.workspace_id}
                projects={workspaceProjects}
                activeProjectDir={projectDir}
                activeWorkspace={activeFadeWorkspace}
                focusId={focusedWorkspaceObjectId}
                refreshToken={refreshToken}
                dockerStatus={hwReport?.docker_status ?? null}
                onCreateProject={() => {
                  setWizardPrefill({ mode: "none", openEnvironment: true });
                  setWizardOpen(true);
                }}
                onOpenEngineSettings={() => navigateSetupAction("machine:docker")}
                onOpenServers={() => setLocation({ kind: "global", view: "servers" })}
                onGoServers={() => setLocation({ kind: "global", view: "servers" })}
                runningServices={runningServices}
                stoppingServices={stoppingAllServices}
                servicesNotice={servicesNotice}
                servicesError={servicesError}
                onStopAllServices={() => void handleStopAllRunningServices()}
                onSelectProjectDir={(dir) => openProjectDir(dir, "environment")}
              />
            )}

            {location.view === "servers" && (
              <ServersView
                key={activeFadeWorkspace.workspace_id}
                projectDir={projectDir}
                refreshToken={refreshToken}
                activeWorkspace={activeFadeWorkspace}
                focusId={focusedWorkspaceObjectId}
                onGoContainers={() => setLocation({ kind: "global", view: "containers" })}
              />
            )}

            {location.view === "agents" && (
              <AgentsView
                key={activeFadeWorkspace.workspace_id}
                projectDir={projectDir}
                refreshToken={refreshToken}
                tools={hwReport?.tools ?? []}
                probingTools={loading}
                onProbeTools={() => void loadDiagnostics()}
              />
            )}

            {location.view === "account" && (
              <AccountView
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                onProjectsChanged={() => void loadProjects()}
                onOpenConnectOrgModal={() => {
                  setConnectOrgError(null);
                  setProbedOrgInfo(null);
                  setConnectOrgModalOpen(true);
                }}
              />
            )}

            {location.view === "settings" && (
              <SettingsView
                projectDir={projectDir}
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                hwReport={hwReport}
                setupCheck={setupCheck}
                setupCheckLoading={setupCheckLoading}
                mirrorProbing={mirrorProbing}
                machineTab={machineTab}
                onMachineTabChange={setMachineTab}
                onRefreshSetupCheck={() => void loadSetupCheck(false)}
                onProbeMirrors={() => void loadSetupCheck(true)}
                onNavigateSetupAction={navigateSetupAction}
                activeSettingsTab={settingsTab}
                onSettingsTabChange={setSettingsTab}
                runningServices={runningServices}
                stoppingServices={stoppingAllServices}
                servicesNotice={servicesNotice}
                servicesError={servicesError}
                onStopAllServices={() => void handleStopAllRunningServices()}
                onProfileChanged={() => void refreshProfileInfo()}
                ownerStatus={ownerStatus}
                ownerActionBusy={restartingOwner}
                diagBusy={exportingDiag}
                diagReport={diagReport}
                onRestartOwner={(safe) => void handleRestartOwner(safe)}
                onExportDiagnostics={() => void handleExportDiagnostics()}
                onSelectProjectDir={(dir) => openProjectDir(dir, "overview")}
                onProjectsChanged={() => void loadProjects()}
                renderDiagSummary={(rep) => <DiagnosticsExportSummary report={rep} />}
                vaultStatus={vaultStatus}
                onVaultStatusChanged={handleVaultStatusChanged}
                activeWorkspace={activeFadeWorkspace}
              />
            )}

            {location.view === "cli" && <CliView projectDir={projectDir} />}
          </>
        ) : (
          <ProjectViews
            view={location.view}
            projectDir={projectDir}
            activeProject={activeProject}
            activeWorkspace={activeFadeWorkspace}
            refreshToken={refreshToken}
            profileInfo={profileInfo}
            hwReport={hwReport}
            runningServices={runningServices}
            servicesError={servicesError}
            onSelectProjectDir={(dir) => openProjectDir(dir, "overview")}
            onProjectsChanged={() => void loadProjects()}
            onProfileChanged={() => void refreshProfileInfo()}
            onNavigateView={(view) => setLocation({ kind: "project", view })}
            onGoMachine={() => {
              setSettingsTab("localEnv");
              setMachineTab("hardware");
              setLocation({ kind: "global", view: "settings" });
            }}
            onGoGlobal={(view) => setLocation({ kind: "global", view })}
            onOpenWizard={() => setWizardOpen(true)}
            onOpenTrustModal={() => setTrustModalOpen(true)}
            onBackToHome={() => setLocation({ kind: "global", view: "home" })}
            onRequestInstallTask={(dir, serviceId) => {
              setInstallTask({ projectDir: dir, serviceId });
              setLocation({ kind: "global", view: "tasks" });
            }}
          />
        )}
      </AppChrome>

      <CommandPalette
        open={paletteOpen}
        hasActiveProject={Boolean(projectDir.trim())}
        isOrgWorkspace={isOrgWorkspace}
        projects={workspaceProjects.map((p) => ({ root_path: p.root_path, name: p.name }))}
        onClose={() => setPaletteOpen(false)}
        onExecute={handleExecutePaletteItem}
      />

      {wizardOpen && (
        <div
          data-testid="wizard-modal"
          className="fixed inset-0 z-40 flex items-center justify-center bg-ink-950/50 p-4 backdrop-blur-[1px]"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) {
              setWizardOpen(false);
              setWizardPrefill(null);
            }
          }}
        >
          <div className="flex max-h-[90vh] w-full max-w-4xl flex-col overflow-hidden rounded-2xl border border-ink-200 bg-white shadow-2xl animate-soft-in">
            <div className="flex items-center justify-between border-b border-ink-100 px-5 py-3.5">
              <div>
                <h3 className="text-sm font-semibold text-ink-900">
                  {t("shellWizardModalTitle")}
                </h3>
                <p className="mt-0.5 text-xs text-ink-500">{t("shellWizardModalSubtitle")}</p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setWizardOpen(false);
                  setWizardPrefill(null);
                }}
                aria-label={t("close")}
                className="rounded-lg p-1.5 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="min-h-0 flex-1 overflow-y-auto p-5">
              <OverviewTab
                sections={["wizard"]}
                projectDir=""
                refreshToken={refreshToken}
                profileInfo={profileInfo}
                hwReport={hwReport}
                wizardPrefill={wizardPrefill}
                onRequestInstallTask={(repository) => {
                  setInstallTask({ repository });
                  setLocation({ kind: "global", view: "tasks" });
                  setWizardOpen(false);
                  setWizardPrefill(null);
                }}
                onSelectProjectDir={(dir) => {
                  setWizardOpen(false);
                  setWizardPrefill(null);
                  openProjectDir(dir, wizardPrefill?.openEnvironment ? "environment" : "overview");
                }}
                onProjectsChanged={() => void loadProjects()}
                onProfileChanged={() => void refreshProfileInfo()}
              />
            </div>
          </div>
        </div>
      )}

      {deleteModalOpen && projectToDelete && (
        <div
          data-testid="project-delete-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/55 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-5 shadow-2xl">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-2.5">
                <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-rose-100 text-rose-700">
                  <ShieldAlert className="h-5 w-5" />
                </div>
                <div>
                  <div className="text-[11px] font-semibold uppercase tracking-wide text-amber-700">
                    {t("confirmL3GateBadge")}
                  </div>
                  <h3 className="text-base font-bold text-slate-900">
                    {t("deleteProjectTitle")}
                  </h3>
                </div>
              </div>
              <button
                onClick={() => setDeleteModalOpen(false)}
                disabled={deletingProject}
                className="rounded-lg p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700"
                aria-label={t("deleteProjectCancelBtn")}
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="mt-3 text-xs leading-relaxed text-slate-600">
              {t("deleteProjectDesc")}
            </p>

            <div className="mt-3 space-y-1 rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 text-xs">
              <div className="font-semibold text-slate-900">{projectToDelete.name}</div>
              <div className="break-all font-mono text-[11px] text-slate-600">
                {projectToDelete.root_path}
              </div>
            </div>

            <label className="mt-3 flex cursor-pointer items-start gap-2 rounded-xl border border-rose-200 bg-rose-50/70 px-3 py-2.5 text-xs text-rose-900">
              <input
                type="checkbox"
                data-testid="project-delete-purge-checkbox"
                checked={purgeFiles}
                onChange={(e) => setPurgeFiles(e.target.checked)}
                disabled={deletingProject}
                className="mt-0.5 rounded border-rose-300 text-rose-600 focus:ring-rose-500"
              />
              <span className="font-medium">{t("deleteProjectPurgeLabel")}</span>
            </label>

            <label className="mt-2 flex cursor-pointer items-start gap-2 rounded-xl border border-amber-200 bg-amber-50/70 px-3 py-2.5 text-xs text-amber-950">
              <input
                type="checkbox"
                data-testid="project-delete-volumes-checkbox"
                checked={deleteVolumes}
                onChange={(e) => setDeleteVolumes(e.target.checked)}
                disabled={deletingProject}
                className="mt-0.5 rounded border-amber-300 text-amber-700 focus:ring-amber-500"
              />
              <span className="font-medium">{t("deleteProjectVolumesLabel")}</span>
            </label>

            {deleteError && (
              <div data-testid="project-delete-error" className="mt-3 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2 text-xs text-rose-700">
                {deleteError}
              </div>
            )}

            <div className="mt-5 flex items-center justify-end gap-2 text-xs">
              <button
                data-testid="project-delete-cancel-btn"
                onClick={() => setDeleteModalOpen(false)}
                disabled={deletingProject}
                className="rounded-lg border border-slate-200 bg-white px-3.5 py-2 font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-50"
              >
                {t("deleteProjectCancelBtn")}
              </button>
              <button
                data-testid="project-delete-confirm-btn"
                onClick={() => void handleConfirmDeleteProject()}
                disabled={deletingProject}
                className="rounded-lg bg-rose-600 px-4 py-2 font-semibold text-white hover:bg-rose-700 disabled:opacity-50"
              >
                {deletingProject ? "..." : t("deleteProjectConfirmBtn")}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* K30 / B5: Cloud Auth Callback & DeepLink Human Confirmation Modal (Zero Silent Login) */}
      <ConfirmL3Modal
        open={pendingAuthConfirm !== null}
        title={t("cloudAuthConfirmTitle")}
        description={t("cloudAuthConfirmDesc")}
        targetSummary={
          pendingAuthConfirm
            ? `${t("cloudAuthTargetApiLabel")}: ${pendingAuthConfirm.apiUrl}${
                pendingAuthConfirm.email ? ` · ${pendingAuthConfirm.email}` : ""
              }`
            : undefined
        }
        confirmLabel={t("cloudAuthConfirmBtn")}
        danger={
          pendingAuthConfirm
            ? !isOfficialCloudApiUrl(pendingAuthConfirm.apiUrl) ||
              pendingAuthConfirm.source === "deeplink_legacy"
            : false
        }
        busy={authConfirmBusy}
        confirmDisabled={
          pendingAuthConfirm
            ? !isOfficialCloudApiUrl(pendingAuthConfirm.apiUrl) && !authNonOfficialConfirmed
            : true
        }
        onCancel={() => {
          setPendingAuthConfirm(null);
          setAuthConfirmError(null);
        }}
        onConfirm={() => void handleConfirmCloudAuth()}
      >
        {pendingAuthConfirm && (
          <div className="space-y-2 text-xs">
            <div className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-[11px] text-slate-700">
              {pendingAuthConfirm.source === "loopback"
                ? t("cloudAuthSourceLoopback")
                : pendingAuthConfirm.source === "deeplink_code"
                  ? t("cloudAuthSourceDeeplinkCode")
                  : t("cloudAuthSourceDeeplinkLegacy")}
            </div>

            {!isOfficialCloudApiUrl(pendingAuthConfirm.apiUrl) && (
              <div
                data-testid="cloud-auth-nonofficial-warning"
                className="space-y-2 rounded-xl border border-rose-300 bg-rose-50 p-2.5 text-[11px] text-rose-900"
              >
                <div className="flex items-start gap-1.5 font-semibold">
                  <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-600" />
                  <span>{t("cloudAuthNonOfficialWarn")}</span>
                </div>
                <label className="flex cursor-pointer items-start gap-2 font-medium">
                  <input
                    type="checkbox"
                    data-testid="cloud-auth-nonofficial-checkbox"
                    checked={authNonOfficialConfirmed}
                    onChange={(e) => setAuthNonOfficialConfirmed(e.target.checked)}
                    className="mt-0.5 rounded border-rose-300 text-rose-600"
                  />
                  <span>{t("cloudAuthNonOfficialCheckbox")}</span>
                </label>
              </div>
            )}

            {pendingAuthConfirm.existingAccountEmail && (
              <div
                data-testid="cloud-auth-replace-warning"
                className="rounded-xl border border-amber-300 bg-amber-50 px-2.5 py-2 text-[11px] font-medium text-amber-950"
              >
                {t("cloudAuthReplaceAccountWarn", {
                  email: pendingAuthConfirm.existingAccountEmail,
                })}
              </div>
            )}

            {authConfirmError && (
              <div className="rounded-lg border border-rose-200 bg-rose-50 px-2.5 py-1.5 text-[11px] text-rose-800">
                {authConfirmError}
              </div>
            )}
          </div>
        )}
      </ConfirmL3Modal>

      {/* B3: Trust External Project Confirmation Modal */}
      <ConfirmL3Modal
        open={trustModalOpen && activeProject !== null}
        title={t("trustProjectConfirmTitle")}
        description={t("trustProjectConfirmDesc")}
        targetSummary={
          activeProject
            ? `${activeProject.name} (${activeProject.origin ?? "external"}) · ${activeProject.root_path}`
            : undefined
        }
        confirmLabel={t("trustProjectBtn")}
        busy={trustBusy}
        onCancel={() => setTrustModalOpen(false)}
        onConfirm={() => void handleConfirmTrustProject()}
      />

      {connectOrgModalOpen && (
        <div
          data-testid="connect-org-modal"
          className="fixed inset-0 z-50 flex items-center justify-center bg-ink-950/55 p-4 backdrop-blur-[1px]"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-lg space-y-3 rounded-2xl border border-ink-200 bg-white p-5 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-ink-900">{t("fadeWsConnectOrgBtn")}</h3>
              <button
                type="button"
                onClick={() => setConnectOrgModalOpen(false)}
                aria-label={t("close")}
                className="rounded-lg p-1 text-ink-400 hover:bg-ink-100 hover:text-ink-700"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {/* U14 Dual-Mode Tabs: Invite Code vs Existing Member Account */}
            <div className="grid grid-cols-2 gap-1.5 rounded-xl bg-ink-100/80 p-1 text-xs">
              <button
                type="button"
                data-testid="connect-org-mode-invite"
                onClick={() => {
                  setConnectOrgMode("invite");
                  setConnectOrgError(null);
                }}
                className={`rounded-lg px-3 py-1.5 font-medium transition ${
                  connectOrgMode === "invite"
                    ? "bg-white text-ink-900 shadow-sm"
                    : "text-ink-600 hover:text-ink-900"
                }`}
              >
                {t("fadeWsModeInvite")}
              </button>
              <button
                type="button"
                data-testid="connect-org-mode-login"
                onClick={() => {
                  setConnectOrgMode("login");
                  setConnectOrgError(null);
                }}
                className={`rounded-lg px-3 py-1.5 font-medium transition ${
                  connectOrgMode === "login"
                    ? "bg-white text-ink-900 shadow-sm"
                    : "text-ink-600 hover:text-ink-900"
                }`}
              >
                {t("fadeWsModeLogin")}
              </button>
            </div>

            <div className="space-y-2.5 text-xs">
              {connectOrgMode === "invite" && (
                <div className="text-[11px] font-medium text-ink-600">
                  {t("fadeWsInviteStep1Label")}
                </div>
              )}

              <div className="flex gap-2">
                <input
                  data-testid="connect-org-url-input"
                  type="text"
                  value={connectOrgUrl}
                  onChange={(e) => {
                    setConnectOrgUrl(e.target.value);
                    setConnectOrgError(null);
                  }}
                  placeholder={t("fadeWsOrgUrlPlaceholder")}
                  className="flex-1 rounded-lg border border-ink-200 px-3 py-2 font-mono text-xs"
                />
                <button
                  type="button"
                  data-testid="connect-org-probe-btn"
                  disabled={connectOrgProbing || !normalizedConnectOrgUrl}
                  onClick={() => void handleProbeOrgInfo()}
                  className="shrink-0 rounded-lg border border-ink-200 bg-ink-50 px-3 py-2 font-medium text-ink-800 hover:bg-ink-100 disabled:opacity-50"
                >
                  {connectOrgProbing ? t("fadeWsProbeOrgBusy") : t("fadeWsProbeOrgBtn")}
                </button>
              </div>

              {verifiedOrgForCurrentUrl && (
                <div
                  data-testid="connect-org-verified-identity"
                  className="space-y-1.5 rounded-xl border border-emerald-200 bg-emerald-50/70 p-3 text-[11px] text-emerald-950"
                >
                  <div className="flex items-center justify-between gap-2 font-semibold">
                    <span className="inline-flex items-center gap-1.5">
                      <CheckCircle2 className="h-3.5 w-3.5 text-emerald-700" />
                      <span>{t("fadeWsVerifiedOrgTitle")}</span>
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] font-medium ${
                        verifiedOrgForCurrentUrl.license_active
                          ? "bg-emerald-100 text-emerald-900"
                          : "bg-amber-100 text-amber-900"
                      }`}
                    >
                      {verifiedOrgForCurrentUrl.license_active
                        ? t("fadeWsVerifiedOrgLicenseOk")
                        : t("fadeWsVerifiedOrgLicenseWarn")}
                    </span>
                  </div>
                  <div>
                    <span className="text-emerald-800">{t("fadeWsVerifiedOrgName")}: </span>
                    <span className="font-semibold">
                      {verifiedOrgForCurrentUrl.organization_name ?? "-"}
                    </span>
                  </div>
                  <div className="font-mono">
                    <span className="text-emerald-800">{t("fadeWsVerifiedOrgInstance")}: </span>
                    <span>{verifiedOrgForCurrentUrl.org_instance_id}</span>
                  </div>
                  <div className="font-mono">
                    <span className="text-emerald-800">{t("fadeWsVerifiedOrgFingerprint")}: </span>
                    <span>{verifiedOrgForCurrentUrl.public_key_fingerprint}</span>
                  </div>
                  {!verifiedOrgForCurrentUrl.initialized && (
                    <div className="rounded bg-amber-100/80 px-2 py-1 text-amber-950">
                      {t("fadeWsVerifiedOrgUninitWarn")}
                    </div>
                  )}
                </div>
              )}

              {connectOrgMode === "invite" ? (
                <>
                  <div className="pt-1 text-[11px] font-medium text-ink-600">
                    {t("fadeWsInviteStep2Label")}
                  </div>
                  <div
                    data-testid="connect-org-invite-governed-hint"
                    className="rounded-lg border border-sky-200 bg-sky-50/80 px-2.5 py-1.5 text-[11px] text-sky-900"
                  >
                    {t("fadeWsInviteHandleGovernedHint")}
                  </div>
                  <input
                    data-testid="connect-org-invite-code-input"
                    type="text"
                    value={connectOrgInviteCode}
                    onChange={(e) => setConnectOrgInviteCode(e.target.value)}
                    placeholder={t("fadeWsInviteCodePlaceholder")}
                    className="w-full rounded-lg border border-ink-200 px-3 py-2 font-mono text-xs"
                  />
                  <input
                    data-testid="connect-org-login-input"
                    type="text"
                    value={connectOrgLogin}
                    onChange={(e) => setConnectOrgLogin(e.target.value)}
                    placeholder={t("fadeWsLoginHandleInvitePlaceholder")}
                    className="w-full rounded-lg border border-ink-200 px-3 py-2 text-xs"
                  />
                  <input
                    data-testid="connect-org-display-name-input"
                    type="text"
                    value={connectOrgDisplayName}
                    onChange={(e) => setConnectOrgDisplayName(e.target.value)}
                    placeholder={t("fadeWsDisplayNameOptionalPlaceholder")}
                    className="w-full rounded-lg border border-ink-200 px-3 py-2 text-xs"
                  />
                  <input
                    data-testid="connect-org-password-input"
                    type="password"
                    value={connectOrgPassword}
                    onChange={(e) => setConnectOrgPassword(e.target.value)}
                    placeholder={t("fadeWsNewPasswordPlaceholder")}
                    className="w-full rounded-lg border border-ink-200 px-3 py-2 text-xs"
                  />
                  <div className="text-[11px] text-ink-500">{t("fadeWsPasswordMinLenHint")}</div>
                </>
              ) : (
                <>
                  <input
                    data-testid="connect-org-login-input"
                    type="text"
                    value={connectOrgLogin}
                    onChange={(e) => setConnectOrgLogin(e.target.value)}
                    placeholder={t("fadeWsLoginHandlePlaceholder")}
                    className="w-full rounded-lg border border-ink-200 px-3 py-2 text-xs"
                  />
                  <input
                    data-testid="connect-org-password-input"
                    type="password"
                    value={connectOrgPassword}
                    onChange={(e) => setConnectOrgPassword(e.target.value)}
                    placeholder={t("fadeWsPasswordPlaceholder")}
                    className="w-full rounded-lg border border-ink-200 px-3 py-2 text-xs"
                  />
                </>
              )}

              {connectOrgError && (
                <div
                  data-testid="connect-org-error"
                  className="space-y-1.5 rounded-lg border border-rose-200 bg-rose-50 px-3 py-2.5 text-xs text-rose-900"
                >
                  <div className="font-semibold">{connectOrgError.summary}</div>
                  <div className="text-[11px] text-rose-800">{connectOrgError.unchangedNote}</div>
                  <div className="text-[11px] text-rose-800">{connectOrgError.nextStep}</div>
                  <details
                    data-testid="connect-org-error-details"
                    className="rounded border border-rose-200/80 bg-white/70 px-2 py-1 text-[10px] text-rose-900"
                  >
                    <summary className="cursor-pointer font-medium select-none">
                      {t("errorTechnicalDetailsLabel")}
                    </summary>
                    <div className="mt-1 flex items-center justify-between gap-2">
                      <code className="break-all font-mono">
                        {connectOrgError.technicalDetail}
                      </code>
                      <button
                        type="button"
                        onClick={() => {
                          if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
                            void navigator.clipboard
                              .writeText(connectOrgError.technicalDetail)
                              .catch(() => {});
                          }
                          setConnectOrgCopiedDetail(true);
                          window.setTimeout(() => setConnectOrgCopiedDetail(false), 1800);
                        }}
                        className="inline-flex shrink-0 items-center gap-1 rounded border border-rose-200 bg-white px-1.5 py-0.5 text-[10px] font-medium hover:bg-rose-50"
                      >
                        <Copy className="h-3 w-3" />
                        <span>
                          {connectOrgCopiedDetail ? t("errorCopiedNotice") : t("errorCopyDetailBtn")}
                        </span>
                      </button>
                    </div>
                  </details>
                </div>
              )}
            </div>
            <div className="flex justify-end gap-2 pt-2 text-xs">
              <button
                type="button"
                onClick={() => setConnectOrgModalOpen(false)}
                className="rounded-lg border border-ink-200 bg-white px-3 py-1.5 font-medium text-ink-700 hover:bg-ink-50"
              >
                {t("close")}
              </button>
              <button
                type="button"
                data-testid="connect-org-submit-btn"
                disabled={connectOrgBusy || connectOrgProbing}
                onClick={() => void handleConnectOrgSubmit()}
                className="rounded-lg bg-accent px-3.5 py-1.5 font-semibold text-white hover:bg-accent-strong disabled:opacity-50"
              >
                {connectOrgBusy
                  ? "..."
                  : connectOrgMode === "invite"
                    ? t("fadeWsAcceptInviteSubmit")
                    : t("fadeWsConnectSubmit")}
              </button>
            </div>
          </div>
        </div>
      )}

      <VaultUnlockModal
        open={vaultModalOpen}
        initialMode={vaultModalMode}
        vaultStatus={vaultStatus}
        errorCode={vaultModalErrorCode}
        pendingOperationLabel={pendingVaultResume?.label ?? null}
        onClose={() => {
          vaultDismissedRef.current = true;
          setVaultModalOpen(false);
        }}
        onSuccess={(nextStatus) => {
          vaultDismissedRef.current = false;
          setVaultStatus(nextStatus);
          setVaultModalErrorCode(null);
          if (pendingVaultResume) {
            setVaultResumePrompt(pendingVaultResume);
            setPendingVaultResume(null);
          }
          setRefreshToken((n) => n + 1);
        }}
      />

      <DeployContinuationModal
        open={continuationModalOpen}
        ticket={continuationTicket}
        workspaceId={activeFadeWorkspace.workspace_id}
        autoHandedOffAgent={autoHandedOffAgent}
        onClose={() => setContinuationModalOpen(false)}
        onAppCreated={() => {
          setContinuationModalOpen(false);
          setRefreshToken((n) => n + 1);
          void loadFadeWorkspaceState();
        }}
      />
    </>
  );
}
