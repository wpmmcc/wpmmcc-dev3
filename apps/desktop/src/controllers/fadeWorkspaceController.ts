import type { MessageKey } from "../i18n";
import { dispatch, type IndexedProjectDto, type SearchHitDto } from "../services/bridge";

export const PERSONAL_WORKSPACE_ID = "personal";

export type FadeWorkspaceType = "personal" | "organization";
export type FadeConnectionState =
  | "active_online"
  | "offline_lease_valid"
  | "offline_lease_expired"
  | "disconnected_locked"
  | "revoked_locked";
export type FadeLicenseState =
  | "not_applicable"
  | "active"
  | "cloud_unreachable_grace"
  | "expired_restricted";
export type FadeOrgRole = "owner" | "admin" | "developer" | "operator" | "tester" | "viewer";
export type TemplateMaturityTier = "T0" | "T1" | "T2" | "T3" | "T4";

export interface FadeWorkspaceDto {
  workspace_id: string;
  workspace_type: FadeWorkspaceType;
  display_name: string;
  organization_id?: string | null;
  org_instance_id?: string | null;
  org_server_url?: string | null;
  department_id?: string | null;
  active_member_id?: string | null;
  active_member_login?: string | null;
  active_role?: FadeOrgRole | null;
  device_id: string;
  connection_state: FadeConnectionState;
  license_state: FadeLicenseState;
  offline_allowed: boolean;
  offline_lease_expires_at?: string | null;
  policy_version: number;
  updated_at: string;
}

export interface FadeAssetEnvelopeDto {
  workspace_id: string;
  workspace_type: FadeWorkspaceType;
  organization_id?: string | null;
  asset_type: string;
  asset_id: string;
  display_name: string;
  owner_id: string;
  created_by: string;
  policy_version: number;
  host_id?: string | null;
  remote_only: boolean;
  export_allowed: boolean;
  created_at: string;
  updated_at: string;
}

export interface FadeOrgMemberGrantDto {
  member_id: string;
  org_instance_id: string;
  organization_id: string;
  login_handle: string;
  display_name: string;
  department_id?: string | null;
  role: FadeOrgRole;
  status: string;
  extra_actions: string[];
  denied_actions: string[];
  granted_project_ids: string[];
  export_authorized_project_ids: string[];
  granted_host_ids: string[];
  granted_app_ids: string[];
  authorized_device_ids: string[];
  policy_version: number;
  updated_at: string;
}

/** Exact 1:1 wire match with Rust `wpmmcc_protocol::FadeApplication` */
export interface FadeApplicationDto {
  envelope: FadeAssetEnvelopeDto;
  app_id: string;
  name: string;
  origin_kind: "direct_template" | "project_release" | string;
  source_template_id?: string | null;
  source_project_id?: string | null;
  source_project_root_path?: string | null;
  source_archive_path?: string | null;
  has_source_code: boolean;
  license_spdx: string;
  license_allows_modification: boolean;
  active_release_id?: string | null;
}

/** Exact 1:1 wire match with Rust `wpmmcc_protocol::FadeRelease` */
export interface FadeReleaseDto {
  envelope: FadeAssetEnvelopeDto;
  release_id: string;
  app_id: string;
  version: string;
  artifact_sha256: string;
  source_project_id?: string | null;
  source_checkpoint_id?: string | null;
  entrypoint_spec: string;
  default_port: number;
  notes: string;
}

/** Exact 1:1 wire match with Rust `wpmmcc_protocol::FadeDeployment` */
export interface FadeDeploymentDto {
  envelope: FadeAssetEnvelopeDto;
  deployment_id: string;
  app_id: string;
  release_id: string;
  previous_release_id?: string | null;
  target_host_id: string;
  host_port: number;
  driver_kind: string;
  runtime_state: string;
  business_health_state: string;
  runtime_pid?: number | null;
  access_url?: string | null;
  container_id?: string | null;
  attached_volume_ids: string[];
  last_health_checked_at?: string | null;
  last_error?: string | null;
}

/** Exact 1:1 wire match with Rust `wpmmcc_protocol::FadeAppUninstallPreview` */
export interface FadeAppUninstallPreviewDto {
  app_id: string;
  workspace_id: string;
  deployment_ids_to_remove: string[];
  host_ports_to_release: number[];
  retained_source_project_id?: string | null;
  retained_data_volume_ids: string[];
  impact_summary: string;
}

export interface FadeAppBackupRecordDto {
  format_version?: number;
  source_host_id?: string;
  backup_id: string;
  workspace_id: string;
  app_id: string;
  release_id: string;
  archive_path: string;
  sha256: string;
  created_at: string;
}

export interface FadeTemplateCatalogEntryDto {
  template_id: string;
  catalog_scope: string;
  organization_id?: string | null;
  resource_kind: string;
  name: string;
  version: string;
  license_spdx: string;
  has_stack_detected: boolean;
  has_generated_deploy_config: boolean;
  official_maintained: boolean;
  verifications: Array<{
    version: string;
    target_platform: string;
    real_install_succeeded: boolean;
    health_check_passed: boolean;
    verified_at: string;
  }>;
  summary: string;
}

export interface FadeEvaluatedTemplateDto {
  entry: FadeTemplateCatalogEntryDto;
  target_platform: string;
  effective_maturity: TemplateMaturityTier;
  allows_verified_one_click: boolean;
}

/** Exact 1:1 wire match with Rust `wpmmcc_protocol::FadeQueuedTask` */
export interface FadeQueuedTaskDto {
  task_id: string;
  pinned_workspace_id: string;
  pinned_organization_id?: string | null;
  pinned_member_id?: string | null;
  pinned_device_id: string;
  pinned_target_asset_id: string;
  pinned_policy_version: number;
  task_kind: string;
  execution_mode: string;
  title: string;
  status: string;
  progress_pct: number;
  error_code?: string | null;
  error_message?: string | null;
  result_summary?: string | null;
  created_at: string;
  updated_at: string;
}

export interface FadeWorkspaceAlertDto {
  alert_id: string;
  workspace_id: string;
  severity: "info" | "warn" | "error";
  message: string;
  created_at: string;
}

export interface FadeWorkspaceListReportDto {
  active_workspace_id: string;
  device_id: string;
  workspaces: FadeWorkspaceDto[];
  member_grants?: Record<string, FadeOrgMemberGrantDto>;
  assets?: FadeAssetEnvelopeDto[];
}

export interface FadeAppTargetDto {
  target_id: string;
  env_tier: "staging" | "production";
}

export interface FadeRetainedAppDataDto {
  app_id: string;
  deployment_id: string;
  app_name: string;
  template_id: string;
  release_id: string;
  release_version: string;
  artifact_sha256: string;
  host_port: number;
  project_id: string;
  volume_names: string[];
  retained_at: string;
}

export interface FadeAppListReportDto {
  remote_targets: FadeAppTargetDto[];
  remote_targets_available: boolean;
  workspace_id: string;
  applications: FadeApplicationDto[];
  releases: FadeReleaseDto[];
  deployments: FadeDeploymentDto[];
  backups: FadeAppBackupRecordDto[];
  retained_app_data: FadeRetainedAppDataDto[];
}

export function createDefaultPersonalWorkspace(): FadeWorkspaceDto {
  return {
    workspace_id: PERSONAL_WORKSPACE_ID,
    workspace_type: "personal",
    display_name: "Personal Workspace",
    organization_id: null,
    org_instance_id: null,
    org_server_url: null,
    department_id: null,
    active_member_id: null,
    active_member_login: null,
    active_role: null,
    device_id: "local-device",
    connection_state: "active_online",
    license_state: "not_applicable",
    offline_allowed: true,
    offline_lease_expires_at: null,
    policy_version: 1,
    updated_at: new Date(0).toISOString(),
  };
}

/**
 * Prevents late async responses or background task callbacks from an earlier foreground workspace
 * from polluting the currently active foreground workspace (`Q06`, `F07-01`).
 */
export class WorkspaceEpochTracker {
  private epoch = 1;
  private activeWorkspaceId = PERSONAL_WORKSPACE_ID;

  get currentEpoch(): number {
    return this.epoch;
  }

  get currentWorkspaceId(): string {
    return this.activeWorkspaceId;
  }

  switchTo(nextWorkspaceId: string): { epoch: number; workspaceId: string } {
    const normalized = nextWorkspaceId.trim() || PERSONAL_WORKSPACE_ID;
    this.epoch += 1;
    this.activeWorkspaceId = normalized;
    return { epoch: this.epoch, workspaceId: this.activeWorkspaceId };
  }

  capture(): { epoch: number; workspaceId: string } {
    return { epoch: this.epoch, workspaceId: this.activeWorkspaceId };
  }

  accepts(token: { epoch: number; workspaceId: string }): boolean {
    return token.epoch === this.epoch && token.workspaceId === this.activeWorkspaceId;
  }
}

export function resolveWorkspaceStatusBannerKey(ws: FadeWorkspaceDto | null): MessageKey | null {
  if (!ws || ws.workspace_type === "personal") {
    return null;
  }
  if (ws.connection_state === "revoked_locked") {
    return "fadeWsBannerRevoked";
  }
  if (ws.connection_state === "offline_lease_expired") {
    return "fadeWsBannerOfflineExpired";
  }
  if (ws.license_state === "expired_restricted") {
    return "fadeWsBannerExpired";
  }
  if (ws.connection_state === "offline_lease_valid") {
    return "fadeWsBannerOfflineValid";
  }
  return null;
}

// Directory names and project display names are not ownership evidence.
export function inferProjectWorkspaceId(
  project: Pick<IndexedProjectDto, "project_id" | "root_path">,
  envelopes: readonly FadeAssetEnvelopeDto[] = []
): string | null {
  if (!project.project_id.trim() || !project.root_path.trim()) return null;
  const matches = envelopes.filter(
    (env) => env.asset_type === "project" && env.asset_id === project.project_id
  );
  const env = matches[0];
  if (!env || matches.length !== 1 || env.remote_only || !env.workspace_id.trim()) return null;
  if (env.workspace_type === "personal") {
    return env.workspace_id === PERSONAL_WORKSPACE_ID && !env.organization_id ? env.workspace_id : null;
  }
  return env.workspace_type === "organization" && env.organization_id?.trim() &&
    env.workspace_id !== PERSONAL_WORKSPACE_ID ? env.workspace_id : null;
}

export function filterProjectsForWorkspace(
  projects: readonly IndexedProjectDto[],
  activeWorkspaceId: string,
  envelopes: readonly FadeAssetEnvelopeDto[] = []
): IndexedProjectDto[] {
  const wsId = activeWorkspaceId.trim();
  if (!wsId) return [];
  const seen = new Set<string>();
  const duplicate = new Set<string>();
  for (const { project_id } of projects) {
    if (seen.has(project_id)) duplicate.add(project_id);
    seen.add(project_id);
  }
  return projects.filter((p) => !duplicate.has(p.project_id) && inferProjectWorkspaceId(p, envelopes) === wsId);
}

export function filterSearchHitsForWorkspace(
  hits: readonly SearchHitDto[],
  allowedProjects: readonly IndexedProjectDto[]
): SearchHitDto[] {
  const allowedIds = new Set(allowedProjects.map((p) => p.project_id));
  return hits.filter((hit) => !!hit.project_id && allowedIds.has(hit.project_id));
}

export function filterAlertsForWorkspace(
  alerts: readonly FadeWorkspaceAlertDto[],
  activeWorkspaceId: string
): FadeWorkspaceAlertDto[] {
  const wsId = activeWorkspaceId.trim() || PERSONAL_WORKSPACE_ID;
  return alerts.filter((a) => a.workspace_id === wsId);
}

export async function fetchFadeWorkspaces(): Promise<FadeWorkspaceListReportDto | null> {
  const res = await dispatch(null, { command: "fade_workspace_list" });
  if (res.ok && res.data && typeof res.data === "object") {
    return res.data as FadeWorkspaceListReportDto;
  }
  return null;
}

export async function connectFadeOrgWorkspace(params: {
  orgServerUrl: string;
  loginHandle: string;
  password: string;
  deviceLabel?: string;
  requestOfflineLease?: boolean;
}) {
  return dispatch(null, {
    command: "fade_workspace_connect_org",
    params: {
      org_server_url: params.orgServerUrl.trim(),
      login_handle: params.loginHandle.trim(),
      password: params.password,
      device_label: params.deviceLabel ?? "wpmmcc-desktop",
      request_offline_lease: params.requestOfflineLease ?? true,
    },
  });
}

export async function switchFadeWorkspace(workspaceId: string) {
  return dispatch(null, {
    command: "fade_workspace_switch",
    params: { workspace_id: workspaceId },
  });
}

export async function disconnectFadeWorkspace(
  workspaceId: string,
  mode: "disconnect" | "leave_org"
) {
  return dispatch(null, {
    command: "fade_workspace_disconnect",
    params: { workspace_id: workspaceId, mode },
  });
}

export async function syncFadeRevocation(workspaceId: string) {
  return dispatch(null, {
    command: "fade_revocation_sync",
    params: { workspace_id: workspaceId, simulate_fail_asset_id: null },
  });
}

export async function fetchFadeApps(workspaceId: string): Promise<FadeAppListReportDto> {
  const res = await dispatch(null, {
    command: "fade_app_list",
    params: { workspace_id: workspaceId },
  });
  if (!res.ok) {
    throw new Error(
      `${res.error?.code ?? "APP_LIST_FAILED"}: ${res.error?.message ?? "Failed to query applications"}`
    );
  }
  const data = (res.data ?? {}) as Partial<FadeAppListReportDto>;
  if (data.workspace_id !== workspaceId) throw new Error("AUTH_SCOPE_VIOLATION");
  return {
    remote_targets_available: data.remote_targets_available === true,
    remote_targets: data.remote_targets_available && Array.isArray(data.remote_targets)
      ? data.remote_targets.filter((target) => target && /^[A-Za-z0-9_-]{1,64}$/.test(target.target_id)
          && target.target_id !== "local" && ["staging", "production"].includes(target.env_tier))
      : [],
    workspace_id: data.workspace_id ?? workspaceId,
    applications: Array.isArray(data.applications) ? data.applications : [],
    releases: Array.isArray(data.releases) ? data.releases : [],
    deployments: Array.isArray(data.deployments) ? data.deployments : [],
    backups: Array.isArray(data.backups) ? data.backups : [],
    retained_app_data: Array.isArray(data.retained_app_data) ? data.retained_app_data : [],
  };
}

export async function fetchFadeTemplateCatalog(
  workspaceId: string,
  resourceKind?: string | null
): Promise<FadeEvaluatedTemplateDto[]> {
  const res = await dispatch(null, {
    command: "fade_template_catalog_query",
    params: {
      workspace_id: workspaceId,
      resource_kind: resourceKind ?? null,
      target_platform: null,
      direct_template_id: null,
    },
  });
  if (!res.ok) {
    throw new Error(
      `${res.error?.code ?? "TEMPLATE_CATALOG_FAILED"}: ${res.error?.message ?? "Failed to query template catalog"}`
    );
  }
  const data = (res.data ?? {}) as { templates?: FadeEvaluatedTemplateDto[] };
  return Array.isArray(data.templates) ? data.templates : [];
}

export async function fetchFadeTasks(workspaceId: string): Promise<FadeQueuedTaskDto[]> {
  const res = await dispatch(null, {
    command: "fade_task_queue_list",
    params: { workspace_id: workspaceId },
  });
  if (!res.ok) {
    throw new Error(
      `${res.error?.code ?? "TASK_LIST_FAILED"}: ${res.error?.message ?? "Failed to query workspace tasks"}`
    );
  }
  const data = (res.data ?? {}) as { tasks?: FadeQueuedTaskDto[] };
  return Array.isArray(data.tasks) ? data.tasks : [];
}
