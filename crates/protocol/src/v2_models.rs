//! Strongly-typed v2.0 refactored domain models for Servers, Containers, OSS/Skill/Project Templates,
//! Kanban ADE Agent Task Assignments (Worktree + Unified Diff + Line-Level Review),
//! Agent CLI Utility Probes, MCP/ACP/Plugin Configs, Settings Integrations, SigV4 Cloud Backups & Mock Services.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use specta::Type;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct RemoteServerRecord {
    pub server_id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub ssh_user: String,
    /// `ssh_key` | `ssh_agent` | `vault_secret`
    pub auth_mode: String,
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// `docker` | `podman_rootless` | `auto`
    pub runtime_kind: String,
    pub workspace_dir: String,
    /// `registered` | `tcp_reachable` | `ssh_authenticated` | `engine_ready` | `deployable` | `ready` | `unprobed` | `unreachable`
    pub status: String,
    #[serde(default)]
    pub os_arch: Option<String>,
    #[serde(default)]
    pub cpu_cores: Option<u32>,
    #[serde(default)]
    pub memory_mb: Option<u64>,
    #[serde(default)]
    pub last_probed_at: Option<String>,
    #[serde(default)]
    pub probe_note: Option<String>,
    /// U06: 5-stage readiness progression (`"registered" | "tcp_reachable" | "ssh_authenticated" | "engine_ready" | "deployable"`).
    #[serde(default)]
    pub probe_stage: Option<String>,
    /// U06: Structured per-stage probe evidence (TCP, SSH auth, engine version, disk free MiB, errors).
    #[serde(default)]
    pub probe_stages: Option<serde_json::Value>,
    /// U07: Linked unified `StoredRemoteTarget.target_id` in `remote-targets.json`.
    #[serde(default)]
    pub linked_target_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BaseContainerPreset {
    pub preset_id: String,
    pub name: String,
    pub base_image: String,
    pub default_port: u16,
    pub stack_summary: String,
    pub sidecars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ContainerSecurityFinding {
    pub rule_id: String,
    /// `low` | `medium` | `high` | `critical`
    pub severity: String,
    pub title: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ManagedContainerRecord {
    pub container_id: String,
    pub name: String,
    /// `local` | `remote`
    pub target_kind: String,
    #[serde(default)]
    pub server_id: Option<String>,
    #[serde(default)]
    pub server_name: Option<String>,
    pub base_preset: String,
    pub image: String,
    /// `git_repo` | `project_env` | `app_deployment`
    pub binding_kind: String,
    #[serde(default)]
    pub git_url: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    #[serde(default)]
    pub project_dir: Option<String>,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    /// `dev` | `test` | `prod`
    #[serde(default)]
    pub env_stage: Option<String>,
    pub host_port: u16,
    pub container_port: u16,
    /// `running` | `stopped` | `creating` | `degraded`
    pub status: String,
    pub runtime_driver: String,
    #[serde(default)]
    pub tunnel_domain: Option<String>,
    #[serde(default)]
    pub auto_hardened_keys: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OssCatalogItem {
    pub id: u64,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub primary_category: String,
    #[serde(default)]
    pub subcategory: String,
    pub cat: String,
    pub sub: String,
    #[serde(default)]
    pub delivery_form: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub homepage: String,
    #[serde(default)]
    pub license: String,
    #[serde(default)]
    pub lang: String,
    #[serde(default)]
    pub stars: u64,
    #[serde(default)]
    pub pushed_at: String,
    #[serde(default)]
    pub tags: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub recommended_preset: String,
    #[serde(default)]
    pub default_port: u16,
    #[serde(default)]
    pub health_path: String,
    #[serde(default)]
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OssCatalogPage {
    pub total: usize,
    pub page: u32,
    pub page_size: u32,
    pub categories: Vec<String>,
    pub items: Vec<OssCatalogItem>,
    #[serde(default)]
    pub catalog_version: String,
    #[serde(default)]
    #[specta(type = f64)]
    pub sequence: u64,
    #[serde(default)]
    pub synced_at: Option<String>,
    #[serde(default)]
    pub sync_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OssProbeReport {
    pub repo_name: String,
    pub git_url_or_path: String,
    /// `L1_compose` | `L2_readme_docker` | `L3_dockerfile` | `L4_zero_config_synthesis`
    pub probe_tier: String,
    pub recommended_preset: String,
    pub detected_port: u16,
    pub sidecars: Vec<String>,
    pub passed_security_preflight: bool,
    pub security_findings: Vec<ContainerSecurityFinding>,
    pub requires_agent_assist: bool,
    pub summary_note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplateInstallTask {
    pub task_id: String,
    pub repo_name: String,
    pub git_url: String,
    #[serde(default)]
    pub container_id: Option<String>,
    pub assigned_agent_id: String,
    /// `pending` | `in_progress` | `waiting_rules` | `completed` | `failed`
    pub status: String,
    pub rules_text: String,
    pub requirements_text: String,
    pub task_doc_path: String,
    pub progress_logs: Vec<String>,
    #[serde(default)]
    pub workspace_path: Option<String>,
    #[serde(default)]
    pub synthesized_compose_path: Option<String>,
    #[serde(default)]
    pub active_account_used: Option<String>,
    #[serde(default)]
    pub continuation_ticket: Option<DeployContinuationTicket>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SkillCatalogItem {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub kind: String,
    pub source_tier: String,
    #[serde(default)]
    pub primary_category: String,
    #[serde(default)]
    pub subcategory: String,
    pub category_id: String,
    pub category_name: String,
    pub publisher: String,
    pub url: String,
    pub description: String,
    pub install_cmd: String,
    #[serde(default)]
    pub skill_markdown: String,
    #[serde(default)]
    pub compatible_agents: Vec<String>,
    #[serde(default)]
    pub content_sha256: String,
    #[serde(default)]
    pub lifecycle_state: String,
    #[serde(default)]
    pub can_publish: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SkillCatalogPage {
    pub total: usize,
    pub page: u32,
    pub page_size: u32,
    pub categories: Vec<String>,
    pub items: Vec<SkillCatalogItem>,
    #[serde(default)]
    pub catalog_version: String,
    #[serde(default)]
    #[specta(type = f64)]
    pub sequence: u64,
    #[serde(default)]
    pub synced_at: Option<String>,
    #[serde(default)]
    pub sync_source: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SkillGateVerdict {
    pub skill_id: String,
    pub can_publish: bool,
    pub lifecycle_state: String,
    pub content_sha256: String,
    pub gates_passed: Vec<String>,
    pub gate_failures: Vec<String>,
    pub mounted_paths: Vec<String>,
    #[serde(default)]
    pub mounted_kind: String,
    #[serde(default)]
    pub agent_configs_updated: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectTemplateExportReport {
    pub template_id: String,
    pub template_name: String,
    pub version: String,
    pub archive_path: String,
    pub archive_bytes: u64,
    pub sha256: String,
    pub include_docs_and_specs: bool,
    pub include_task_and_board_config: bool,
    pub files_packed: usize,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AdeDiffLineComment {
    pub file_path: String,
    pub line_number: u32,
    pub comment: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub created_at: String,
}

fn default_ade_scope_kind() -> String {
    "project".to_string()
}

fn default_ade_lifecycle_mode() -> String {
    "stateful_worktree".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AdeTaskAssignment {
    pub assignment_id: String,
    /// `project` | `application` | `container`
    #[serde(default = "default_ade_scope_kind")]
    pub scope_kind: String,
    #[serde(default)]
    pub target_id: String,
    pub project_id: String,
    pub project_dir: String,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub deployment_id: Option<String>,
    /// `stateful_worktree` | `stateless_followup` | `one_shot_ops`
    #[serde(default = "default_ade_lifecycle_mode")]
    pub lifecycle_mode: String,
    /// `board_task` | `test_bug` | `doc_spec` | `app_business_monitor` | `app_business_ops` | `container_ops` | `deploy_continuation`
    pub item_kind: String,
    /// `"deploy_continuation"` | `"container_ops"` | `"app_ops"` | `"workflow_trigger"` | `"backup_anomaly"` | `"revocation_cleanup"` | `"agent_probe"`
    #[serde(default)]
    pub task_category: Option<String>,
    pub item_id: String,
    pub title: String,
    pub assigned_agent_id: String,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub env_stage: Option<String>,
    pub execution_rules: String,
    /// `assigned` | `running` | `review_needed` | `changes_requested` | `following_up` | `paused` | `resolved`
    pub status: String,
    pub task_doc_path: String,
    pub interactions: Vec<String>,
    #[serde(default)]
    pub worktree_path: Option<String>,
    #[serde(default)]
    pub changed_files: Vec<String>,
    #[serde(default)]
    pub diff_patch: String,
    #[serde(default)]
    pub review_comments: Vec<AdeDiffLineComment>,
    #[serde(default)]
    pub active_account_used: Option<String>,
    #[serde(default)]
    pub safety_checkpoint_path: Option<String>,
    #[serde(default)]
    pub bound_skills: Vec<String>,
    #[serde(default)]
    pub last_run_logs: Vec<String>,
    #[serde(default)]
    pub followup_rounds: u32,
    #[serde(default)]
    pub last_health_snapshot: Option<String>,
    #[serde(default)]
    pub linked_fade_task_id: Option<String>,
    #[serde(default)]
    pub continuation_ticket: Option<DeployContinuationTicket>,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AgentCliToolStatus {
    pub tool_id: String,
    pub display_name: String,
    pub binary_name: String,
    pub installed: bool,
    #[serde(default)]
    pub resolved_path: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    pub purpose: String,
    pub install_hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AgentExtendedConfig {
    pub agent_id: String,
    pub mcp_enabled: bool,
    pub mcp_extra_servers_json: String,
    pub acp_enabled: bool,
    pub acp_endpoint_or_args: String,
    pub quota_failover_accounts: Vec<String>,
    pub enabled_plugins: Vec<String>,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OssProviderAuth {
    /// `aliyun_oss` | `tencent_cos` | `aws_s3` | `minio`
    #[serde(default)]
    pub provider: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub access_key_id: String,
    /// Masked on read (`***`), persisted in `0600` vault store
    #[serde(default)]
    pub secret_configured: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudflareR2Auth {
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub bucket: String,
    #[serde(default)]
    pub access_key_id: String,
    #[serde(default)]
    pub secret_configured: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct CloudflareTunnelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub account_id: String,
    #[serde(default)]
    pub zone_domain: String,
    #[serde(default)]
    pub tunnel_name: String,
    #[serde(default)]
    pub token_configured: bool,
    #[serde(default)]
    pub api_base_url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GitPlatformAuth {
    /// `github` | `gitlab` | `gitee` | `gitea`
    // compat: since 2026-12-19, remove from v1.0-ga — keeps `"forgejo"` accepted on read
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub token_configured: bool,
}

impl GitPlatformAuth {
    /// Normalize supported personal Git platforms (`github`, `gitlab`, `gitee`, `gitea`).
    // compat: since 2026-12-19, remove from v1.0-ga — maps legacy `"forgejo"` on read to `"gitea"`
    pub fn normalize_platform(raw: &str) -> Option<&'static str> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "github" => Some("github"),
            "gitlab" => Some("gitlab"),
            "gitee" => Some("gitee"),
            "gitea" => Some("gitea"),
            "forgejo" => Some("gitea"),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GlobalIntegrationsView {
    #[serde(default)]
    pub oss: OssProviderAuth,
    #[serde(default)]
    pub r2: CloudflareR2Auth,
    #[serde(default)]
    pub cf_tunnel: CloudflareTunnelConfig,
    #[serde(default)]
    pub git_platforms: Vec<GitPlatformAuth>,
    #[serde(default)]
    pub auto_handoff_deploy_failure: bool,
    #[serde(default)]
    pub default_handoff_agent_id: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GlobalIntegrationsSaveInput {
    #[serde(default)]
    pub oss_provider: Option<String>,
    #[serde(default)]
    pub oss_endpoint: Option<String>,
    #[serde(default)]
    pub oss_bucket: Option<String>,
    #[serde(default)]
    pub oss_region: Option<String>,
    #[serde(default)]
    pub oss_access_key_id: Option<String>,
    #[serde(default)]
    pub oss_secret_key: Option<String>,
    #[serde(default)]
    pub r2_account_id: Option<String>,
    #[serde(default)]
    pub r2_endpoint: Option<String>,
    #[serde(default)]
    pub r2_bucket: Option<String>,
    #[serde(default)]
    pub r2_access_key_id: Option<String>,
    #[serde(default)]
    pub r2_secret_key: Option<String>,
    #[serde(default)]
    pub cf_tunnel_enabled: Option<bool>,
    #[serde(default)]
    pub cf_tunnel_account_id: Option<String>,
    #[serde(default)]
    pub cf_tunnel_zone_domain: Option<String>,
    #[serde(default)]
    pub cf_tunnel_name: Option<String>,
    #[serde(default)]
    pub cf_tunnel_token: Option<String>,
    #[serde(default)]
    pub cf_tunnel_api_base_url: Option<String>,
    #[serde(default)]
    pub git_platform: Option<String>,
    #[serde(default)]
    pub git_base_url: Option<String>,
    #[serde(default)]
    pub git_username: Option<String>,
    #[serde(default)]
    pub git_token: Option<String>,
    #[serde(default)]
    pub auto_handoff_deploy_failure: Option<bool>,
    #[serde(default)]
    pub default_handoff_agent_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TunnelDomainRoute {
    pub route_id: String,
    pub project_id: String,
    /// `dev` | `test` | `prod`
    pub env_stage: String,
    #[serde(default)]
    pub container_id: Option<String>,
    pub public_hostname: String,
    pub local_target_url: String,
    pub enabled: bool,
    pub status: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BackupSnapshotRecord {
    pub backup_id: String,
    /// `project` | `application`
    pub scope: String,
    #[serde(default)]
    pub project_name: Option<String>,
    /// `r2` | `oss` | `local`
    pub storage_target: String,
    pub archive_path: String,
    #[serde(default)]
    pub remote_object_key: Option<String>,
    #[serde(default)]
    pub remote_etag: Option<String>,
    pub size_bytes: u64,
    pub sha256: String,
    pub sync_status: String,
    pub note: String,
    pub created_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BackupRestoreReport {
    pub backup_id: String,
    pub scope: String,
    pub downloaded_from_remote: bool,
    pub sha256_verified: bool,
    pub safety_snapshot_path: String,
    pub restored_target_dir: String,
    pub restored_files_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct MockServicesStatus {
    pub running: bool,
    pub port: u16,
    pub base_url: String,
    pub r2_endpoint: String,
    pub r2_bucket: String,
    pub oss_endpoint: String,
    pub oss_bucket: String,
    pub cf_tunnel_api: String,
    pub git_api_base: String,
    pub mock_agent_bin: String,
    pub stored_objects_count: usize,
    pub registered_tunnels_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IntegrationProbeItem {
    pub target: String,
    pub ok: bool,
    pub endpoint: String,
    pub protocol: String,
    pub latency_ms: u64,
    pub detail: String,
}

/// Personal credential vault unlock/lock & backend state (`vault.status`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct VaultStatusDto {
    /// `"os_keyring"` | `"profile_file_vault"`
    pub backend: String,
    pub schema_version: u32,
    pub master_password_configured: bool,
    pub unlocked: bool,
    pub idle_lock_secs: u32,
    #[serde(default)]
    pub legacy_v1_pending_migration: bool,
}

/// Write-only metadata summary returned by `org-server` (`GET /v1/org/vault/secrets`). Never contains plaintext!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgVaultSecretSummary {
    pub secret_id: String,
    /// `"host_ssh"` | `"mcp_platform"` | `"git_platform"` | `"storage_s3"` | `"cf_tunnel"` | `"byo_model"`
    pub scope_kind: String,
    pub target_id: String,
    pub created_by: String,
    pub updated_at: String,
    pub configured: bool,
}

/// Admin/Operator secret upload payload (`POST /v1/org/vault/secrets`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgVaultSecretUpsertRequest {
    /// `"host_ssh"` | `"mcp_platform"` | `"git_platform"` | `"storage_s3"` | `"cf_tunnel"` | `"byo_model"`
    pub scope_kind: String,
    pub target_id: String,
    #[serde(default)]
    pub secret_fields: BTreeMap<String, String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Organization per-host grant stored in `org-server.sqlite` v2 (`org_host_grants`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgHostGrantRecord {
    #[serde(default)]
    pub member_id: Option<String>,
    #[serde(default)]
    pub department_id: Option<String>,
    pub host_id: String,
    #[serde(default)]
    pub allowed_actions: Vec<String>,
    #[serde(default)]
    pub allowed_port_ranges: Vec<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
}

/// Bastion proxy execution request routed to `org-server` (`/v1/org/bastion/*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgBastionExecRequest {
    pub host_id: String,
    /// `"probe"` | `"exec"` | `"deploy"` | `"logs"`
    pub action: String,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub compose_action: Option<String>,
    #[serde(default)]
    pub compose_yaml: Option<String>,
    #[serde(default)]
    pub service_name: Option<String>,
    #[serde(default)]
    pub tail_lines: Option<u32>,
}

/// Redacted Bastion proxy response from `org-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgBastionExecResponse {
    pub ok: bool,
    pub host_id: String,
    pub action: String,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub stdout_redacted: String,
    #[serde(default)]
    pub stderr_redacted: String,
    #[serde(default)]
    pub audit_log_id: Option<String>,
}

/// Read-only project Kanban summary item returned by `fade.task.project_kanban_summary` (Phase 2A Decision #10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectKanbanSummaryItem {
    pub project_id: String,
    pub project_name: String,
    pub project_dir: String,
    pub card_id: String,
    pub title: String,
    pub column: String,
    #[serde(default)]
    pub assigned_agent_id: Option<String>,
    pub updated_at: String,
}

/// Pre-filled Git deploy continuation ticket emitted on `OssRepoInstall` / `ContainerCreate` / Git deploy failure (Decision #20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DeployContinuationTicket {
    pub task_id: String,
    #[serde(default)]
    pub completed_steps: Vec<String>,
    pub stuck_step: String,
    pub redacted_log_summary: String,
    #[serde(default)]
    pub acceptance_criteria: Vec<String>,
    pub repo_url: String,
    pub target_host_id: String,
    #[serde(default)]
    pub worktree_path: Option<String>,
    #[serde(default)]
    pub assignment_id: Option<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub host_port: Option<u16>,
}

/// Profile/settings DTO for deploy failure auto-handoff (Decision #20).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DeployContinuationSettingsDto {
    #[serde(default)]
    pub auto_handoff_deploy_failure: bool,
    #[serde(default)]
    pub default_handoff_agent_id: Option<String>,
}

// ============================================================================
// Phase 2B Contracts: Industry Solutions, 39-Platform MCP Connectors,
// Org MCP Gateway & Simulation Mode
// ============================================================================

/// Single Industry Solution entry curated on Cloud API & signed in official catalog snapshot (Decision #4, #5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IndustrySolutionItem {
    pub solution_id: String,
    pub slug: String,
    pub industry_key: String,
    pub name: String,
    pub summary: String,
    #[serde(default)]
    pub oss_project_ids: Vec<String>,
    #[serde(default)]
    pub skill_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sample_workflow_json: Option<String>,
    pub status: String,
    pub version: String,
    #[serde(default)]
    pub updated_by: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Paginated or full list response for `catalog.industry_solutions.list` / `GET /v1/catalog/industry-solutions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IndustrySolutionListResponse {
    pub ok: bool,
    #[serde(default)]
    pub catalog_version: String,
    #[serde(default)]
    #[specta(type = f64)]
    pub sequence: u64,
    #[serde(default)]
    pub items: Vec<IndustrySolutionItem>,
    #[serde(default)]
    pub sync_source: String,
}

/// One-click Industry Solution suite installation request (`catalog.industry_solutions.install`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IndustrySolutionInstallReq {
    pub workspace_id: String,
    pub solution_id: String,
    #[serde(default)]
    pub target_host_id: Option<String>,
    #[serde(default)]
    pub target_agents: Vec<String>,
    #[serde(default)]
    pub install_sample_workflow: bool,
    #[serde(default)]
    pub api_base_url: Option<String>,
}

/// Result returned after one-click Industry Solution installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct IndustrySolutionInstallResult {
    pub ok: bool,
    pub solution_id: String,
    pub workspace_id: String,
    #[serde(default)]
    pub installed_apps: Vec<String>,
    #[serde(default)]
    pub mounted_skills: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported_workflow_id: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Signed official catalog snapshot manifest (`GET /v1/meta/catalog/snapshot`).
/// Preserves v1 (`wpmmcc-official-catalog-v1`) signature bytes cleanly when `industry_solutions_sha256` is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OfficialCatalogSnapshotManifest {
    pub schema: String,
    pub catalog_version: String,
    #[specta(type = f64)]
    pub sequence: u64,
    pub issued_at: String,
    pub oss_sha256: String,
    pub skills_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub industry_solutions_sha256: Option<String>,
    pub public_key_b64: String,
    pub signature_b64: String,
}

impl OfficialCatalogSnapshotManifest {
    /// Compute canonical Ed25519 signing bytes:
    /// - When `industry_solutions_sha256` is `None`: exact `wpmmcc-official-catalog-v1` layout.
    /// - When `industry_solutions_sha256` is `Some(sha)`: `wpmmcc-official-catalog-v2` appending `industry_solutions_sha256`.
    pub fn canonical_signing_bytes(&self) -> Vec<u8> {
        match self.industry_solutions_sha256.as_deref() {
            Some(sol_sha) => format!(
                "wpmmcc-official-catalog-v2\n{}\n{}\n{}\n{}\n{}\n{}",
                self.catalog_version,
                self.sequence,
                self.issued_at,
                self.oss_sha256,
                self.skills_sha256,
                sol_sha
            )
            .into_bytes(),
            None => format!(
                "wpmmcc-official-catalog-v1\n{}\n{}\n{}\n{}\n{}",
                self.catalog_version,
                self.sequence,
                self.issued_at,
                self.oss_sha256,
                self.skills_sha256
            )
            .into_bytes(),
        }
    }
}

/// Official 39-platform MCP connector catalog entry (18 CN + 21 Global, Decision #6, #7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct McpPlatformCatalogItem {
    pub platform_id: String,
    /// `"cn"` | `"global"`
    pub region: String,
    pub display_name: String,
    /// `"official_remote_http"` | `"self_hosted_container"`
    pub transport_priority: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_mcp_url: Option<String>,
    pub oauth_pkce_supported: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_image: Option<String>,
    /// `"oauth2_pkce"` | `"bearer_token"` | `"api_key"` | `"app_credentials"`
    pub auth_kind: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Response for `mcp.platforms.list` / `GET /v1/catalog/mcp-connectors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct McpPlatformCatalogListResponse {
    pub total: usize,
    #[serde(default)]
    pub items: Vec<McpPlatformCatalogItem>,
    #[serde(default)]
    pub sync_source: String,
}

/// OAuth2 Authorization Code + PKCE (`S256`) start metadata for remote MCP platforms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OAuthPkceStartResp {
    pub state: String,
    pub code_challenge: String,
    /// Fixed `"S256"`
    pub code_challenge_method: String,
    pub authorize_url: String,
    pub redirect_uri: String,
    pub expires_at: String,
}

/// Connect or register a `DataConnection` app (`data_connection.connect`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DataConnectionConnectReq {
    pub workspace_id: String,
    pub platform_id: String,
    pub app_name: String,
    /// `"official_remote_http"` | `"self_hosted_container"` | `"org_mcp_gateway"`
    pub transport_kind: String,
    /// `"oauth2_pkce"` | `"bearer_token"` | `"api_key"` | `"org_gateway"`
    pub auth_mode: String,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub token_or_secret: Option<String>,
    #[serde(default)]
    pub oauth_code: Option<String>,
    #[serde(default)]
    pub oauth_state: Option<String>,
    #[serde(default)]
    pub oauth_code_verifier: Option<String>,
    #[serde(default)]
    pub target_host_id: Option<String>,
    #[serde(default)]
    pub container_image: Option<String>,
    #[serde(default)]
    pub org_connection_id: Option<String>,
    /// `"read_only"` | `"read_write"`
    #[serde(default)]
    pub granted_scopes: Option<String>,
}

/// Grant a connected `DataConnection` app to an Agent, Project, or Workflow (`data_connection.grant`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DataConnectionGrantReq {
    pub workspace_id: String,
    pub app_id: String,
    /// `"agent"` | `"project"` | `"workflow"`
    pub subject_type: String,
    pub subject_id: String,
    /// `"read_only"` | `"read_write"`
    pub access_mode: String,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
}

/// Persisted grant binding a `DataConnection` app to an Agent, Project, or Workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DataConnectionGrantRecord {
    pub grant_id: String,
    pub workspace_id: String,
    pub app_id: String,
    /// `"agent"` | `"project"` | `"workflow"`
    pub subject_type: String,
    pub subject_id: String,
    /// `"read_only"` | `"read_write"`
    pub access_mode: String,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    pub updated_at: String,
}

/// Result returned by `data_connection.invoke` (and MCP `data_connection_invoke`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DataConnectionInvokeResult {
    pub ok: bool,
    pub app_id: String,
    pub platform_id: String,
    pub tool_name: String,
    /// `"read_only"` | `"read_write"`
    pub access_mode: String,
    /// `"personal"` | `"org_gateway"`
    pub source_scope: String,
    pub simulated: bool,
    pub result: serde_json::Value,
}

/// Client Simulation Mode persisted toggle & standalone mock service URL (`simulation_mode.get` / `simulation_mode.set`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SimulationModeState {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mock_service_url: Option<String>,
}

/// Organization-managed MCP platform connection record stored in `org-server.sqlite` v3 (`org_mcp_connections`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgMcpConnectionRecord {
    pub conn_id: String,
    pub platform_id: String,
    pub display_name: String,
    /// `"official_remote_http"` | `"self_hosted_container"`
    pub transport_mode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_url: Option<String>,
    pub vault_secret_id: String,
    /// `"active"` | `"disabled"`
    pub status: String,
    pub created_by: String,
    pub updated_at: String,
}

/// Organization-managed MCP gateway access grant stored in `org-server.sqlite` v3 (`org_mcp_grants`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgMcpGrantRecord {
    pub grant_id: String,
    pub conn_id: String,
    /// `"member"` | `"department"`
    pub subject_type: String,
    pub subject_id: String,
    /// `"read_only"` | `"read_write"`
    pub access_mode: String,
    #[serde(default)]
    pub allowed_tools: Vec<String>,
    #[specta(type = f64)]
    pub policy_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

// ============================================================================
// Phase 2C Contracts: Workflows, DAG Nodes, Remote Runner & BYO Model Nodes
// ============================================================================

pub const WORKFLOW_DEFINITION_SCHEMA_VERSION: u32 = 1;

fn default_workflow_schema_version() -> u32 {
    WORKFLOW_DEFINITION_SCHEMA_VERSION
}

fn default_workflow_host() -> String {
    "local".to_string()
}

/// Supported React Flow & Rust Workflow Engine node kinds (Phase 2C Decisions #13, #14).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowNodeKind {
    TriggerManual,
    TriggerCron,
    TriggerWebhook,
    AppContainer,
    AppShortcut,
    AppDataConnection,
    AppProjectOutput,
    Agent,
    Skill,
    ContainerAction,
    N8n,
    NodeRed,
    Condition,
    AgentDecision,
    ByoModelDecision,
}

/// Declarative workflow trigger specification (Manual / Cron / Webhook).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowTriggerSpec {
    pub trigger_id: String,
    pub kind: WorkflowNodeKind,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cron_expr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_path: Option<String>,
    #[serde(default)]
    pub config: serde_json::Value,
}

/// Single DAG node persisted in `WorkflowDefinition` & rendered on React Flow canvas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowNode {
    pub node_id: String,
    pub kind: WorkflowNodeKind,
    pub label: String,
    #[serde(default)]
    pub position_x: f64,
    #[serde(default)]
    pub position_y: f64,
    #[serde(default)]
    pub config: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u32>,
    #[serde(default)]
    pub retry_count: u32,
}

/// Directed DAG edge connecting two `WorkflowNode`s with optional branch handle & condition expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowEdge {
    pub edge_id: String,
    pub source: String,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_handle: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_expr: Option<String>,
}

/// Versioned workspace-isolated workflow DAG definition (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowDefinition {
    #[serde(default = "default_workflow_schema_version")]
    pub schema_version: u32,
    pub workflow_id: String,
    pub workspace_id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub nodes: Vec<WorkflowNode>,
    #[serde(default)]
    pub edges: Vec<WorkflowEdge>,
    #[serde(default)]
    pub triggers: Vec<WorkflowTriggerSpec>,
    #[serde(default = "default_workflow_host")]
    pub target_execution_host: String,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Per-node execution log & JSON output captured during a workflow run (`redact_secrets` applied).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowNodeRunLog {
    pub node_id: String,
    pub kind: WorkflowNodeKind,
    /// `"pending"` | `"running"` | `"succeeded"` | `"failed"` | `"skipped"` | `"cancelled"`
    pub status: String,
    #[specta(type = f64)]
    pub latency_ms: u64,
    #[serde(default)]
    pub output: serde_json::Value,
    #[serde(default)]
    pub redacted_log: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

/// Persisted workflow execution run record (`control.sqlite` v6 `workflow_runs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowRunRecord {
    pub run_id: String,
    pub workflow_id: String,
    pub workspace_id: String,
    /// `"manual"` | `"cron"` | `"webhook"` | `"mcp"`
    pub trigger_kind: String,
    pub target_execution_host: String,
    /// `"queued"` | `"running"` | `"succeeded"` | `"failed"` | `"cancelled"` | `"unknown"`
    pub status: String,
    #[serde(default)]
    pub node_logs: Vec<WorkflowNodeRunLog>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_output: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    pub started_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
}

/// User-supplied OpenAI/Anthropic-compatible BYO Model endpoint metadata (never embeds defaults or keys).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ByoModelProviderConfig {
    pub config_id: String,
    pub name: String,
    /// `"openai"` | `"anthropic"`
    pub provider_kind: String,
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key_configured: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
}

/// Request payload to create or update a BYO Model provider configuration (`workflow.byo_model.upsert`).
/// Secret `api_key` is stored exclusively in Personal/Org Credential Vault and never persisted in plain JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ByoModelConfigUpsertReq {
    #[serde(default)]
    pub config_id: Option<String>,
    pub name: String,
    /// `"openai"` | `"anthropic"`
    pub provider_kind: String,
    pub base_url: String,
    pub model: String,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default)]
    pub workspace_id: Option<String>,
}

/// Request payload to deploy `wpmmcc-workflow-runner` locally or onto a registered remote server (`workflow.runner.deploy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowRunnerDeployReq {
    pub workspace_id: String,
    /// `"local"` or registered `server_id`
    pub target_host_id: String,
    #[serde(default)]
    pub host_port: Option<u16>,
    #[serde(default)]
    pub runner_name: Option<String>,
}

/// Deployment result for `wpmmcc-workflow-runner`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowRunnerDeployResult {
    pub ok: bool,
    pub runner_id: String,
    pub target_host_id: String,
    pub endpoint_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    pub status: String,
}

// ============================================================================
// Phase 2D Contracts: Tunnel + Caddy, Encrypted S3/WebDAV Backups,
// Personal/Org Git + MIT Gitea, and 2 GiB Streaming Org Templates
// ============================================================================

/// Magic bytes prefix for client-side AEAD encrypted backup archives (`WPMBAK1` format, Decision #16).
pub const WPMBAK1_MAGIC: &[u8; 7] = b"WPMBAK1";

/// Default maximum organization template archive upload size (`2 GiB = 2_147_483_648` bytes, Decision #18).
pub const DEFAULT_MAX_ORG_TEMPLATE_BYTES: u64 = 2_147_483_648;

fn default_true_bool() -> bool {
    true
}

/// Validate `tunnel_domain` against strict RFC-1123 hostname rules to prevent Caddyfile / JSON config injection.
pub fn validate_tunnel_domain(domain: &str) -> Result<(), String> {
    let trimmed = domain.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("INVALID_TUNNEL_DOMAIN: hostname length must be 1..=253".into());
    }
    if trimmed.chars().any(|c| {
        c.is_whitespace() || matches!(c, '{' | '}' | ';' | '#' | ':' | '/' | '\\' | '"' | '\'')
    }) {
        return Err("INVALID_TUNNEL_DOMAIN: forbidden control or injection characters".into());
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return Err("INVALID_TUNNEL_DOMAIN: FQDN must contain at least two labels".into());
    }
    for label in labels {
        if label.is_empty() || label.len() > 63 {
            return Err("INVALID_TUNNEL_DOMAIN: each DNS label must be 1..=63 chars".into());
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err("INVALID_TUNNEL_DOMAIN: labels must start and end with ASCII alphanumeric".into());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("INVALID_TUNNEL_DOMAIN: labels must use lowercase ASCII [a-z0-9-]".into());
        }
    }
    Ok(())
}

/// Request payload for `tunnel.reverse.bind` (CF Tunnel + SSH reverse tunnel + Caddy HTTPS/domain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TunnelReverseBindReq {
    pub workspace_id: String,
    /// `"local"` or registered `server_id`
    pub target_host_id: String,
    pub tunnel_domain: String,
    pub local_target_url: String,
    #[serde(default)]
    pub remote_bind_port: Option<u16>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub project_id: Option<String>,
    /// `"cf_tunnel"` | `"ssh_reverse_caddy"`
    #[serde(default)]
    pub tunnel_mode: Option<String>,
    #[serde(default = "default_true_bool")]
    pub enable_https: bool,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
}

/// Request payload for `tunnel.caddy.deploy` (loopback-only Caddy Admin API `127.0.0.1:2019`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TunnelCaddyDeployReq {
    pub workspace_id: String,
    pub target_host_id: String,
    /// Must stay loopback (`127.0.0.1:2019`)
    #[serde(default)]
    pub admin_listen_addr: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub upstream_port: Option<u16>,
    #[serde(default = "default_true_bool")]
    pub enable_https: bool,
}

/// Persisted public access route record (CF Tunnel or SSH reverse tunnel + Caddy HTTPS/domain).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TunnelRouteRecord {
    pub route_id: String,
    pub workspace_id: String,
    /// `"cf_tunnel"` | `"ssh_reverse_caddy"`
    pub tunnel_mode: String,
    pub target_host_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
    pub tunnel_domain: String,
    pub local_target_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_bind_port: Option<u16>,
    #[serde(default)]
    pub caddy_https_enabled: bool,
    pub enabled: bool,
    /// `"active"` | `"pending"` | `"stopped"` | `"revoked"` | `"error"`
    pub status: String,
    pub updated_at: String,
}

/// Supported S3-compatible and WebDAV backup target providers (Phase 2D Decision #16).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BackupProviderKind {
    Oss,
    Cos,
    Obs,
    R2,
    S3,
    Minio,
    Webdav,
}

/// Client-side AEAD encryption metadata header for `WPMBAK1` backup archives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BackupEncryptionMeta {
    /// Fixed format tag `"WPMBAK1"`
    pub magic: String,
    /// `"chacha20_poly1305"`
    pub cipher: String,
    /// `"pbkdf2_hmac_sha256"` | `"org_escrow_wrapped"`
    pub key_wrap_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    pub chunk_size_bytes: u32,
    pub chunk_count: u32,
    pub salt_b64: String,
    pub wrapped_dek_b64: String,
    pub dek_nonce_b64: String,
    pub plaintext_sha256: String,
    #[specta(type = f64)]
    pub plaintext_bytes: u64,
}

/// Scheduled or on-demand encrypted backup plan (`backup.plan.list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BackupPlanRecord {
    pub plan_id: String,
    pub workspace_id: String,
    pub name: String,
    /// `"project"` | `"application"` | `"workspace"`
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_dir: Option<String>,
    pub target_provider: BackupProviderKind,
    /// `"virtual_hosted"` | `"path_style"` | `"webdav"`
    #[serde(default)]
    pub addressing_style: String,
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub bucket_or_root: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule_cron: Option<String>,
    pub retention_count: u32,
    pub encrypt: bool,
    pub enabled: bool,
    /// `"personal"` | `"org_escrowed"`
    #[serde(default)]
    pub ownership_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_backup_id: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Create or update an encrypted S3/WebDAV backup plan (`backup.plan.upsert`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BackupPlanUpsertReq {
    #[serde(default)]
    pub plan_id: Option<String>,
    pub workspace_id: String,
    pub name: String,
    /// `"project"` | `"application"` | `"workspace"`
    pub scope: String,
    #[serde(default)]
    pub target_id: Option<String>,
    #[serde(default)]
    pub project_dir: Option<String>,
    pub target_provider: BackupProviderKind,
    #[serde(default)]
    pub addressing_style: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub bucket_or_root: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub prefix: Option<String>,
    #[serde(default)]
    pub access_key_or_user: Option<String>,
    #[serde(default)]
    pub secret_key_or_password: Option<String>,
    #[serde(default)]
    pub encryption_passphrase: Option<String>,
    #[serde(default)]
    pub schedule_cron: Option<String>,
    #[serde(default)]
    pub retention_count: Option<u32>,
    #[serde(default = "default_true_bool")]
    pub encrypt: bool,
    #[serde(default = "default_true_bool")]
    pub enabled: bool,
    /// `"personal"` | `"org_escrow"` (auto-detected in Org workspace when S3 AK/SK omitted)
    #[serde(default)]
    pub storage_mode: Option<String>,
}

/// Execute a backup plan (`backup.plan.run`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct BackupPlanRunReq {
    pub workspace_id: String,
    pub plan_id: String,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub encryption_passphrase: Option<String>,
}

/// Personal or Organization Git operation request (`git.repo.operate`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GitRepoOperateReq {
    pub workspace_id: String,
    /// `"repo_list"` | `"clone"` | `"fetch"` | `"push"` | `"branch_list"` | `"pr_create"` | `"pr_list"` | `"pr_merge"`
    pub action: String,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub repo_url: Option<String>,
    #[serde(default)]
    pub local_dir: Option<String>,
    /// `"github"` | `"gitlab"` | `"gitee"` | `"gitea"` | `"org_gitea"`
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub target_branch: Option<String>,
    #[serde(default)]
    pub pr_id: Option<String>,
    #[serde(default)]
    pub pr_title: Option<String>,
    #[serde(default)]
    pub pr_description: Option<String>,
    #[serde(default)]
    pub worktree_card_id: Option<String>,
    #[serde(default)]
    pub source_commit_sha: Option<String>,
    #[serde(default)]
    pub source_head_sha: Option<String>,
    #[serde(default)]
    pub target_commit_sha: Option<String>,
    #[serde(default)]
    pub diff_sha256: Option<String>,
    #[serde(default)]
    #[specta(type = Option<f64>)]
    pub upstream_pr_number: Option<u64>,
    #[serde(default)]
    pub merge_method: Option<String>,
    #[serde(default)]
    pub execute_merge: Option<bool>,
    #[serde(default)]
    pub expected_source_commit_sha: Option<String>,
    #[serde(default)]
    pub expected_target_commit_sha: Option<String>,
    #[serde(default)]
    pub expected_diff_sha256: Option<String>,
    #[serde(default)]
    #[specta(type = Option<f64>)]
    pub expected_policy_version: Option<u64>,
    #[serde(default)]
    pub merge_operation_id: Option<String>,
    #[serde(default)]
    pub reconcile_only: Option<bool>,
    #[serde(default)]
    pub verify_upstream_head: Option<bool>,
    #[serde(default)]
    pub emergency_override: Option<bool>,
    #[serde(default)]
    pub emergency_reason: Option<String>,
}

/// Organization-managed Git repository record (`org-server.sqlite` v4 `org_git_repos`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgGitRepoRecord {
    pub repo_id: String,
    pub organization_id: String,
    /// `"external_git"` | `"self_hosted_gitea"`
    pub provider_kind: String,
    pub platform: String,
    pub repo_name: String,
    pub remote_url: String,
    pub default_branch: String,
    #[serde(default)]
    pub protected_branches: Vec<String>,
    #[serde(default)]
    pub require_merge_approval: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_secret_id: Option<String>,
    pub created_by: String,
    pub updated_at: String,
}

/// Organization Git repository access grant (`org-server.sqlite` v4 `org_git_grants`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgGitGrantRecord {
    pub grant_id: String,
    pub repo_id: String,
    /// `"member"` | `"department"`
    pub subject_type: String,
    pub subject_id: String,
    /// `"read"` | `"write"` | `"maintainer"`
    pub access_mode: String,
    #[serde(default)]
    pub can_approve_merge: bool,
    #[specta(type = f64)]
    pub policy_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

fn default_mr_policy_version() -> u64 {
    1
}

/// Organization Git merge request record (`org-server.sqlite` v4+ `org_git_merge_requests`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgGitMergeRequestRecord {
    pub mr_id: String,
    pub repo_id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub source_branch: String,
    pub target_branch: String,
    pub author_member_id: String,
    /// `"pending"` | `"open"` | `"approved"` | `"merging"` | `"merged_verified"` | `"conflict"` | `"rejected"` | `"unverified_pending_reconcile"` (legacy: `"merged"`)
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by_member_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_at: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_sha256: Option<String>,
    #[serde(default = "default_mr_policy_version")]
    #[specta(type = f64)]
    pub policy_version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merged_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[specta(type = Option<f64>)]
    pub upstream_pr_number: Option<u64>,
    #[serde(default)]
    pub upstream_merge_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_operation_id: Option<String>,
    #[serde(default)]
    pub legacy_unverified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_note: Option<String>,
}

/// One-click deployment request for self-hosted MIT Gitea container (`git.org_gitea.deploy`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct GitOrgGiteaDeployReq {
    pub workspace_id: String,
    pub target_host_id: String,
    #[serde(default)]
    pub container_name: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub ssh_port: Option<u16>,
    #[serde(default)]
    pub root_url: Option<String>,
    #[serde(default)]
    pub admin_username: Option<String>,
}

/// Submit an organization template or skill draft via streaming upload (`org.template.submit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgTemplateSubmitReq {
    pub workspace_id: String,
    #[serde(default)]
    pub template_id: Option<String>,
    pub name: String,
    /// `"app_template"` | `"dev_template"` | `"skill"` | `"mcp"` | `"plugin"`
    pub resource_kind: String,
    pub version: String,
    pub summary: String,
    pub archive_path: String,
    /// `"all_members"` | `"departments"` | `"members"`
    #[serde(default)]
    pub visibility_mode: Option<String>,
    #[serde(default)]
    pub visible_department_ids: Vec<String>,
    #[serde(default)]
    pub visible_member_ids: Vec<String>,
}

/// Admin or delegated `template_admin` review decision for an org template (`org.template.review`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgTemplateReviewReq {
    pub workspace_id: String,
    pub template_id: String,
    pub approved: bool,
    #[serde(default)]
    pub review_note: Option<String>,
    /// `"all_members"` | `"departments"` | `"members"`
    #[serde(default)]
    pub visibility_mode: Option<String>,
    #[serde(default)]
    pub visible_department_ids: Vec<String>,
    #[serde(default)]
    pub visible_member_ids: Vec<String>,
}

fn default_max_org_template_bytes() -> u64 {
    DEFAULT_MAX_ORG_TEMPLATE_BYTES
}

fn default_org_template_storage_backend() -> String {
    "org_server_disk".to_string()
}

/// Organization template storage & size policy (`org.template.policy.update`, default 2 GiB).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgTemplatePolicyDto {
    #[serde(default = "default_max_org_template_bytes")]
    #[specta(type = f64)]
    pub max_template_bytes: u64,
    /// `"org_server_disk"` | `"org_s3_oss"`
    #[serde(default = "default_org_template_storage_backend")]
    pub storage_backend: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub s3_prefix: Option<String>,
}

impl Default for OrgTemplatePolicyDto {
    fn default() -> Self {
        Self {
            max_template_bytes: DEFAULT_MAX_ORG_TEMPLATE_BYTES,
            storage_backend: default_org_template_storage_backend(),
            s3_bucket: None,
            s3_prefix: None,
        }
    }
}

/// Real probe result for `DataConnectionTest` (`data_connection.test`, `C-05`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Type, JsonSchema)]
pub struct DataConnectionTestResult {
    pub ok: bool,
    pub connection_id: String,
    pub platform_id: String,
    pub transport_kind: String,
    pub source_scope: String,
    pub status: String,
    #[specta(type = f64)]
    pub latency_ms: u64,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tools_count: Option<u32>,
}

/// Persisted project resource association bindings (`.wpmmcc-dev/resource-bindings.json`, `C-05`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct ProjectResourceBindingsDto {
    #[serde(default)]
    pub project_dir: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default)]
    pub container_ids: Vec<String>,
    #[serde(default)]
    pub app_ids: Vec<String>,
    #[serde(default)]
    pub data_connection_ids: Vec<String>,
    #[serde(default)]
    pub server_ids: Vec<String>,
    #[serde(default)]
    pub updated_at: String,
}

/// Download, SHA-256 verify, and install/create/mount an approved Org private template or skill (`org.template.materialize`, `O-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgTemplateMaterializeReq {
    pub workspace_id: String,
    pub template_id: String,
    /// `"install_app"` | `"create_project"` | `"mount_skill"`
    pub mode: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub app_name: Option<String>,
    #[serde(default)]
    pub target_host_id: Option<String>,
    #[serde(default)]
    pub host_port: Option<u16>,
    #[serde(default)]
    pub target_project_dir: Option<String>,
    #[serde(default)]
    pub project_name: Option<String>,
    #[serde(default)]
    pub target_agents: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_pre_2a_integrations_vault_deserializes_without_configured_flags() {
        let legacy_view_json = r#"{
            "oss": {
                "provider": "minio-s3",
                "endpoint": "https://oss.example.invalid",
                "bucket": "b1",
                "region": "us-east-1",
                "access_key_id": "ak1"
            },
            "r2": {
                "account_id": "acct1",
                "endpoint": "https://r2.example.invalid",
                "bucket": "b2",
                "access_key_id": "ak2"
            },
            "cf_tunnel": {
                "enabled": true,
                "account_id": "cf1",
                "zone_domain": "example.invalid",
                "tunnel_name": "t1"
            },
            "git_platforms": [
                {
                    "platform": "github",
                    "base_url": "https://api.github.com",
                    "username": "u1"
                }
            ]
        }"#;

        let view: GlobalIntegrationsView = serde_json::from_str(legacy_view_json)
            .expect("legacy pre-2A integrations-vault view must deserialize cleanly");
        assert_eq!(view.oss.provider, "minio-s3");
        assert!(!view.oss.secret_configured);
        assert_eq!(view.r2.account_id, "acct1");
        assert!(!view.r2.secret_configured);
        assert!(view.cf_tunnel.enabled);
        assert!(!view.cf_tunnel.token_configured);
        assert_eq!(view.cf_tunnel.api_base_url, "");
        assert_eq!(view.git_platforms.len(), 1);
        assert_eq!(view.git_platforms[0].platform, "github");
        assert!(!view.git_platforms[0].token_configured);
        assert!(!view.auto_handoff_deploy_failure);
        assert_eq!(view.default_handoff_agent_id, None);
    }

    #[test]
    fn legacy_pre_2a_ade_task_assignment_deserializes_without_phase2a_fields() {
        let legacy_ade_json = r#"{
            "assignment_id": "ade_1",
            "project_id": "proj_1",
            "project_dir": "/tmp/proj_1",
            "item_kind": "board_task",
            "item_id": "card_1",
            "title": "Fix build",
            "assigned_agent_id": "claude",
            "execution_rules": "run tests",
            "status": "assigned",
            "task_doc_path": "/tmp/proj_1/.agents/ade-tasks/ade_1.md",
            "interactions": [],
            "updated_at": "2026-12-18T00:00:00Z"
        }"#;
        let ade: AdeTaskAssignment = serde_json::from_str(legacy_ade_json)
            .expect("legacy pre-2A AdeTaskAssignment must deserialize cleanly");
        assert_eq!(ade.task_category, None);
        assert_eq!(ade.continuation_ticket, None);
        assert_eq!(ade.scope_kind, "project");
        assert_eq!(ade.lifecycle_mode, "stateful_worktree");
    }

    #[test]
    fn phase2b_catalog_snapshot_preserves_v1_signing_bytes_and_roundtrips_dtos() {
        let mut snap = OfficialCatalogSnapshotManifest {
            schema: "wpmmcc.official.catalog.v1".into(),
            catalog_version: "2026.12.1".into(),
            sequence: 42,
            issued_at: "2026-12-19T00:00:00Z".into(),
            oss_sha256: "aaa".into(),
            skills_sha256: "bbb".into(),
            industry_solutions_sha256: None,
            public_key_b64: "pk".into(),
            signature_b64: "sig".into(),
        };
        let serialized_v1 = serde_json::to_string(&snap).unwrap();
        assert!(!serialized_v1.contains("industry_solutions_sha256"));
        assert_eq!(
            String::from_utf8(snap.canonical_signing_bytes()).unwrap(),
            "wpmmcc-official-catalog-v1\n2026.12.1\n42\n2026-12-19T00:00:00Z\naaa\nbbb"
        );

        snap.industry_solutions_sha256 = Some("ccc".into());
        let serialized_v2 = serde_json::to_string(&snap).unwrap();
        assert!(serialized_v2.contains("industry_solutions_sha256"));
        assert_eq!(
            String::from_utf8(snap.canonical_signing_bytes()).unwrap(),
            "wpmmcc-official-catalog-v2\n2026.12.1\n42\n2026-12-19T00:00:00Z\naaa\nbbb\nccc"
        );

        let sol = IndustrySolutionItem {
            solution_id: "sol_ecommerce".into(),
            slug: "ecommerce-retail".into(),
            industry_key: "ecommerce-retail".into(),
            name: "电商零售套件".into(),
            summary: "Omnichannel store + BI".into(),
            oss_project_ids: vec!["203".into(), "401".into(), "501".into()],
            skill_ids: vec!["mcp_stripe_official".into(), "sk_wpmmcc_workflow".into()],
            sample_workflow_json: Some("{\"nodes\":[]}".into()),
            status: "active".into(),
            version: "1.0.0".into(),
            updated_by: "admin".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        };
        let sol_round: IndustrySolutionItem =
            serde_json::from_str(&serde_json::to_string(&sol).unwrap()).unwrap();
        assert_eq!(sol, sol_round);

        let sim = SimulationModeState {
            enabled: true,
            mock_service_url: Some("http://127.0.0.1:9910".into()),
        };
        let sim_round: SimulationModeState =
            serde_json::from_str(&serde_json::to_string(&sim).unwrap()).unwrap();
        assert_eq!(sim, sim_round);

        let grant = OrgMcpGrantRecord {
            grant_id: "gr_1".into(),
            conn_id: "conn_feishu".into(),
            subject_type: "member".into(),
            subject_id: "mem_1".into(),
            access_mode: "read_only".into(),
            allowed_tools: vec!["feishu_read_doc".into()],
            policy_version: 3,
            revoked_at: None,
        };
        let grant_round: OrgMcpGrantRecord =
            serde_json::from_str(&serde_json::to_string(&grant).unwrap()).unwrap();
        assert_eq!(grant, grant_round);
    }

    #[test]
    fn phase2d_dtos_domain_validation_and_git_compat() {
        assert_eq!(WPMBAK1_MAGIC, b"WPMBAK1");
        assert_eq!(DEFAULT_MAX_ORG_TEMPLATE_BYTES, 2_147_483_648);

        assert_eq!(GitPlatformAuth::normalize_platform("github"), Some("github"));
        assert_eq!(GitPlatformAuth::normalize_platform("gitlab"), Some("gitlab"));
        assert_eq!(GitPlatformAuth::normalize_platform("gitee"), Some("gitee"));
        assert_eq!(GitPlatformAuth::normalize_platform("gitea"), Some("gitea"));
        assert_eq!(GitPlatformAuth::normalize_platform("forgejo"), Some("gitea"));
        assert_eq!(GitPlatformAuth::normalize_platform("unknown"), None);

        assert!(validate_tunnel_domain("app.example.com").is_ok());
        assert!(validate_tunnel_domain("sub-1.test.wanyu.cc").is_ok());
        assert!(validate_tunnel_domain("localhost").is_err());
        assert!(validate_tunnel_domain("bad host.com").is_err());
        assert!(validate_tunnel_domain("bad.com;rm -rf /").is_err());
        assert!(validate_tunnel_domain("bad.com{proxy}").is_err());
        assert!(validate_tunnel_domain("bad.com\nreverse_proxy").is_err());

        let policy: OrgTemplatePolicyDto = serde_json::from_str("{}").unwrap();
        assert_eq!(policy.max_template_bytes, 2_147_483_648);
        assert_eq!(policy.storage_backend, "org_server_disk");

        let plan = BackupPlanRecord {
            plan_id: "bplan_1".into(),
            workspace_id: "personal".into(),
            name: "Nightly MinIO".into(),
            scope: "project".into(),
            target_id: Some("proj_1".into()),
            project_dir: Some("/tmp/proj".into()),
            target_provider: BackupProviderKind::Minio,
            addressing_style: "path_style".into(),
            endpoint: "https://minio.example.invalid".into(),
            bucket_or_root: "backups".into(),
            region: "us-east-1".into(),
            prefix: "wpmmcc/".into(),
            credential_ref: Some("vault:bplan_1".into()),
            schedule_cron: Some("0 2 * * *".into()),
            retention_count: 7,
            encrypt: true,
            enabled: true,
            ownership_scope: "personal".into(),
            last_run_at: None,
            last_backup_id: None,
            created_at: "2026-12-19T00:00:00Z".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        };
        let plan_round: BackupPlanRecord =
            serde_json::from_str(&serde_json::to_string(&plan).unwrap()).unwrap();
        assert_eq!(plan_round, plan);
    }
}
