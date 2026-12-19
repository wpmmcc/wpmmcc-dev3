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
    /// `ready` | `unprobed` | `unreachable`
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
    /// `github` | `gitlab` | `gitee` | `forgejo`
    #[serde(default)]
    pub platform: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub token_configured: bool,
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
}
