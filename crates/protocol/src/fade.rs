//! FADE (`F00`–`F09`) Single-Source Contracts (`docs/fade/README.md`, `access.md`, `backlog.md`):
//! - Multi-Workspace Attribution (`Personal` free/no-login + multiple independent `Organization` workspaces)
//! - Independent Org Identity (`Q03`), 1-Instance-1-Org with Departments (`Q02`), Per-Instance Licensing (`B01`/`Q01`)
//! - License Expiry Non-Disruptive Mutation Guard (`B04`), Short-Term Offline Lease (`Q04`), Default Export Deny (`Q05`)
//! - 6 Role Templates + Asset/Action Authorization Pipeline + 5-Step Revocation & Quarantine State Machine (`access.md`)
//! - Separated `Project` / `Application` / `Release` / `Deployment` / `Host` / `Container` Lifecycle & `Q08` Conversion
//! - `T0`–`T4` Template Maturity Evidence Gates, Dual-Approval Public Templates (`Q07`), & Pinned Task Queue (`Q06`)

use std::collections::BTreeSet;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use specta::Type;

pub const FADE_SCHEMA_VERSION: u32 = 1;
pub const PERSONAL_WORKSPACE_ID: &str = "personal";
pub const DEFAULT_OFFLINE_LEASE_TTL_HOURS: u32 = 72;
pub const MAX_OFFLINE_LEASE_TTL_HOURS: u32 = 168;
pub const QUARANTINE_RETENTION_DAYS: u32 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeWorkspaceType {
    Personal,
    Organization,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeConnectionState {
    /// Personal local-only or actively verified online org session.
    ActiveOnline,
    /// Org server unreachable, operating within valid unexpired offline lease (`Q04`).
    OfflineLeaseValid,
    /// Offline lease expired or disabled while org server unreachable -> org workspace locked (`Q04`).
    OfflineLeaseExpired,
    /// Explicitly logged out / disconnected -> interactive access closed & managed content locked (`access.md` §3).
    DisconnectedLocked,
    /// Member or device revoked -> locked pending/during/after 5-step cleanup (`access.md` §3).
    RevokedLocked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeLicenseState {
    /// Personal workspace (free forever, independent of org licenses, `B03`).
    NotApplicable,
    /// Active paid org instance license.
    Active,
    /// Official cloud portal unreachable, but local signed instance license is still within `expires_at` (`README.md` §2).
    CloudUnreachableGrace,
    /// Instance license expired: existing business keeps running, mutations restricted (`B04`).
    ExpiredRestricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeOrgRole {
    Owner,
    Admin,
    Developer,
    Operator,
    Tester,
    Viewer,
}

impl FadeOrgRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Developer => "developer",
            Self::Operator => "operator",
            Self::Tester => "tester",
            Self::Viewer => "viewer",
        }
    }

    pub fn from_role_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "developer" | "dev" => Some(Self::Developer),
            "operator" | "ops" => Some(Self::Operator),
            "tester" | "qa" => Some(Self::Tester),
            "viewer" | "readonly" | "read_only" => Some(Self::Viewer),
            _ => None,
        }
    }

    /// Role template default actions (`access.md` §2).
    /// IMPORTANT: Role templates do NOT automatically grant unrestricted asset scope,
    /// project source read for Admin/Operator, project export (`Q05`), local exec (`B02`), or prod deploy!
    pub fn default_template_actions(&self) -> Vec<FadeAction> {
        match self {
            Self::Owner => vec![
                FadeAction::ProjectCreate,
                FadeAction::ProjectReadMeta,
                FadeAction::MemberAndDeviceManage,
                FadeAction::PolicyConfigure,
                FadeAction::LicenseRenew,
                FadeAction::RevokeMemberOrDevice,
                FadeAction::AuditRead,
                FadeAction::BackupCreate,
                FadeAction::BackupRestore,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::TemplateApproveInternal,
                FadeAction::TemplateSubmitPublic,
                FadeAction::BastionUse,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowManage,
                FadeAction::WorkflowRun,
                FadeAction::TunnelManage,
                FadeAction::GitManage,
            ],
            Self::Admin => vec![
                FadeAction::ProjectReadMeta,
                FadeAction::MemberAndDeviceManage,
                FadeAction::PolicyConfigure,
                FadeAction::RevokeMemberOrDevice,
                FadeAction::AuditRead,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::TemplateApproveInternal,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowManage,
                FadeAction::TunnelManage,
                FadeAction::GitManage,
            ],
            Self::Developer => vec![
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectSourceRead,
                FadeAction::ProjectDevWrite,
                FadeAction::ProjectTestPreview,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::AgentUse,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowManage,
                FadeAction::WorkflowRun,
                FadeAction::GitManage,
            ],
            Self::Operator => vec![
                FadeAction::ProjectReadMeta,
                FadeAction::HostManage,
                FadeAction::AppOperate,
                FadeAction::RemoteDeployStaging,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::BastionUse,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowRun,
                FadeAction::TunnelManage,
            ],
            Self::Tester => vec![
                FadeAction::ProjectReadMeta,
                FadeAction::ProjectTestPreview,
                FadeAction::TemplateUsePublic,
                FadeAction::TemplateUseOrgPrivate,
                FadeAction::BastionUse,
                FadeAction::McpGatewayUse,
                FadeAction::WorkflowRun,
            ],
            Self::Viewer => vec![FadeAction::ProjectReadMeta],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeAction {
    ProjectCreate,
    ProjectReadMeta,
    ProjectSourceRead,
    ProjectDevWrite,
    ProjectTestPreview,
    ProjectExport,
    LocalRuntimeExec,
    RemoteDeployStaging,
    RemoteDeployProd,
    HostManage,
    AppOperate,
    TemplateUsePublic,
    TemplateUseOrgPrivate,
    TemplateAuthorInternal,
    TemplateApproveInternal,
    TemplateSubmitPublic,
    AgentUse,
    AgentExtensionInstall,
    BackupCreate,
    BackupRestore,
    MemberAndDeviceManage,
    PolicyConfigure,
    LicenseRenew,
    RevokeMemberOrDevice,
    AuditRead,
    BastionUse,
    McpGatewayUse,
    WorkflowManage,
    WorkflowRun,
    TunnelManage,
    GitManage,
}

impl FadeAction {
    /// `B04` & `access.md` §3: When an org instance license expires, existing business keeps running,
    /// and ONLY status queries, renewal, revocation, admin backup, and emergency fault recovery are allowed.
    /// Adding members, creating projects, dev tasks, new deployments, and template publishing are forbidden!
    pub fn allowed_during_license_expiry(&self, is_emergency_recovery: bool) -> bool {
        match self {
            Self::ProjectReadMeta
            | Self::AuditRead
            | Self::LicenseRenew
            | Self::RevokeMemberOrDevice
            | Self::BackupCreate => true,
            Self::BackupRestore | Self::AppOperate | Self::BastionUse => is_emergency_recovery,
            Self::ProjectCreate
            | Self::ProjectSourceRead
            | Self::ProjectDevWrite
            | Self::ProjectTestPreview
            | Self::ProjectExport
            | Self::LocalRuntimeExec
            | Self::RemoteDeployStaging
            | Self::RemoteDeployProd
            | Self::HostManage
            | Self::TemplateUsePublic
            | Self::TemplateUseOrgPrivate
            | Self::TemplateAuthorInternal
            | Self::TemplateApproveInternal
            | Self::TemplateSubmitPublic
            | Self::AgentUse
            | Self::AgentExtensionInstall
            | Self::MemberAndDeviceManage
            | Self::PolicyConfigure
            | Self::McpGatewayUse
            | Self::WorkflowManage
            | Self::WorkflowRun
            | Self::TunnelManage
            | Self::GitManage => false,
        }
    }

    /// `B03` & `access.md` §2: Personal workspace capabilities.
    /// Personal has full own-project dev/import/export, local & multi-server deploy, public templates & agent extensions,
    /// but NO custom private template authoring/publishing and NO org private assets/admin.
    pub fn allowed_in_personal_workspace(&self) -> bool {
        match self {
            Self::ProjectCreate
            | Self::ProjectReadMeta
            | Self::ProjectSourceRead
            | Self::ProjectDevWrite
            | Self::ProjectTestPreview
            | Self::ProjectExport
            | Self::LocalRuntimeExec
            | Self::RemoteDeployStaging
            | Self::RemoteDeployProd
            | Self::HostManage
            | Self::AppOperate
            | Self::TemplateUsePublic
            | Self::AgentUse
            | Self::AgentExtensionInstall
            | Self::BackupCreate
            | Self::BackupRestore
            | Self::WorkflowManage
            | Self::WorkflowRun
            | Self::TunnelManage
            | Self::GitManage => true,
            Self::TemplateUseOrgPrivate
            | Self::TemplateAuthorInternal
            | Self::TemplateApproveInternal
            | Self::TemplateSubmitPublic
            | Self::MemberAndDeviceManage
            | Self::PolicyConfigure
            | Self::LicenseRenew
            | Self::RevokeMemberOrDevice
            | Self::AuditRead
            | Self::BastionUse
            | Self::McpGatewayUse => false,
        }
    }

    pub fn requires_l3_human_approval(&self) -> bool {
        matches!(self, Self::RemoteDeployProd)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeAssetType {
    Project,
    ProjectSource,
    Application,
    Release,
    Deployment,
    Container,
    Database,
    Volume,
    PrivateImage,
    Network,
    PortBinding,
    HostServer,
    GitCredential,
    Template,
    AgentExtension,
    TaskRecord,
    PreviewTunnel,
    BackupArchive,
    SecretKey,
}

/// First-class Workspace boundary (`Personal` or a single `Organization` instance, `F01-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeWorkspace {
    pub workspace_id: String,
    pub workspace_type: FadeWorkspaceType,
    pub display_name: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    #[serde(default)]
    pub org_instance_id: Option<String>,
    #[serde(default)]
    pub org_server_url: Option<String>,
    #[serde(default)]
    pub department_id: Option<String>,
    /// Independent org member ID (`Q03` — never merged by email or cloud user ID!).
    #[serde(default)]
    pub active_member_id: Option<String>,
    #[serde(default)]
    pub active_member_login: Option<String>,
    #[serde(default)]
    pub active_role: Option<FadeOrgRole>,
    pub device_id: String,
    pub connection_state: FadeConnectionState,
    pub license_state: FadeLicenseState,
    #[serde(default)]
    pub offline_allowed: bool,
    #[serde(default)]
    pub offline_lease_expires_at: Option<String>,
    #[specta(type = f64)]
    pub policy_version: u64,
    pub updated_at: String,
}

impl FadeWorkspace {
    pub fn canonical_org_workspace_id(org_instance_id: &str, organization_id: &str) -> String {
        format!(
            "org_ws_{}_{}",
            org_instance_id.trim(),
            organization_id.trim()
        )
    }

    pub fn personal_default(device_id: &str, now_rfc3339: &str) -> Self {
        Self {
            workspace_id: PERSONAL_WORKSPACE_ID.to_string(),
            workspace_type: FadeWorkspaceType::Personal,
            display_name: "Personal Workspace".to_string(),
            organization_id: None,
            org_instance_id: None,
            org_server_url: None,
            department_id: None,
            active_member_id: None,
            active_member_login: None,
            active_role: None,
            device_id: device_id.to_string(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::NotApplicable,
            offline_allowed: true,
            offline_lease_expires_at: None,
            policy_version: 1,
            updated_at: now_rfc3339.to_string(),
        }
    }
}

/// Mandatory attribution envelope attached to every private resource (`access.md` §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeAssetEnvelope {
    pub workspace_id: String,
    pub workspace_type: FadeWorkspaceType,
    #[serde(default)]
    pub organization_id: Option<String>,
    pub asset_type: FadeAssetType,
    pub asset_id: String,
    pub display_name: String,
    /// Note (`access.md` §1): Creator is NOT automatically the owner! In org workspaces, `owner_id` is the org or designated owner.
    pub owner_id: String,
    pub created_by: String,
    #[specta(type = f64)]
    pub policy_version: u64,
    #[serde(default)]
    pub host_id: Option<String>,
    /// `B02`: When true, local execution/download is strictly forbidden on member devices.
    #[serde(default)]
    pub remote_only: bool,
    /// `Q05`: Defaults to `true` in Personal workspace and `false` in Organization workspace!
    pub export_allowed: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl FadeAssetEnvelope {
    pub fn validate_invariants(&self) -> Result<(), String> {
        if self.workspace_id.trim().is_empty() || self.asset_id.trim().is_empty() {
            return Err("ASSET_ATTRIBUTION_MISSING: workspace_id and asset_id are required".into());
        }
        match self.workspace_type {
            FadeWorkspaceType::Personal => {
                if self.workspace_id != PERSONAL_WORKSPACE_ID || self.organization_id.is_some() {
                    return Err(
                        "ASSET_ATTRIBUTION_CONFLICT: personal asset must not carry organization_id"
                            .into(),
                    );
                }
            }
            FadeWorkspaceType::Organization => {
                let org_id = self.organization_id.as_deref().unwrap_or("").trim();
                if org_id.is_empty() || self.workspace_id == PERSONAL_WORKSPACE_ID {
                    return Err(
                        "ASSET_ATTRIBUTION_CONFLICT: organization asset must carry organization_id"
                            .into(),
                    );
                }
            }
        }
        if matches!(
            self.asset_type,
            FadeAssetType::Deployment | FadeAssetType::Container | FadeAssetType::Volume | FadeAssetType::PortBinding
        ) && self.host_id.as_deref().unwrap_or("").trim().is_empty()
        {
            return Err("ASSET_ATTRIBUTION_MISSING: runtime asset requires host_id".into());
        }
        Ok(())
    }

    /// Reject any cross-workspace reference (`access.md` §1: app, host, volume, credential must belong to the exact same workspace).
    pub fn ensure_same_workspace(&self, other: &FadeAssetEnvelope) -> Result<(), String> {
        self.validate_invariants()?;
        other.validate_invariants()?;
        if self.workspace_id != other.workspace_id
            || self.workspace_type != other.workspace_type
            || self.organization_id != other.organization_id
        {
            return Err(format!(
                "CROSS_WORKSPACE_REFERENCE_DENIED: asset `{}` in `{}` cannot reference `{}` in `{}`",
                self.asset_id, self.workspace_id, other.asset_id, other.workspace_id
            ));
        }
        Ok(())
    }
}

/// Department inside a single-org `org-server` instance (`Q02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeDepartment {
    pub department_id: String,
    pub organization_id: String,
    pub name: String,
    #[serde(default)]
    pub parent_department_id: Option<String>,
    pub created_at: String,
}

/// Independent Organization Member & fine-grained Asset/Action Grants (`Q03`, `F02-03`, `F02-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeOrgMemberGrant {
    pub member_id: String,
    pub org_instance_id: String,
    pub organization_id: String,
    /// Login handle inside this org instance (independent of website email/account!).
    pub login_handle: String,
    pub display_name: String,
    #[serde(default)]
    pub department_id: Option<String>,
    pub role: FadeOrgRole,
    /// `"active"` | `"disabled"` | `"revoked"`
    pub status: String,
    /// Actions explicitly granted in addition to role template defaults.
    #[serde(default)]
    pub extra_actions: Vec<FadeAction>,
    /// Actions explicitly revoked from role template defaults.
    #[serde(default)]
    pub denied_actions: Vec<FadeAction>,
    /// Explicit project IDs this member is authorized to access.
    #[serde(default)]
    pub granted_project_ids: Vec<String>,
    /// Explicit project IDs authorized for export (`Q05` — default empty!).
    #[serde(default)]
    pub export_authorized_project_ids: Vec<String>,
    /// Explicit host IDs (`"local"` or remote `server_id`) this member may deploy/run on (`B02`).
    #[serde(default)]
    pub granted_host_ids: Vec<String>,
    /// Explicit application IDs this member may operate/use.
    #[serde(default)]
    pub granted_app_ids: Vec<String>,
    /// Explicit authorized device IDs for this member.
    #[serde(default)]
    pub authorized_device_ids: Vec<String>,
    #[specta(type = f64)]
    pub policy_version: u64,
    pub updated_at: String,
}

impl FadeOrgMemberGrant {
    pub fn has_action(&self, action: FadeAction) -> bool {
        if self.status != "active" {
            return false;
        }
        if self.denied_actions.contains(&action) {
            return false;
        }
        self.role.default_template_actions().contains(&action)
            || self.extra_actions.contains(&action)
    }
}

/// Authorized member device record & offline policy (`F02-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeDeviceRecord {
    pub device_id: String,
    pub organization_id: String,
    pub member_id: String,
    pub device_label: String,
    pub platform_os: String,
    /// `"active"` | `"revoked"`
    pub status: String,
    pub local_exec_authorized: bool,
    pub offline_lease_allowed: bool,
    pub offline_lease_ttl_hours: u32,
    pub last_seen_at: String,
}

/// Default feature entitlements included in Phase 2D v2 organization instance licenses.
pub const ORG_LICENSE_V2_INCLUDED_FEATURES: &[&str] = &[
    "mcp_gateway",
    "bastion",
    "workflow",
    "git_governance",
    "org_templates",
];

/// Ed25519-signed Organization Instance License issued by `cloud-api` (`B01`, `B04`, `Q01`, `F08-02`..`F08-03`).
/// When `seat_limit` is `None` and `included_features` is empty (`schema_version = 1`),
/// serialization stays byte-for-byte identical to v1 so existing Ed25519 signatures remain valid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgInstanceLicensePayload {
    pub schema_version: u32,
    pub license_id: String,
    pub order_id: String,
    pub org_instance_id: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    pub plan_sku: String,
    /// Explicitly `false`: website buyer never receives org member/admin login (`B01`, `Q03`).
    pub buyer_grants_org_admin: bool,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat_limit: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub included_features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SignedOrgInstanceLicense {
    pub payload: OrgInstanceLicensePayload,
    pub issuer_public_key_b64: String,
    pub signature_b64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseRefundQuery {
    pub signed_license: SignedOrgInstanceLicense,
    pub nonce: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LicenseRefundStatus {
    pub refunded: bool,
    pub signature_b64: String,
}

impl LicenseRefundQuery {
    fn status_message(&self, refunded: bool) -> Vec<u8> {
        format!("wpmmcc-refund-v1:{}:{}:{}", self.signed_license.signature_b64, self.nonce, refunded)
            .into_bytes()
    }

    pub fn sign_status(&self, refunded: bool, key: &Ed25519KeyPair) -> LicenseRefundStatus {
        LicenseRefundStatus {
            refunded,
            signature_b64: B64.encode(key.sign(&self.status_message(refunded)).as_ref()),
        }
    }

    pub fn verify_status(&self, status: &LicenseRefundStatus, issuer: &str) -> Result<(), String> {
        self.signed_license.verify_signature(Some(issuer))?;
        let key = B64.decode(issuer).map_err(|_| "invalid issuer")?;
        let signature = B64.decode(&status.signature_b64).map_err(|_| "invalid signature")?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(&self.status_message(status.refunded), &signature)
            .map_err(|_| "invalid refund status proof".into())
    }
}

impl SignedOrgInstanceLicense {
    pub fn sign_with_keypair(
        mut payload: OrgInstanceLicensePayload,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self, String> {
        payload.buyer_grants_org_admin = false;
        let msg = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let sig = keypair.sign(&msg);
        Ok(Self {
            payload,
            issuer_public_key_b64: B64.encode(keypair.public_key().as_ref()),
            signature_b64: B64.encode(sig.as_ref()),
        })
    }

    pub fn verify_signature(&self, trusted_pubkey_b64: Option<&str>) -> Result<(), String> {
        if self.payload.buyer_grants_org_admin {
            return Err("B01_VIOLATION: buyer_grants_org_admin must be false".into());
        }
        let pub_b64 = trusted_pubkey_b64.unwrap_or(&self.issuer_public_key_b64);
        let pub_bytes = B64
            .decode(pub_b64.trim())
            .map_err(|e| format!("invalid license public key base64: {e}"))?;
        let sig_bytes = B64
            .decode(self.signature_b64.trim())
            .map_err(|e| format!("invalid license signature base64: {e}"))?;
        let msg = serde_json::to_vec(&self.payload).map_err(|e| e.to_string())?;
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| "LICENSE_SIGNATURE_INVALID: Ed25519 verification failed".to_string())
    }

    pub fn is_expired_at(&self, now_rfc3339: &str) -> bool {
        let Ok(exp) = chrono::DateTime::parse_from_rfc3339(&self.payload.expires_at) else {
            return true;
        };
        let Ok(now) = chrono::DateTime::parse_from_rfc3339(now_rfc3339) else {
            return true;
        };
        now >= exp
    }
}

/// Ed25519-signed Short-Term Offline Lease issued by `org-server` to an authorized device (`Q04`, `F02-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct OrgOfflineLeasePayload {
    pub lease_id: String,
    pub org_instance_id: String,
    pub organization_id: String,
    pub workspace_id: String,
    pub member_id: String,
    pub device_id: String,
    pub allowed_actions: Vec<FadeAction>,
    pub granted_project_ids: Vec<String>,
    pub granted_app_ids: Vec<String>,
    #[specta(type = f64)]
    pub policy_version: u64,
    pub issued_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct SignedOrgOfflineLease {
    pub payload: OrgOfflineLeasePayload,
    pub org_public_key_b64: String,
    pub signature_b64: String,
}

impl SignedOrgOfflineLease {
    pub fn sign_with_keypair(
        payload: OrgOfflineLeasePayload,
        keypair: &Ed25519KeyPair,
    ) -> Result<Self, String> {
        let msg = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let sig = keypair.sign(&msg);
        Ok(Self {
            payload,
            org_public_key_b64: B64.encode(keypair.public_key().as_ref()),
            signature_b64: B64.encode(sig.as_ref()),
        })
    }

    pub fn verify_active_at(
        &self,
        expected_org_pubkey_b64: &str,
        workspace_id: &str,
        member_id: &str,
        device_id: &str,
        now_rfc3339: &str,
    ) -> Result<(), String> {
        let pub_bytes = B64
            .decode(expected_org_pubkey_b64.trim())
            .map_err(|e| format!("invalid org pubkey: {e}"))?;
        let sig_bytes = B64
            .decode(self.signature_b64.trim())
            .map_err(|e| format!("invalid lease signature: {e}"))?;
        let msg = serde_json::to_vec(&self.payload).map_err(|e| e.to_string())?;
        UnparsedPublicKey::new(&ED25519, &pub_bytes)
            .verify(&msg, &sig_bytes)
            .map_err(|_| "OFFLINE_LEASE_SIGNATURE_INVALID".to_string())?;

        if self.payload.workspace_id != workspace_id
            || self.payload.member_id != member_id
            || self.payload.device_id != device_id
        {
            return Err("OFFLINE_LEASE_SCOPE_MISMATCH".into());
        }
        let issued = chrono::DateTime::parse_from_rfc3339(&self.payload.issued_at)
            .map_err(|_| "OFFLINE_LEASE_INVALID_ISSUED_AT".to_string())?;
        let exp = chrono::DateTime::parse_from_rfc3339(&self.payload.expires_at)
            .map_err(|_| "OFFLINE_LEASE_INVALID_EXPIRES_AT".to_string())?;
        let now = chrono::DateTime::parse_from_rfc3339(now_rfc3339)
            .map_err(|_| "OFFLINE_LEASE_INVALID_NOW".to_string())?;
        if exp <= issued || now < issued
            || exp - issued > chrono::Duration::hours(i64::from(MAX_OFFLINE_LEASE_TTL_HOURS))
        {
            return Err("OFFLINE_LEASE_EXCEEDS_MAX_WINDOW".into());
        }
        if now >= exp {
            return Err("OFFLINE_LEASE_EXPIRED".into());
        }
        Ok(())
    }
}

/// Unified 6-step Authorization Input & Decision (`access.md` §1, `F01-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeAuthorizationCheckInput {
    pub workspace: FadeWorkspace,
    pub target_asset: Option<FadeAssetEnvelope>,
    pub action: FadeAction,
    pub member_grant: Option<FadeOrgMemberGrant>,
    pub device_record: Option<FadeDeviceRecord>,
    pub offline_lease: Option<SignedOrgOfflineLease>,
    pub expected_org_pubkey_b64: Option<String>,
    pub l3_human_approved: bool,
    pub is_emergency_recovery: bool,
    pub now_rfc3339: String,
}

/// Enforce the exact 6-step authorization sequence from `docs/fade/access.md` §1:
/// 1. Verify identity & device -> 2. Confirm target workspace & asset attribution ->
/// 3. Verify member status, instance license, or valid offline lease ->
/// 4. Verify role, concrete asset scope & action -> 5. Enforce required human L3 approval ->
/// 6. Fail-closed on any missing, expired, or conflicting element.
pub fn evaluate_fade_authorization(input: &FadeAuthorizationCheckInput) -> Result<(), String> {
    // Step 1 & 2: Confirm workspace & asset attribution match
    if let Some(ref asset) = input.target_asset {
        asset.validate_invariants()?;
        if asset.workspace_id != input.workspace.workspace_id
            || asset.workspace_type != input.workspace.workspace_type
            || asset.organization_id != input.workspace.organization_id
        {
            return Err(format!(
                "WORKSPACE_ATTRIBUTION_MISMATCH: target asset `{}` belongs to `{}`, not `{}`",
                asset.asset_id, asset.workspace_id, input.workspace.workspace_id
            ));
        }
    }

    // Personal workspace path: zero org dependency (`B03`, `access.md` §1)
    if input.workspace.workspace_type == FadeWorkspaceType::Personal {
        if input.workspace.workspace_id != PERSONAL_WORKSPACE_ID {
            return Err("PERSONAL_WORKSPACE_ID_INVALID".into());
        }
        if !input.action.allowed_in_personal_workspace() {
            return Err(format!(
                "PERSONAL_ACTION_NOT_SUPPORTED: action `{:?}` is not available in free personal workspace",
                input.action
            ));
        }
        if input.action.requires_l3_human_approval() && !input.l3_human_approved {
            return Err("L3_HUMAN_APPROVAL_REQUIRED".into());
        }
        return Ok(());
    }

    // Organization workspace path
    let org_id = input
        .workspace
        .organization_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "ORG_WORKSPACE_MISSING_ORG_ID".to_string())?;
    let inst_id = input
        .workspace
        .org_instance_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "ORG_WORKSPACE_MISSING_INSTANCE_ID".to_string())?;

    match input.workspace.connection_state {
        FadeConnectionState::DisconnectedLocked => {
            return Err("WORKSPACE_DISCONNECTED_LOCKED: re-login required".into());
        }
        FadeConnectionState::RevokedLocked => {
            return Err("WORKSPACE_REVOKED_LOCKED: member or device access revoked".into());
        }
        FadeConnectionState::OfflineLeaseExpired => {
            return Err("OFFLINE_LEASE_EXPIRED_LOCKED: reconnect to org-server to verify".into());
        }
        FadeConnectionState::ActiveOnline | FadeConnectionState::OfflineLeaseValid => {}
    }

    // Step 3a: Member & device identity check (cannot merge across orgs or cloud accounts, `Q03`)
    let member = input
        .member_grant
        .as_ref()
        .ok_or_else(|| "ORG_MEMBER_SESSION_REQUIRED".to_string())?;
    if member.organization_id != org_id
        || member.org_instance_id != inst_id
        || Some(member.member_id.as_str()) != input.workspace.active_member_id.as_deref()
    {
        return Err("ORG_IDENTITY_BOUNDARY_VIOLATION: cross-org or mismatched member token".into());
    }
    if member.status != "active" {
        return Err(format!("ORG_MEMBER_INACTIVE: status={}", member.status));
    }

    let device = input
        .device_record
        .as_ref()
        .ok_or_else(|| "ORG_DEVICE_NOT_REGISTERED".to_string())?;
    if device.organization_id != org_id
        || device.member_id != member.member_id
        || device.device_id != input.workspace.device_id
        || device.status != "active"
        || (!member.authorized_device_ids.is_empty()
            && !member.authorized_device_ids.contains(&device.device_id))
    {
        return Err("ORG_DEVICE_UNAUTHORIZED_OR_REVOKED".into());
    }

    // Step 3b: Instance license expiry check (`B04`)
    if input.workspace.license_state == FadeLicenseState::NotApplicable {
        return Err("ORG_LICENSE_STATE_REQUIRED".into());
    }
    if input.workspace.license_state == FadeLicenseState::ExpiredRestricted
        && !input
            .action
            .allowed_during_license_expiry(input.is_emergency_recovery)
    {
        return Err(format!(
            "LICENSE_EXPIRED_MUTATION_RESTRICTED: existing services stay online, but `{:?}` is blocked until renewal",
            input.action
        ));
    }

    // Step 3c: Offline lease enforcement when operating offline (`Q04`)
    if input.workspace.connection_state == FadeConnectionState::OfflineLeaseValid {
        if !input.workspace.offline_allowed || !device.offline_lease_allowed {
            return Err("OFFLINE_WORK_DISABLED_BY_ADMIN".into());
        }
        let lease = input
            .offline_lease
            .as_ref()
            .ok_or_else(|| "OFFLINE_LEASE_MISSING".to_string())?;
        if lease.payload.policy_version != input.workspace.policy_version
            || input.workspace.policy_version == 0
            || lease.payload.organization_id != org_id || lease.payload.org_instance_id != inst_id
            || input.workspace.license_state == FadeLicenseState::ExpiredRestricted
        {
            return Err("OFFLINE_LEASE_POLICY_MISMATCH".into());
        }
        let pubkey = input
            .expected_org_pubkey_b64
            .as_deref()
            .ok_or_else(|| "ORG_PUBLIC_KEY_MISSING".to_string())?;
        lease.verify_active_at(
            pubkey,
            &input.workspace.workspace_id,
            &member.member_id,
            &device.device_id,
            &input.now_rfc3339,
        )?;
        if !lease.payload.allowed_actions.contains(&input.action) {
            return Err(format!(
                "OFFLINE_LEASE_ACTION_EXCEEDED: `{:?}` not permitted offline",
                input.action
            ));
        }
    }

    // Step 4: Role + Concrete Asset Scope + Action check
    if !member.has_action(input.action) {
        return Err(format!(
            "ORG_ACTION_DENIED: role `{}` lacks `{:?}`",
            member.role.as_str(),
            input.action
        ));
    }

    if input.action == FadeAction::LocalRuntimeExec && !device.local_exec_authorized {
        return Err("ORG_LOCAL_EXEC_DEVICE_DENIED".into());
    }

    if let Some(ref asset) = input.target_asset {
        if asset.remote_only
            && matches!(
                input.action,
                FadeAction::LocalRuntimeExec | FadeAction::ProjectExport
            )
        {
            return Err("PROJECT_REMOTE_ONLY_ENFORCED: local execution and export are forbidden".into());
        }

        if input.action == FadeAction::ProjectExport
            && (!asset.export_allowed
                || !member
                    .export_authorized_project_ids
                    .contains(&asset.asset_id))
        {
            return Err("ORG_PROJECT_EXPORT_DEFAULT_DENIED: explicit per-project export authorization required".into());
        }

        match asset.asset_type {
            FadeAssetType::Project | FadeAssetType::ProjectSource => {
                // For non-Owner org members (`member.role != FadeOrgRole::Owner`), an empty `granted_project_ids: []`
                // grants zero org projects (`O-03`); `Owner` has full org asset visibility (while `ProjectExport`
                // remains strictly gated by `export_allowed` + `export_authorized_project_ids` above per `Q05`).
                let needs_project_scope = matches!(
                    input.action,
                    FadeAction::ProjectSourceRead
                        | FadeAction::ProjectDevWrite
                        | FadeAction::ProjectTestPreview
                        | FadeAction::ProjectExport
                        | FadeAction::LocalRuntimeExec
                );
                if needs_project_scope
                    && member.role != FadeOrgRole::Owner
                    && !member.granted_project_ids.contains(&asset.asset_id)
                {
                    return Err(format!(
                        "ORG_PROJECT_SCOPE_DENIED: member `{}` is not granted project `{}`",
                        member.login_handle, asset.asset_id
                    ));
                }
            }
            FadeAssetType::HostServer | FadeAssetType::Deployment | FadeAssetType::Container => {
                if let Some(ref hid) = asset.host_id
                    && matches!(
                        input.action,
                        FadeAction::HostManage
                            | FadeAction::RemoteDeployStaging
                            | FadeAction::RemoteDeployProd
                            | FadeAction::LocalRuntimeExec
                            | FadeAction::BastionUse
                    )
                    && member.role != FadeOrgRole::Owner
                    && !member.granted_host_ids.contains(hid)
                {
                    return Err(format!(
                        "ORG_HOST_SCOPE_DENIED: member `{}` is not granted target host `{hid}`",
                        member.login_handle
                    ));
                }
            }
            FadeAssetType::Application
                if matches!(input.action, FadeAction::AppOperate)
                    && member.role != FadeOrgRole::Owner
                    && !member.granted_app_ids.contains(&asset.asset_id) =>
            {
                return Err(format!(
                    "ORG_APP_SCOPE_DENIED: member `{}` is not granted application `{}`",
                    member.login_handle, asset.asset_id
                ));
            }
            _ => {}
        }
    }

    // Step 5: L3 Human Approval check
    if input.action.requires_l3_human_approval() && !input.l3_human_approved {
        return Err("L3_HUMAN_APPROVAL_REQUIRED: production write/deploy requires human confirmation".into());
    }

    Ok(())
}

/// 5-Step Revocation Trigger & Delivery Status (`access.md` §3, `F02-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeRevocationTrigger {
    MemberVoluntaryLeave,
    AdminRemoveMember,
    DeviceRevoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeRevocationState {
    PendingDelivery,
    WorkspaceLocked,
    UnsyncedQuarantined,
    LockedRetryPending,
    CleanedVerified,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeRevocationOrder {
    pub revocation_id: String,
    pub org_instance_id: String,
    pub organization_id: String,
    pub workspace_id: String,
    pub member_id: String,
    /// When `Some`, revokes only that single device; when `None`, revokes member across all devices!
    #[serde(default)]
    pub target_device_id: Option<String>,
    pub trigger: FadeRevocationTrigger,
    pub state: FadeRevocationState,
    pub reason: String,
    #[serde(default)]
    pub quarantined_unsynced_bundle: Option<String>,
    #[serde(default)]
    pub cleaned_asset_ids: Vec<String>,
    #[serde(default)]
    pub failed_asset_ids: Vec<String>,
    #[serde(default)]
    pub last_failure_reason: Option<String>,
    pub issued_by: String,
    pub issued_at: String,
    pub updated_at: String,
}

/// Offline handoff inventory. A manifest alone is never evidence of receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FadeHandoffManifest {
    pub schema_version: u32,
    pub revocation_id: String,
    pub workspace_id: String,
    pub device_id: String,
    pub member_id: String,
    pub files: std::collections::BTreeMap<String, String>,
}

impl FadeHandoffManifest {
    pub fn matches_order(&self, order: &FadeRevocationOrder, device: &str) -> bool {
        self.schema_version == 1
            && !self.files.is_empty()
            && self.revocation_id == order.revocation_id
            && self.workspace_id == order.workspace_id
            && self.member_id == order.member_id
            && self.device_id == device
            && order.target_device_id.as_deref().is_none_or(|d| d == device)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&("wpmmcc.fade.handoff.received.v1", self))
    }

    pub fn verify_receipt(&self, public_key: &str, signature: &str) -> bool {
        let (Ok(key), Ok(sig), Ok(data)) = (
            B64.decode(public_key),
            B64.decode(signature.trim()),
            self.signing_bytes(),
        ) else {
            return false;
        };
        UnparsedPublicKey::new(&ED25519, key).verify(&data, &sig).is_ok()
    }
}

/// Unified 4-Type Application taxonomy (Phase 2A Decision #19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeAppType {
    ContainerService,
    Shortcut,
    DataConnection,
    ProjectOutput,
}

fn default_container_service() -> FadeAppType {
    FadeAppType::ContainerService
}

fn default_true() -> bool {
    true
}

/// Shortcut application launch specification (`FadeAppType::Shortcut`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AppShortcutSpec {
    /// `"local_binary"` | `"external_url"` | `"system_app"`
    pub target_kind: String,
    pub target: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub working_dir: Option<String>,
    #[serde(default)]
    pub open_in_browser: bool,
    #[serde(default)]
    pub icon: Option<String>,
}

/// Data connection / MCP connector specification (`FadeAppType::DataConnection`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct AppDataConnectionSpec {
    pub platform_id: String,
    /// `"official_remote_http"` | `"self_hosted_container"` | `"org_mcp_gateway"`
    pub transport_kind: String,
    #[serde(default)]
    pub credential_ref: Option<String>,
    /// `"oauth2_pkce"` | `"bearer_token"` | `"api_key"` | `"org_gateway"`
    pub auth_mode: String,
    /// `"read_only"` | `"read_write"`
    pub granted_scopes: String,
    /// `"personal"` | `"org_gateway"`
    pub source_scope: String,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub org_connection_id: Option<String>,
}

/// Uniform workflow node projection across all 4 application types (Phase 2A/2C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct WorkflowNodeDescriptor {
    pub app_id: String,
    pub app_type: FadeAppType,
    #[serde(default)]
    pub input_schema: serde_json::Value,
    #[serde(default)]
    pub output_schema: serde_json::Value,
    /// `"http_endpoint"` | `"mcp_tool_call"` | `"local_exec"` | `"container_exec"`
    pub invocation_kind: String,
    #[serde(default)]
    pub entrypoint: Option<String>,
}

/// First-class Application, Release, and Deployment models (`F04-01`..`F04-05`, Phase 2A Decision #19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeApplication {
    pub envelope: FadeAssetEnvelope,
    pub app_id: String,
    pub name: String,
    #[serde(default = "default_container_service")]
    pub app_type: FadeAppType,
    /// `"direct_template"` | `"project_release"` | `"shortcut"` | `"data_connection"`
    pub origin_kind: String,
    #[serde(default)]
    pub source_template_id: Option<String>,
    #[serde(default)]
    pub source_project_id: Option<String>,
    #[serde(default)]
    pub source_project_root_path: Option<String>,
    #[serde(default)]
    pub source_archive_path: Option<String>,
    pub has_source_code: bool,
    pub license_spdx: String,
    pub license_allows_modification: bool,
    #[serde(default)]
    pub active_release_id: Option<String>,
    #[serde(default)]
    pub shortcut_spec: Option<AppShortcutSpec>,
    #[serde(default)]
    pub data_connection_spec: Option<AppDataConnectionSpec>,
    #[serde(default = "default_true")]
    pub workflow_node_capable: bool,
    #[serde(default)]
    pub workflow_node_descriptor: Option<WorkflowNodeDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeRelease {
    pub envelope: FadeAssetEnvelope,
    pub release_id: String,
    pub app_id: String,
    pub version: String,
    pub artifact_sha256: String,
    #[serde(default)]
    pub source_project_id: Option<String>,
    #[serde(default)]
    pub source_checkpoint_id: Option<String>,
    pub entrypoint_spec: String,
    pub default_port: u16,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeDeployment {
    pub envelope: FadeAssetEnvelope,
    pub deployment_id: String,
    pub app_id: String,
    pub release_id: String,
    #[serde(default)]
    pub previous_release_id: Option<String>,
    pub target_host_id: String,
    pub host_port: u16,
    /// `"docker_compose"` | `"local_http_process"` | `"remote_ssh_compose"`
    pub driver_kind: String,
    /// `"planned"` | `"starting"` | `"runtime_running"` | `"stopped"` | `"engine_unavailable"` | `"failed"`
    pub runtime_state: String,
    /// `"unknown"` | `"business_healthy"` | `"business_unhealthy"`
    pub business_health_state: String,
    #[serde(default)]
    pub runtime_pid: Option<u32>,
    #[serde(default)]
    pub access_url: Option<String>,
    #[serde(default)]
    pub container_id: Option<String>,
    #[serde(default)]
    pub attached_volume_ids: Vec<String>,
    #[serde(default)]
    pub last_health_checked_at: Option<String>,
    #[serde(default)]
    pub last_error: Option<String>,
}

/// Pre-uninstall dependency & retention manifest (`README.md` §3, `F04-05`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeAppUninstallPreview {
    pub app_id: String,
    pub workspace_id: String,
    pub deployment_ids_to_remove: Vec<String>,
    pub host_ports_to_release: Vec<u16>,
    pub retained_source_project_id: Option<String>,
    pub retained_data_volume_ids: Vec<String>,
    pub impact_summary: String,
}

/// `Q08` & `F04-03`: Application -> Development Project conversion validator.
/// Must have ALL THREE: ① source code (`!has_only_runtime_volumes`), ② modifiable license, ③ permission in same workspace!
pub fn evaluate_q08_app_to_project_conversion(
    app: &FadeApplication,
    auth_check: Result<(), String>,
) -> Result<(), String> {
    if !app.has_source_code
        || (app
            .source_archive_path
            .as_deref()
            .unwrap_or("")
            .trim()
            .is_empty()
            && app
                .source_project_root_path
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty())
    {
        return Err(
            "Q08_SOURCE_CODE_MISSING: 该应用仅包含运行镜像或运行时数据卷，不含可编辑源码包，禁止将运行数据当作源码转为开发项目"
                .into(),
        );
    }
    if !app.license_allows_modification {
        return Err(format!(
            "Q08_LICENSE_DISALLOWS_MODIFICATION: 当前应用许可证 `{}` 不允许二次修改或派生开发项目",
            app.license_spdx
        ));
    }
    if let Err(reason) = auth_check {
        return Err(format!("Q08_PERMISSION_DENIED: {reason}"));
    }
    Ok(())
}

/// `O-03`: Organization project visibility check — empty `granted_project_ids: []` means zero org projects
/// for non-Owner members (`Owner` has full org asset visibility).
pub fn member_can_view_org_project(mg: &FadeOrgMemberGrant, project_id: &str) -> bool {
    mg.role == FadeOrgRole::Owner || mg.granted_project_ids.iter().any(|p| p == project_id)
}

/// `O-03`: Organization application visibility check — empty `granted_app_ids: []` means zero org apps
/// for non-Owner members, EXCEPT:
/// - `Owner` role has full org asset visibility;
/// - `DataConnection` apps synced from `GET /v1/org/mcp-gateway/connections` (already filtered by `org_mcp_grants`)
///   or member-local personal draft `DataConnection` resources created by this member.
pub fn member_can_view_org_app(mg: &FadeOrgMemberGrant, app: &FadeApplication) -> bool {
    if mg.role == FadeOrgRole::Owner || mg.granted_app_ids.iter().any(|id| id == &app.app_id) {
        return true;
    }
    if app.app_type == FadeAppType::DataConnection
        && let Some(ref spec) = app.data_connection_spec
    {
        if spec.source_scope == "org_gateway" || spec.org_connection_id.is_some() {
            return true;
        }
        if spec.source_scope == "personal" && app.envelope.created_by == mg.member_id {
            return true;
        }
    }
    false
}

/// `T0`–`T4` Template Maturity Level (`README.md` §5, `F05-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TemplateMaturityTier {
    /// Metadata only -> View / Analyze
    T0,
    /// Stack identified -> Import for Dev
    T1,
    /// Inspectable deploy config generated -> Explicitly labeled "Try Install"
    T2,
    /// Real install + health check passed for exact `(version, target_platform)` -> 1-Click Install in that scope
    T3,
    /// Official continuously maintained + multi-platform verified -> Recommended
    T4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct TemplatePlatformVerification {
    pub version: String,
    pub target_platform: String,
    pub real_install_succeeded: bool,
    pub health_check_passed: bool,
    pub verified_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeTemplateCatalogEntry {
    pub template_id: String,
    /// `"public_official"` | `"public_community"` | `"oss_catalog"` | `"org_private"`
    pub catalog_scope: String,
    #[serde(default)]
    pub organization_id: Option<String>,
    /// `"app_template"` | `"dev_template"` | `"oss_project"` | `"skill"` | `"mcp"` | `"plugin"`
    pub resource_kind: String,
    pub name: String,
    pub version: String,
    pub license_spdx: String,
    pub has_stack_detected: bool,
    pub has_generated_deploy_config: bool,
    pub official_maintained: bool,
    #[serde(default)]
    pub verifications: Vec<TemplatePlatformVerification>,
    pub summary: String,
}

impl FadeTemplateCatalogEntry {
    /// Compute effective `T0`–`T4` maturity for a specific `(requested_version, target_platform)`.
    /// Version or platform mismatch NEVER inherits old `T3`/`T4` evidence (`README.md` §5)!
    pub fn effective_maturity_for(
        &self,
        requested_version: &str,
        target_platform: &str,
    ) -> TemplateMaturityTier {
        let matching_verified: BTreeSet<&str> = self
            .verifications
            .iter()
            .filter(|v| {
                !requested_version.trim().is_empty()
                    && requested_version.trim() == self.version
                    && v.version == requested_version.trim()
                    && !v.target_platform.trim().is_empty()
                    && chrono::DateTime::parse_from_rfc3339(&v.verified_at).is_ok()
                    && v.real_install_succeeded
                    && v.health_check_passed
            })
            .map(|v| v.target_platform.as_str())
            .collect();

        if self.official_maintained
            && matching_verified.contains(target_platform.trim())
            && matching_verified.len() >= 2
        {
            return TemplateMaturityTier::T4;
        }
        if matching_verified.contains(target_platform.trim()) {
            return TemplateMaturityTier::T3;
        }
        if self.has_generated_deploy_config {
            return TemplateMaturityTier::T2;
        }
        if self.has_stack_detected {
            return TemplateMaturityTier::T1;
        }
        TemplateMaturityTier::T0
    }

    pub fn allows_verified_one_click_install(
        &self,
        requested_version: &str,
        target_platform: &str,
    ) -> bool {
        matches!(
            self.effective_maturity_for(requested_version, target_platform),
            TemplateMaturityTier::T3 | TemplateMaturityTier::T4
        )
    }
}

/// Clear scope distinction for Desktop Template Center & SkillsView (`官方 / Official` vs `本组织 / This Org`, Phase 2D Decision #18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Type, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FadeTemplateSourceScope {
    Official,
    ThisOrg,
}

fn default_this_org_scope() -> FadeTemplateSourceScope {
    FadeTemplateSourceScope::ThisOrg
}

fn default_org_tpl_review_status() -> String {
    "pending_review".to_string()
}

fn default_org_tpl_storage_backend() -> String {
    "org_server_disk".to_string()
}

/// Organization-scoped template / skill record stored in `org-server.sqlite` v4 with 2 GiB streaming & visibility governance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeOrgTemplateRecord {
    pub template_id: String,
    pub organization_id: String,
    pub name: String,
    pub resource_kind: String,
    #[serde(default = "default_this_org_scope")]
    pub source_scope: FadeTemplateSourceScope,
    /// `"all_members"` | `"departments"` | `"members"`
    pub visibility: String,
    pub latest_version: String,
    pub approved_internal: bool,
    #[serde(default = "default_org_tpl_review_status")]
    pub review_status: String,
    #[serde(default)]
    #[specta(type = f64)]
    pub size_bytes: u64,
    #[serde(default)]
    pub sha256: String,
    #[serde(default = "default_org_tpl_storage_backend")]
    pub storage_backend: String,
    #[serde(default)]
    pub visible_department_ids: Vec<String>,
    #[serde(default)]
    pub visible_member_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_public_key_b64: Option<String>,
    #[serde(default)]
    pub summary: String,
    pub created_by: String,
    pub updated_at: String,
}

/// 4-Stage Remote Host Readiness Report (`F03-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeRemoteHostReadiness {
    pub host_id: String,
    pub workspace_id: String,
    pub network_reachable: bool,
    pub auth_verified: bool,
    pub engine_available: bool,
    pub deploy_ready: bool,
    pub available_cpu_cores: u32,
    #[specta(type = f64)]
    pub available_memory_mb: u64,
    #[specta(type = f64)]
    pub available_disk_mb: u64,
    pub budget_advisory: String,
}

/// Pinned Background Queue Task (`access.md` §1, `Q06`, `F01-02`, `F07-04`).
/// Fixes `(workspace_id, member_id, device_id, target_asset_id, policy_version)` at enqueue time!
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeQueuedTask {
    pub task_id: String,
    pub pinned_workspace_id: String,
    #[serde(default)]
    pub pinned_organization_id: Option<String>,
    #[serde(default)]
    pub pinned_member_id: Option<String>,
    pub pinned_device_id: String,
    pub pinned_target_asset_id: String,
    #[specta(type = f64)]
    pub pinned_policy_version: u64,
    /// `"dev_agent_probe"` | `"dev"` | `"install"` | `"deploy"` | `"backup"` | `"restore"` | `"revocation_cleanup"`
    pub task_kind: String,
    /// `"deploy_continuation"` | `"container_ops"` | `"app_ops"` | `"workflow_trigger"` | `"backup_anomaly"` | `"revocation_cleanup"` | `"agent_probe"`
    #[serde(default)]
    pub task_category: Option<String>,
    /// `"formal"` | `"mock_test"` (`F06-03` — formal never silently falls back to mock!)
    pub execution_mode: String,
    pub title: String,
    /// `"queued"` | `"running"` | `"tool_available"` | `"succeeded"` | `"failed"` | `"cancelled"` | `"aborted_by_revocation"` | `"simulated"`
    pub status: String,
    pub progress_pct: u8,
    #[serde(default)]
    pub error_code: Option<String>,
    #[serde(default)]
    pub error_message: Option<String>,
    #[serde(default)]
    pub result_summary: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Legacy Profile Migration Report (`F01-05`, `access.md` §1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Type, JsonSchema)]
pub struct FadeLegacyMigrationReport {
    pub migration_id: String,
    pub backup_checkpoint_path: String,
    pub migrated_personal_count: usize,
    pub migrated_org_count: usize,
    /// Assets with ambiguous ownership MUST be quarantined pending confirmation — NEVER auto-assigned to Personal!
    pub quarantined_ambiguous_ids: Vec<String>,
    pub total_input_assets: usize,
    pub idempotent_rerun: bool,
    pub completed_at: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    fn gen_keypair() -> Ed25519KeyPair {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
    }

    #[test]
    fn f01_tri_workspace_same_member_and_project_names_stay_isolated_and_reject_cross_refs() {
        let ws_personal = FadeWorkspace::personal_default("dev_laptop_1", "2026-12-17T00:00:00Z");
        let ws_org_a_id = FadeWorkspace::canonical_org_workspace_id("inst_a", "org_a");
        let ws_org_b_id = FadeWorkspace::canonical_org_workspace_id("inst_b", "org_b");
        assert_ne!(ws_org_a_id, ws_org_b_id);

        let proj_personal = FadeAssetEnvelope {
            workspace_id: ws_personal.workspace_id.clone(),
            workspace_type: FadeWorkspaceType::Personal,
            organization_id: None,
            asset_type: FadeAssetType::Project,
            asset_id: "proj_order_hub".into(),
            display_name: "order-hub".into(),
            owner_id: "local_user".into(),
            created_by: "local_user".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: true,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let proj_org_a = FadeAssetEnvelope {
            workspace_id: ws_org_a_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_a".into()),
            asset_type: FadeAssetType::Project,
            asset_id: "proj_order_hub".into(),
            display_name: "order-hub".into(),
            owner_id: "org_a".into(),
            created_by: "alice@team.local".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let proj_org_b = FadeAssetEnvelope {
            workspace_id: ws_org_b_id,
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_b".into()),
            asset_type: FadeAssetType::Project,
            asset_id: "proj_order_hub".into(),
            display_name: "order-hub".into(),
            owner_id: "org_b".into(),
            created_by: "alice@team.local".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };

        assert!(proj_personal.ensure_same_workspace(&proj_org_a).is_err());
        assert!(proj_org_a.ensure_same_workspace(&proj_org_b).is_err());
    }

    #[test]
    fn f02_developer_local_test_allowed_but_export_and_prod_deploy_denied_and_expiry_rules_hold() {
        let kp = gen_keypair();
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_a", "org_a");
        let mut ws = FadeWorkspace {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org A".into(),
            organization_id: Some("org_a".into()),
            org_instance_id: Some("inst_a".into()),
            org_server_url: Some("http://127.0.0.1:9901".into()),
            department_id: Some("dept_rd".into()),
            active_member_id: Some("mem_alice_a".into()),
            active_member_login: Some("alice@team.local".into()),
            active_role: Some(FadeOrgRole::Developer),
            device_id: "dev_1".into(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::Active,
            offline_allowed: true,
            offline_lease_expires_at: None,
            policy_version: 3,
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let member = FadeOrgMemberGrant {
            member_id: "mem_alice_a".into(),
            org_instance_id: "inst_a".into(),
            organization_id: "org_a".into(),
            login_handle: "alice@team.local".into(),
            display_name: "Alice (Org A)".into(),
            department_id: Some("dept_rd".into()),
            role: FadeOrgRole::Developer,
            status: "active".into(),
            extra_actions: vec![FadeAction::LocalRuntimeExec],
            denied_actions: vec![],
            granted_project_ids: vec!["proj_1".into()],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec!["local".into()],
            granted_app_ids: vec![],
            authorized_device_ids: vec!["dev_1".into()],
            policy_version: 3,
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let device = FadeDeviceRecord {
            device_id: "dev_1".into(),
            organization_id: "org_a".into(),
            member_id: "mem_alice_a".into(),
            device_label: "Alice Workstation".into(),
            platform_os: "linux-x64".into(),
            status: "active".into(),
            local_exec_authorized: true,
            offline_lease_allowed: true,
            offline_lease_ttl_hours: 48,
            last_seen_at: "2026-12-17T00:00:00Z".into(),
        };
        let proj = FadeAssetEnvelope {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_a".into()),
            asset_type: FadeAssetType::Project,
            asset_id: "proj_1".into(),
            display_name: "Core ERP".into(),
            owner_id: "org_a".into(),
            created_by: "owner@org-a.local".into(),
            policy_version: 3,
            host_id: Some("local".into()),
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };

        // 1. Developer allowed local exec & test, but DENIED export (`Q05`) and DENIED prod deploy!
        let mut check = FadeAuthorizationCheckInput {
            workspace: ws.clone(),
            target_asset: Some(proj.clone()),
            action: FadeAction::LocalRuntimeExec,
            member_grant: Some(member.clone()),
            device_record: Some(device.clone()),
            offline_lease: None,
            expected_org_pubkey_b64: Some(B64.encode(kp.public_key().as_ref())),
            l3_human_approved: false,
            is_emergency_recovery: false,
            now_rfc3339: "2026-12-17T01:00:00Z".into(),
        };
        assert!(evaluate_fade_authorization(&check).is_ok());

        check.action = FadeAction::ProjectExport;
        assert!(evaluate_fade_authorization(&check).is_err());

        check.action = FadeAction::RemoteDeployProd;
        check.l3_human_approved = true;
        assert!(evaluate_fade_authorization(&check).is_err());

        // 2. License expired (`B04`): dev write blocked, status query & emergency backup allowed!
        ws.license_state = FadeLicenseState::ExpiredRestricted;
        check.workspace = ws.clone();
        check.action = FadeAction::ProjectDevWrite;
        assert!(evaluate_fade_authorization(&check).is_err());

        check.action = FadeAction::ProjectReadMeta;
        assert!(evaluate_fade_authorization(&check).is_ok());

        // 3. Offline lease (`Q04`): valid before expiry, rejected after expiry!
        ws.license_state = FadeLicenseState::Active;
        ws.connection_state = FadeConnectionState::OfflineLeaseValid;
        let lease = SignedOrgOfflineLease::sign_with_keypair(
            OrgOfflineLeasePayload {
                lease_id: "lse_1".into(),
                org_instance_id: "inst_a".into(),
                organization_id: "org_a".into(),
                workspace_id: ws_id,
                member_id: "mem_alice_a".into(),
                device_id: "dev_1".into(),
                allowed_actions: vec![FadeAction::ProjectDevWrite],
                granted_project_ids: vec!["proj_1".into()],
                granted_app_ids: vec![],
                policy_version: 3,
                issued_at: "2026-12-17T00:00:00Z".into(),
                expires_at: "2026-12-19T00:00:00Z".into(),
            },
            &kp,
        )
        .unwrap();
        check.workspace = ws;
        check.offline_lease = Some(lease);
        check.action = FadeAction::ProjectDevWrite;
        check.now_rfc3339 = "2026-12-18T00:00:00Z".into();
        assert!(evaluate_fade_authorization(&check).is_ok());
        check.workspace.policy_version += 1;
        assert_eq!(evaluate_fade_authorization(&check).unwrap_err(), "OFFLINE_LEASE_POLICY_MISMATCH");
        check.workspace.policy_version -= 1;
        check.workspace.license_state = FadeLicenseState::ExpiredRestricted;
        assert!(evaluate_fade_authorization(&check).is_err());
        check.workspace.license_state = FadeLicenseState::Active;

        check.now_rfc3339 = "2026-12-16T23:59:59Z".into();
        assert!(evaluate_fade_authorization(&check).is_err());
        check.now_rfc3339 = "2026-12-19T00:00:00Z".into();
        assert!(evaluate_fade_authorization(&check).is_err());
        check.now_rfc3339 = "2026-12-20T00:00:00Z".into();
        assert!(evaluate_fade_authorization(&check).is_err());
    }

    #[test]
    fn f04_q08_app_to_project_and_f05_t0_t4_maturity_enforce_strict_boundaries() {
        let env = FadeAssetEnvelope {
            workspace_id: PERSONAL_WORKSPACE_ID.into(),
            workspace_type: FadeWorkspaceType::Personal,
            organization_id: None,
            asset_type: FadeAssetType::Application,
            asset_id: "app_wp".into(),
            display_name: "WordPress".into(),
            owner_id: "local".into(),
            created_by: "local".into(),
            policy_version: 1,
            host_id: None,
            remote_only: false,
            export_allowed: true,
            created_at: "2026-12-17T00:00:00Z".into(),
            updated_at: "2026-12-17T00:00:00Z".into(),
        };
        let mut app = FadeApplication {
            envelope: env,
            app_id: "app_wp".into(),
            name: "WordPress".into(),
            app_type: FadeAppType::ContainerService,
            origin_kind: "direct_template".into(),
            source_template_id: Some("tpl_wp".into()),
            source_project_id: None,
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "GPL-2.0-or-later".into(),
            license_allows_modification: true,
            active_release_id: Some("rel_1".into()),
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        };
        // Missing source code -> rejected!
        assert!(
            evaluate_q08_app_to_project_conversion(&app, Ok(()))
                .unwrap_err()
                .contains("Q08_SOURCE_CODE_MISSING")
        );

        app.has_source_code = true;
        app.source_archive_path = Some("/tmp/wp-src.tar.zst".into());
        app.license_allows_modification = false;
        // Closed license -> rejected!
        assert!(
            evaluate_q08_app_to_project_conversion(&app, Ok(()))
                .unwrap_err()
                .contains("Q08_LICENSE_DISALLOWS_MODIFICATION")
        );

        app.license_allows_modification = true;
        // Missing permission -> rejected!
        assert!(
            evaluate_q08_app_to_project_conversion(&app, Err("no_perm".into()))
                .unwrap_err()
                .contains("Q08_PERMISSION_DENIED")
        );
        // All 3 present -> allowed!
        assert!(evaluate_q08_app_to_project_conversion(&app, Ok(())).is_ok());

        // T0-T4 maturity: v1.0.0 verified on linux-x64 + macos-arm64 is T4 on those platforms,
        // but v2.0.0 or windows-x64 MUST NOT inherit T3/T4 one-click install!
        let tpl = FadeTemplateCatalogEntry {
            template_id: "tpl_wp".into(),
            catalog_scope: "public_official".into(),
            organization_id: None,
            resource_kind: "app_template".into(),
            name: "WordPress Site".into(),
            version: "1.0.0".into(),
            license_spdx: "Apache-2.0".into(),
            has_stack_detected: true,
            has_generated_deploy_config: true,
            official_maintained: true,
            verifications: vec![
                TemplatePlatformVerification {
                    version: "1.0.0".into(),
                    target_platform: "linux-x64".into(),
                    real_install_succeeded: true,
                    health_check_passed: true,
                    verified_at: "2026-12-17T00:00:00Z".into(),
                },
                TemplatePlatformVerification {
                    version: "1.0.0".into(),
                    target_platform: "macos-arm64".into(),
                    real_install_succeeded: true,
                    health_check_passed: true,
                    verified_at: "2026-12-17T00:00:00Z".into(),
                },
            ],
            summary: "Official WordPress".into(),
        };
        assert_eq!(
            tpl.effective_maturity_for("1.0.0", "linux-x64"),
            TemplateMaturityTier::T4
        );
        assert!(tpl.allows_verified_one_click_install("1.0.0", "linux-x64"));
        assert_eq!(
            tpl.effective_maturity_for("1.0.0", "windows-x64"),
            TemplateMaturityTier::T2
        );
        assert!(!tpl.allows_verified_one_click_install("1.0.0", "windows-x64"));
        let mut invalid = tpl.clone();
        invalid.verifications[0].verified_at.clear();
        assert!(!invalid.allows_verified_one_click_install("1.0.0", "linux-x64"));
        invalid.verifications.clear();
        assert!(!invalid.allows_verified_one_click_install("1.0.0", "macos-arm64"));
        assert_eq!(
            tpl.effective_maturity_for("2.0.0", "linux-x64"),
            TemplateMaturityTier::T2
        );
    }

    #[test]
    fn phase2a_four_app_types_bastion_action_and_queued_task_category_compat() {
        // Legacy FadeApplication JSON without app_type / workflow_node_capable defaults cleanly
        let legacy_app_json = r#"{
            "envelope": {
                "workspace_id": "personal",
                "workspace_type": "personal",
                "organization_id": null,
                "asset_type": "application",
                "asset_id": "app_legacy",
                "display_name": "Legacy",
                "owner_id": "local",
                "created_by": "local",
                "policy_version": 1,
                "host_id": "local",
                "remote_only": false,
                "export_allowed": true,
                "created_at": "2026-12-17T00:00:00Z",
                "updated_at": "2026-12-17T00:00:00Z"
            },
            "app_id": "app_legacy",
            "name": "Legacy",
            "origin_kind": "direct_template",
            "has_source_code": false,
            "license_spdx": "MIT",
            "license_allows_modification": true
        }"#;
        let parsed: FadeApplication = serde_json::from_str(legacy_app_json).unwrap();
        assert_eq!(parsed.app_type, FadeAppType::ContainerService);
        assert!(parsed.workflow_node_capable);
        assert!(parsed.shortcut_spec.is_none());
        assert!(parsed.data_connection_spec.is_none());
        assert!(parsed.workflow_node_descriptor.is_none());

        // DataConnection + WorkflowNodeDescriptor round-trip
        let dc_app = FadeApplication {
            app_id: "app_gh_mcp".into(),
            name: "GitHub MCP".into(),
            app_type: FadeAppType::DataConnection,
            origin_kind: "data_connection".into(),
            shortcut_spec: None,
            data_connection_spec: Some(AppDataConnectionSpec {
                platform_id: "github".into(),
                transport_kind: "official_remote_http".into(),
                credential_ref: Some("vault:github_oauth".into()),
                auth_mode: "oauth2_pkce".into(),
                granted_scopes: "read_only".into(),
                source_scope: "personal".into(),
                endpoint_url: Some("https://api.githubcopilot.com/mcp/".into()),
                container_id: None,
                org_connection_id: None,
            }),
            workflow_node_capable: true,
            workflow_node_descriptor: Some(WorkflowNodeDescriptor {
                app_id: "app_gh_mcp".into(),
                app_type: FadeAppType::DataConnection,
                input_schema: serde_json::json!({"type":"object"}),
                output_schema: serde_json::json!({"type":"object"}),
                invocation_kind: "mcp_tool_call".into(),
                entrypoint: Some("search_repositories".into()),
            }),
            ..parsed
        };
        let round: FadeApplication =
            serde_json::from_str(&serde_json::to_string(&dc_app).unwrap()).unwrap();
        assert_eq!(round, dc_app);

        // BastionUse policy invariants
        assert!(!FadeAction::BastionUse.allowed_in_personal_workspace());
        assert!(!FadeAction::BastionUse.allowed_during_license_expiry(false));
        assert!(FadeAction::BastionUse.allowed_during_license_expiry(true));
        assert!(FadeOrgRole::Owner.default_template_actions().contains(&FadeAction::BastionUse));
        assert!(FadeOrgRole::Operator.default_template_actions().contains(&FadeAction::BastionUse));
        assert!(!FadeOrgRole::Viewer.default_template_actions().contains(&FadeAction::BastionUse));

        // Legacy FadeQueuedTask without task_category deserializes cleanly
        let legacy_task_json = r#"{
            "task_id": "tsk_1",
            "pinned_workspace_id": "personal",
            "pinned_device_id": "dev_1",
            "pinned_target_asset_id": "app_1",
            "pinned_policy_version": 1,
            "task_kind": "deploy",
            "execution_mode": "formal",
            "title": "Deploy",
            "status": "failed",
            "progress_pct": 40,
            "created_at": "2026-12-19T00:00:00Z",
            "updated_at": "2026-12-19T00:00:00Z"
        }"#;
        let qtask: FadeQueuedTask = serde_json::from_str(legacy_task_json).unwrap();
        assert_eq!(qtask.task_category, None);
    }

    #[test]
    fn phase2b_mcp_gateway_use_policy_matrix() {
        assert!(!FadeAction::McpGatewayUse.allowed_in_personal_workspace());
        assert!(!FadeAction::McpGatewayUse.allowed_during_license_expiry(false));
        assert!(!FadeAction::McpGatewayUse.allowed_during_license_expiry(true));
        for role in [
            FadeOrgRole::Owner,
            FadeOrgRole::Admin,
            FadeOrgRole::Developer,
            FadeOrgRole::Operator,
            FadeOrgRole::Tester,
        ] {
            assert!(
                role.default_template_actions().contains(&FadeAction::McpGatewayUse),
                "role {:?} must include McpGatewayUse",
                role
            );
        }
        assert!(
            !FadeOrgRole::Viewer
                .default_template_actions()
                .contains(&FadeAction::McpGatewayUse)
        );
    }

    #[test]
    fn phase2c_workflow_manage_and_run_policy_matrix() {
        for action in [FadeAction::WorkflowManage, FadeAction::WorkflowRun] {
            assert!(
                action.allowed_in_personal_workspace(),
                "{action:?} must be allowed in personal workspace"
            );
            assert!(
                !action.allowed_during_license_expiry(false),
                "{action:?} must be blocked when org license expired"
            );
            assert!(
                !action.allowed_during_license_expiry(true),
                "{action:?} must be blocked even in emergency recovery when org license expired"
            );
            assert!(!action.requires_l3_human_approval());
        }

        for role in [FadeOrgRole::Owner, FadeOrgRole::Admin, FadeOrgRole::Developer] {
            assert!(
                role.default_template_actions().contains(&FadeAction::WorkflowManage),
                "role {role:?} must include WorkflowManage"
            );
        }
        for role in [FadeOrgRole::Operator, FadeOrgRole::Tester, FadeOrgRole::Viewer] {
            assert!(
                !role.default_template_actions().contains(&FadeAction::WorkflowManage),
                "role {role:?} must NOT include WorkflowManage"
            );
        }

        for role in [
            FadeOrgRole::Owner,
            FadeOrgRole::Developer,
            FadeOrgRole::Operator,
            FadeOrgRole::Tester,
        ] {
            assert!(
                role.default_template_actions().contains(&FadeAction::WorkflowRun),
                "role {role:?} must include WorkflowRun"
            );
        }
        for role in [FadeOrgRole::Admin, FadeOrgRole::Viewer] {
            assert!(
                !role.default_template_actions().contains(&FadeAction::WorkflowRun),
                "role {role:?} must NOT include WorkflowRun"
            );
        }
    }

    #[test]
    fn phase2d_tunnel_and_git_manage_policy_matrix_and_license_v1_preservation() {
        for action in [FadeAction::TunnelManage, FadeAction::GitManage] {
            assert!(action.allowed_in_personal_workspace());
            assert!(!action.allowed_during_license_expiry(false));
            assert!(!action.allowed_during_license_expiry(true));
            assert!(!action.requires_l3_human_approval());
        }

        for role in [FadeOrgRole::Owner, FadeOrgRole::Admin, FadeOrgRole::Operator] {
            assert!(role.default_template_actions().contains(&FadeAction::TunnelManage));
        }
        for role in [FadeOrgRole::Developer, FadeOrgRole::Tester, FadeOrgRole::Viewer] {
            assert!(!role.default_template_actions().contains(&FadeAction::TunnelManage));
        }

        for role in [FadeOrgRole::Owner, FadeOrgRole::Admin, FadeOrgRole::Developer] {
            assert!(role.default_template_actions().contains(&FadeAction::GitManage));
        }
        for role in [FadeOrgRole::Operator, FadeOrgRole::Tester, FadeOrgRole::Viewer] {
            assert!(!role.default_template_actions().contains(&FadeAction::GitManage));
        }

        // Verify v1 OrgInstanceLicensePayload serializes byte-for-byte identically (no seat_limit / included_features)
        let kp = gen_keypair();
        let legacy_v1_payload_json = r#"{"schema_version":1,"license_id":"lic_v1","order_id":"ord_v1","org_instance_id":"inst_v1","organization_id":null,"plan_sku":"org_instance_annual","buyer_grants_org_admin":false,"issued_at":"2026-12-01T00:00:00Z","expires_at":"2027-12-01T00:00:00Z"}"#;
        let v1_payload: OrgInstanceLicensePayload = serde_json::from_str(legacy_v1_payload_json).unwrap();
        assert_eq!(v1_payload.seat_limit, None);
        assert!(v1_payload.included_features.is_empty());
        assert_eq!(serde_json::to_string(&v1_payload).unwrap(), legacy_v1_payload_json);

        // Pre-existing v1 signature signed over legacy v1 JSON bytes verifies cleanly
        let v1_sig_b64 = B64.encode(kp.sign(legacy_v1_payload_json.as_bytes()).as_ref());
        let signed_v1 = SignedOrgInstanceLicense {
            payload: v1_payload,
            issuer_public_key_b64: B64.encode(kp.public_key().as_ref()),
            signature_b64: v1_sig_b64,
        };
        assert!(signed_v1.verify_signature(None).is_ok());

        // v2 payload with seat_limit & included_features signs, round-trips, and verifies
        let v2_payload = OrgInstanceLicensePayload {
            schema_version: 2,
            license_id: "lic_v2".into(),
            order_id: "ord_v2".into(),
            org_instance_id: "inst_v2".into(),
            organization_id: Some("org_v2".into()),
            plan_sku: "org_instance_annual".into(),
            buyer_grants_org_admin: false,
            issued_at: "2026-12-19T00:00:00Z".into(),
            expires_at: "2027-12-19T00:00:00Z".into(),
            seat_limit: Some(25),
            included_features: ORG_LICENSE_V2_INCLUDED_FEATURES
                .iter()
                .map(|s| s.to_string())
                .collect(),
        };
        let signed_v2 = SignedOrgInstanceLicense::sign_with_keypair(v2_payload, &kp).unwrap();
        let v2_json = serde_json::to_string(&signed_v2).unwrap();
        assert!(v2_json.contains("\"seat_limit\":25"));
        assert!(v2_json.contains("\"included_features\""));
        let signed_v2_round: SignedOrgInstanceLicense = serde_json::from_str(&v2_json).unwrap();
        assert_eq!(signed_v2_round, signed_v2);
        assert!(signed_v2_round.verify_signature(None).is_ok());

        // Legacy org template JSON without 2D fields deserializes cleanly with ThisOrg default
        let legacy_org_tpl = r#"{
            "template_id": "otpl_1",
            "organization_id": "org_1",
            "name": "Internal Starter",
            "resource_kind": "app_template",
            "visibility": "all_members",
            "latest_version": "1.0.0",
            "approved_internal": true,
            "created_by": "admin",
            "updated_at": "2026-12-19T00:00:00Z"
        }"#;
        let org_tpl: FadeOrgTemplateRecord = serde_json::from_str(legacy_org_tpl).unwrap();
        assert_eq!(org_tpl.source_scope, FadeTemplateSourceScope::ThisOrg);
        assert_eq!(org_tpl.storage_backend, "org_server_disk");
        assert_eq!(org_tpl.review_status, "pending_review");
        assert_eq!(org_tpl.size_bytes, 0);
        assert!(org_tpl.visible_department_ids.is_empty());
        assert!(org_tpl.visible_member_ids.is_empty());
    }

    #[test]
    fn o03_empty_asset_grant_arrays_deny_non_owner_and_allow_owner_and_gateway_mcp() {
        let ws_id = FadeWorkspace::canonical_org_workspace_id("inst_o03", "org_o03");
        let ws = FadeWorkspace {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            display_name: "Org O03".into(),
            organization_id: Some("org_o03".into()),
            org_instance_id: Some("inst_o03".into()),
            org_server_url: Some("http://127.0.0.1:9901".into()),
            department_id: None,
            active_member_id: Some("mem_ops".into()),
            active_member_login: Some("ops@org.local".into()),
            active_role: Some(FadeOrgRole::Operator),
            device_id: "dev_o03".into(),
            connection_state: FadeConnectionState::ActiveOnline,
            license_state: FadeLicenseState::Active,
            offline_allowed: false,
            offline_lease_expires_at: None,
            policy_version: 1,
            updated_at: "2026-12-20T00:00:00Z".into(),
        };
        let device = FadeDeviceRecord {
            device_id: "dev_o03".into(),
            organization_id: "org_o03".into(),
            member_id: "mem_ops".into(),
            device_label: "Ops Laptop".into(),
            platform_os: "macos-arm64".into(),
            status: "active".into(),
            local_exec_authorized: true,
            offline_lease_allowed: false,
            offline_lease_ttl_hours: 24,
            last_seen_at: "2026-12-20T00:00:00Z".into(),
        };
        let ops_empty = FadeOrgMemberGrant {
            member_id: "mem_ops".into(),
            org_instance_id: "inst_o03".into(),
            organization_id: "org_o03".into(),
            login_handle: "ops@org.local".into(),
            display_name: "Ops".into(),
            department_id: None,
            role: FadeOrgRole::Operator,
            status: "active".into(),
            extra_actions: vec![FadeAction::AppOperate],
            denied_actions: vec![],
            granted_project_ids: vec![],
            export_authorized_project_ids: vec![],
            granted_host_ids: vec![],
            granted_app_ids: vec![],
            authorized_device_ids: vec!["dev_o03".into()],
            policy_version: 1,
            updated_at: "2026-12-20T00:00:00Z".into(),
        };
        let app_env = FadeAssetEnvelope {
            workspace_id: ws_id.clone(),
            workspace_type: FadeWorkspaceType::Organization,
            organization_id: Some("org_o03".into()),
            asset_type: FadeAssetType::Application,
            asset_id: "fapp_erp".into(),
            display_name: "ERP".into(),
            owner_id: "org_o03".into(),
            created_by: "mem_owner".into(),
            policy_version: 1,
            host_id: Some("local".into()),
            remote_only: false,
            export_allowed: false,
            created_at: "2026-12-20T00:00:00Z".into(),
            updated_at: "2026-12-20T00:00:00Z".into(),
        };

        // Non-owner with empty granted_app_ids MUST be denied AppOperate
        let check = FadeAuthorizationCheckInput {
            workspace: ws.clone(),
            target_asset: Some(app_env.clone()),
            action: FadeAction::AppOperate,
            member_grant: Some(ops_empty.clone()),
            device_record: Some(device.clone()),
            offline_lease: None,
            expected_org_pubkey_b64: None,
            l3_human_approved: false,
            is_emergency_recovery: false,
            now_rfc3339: "2026-12-20T00:00:00Z".into(),
        };
        assert!(
            evaluate_fade_authorization(&check)
                .unwrap_err()
                .contains("ORG_APP_SCOPE_DENIED")
        );

        let container_app = FadeApplication {
            envelope: app_env.clone(),
            app_id: "fapp_erp".into(),
            name: "ERP".into(),
            app_type: FadeAppType::ContainerService,
            origin_kind: "direct_template".into(),
            source_template_id: None,
            source_project_id: None,
            source_project_root_path: None,
            source_archive_path: None,
            has_source_code: false,
            license_spdx: "MIT".into(),
            license_allows_modification: true,
            active_release_id: None,
            shortcut_spec: None,
            data_connection_spec: None,
            workflow_node_capable: true,
            workflow_node_descriptor: None,
        };
        assert!(!member_can_view_org_app(&ops_empty, &container_app));
        assert!(!member_can_view_org_project(&ops_empty, "proj_erp"));

        // Gateway-synced DataConnection app MUST remain visible even when granted_app_ids is empty
        let mut gw_app = container_app.clone();
        gw_app.app_id = "fapp_mcpgw_feishu".into();
        gw_app.app_type = FadeAppType::DataConnection;
        gw_app.data_connection_spec = Some(AppDataConnectionSpec {
            platform_id: "feishu".into(),
            transport_kind: "org_mcp_gateway".into(),
            credential_ref: None,
            auth_mode: "org_gateway".into(),
            granted_scopes: "read_only".into(),
            source_scope: "org_gateway".into(),
            endpoint_url: None,
            container_id: None,
            org_connection_id: Some("mcpgw_feishu_1".into()),
        });
        assert!(member_can_view_org_app(&ops_empty, &gw_app));

        // Owner with empty arrays retains full org asset visibility
        let mut owner_grant = ops_empty;
        owner_grant.role = FadeOrgRole::Owner;
        assert!(member_can_view_org_app(&owner_grant, &container_app));
        assert!(member_can_view_org_project(&owner_grant, "proj_erp"));
    }
}
