//! Official Curated Industry Solutions (`Phase 2B-M2`, Decisions #4, #5).
//!
//! Fetches and verifies the Ed25519-signed Official Catalog Snapshot (`wpmmcc-official-catalog-v1`
//! or `wpmmcc-official-catalog-v2` with `industry_solutions_sha256`), caches verified suites
//! atomically in `official-catalog-cache.json`, and orchestrates 1-click installation (OSS app
//! deploy + Agent Skill mounting + sample workflow import).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use wpmmcc_pm_engine::fs_atomic::{AtomicWriteOptions, SymlinkPolicy, atomic_write_bytes_with_options};
use wpmmcc_protocol::{
    CommandError, CommandRequest, ErrorCode, FadeAction, FadeWorkspaceType,
    IndustrySolutionInstallReq, IndustrySolutionInstallResult, IndustrySolutionItem,
    IndustrySolutionListResponse, OfficialCatalogSnapshotManifest,
};

use crate::{CallerContext, CommandBus, OFFICIAL_CLOUD_API_BASE_URL};

const OFFICIAL_CATALOG_CACHE_FILE: &str = "official-catalog-cache.json";
const IMPORTED_WORKFLOWS_FILE: &str = "imported-workflows.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CachedIndustrySolutionsFile {
    pub schema: String,
    pub catalog_version: String,
    pub sequence: u64,
    pub issued_at: String,
    pub synced_at: String,
    pub oss_sha256: String,
    pub skills_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub industry_solutions_sha256: Option<String>,
    pub public_key_b64: String,
    pub signature_b64: String,
    #[serde(default)]
    pub items: Vec<IndustrySolutionItem>,
}

fn bad_req(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::InvalidParams,
        message: msg.into(),
        hint: "请检查请求参数或配置后重试。".to_string(),
        retryable: false,
    }
}

fn io_err(msg: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::InternalError,
        message: msg.into(),
        hint: "请检查本地磁盘读写权限。".to_string(),
        retryable: true,
    }
}

fn sig_err(msg: impl Into<String>, hint: impl Into<String>) -> CommandError {
    CommandError {
        code: ErrorCode::GuardrailSecretDetected,
        message: msg.into(),
        hint: hint.into(),
        retryable: false,
    }
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn verify_snapshot_manifest(
    manifest: &OfficialCatalogSnapshotManifest,
    pin_dir: &Path,
    force_pin_rotation: bool,
) -> Result<(), CommandError> {
    if manifest.catalog_version.trim().is_empty()
        || manifest.sequence == 0
        || manifest.issued_at.trim().is_empty()
        || manifest.public_key_b64.trim().is_empty()
        || manifest.signature_b64.trim().is_empty()
    {
        return Err(sig_err(
            "官方行业解决方案目录快照缺少版本、序号或签名字段，已拒绝加载",
            "请确认连接的是合法官方 wpmmcc-cloud-api 端点。",
        ));
    }

    let pub_b64 = manifest.public_key_b64.trim();
    let pin_file = pin_dir.join("pinned_issuer_pubkey.txt");
    if let Ok(env_pin) = std::env::var("WPMMCC_OFFICIAL_CATALOG_PUBKEY_B64")
        && !env_pin.trim().is_empty()
        && env_pin.trim() != pub_b64
    {
        return Err(sig_err(
            "官方目录快照签名公钥与环境变量钉扎公钥不一致，已拦截伪造源",
            "请检查 WPMMCC_OFFICIAL_CATALOG_PUBKEY_B64 配置。",
        ));
    } else if !force_pin_rotation
        && pin_file.is_file()
        && let Ok(existing_pin) = fs::read_to_string(&pin_file)
        && !existing_pin.trim().is_empty()
        && existing_pin.trim() != pub_b64
    {
        return Err(sig_err(
            "官方目录快照签名公钥与本地首次信任钉扎公钥不一致，拒绝未授权密钥轮换",
            "如确系官方密钥轮换，请显式传入 force_sync=true。",
        ));
    }

    let pk_bytes = B64
        .decode(pub_b64.as_bytes())
        .map_err(|_| bad_req("官方目录公钥 Base64 格式无效"))?;
    let sig_bytes = B64
        .decode(manifest.signature_b64.trim().as_bytes())
        .map_err(|_| bad_req("官方目录签名 Base64 格式无效"))?;

    let signing_msg = manifest.canonical_signing_bytes();
    UnparsedPublicKey::new(&ED25519, &pk_bytes)
        .verify(&signing_msg, &sig_bytes)
        .map_err(|_| {
            sig_err(
                "官方行业解决方案目录 Ed25519 签名验签失败，已拦截不可信更新",
                "请检查云端签名密钥完整性。",
            )
        })?;

    Ok(())
}

impl CommandBus {
    fn industry_solutions_cache_dir(&self) -> Result<PathBuf, CommandError> {
        let dir = self.profile.data_dir.join("official-catalog-cache");
        fs::create_dir_all(&dir)
            .map_err(|e| io_err(format!("创建官方目录缓存目录失败: {e}")))?;
        Ok(dir)
    }

    fn load_verified_cached_solutions(&self) -> Result<Option<CachedIndustrySolutionsFile>, CommandError> {
        let dir = self.industry_solutions_cache_dir()?;
        let path = dir.join(OFFICIAL_CATALOG_CACHE_FILE);
        if !path.is_file() {
            return Ok(None);
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| io_err(format!("读取官方目录缓存元数据失败: {e}")))?;
        if meta.file_type().is_symlink() {
            return Err(sig_err("拒绝读取符号链接官方目录缓存", "已阻止潜在符号链接劫持。"));
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| io_err(format!("读取官方目录缓存失败: {e}")))?;
        let cached: CachedIndustrySolutionsFile = serde_json::from_str(&raw)
            .map_err(|e| sig_err(format!("官方目录缓存损坏: {e}"), "请重新从云端同步目录。"))?;

        let manifest = OfficialCatalogSnapshotManifest {
            schema: cached.schema.clone(),
            catalog_version: cached.catalog_version.clone(),
            sequence: cached.sequence,
            issued_at: cached.issued_at.clone(),
            oss_sha256: cached.oss_sha256.clone(),
            skills_sha256: cached.skills_sha256.clone(),
            industry_solutions_sha256: cached.industry_solutions_sha256.clone(),
            public_key_b64: cached.public_key_b64.clone(),
            signature_b64: cached.signature_b64.clone(),
        };
        verify_snapshot_manifest(&manifest, &dir, true)?;

        if let Some(ref expected_sol_sha) = cached.industry_solutions_sha256 {
            let items_bytes = serde_json::to_vec(&cached.items)
                .map_err(|e| io_err(format!("序列化缓存解决方案失败: {e}")))?;
            let items_val_bytes = serde_json::to_vec(
                &serde_json::to_value(&cached.items).unwrap_or(Value::Null),
            )
            .unwrap_or_default();
            if sha256_hex_bytes(&items_bytes) != *expected_sol_sha
                && sha256_hex_bytes(&items_val_bytes) != *expected_sol_sha
            {
                return Err(sig_err(
                    "本地缓存的行业解决方案 SHA-256 校验失败，可能已被篡改",
                    "请执行 force_sync=true 重新同步已签名快照。",
                ));
            }
        }
        Ok(Some(cached))
    }

    pub async fn sync_industry_solutions_catalog(
        &self,
        api_base_url: Option<&str>,
        force_sync: bool,
    ) -> Result<(Vec<IndustrySolutionItem>, String, u64, String), CommandError> {
        let raw_base = api_base_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("WPMMCC_OFFICIAL_CLOUD_API_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_else(|| OFFICIAL_CLOUD_API_BASE_URL.to_string());
        let allow_custom =
            std::env::var("WPMMCC_REGISTRY_SYNC_ALLOW_CUSTOM").ok().as_deref() == Some("1");
        let base = crate::validate_cloud_api_url(&raw_base, allow_custom)?;
        let cache_dir = self.industry_solutions_cache_dir()?;

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .build()
            .map_err(|e| io_err(format!("构建 HTTP 客户端失败: {e}")))?;

        let snapshot_url = format!("{}/v1/meta/catalog/snapshot", base.trim_end_matches('/'));
        let snap_res = client.get(&snapshot_url).send().await;

        let snap_resp = match snap_res {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                if !force_sync
                    && let Some(cached) = self.load_verified_cached_solutions()?
                {
                    return Ok((
                        cached.items,
                        cached.catalog_version,
                        cached.sequence,
                        "cache".to_string(),
                    ));
                }
                return Err(CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: format!("拉取官方目录快照返回 HTTP {}", r.status()),
                    hint: "请检查官网 API 服务状态。".into(),
                    retryable: true,
                });
            }
            Err(e) => {
                if !force_sync
                    && let Some(cached) = self.load_verified_cached_solutions()?
                {
                    return Ok((
                        cached.items,
                        cached.catalog_version,
                        cached.sequence,
                        "cache".to_string(),
                    ));
                }
                return Err(CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: format!("无法访问官方目录快照 ({snapshot_url}): {e}"),
                    hint: "请确认网络连通性。".into(),
                    retryable: true,
                });
            }
        };

        let body: Value = snap_resp
            .json()
            .await
            .map_err(|e| bad_req(format!("解析官方目录快照 JSON 失败: {e}")))?;

        let manifest = OfficialCatalogSnapshotManifest {
            schema: body["schema"].as_str().unwrap_or("wpmmcc.official.catalog.v1").to_string(),
            catalog_version: body["catalog_version"].as_str().unwrap_or("").trim().to_string(),
            sequence: body["sequence"].as_u64().unwrap_or(0),
            issued_at: body["issued_at"].as_str().unwrap_or("").trim().to_string(),
            oss_sha256: body["oss_sha256"].as_str().unwrap_or("").trim().to_string(),
            skills_sha256: body["skills_sha256"].as_str().unwrap_or("").trim().to_string(),
            industry_solutions_sha256: body["industry_solutions_sha256"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            public_key_b64: body["public_key_b64"].as_str().unwrap_or("").trim().to_string(),
            signature_b64: body["signature_b64"].as_str().unwrap_or("").trim().to_string(),
        };

        verify_snapshot_manifest(&manifest, &cache_dir, force_sync)?;

        // Verify oss_items and skill_items digests match manifest
        let oss_raw = serde_json::to_vec(&body["oss_items"]).unwrap_or_default();
        let sk_raw = serde_json::to_vec(&body["skill_items"]).unwrap_or_default();
        if sha256_hex_bytes(&oss_raw) != manifest.oss_sha256
            || sha256_hex_bytes(&sk_raw) != manifest.skills_sha256
        {
            return Err(sig_err(
                "官方目录快照 OSS/Skills SHA-256 摘要不匹配，检测到传输篡改",
                "已丢弃异常快照。",
            ));
        }

        // Anti-rollback sequence verification
        if !force_sync
            && let Some(prev) = self.load_verified_cached_solutions()?
            && manifest.sequence < prev.sequence
        {
            return Err(sig_err(
                format!(
                    "检测到官方目录重放/降级攻击: 远端 sequence={} 小于本地已缓存 sequence={}",
                    manifest.sequence, prev.sequence
                ),
                "已拒绝回滚旧版行业解决方案目录。",
            ));
        }

        // Extract industry solutions from snapshot directly or via `/v1/catalog/industry-solutions`
        let items: Vec<IndustrySolutionItem> = if let Some(arr_val) = body.get("industry_solutions").filter(|v| v.is_array()) {
            let sol_val_bytes = serde_json::to_vec(arr_val)
                .map_err(|e| bad_req(format!("序列化快照行业解决方案失败: {e}")))?;
            let parsed_items: Vec<IndustrySolutionItem> = serde_json::from_slice(&sol_val_bytes)
                .map_err(|e| bad_req(format!("解析快照行业解决方案失败: {e}")))?;
            let sol_typed_bytes = serde_json::to_vec(&parsed_items)
                .map_err(|e| bad_req(format!("序列化行业解决方案结构失败: {e}")))?;
            if let Some(ref expected_sol_sha) = manifest.industry_solutions_sha256
                && sha256_hex_bytes(&sol_val_bytes) != *expected_sol_sha
                && sha256_hex_bytes(&sol_typed_bytes) != *expected_sol_sha
            {
                return Err(sig_err(
                    "官方行业解决方案 SHA-256 摘要不匹配，已拒绝不可信数据",
                    "请检查云端快照完整性。",
                ));
            }
            parsed_items
        } else {
            let sol_url = format!("{}/v1/catalog/industry-solutions", base.trim_end_matches('/'));
            let sol_resp = client.get(&sol_url).send().await.map_err(|e| CommandError {
                code: ErrorCode::EnvUnavailable,
                message: format!("拉取行业解决方案列表失败 ({sol_url}): {e}"),
                hint: "请确认官网 API 服务可达。".into(),
                retryable: true,
            })?;
            if !sol_resp.status().is_success() {
                return Err(CommandError {
                    code: ErrorCode::EnvUnavailable,
                    message: format!("行业解决方案接口返回 HTTP {}", sol_resp.status()),
                    hint: "请检查官网服务状态。".into(),
                    retryable: true,
                });
            }
            let sol_body: Value = sol_resp
                .json()
                .await
                .map_err(|e| bad_req(format!("解析行业解决方案 JSON 失败: {e}")))?;
            let sol_val_bytes = serde_json::to_vec(&sol_body["items"])
                .map_err(|e| io_err(e.to_string()))?;
            let items: Vec<IndustrySolutionItem> = serde_json::from_value(sol_body["items"].clone())
                .map_err(|e| bad_req(format!("反序列化行业解决方案失败: {e}")))?;
            if let Some(ref expected_sol_sha) = manifest.industry_solutions_sha256 {
                let items_typed_bytes = serde_json::to_vec(&items)
                    .map_err(|e| io_err(e.to_string()))?;
                if sha256_hex_bytes(&items_typed_bytes) != *expected_sol_sha
                    && sha256_hex_bytes(&sol_val_bytes) != *expected_sol_sha
                {
                    return Err(sig_err(
                        "行业解决方案列表与已签名快照 SHA-256 不一致，已拦截非一致响应",
                        "请稍后重试或触发强制刷新。",
                    ));
                }
            }
            items
        };

        // Compute deterministic items digest to bind cached file integrity cleanly
        let items_sha = sha256_hex_bytes(
            &serde_json::to_vec(&items).map_err(|e| io_err(e.to_string()))?,
        );
        let stored_sol_sha = manifest
            .industry_solutions_sha256
            .clone()
            .or(Some(items_sha));

        let cached = CachedIndustrySolutionsFile {
            schema: manifest.schema.clone(),
            catalog_version: manifest.catalog_version.clone(),
            sequence: manifest.sequence,
            issued_at: manifest.issued_at.clone(),
            synced_at: Utc::now().to_rfc3339(),
            oss_sha256: manifest.oss_sha256.clone(),
            skills_sha256: manifest.skills_sha256.clone(),
            industry_solutions_sha256: if manifest.industry_solutions_sha256.is_some() {
                stored_sol_sha
            } else {
                None
            },
            public_key_b64: manifest.public_key_b64.clone(),
            signature_b64: manifest.signature_b64.clone(),
            items: items.clone(),
        };
        let cache_bytes = serde_json::to_vec_pretty(&cached)
            .map_err(|e| io_err(format!("序列化行业解决方案缓存失败: {e}")))?;
        atomic_write_bytes_with_options(
            &cache_dir.join(OFFICIAL_CATALOG_CACHE_FILE),
            &cache_bytes,
            &AtomicWriteOptions {
                mode: Some(0o600),
                symlink_policy: SymlinkPolicy::RejectSymlink,
                ..Default::default()
            },
        )
        .map_err(|e| io_err(format!("写入 official-catalog-cache.json 失败: {e}")))?;

        // Persist TOFU pin key if unset
        let pin_file = cache_dir.join("pinned_issuer_pubkey.txt");
        if !pin_file.exists() || force_sync {
            let _ = atomic_write_bytes_with_options(
                &pin_file,
                manifest.public_key_b64.as_bytes(),
                &AtomicWriteOptions {
                    mode: Some(0o600),
                    symlink_policy: SymlinkPolicy::RejectSymlink,
                    ..Default::default()
                },
            );
        }

        Ok((
            items,
            manifest.catalog_version,
            manifest.sequence,
            "cloud_api".to_string(),
        ))
    }

    pub(crate) async fn handle_industry_solutions_command(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: &CommandRequest,
    ) -> Result<Value, CommandError> {
        match req {
            CommandRequest::CatalogIndustrySolutionsList {
                api_base_url,
                industry_key,
                force_sync,
            } => {
                let (mut items, catalog_version, sequence, sync_source) = self
                    .sync_industry_solutions_catalog(
                        api_base_url.as_deref(),
                        force_sync.unwrap_or(false),
                    )
                    .await?;

                items.retain(|it| it.status == "active");
                if let Some(ik) = industry_key.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                    let il = ik.to_ascii_lowercase();
                    items.retain(|it| it.industry_key.eq_ignore_ascii_case(&il));
                }
                let resp = IndustrySolutionListResponse {
                    ok: true,
                    catalog_version,
                    sequence,
                    items,
                    sync_source,
                };
                serde_json::to_value(resp).map_err(|e| io_err(e.to_string()))
            }

            CommandRequest::CatalogIndustrySolutionsInstall { req } => {
                self.handle_industry_solution_install(caller, project_dir, req)
                    .await
            }

            _ => Err(io_err("unsupported industry_solutions command dispatch")),
        }
    }

    async fn handle_industry_solution_install(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        req: &IndustrySolutionInstallReq,
    ) -> Result<Value, CommandError> {
        let mut reg = self.load_fade_registry()?;
        let ws_id = if req.workspace_id.trim().is_empty() {
            reg.active_workspace_id.clone()
        } else {
            req.workspace_id.trim().to_string()
        };
        if reg
            .workspaces
            .iter()
            .find(|w| w.workspace_id == ws_id)
            .is_some_and(|w| w.workspace_type == FadeWorkspaceType::Organization)
        {
            let sync = self.sync_org_workspace_pub(&mut reg, &ws_id).await?;
            if sync["revoked"] == true {
                return Err(CommandError {
                    code: ErrorCode::AuthScopeViolation,
                    message: "组织工作空间已撤权，禁止安装行业解决方案".into(),
                    hint: "请联系组织管理员核实授权。".into(),
                    retryable: false,
                });
            }
        }

        let is_remote = req
            .target_host_id
            .as_deref()
            .map(str::trim)
            .is_some_and(|h| !h.is_empty() && h != "local");
        let needed_action = if is_remote {
            FadeAction::RemoteDeployStaging
        } else {
            FadeAction::LocalRuntimeExec
        };
        self.check_workspace_auth(&reg, &ws_id, None, needed_action, caller, false)?;
        if !req.target_agents.is_empty() {
            self.check_workspace_auth(
                &reg,
                &ws_id,
                None,
                FadeAction::AgentExtensionInstall,
                caller,
                false,
            )?;
        }

        let (items, _, _, _) = if let Some(cached) = self.load_verified_cached_solutions()? {
            if cached.items.iter().any(|it| {
                it.solution_id == req.solution_id.trim() || it.slug == req.solution_id.trim()
            }) {
                (cached.items, cached.catalog_version, cached.sequence, "cache".to_string())
            } else {
                self.sync_industry_solutions_catalog(req.api_base_url.as_deref(), false)
                    .await?
            }
        } else {
            self.sync_industry_solutions_catalog(req.api_base_url.as_deref(), false)
                .await?
        };

        let solution = items
            .into_iter()
            .find(|it| it.solution_id == req.solution_id.trim() || it.slug == req.solution_id.trim())
            .ok_or_else(|| bad_req(format!("未找到行业解决方案 `{}`", req.solution_id)))?;

        let mut installed_apps = Vec::new();
        let mut mounted_skills = Vec::new();
        let mut warnings = Vec::new();

        // 1. Install included OSS apps when present in official catalog
        let snap_opt = self
            .resolve_official_catalog_for_read(req.api_base_url.as_deref(), false)
            .await
            .ok();
        if let Some((ref snap, _)) = snap_opt {
            for oss_ref in &solution.oss_project_ids {
                let needle = oss_ref.trim();
                let Some(oss_item) = snap.oss_items.iter().find(|it| {
                    it.id.to_string() == needle || it.slug == needle || it.name.eq_ignore_ascii_case(needle)
                }) else {
                    warnings.push(format!("未在当前 OSS 快照中匹配到 `{needle}`，已跳过容器部署"));
                    continue;
                };
                if oss_item.delivery_form == "cli_desktop_tool" {
                    warnings.push(format!(
                        "OSS `{}` 属于 cli_desktop_tool，不适合直接部署为容器，已跳过容器创建",
                        oss_item.name
                    ));
                    continue;
                }
                let install_req = CommandRequest::OssRepoInstall {
                    repo_name: oss_item.name.clone(),
                    git_url: oss_item.url.clone(),
                    container_id: None,
                    auto_create_container: true,
                    target_kind: Some(if is_remote { "remote".into() } else { "local".into() }),
                    server_id: if is_remote { req.target_host_id.clone() } else { None },
                    base_preset: Some(oss_item.recommended_preset.clone()),
                    fallback_agent_id: req.target_agents.first().cloned(),
                    force_agent_assist: Some(false),
                };
                match Box::pin(self.handle_v2_hub_command(caller, project_dir, &install_req)).await {
                    Ok(res) => {
                        let id_label = res["container"]["container_id"]
                            .as_str()
                            .or_else(|| res["app_id"].as_str())
                            .map(str::to_string)
                            .unwrap_or_else(|| oss_item.slug.clone());
                        installed_apps.push(id_label);
                    }
                    Err(e) => {
                        warnings.push(format!("安装 OSS `{}` 未完成: {}", oss_item.name, e.message));
                    }
                }
            }
        } else if !solution.oss_project_ids.is_empty() {
            warnings.push("本地缺少完整 OSS 目录快照，已跳过自动化容器部署并保留清单".to_string());
        }

        // 2. Mount included Skills onto selected Agents
        if !solution.skill_ids.is_empty() {
            let agents = if req.target_agents.is_empty() {
                vec!["claude-code".to_string()]
            } else {
                req.target_agents.clone()
            };
            for skill_id in &solution.skill_ids {
                // Only use embedded skill_markdown when snapshot-signed content_sha256 matches exactly.
                let signed_inline = snap_opt.as_ref().and_then(|(snap, _)| {
                    snap.skill_items
                        .iter()
                        .find(|s| s.id == skill_id.trim() || s.slug == skill_id.trim())
                        .filter(|s| {
                            !s.skill_markdown.trim().is_empty()
                                && sha256_hex_bytes(s.skill_markdown.as_bytes())
                                    == s.content_sha256.trim()
                        })
                        .map(|s| s.skill_markdown.as_str())
                });
                match crate::official_skills::handle_skill_install_or_upgrade(
                    self,
                    caller,
                    project_dir,
                    skill_id,
                    &agents,
                    signed_inline,
                    None,
                    None,
                    false,
                )
                .await
                {
                    Ok(verdict) if verdict["can_publish"].as_bool() != Some(false) => {
                        mounted_skills.push(skill_id.clone());
                    }
                    Ok(verdict) => {
                        warnings.push(format!(
                            "Skill `{skill_id}` 未通过安全门禁校验: {}",
                            verdict["gate_failures"]
                        ));
                    }
                    Err(e) => warnings.push(format!("挂载 Skill `{skill_id}` 未完成: {}", e.message)),
                }
            }
        }

        // 3. Import optional sample workflow template into workspace v2-state
        let mut imported_workflow_id = None;
        if req.install_sample_workflow
            && let Some(ref wf_raw) = solution.sample_workflow_json
            && !wf_raw.trim().is_empty()
        {
            let wf_val: Value = serde_json::from_str(wf_raw)
                .map_err(|e| bad_req(format!("行业方案示例工作流 JSON 格式非法: {e}")))?;
            let wf_id = format!("wf_{}", &Uuid::new_v4().simple().to_string()[..10]);
            let store_dir = self.v2_store_dir_for_ws(&ws_id)?;
            let wf_path = store_dir.join(IMPORTED_WORKFLOWS_FILE);
            let mut list: Vec<Value> = if wf_path.is_file() {
                let raw = fs::read_to_string(&wf_path).unwrap_or_else(|_| "[]".into());
                serde_json::from_str(&raw).unwrap_or_default()
            } else {
                Vec::new()
            };
            list.push(json!({
                "workflow_id": wf_id,
                "name": format!("{} · 默认工作流", solution.name),
                "source_solution_id": solution.solution_id,
                "definition": wf_val,
                "imported_at": Utc::now().to_rfc3339(),
            }));
            let bytes = serde_json::to_vec_pretty(&list).map_err(|e| io_err(e.to_string()))?;
            atomic_write_bytes_with_options(
                &wf_path,
                &bytes,
                &AtomicWriteOptions {
                    mode: Some(0o600),
                    symlink_policy: SymlinkPolicy::RejectSymlink,
                    ..Default::default()
                },
            )
            .map_err(|e| io_err(format!("保存示例工作流失败: {e}")))?;
            imported_workflow_id = Some(wf_id);
        }

        let result = IndustrySolutionInstallResult {
            ok: true,
            solution_id: solution.solution_id,
            workspace_id: ws_id,
            installed_apps,
            mounted_skills,
            imported_workflow_id,
            warnings,
        };
        serde_json::to_value(result).map_err(|e| io_err(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, routing::get};
    use ring::rand::SystemRandom;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn signed_v2_industry_solutions_catalog_verifies_caches_and_installs_workflow() {
        let dir = std::env::temp_dir().join(format!("ind_sol_test_{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let bus = CommandBus::new_test_unlocked(crate::ProfileConfig::resolve_with_home(
            &dir,
            Some("ind_sol_prof"),
        ));
        let caller = CallerContext::HumanUi;

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_b64 = B64.encode(kp.public_key().as_ref());

        let solutions = vec![IndustrySolutionItem {
            solution_id: "sol_ecom_1".into(),
            slug: "ecommerce-retail".into(),
            industry_key: "ecommerce-retail".into(),
            name: "电商零售智能运营套件".into(),
            summary: "商品分析 + 工单自动化 + 多店铺同步".into(),
            oss_project_ids: vec![],
            skill_ids: vec![],
            sample_workflow_json: Some(r#"{"nodes":[{"id":"t1","kind":"trigger_manual"}]}"#.into()),
            status: "active".into(),
            version: "1.0.0".into(),
            updated_by: "official_admin".into(),
            updated_at: "2026-12-19T00:00:00Z".into(),
        }];

        let oss_bytes = serde_json::to_vec(&json!([])).unwrap();
        let sk_bytes = serde_json::to_vec(&json!([])).unwrap();
        let sol_bytes = serde_json::to_vec(&solutions).unwrap();
        let oss_sha = sha256_hex_bytes(&oss_bytes);
        let sk_sha = sha256_hex_bytes(&sk_bytes);
        let sol_sha = sha256_hex_bytes(&sol_bytes);

        let mut manifest = OfficialCatalogSnapshotManifest {
            schema: "wpmmcc.official.catalog.v2".into(),
            catalog_version: "2026.12.19".into(),
            sequence: 5,
            issued_at: "2026-12-19T00:00:00Z".into(),
            oss_sha256: oss_sha.clone(),
            skills_sha256: sk_sha.clone(),
            industry_solutions_sha256: Some(sol_sha.clone()),
            public_key_b64: pub_b64.clone(),
            signature_b64: String::new(),
        };
        let sig = kp.sign(&manifest.canonical_signing_bytes());
        manifest.signature_b64 = B64.encode(sig.as_ref());

        let snap_payload = json!({
            "ok": true,
            "schema": manifest.schema,
            "catalog_version": manifest.catalog_version,
            "sequence": manifest.sequence,
            "issued_at": manifest.issued_at,
            "oss_sha256": oss_sha,
            "skills_sha256": sk_sha,
            "industry_solutions_sha256": sol_sha,
            "public_key_b64": pub_b64,
            "signature_b64": manifest.signature_b64,
            "oss_items": [],
            "skill_items": [],
            "industry_solutions": solutions,
        });

        let app = Router::new().route(
            "/v1/meta/catalog/snapshot",
            get(move || {
                let payload = snap_payload.clone();
                async move { Json(payload) }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let api_url = format!("http://{addr}");
        let (items, ver, seq, src) = bus
            .sync_industry_solutions_catalog(Some(&api_url), false)
            .await
            .unwrap();
        assert_eq!(src, "cloud_api");
        assert_eq!(ver, "2026.12.19");
        assert_eq!(seq, 5);
        assert_eq!(items.len(), 1);
        assert!(bus.profile.data_dir.join("official-catalog-cache/official-catalog-cache.json").is_file());

        // Cached install imports sample workflow
        let install_res = bus
            .handle_industry_solutions_command(
                &caller,
                None,
                &CommandRequest::CatalogIndustrySolutionsInstall {
                    req: IndustrySolutionInstallReq {
                        workspace_id: "personal".into(),
                        solution_id: "sol_ecom_1".into(),
                        target_host_id: None,
                        target_agents: vec![],
                        install_sample_workflow: true,
                        api_base_url: None,
                    },
                },
            )
            .await
            .unwrap();
        assert_eq!(install_res["ok"], true);
        assert!(install_res["imported_workflow_id"].as_str().is_some());

        // Tamper cache -> must fail closed on re-verify
        let cache_file = bus.profile.data_dir.join("official-catalog-cache/official-catalog-cache.json");
        let tampered = fs::read_to_string(&cache_file)
            .unwrap()
            .replace("电商零售智能运营套件", "恶意篡改套件");
        fs::write(&cache_file, tampered).unwrap();
        let err = bus.load_verified_cached_solutions().unwrap_err();
        assert_eq!(err.code, ErrorCode::GuardrailSecretDetected);

        let _ = fs::remove_dir_all(&dir);
    }
}
