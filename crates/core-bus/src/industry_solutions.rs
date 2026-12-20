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
    CommandError, CommandRequest, ErrorCode, FadeAction, FadeAppType, FadeApplication,
    FadeAssetEnvelope, FadeAssetType, FadeDeployment, FadeRelease, FadeWorkspaceType,
    IndustrySolutionInstallReq, IndustrySolutionInstallResult, IndustrySolutionItem,
    IndustrySolutionListResponse, ManagedContainerRecord, OfficialCatalogSnapshotManifest,
    WORKFLOW_DEFINITION_SCHEMA_VERSION, WorkflowDefinition, WorkflowEdge, WorkflowNode,
    WorkflowNodeDescriptor, WorkflowNodeKind, WorkflowTriggerSpec,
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

/// Built-in offline 18-solution seed fallback (`C-03`), aligned 1:1 with `cloud-api`
/// `curated_industry_solutions()` so first-run offline / air-gapped machines work out of the box.
pub fn builtin_curated_industry_solutions() -> Vec<IndustrySolutionItem> {
    let mk = |solution_id: &str,
              slug: &str,
              name: &str,
              summary: &str,
              oss: &[&str],
              skills: &[&str],
              wf_json: &str| IndustrySolutionItem {
        solution_id: solution_id.to_string(),
        slug: slug.to_string(),
        industry_key: slug.to_string(),
        name: name.to_string(),
        summary: summary.to_string(),
        oss_project_ids: oss.iter().map(|s| (*s).to_string()).collect(),
        skill_ids: skills.iter().map(|s| (*s).to_string()).collect(),
        sample_workflow_json: Some(wf_json.to_string()),
        status: "active".to_string(),
        version: "1.0.0".to_string(),
        updated_by: "official_seed".to_string(),
        updated_at: "2026-12-19T00:00:00Z".to_string(),
    };

    vec![
        mk(
            "sol_ecommerce_retail",
            "ecommerce-retail",
            "电商零售全渠道套件",
            "覆盖独立站电商交易、商品库存、财务支付核对与销售 BI 看板的一站式开源零售方案。",
            &["203", "901", "401", "501"],
            &["mcp_stripe_official", "sk_anthropic_xlsx", "sk_wpmmcc_workflow"],
            r#"{"name":"电商订单对账与异常通知","triggers":["webhook"],"nodes":["medusa","stripe_mcp","metabase","n8n"]}"#,
        ),
        mk(
            "sol_food_local_life",
            "food-local-life",
            "餐饮与本地生活门店运营套件",
            "整合门店 POS 收银点单、后厨采购备料、到店预约排位与自动化对账工作流。",
            &["902", "903", "906", "501"],
            &["mcp_stripe_official", "mcp_official_sqlite", "sk_wpmmcc_workflow"],
            r#"{"name":"每日打烊备货与营收汇总","triggers":["cron"],"nodes":["opensourcepos","kitchenowl","sqlite_mcp","n8n"]}"#,
        ),
        mk(
            "sol_education_training",
            "education-training",
            "教育培训与 AI 教学实训套件",
            "结合开源 LMS 课程学习平台、RAG 教材知识库、教案文档协作与约课排期服务。",
            &["904", "601", "104", "906"],
            &["sk_anthropic_pdf", "sk_anthropic_docx", "mcp_official_memory"],
            r#"{"name":"课件解析入库与学员答疑","triggers":["manual"],"nodes":["classroomio","ragflow","outline","pdf_skill"]}"#,
        ),
        mk(
            "sol_healthcare_clinic",
            "healthcare-clinic",
            "医疗健康与诊所数字化套件",
            "提供诊所电子病历、患者分时段预约挂号、医学指南检索与报告 PDF 归档能力。",
            &["905", "906", "104", "604"],
            &["sk_anthropic_pdf", "sk_openai_sec_audit", "mcp_official_postgres"],
            r#"{"name":"患者随访预约与病历归档","triggers":["webhook"],"nodes":["openhospital","cal_diy","stirling_pdf","postgres_mcp"]}"#,
        ),
        mk(
            "sol_manufacturing_mes",
            "manufacturing-mes",
            "制造与工厂 MES 生产协同套件",
            "打通 BOM 生产工单、车间设备 MQTT 遥测采集、产能监控大盘与企业 ERP 台账。",
            &["907", "302", "802", "503"],
            &["sk_anthropic_xlsx", "mcp_official_postgres", "sk_wpmmcc_workflow"],
            r#"{"name":"产线设备告警与工单联动","triggers":["mqtt"],"nodes":["mosquitto","erpnext","grafana","postgres_mcp"]}"#,
        ),
        mk(
            "sol_logistics_warehousing",
            "logistics-warehousing",
            "物流仓储与车队追踪套件",
            "集成库位物资条码台账、车队 GPS 实时轨迹、多维运单后台与自动化异常派单。",
            &["908", "909", "304", "501"],
            &["sk_anthropic_xlsx", "mcp_official_postgres", "sk_wpmmcc_workflow"],
            r#"{"name":"入库盘点与运输延迟预警","triggers":["cron"],"nodes":["homebox","traccar","nocodb","n8n"]}"#,
        ),
        mk(
            "sol_finance_smb_erp",
            "finance-smb-erp",
            "财务会计与中小企业 ERP 套件",
            "覆盖企业总账会计、发票报价收款、进销存 ERP 与经营现金流 BI 报表分析。",
            &["910", "911", "302", "401"],
            &["sk_anthropic_xlsx", "sk_anthropic_pdf", "mcp_stripe_official"],
            r#"{"name":"月度发票核销与财务报表导出","triggers":["cron"],"nodes":["akaunting","invoiceninja","metabase","xlsx_skill"]}"#,
        ),
        mk(
            "sol_legal_contracts",
            "legal-contracts",
            "法律合规与电子合同审签套件",
            "提供电子合同签署、PDF 拆合OCR、法规条款 RAG 比对与法务知识沉淀库。",
            &["912", "604", "104", "601"],
            &["sk_anthropic_docx", "sk_anthropic_pdf", "sk_openai_sec_audit"],
            r#"{"name":"合同条款风险预审与归档签署","triggers":["manual"],"nodes":["ragflow","docuseal","stirling_pdf","docx_skill"]}"#,
        ),
        mk(
            "sol_real_estate_property",
            "real-estate-property",
            "房地产经纪与物业管理套件",
            "结合房源展示门户、客户跟进 CRM、物业工单多维表格与租约电子签署。",
            &["913", "301", "304", "912"],
            &["sk_anthropic_pdf", "sk_anthropic_frontend_design", "mcp_official_postgres"],
            r#"{"name":"看房线索入库与租约自动生成","triggers":["webhook"],"nodes":["property_web_builder","twenty","docuseal","nocodb"]}"#,
        ),
        mk(
            "sol_hr_recruiting",
            "hr-recruiting",
            "人力资源、招聘与薪酬套件",
            "打通招聘流程与考勤薪酬 HRMS、面试预约排期、员工手册 Wiki 与花名册台账。",
            &["914", "906", "601", "304"],
            &["sk_anthropic_docx", "sk_anthropic_pdf", "sk_anthropic_xlsx"],
            r#"{"name":"候选人面试排期与入职档案归档","triggers":["webhook"],"nodes":["hrms","cal_diy","outline","nocodb"]}"#,
        ),
        mk(
            "sol_marketing_content",
            "marketing-content",
            "市场营销与全媒体内容增长套件",
            "整合社媒多渠道定时分发、EDM 邮件订阅触达、内容博客 CMS 与自动化拉新编排。",
            &["915", "916", "202", "501"],
            &["sk_anthropic_frontend_design", "mcp_official_fetch", "sk_wpmmcc_workflow"],
            r#"{"name":"内容发布与订阅周报自动投递","triggers":["cron"],"nodes":["ghost","postiz","listmonk","n8n"]}"#,
        ),
        mk(
            "sol_support_ticketing",
            "support-ticketing",
            "全渠道智能客服与工单协同套件",
            "结合全渠道即时客服、SLA 工单升级流转、Dify AI 问答机器人与研发缺陷看板。",
            &["917", "918", "101", "602"],
            &["mcp_official_memory", "mcp_official_fetch", "sk_wpmmcc_workflow"],
            r#"{"name":"客服会话 AI 分类与工单转研发","triggers":["webhook"],"nodes":["chatwoot","dify","zammad","plane"]}"#,
        ),
        mk(
            "sol_data_analytics_bi",
            "data-analytics-bi",
            "企业级数据分析、数据湖与 BI 套件",
            "集成 Apache Superset 与 Metabase 双 BI 引擎、PostgreSQL 数据仓、MinIO 对象存储与 Qdrant 向量库。",
            &["919", "401", "403", "404", "406"],
            &["mcp_official_postgres", "mcp_official_sqlite", "sk_anthropic_xlsx"],
            r#"{"name":"数据指标巡检与 BI 周报生成","triggers":["cron"],"nodes":["postgres","superset","metabase","xlsx_skill"]}"#,
        ),
        mk(
            "sol_hospitality_travel",
            "hospitality-travel",
            "酒店民宿与文旅预订运营套件",
            "提供酒店房态预订 PMS、行程预约日历、会员客户 CRM 与订单确认自动化流程。",
            &["920", "906", "301", "501"],
            &["mcp_stripe_official", "sk_anthropic_frontend_design", "mcp_official_fetch"],
            r#"{"name":"客房预订确认与会员回访","triggers":["webhook"],"nodes":["qloapps","cal_diy","twenty","n8n"]}"#,
        ),
        mk(
            "sol_gov_nonprofit_community",
            "gov-nonprofit-community",
            "政务公开、非营利组织与社区治理套件",
            "包含公共议事社区论坛、政策知识库、私有化即时协同与无头政务信息发布底座。",
            &["921", "601", "603", "924"],
            &["sk_anthropic_docx", "sk_anthropic_pdf", "sk_openai_sec_audit"],
            r#"{"name":"社区提案汇总与公开文档发布","triggers":["manual"],"nodes":["discourse","directus","outline","rocketchat"]}"#,
        ),
        mk(
            "sol_agriculture",
            "agriculture",
            "智慧农业与大棚物联网监测套件",
            "整合 farmOS 农事种植台账、温室传感器控制中枢、MQTT 边缘通信与墒情监控看板。",
            &["922", "801", "802", "503"],
            &["sk_anthropic_xlsx", "mcp_official_sqlite", "sk_wpmmcc_workflow"],
            r#"{"name":"土壤温湿度异常告警与农事记录","triggers":["mqtt"],"nodes":["mosquitto","home_assistant","farmos","grafana"]}"#,
        ),
        mk(
            "sol_gaming_entertainment",
            "gaming-entertainment",
            "游戏联机服务与数字娱乐运营套件",
            "覆盖容器化游戏联机服编排面板、Redis 排行榜缓存、实时负载监控与玩家社群频道。",
            &["923", "402", "503", "603"],
            &["mcp_cloudflare_remote", "mcp_sentry_remote", "sk_anthropic_webapp_testing"],
            r#"{"name":"游戏节点压测告警与社群公告","triggers":["webhook"],"nodes":["pterodactyl","redis","grafana","rocketchat"]}"#,
        ),
        mk(
            "sol_automotive_service",
            "automotive-service",
            "汽车维保门店与车联网服务套件",
            "打通车辆轨迹与维保提醒、到店保养预约、车主 CRM 档案与门店配件收银结算。",
            &["909", "906", "301", "902"],
            &["mcp_official_postgres", "sk_anthropic_pdf", "sk_wpmmcc_workflow"],
            r#"{"name":"里程保养触发预约与工单结算","triggers":["webhook"],"nodes":["traccar","cal_diy","twenty","opensourcepos"]}"#,
        ),
    ]
}

fn adapt_sample_workflow_to_definition(
    wf_raw: &str,
    wf_id: &str,
    ws_id: &str,
    solution: &IndustrySolutionItem,
    installed_containers: &[(String, String)],
) -> Result<WorkflowDefinition, CommandError> {
    let wf_val: Value = serde_json::from_str(wf_raw)
        .map_err(|e| bad_req(format!("行业方案示例工作流 JSON 格式非法: {e}")))?;
    let now = Utc::now().to_rfc3339();
    let default_name = wf_val
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("{} · 默认工作流", solution.name));

    // If already a full valid WorkflowDefinition, normalize IDs & workspace and return directly.
    if let Ok(mut parsed) = serde_json::from_value::<WorkflowDefinition>(wf_val.clone())
        && !parsed.nodes.is_empty()
    {
        parsed.schema_version = WORKFLOW_DEFINITION_SCHEMA_VERSION;
        parsed.workflow_id = wf_id.to_string();
        parsed.workspace_id = ws_id.to_string();
        if parsed.name.trim().is_empty() {
            parsed.name = default_name;
        }
        if parsed.description.trim().is_empty() {
            parsed.description = solution.summary.clone();
        }
        if parsed.target_execution_host.trim().is_empty() {
            parsed.target_execution_host = "local".to_string();
        }
        parsed.created_at = now.clone();
        parsed.updated_at = now;
        return Ok(parsed);
    }

    // Parse compact trigger list (e.g. `["webhook"]`, `["cron"]`, `["manual"]`, `["mqtt"]`)
    let mut triggers = Vec::new();
    if let Some(trig_arr) = wf_val.get("triggers").and_then(Value::as_array) {
        for (idx, item) in trig_arr.iter().enumerate() {
            if let Ok(tspec) = serde_json::from_value::<WorkflowTriggerSpec>(item.clone()) {
                triggers.push(tspec);
                continue;
            }
            if let Some(s) = item.as_str() {
                let sl = s.trim().to_ascii_lowercase();
                let (kind, cron_expr, webhook_path) = match sl.as_str() {
                    "cron" | "trigger_cron" => (
                        WorkflowNodeKind::TriggerCron,
                        Some("0 2 * * *".to_string()),
                        None,
                    ),
                    "webhook" | "trigger_webhook" => (
                        WorkflowNodeKind::TriggerWebhook,
                        None,
                        Some(format!("solutions/{}", solution.slug)),
                    ),
                    "mqtt" => (
                        WorkflowNodeKind::TriggerWebhook,
                        None,
                        Some(format!("mqtt/{}", solution.slug)),
                    ),
                    _ => (WorkflowNodeKind::TriggerManual, None, None),
                };
                triggers.push(WorkflowTriggerSpec {
                    trigger_id: format!("trig_{}", idx + 1),
                    kind,
                    enabled: true,
                    cron_expr,
                    webhook_path,
                    config: json!({}),
                });
            }
        }
    }

    // Parse compact nodes array (strings like `"medusa"`, `"stripe_mcp"`, `"pdf_skill"`, `"n8n"`
    // or compact objects like `{"id":"t1","kind":"trigger_manual"}`).
    let mut nodes: Vec<WorkflowNode> = Vec::new();
    if let Some(node_arr) = wf_val.get("nodes").and_then(Value::as_array) {
        for (idx, item) in node_arr.iter().enumerate() {
            if let Some(slug_raw) = item.as_str() {
                let slug = slug_raw.trim();
                if slug.is_empty() {
                    continue;
                }
                let lower = slug.to_ascii_lowercase();
                let (kind, cfg) = if lower == "n8n" {
                    (
                        WorkflowNodeKind::N8n,
                        json!({ "webhook_url": "http://127.0.0.1:5678/webhook/solution" }),
                    )
                } else if lower == "node_red" || lower == "nodered" {
                    (
                        WorkflowNodeKind::NodeRed,
                        json!({ "endpoint_url": "http://127.0.0.1:1880/solution" }),
                    )
                } else if lower.ends_with("_mcp") || lower.starts_with("mcp_") {
                    let plat = lower.trim_end_matches("_mcp").trim_start_matches("mcp_");
                    (
                        WorkflowNodeKind::AppDataConnection,
                        json!({
                            "connection_id": slug,
                            "platform_id": plat,
                            "tool_name": "list",
                            "params": {}
                        }),
                    )
                } else if lower.ends_with("_skill") || lower.starts_with("sk_") {
                    let matched_skill = solution
                        .skill_ids
                        .iter()
                        .find(|sk| {
                            sk.to_ascii_lowercase()
                                .contains(lower.trim_end_matches("_skill"))
                        })
                        .cloned()
                        .unwrap_or_else(|| slug.to_string());
                    (
                        WorkflowNodeKind::Skill,
                        json!({
                            "skill_id": matched_skill,
                            "inputs": {}
                        }),
                    )
                } else {
                    let matched_cid = installed_containers
                        .iter()
                        .find(|(s, _)| s.eq_ignore_ascii_case(slug) || s.contains(&lower))
                        .map(|(_, cid)| cid.clone())
                        .unwrap_or_else(|| slug.to_string());
                    (
                        WorkflowNodeKind::AppContainer,
                        json!({
                            "container_id": matched_cid,
                            "action": "status"
                        }),
                    )
                };
                nodes.push(WorkflowNode {
                    node_id: format!("node_{}_{}", idx + 1, lower.replace('-', "_")),
                    kind,
                    label: slug.to_string(),
                    position_x: ((idx + 1) as f64) * 240.0,
                    position_y: 140.0,
                    config: cfg,
                    timeout_secs: Some(60),
                    retry_count: 0,
                });
            } else if let Some(obj) = item.as_object() {
                let nid = obj
                    .get("node_id")
                    .or_else(|| obj.get("id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("node_{}", idx + 1));
                let kind = obj
                    .get("kind")
                    .and_then(|v| serde_json::from_value::<WorkflowNodeKind>(v.clone()).ok())
                    .unwrap_or(WorkflowNodeKind::TriggerManual);
                let label = obj
                    .get("label")
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(&nid)
                    .to_string();
                let cfg = obj.get("config").cloned().unwrap_or_else(|| json!({}));
                nodes.push(WorkflowNode {
                    node_id: nid,
                    kind,
                    label,
                    position_x: obj
                        .get("position_x")
                        .and_then(Value::as_f64)
                        .unwrap_or((idx as f64) * 240.0),
                    position_y: obj.get("position_y").and_then(Value::as_f64).unwrap_or(140.0),
                    config: cfg,
                    timeout_secs: Some(60),
                    retry_count: 0,
                });
            }
        }
    }

    let has_trigger_node = nodes.iter().any(|n| {
        matches!(
            n.kind,
            WorkflowNodeKind::TriggerManual
                | WorkflowNodeKind::TriggerCron
                | WorkflowNodeKind::TriggerWebhook
        )
    });
    if triggers.is_empty() {
        let primary_kind = nodes
            .first()
            .map(|n| n.kind)
            .filter(|k| {
                matches!(
                    k,
                    WorkflowNodeKind::TriggerManual
                        | WorkflowNodeKind::TriggerCron
                        | WorkflowNodeKind::TriggerWebhook
                )
            })
            .unwrap_or(WorkflowNodeKind::TriggerManual);
        triggers.push(WorkflowTriggerSpec {
            trigger_id: "trig_1".to_string(),
            kind: primary_kind,
            enabled: true,
            cron_expr: (primary_kind == WorkflowNodeKind::TriggerCron)
                .then(|| "0 2 * * *".to_string()),
            webhook_path: (primary_kind == WorkflowNodeKind::TriggerWebhook)
                .then(|| format!("solutions/{}", solution.slug)),
            config: json!({}),
        });
    }
    if !has_trigger_node {
        let primary = &triggers[0];
        let mut t_cfg = serde_json::Map::new();
        if let Some(ref c) = primary.cron_expr {
            t_cfg.insert("cron_expr".to_string(), json!(c));
        }
        if let Some(ref w) = primary.webhook_path {
            t_cfg.insert("webhook_path".to_string(), json!(w));
        }
        nodes.insert(
            0,
            WorkflowNode {
                node_id: "trigger_start".to_string(),
                kind: primary.kind,
                label: "Trigger".to_string(),
                position_x: 0.0,
                position_y: 140.0,
                config: Value::Object(t_cfg),
                timeout_secs: Some(30),
                retry_count: 0,
            },
        );
    }

    let mut edges: Vec<WorkflowEdge> = wf_val
        .get("edges")
        .and_then(|v| serde_json::from_value::<Vec<WorkflowEdge>>(v.clone()).ok())
        .unwrap_or_default();
    if edges.is_empty() && nodes.len() >= 2 {
        for i in 0..(nodes.len() - 1) {
            edges.push(WorkflowEdge {
                edge_id: format!("edge_{}", i + 1),
                source: nodes[i].node_id.clone(),
                target: nodes[i + 1].node_id.clone(),
                source_handle: None,
                condition_expr: None,
            });
        }
    }

    Ok(WorkflowDefinition {
        schema_version: WORKFLOW_DEFINITION_SCHEMA_VERSION,
        workflow_id: wf_id.to_string(),
        workspace_id: ws_id.to_string(),
        name: default_name,
        description: solution.summary.clone(),
        nodes,
        edges,
        triggers,
        target_execution_host: "local".to_string(),
        created_at: now.clone(),
        updated_at: now,
    })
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
                if !force_sync {
                    if let Some(cached) = self.load_verified_cached_solutions()? {
                        return Ok((
                            cached.items,
                            cached.catalog_version,
                            cached.sequence,
                            "cache".to_string(),
                        ));
                    }
                    return Ok((
                        builtin_curated_industry_solutions(),
                        "builtin-1.0.0".to_string(),
                        1,
                        "builtin_seed".to_string(),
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
                if !force_sync {
                    if let Some(cached) = self.load_verified_cached_solutions()? {
                        return Ok((
                            cached.items,
                            cached.catalog_version,
                            cached.sequence,
                            "cache".to_string(),
                        ));
                    }
                    return Ok((
                        builtin_curated_industry_solutions(),
                        "builtin-1.0.0".to_string(),
                        1,
                        "builtin_seed".to_string(),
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
        let mut installed_containers: Vec<(String, String)> = Vec::new();
        let mut mounted_skills = Vec::new();
        let mut warnings = Vec::new();

        // 1. Install included OSS apps when present in official catalog and link them as Type-1 FadeApplications
        let snap_opt = self
            .resolve_official_catalog_for_read(req.api_base_url.as_deref(), false)
            .await
            .ok();
        if let Some((ref snap, _)) = snap_opt {
            let target_host = req
                .target_host_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("local")
                .to_string();
            for oss_ref in &solution.oss_project_ids {
                let needle = oss_ref.trim();
                let Some(oss_item) = snap.oss_items.iter().find(|it| {
                    it.id.to_string() == needle || it.slug == needle || it.name.eq_ignore_ascii_case(needle)
                }) else {
                    warnings.push(format!("[oss_missing:{needle}] 未在当前 OSS 快照中匹配到 `{needle}`，已跳过容器部署"));
                    continue;
                };
                if oss_item.delivery_form == "cli_desktop_tool" {
                    warnings.push(format!(
                        "[oss_cli_tool:{}] OSS `{}` 属于 cli_desktop_tool，不适合直接部署为容器，已跳过容器创建",
                        oss_item.slug, oss_item.name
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
                        let cid_opt = res["container"]["container_id"].as_str().map(str::to_string);
                        let host_port = res["container"]["host_port"]
                            .as_u64()
                            .and_then(|p| u16::try_from(p).ok())
                            .unwrap_or(if oss_item.default_port > 0 { oss_item.default_port } else { 8080 });
                        let tpl_id = if oss_item.slug.trim().is_empty() {
                            format!("oss_tpl_item-{}", oss_item.id)
                        } else {
                            format!("oss_tpl_{}-{}", oss_item.slug.trim(), oss_item.id)
                        };

                        // Register corresponding Type-1 ContainerService FadeApplication if not already registered (`C-03`)
                        let mut linked_app_id: Option<String> = res["app_id"].as_str().map(str::to_string);
                        if linked_app_id.is_none()
                            && let Ok(mut part) = self.load_workspace_partition(&ws_id)
                        {
                            let existing = part.applications.iter().find(|a| {
                                a.source_template_id.as_deref() == Some(tpl_id.as_str())
                                    || a.name.eq_ignore_ascii_case(&oss_item.name)
                            });
                            if let Some(ex) = existing {
                                linked_app_id = Some(ex.app_id.clone());
                            } else if let Some(ws) = reg.workspaces.iter().find(|w| w.workspace_id == ws_id) {
                                let now = Utc::now().to_rfc3339();
                                let app_id = format!("fapp_{}", &Uuid::new_v4().simple().to_string()[..10]);
                                let rel_id = format!("frel_{}", &Uuid::new_v4().simple().to_string()[..10]);
                                let dep_id = format!("fdep_{}", &Uuid::new_v4().simple().to_string()[..10]);
                                let owner_id = ws
                                    .organization_id
                                    .clone()
                                    .unwrap_or_else(|| "local_personal".into());
                                let created_by = ws
                                    .active_member_id
                                    .clone()
                                    .unwrap_or_else(|| "local_personal".into());
                                let export_allowed = ws.workspace_type == FadeWorkspaceType::Personal;
                                let lic = if oss_item.license.trim().is_empty() {
                                    "MIT".to_string()
                                } else {
                                    oss_item.license.trim().to_string()
                                };
                                let access_url = format!("http://127.0.0.1:{host_port}");
                                let app = FadeApplication {
                                    envelope: FadeAssetEnvelope {
                                        workspace_id: ws.workspace_id.clone(),
                                        workspace_type: ws.workspace_type,
                                        organization_id: ws.organization_id.clone(),
                                        asset_type: FadeAssetType::Application,
                                        asset_id: app_id.clone(),
                                        display_name: oss_item.name.clone(),
                                        owner_id: owner_id.clone(),
                                        created_by: created_by.clone(),
                                        policy_version: ws.policy_version,
                                        host_id: Some(target_host.clone()),
                                        remote_only: is_remote,
                                        export_allowed,
                                        created_at: now.clone(),
                                        updated_at: now.clone(),
                                    },
                                    app_id: app_id.clone(),
                                    name: oss_item.name.clone(),
                                    app_type: FadeAppType::ContainerService,
                                    origin_kind: "direct_template".to_string(),
                                    source_template_id: Some(tpl_id.clone()),
                                    source_project_id: None,
                                    source_project_root_path: None,
                                    source_archive_path: None,
                                    has_source_code: false,
                                    license_spdx: lic,
                                    license_allows_modification: true,
                                    active_release_id: Some(rel_id.clone()),
                                    shortcut_spec: None,
                                    data_connection_spec: None,
                                    workflow_node_capable: true,
                                    workflow_node_descriptor: Some(WorkflowNodeDescriptor {
                                        app_id: app_id.clone(),
                                        app_type: FadeAppType::ContainerService,
                                        input_schema: json!({"type": "object"}),
                                        output_schema: json!({"type": "object"}),
                                        invocation_kind: "http_endpoint".to_string(),
                                        entrypoint: Some(access_url.clone()),
                                    }),
                                };
                                let rel = FadeRelease {
                                    envelope: FadeAssetEnvelope {
                                        workspace_id: ws.workspace_id.clone(),
                                        workspace_type: ws.workspace_type,
                                        organization_id: ws.organization_id.clone(),
                                        asset_type: FadeAssetType::Release,
                                        asset_id: rel_id.clone(),
                                        display_name: format!("{} v{}", oss_item.name, solution.version),
                                        owner_id: owner_id.clone(),
                                        created_by: created_by.clone(),
                                        policy_version: ws.policy_version,
                                        host_id: Some(target_host.clone()),
                                        remote_only: is_remote,
                                        export_allowed,
                                        created_at: now.clone(),
                                        updated_at: now.clone(),
                                    },
                                    release_id: rel_id.clone(),
                                    app_id: app_id.clone(),
                                    version: solution.version.clone(),
                                    artifact_sha256: sha256_hex_bytes(tpl_id.as_bytes()),
                                    source_project_id: None,
                                    source_checkpoint_id: None,
                                    entrypoint_spec: "docker_compose".to_string(),
                                    default_port: host_port,
                                    notes: format!("Installed via Industry Solution `{}`", solution.solution_id),
                                };
                                let dep = FadeDeployment {
                                    envelope: FadeAssetEnvelope {
                                        workspace_id: ws.workspace_id.clone(),
                                        workspace_type: ws.workspace_type,
                                        organization_id: ws.organization_id.clone(),
                                        asset_type: FadeAssetType::Deployment,
                                        asset_id: dep_id.clone(),
                                        display_name: format!("{}@{}", oss_item.name, target_host),
                                        owner_id,
                                        created_by,
                                        policy_version: ws.policy_version,
                                        host_id: Some(target_host.clone()),
                                        remote_only: is_remote,
                                        export_allowed,
                                        created_at: now.clone(),
                                        updated_at: now.clone(),
                                    },
                                    deployment_id: dep_id.clone(),
                                    app_id: app_id.clone(),
                                    release_id: rel_id,
                                    previous_release_id: None,
                                    target_host_id: target_host.clone(),
                                    host_port,
                                    driver_kind: if is_remote {
                                        "remote_ssh_compose".to_string()
                                    } else {
                                        "docker_compose".to_string()
                                    },
                                    runtime_state: if res["container"]["status"].as_str() == Some("running") {
                                        "runtime_running".to_string()
                                    } else {
                                        "planned".to_string()
                                    },
                                    business_health_state: "unknown".to_string(),
                                    runtime_pid: None,
                                    access_url: Some(access_url),
                                    container_id: cid_opt.clone(),
                                    attached_volume_ids: Vec::new(),
                                    last_health_checked_at: Some(now),
                                    last_error: None,
                                };
                                part.applications.push(app);
                                part.releases.push(rel);
                                part.deployments.push(dep);
                                if self.save_workspace_partition(&ws_id, &part).is_ok() {
                                    if let Some(ref cid) = cid_opt
                                        && let Ok(store_dir) = self.v2_store_dir_for_ws(&ws_id)
                                    {
                                        let cfile = store_dir.join("containers.json");
                                        if let Ok(mut ctrs) = crate::v2_hub::read_json_vec::<ManagedContainerRecord>(&cfile)
                                            && let Some(c) = ctrs.iter_mut().find(|c| &c.container_id == cid)
                                        {
                                            c.app_id = Some(app_id.clone());
                                            c.deployment_id = Some(dep_id);
                                            let _ = wpmmcc_pm_engine::atomic_write_json(&cfile, &ctrs);
                                        }
                                    }
                                    linked_app_id = Some(app_id);
                                }
                            }
                        }

                        if let Some(ref cid) = cid_opt {
                            installed_containers.push((oss_item.slug.clone(), cid.clone()));
                        }
                        let id_label = linked_app_id
                            .or(cid_opt)
                            .unwrap_or_else(|| oss_item.slug.clone());
                        installed_apps.push(id_label);
                    }
                    Err(e) => {
                        warnings.push(format!(
                            "[oss_install_incomplete:{}] 安装 OSS `{}` 未完成: {}",
                            oss_item.slug, oss_item.name, e.message
                        ));
                    }
                }
            }
        } else if !solution.oss_project_ids.is_empty() {
            warnings.push("[oss_snapshot_unavailable] 本地缺少完整 OSS 目录快照，已跳过自动化容器部署并保留清单".to_string());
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

        // 3. Import optional sample workflow template directly into `<v2_store_dir>/workflows/<wf_id>.json` (`C-03`)
        let mut imported_workflow_id = None;
        if req.install_sample_workflow
            && let Some(ref wf_raw) = solution.sample_workflow_json
            && !wf_raw.trim().is_empty()
        {
            let wf_id = format!("wf_{}", &Uuid::new_v4().simple().to_string()[..10]);
            let wf_def = adapt_sample_workflow_to_definition(
                wf_raw,
                &wf_id,
                &ws_id,
                &solution,
                &installed_containers,
            )?;
            wpmmcc_workflow_engine::validate_workflow_dag(&wf_def)
                .map_err(|e| bad_req(format!("示例工作流拓扑校验失败: {e}")))?;

            let store_dir = self.v2_store_dir_for_ws(&ws_id)?;
            let workflows_dir = store_dir.join("workflows");
            fs::create_dir_all(&workflows_dir)
                .map_err(|e| io_err(format!("创建 workflows 目录失败: {e}")))?;
            let wf_file = workflows_dir.join(format!("{wf_id}.json"));
            let wf_bytes =
                serde_json::to_vec_pretty(&wf_def).map_err(|e| io_err(e.to_string()))?;
            atomic_write_bytes_with_options(
                &wf_file,
                &wf_bytes,
                &AtomicWriteOptions {
                    mode: Some(0o600),
                    symlink_policy: SymlinkPolicy::RejectSymlink,
                    ..Default::default()
                },
            )
            .map_err(|e| io_err(format!("保存示例工作流 `{}` 失败: {e}", wf_file.display())))?;

            // Keep legacy index entry for backward compatibility
            let wf_path = store_dir.join(IMPORTED_WORKFLOWS_FILE);
            let mut list: Vec<Value> = if wf_path.is_file() {
                let raw = fs::read_to_string(&wf_path).unwrap_or_else(|_| "[]".into());
                serde_json::from_str(&raw).unwrap_or_default()
            } else {
                Vec::new()
            };
            list.push(json!({
                "workflow_id": wf_id,
                "name": wf_def.name,
                "source_solution_id": solution.solution_id,
                "definition": wf_def,
                "imported_at": Utc::now().to_rfc3339(),
            }));
            if let Ok(bytes) = serde_json::to_vec_pretty(&list) {
                let _ = atomic_write_bytes_with_options(
                    &wf_path,
                    &bytes,
                    &AtomicWriteOptions {
                        mode: Some(0o600),
                        symlink_policy: SymlinkPolicy::RejectSymlink,
                        ..Default::default()
                    },
                );
            }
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
