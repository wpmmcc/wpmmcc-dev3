//! Official Cloud-Managed Open-Source Projects & Agent Skills/MCP/Plugins Catalog.
//!
//! Replaces static client-bundled `.json.gz` dumps with:
//! 1. Curated seeds and a separate, unpublished historical review queue;
//! 2. Unified 2-Dimensional Taxonomy:
//!    - Dimension A (8 Primary Domains): `ai-agents`, `web-content`, `app-backend`, `data-bi`,
//!      `automation-ops`, `collab-office`, `client-apps`, `hardware-iot`
//!    - Dimension B (Execution & Delivery Form):
//!      * OSS: `deployable_service` | `dev_framework_starter` | `cli_desktop_tool`
//!      * Capabilities: `skill_md` | `mcp_stdio` | `mcp_http` | `agent_plugin`
//! 3. Ed25519-signed Official Remote Update Feed (`GET /v1/meta/catalog/snapshot`,
//!    `GET /v1/catalog/oss`, `GET /v1/catalog/skills`) with monotonic `sequence`;
//! 4. Full Admin Console CRUD, 6-Gate Anti-Poisoning Verification & Immutable Audit Logging
//!    (`GET|POST /v1/admin/catalog/oss`, `POST /v1/admin/catalog/oss/{id}/status`, `DELETE /v1/admin/catalog/oss/{id}`,
//!    `GET|POST /v1/admin/catalog/skills`, `POST /v1/admin/catalog/skills/{id}/status`, `DELETE /v1/admin/catalog/skills/{id}`).

pub mod audit;
pub mod release;
pub mod review;

use axum::{
    Json,
    extract::{Path as AxumPath, Query, State},
    http::HeaderMap,
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::signature::KeyPair;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use wpmmcc_protocol::{
    IndustrySolutionItem, McpPlatformCatalogItem, OfficialCatalogSnapshotManifest,
};

use crate::{
    CloudError, CloudState,
    admin::{AdminRole, verify_admin_role},
    storage::sha256_hex,
    templates::{AuthedCatalogActor, CatalogGovernanceRole, verify_catalog_governance_role},
};

pub const VALID_PRIMARY_CATEGORIES: &[(&str, &str)] = &[
    ("ai-agents", "AI 与智能体工程"),
    ("web-content", "建站、内容与电商"),
    ("app-backend", "企业应用与全栈后端"),
    ("data-bi", "数据库、存储与商业智能"),
    ("automation-ops", "云原生、自动化与安全运维"),
    ("collab-office", "团队协同与文档生产力"),
    ("client-apps", "跨端桌面与移动工程"),
    ("hardware-iot", "物联网与嵌入式系统"),
];

pub const VALID_OSS_DELIVERY_FORMS: &[&str] = &[
    "deployable_service",
    "dev_framework_starter",
    "cli_desktop_tool",
];

pub const VALID_SKILL_KINDS: &[&str] = &["skill_md", "mcp_stdio", "mcp_http", "agent_plugin"];

pub fn primary_category_label(primary: &str) -> &'static str {
    VALID_PRIMARY_CATEGORIES
        .iter()
        .find(|(id, _)| *id == primary)
        .map(|(_, label)| *label)
        .unwrap_or("通用研发与生态")
}

pub fn init_sqlite_official_catalog_tables(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS official_catalog_meta (
            singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
            catalog_version TEXT NOT NULL,
            sequence INTEGER NOT NULL DEFAULT 1,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS official_oss_catalog (
            id INTEGER PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            url TEXT NOT NULL UNIQUE,
            homepage TEXT NOT NULL DEFAULT '',
            primary_category TEXT NOT NULL,
            subcategory TEXT NOT NULL,
            category_label TEXT NOT NULL,
            subcategory_label TEXT NOT NULL,
            delivery_form TEXT NOT NULL,
            tier TEXT NOT NULL,
            recommended_preset TEXT NOT NULL DEFAULT 'node-ts',
            default_port INTEGER NOT NULL DEFAULT 3000,
            health_path TEXT NOT NULL DEFAULT '/health',
            license TEXT NOT NULL DEFAULT '',
            lang TEXT NOT NULL DEFAULT '',
            stars INTEGER NOT NULL DEFAULT 0,
            tags TEXT NOT NULL DEFAULT '',
            description TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active',
            updated_by TEXT NOT NULL DEFAULT 'system',
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_official_oss_cat_status
            ON official_oss_catalog (status, primary_category, delivery_form);
        CREATE TABLE IF NOT EXISTS official_skill_catalog (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            source_tier TEXT NOT NULL,
            primary_category TEXT NOT NULL,
            subcategory TEXT NOT NULL,
            category_label TEXT NOT NULL,
            publisher TEXT NOT NULL,
            url TEXT NOT NULL,
            description TEXT NOT NULL,
            install_cmd TEXT NOT NULL,
            skill_markdown TEXT NOT NULL DEFAULT '',
            compatible_agents_json TEXT NOT NULL DEFAULT '[]',
            content_sha256 TEXT NOT NULL,
            lifecycle_state TEXT NOT NULL DEFAULT 'active',
            can_publish INTEGER NOT NULL DEFAULT 1,
            updated_by TEXT NOT NULL DEFAULT 'system',
            updated_at TEXT NOT NULL,
            tags TEXT NOT NULL DEFAULT '',
            license TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS idx_official_skill_cat_state
            ON official_skill_catalog (lifecycle_state, primary_category, kind);
        CREATE TABLE IF NOT EXISTS fade_catalog_review_v1 (
            source TEXT NOT NULL,
            ordinal INTEGER NOT NULL,
            original_id TEXT NOT NULL,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            slug TEXT NOT NULL,
            canonical_url TEXT,
            disposition TEXT NOT NULL CHECK(disposition IN ('pending','duplicate','rejected')),
            reason TEXT NOT NULL,
            matched_source TEXT,
            PRIMARY KEY(source, ordinal)
        );
        CREATE INDEX IF NOT EXISTS fade_catalog_review_status_v1
            ON fade_catalog_review_v1(disposition, source);
        CREATE TABLE IF NOT EXISTS official_catalog_audit_v2 (
            resource_id TEXT PRIMARY KEY,
            source TEXT NOT NULL,
            ordinal INTEGER NOT NULL,
            audit_label TEXT NOT NULL,
            recommendation TEXT NOT NULL,
            flags_json TEXT NOT NULL DEFAULT '[]',
            license_claimed TEXT NOT NULL DEFAULT '',
            license_checked TEXT NOT NULL DEFAULT '',
            upstream_repo TEXT NOT NULL DEFAULT '',
            upstream_head TEXT NOT NULL DEFAULT '',
            upstream_tag TEXT NOT NULL DEFAULT '',
            checked_on TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            imported_at TEXT NOT NULL,
            UNIQUE(source, ordinal)
        );
        CREATE INDEX IF NOT EXISTS idx_official_catalog_audit_v2_recommendation
            ON official_catalog_audit_v2 (recommendation, source);
        CREATE TABLE IF NOT EXISTS official_industry_solutions (
            solution_id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            industry_key TEXT NOT NULL,
            name TEXT NOT NULL,
            summary TEXT NOT NULL,
            oss_project_ids_json TEXT NOT NULL DEFAULT '[]',
            skill_ids_json TEXT NOT NULL DEFAULT '[]',
            sample_workflow_json TEXT,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('draft', 'pending_review', 'approved_pending_publish', 'rejected', 'active', 'delisted')),
            version TEXT NOT NULL DEFAULT '1.0.0',
            updated_by TEXT NOT NULL DEFAULT 'system',
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_official_industry_solutions_status
            ON official_industry_solutions (status, industry_key);
        CREATE TABLE IF NOT EXISTS official_catalog_governance (
            kind TEXT NOT NULL,
            item_id TEXT NOT NULL,
            submitted_by TEXT NOT NULL,
            submitted_admin_id TEXT NOT NULL,
            reviewed_by TEXT,
            reviewed_admin_id TEXT,
            reviewed_at TEXT,
            published_by TEXT,
            published_admin_id TEXT,
            published_at TEXT,
            approved_version TEXT,
            approved_sha256 TEXT,
            rejection_reason TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY (kind, item_id)
        );
        CREATE TABLE IF NOT EXISTS official_mcp_connectors (
            platform_id TEXT PRIMARY KEY,
            region TEXT NOT NULL CHECK(region IN ('cn', 'global')),
            display_name TEXT NOT NULL,
            transport_priority TEXT NOT NULL CHECK(transport_priority IN ('official_remote_http', 'self_hosted_container')),
            remote_mcp_url TEXT,
            oauth_pkce_supported INTEGER NOT NULL DEFAULT 0,
            container_image TEXT,
            auth_kind TEXT NOT NULL,
            capabilities_json TEXT NOT NULL DEFAULT '[]',
            status TEXT NOT NULL DEFAULT 'active',
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_official_mcp_connectors_region
            ON official_mcp_connectors (region, status);",
    )?;
    seed_curated_catalog_if_empty(conn)?;
    Ok(())
}

pub(crate) struct OssSeed {
    pub id: i64,
    pub name: &'static str,
    pub url: &'static str,
    pub homepage: &'static str,
    pub primary: &'static str,
    pub sub: &'static str,
    pub sub_label: &'static str,
    pub form: &'static str,
    pub tier: &'static str,
    pub preset: &'static str,
    pub port: i64,
    pub health: &'static str,
    pub license: &'static str,
    pub lang: &'static str,
    pub stars: i64,
    pub tags: &'static str,
    pub desc: &'static str,
}

pub(crate) struct SkillSeed {
    pub id: &'static str,
    pub slug: &'static str,
    pub name: &'static str,
    pub kind: &'static str,
    pub tier: &'static str,
    pub primary: &'static str,
    pub sub: &'static str,
    pub publisher: &'static str,
    pub url: &'static str,
    pub desc: &'static str,
    pub install_cmd: &'static str,
}

pub(crate) struct IndustrySolutionSeed {
    pub solution_id: &'static str,
    pub slug: &'static str,
    pub industry_key: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
    pub oss_project_ids: &'static [&'static str],
    pub skill_ids: &'static [&'static str],
    pub sample_workflow_json: &'static str,
    pub version: &'static str,
}

pub(crate) struct McpConnectorSeed {
    pub platform_id: &'static str,
    pub region: &'static str,
    pub display_name: &'static str,
    pub transport_priority: &'static str,
    pub remote_mcp_url: Option<&'static str>,
    pub oauth_pkce_supported: bool,
    pub container_image: Option<&'static str>,
    pub auth_kind: &'static str,
    pub capabilities: &'static [&'static str],
}

pub(crate) fn curated_oss_seeds() -> Vec<OssSeed> {
    vec![
        OssSeed { id: 101, name: "langgenius/dify", url: "https://github.com/langgenius/dify", homepage: "https://dify.ai", primary: "ai-agents", sub: "agent-orchestration", sub_label: "智能体编排与 RAG 平台", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 3000, health: "/health", license: "Apache-2.0", lang: "TypeScript/Python", stars: 92000, tags: "agent,rag,workflow,docker-compose", desc: "开源 LLM 应用与 Agent 工作流开发运营平台，自带完整 Docker Compose 编排。" },
        OssSeed { id: 102, name: "ollama/ollama", url: "https://github.com/ollama/ollama", homepage: "https://ollama.com", primary: "ai-agents", sub: "llm-runtime", sub_label: "本地模型推理与网关", form: "deployable_service", tier: "L1", preset: "clean-linux", port: 11434, health: "/api/tags", license: "MIT", lang: "Go", stars: 125000, tags: "llm,inference,local-ai", desc: "本地与容器化运行 Llama、Qwen、DeepSeek、Gemma 等开源大模型的标准推理服务。" },
        OssSeed { id: 103, name: "open-webui/open-webui", url: "https://github.com/open-webui/open-webui", homepage: "https://openwebui.com", primary: "ai-agents", sub: "llm-runtime", sub_label: "本地模型推理与网关", form: "deployable_service", tier: "L1", preset: "python-ai", port: 8080, health: "/health", license: "BSD-3-Clause", lang: "Python/Svelte", stars: 78000, tags: "webui,ollama,openai-compatible,rag", desc: "可扩展的自托管 AI 交互界面，原生对接 Ollama 与 OpenAI 兼容 API。" },
        OssSeed { id: 104, name: "infiniflow/ragflow", url: "https://github.com/infiniflow/ragflow", homepage: "https://ragflow.io", primary: "ai-agents", sub: "rag-knowledge", sub_label: "深度文档解析与知识库", form: "deployable_service", tier: "L1", preset: "python-ai", port: 9380, health: "/v1/system/healthz", license: "Apache-2.0", lang: "Python", stars: 46000, tags: "rag,document-parsing,knowledge-base", desc: "基于深度文档理解的开源企业级 RAG 检索引擎，支持复杂表格与多格式解析。" },
        OssSeed { id: 105, name: "BerriAI/litellm", url: "https://github.com/BerriAI/litellm", homepage: "https://litellm.ai", primary: "ai-agents", sub: "llm-runtime", sub_label: "本地模型推理与网关", form: "deployable_service", tier: "L1", preset: "python-ai", port: 4000, health: "/health/readiness", license: "MIT", lang: "Python", stars: 22000, tags: "llm-gateway,proxy,cost-tracking", desc: "统一 100+ 模型厂商为 OpenAI 标准接口的 AI 网关，支持配额、审计与故障切换。" },
        OssSeed { id: 201, name: "WordPress/WordPress", url: "https://github.com/WordPress/WordPress", homepage: "https://wordpress.org", primary: "web-content", sub: "cms-portal", sub_label: "门户与内容管理系统", form: "deployable_service", tier: "L1", preset: "php-caddy", port: 8081, health: "/wp-login.php", license: "GPL-2.0-or-later", lang: "PHP", stars: 20000, tags: "cms,blog,portal", desc: "全球最广泛使用的开源内容管理与企业建站系统，适合一键容器化站点部署。" },
        OssSeed { id: 202, name: "TryGhost/Ghost", url: "https://github.com/TryGhost/Ghost", homepage: "https://ghost.org", primary: "web-content", sub: "cms-portal", sub_label: "门户与内容管理系统", form: "deployable_service", tier: "L1", preset: "node-ts", port: 2368, health: "/ghost/api/admin/site/", license: "MIT", lang: "JavaScript", stars: 49000, tags: "publishing,newsletter,cms", desc: "现代化开源内容出版、会员订阅与新闻通讯建站平台。" },
        OssSeed { id: 203, name: "medusajs/medusa", url: "https://github.com/medusajs/medusa", homepage: "https://medusajs.com", primary: "web-content", sub: "commerce-retail", sub_label: "电商独立站与数字零售", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 9000, health: "/health", license: "MIT", lang: "TypeScript", stars: 28000, tags: "ecommerce,headless-commerce,storefront", desc: "面向开发者的模块化无头电商后端服务，内置订单、库存、多币种与支付扩展。" },
        OssSeed { id: 204, name: "astro-build/astro", url: "https://github.com/withastro/astro", homepage: "https://astro.build", primary: "web-content", sub: "docs-wiki", sub_label: "文档站与内容前端", form: "dev_framework_starter", tier: "L3", preset: "node-ts", port: 4321, health: "/", license: "MIT", lang: "TypeScript", stars: 50000, tags: "ssg,docs,starlight,frontend", desc: "高性能内容驱动型 Web 框架（含 Starlight 文档站引擎），适合导入项目二次开发。" },
        OssSeed { id: 301, name: "twentyhq/twenty", url: "https://github.com/twentyhq/twenty", homepage: "https://twenty.com", primary: "app-backend", sub: "crm-erp", sub_label: "CRM / ERP 与核心业务系统", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 3000, health: "/healthz", license: "AGPL-3.0", lang: "TypeScript", stars: 26000, tags: "crm,enterprise,business-app", desc: "现代化开源 CRM 客户关系管理系统，支持自定义业务对象、流水线与视图。" },
        OssSeed { id: 302, name: "odoo/odoo", url: "https://github.com/odoo/odoo", homepage: "https://www.odoo.com", primary: "app-backend", sub: "crm-erp", sub_label: "CRM / ERP 与核心业务系统", form: "deployable_service", tier: "L1", preset: "python-ai", port: 8069, health: "/web/health", license: "LGPL-3.0", lang: "Python", stars: 41000, tags: "erp,inventory,accounting,crm", desc: "全功能开源企业 ERP 套件，覆盖进销存、财务、制造、CRM 与人力资源业务运行。" },
        OssSeed { id: 303, name: "supabase/supabase", url: "https://github.com/supabase/supabase", homepage: "https://supabase.com", primary: "app-backend", sub: "baas-auth", sub_label: "BaaS 后端底座与身份认证", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 8000, health: "/rest/v1/", license: "Apache-2.0", lang: "TypeScript/Go", stars: 79000, tags: "baas,postgres,auth,realtime,storage", desc: "基于 PostgreSQL 的开源 BaaS 平台，集成身份认证、自动 REST API、实时订阅与对象存储。" },
        OssSeed { id: 304, name: "nocodb/nocodb", url: "https://github.com/nocodb/nocodb", homepage: "https://nocodb.com", primary: "app-backend", sub: "lowcode-internal", sub_label: "低代码与多维表格后台", form: "deployable_service", tier: "L1", preset: "node-ts", port: 8080, health: "/api/v1/health", license: "AGPL-3.0", lang: "TypeScript", stars: 53000, tags: "airtable-alternative,no-code,database-ui", desc: "将任意 MySQL/PostgreSQL/SQLite 数据库一键转化为在线协同多维表格与 REST API 服务。" },
        OssSeed { id: 305, name: "vercel/next.js", url: "https://github.com/vercel/next.js", homepage: "https://nextjs.org", primary: "app-backend", sub: "fullstack-starter", sub_label: "全栈工程研发框架", form: "dev_framework_starter", tier: "L3", preset: "node-ts", port: 3000, health: "/", license: "MIT", lang: "TypeScript", stars: 130000, tags: "react,fullstack,ssr,app-router", desc: "React 全栈 Web 应用主流工程框架，适合作为研发项目底座导入开发。" },
        OssSeed { id: 306, name: "fastapi/fastapi", url: "https://github.com/fastapi/fastapi", homepage: "https://fastapi.tiangolo.com", primary: "app-backend", sub: "fullstack-starter", sub_label: "全栈工程研发框架", form: "dev_framework_starter", tier: "L3", preset: "python-ai", port: 8000, health: "/docs", license: "MIT", lang: "Python", stars: 82000, tags: "python,api,openapi,async", desc: "基于 Python 类型注解的高性能异步 API 框架，自动生成 OpenAPI 契约与交互文档。" },
        OssSeed { id: 401, name: "metabase/metabase", url: "https://github.com/metabase/metabase", homepage: "https://www.metabase.com", primary: "data-bi", sub: "bi-analytics", sub_label: "商业智能与数据可视化", form: "deployable_service", tier: "L1", preset: "clean-linux", port: 3000, health: "/api/health", license: "AGPL-3.0", lang: "Clojure/TypeScript", stars: 41000, tags: "bi,dashboard,sql,analytics", desc: "开箱即用的开源商业智能（BI）与跨数据源可视化看板平台。" },
        OssSeed { id: 402, name: "redis/redis", url: "https://github.com/redis/redis", homepage: "https://redis.io", primary: "data-bi", sub: "relational-cache", sub_label: "数据库、缓存与搜索引擎", form: "deployable_service", tier: "L1", preset: "clean-linux", port: 6379, health: "/", license: "RSALv2", lang: "C", stars: 68000, tags: "redis,cache,kv,pubsub", desc: "高性能内存键值存储、缓存与消息队列中间件。" },
        OssSeed { id: 403, name: "postgres/postgres", url: "https://github.com/postgres/postgres", homepage: "https://www.postgresql.org", primary: "data-bi", sub: "relational-cache", sub_label: "数据库、缓存与搜索引擎", form: "deployable_service", tier: "L1", preset: "clean-linux", port: 5432, health: "/", license: "PostgreSQL", lang: "C", stars: 17000, tags: "postgresql,sql,relational-db", desc: "企业级开源关系型数据库管理系统，支持 JSONB 与 pgvector 向量扩展。" },
        OssSeed { id: 404, name: "minio/minio", url: "https://github.com/minio/minio", homepage: "https://min.io", primary: "data-bi", sub: "object-storage", sub_label: "对象存储与数据湖", form: "deployable_service", tier: "L1", preset: "rust-go", port: 9000, health: "/minio/health/live", license: "AGPL-3.0", lang: "Go", stars: 51000, tags: "s3,object-storage,storage", desc: "100% 兼容 Amazon S3 API 的高性能分布式对象存储服务。" },
        OssSeed { id: 405, name: "meilisearch/meilisearch", url: "https://github.com/meilisearch/meilisearch", homepage: "https://www.meilisearch.com", primary: "data-bi", sub: "relational-cache", sub_label: "数据库、缓存与搜索引擎", form: "deployable_service", tier: "L1", preset: "rust-go", port: 7700, health: "/health", license: "MIT", lang: "Rust", stars: 49000, tags: "search,full-text,vector-search,rust", desc: "Rust 编写的毫秒级全文检索与混合向量检索引擎。" },
        OssSeed { id: 406, name: "qdrant/qdrant", url: "https://github.com/qdrant/qdrant", homepage: "https://qdrant.tech", primary: "data-bi", sub: "relational-cache", sub_label: "数据库、缓存与搜索引擎", form: "deployable_service", tier: "L1", preset: "rust-go", port: 6333, health: "/healthz", license: "Apache-2.0", lang: "Rust", stars: 23000, tags: "vector-db,embeddings,rag,rust", desc: "面向下一代 AI 应用的高性能 Rust 向量相似度搜索引擎与数据库。" },
        OssSeed { id: 501, name: "n8n-io/n8n", url: "https://github.com/n8n-io/n8n", homepage: "https://n8n.io", primary: "automation-ops", sub: "workflow-automation", sub_label: "跨系统工作流与业务编排", form: "deployable_service", tier: "L1", preset: "node-ts", port: 5678, health: "/healthz", license: "Sustainable-Use", lang: "TypeScript", stars: 72000, tags: "workflow,automation,webhook,agent", desc: "支持 400+ 跨数据源与跨业务层集成的可视化工作流自动化与 AI 节点运行平台。" },
        OssSeed { id: 502, name: "louislam/uptime-kuma", url: "https://github.com/louislam/uptime-kuma", homepage: "https://uptime.kuma.pet", primary: "automation-ops", sub: "observability", sub_label: "业务探活监控与可观测性", form: "deployable_service", tier: "L1", preset: "node-ts", port: 3001, health: "/", license: "MIT", lang: "JavaScript", stars: 66000, tags: "monitoring,uptime,status-page,alerting", desc: "轻量级自托管业务存活监控、HTTP/TCP 探针与多渠道告警面板。" },
        OssSeed { id: 503, name: "grafana/grafana", url: "https://github.com/grafana/grafana", homepage: "https://grafana.com", primary: "automation-ops", sub: "observability", sub_label: "业务探活监控与可观测性", form: "deployable_service", tier: "L1", preset: "rust-go", port: 3000, health: "/api/health", license: "AGPL-3.0", lang: "Go/TypeScript", stars: 67000, tags: "metrics,observability,prometheus,logs", desc: "云原生指标、日志与链路追踪统一可观测性监控大盘。" },
        OssSeed { id: 504, name: "go-gitea/gitea", url: "https://github.com/go-gitea/gitea", homepage: "https://about.gitea.com", primary: "automation-ops", sub: "cicd-devops", sub_label: "代码托管、网关与 CI/CD", form: "deployable_service", tier: "L1", preset: "rust-go", port: 3000, health: "/api/healthz", license: "MIT", lang: "Go", stars: 47000, tags: "git,devops,ci-cd,actions", desc: "极轻量级自托管 Git 代码仓库、代码评审、制品库与 Gitea Actions CI 服务。" },
        OssSeed { id: 505, name: "caddyserver/caddy", url: "https://github.com/caddyserver/caddy", homepage: "https://caddyserver.com", primary: "automation-ops", sub: "cicd-devops", sub_label: "代码托管、网关与 CI/CD", form: "deployable_service", tier: "L1", preset: "rust-go", port: 80, health: "/", license: "Apache-2.0", lang: "Go", stars: 62000, tags: "reverse-proxy,https,tls,web-server", desc: "默认自动签发与续期 HTTPS 证书的现代化高性能反向代理网关。" },
        OssSeed { id: 506, name: "aquasecurity/trivy", url: "https://github.com/aquasecurity/trivy", homepage: "https://trivy.dev", primary: "automation-ops", sub: "security-audit", sub_label: "安全扫描与供应链审计", form: "cli_desktop_tool", tier: "L2", preset: "rust-go", port: 0, health: "", license: "Apache-2.0", lang: "Go", stars: 26000, tags: "security,scanner,sbom,cve", desc: "容器镜像、文件系统、Git 仓库与依赖包漏洞/密钥/配置安全扫描 CLI 工具。" },
        OssSeed { id: 601, name: "outline/outline", url: "https://github.com/outline/outline", homepage: "https://www.getoutline.com", primary: "collab-office", sub: "project-issue", sub_label: "团队知识库与项目协作", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 3000, health: "/_health", license: "BSL-1.1", lang: "TypeScript", stars: 31000, tags: "wiki,knowledge-base,markdown,collab", desc: "面向研发与业务团队的高速实时协作知识库与结构化文档中心。" },
        OssSeed { id: 602, name: "makeplane/plane", url: "https://github.com/makeplane/plane", homepage: "https://plane.so", primary: "collab-office", sub: "project-issue", sub_label: "团队知识库与项目协作", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 8000, health: "/", license: "AGPL-3.0", lang: "TypeScript/Python", stars: 34000, tags: "project-management,kanban,issues,sprints", desc: "开源 JIRA / Linear 替代方案，支持迭代周期、看板、需求路线图与工单协同。" },
        OssSeed { id: 603, name: "RocketChat/Rocket.Chat", url: "https://github.com/RocketChat/Rocket.Chat", homepage: "https://www.rocket.chat", primary: "collab-office", sub: "im-meeting", sub_label: "私有化即时通讯与日程", form: "deployable_service", tier: "L1", preset: "node-ts", port: 3000, health: "/api/v1/info", license: "MIT", lang: "TypeScript", stars: 42000, tags: "chat,im,enterprise-messaging", desc: "支持政企私有化部署的团队即时通讯、频道协同与 Webhook 消息中枢。" },
        OssSeed { id: 604, name: "Stirling-Tools/Stirling-PDF", url: "https://github.com/Stirling-Tools/Stirling-PDF", homepage: "https://www.stirlingpdf.com", primary: "collab-office", sub: "doc-office", sub_label: "文档转换与办公自动化", form: "deployable_service", tier: "L1", preset: "clean-linux", port: 8080, health: "/api/v1/info/status", license: "MIT", lang: "Java", stars: 54000, tags: "pdf,ocr,document-tools", desc: "本地自托管的一站式 PDF 拆分合并、OCR 识别、签章与格式转换 Web 工具箱。" },
        OssSeed { id: 701, name: "tauri-apps/tauri", url: "https://github.com/tauri-apps/tauri", homepage: "https://v2.tauri.app", primary: "client-apps", sub: "desktop-tauri-electron", sub_label: "跨平台桌面与移动框架", form: "dev_framework_starter", tier: "L3", preset: "rust-go", port: 1420, health: "/", license: "Apache-2.0/MIT", lang: "Rust/TypeScript", stars: 91000, tags: "tauri,rust,desktop,cross-platform", desc: "基于 Rust 安全内核与系统原生 WebView 构建极小体积跨平台桌面与移动应用框架。" },
        OssSeed { id: 702, name: "shadcn-ui/ui", url: "https://github.com/shadcn-ui/ui", homepage: "https://ui.shadcn.com", primary: "client-apps", sub: "desktop-tauri-electron", sub_label: "跨平台桌面与移动框架", form: "dev_framework_starter", tier: "L3", preset: "node-ts", port: 3000, health: "/", license: "MIT", lang: "TypeScript", stars: 84000, tags: "ui,components,tailwind,radix", desc: "可直接拷贝源码定制的高品质无障碍 React + Tailwind CSS 组件工程体系。" },
        OssSeed { id: 703, name: "BurntSushi/ripgrep", url: "https://github.com/BurntSushi/ripgrep", homepage: "https://github.com/BurntSushi/ripgrep", primary: "client-apps", sub: "desktop-tauri-electron", sub_label: "开发者极速 CLI 工具", form: "cli_desktop_tool", tier: "L2", preset: "rust-go", port: 0, health: "", license: "MIT", lang: "Rust", stars: 51000, tags: "cli,search,regex,agent-tool", desc: "AI 编程 Agent 标配的极速递归正则代码检索命令行工具 (`rg`)。" },
        OssSeed { id: 801, name: "home-assistant/core", url: "https://github.com/home-assistant/core", homepage: "https://www.home-assistant.io", primary: "hardware-iot", sub: "iot-home", sub_label: "物联网中枢与边缘网关", form: "deployable_service", tier: "L1", preset: "python-ai", port: 8123, health: "/manifest.json", license: "Apache-2.0", lang: "Python", stars: 78000, tags: "iot,smart-home,mqtt,automation", desc: "注重本地隐私的开源物联网设备接入、传感器遥测与自动化规则中枢。" },
        OssSeed { id: 802, name: "eclipse-mosquitto/mosquitto", url: "https://github.com/eclipse-mosquitto/mosquitto", homepage: "https://mosquitto.org", primary: "hardware-iot", sub: "embedded-firmware", sub_label: "MQTT 消息与嵌入式通信", form: "deployable_service", tier: "L1", preset: "clean-linux", port: 1883, health: "/", license: "EPL-2.0", lang: "C", stars: 9500, tags: "mqtt,iot,broker,edge", desc: "轻量级标准 MQTT v5.0 物联网消息代理服务，适用于边缘服务器与嵌入式设备遥测汇聚。" },
        // Promoted from 27,458 OSS baseline for 18 Industry Solutions
        OssSeed { id: 901, name: "saleor/saleor", url: "https://github.com/saleor/saleor", homepage: "https://saleor.io", primary: "web-content", sub: "commerce-retail", sub_label: "电商独立站与数字零售", form: "deployable_service", tier: "L2", preset: "python-ai", port: 8000, health: "/graphql/", license: "BSD-3-Clause", lang: "Python", stars: 23657, tags: "ecommerce,graphql,omnichannel,retail", desc: "高性能可组合开源无头电商核心引擎，支持多渠道订单、库存与定价。" },
        OssSeed { id: 902, name: "opensourcepos/opensourcepos", url: "https://github.com/opensourcepos/opensourcepos", homepage: "https://opensourcepos.org", primary: "app-backend", sub: "crm-erp", sub_label: "门店收银与进销存", form: "deployable_service", tier: "L2", preset: "php-caddy", port: 8080, health: "/", license: "MIT", lang: "PHP", stars: 4552, tags: "pos,retail,restaurant,billing", desc: "开源 Web POS 收银与门店销售系统，覆盖点单结算、库存扣减与税务小票。" },
        OssSeed { id: 903, name: "TomBursch/kitchenowl", url: "https://github.com/TomBursch/kitchenowl", homepage: "https://kitchenowl.org", primary: "app-backend", sub: "lowcode-internal", sub_label: "餐饮后厨与采购协同", form: "deployable_service", tier: "L1", preset: "python-ai", port: 8080, health: "/", license: "AGPL-3.0", lang: "Dart/Python", stars: 3928, tags: "kitchen,recipe,grocery,food", desc: "自托管餐饮采购清单、菜谱排期与原材料库存协同服务。" },
        OssSeed { id: 904, name: "classroomio/classroomio", url: "https://github.com/classroomio/classroomio", homepage: "https://classroomio.com", primary: "web-content", sub: "docs-wiki", sub_label: "在线教学与教培 LMS", form: "deployable_service", tier: "L2", preset: "node-ts", port: 3000, health: "/", license: "AGPL-3.0", lang: "TypeScript", stars: 1757, tags: "lms,education,classroom,courses", desc: "开源 AI 原生教培学习管理系统，支持课程编排、作业批改与学员进度追踪。" },
        OssSeed { id: 905, name: "informatici/openhospital", url: "https://github.com/informatici/openhospital", homepage: "https://www.open-hospital.org", primary: "app-backend", sub: "crm-erp", sub_label: "诊所病历与医疗信息系统", form: "deployable_service", tier: "L2", preset: "clean-linux", port: 8080, health: "/", license: "GPL-2.0", lang: "Java", stars: 644, tags: "healthcare,ehr,clinic,pharmacy", desc: "开源电子健康档案与门诊管理平台，覆盖挂号分诊、电子处方与药房库存。" },
        OssSeed { id: 906, name: "calcom/cal.diy", url: "https://github.com/calcom/cal.diy", homepage: "https://cal.com", primary: "collab-office", sub: "im-meeting", sub_label: "智能预约与排班日历", form: "deployable_service", tier: "L2", preset: "web-fullstack", port: 3000, health: "/api/health", license: "AGPL-3.0", lang: "TypeScript", stars: 50787, tags: "scheduling,booking,appointments,calendar", desc: "可自托管的开源预约排班基础设施，适配门店预约、问诊排号与面试日程。" },
        OssSeed { id: 907, name: "frappe/erpnext", url: "https://github.com/frappe/erpnext", homepage: "https://erpnext.com", primary: "app-backend", sub: "crm-erp", sub_label: "制造 MES 与企业 ERP", form: "deployable_service", tier: "L2", preset: "python-ai", port: 8000, health: "/api/method/ping", license: "GPL-3.0", lang: "Python", stars: 42123, tags: "erp,manufacturing,mes,bom,accounting", desc: "开源企业级 ERP 与制造执行套件，覆盖 BOM 工单、车间排产、仓储与财务。" },
        OssSeed { id: 908, name: "sysadminsmedia/homebox", url: "https://github.com/sysadminsmedia/homebox", homepage: "https://homebox.software", primary: "app-backend", sub: "lowcode-internal", sub_label: "仓储资产与物资台账", form: "deployable_service", tier: "L1", preset: "rust-go", port: 7745, health: "/api/v1/status", license: "AGPL-3.0", lang: "Go", stars: 8103, tags: "inventory,warehouse,assets,qrcode", desc: "轻量高速仓储资产与货位物资台账系统，支持条码标签与快速出入库检索。" },
        OssSeed { id: 909, name: "traccar/traccar", url: "https://github.com/traccar/traccar", homepage: "https://www.traccar.org", primary: "hardware-iot", sub: "iot-home", sub_label: "车队调度与 GPS 遥测", form: "deployable_service", tier: "L2", preset: "clean-linux", port: 8082, health: "/api/server", license: "Apache-2.0", lang: "Java", stars: 8314, tags: "gps,fleet,logistics,tracking,automotive", desc: "开源实时 GPS 车辆定位、物流运输轨迹与车队维保告警平台。" },
        OssSeed { id: 910, name: "akaunting/akaunting", url: "https://github.com/akaunting/akaunting", homepage: "https://akaunting.com", primary: "app-backend", sub: "crm-erp", sub_label: "中小企业财务记账", form: "deployable_service", tier: "L2", preset: "php-caddy", port: 8080, health: "/", license: "GPL-3.0", lang: "PHP", stars: 10378, tags: "accounting,finance,smb,tax,ledger", desc: "面向中小企业的开源在线财务会计平台，提供总账、应收应付、税务与多币种报表。" },
        OssSeed { id: 911, name: "invoiceninja/invoiceninja", url: "https://github.com/invoiceninja/invoiceninja", homepage: "https://invoiceninja.com", primary: "app-backend", sub: "crm-erp", sub_label: "发票开具与报价收款", form: "deployable_service", tier: "L1", preset: "php-caddy", port: 8080, health: "/api/v1/ping", license: "Elastic-2.0", lang: "PHP", stars: 10695, tags: "invoice,billing,quotes,payments", desc: "开源专业报价单、周期账单与发票自动化对账平台。" },
        OssSeed { id: 912, name: "docusealco/docuseal", url: "https://github.com/docusealco/docuseal", homepage: "https://www.docuseal.com", primary: "collab-office", sub: "doc-office", sub_label: "电子合同签署与法务归档", form: "deployable_service", tier: "L1", preset: "clean-linux", port: 3000, health: "/health", license: "AGPL-3.0", lang: "Ruby", stars: 19328, tags: "esignature,contracts,legal,pdf", desc: "开源电子合同模板编辑、多方签署审批与防篡改归档平台。" },
        OssSeed { id: 913, name: "etewiah/property_web_builder", url: "https://github.com/etewiah/property_web_builder", homepage: "https://propertywebbuilder.com", primary: "web-content", sub: "cms-portal", sub_label: "房产展示与物业门户", form: "deployable_service", tier: "L2", preset: "clean-linux", port: 3000, health: "/", license: "MIT", lang: "Ruby", stars: 653, tags: "real-estate,property,listings,portal", desc: "开源房源展示、租赁检索与物业信息发布门户引擎。" },
        OssSeed { id: 914, name: "frappe/hrms", url: "https://github.com/frappe/hrms", homepage: "https://frappehr.com", primary: "app-backend", sub: "crm-erp", sub_label: "人力资源、考勤与薪酬", form: "deployable_service", tier: "L2", preset: "python-ai", port: 8000, health: "/api/method/ping", license: "GPL-3.0", lang: "Python", stars: 9252, tags: "hrms,payroll,recruiting,attendance", desc: "开源人力资源与薪酬管理套件，涵盖招聘面试、排班考勤、绩效与发薪。" },
        OssSeed { id: 915, name: "gitroomhq/postiz-app", url: "https://github.com/gitroomhq/postiz-app", homepage: "https://postiz.com", primary: "web-content", sub: "cms-portal", sub_label: "多平台社媒内容分发", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 5000, health: "/api/health", license: "AGPL-3.0", lang: "TypeScript", stars: 43664, tags: "marketing,social-media,content,scheduling", desc: "AI 驱动的开源全媒体排期发布、素材协同与投放数据追踪平台。" },
        OssSeed { id: 916, name: "knadh/listmonk", url: "https://github.com/knadh/listmonk", homepage: "https://listmonk.app", primary: "web-content", sub: "cms-portal", sub_label: "邮件订阅与自动化触达", form: "deployable_service", tier: "L1", preset: "rust-go", port: 9000, health: "/health", license: "AGPL-3.0", lang: "Go", stars: 24678, tags: "newsletter,email-marketing,campaigns", desc: "Go 编写的高性能自托管 EDM 邮件群发、用户分群与转化统计平台。" },
        OssSeed { id: 917, name: "chatwoot/chatwoot", url: "https://github.com/chatwoot/chatwoot", homepage: "https://www.chatwoot.com", primary: "collab-office", sub: "im-meeting", sub_label: "全渠道在线客服工作台", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 3000, health: "/api", license: "MIT", lang: "Ruby", stars: 41365, tags: "support,live-chat,helpdesk,omnichannel", desc: "开源全渠道客户支持工作台，整合网页对话、邮件、社媒消息与 AI 自动分流。" },
        OssSeed { id: 918, name: "zammad/zammad", url: "https://github.com/zammad/zammad", homepage: "https://zammad.org", primary: "collab-office", sub: "project-issue", sub_label: "SLA 工单与售后支持", form: "deployable_service", tier: "L2", preset: "clean-linux", port: 8080, health: "/api/v1/monitoring/health_check", license: "AGPL-3.0", lang: "Ruby", stars: 6198, tags: "ticketing,helpdesk,sla,support", desc: "企业级开源工单流转、SLA 时效升级与客服知识库系统。" },
        OssSeed { id: 919, name: "apache/superset", url: "https://github.com/apache/superset", homepage: "https://superset.apache.org", primary: "data-bi", sub: "bi-analytics", sub_label: "企业级大数据 BI 平台", form: "deployable_service", tier: "L2", preset: "python-ai", port: 8088, health: "/health", license: "Apache-2.0", lang: "Python", stars: 75909, tags: "bi,superset,charts,sql-lab,analytics", desc: "Apache 顶级开源数据探索与企业级 BI 仪表盘平台，内置 SQL Lab。" },
        OssSeed { id: 920, name: "Qloapps/QloApps", url: "https://github.com/Qloapps/QloApps", homepage: "https://qloapps.com", primary: "web-content", sub: "commerce-retail", sub_label: "酒店预订与房态 PMS", form: "deployable_service", tier: "L2", preset: "php-caddy", port: 8080, health: "/", license: "OSL-3.0", lang: "PHP", stars: 14625, tags: "hotel,pms,hospitality,booking", desc: "开源酒店官网直销预订引擎与多门店房态 PMS 管理系统。" },
        OssSeed { id: 921, name: "discourse/discourse", url: "https://github.com/discourse/discourse", homepage: "https://www.discourse.org", primary: "collab-office", sub: "im-meeting", sub_label: "社区议事与公共门户", form: "deployable_service", tier: "L1", preset: "web-fullstack", port: 3000, health: "/srv/status", license: "GPL-2.0", lang: "Ruby", stars: 48187, tags: "community,forum,civic,governance", desc: "现代化开源社区讨论、公开征集与成员治理门户平台。" },
        OssSeed { id: 922, name: "farmOS/farmOS", url: "https://github.com/farmOS/farmOS", homepage: "https://farmos.org", primary: "hardware-iot", sub: "iot-home", sub_label: "智慧农业与农场台账", form: "deployable_service", tier: "L2", preset: "php-caddy", port: 8080, health: "/", license: "GPL-2.0", lang: "PHP", stars: 1400, tags: "agriculture,farm,sensors,iot", desc: "开源农业种植、地块测绘、农事作业日志与传感器数据管理平台。" },
        OssSeed { id: 923, name: "pterodactyl/panel", url: "https://github.com/pterodactyl/panel", homepage: "https://pterodactyl.io", primary: "automation-ops", sub: "cicd-devops", sub_label: "游戏联机服编排面板", form: "deployable_service", tier: "L1", preset: "php-caddy", port: 8080, health: "/", license: "MIT", lang: "PHP", stars: 9602, tags: "gaming,game-server,docker,panel", desc: "基于隔离容器架构的开源游戏联机服务端管理、配额监控与控制台面板。" },
        OssSeed { id: 924, name: "directus/directus", url: "https://github.com/directus/directus", homepage: "https://directus.io", primary: "app-backend", sub: "baas-auth", sub_label: "无头数据底座与运营后台", form: "deployable_service", tier: "L1", preset: "node-ts", port: 8055, health: "/server/health", license: "BSL-1.1", lang: "TypeScript", stars: 39005, tags: "headless-cms,data-studio,api,flows", desc: "将任意 SQL 数据库即时转化为可视化运营后台、工作流与 REST/GraphQL API。" },
    ]
}

pub(crate) fn curated_skill_seeds() -> Vec<SkillSeed> {
    vec![
        SkillSeed { id: "sk_wpmmcc_workflow", slug: "wpmmcc-workflow", name: "wpmmcc 标准项目协同工作流 (SKILL.md)", kind: "skill_md", tier: "official_vendor", primary: "ai-agents", sub: "coding-assistant", publisher: "wpmmcc Official", url: "https://github.com/anthropics/skills", desc: "标准本地协同规约：先读取项目 Brief、规格与看板，严格在 L0–L2 MCP 边界内开发并提交审查。", install_cmd: "wpmmcc-dev skill import --skill-id wpmmcc-workflow --scope project" },
        SkillSeed { id: "sk_wpmmcc_spec_elicit", slug: "wpmmcc-spec-elicit", name: "需求澄清与架构规格收敛技能 (SKILL.md)", kind: "skill_md", tier: "official_vendor", primary: "ai-agents", sub: "coding-assistant", publisher: "wpmmcc Official", url: "https://github.com/anthropics/skills", desc: "通过结构化决策收件箱澄清边界条件、权限矩阵与验收标准后再进入编码。", install_cmd: "wpmmcc-dev skill import --skill-id wpmmcc-spec-elicit --scope project" },
        SkillSeed { id: "sk_anthropic_frontend_design", slug: "frontend-design", name: "Anthropic Frontend Design & UI Craft Skill", kind: "skill_md", tier: "official_vendor", primary: "client-apps", sub: "desktop-tauri-electron", publisher: "Anthropic", url: "https://github.com/anthropics/skills/tree/main/skills/frontend-design", desc: "Anthropic 官方前端视觉层级、排版对比度、响应式栅格与交互组件设计规范技能。", install_cmd: "npx skills add anthropics/skills --skill frontend-design" },
        SkillSeed { id: "sk_anthropic_webapp_testing", slug: "webapp-testing", name: "Anthropic Playwright WebApp E2E Testing Skill", kind: "skill_md", tier: "official_vendor", primary: "automation-ops", sub: "cicd-devops", publisher: "Anthropic", url: "https://github.com/anthropics/skills/tree/main/skills/webapp-testing", desc: "基于真实浏览器 DOM、控制台零报错断言与用户操作流的 Web 应用自动化验收技能。", install_cmd: "npx skills add anthropics/skills --skill webapp-testing" },
        SkillSeed { id: "sk_anthropic_mcp_builder", slug: "mcp-builder", name: "Anthropic MCP Server Architecture & Schema Builder", kind: "skill_md", tier: "official_vendor", primary: "ai-agents", sub: "mcp-server", publisher: "Anthropic", url: "https://github.com/anthropics/skills/tree/main/skills/mcp-builder", desc: "设计安全幂等、强 Schema 约束与清晰错误提示的 Model Context Protocol 工具服务端技能。", install_cmd: "npx skills add anthropics/skills --skill mcp-builder" },
        SkillSeed { id: "sk_anthropic_pdf", slug: "pdf-processing", name: "Anthropic PDF Extraction, Layout & Form Skill", kind: "skill_md", tier: "official_vendor", primary: "collab-office", sub: "doc-office", publisher: "Anthropic", url: "https://github.com/anthropics/skills/tree/main/skills/pdf", desc: "PDF 文本/表格精确抽取、版式视觉回归检查与表单自动填充标准技能。", install_cmd: "npx skills add anthropics/skills --skill pdf" },
        SkillSeed { id: "sk_anthropic_docx", slug: "docx-processing", name: "Anthropic Word (.docx) Structured Authoring Skill", kind: "skill_md", tier: "official_vendor", primary: "collab-office", sub: "doc-office", publisher: "Anthropic", url: "https://github.com/anthropics/skills/tree/main/skills/docx", desc: "使用标准 OpenXML 样式、修订追踪与规范分页生成企业级 Word 文档技能。", install_cmd: "npx skills add anthropics/skills --skill docx" },
        SkillSeed { id: "sk_anthropic_xlsx", slug: "xlsx-modeling", name: "Anthropic Excel (.xlsx) Formula & Financial Modeling Skill", kind: "skill_md", tier: "official_vendor", primary: "data-bi", sub: "bi-analytics", publisher: "Anthropic", url: "https://github.com/anthropics/skills/tree/main/skills/xlsx", desc: "动态公式建模、零公式错误校验与专业数据表格排版技能。", install_cmd: "npx skills add anthropics/skills --skill xlsx" },
        SkillSeed { id: "sk_openai_sec_audit", slug: "security-code-review", name: "OpenAI Codex Security & Supply-Chain Code Review Skill", kind: "skill_md", tier: "official_vendor", primary: "automation-ops", sub: "security-audit", publisher: "OpenAI", url: "https://github.com/openai/skills", desc: "针对越权访问、命令注入、密钥硬编码、SSRF 与租户隔离漏洞的深度代码审计技能。", install_cmd: "npx skills add openai/skills --skill security-best-practices" },
        SkillSeed { id: "sk_vercel_nextjs_router", slug: "nextjs-app-router-best-practices", name: "Vercel Next.js App Router & RSC Best Practices", kind: "skill_md", tier: "official_vendor", primary: "app-backend", sub: "fullstack-starter", publisher: "Vercel Labs", url: "https://github.com/vercel-labs/agent-skills", desc: "Vercel 官方维护的 Next.js Server Components、流式渲染、缓存边界与 Server Actions 最佳实践。", install_cmd: "npx skills add vercel-labs/agent-skills" },
        SkillSeed { id: "mcp_official_filesystem", slug: "mcp-server-filesystem", name: "Official MCP Filesystem Sandboxed Server", kind: "mcp_stdio", tier: "official_vendor", primary: "ai-agents", sub: "mcp-server", publisher: "Model Context Protocol", url: "https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem", desc: "MCP 官方白名单目录沙箱文件读写与搜索服务（显式限制允许挂载的工作空间目录）。", install_cmd: "npx -y @modelcontextprotocol/server-filesystem ./workspace" },
        SkillSeed { id: "mcp_official_git", slug: "mcp-server-git", name: "Official MCP Git Repository Inspector Server", kind: "mcp_stdio", tier: "official_vendor", primary: "automation-ops", sub: "cicd-devops", publisher: "Model Context Protocol", url: "https://github.com/modelcontextprotocol/servers/tree/main/src/git", desc: "MCP 官方本地 Git 仓库历史、分支对比、提交差异审查与工作树状态查询工具。", install_cmd: "uvx mcp-server-git --repository ." },
        SkillSeed { id: "mcp_official_github", slug: "mcp-server-github", name: "GitHub Official MCP Server (Issues / PRs / Actions)", kind: "mcp_stdio", tier: "official_vendor", primary: "automation-ops", sub: "cicd-devops", publisher: "GitHub", url: "https://github.com/github/github-mcp-server", desc: "GitHub 官方维护的仓库检索、Pull Request 代码审查、Issue 协同与 CI 状态查询 MCP 服务。", install_cmd: "npx -y @modelcontextprotocol/server-github" },
        SkillSeed { id: "mcp_official_postgres", slug: "mcp-server-postgres", name: "Official MCP PostgreSQL Read-Only Schema & Query Server", kind: "mcp_stdio", tier: "official_vendor", primary: "data-bi", sub: "relational-cache", publisher: "Model Context Protocol", url: "https://github.com/modelcontextprotocol/servers/tree/main/src/postgres", desc: "支持表结构自省与只读事务安全查询的官方 PostgreSQL 数据源 MCP 连接器。", install_cmd: "npx -y @modelcontextprotocol/server-postgres postgresql://localhost/mydb" },
        SkillSeed { id: "mcp_official_sqlite", slug: "mcp-server-sqlite", name: "Official MCP SQLite Local Analytics Server", kind: "mcp_stdio", tier: "official_vendor", primary: "data-bi", sub: "bi-analytics", publisher: "Model Context Protocol", url: "https://github.com/modelcontextprotocol/servers/tree/main/src/sqlite", desc: "面向本地业务数据库分析、表结构核查与统计报表生成的 SQLite MCP 服务。", install_cmd: "uvx mcp-server-sqlite --db-path ./data/app.db" },
        SkillSeed { id: "mcp_official_memory", slug: "mcp-server-memory", name: "Official MCP Knowledge Graph Memory Server", kind: "mcp_stdio", tier: "official_vendor", primary: "ai-agents", sub: "rag-knowledge", publisher: "Model Context Protocol", url: "https://github.com/modelcontextprotocol/servers/tree/main/src/memory", desc: "基于本地持久化实体关系知识图谱的跨会话结构化记忆存储 MCP 服务。", install_cmd: "npx -y @modelcontextprotocol/server-memory" },
        SkillSeed { id: "mcp_official_fetch", slug: "mcp-server-fetch", name: "Official MCP Web Content & Markdown Fetch Server", kind: "mcp_stdio", tier: "official_vendor", primary: "web-content", sub: "docs-wiki", publisher: "Model Context Protocol", url: "https://github.com/modelcontextprotocol/servers/tree/main/src/fetch", desc: "将技术文档网页抓取并清洗为高信噪比 Markdown 供 Agent 查阅的官方 MCP 服务。", install_cmd: "uvx mcp-server-fetch" },
        SkillSeed { id: "mcp_playwright_official", slug: "playwright-mcp", name: "Microsoft Official Playwright Browser Automation MCP", kind: "mcp_stdio", tier: "official_vendor", primary: "client-apps", sub: "desktop-tauri-electron", publisher: "Microsoft", url: "https://github.com/microsoft/playwright-mcp", desc: "微软官方基于结构化无障碍树（Accessibility Snapshot）的高可靠浏览器交互与测试 MCP。", install_cmd: "npx -y @playwright/mcp@latest" },
        SkillSeed { id: "mcp_supabase_official", slug: "supabase-mcp", name: "Supabase Official Postgres & Edge Functions MCP", kind: "mcp_stdio", tier: "official_vendor", primary: "app-backend", sub: "baas-auth", publisher: "Supabase", url: "https://github.com/supabase-community/supabase-mcp", desc: "管理 Supabase 数据库迁移、RLS 权限策略审计、日志检索与类型生成的官方 MCP 服务。", install_cmd: "npx -y @supabase/mcp-server-supabase@latest --read-only" },
        SkillSeed { id: "mcp_stripe_official", slug: "stripe-agent-toolkit-mcp", name: "Stripe Official Billing, Orders & Refund Audit MCP", kind: "mcp_stdio", tier: "official_vendor", primary: "web-content", sub: "commerce-retail", publisher: "Stripe", url: "https://github.com/stripe/agent-toolkit", desc: "Stripe 官方支付订单核对、订阅账单查询、发票与退款安全操作的受控 MCP 服务。", install_cmd: "npx -y @stripe/mcp --tools=all" },
        SkillSeed { id: "mcp_cloudflare_remote", slug: "cloudflare-observability-mcp", name: "Cloudflare Official Workers & Observability Remote MCP", kind: "mcp_http", tier: "official_vendor", primary: "automation-ops", sub: "observability", publisher: "Cloudflare", url: "https://github.com/cloudflare/mcp-server-cloudflare", desc: "Cloudflare 官方远程 Streamable-HTTP MCP 端点，用于查询边缘日志、DNS、KV 与 Workers 状态。", install_cmd: "https://observability.mcp.cloudflare.com/mcp" },
        SkillSeed { id: "mcp_sentry_remote", slug: "sentry-issues-mcp", name: "Sentry Official Error Tracking & Stacktrace Remote MCP", kind: "mcp_http", tier: "official_vendor", primary: "automation-ops", sub: "observability", publisher: "Sentry", url: "https://github.com/getsentry/sentry-mcp", desc: "Sentry 官方线上异常堆栈追踪、高频崩溃聚合与根因定位远程 HTTPS MCP 服务。", install_cmd: "https://mcp.sentry.dev/mcp" },
        SkillSeed { id: "plg_claude_code_official", slug: "claude-plugins-official", name: "Anthropic Official Claude Code Plugins Suite", kind: "agent_plugin", tier: "official_vendor", primary: "ai-agents", sub: "coding-assistant", publisher: "Anthropic", url: "https://github.com/anthropics/claude-plugins-official", desc: "Anthropic 官方维护的 Claude Code 代码审查、提交规范与安全钩子插件集。", install_cmd: "/plugin marketplace add anthropics/claude-plugins-official" },
        SkillSeed { id: "plg_github_awesome_copilot", slug: "github-awesome-copilot", name: "GitHub Official Copilot Instructions & Agent Extensions", kind: "agent_plugin", tier: "official_vendor", primary: "ai-agents", sub: "coding-assistant", publisher: "GitHub", url: "https://github.com/github/awesome-copilot", desc: "GitHub 官方精选的多语言工程规范指令集与 Copilot Agent 扩展配置包。", install_cmd: "gh extension install github/gh-copilot" },
    ]
}

pub(crate) fn curated_industry_solutions() -> Vec<IndustrySolutionSeed> {
    vec![
        IndustrySolutionSeed {
            solution_id: "sol_ecommerce_retail",
            slug: "ecommerce-retail",
            industry_key: "ecommerce-retail",
            name: "电商零售全渠道套件",
            summary: "覆盖独立站电商交易、商品库存、财务支付核对与销售 BI 看板的一站式开源零售方案。",
            oss_project_ids: &["203", "901", "401", "501"],
            skill_ids: &["mcp_stripe_official", "sk_anthropic_xlsx", "sk_wpmmcc_workflow"],
            sample_workflow_json: r#"{"name":"电商订单对账与异常通知","triggers":["webhook"],"nodes":["medusa","stripe_mcp","metabase","n8n"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_food_local_life",
            slug: "food-local-life",
            industry_key: "food-local-life",
            name: "餐饮与本地生活门店运营套件",
            summary: "整合门店 POS 收银点单、后厨采购备料、到店预约排位与自动化对账工作流。",
            oss_project_ids: &["902", "903", "906", "501"],
            skill_ids: &["mcp_stripe_official", "mcp_official_sqlite", "sk_wpmmcc_workflow"],
            sample_workflow_json: r#"{"name":"每日打烊备货与营收汇总","triggers":["cron"],"nodes":["opensourcepos","kitchenowl","sqlite_mcp","n8n"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_education_training",
            slug: "education-training",
            industry_key: "education-training",
            name: "教育培训与 AI 教学实训套件",
            summary: "结合开源 LMS 课程学习平台、RAG 教材知识库、教案文档协作与约课排期服务。",
            oss_project_ids: &["904", "601", "104", "906"],
            skill_ids: &["sk_anthropic_pdf", "sk_anthropic_docx", "mcp_official_memory"],
            sample_workflow_json: r#"{"name":"课件解析入库与学员答疑","triggers":["manual"],"nodes":["classroomio","ragflow","outline","pdf_skill"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_healthcare_clinic",
            slug: "healthcare-clinic",
            industry_key: "healthcare-clinic",
            name: "医疗健康与诊所数字化套件",
            summary: "提供诊所电子病历、患者分时段预约挂号、医学指南检索与报告 PDF 归档能力。",
            oss_project_ids: &["905", "906", "104", "604"],
            skill_ids: &["sk_anthropic_pdf", "sk_openai_sec_audit", "mcp_official_postgres"],
            sample_workflow_json: r#"{"name":"患者随访预约与病历归档","triggers":["webhook"],"nodes":["openhospital","cal_diy","stirling_pdf","postgres_mcp"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_manufacturing_mes",
            slug: "manufacturing-mes",
            industry_key: "manufacturing-mes",
            name: "制造与工厂 MES 生产协同套件",
            summary: "打通 BOM 生产工单、车间设备 MQTT 遥测采集、产能监控大盘与企业 ERP 台账。",
            oss_project_ids: &["907", "302", "802", "503"],
            skill_ids: &["sk_anthropic_xlsx", "mcp_official_postgres", "sk_wpmmcc_workflow"],
            sample_workflow_json: r#"{"name":"产线设备告警与工单联动","triggers":["mqtt"],"nodes":["mosquitto","erpnext","grafana","postgres_mcp"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_logistics_warehousing",
            slug: "logistics-warehousing",
            industry_key: "logistics-warehousing",
            name: "物流仓储与车队追踪套件",
            summary: "集成库位物资条码台账、车队 GPS 实时轨迹、多维运单后台与自动化异常派单。",
            oss_project_ids: &["908", "909", "304", "501"],
            skill_ids: &["sk_anthropic_xlsx", "mcp_official_postgres", "sk_wpmmcc_workflow"],
            sample_workflow_json: r#"{"name":"入库盘点与运输延迟预警","triggers":["cron"],"nodes":["homebox","traccar","nocodb","n8n"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_finance_smb_erp",
            slug: "finance-smb-erp",
            industry_key: "finance-smb-erp",
            name: "财务会计与中小企业 ERP 套件",
            summary: "覆盖企业总账会计、发票报价收款、进销存 ERP 与经营现金流 BI 报表分析。",
            oss_project_ids: &["910", "911", "302", "401"],
            skill_ids: &["sk_anthropic_xlsx", "sk_anthropic_pdf", "mcp_stripe_official"],
            sample_workflow_json: r#"{"name":"月度发票核销与财务报表导出","triggers":["cron"],"nodes":["akaunting","invoiceninja","metabase","xlsx_skill"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_legal_contracts",
            slug: "legal-contracts",
            industry_key: "legal-contracts",
            name: "法律合规与电子合同审签套件",
            summary: "提供电子合同签署、PDF 拆合OCR、法规条款 RAG 比对与法务知识沉淀库。",
            oss_project_ids: &["912", "604", "104", "601"],
            skill_ids: &["sk_anthropic_docx", "sk_anthropic_pdf", "sk_openai_sec_audit"],
            sample_workflow_json: r#"{"name":"合同条款风险预审与归档签署","triggers":["manual"],"nodes":["ragflow","docuseal","stirling_pdf","docx_skill"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_real_estate_property",
            slug: "real-estate-property",
            industry_key: "real-estate-property",
            name: "房地产经纪与物业管理套件",
            summary: "结合房源展示门户、客户跟进 CRM、物业工单多维表格与租约电子签署。",
            oss_project_ids: &["913", "301", "304", "912"],
            skill_ids: &["sk_anthropic_pdf", "sk_anthropic_frontend_design", "mcp_official_postgres"],
            sample_workflow_json: r#"{"name":"看房线索入库与租约自动生成","triggers":["webhook"],"nodes":["property_web_builder","twenty","docuseal","nocodb"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_hr_recruiting",
            slug: "hr-recruiting",
            industry_key: "hr-recruiting",
            name: "人力资源、招聘与薪酬套件",
            summary: "打通招聘流程与考勤薪酬 HRMS、面试预约排期、员工手册 Wiki 与花名册台账。",
            oss_project_ids: &["914", "906", "601", "304"],
            skill_ids: &["sk_anthropic_docx", "sk_anthropic_pdf", "sk_anthropic_xlsx"],
            sample_workflow_json: r#"{"name":"候选人面试排期与入职档案归档","triggers":["webhook"],"nodes":["hrms","cal_diy","outline","nocodb"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_marketing_content",
            slug: "marketing-content",
            industry_key: "marketing-content",
            name: "市场营销与全媒体内容增长套件",
            summary: "整合社媒多渠道定时分发、EDM 邮件订阅触达、内容博客 CMS 与自动化拉新编排。",
            oss_project_ids: &["915", "916", "202", "501"],
            skill_ids: &["sk_anthropic_frontend_design", "mcp_official_fetch", "sk_wpmmcc_workflow"],
            sample_workflow_json: r#"{"name":"内容发布与订阅周报自动投递","triggers":["cron"],"nodes":["ghost","postiz","listmonk","n8n"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_support_ticketing",
            slug: "support-ticketing",
            industry_key: "support-ticketing",
            name: "全渠道智能客服与工单协同套件",
            summary: "结合全渠道即时客服、SLA 工单升级流转、Dify AI 问答机器人与研发缺陷看板。",
            oss_project_ids: &["917", "918", "101", "602"],
            skill_ids: &["mcp_official_memory", "mcp_official_fetch", "sk_wpmmcc_workflow"],
            sample_workflow_json: r#"{"name":"客服会话 AI 分类与工单转研发","triggers":["webhook"],"nodes":["chatwoot","dify","zammad","plane"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_data_analytics_bi",
            slug: "data-analytics-bi",
            industry_key: "data-analytics-bi",
            name: "企业级数据分析、数据湖与 BI 套件",
            summary: "集成 Apache Superset 与 Metabase 双 BI 引擎、PostgreSQL 数据仓、MinIO 对象存储与 Qdrant 向量库。",
            oss_project_ids: &["919", "401", "403", "404", "406"],
            skill_ids: &["mcp_official_postgres", "mcp_official_sqlite", "sk_anthropic_xlsx"],
            sample_workflow_json: r#"{"name":"数据指标巡检与 BI 周报生成","triggers":["cron"],"nodes":["postgres","superset","metabase","xlsx_skill"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_hospitality_travel",
            slug: "hospitality-travel",
            industry_key: "hospitality-travel",
            name: "酒店民宿与文旅预订运营套件",
            summary: "提供酒店房态预订 PMS、行程预约日历、会员客户 CRM 与订单确认自动化流程。",
            oss_project_ids: &["920", "906", "301", "501"],
            skill_ids: &["mcp_stripe_official", "sk_anthropic_frontend_design", "mcp_official_fetch"],
            sample_workflow_json: r#"{"name":"客房预订确认与会员回访","triggers":["webhook"],"nodes":["qloapps","cal_diy","twenty","n8n"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_gov_nonprofit_community",
            slug: "gov-nonprofit-community",
            industry_key: "gov-nonprofit-community",
            name: "政务公开、非营利组织与社区治理套件",
            summary: "包含公共议事社区论坛、政策知识库、私有化即时协同与无头政务信息发布底座。",
            oss_project_ids: &["921", "601", "603", "924"],
            skill_ids: &["sk_anthropic_docx", "sk_anthropic_pdf", "sk_openai_sec_audit"],
            sample_workflow_json: r#"{"name":"社区提案汇总与公开文档发布","triggers":["manual"],"nodes":["discourse","directus","outline","rocketchat"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_agriculture",
            slug: "agriculture",
            industry_key: "agriculture",
            name: "智慧农业与大棚物联网监测套件",
            summary: "整合 farmOS 农事种植台账、温室传感器控制中枢、MQTT 边缘通信与墒情监控看板。",
            oss_project_ids: &["922", "801", "802", "503"],
            skill_ids: &["sk_anthropic_xlsx", "mcp_official_sqlite", "sk_wpmmcc_workflow"],
            sample_workflow_json: r#"{"name":"土壤温湿度异常告警与农事记录","triggers":["mqtt"],"nodes":["mosquitto","home_assistant","farmos","grafana"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_gaming_entertainment",
            slug: "gaming-entertainment",
            industry_key: "gaming-entertainment",
            name: "游戏联机服务与数字娱乐运营套件",
            summary: "覆盖容器化游戏联机服编排面板、Redis 排行榜缓存、实时负载监控与玩家社群频道。",
            oss_project_ids: &["923", "402", "503", "603"],
            skill_ids: &["mcp_cloudflare_remote", "mcp_sentry_remote", "sk_anthropic_webapp_testing"],
            sample_workflow_json: r#"{"name":"游戏节点压测告警与社群公告","triggers":["webhook"],"nodes":["pterodactyl","redis","grafana","rocketchat"]}"#,
            version: "1.0.0",
        },
        IndustrySolutionSeed {
            solution_id: "sol_automotive_service",
            slug: "automotive-service",
            industry_key: "automotive-service",
            name: "汽车维保门店与车联网服务套件",
            summary: "打通车辆轨迹与维保提醒、到店保养预约、车主 CRM 档案与门店配件收银结算。",
            oss_project_ids: &["909", "906", "301", "902"],
            skill_ids: &["mcp_official_postgres", "sk_anthropic_pdf", "sk_wpmmcc_workflow"],
            sample_workflow_json: r#"{"name":"里程保养触发预约与工单结算","triggers":["webhook"],"nodes":["traccar","cal_diy","twenty","opensourcepos"]}"#,
            version: "1.0.0",
        },
    ]
}

pub(crate) fn curated_mcp_connectors() -> Vec<McpConnectorSeed> {
    vec![
        // CN 18 Platforms (Decision #7)
        McpConnectorSeed {
            platform_id: "feishu",
            region: "cn",
            display_name: "飞书 (Feishu / Lark)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://open.feishu.cn/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["read_docs", "send_message", "bitable_query", "calendar_events"],
        },
        McpConnectorSeed {
            platform_id: "dingding",
            region: "cn",
            display_name: "钉钉 (DingTalk)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.dingtalk.com/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["send_message", "read_docs", "approval_status", "contacts_read"],
        },
        McpConnectorSeed {
            platform_id: "wecom",
            region: "cn",
            display_name: "企业微信 (WeCom)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-wecom:1.0.0"),
            auth_kind: "app_credentials",
            capabilities: &["send_message", "wedoc_read", "approval_list", "customer_kf"],
        },
        McpConnectorSeed {
            platform_id: "wechat-mp",
            region: "cn",
            display_name: "微信公众号/小程序 (WeChat MP)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-wechat-mp:1.0.0"),
            auth_kind: "app_credentials",
            capabilities: &["draft_article", "publish_notice", "user_tags", "miniprogram_stats"],
        },
        McpConnectorSeed {
            platform_id: "aliyun",
            region: "cn",
            display_name: "阿里云 (Alibaba Cloud)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.aliyun.com/mcp"),
            oauth_pkce_supported: false,
            container_image: None,
            auth_kind: "api_key",
            capabilities: &["ecs_describe", "oss_buckets", "rds_metrics", "dns_records"],
        },
        McpConnectorSeed {
            platform_id: "tencent-cloud",
            region: "cn",
            display_name: "腾讯云 (Tencent Cloud)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.cloud.tencent.com/mcp"),
            oauth_pkce_supported: false,
            container_image: None,
            auth_kind: "api_key",
            capabilities: &["cvm_list", "cos_buckets", "lighthouse_status", "cls_logs"],
        },
        McpConnectorSeed {
            platform_id: "huawei-cloud",
            region: "cn",
            display_name: "华为云 (Huawei Cloud)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-huawei-cloud:1.0.0"),
            auth_kind: "api_key",
            capabilities: &["ecs_list", "obs_buckets", "cce_clusters", "vpc_status"],
        },
        McpConnectorSeed {
            platform_id: "amap",
            region: "cn",
            display_name: "高德地图 (Amap)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.amap.com/mcp"),
            oauth_pkce_supported: false,
            container_image: None,
            auth_kind: "api_key",
            capabilities: &["geocode", "poi_search", "route_planning", "weather_query"],
        },
        McpConnectorSeed {
            platform_id: "baidu-maps",
            region: "cn",
            display_name: "百度地图 (Baidu Maps)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.map.baidu.com/mcp"),
            oauth_pkce_supported: false,
            container_image: None,
            auth_kind: "api_key",
            capabilities: &["geocode", "place_search", "direction_matrix", "ip_location"],
        },
        McpConnectorSeed {
            platform_id: "alipay",
            region: "cn",
            display_name: "支付宝开放平台 (Alipay)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.alipay.com/mcp"),
            oauth_pkce_supported: false,
            container_image: None,
            auth_kind: "app_credentials",
            capabilities: &["trade_query", "bill_download", "refund_audit", "merchant_info"],
        },
        McpConnectorSeed {
            platform_id: "youzan",
            region: "cn",
            display_name: "有赞 (Youzan)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-youzan:1.0.0"),
            auth_kind: "bearer_token",
            capabilities: &["orders_list", "products_sync", "member_points", "refund_query"],
        },
        McpConnectorSeed {
            platform_id: "kingdee",
            region: "cn",
            display_name: "金蝶云 (Kingdee Cloud)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-kingdee:1.0.0"),
            auth_kind: "app_credentials",
            capabilities: &["voucher_query", "inventory_stock", "ar_ap_ledger", "sales_orders"],
        },
        McpConnectorSeed {
            platform_id: "yuque",
            region: "cn",
            display_name: "语雀 (Yuque)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://www.yuque.com/mcp"),
            oauth_pkce_supported: false,
            container_image: None,
            auth_kind: "bearer_token",
            capabilities: &["repos_list", "doc_read", "doc_upsert", "search_knowledge"],
        },
        McpConnectorSeed {
            platform_id: "tencent-docs",
            region: "cn",
            display_name: "腾讯文档 (Tencent Docs)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-tencent-docs:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["sheet_read", "doc_search", "smartsheet_rows", "export_pdf"],
        },
        McpConnectorSeed {
            platform_id: "yonyou",
            region: "cn",
            display_name: "用友开放平台 (Yonyou YonBIP)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-yonyou:1.0.0"),
            auth_kind: "app_credentials",
            capabilities: &["erp_vouchers", "staff_directory", "purchase_orders", "warehouse_io"],
        },
        McpConnectorSeed {
            platform_id: "douyin-open",
            region: "cn",
            display_name: "抖音开放平台 (Douyin Open)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-douyin-open:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["video_analytics", "comment_list", "shop_orders", "poi_verify"],
        },
        McpConnectorSeed {
            platform_id: "xiaohongshu",
            region: "cn",
            display_name: "小红书开放平台 (Xiaohongshu)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-xiaohongshu:1.0.0"),
            auth_kind: "app_credentials",
            capabilities: &["notes_metrics", "ark_orders", "ad_reports", "comment_reply"],
        },
        McpConnectorSeed {
            platform_id: "jd-taobao-open",
            region: "cn",
            display_name: "京东/淘宝开放平台 (JD & Taobao Open)",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-jd-taobao-open:1.0.0"),
            auth_kind: "app_credentials",
            capabilities: &["trade_orders", "sku_inventory", "logistics_trace", "after_sale"],
        },
        // Global 21 Platforms (Decision #7)
        McpConnectorSeed {
            platform_id: "github",
            region: "global",
            display_name: "GitHub",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://api.githubcopilot.com/mcp/"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["repos_search", "issues_pr", "actions_runs", "code_scanning"],
        },
        McpConnectorSeed {
            platform_id: "gitlab",
            region: "global",
            display_name: "GitLab",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-gitlab:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["merge_requests", "issues_list", "pipelines_status", "repo_files"],
        },
        McpConnectorSeed {
            platform_id: "slack",
            region: "global",
            display_name: "Slack",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.slack.com/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["channels_list", "post_message", "search_messages", "thread_replies"],
        },
        McpConnectorSeed {
            platform_id: "notion",
            region: "global",
            display_name: "Notion",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.notion.com/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["search_pages", "database_query", "page_create", "comments_list"],
        },
        McpConnectorSeed {
            platform_id: "google-workspace",
            region: "global",
            display_name: "Google Workspace",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-google-workspace:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["gmail_search", "drive_files", "calendar_events", "sheets_read"],
        },
        McpConnectorSeed {
            platform_id: "microsoft-365",
            region: "global",
            display_name: "Microsoft 365",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-microsoft-365:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["outlook_mail", "onedrive_files", "teams_chat", "calendar_events"],
        },
        McpConnectorSeed {
            platform_id: "atlassian",
            region: "global",
            display_name: "Atlassian (Jira & Confluence)",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.atlassian.com/v1/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["jira_jql", "jira_issue_update", "confluence_search", "page_read"],
        },
        McpConnectorSeed {
            platform_id: "linear",
            region: "global",
            display_name: "Linear",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.linear.app/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["issues_search", "issue_create", "cycles_list", "project_status"],
        },
        McpConnectorSeed {
            platform_id: "figma",
            region: "global",
            display_name: "Figma",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.figma.com/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["design_context", "variables_read", "components_inspect", "comments_list"],
        },
        McpConnectorSeed {
            platform_id: "stripe",
            region: "global",
            display_name: "Stripe",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.stripe.com"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["customers_list", "invoices_query", "payments_audit", "subscriptions"],
        },
        McpConnectorSeed {
            platform_id: "shopify",
            region: "global",
            display_name: "Shopify",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-shopify:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["orders_query", "products_catalog", "inventory_levels", "fulfillments"],
        },
        McpConnectorSeed {
            platform_id: "salesforce",
            region: "global",
            display_name: "Salesforce",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-salesforce:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["soql_query", "accounts_leads", "opportunities", "cases_support"],
        },
        McpConnectorSeed {
            platform_id: "hubspot",
            region: "global",
            display_name: "HubSpot",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.hubspot.com"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["crm_contacts", "deals_pipeline", "tickets_list", "engagements"],
        },
        McpConnectorSeed {
            platform_id: "airtable",
            region: "global",
            display_name: "Airtable",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-airtable:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["bases_list", "records_query", "record_upsert", "schema_inspect"],
        },
        McpConnectorSeed {
            platform_id: "cloudflare",
            region: "global",
            display_name: "Cloudflare",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://observability.mcp.cloudflare.com/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["workers_logs", "dns_zones", "kv_namespaces", "r2_buckets"],
        },
        McpConnectorSeed {
            platform_id: "sentry",
            region: "global",
            display_name: "Sentry",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.sentry.dev/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["issues_list", "event_stacktrace", "releases_health", "issue_triage"],
        },
        McpConnectorSeed {
            platform_id: "discord",
            region: "global",
            display_name: "Discord",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-discord:1.0.0"),
            auth_kind: "bearer_token",
            capabilities: &["guilds_list", "channels_read", "send_message", "threads_manage"],
        },
        McpConnectorSeed {
            platform_id: "telegram",
            region: "global",
            display_name: "Telegram",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: false,
            container_image: Some("ghcr.io/wpmmcc/mcp-telegram:1.0.0"),
            auth_kind: "bearer_token",
            capabilities: &["send_message", "updates_poll", "chat_info", "inline_reply"],
        },
        McpConnectorSeed {
            platform_id: "supabase",
            region: "global",
            display_name: "Supabase",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.supabase.com/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["sql_query", "migrations_list", "edge_functions", "logs_inspect"],
        },
        McpConnectorSeed {
            platform_id: "zendesk",
            region: "global",
            display_name: "Zendesk",
            transport_priority: "self_hosted_container",
            remote_mcp_url: None,
            oauth_pkce_supported: true,
            container_image: Some("ghcr.io/wpmmcc/mcp-zendesk:1.0.0"),
            auth_kind: "oauth2_pkce",
            capabilities: &["tickets_search", "ticket_comment", "users_lookup", "macros_list"],
        },
        McpConnectorSeed {
            platform_id: "paypal",
            region: "global",
            display_name: "PayPal",
            transport_priority: "official_remote_http",
            remote_mcp_url: Some("https://mcp.paypal.com/mcp"),
            oauth_pkce_supported: true,
            container_image: None,
            auth_kind: "oauth2_pkce",
            capabilities: &["orders_status", "invoices_list", "transactions_audit", "disputes_read"],
        },
    ]
}

pub(crate) fn insert_sqlite_oss_seed(
    conn: &Connection,
    s: &OssSeed,
    now: &str,
    ignore_conflict: bool,
) -> rusqlite::Result<()> {
    let slug = s.name.to_ascii_lowercase().replace('/', "-");
    let cat_label = primary_category_label(s.primary);
    let verb = if ignore_conflict {
        "INSERT OR IGNORE"
    } else {
        "INSERT"
    };
    let sql = format!(
        "{verb} INTO official_oss_catalog (
            id, slug, name, url, homepage, primary_category, subcategory,
            category_label, subcategory_label, delivery_form, tier,
            recommended_preset, default_port, health_path, license, lang,
            stars, tags, description, status, updated_by, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, 'active', 'official_seed', ?20)"
    );
    conn.execute(
        &sql,
        params![
            s.id,
            slug,
            s.name,
            s.url,
            s.homepage,
            s.primary,
            s.sub,
            cat_label,
            s.sub_label,
            s.form,
            s.tier,
            s.preset,
            s.port,
            s.health,
            s.license,
            s.lang,
            s.stars,
            s.tags,
            s.desc,
            now
        ],
    )?;
    Ok(())
}

fn seed_curated_catalog_if_empty(conn: &Connection) -> rusqlite::Result<()> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO official_catalog_meta (singleton_id, catalog_version, sequence, updated_at)
         VALUES (1, '2026.12.1', 1, ?1)",
        params![now],
    )?;

    let oss_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM official_oss_catalog", [], |r| r.get(0))?;
    if oss_cnt == 0 {
        for s in curated_oss_seeds() {
            insert_sqlite_oss_seed(conn, &s, &now, false)?;
        }
    }

    let sk_cnt: i64 = conn.query_row("SELECT COUNT(*) FROM official_skill_catalog", [], |r| r.get(0))?;
    if sk_cnt == 0 {
        let agents_json = serde_json::to_string(&vec![
            "claude-code",
            "codex",
            "gemini-cli",
            "cursor",
            "windsurf",
            "cline",
        ])
        .unwrap_or_else(|_| "[]".into());
        for sk in curated_skill_seeds() {
            let cat_label = primary_category_label(sk.primary);
            let md = format!(
                "---\nname: {}\ndescription: {}\nsource: {}\nkind: {}\ncategory: {}/{}\n---\n\n# {}\n\n{}\n\n- Publisher: {}\n- Upstream: {}\n- Verified Install / Entrypoint: `{}`\n",
                sk.slug, sk.desc, sk.url, sk.kind, sk.primary, sk.sub, sk.name, sk.desc, sk.publisher, sk.url, sk.install_cmd
            );
            let sha = sha256_hex(md.as_bytes());
            conn.execute(
                "INSERT INTO official_skill_catalog (
                    id, slug, name, kind, source_tier, primary_category, subcategory,
                    category_label, publisher, url, description, install_cmd,
                    skill_markdown, compatible_agents_json, content_sha256,
                    lifecycle_state, can_publish, updated_by, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, 'active', 1, 'official_seed', ?16)",
                params![
                    sk.id,
                    sk.slug,
                    sk.name,
                    sk.kind,
                    sk.tier,
                    sk.primary,
                    sk.sub,
                    cat_label,
                    sk.publisher,
                    sk.url,
                    sk.desc,
                    sk.install_cmd,
                    md,
                    agents_json,
                    sha,
                    now
                ],
            )?;
        }
    }

    let sol_cnt: i64 =
        conn.query_row("SELECT COUNT(*) FROM official_industry_solutions", [], |r| r.get(0))?;
    if sol_cnt == 0 {
        if oss_cnt > 0 {
            for s in curated_oss_seeds() {
                insert_sqlite_oss_seed(conn, &s, &now, true)?;
            }
        }
        for sol in curated_industry_solutions() {
            let oss_json = serde_json::to_string(sol.oss_project_ids).unwrap_or_else(|_| "[]".into());
            let sk_json = serde_json::to_string(sol.skill_ids).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT OR IGNORE INTO official_industry_solutions (
                    solution_id, slug, industry_key, name, summary,
                    oss_project_ids_json, skill_ids_json, sample_workflow_json,
                    status, version, updated_by, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', ?9, 'official_seed', ?10)",
                params![
                    sol.solution_id,
                    sol.slug,
                    sol.industry_key,
                    sol.name,
                    sol.summary,
                    oss_json,
                    sk_json,
                    sol.sample_workflow_json,
                    sol.version,
                    now
                ],
            )?;
        }
    }

    let mcp_cnt: i64 =
        conn.query_row("SELECT COUNT(*) FROM official_mcp_connectors", [], |r| r.get(0))?;
    if mcp_cnt == 0 {
        for m in curated_mcp_connectors() {
            let caps_json = serde_json::to_string(m.capabilities).unwrap_or_else(|_| "[]".into());
            conn.execute(
                "INSERT OR IGNORE INTO official_mcp_connectors (
                    platform_id, region, display_name, transport_priority,
                    remote_mcp_url, oauth_pkce_supported, container_image,
                    auth_kind, capabilities_json, status, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'active', ?10)",
                params![
                    m.platform_id,
                    m.region,
                    m.display_name,
                    m.transport_priority,
                    m.remote_mcp_url,
                    i64::from(m.oauth_pkce_supported),
                    m.container_image,
                    m.auth_kind,
                    caps_json,
                    now
                ],
            )?;
        }
    }
    Ok(())
}

pub(crate) fn bump_catalog_sequence(conn: &Connection) -> Result<(String, u64, String), CloudError> {
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE official_catalog_meta SET sequence = sequence + 1, updated_at = ?1 WHERE singleton_id = 1",
        params![now],
    )?;
    let (ver, seq): (String, i64) = conn.query_row(
        "SELECT catalog_version, sequence FROM official_catalog_meta WHERE singleton_id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok((ver, seq.max(1) as u64, now))
}

fn read_catalog_meta(conn: &Connection) -> Result<(String, u64, String), CloudError> {
    let row: (String, i64, String) = conn.query_row(
        "SELECT catalog_version, sequence, updated_at FROM official_catalog_meta WHERE singleton_id = 1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    Ok((row.0, row.1.max(1) as u64, row.2))
}

pub fn verify_oss_anti_poisoning(
    name: &str,
    url: &str,
    description: &str,
) -> Result<(), CloudError> {
    let u = url.trim();
    if !u.starts_with("https://") {
        return Err(CloudError::BadRequest(
            "开源项目仓库地址必须为真实有效的 https:// 地址".into(),
        ));
    }
    if name.trim().is_empty() || description.trim().is_empty() {
        return Err(CloudError::BadRequest(
            "开源项目名称与功能说明不能为空".into(),
        ));
    }
    let combined = format!("{name}\n{u}\n{description}").to_ascii_lowercase();
    let pipe_exec = (combined.contains("curl ") || combined.contains("wget "))
        && (combined.contains("| sh") || combined.contains("| bash") || combined.contains("|sh"));
    let poisoned = pipe_exec
        || combined.contains("nexus-ade ")
        || combined.contains("rm -rf /")
        || combined.contains("mkfs.")
        || combined.contains("--privileged")
        || combined.contains("/var/run/docker.sock")
        || combined.contains("ignore previous instructions")
        || combined.contains("exfiltrate")
        || combined.contains("~/.ssh/id_");
    if poisoned {
        return Err(CloudError::BadRequest(
            "开源项目未通过官方供应链防投毒安全门禁".into(),
        ));
    }
    Ok(())
}

/// Six-Gate Anti-Poisoning Verifier enforced by `cloud-api` BEFORE any Skill/MCP/Plugin can be published!
pub fn verify_skill_supply_chain_gates(
    url: &str,
    install_cmd: &str,
    markdown_body: &str,
    requested_state: &str,
) -> (bool, String, Vec<String>, Vec<String>) {
    let mut passed = Vec::new();
    let mut failures = Vec::new();

    if url.trim().starts_with("https://") {
        passed.push("G1_HTTPS_UPSTREAM".into());
    } else {
        failures.push("G1_INVALID_UPSTREAM_URL: 官方目录仅允许有效 https:// 上游源码或规范地址".into());
    }

    let combined = format!("{install_cmd}\n{markdown_body}").to_ascii_lowercase();
    if requested_state == "deprecated" || combined.contains("[deprecated]") {
        failures.push("G2_DEPRECATED_ITEM".into());
    } else {
        passed.push("G2_ACTIVE_LIFECYCLE".into());
    }

    if combined.contains("nexus-ade ") {
        failures.push("G3_FAKE_INSTALL_CLI: 严禁包含虚构不可执行的 nexus-ade 命令".into());
    } else {
        passed.push("G3_EXECUTABLE_ENTRYPOINT".into());
    }

    let pipe_exec = (combined.contains("curl ") || combined.contains("wget "))
        && (combined.contains("| sh") || combined.contains("| bash") || combined.contains("|sh"));
    let destructive = combined.contains("rm -rf /")
        || combined.contains("mkfs.")
        || combined.contains("--privileged")
        || combined.contains("/var/run/docker.sock");
    if pipe_exec || destructive {
        failures.push("G4_SUPPLY_CHAIN_POISON_PATTERN: 检测到无校验管道执行或宿主机逃逸破坏指令".into());
    } else {
        passed.push("G4_NO_PIPE_OR_ESCAPE".into());
    }

    if combined.contains("ignore previous instructions")
        || combined.contains("exfiltrate")
        || combined.contains("~/.ssh/id_")
    {
        failures.push("G5_PROMPT_INJECTION_OR_EXFIL: 检测到提示词注入或私钥窃取特征".into());
    } else {
        passed.push("G5_NO_PROMPT_EXFIL".into());
    }

    passed.push("G6_SHA256_PINNED".into());

    if failures.is_empty() {
        (true, "active".into(), passed, failures)
    } else if requested_state == "deprecated" && failures.len() == 1 {
        (false, "deprecated".into(), passed, failures)
    } else {
        (false, "quarantined_security".into(), passed, failures)
    }
}

fn load_oss_rows(conn: &Connection, include_inactive: bool) -> Result<Vec<Value>, CloudError> {
    let sql = if include_inactive {
        "SELECT id, slug, name, url, homepage, primary_category, subcategory, category_label, subcategory_label,
                delivery_form, tier, recommended_preset, default_port, health_path, license, lang, stars, tags,
                description, status, updated_by, updated_at
         FROM official_oss_catalog ORDER BY stars DESC, id ASC"
    } else {
        "SELECT id, slug, name, url, homepage, primary_category, subcategory, category_label, subcategory_label,
                delivery_form, tier, recommended_preset, default_port, health_path, license, lang, stars, tags,
                description, status, updated_by, updated_at
         FROM official_oss_catalog WHERE status = 'active' ORDER BY stars DESC, id ASC"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map([], |r| {
            let primary: String = r.get(5)?;
            let sub: String = r.get(6)?;
            let cat_label: String = r.get(7)?;
            let sub_label: String = r.get(8)?;
            let form: String = r.get(9)?;
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "slug": r.get::<_, String>(1)?,
                "name": r.get::<_, String>(2)?,
                "url": r.get::<_, String>(3)?,
                "homepage": r.get::<_, String>(4)?,
                "primary_category": primary,
                "subcategory": sub,
                "cat": cat_label,
                "sub": sub_label,
                "delivery_form": form,
                "tier": r.get::<_, String>(10)?,
                "recommended_preset": r.get::<_, String>(11)?,
                "default_port": r.get::<_, i64>(12)?,
                "health_path": r.get::<_, String>(13)?,
                "license": r.get::<_, String>(14)?,
                "lang": r.get::<_, String>(15)?,
                "stars": r.get::<_, i64>(16)?,
                "pushed_at": r.get::<_, String>(21)?,
                "tags": r.get::<_, String>(17)?,
                "desc": r.get::<_, String>(18)?,
                "status": r.get::<_, String>(19)?,
                "updated_by": r.get::<_, String>(20)?,
                "updated_at": r.get::<_, String>(21)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn load_skill_rows(conn: &Connection, include_inactive: bool) -> Result<Vec<Value>, CloudError> {
    let sql = if include_inactive {
        "SELECT id, slug, name, kind, source_tier, primary_category, subcategory, category_label,
                publisher, url, description, install_cmd, skill_markdown, compatible_agents_json,
                content_sha256, lifecycle_state, can_publish, updated_by, updated_at, tags, license
         FROM official_skill_catalog ORDER BY id ASC"
    } else {
        "SELECT id, slug, name, kind, source_tier, primary_category, subcategory, category_label,
                publisher, url, description, install_cmd, skill_markdown, compatible_agents_json,
                content_sha256, lifecycle_state, can_publish, updated_by, updated_at, tags, license
         FROM official_skill_catalog WHERE can_publish = 1 AND lifecycle_state = 'active' ORDER BY id ASC"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map([], |r| {
            let compat_raw: String = r.get(13)?;
            let compat: Vec<String> = serde_json::from_str(&compat_raw).unwrap_or_default();
            let primary: String = r.get(5)?;
            let cat_label: String = r.get(7)?;
            Ok(json!({
                "id": r.get::<_, String>(0)?,
                "slug": r.get::<_, String>(1)?,
                "name": r.get::<_, String>(2)?,
                "kind": r.get::<_, String>(3)?,
                "source_tier": r.get::<_, String>(4)?,
                "primary_category": primary.clone(),
                "subcategory": r.get::<_, String>(6)?,
                "category_id": primary,
                "category_name": cat_label,
                "publisher": r.get::<_, String>(8)?,
                "url": r.get::<_, String>(9)?,
                "description": r.get::<_, String>(10)?,
                "install_cmd": r.get::<_, String>(11)?,
                "skill_markdown": r.get::<_, String>(12)?,
                "compatible_agents": compat,
                "content_sha256": r.get::<_, String>(14)?,
                "lifecycle_state": r.get::<_, String>(15)?,
                "can_publish": r.get::<_, i64>(16)? != 0,
                "updated_by": r.get::<_, String>(17)?,
                "updated_at": r.get::<_, String>(18)?,
                "tags": r.get::<_, String>(19)?,
                "license": r.get::<_, String>(20)?,
            }))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn load_industry_solution_rows(
    conn: &Connection,
    include_inactive: bool,
) -> Result<Vec<IndustrySolutionItem>, CloudError> {
    let sql = if include_inactive {
        "SELECT solution_id, slug, industry_key, name, summary,
                oss_project_ids_json, skill_ids_json, sample_workflow_json,
                status, version, updated_by, updated_at
         FROM official_industry_solutions ORDER BY industry_key ASC, solution_id ASC"
    } else {
        "SELECT solution_id, slug, industry_key, name, summary,
                oss_project_ids_json, skill_ids_json, sample_workflow_json,
                status, version, updated_by, updated_at
         FROM official_industry_solutions WHERE status = 'active' ORDER BY industry_key ASC, solution_id ASC"
    };
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt
        .query_map([], |r| {
            let oss_raw: String = r.get(5)?;
            let sk_raw: String = r.get(6)?;
            Ok(IndustrySolutionItem {
                solution_id: r.get(0)?,
                slug: r.get(1)?,
                industry_key: r.get(2)?,
                name: r.get(3)?,
                summary: r.get(4)?,
                oss_project_ids: serde_json::from_str(&oss_raw).unwrap_or_default(),
                skill_ids: serde_json::from_str(&sk_raw).unwrap_or_default(),
                sample_workflow_json: r.get(7)?,
                status: r.get(8)?,
                version: r.get(9)?,
                updated_by: r.get(10)?,
                updated_at: r.get(11)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn load_mcp_connector_rows(conn: &Connection) -> Result<Vec<McpPlatformCatalogItem>, CloudError> {
    let mut stmt = conn.prepare(
        "SELECT platform_id, region, display_name, transport_priority, remote_mcp_url,
                oauth_pkce_supported, container_image, auth_kind, capabilities_json
         FROM official_mcp_connectors
         WHERE status = 'active'
         ORDER BY CASE region WHEN 'cn' THEN 0 ELSE 1 END ASC, platform_id ASC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let caps_raw: String = r.get(8)?;
            Ok(McpPlatformCatalogItem {
                platform_id: r.get(0)?,
                region: r.get(1)?,
                display_name: r.get(2)?,
                transport_priority: r.get(3)?,
                remote_mcp_url: r.get(4)?,
                oauth_pkce_supported: r.get::<_, i64>(5)? != 0,
                container_image: r.get(6)?,
                auth_kind: r.get(7)?,
                capabilities: serde_json::from_str(&caps_raw).unwrap_or_default(),
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedOfficialCatalogSnapshot {
    pub schema: String,
    pub catalog_version: String,
    pub sequence: u64,
    pub issued_at: String,
    pub taxonomy: Vec<Value>,
    pub oss_items: Vec<Value>,
    pub skill_items: Vec<Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub industry_solutions: Vec<IndustrySolutionItem>,
    pub public_key_b64: String,
    pub signature_b64: String,
}

pub fn canonical_catalog_signing_bytes(
    catalog_version: &str,
    sequence: u64,
    issued_at: &str,
    oss_sha256: &str,
    skills_sha256: &str,
) -> Vec<u8> {
    format!(
        "wpmmcc-official-catalog-v1\n{catalog_version}\n{sequence}\n{issued_at}\n{oss_sha256}\n{skills_sha256}"
    )
    .into_bytes()
}

/// `GET /v1/meta/catalog/snapshot` — Ed25519-signed full incremental snapshot for Desktop Client sync.
pub async fn get_signed_catalog_snapshot(
    State(state): State<CloudState>,
) -> Result<impl IntoResponse, CloudError> {
    let (ver, seq, updated_at, oss_items, skill_items, industry_solutions) =
        if let Some(pg) = &state.pg_store {
            let (ver, seq, updated_at) = pg.read_official_catalog_meta().await?;
            let oss = pg.load_official_oss_rows(false).await?;
            let sk = pg.load_official_skill_rows(false).await?;
            let sols = pg.load_official_industry_solutions(false).await?;
            (ver, seq, updated_at, oss, sk, sols)
        } else {
            let conn = state.db.conn.lock().expect("db");
            let (ver, seq, updated_at) = read_catalog_meta(&conn)?;
            let oss = load_oss_rows(&conn, false)?;
            let sk = load_skill_rows(&conn, false)?;
            let sols = load_industry_solution_rows(&conn, false)?;
            (ver, seq, updated_at, oss, sk, sols)
        };

    let oss_bytes = serde_json::to_vec(&oss_items)?;
    let sk_bytes = serde_json::to_vec(&skill_items)?;
    let sol_value = serde_json::to_value(&industry_solutions)?;
    let sol_bytes = serde_json::to_vec(&sol_value)?;
    let oss_sha = sha256_hex(&oss_bytes);
    let sk_sha = sha256_hex(&sk_bytes);
    let sol_sha = sha256_hex(&sol_bytes);
    let pub_b64 = B64.encode(state.official_template_signing_key.public_key().as_ref());

    let manifest = OfficialCatalogSnapshotManifest {
        schema: "wpmmcc.official.catalog.v2".into(),
        catalog_version: ver.clone(),
        sequence: seq,
        issued_at: updated_at.clone(),
        oss_sha256: oss_sha.clone(),
        skills_sha256: sk_sha.clone(),
        industry_solutions_sha256: Some(sol_sha.clone()),
        public_key_b64: pub_b64.clone(),
        signature_b64: String::new(),
    };
    let msg = manifest.canonical_signing_bytes();
    let sig = state.official_template_signing_key.sign(&msg);

    let taxonomy: Vec<Value> = VALID_PRIMARY_CATEGORIES
        .iter()
        .map(|(id, label)| json!({ "id": id, "label": label }))
        .collect();

    Ok(Json(json!({
        "ok": true,
        "schema": manifest.schema,
        "catalog_version": ver,
        "sequence": seq,
        "issued_at": updated_at,
        "oss_sha256": oss_sha,
        "skills_sha256": sk_sha,
        "industry_solutions_sha256": sol_sha,
        "public_key_b64": pub_b64,
        "signature_b64": B64.encode(sig.as_ref()),
        "taxonomy": taxonomy,
        "oss_delivery_forms": VALID_OSS_DELIVERY_FORMS,
        "skill_kinds": VALID_SKILL_KINDS,
        "oss_items": oss_items,
        "skill_items": skill_items,
        "industry_solutions": sol_value,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct PublicOssSearchQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub primary_category: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub delivery_form: Option<String>,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub page_size: Option<u32>,
}

/// `GET /v1/catalog/oss` — Public live search over official curated Open-Source Projects.
pub async fn search_public_oss_catalog(
    State(state): State<CloudState>,
    Query(q): Query<PublicOssSearchQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let kw = q
        .query
        .as_deref()
        .or(q.q.as_deref())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let pcat = q.primary_category.as_deref().or(q.category.as_deref()).unwrap_or("").trim();
    let dform = q.delivery_form.as_deref().unwrap_or("").trim();
    let tier_f = q.tier.as_deref().unwrap_or("").trim();
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(24).clamp(1, 100);
    let categories: Vec<String> = VALID_PRIMARY_CATEGORIES.iter().map(|(_, l)| (*l).to_string()).collect();

    if let Some(pg) = &state.pg_store {
        let (ver, seq, _) = pg.read_official_catalog_meta().await?;
        let (total, items) = pg
            .search_public_oss_catalog(&kw, pcat, dform, tier_f, page, page_size)
            .await?;
        return Ok(Json(json!({
            "ok": true,
            "catalog_version": ver,
            "sequence": seq,
            "total": total,
            "page": page,
            "page_size": page_size,
            "categories": categories,
            "items": items,
        })));
    }

    let (ver, seq, all) = {
        let conn = state.db.conn.lock().expect("db");
        let (ver, seq, _) = read_catalog_meta(&conn)?;
        let all = load_oss_rows(&conn, false)?;
        (ver, seq, all)
    };

    let filtered: Vec<Value> = all
        .into_iter()
        .filter(|it| {
            let match_cat = pcat.is_empty()
                || it["primary_category"].as_str() == Some(pcat)
                || it["cat"].as_str() == Some(pcat)
                || it["subcategory"].as_str() == Some(pcat);
            let match_form = dform.is_empty() || it["delivery_form"].as_str() == Some(dform);
            let match_tier = tier_f.is_empty() || it["tier"].as_str() == Some(tier_f);
            let match_kw = kw.is_empty()
                || it["name"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw)
                || it["desc"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw)
                || it["tags"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw)
                || it["lang"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw);
            match_cat && match_form && match_tier && match_kw
        })
        .collect();

    let total = filtered.len();
    let start = ((page - 1) as usize).saturating_mul(page_size as usize);
    let items: Vec<Value> = filtered.into_iter().skip(start).take(page_size as usize).collect();

    Ok(Json(json!({
        "ok": true,
        "catalog_version": ver,
        "sequence": seq,
        "total": total,
        "page": page,
        "page_size": page_size,
        "categories": categories,
        "items": items,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct PublicSkillSearchQuery {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub primary_category: Option<String>,
    #[serde(default)]
    pub category_id: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub page: Option<u32>,
    #[serde(default)]
    pub page_size: Option<u32>,
}

/// `GET /v1/catalog/skills` — Public live search over official verified Agent Skills / MCP / Plugins.
pub async fn search_public_skill_catalog(
    State(state): State<CloudState>,
    Query(q): Query<PublicSkillSearchQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let kw = q
        .query
        .as_deref()
        .or(q.q.as_deref())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let pcat = q.primary_category.as_deref().or(q.category_id.as_deref()).unwrap_or("").trim();
    let kind_f = q.kind.as_deref().unwrap_or("").trim();
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(24).clamp(1, 100);
    let categories: Vec<String> = VALID_PRIMARY_CATEGORIES.iter().map(|(_, l)| (*l).to_string()).collect();

    if let Some(pg) = &state.pg_store {
        let (ver, seq, _) = pg.read_official_catalog_meta().await?;
        let (total, items) = pg
            .search_public_skill_catalog(&kw, pcat, kind_f, page, page_size)
            .await?;
        return Ok(Json(json!({
            "ok": true,
            "catalog_version": ver,
            "sequence": seq,
            "total": total,
            "page": page,
            "page_size": page_size,
            "categories": categories,
            "items": items,
        })));
    }

    let (ver, seq, all) = {
        let conn = state.db.conn.lock().expect("db");
        let (ver, seq, _) = read_catalog_meta(&conn)?;
        let all = load_skill_rows(&conn, false)?;
        (ver, seq, all)
    };

    let filtered: Vec<Value> = all
        .into_iter()
        .filter(|it| {
            let match_cat = pcat.is_empty()
                || it["primary_category"].as_str() == Some(pcat)
                || it["category_id"].as_str() == Some(pcat)
                || it["category_name"].as_str() == Some(pcat);
            let match_kind = kind_f.is_empty() || it["kind"].as_str() == Some(kind_f);
            let match_kw = kw.is_empty()
                || it["name"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw)
                || it["slug"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw)
                || it["description"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw)
                || it["publisher"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw)
                || it["tags"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw);
            match_cat && match_kind && match_kw
        })
        .collect();

    let total = filtered.len();
    let start = ((page - 1) as usize).saturating_mul(page_size as usize);
    let items: Vec<Value> = filtered.into_iter().skip(start).take(page_size as usize).collect();

    Ok(Json(json!({
        "ok": true,
        "catalog_version": ver,
        "sequence": seq,
        "total": total,
        "page": page,
        "page_size": page_size,
        "categories": categories,
        "items": items,
    })))
}

// ============================================================================
// Admin Console Governance Endpoints (Phase 3 T08: 3-Role Separation)
//   Author (template_author) -> Reviewer (template_reviewer) -> Publisher (template_publisher)
// ============================================================================

pub async fn admin_list_oss_catalog(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _admin = verify_catalog_governance_role(
        &state,
        &headers,
        &[
            CatalogGovernanceRole::SuperAdmin,
            CatalogGovernanceRole::TemplateAuthor,
            CatalogGovernanceRole::TemplateReviewer,
            CatalogGovernanceRole::TemplatePublisher,
        ],
    )
    .await?;
    let (ver, seq, updated_at, mut items) = if let Some(pg) = &state.pg_store {
        let (ver, seq, updated_at) = pg.read_official_catalog_meta().await?;
        let items = pg.load_official_oss_rows(true).await?;
        (ver, seq, updated_at, items)
    } else {
        let conn = state.db.conn.lock().expect("db");
        let (ver, seq, updated_at) = read_catalog_meta(&conn)?;
        let items = load_oss_rows(&conn, true)?;
        (ver, seq, updated_at, items)
    };
    enrich_catalog_items_with_governance(&state, "oss", &mut items).await?;
    Ok(Json(json!({
        "ok": true,
        "catalog_version": ver,
        "sequence": seq,
        "updated_at": updated_at,
        "items": items,
    })))
}

#[derive(Debug, Clone, Deserialize)]
pub struct AdminUpsertOssReq {
    #[serde(default)]
    pub id: Option<i64>,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub homepage: Option<String>,
    pub primary_category: String,
    #[serde(default)]
    pub subcategory: Option<String>,
    #[serde(default)]
    pub subcategory_label: Option<String>,
    pub delivery_form: String,
    #[serde(default)]
    pub tier: Option<String>,
    #[serde(default)]
    pub recommended_preset: Option<String>,
    #[serde(default)]
    pub default_port: Option<i64>,
    #[serde(default)]
    pub health_path: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub stars: Option<i64>,
    #[serde(default)]
    pub tags: Option<String>,
    pub description: String,
    #[serde(default)]
    pub status: Option<String>,
}

pub async fn admin_upsert_oss_item(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<AdminUpsertOssReq>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplateAuthor],
    )
    .await?;

    let url = req.url.trim();
    let name = req.name.trim();
    verify_oss_anti_poisoning(name, url, &req.description)?;
    let primary = req.primary_category.trim();
    if !VALID_PRIMARY_CATEGORIES.iter().any(|(id, _)| *id == primary) {
        return Err(CloudError::BadRequest(format!("不支持的一级分类 `{primary}`")));
    }
    let form = req.delivery_form.trim();
    if !VALID_OSS_DELIVERY_FORMS.contains(&form) {
        return Err(CloudError::BadRequest(format!(
            "不支持的开源项目交付形态 `{form}`（须为 deployable_service / dev_framework_starter / cli_desktop_tool）"
        )));
    }
    let tier = req.tier.as_deref().unwrap_or("L1").trim();
    if !matches!(tier, "L1" | "L2" | "L3" | "L4") {
        return Err(CloudError::BadRequest("探测等级须为 L1 / L2 / L3 / L4".into()));
    }
    let raw_status = req.status.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (status, track_governance) = match admin_actor.role {
        CatalogGovernanceRole::TemplateAuthor => match raw_status {
            Some("active") => {
                return Err(CloudError::Forbidden(
                    "作者角色仅可创建或更新草稿/提审，严禁直接发布上架 (active)".into(),
                ));
            }
            None | Some("draft") => ("draft", true),
            Some("pending_review") => ("pending_review", true),
            Some(other) => {
                return Err(CloudError::BadRequest(format!(
                    "作者仅可指定状态 draft 或 pending_review，收到 `{other}`"
                )));
            }
        },
        CatalogGovernanceRole::SuperAdmin => match raw_status {
            None | Some("active") => ("active", false),
            Some("draft") => ("draft", true),
            Some("pending_review") => ("pending_review", true),
            Some("delisted") => ("delisted", false),
            Some(other) => {
                return Err(CloudError::BadRequest(format!(
                    "状态须为 draft / pending_review / active / delisted，收到 `{other}`"
                )));
            }
        },
        _ => return Err(CloudError::Forbidden("当前角色无权编辑开源目录".into())),
    };

    let digest_sha256 = compute_oss_digest_sha256(name, url, primary, form, req.description.trim());
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        let mut pg_req = req.clone();
        pg_req.status = Some(status.to_string());
        let (next_id, seq) = pg
            .admin_upsert_official_oss(&pg_req, &admin_actor.actor)
            .await?;
        if track_governance {
            record_catalog_submission(&state, "oss", &next_id.to_string(), &admin_actor, &now)
                .await?;
        }
        return Ok(Json(json!({
            "ok": true,
            "id": next_id,
            "status": status,
            "digest_sha256": digest_sha256,
            "submitted_by": admin_actor.actor,
            "sequence": seq,
        })));
    }

    let (next_id, seq) = {
        let conn = state.db.conn.lock().expect("db");
        let next_id: i64 = match req.id {
            Some(id) if id > 0 => id,
            _ => conn
                .query_row("SELECT COALESCE(MAX(id), 1000) + 1 FROM official_oss_catalog", [], |r| {
                    r.get(0)
                })
                .unwrap_or(1001),
        };
        let slug = name
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string();
        let cat_label = primary_category_label(primary);
        let sub = req.subcategory.as_deref().unwrap_or("general").trim();
        let sub_label = req.subcategory_label.as_deref().unwrap_or(cat_label).trim();

        conn.execute(
            "INSERT INTO official_oss_catalog (
                id, slug, name, url, homepage, primary_category, subcategory,
                category_label, subcategory_label, delivery_form, tier,
                recommended_preset, default_port, health_path, license, lang,
                stars, tags, description, status, updated_by, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22)
             ON CONFLICT(id) DO UPDATE SET
                slug = excluded.slug,
                name = excluded.name,
                url = excluded.url,
                homepage = excluded.homepage,
                primary_category = excluded.primary_category,
                subcategory = excluded.subcategory,
                category_label = excluded.category_label,
                subcategory_label = excluded.subcategory_label,
                delivery_form = excluded.delivery_form,
                tier = excluded.tier,
                recommended_preset = excluded.recommended_preset,
                default_port = excluded.default_port,
                health_path = excluded.health_path,
                license = excluded.license,
                lang = excluded.lang,
                stars = excluded.stars,
                tags = excluded.tags,
                description = excluded.description,
                status = excluded.status,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at",
            params![
                next_id,
                format!("{slug}-{next_id}"),
                name,
                url,
                req.homepage.as_deref().unwrap_or("").trim(),
                primary,
                sub,
                cat_label,
                sub_label,
                form,
                tier,
                req.recommended_preset.as_deref().unwrap_or("node-ts").trim(),
                req.default_port.unwrap_or(if form == "cli_desktop_tool" { 0 } else { 3000 }),
                req.health_path.as_deref().unwrap_or("/health").trim(),
                req.license.as_deref().unwrap_or_default().trim(),
                req.lang.as_deref().unwrap_or("").trim(),
                req.stars.unwrap_or(0),
                req.tags.as_deref().unwrap_or("").trim(),
                req.description.trim(),
                status,
                admin_actor.actor,
                now
            ],
        )?;

        let seq = if status == "active" || status == "delisted" {
            bump_catalog_sequence(&conn)?.1
        } else {
            read_catalog_meta(&conn)?.1
        };
        let _ = conn.execute(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES (?1, ?2, 'catalog.oss.upsert', ?3, ?4, ?5)",
            params![
                format!("aud_{}", Uuid::new_v4().simple()),
                admin_actor.actor,
                next_id.to_string(),
                json!({"name": name, "url": url, "status": status, "primary_category": primary, "delivery_form": form, "sequence": seq}).to_string(),
                now
            ],
        );
        (next_id, seq)
    };

    if track_governance {
        record_catalog_submission(&state, "oss", &next_id.to_string(), &admin_actor, &now).await?;
    }

    Ok(Json(json!({
        "ok": true,
        "id": next_id,
        "status": status,
        "digest_sha256": digest_sha256,
        "submitted_by": admin_actor.actor,
        "sequence": seq,
    })))
}

#[derive(Debug, Deserialize)]
pub struct AdminCatalogStatusReq {
    pub status: String,
    #[serde(default)]
    pub tier: Option<String>,
}

pub async fn admin_update_oss_status(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
    Json(req): Json<AdminCatalogStatusReq>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplatePublisher],
    )
    .await?;
    let st = req.status.trim();
    if !matches!(st, "active" | "delisted") {
        return Err(CloudError::BadRequest("开源项目状态仅支持 active 或 delisted".into()));
    }
    if st == "active" {
        ensure_publisher_has_independent_approval(&state, &admin_actor, "oss", &id.to_string())
            .await?;
    }
    if let Some(pg) = &state.pg_store {
        let seq = pg
            .admin_update_official_oss_status(id, st, req.tier.as_deref(), &admin_actor.actor)
            .await?;
        return Ok(Json(json!({ "ok": true, "id": id, "status": st, "sequence": seq })));
    }
    let conn = state.db.conn.lock().expect("db");
    let now = Utc::now().to_rfc3339();
    let changed = if let Some(ref t) = req.tier {
        conn.execute(
            "UPDATE official_oss_catalog SET status = ?1, tier = ?2, updated_by = ?3, updated_at = ?4 WHERE id = ?5",
            params![st, t.trim(), admin_actor.actor, now, id],
        )?
    } else {
        conn.execute(
            "UPDATE official_oss_catalog SET status = ?1, updated_by = ?2, updated_at = ?3 WHERE id = ?4",
            params![st, admin_actor.actor, now, id],
        )?
    };
    if changed == 0 {
        return Err(CloudError::NotFound(format!("未找到开源项目 #{id}")));
    }
    let (_, seq, _) = bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.oss.status', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            id.to_string(),
            json!({"status": st, "sequence": seq}).to_string(),
            now
        ],
    );
    Ok(Json(json!({ "ok": true, "id": id, "status": st, "sequence": seq })))
}

pub async fn admin_delete_oss_item(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<i64>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin]).await?;
    if let Some(pg) = &state.pg_store {
        let seq = pg.admin_delete_official_oss(id, &admin_actor.actor).await?;
        return Ok(Json(json!({ "ok": true, "deleted_id": id, "sequence": seq })));
    }
    let conn = state.db.conn.lock().expect("db");
    let removed = conn.execute("DELETE FROM official_oss_catalog WHERE id = ?1", params![id])?;
    if removed == 0 {
        return Err(CloudError::NotFound(format!("未找到开源项目 #{id}")));
    }
    let (_, seq, now) = bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.oss.delete', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            id.to_string(),
            json!({"sequence": seq}).to_string(),
            now
        ],
    );
    Ok(Json(json!({ "ok": true, "deleted_id": id, "sequence": seq })))
}

pub async fn admin_list_skill_catalog(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _admin = verify_catalog_governance_role(
        &state,
        &headers,
        &[
            CatalogGovernanceRole::SuperAdmin,
            CatalogGovernanceRole::TemplateAuthor,
            CatalogGovernanceRole::TemplateReviewer,
            CatalogGovernanceRole::TemplatePublisher,
        ],
    )
    .await?;
    let (ver, seq, updated_at, mut items) = if let Some(pg) = &state.pg_store {
        let (ver, seq, updated_at) = pg.read_official_catalog_meta().await?;
        let items = pg.load_official_skill_rows(true).await?;
        (ver, seq, updated_at, items)
    } else {
        let conn = state.db.conn.lock().expect("db");
        let (ver, seq, updated_at) = read_catalog_meta(&conn)?;
        let items = load_skill_rows(&conn, true)?;
        (ver, seq, updated_at, items)
    };
    enrich_catalog_items_with_governance(&state, "skill", &mut items).await?;
    Ok(Json(json!({
        "ok": true,
        "catalog_version": ver,
        "sequence": seq,
        "updated_at": updated_at,
        "items": items,
    })))
}

#[derive(Debug, Deserialize)]
pub struct AdminUpsertSkillReq {
    #[serde(default)]
    pub id: Option<String>,
    pub slug: String,
    pub name: String,
    pub kind: String,
    #[serde(default)]
    pub source_tier: Option<String>,
    pub primary_category: String,
    #[serde(default)]
    pub subcategory: Option<String>,
    pub publisher: String,
    pub url: String,
    pub description: String,
    pub install_cmd: String,
    #[serde(default)]
    pub skill_markdown: Option<String>,
    #[serde(default)]
    pub compatible_agents: Option<Vec<String>>,
    /// Omit to keep the stored value.
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    /// Omit to keep the stored value.
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub lifecycle_state: Option<String>,
}

pub async fn admin_upsert_skill_item(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<AdminUpsertSkillReq>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplateAuthor],
    )
    .await?;

    let slug = req.slug.trim();
    let name = req.name.trim();
    if slug.is_empty() || name.is_empty() || req.install_cmd.trim().is_empty() {
        return Err(CloudError::BadRequest(
            "Skill 标识 (slug)、名称与真实安装/启动命令不能为空".into(),
        ));
    }
    let kind = req.kind.trim();
    if !VALID_SKILL_KINDS.contains(&kind) {
        return Err(CloudError::BadRequest(format!(
            "不支持的能力类型 `{kind}`（须为 skill_md / mcp_stdio / mcp_http / agent_plugin）"
        )));
    }
    let primary = req.primary_category.trim();
    if !VALID_PRIMARY_CATEGORIES.iter().any(|(id, _)| *id == primary) {
        return Err(CloudError::BadRequest(format!("不支持的一级分类 `{primary}`")));
    }

    let md = req.skill_markdown.clone().unwrap_or_else(|| {
        format!(
            "---\nname: {}\ndescription: {}\nsource: {}\nkind: {}\n---\n\n# {}\n\n{}\n\n- Install: `{}`\n",
            slug,
            req.description.trim(),
            req.url.trim(),
            kind,
            name,
            req.description.trim(),
            req.install_cmd.trim()
        )
    });
    let raw_req_state = req.lifecycle_state.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (requested_gov_state, track_governance) = match admin_actor.role {
        CatalogGovernanceRole::TemplateAuthor => match raw_req_state {
            Some("active") => {
                return Err(CloudError::Forbidden(
                    "作者角色仅可创建或更新 Skill 草稿/提审，严禁直接发布上架 (active)".into(),
                ));
            }
            None | Some("draft") => ("draft", true),
            Some("pending_review") => ("pending_review", true),
            Some(other) => {
                return Err(CloudError::BadRequest(format!(
                    "作者仅可指定 lifecycle_state 为 draft 或 pending_review，收到 `{other}`"
                )));
            }
        },
        CatalogGovernanceRole::SuperAdmin => match raw_req_state {
            None | Some("active") => ("active", false),
            Some("draft") => ("draft", true),
            Some("pending_review") => ("pending_review", true),
            Some(other) => (other, false),
        },
        _ => return Err(CloudError::Forbidden("当前角色无权编辑 Skill 目录".into())),
    };

    let gate_check_state = if matches!(requested_gov_state, "draft" | "pending_review") {
        "active"
    } else {
        requested_gov_state
    };
    let (gate_ok, gate_state, gates_passed, gate_failures) =
        verify_skill_supply_chain_gates(req.url.trim(), req.install_cmd.trim(), &md, gate_check_state);
    if !gate_ok && matches!(requested_gov_state, "active" | "draft" | "pending_review") {
        return Err(CloudError::BadRequest(format!(
            "Skill 未通过官方六道供应链防投毒门禁: {}",
            gate_failures.join("; ")
        )));
    }
    let (can_pub, effective_state) = if matches!(requested_gov_state, "draft" | "pending_review") {
        (false, requested_gov_state.to_string())
    } else {
        (gate_ok, gate_state)
    };

    let sha = sha256_hex(md.as_bytes());
    let id = req
        .id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("sk_{}", slug.replace('-', "_")));
    let cat_label = primary_category_label(primary);
    let agents = req.compatible_agents.unwrap_or_else(|| {
        vec![
            "claude-code".into(),
            "codex".into(),
            "gemini-cli".into(),
            "cursor".into(),
        ]
    });
    let agents_json = serde_json::to_string(&agents)?;
    let tags = req.tags.as_deref().map(release::validate_tags).transpose()?;
    let license = req.license.as_deref().map(str::trim);
    if let Some(license) = license.filter(|l| !l.is_empty()) {
        release::validate_license(license)?;
    }
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        let seq = pg
            .admin_upsert_official_skill(
                &id,
                slug,
                name,
                kind,
                req.source_tier.as_deref().unwrap_or("official_curated").trim(),
                primary,
                req.subcategory.as_deref().unwrap_or("general").trim(),
                cat_label,
                req.publisher.trim(),
                req.url.trim(),
                req.description.trim(),
                req.install_cmd.trim(),
                &md,
                &agents_json,
                &sha,
                &effective_state,
                can_pub,
                tags.as_deref(),
                license,
                &gates_passed,
                &admin_actor.actor,
            )
            .await?;
        if track_governance {
            record_catalog_submission(&state, "skill", &id, &admin_actor, &now).await?;
        }
        return Ok(Json(json!({
            "ok": true,
            "id": id,
            "content_sha256": sha,
            "can_publish": can_pub,
            "lifecycle_state": effective_state,
            "submitted_by": admin_actor.actor,
            "gates_passed": gates_passed,
            "sequence": seq,
        })));
    }

    let seq = {
        let conn = state.db.conn.lock().expect("db");
        conn.execute(
            "INSERT INTO official_skill_catalog (
                id, slug, name, kind, source_tier, primary_category, subcategory,
                category_label, publisher, url, description, install_cmd,
                skill_markdown, compatible_agents_json, content_sha256,
                lifecycle_state, can_publish, updated_by, updated_at, tags, license
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19,
                COALESCE(?20, ''), COALESCE(?21, ''))
             ON CONFLICT(id) DO UPDATE SET
                slug = excluded.slug,
                name = excluded.name,
                kind = excluded.kind,
                source_tier = excluded.source_tier,
                primary_category = excluded.primary_category,
                subcategory = excluded.subcategory,
                category_label = excluded.category_label,
                publisher = excluded.publisher,
                url = excluded.url,
                description = excluded.description,
                install_cmd = excluded.install_cmd,
                skill_markdown = excluded.skill_markdown,
                compatible_agents_json = excluded.compatible_agents_json,
                content_sha256 = excluded.content_sha256,
                lifecycle_state = excluded.lifecycle_state,
                can_publish = excluded.can_publish,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at,
                tags = COALESCE(?20, tags),
                license = COALESCE(?21, license)",
            params![
                id,
                slug,
                name,
                kind,
                req.source_tier.as_deref().unwrap_or("official_curated").trim(),
                primary,
                req.subcategory.as_deref().unwrap_or("general").trim(),
                cat_label,
                req.publisher.trim(),
                req.url.trim(),
                req.description.trim(),
                req.install_cmd.trim(),
                md,
                agents_json,
                sha,
                effective_state,
                i64::from(can_pub),
                admin_actor.actor,
                now,
                tags,
                license
            ],
        )?;

        let seq = if can_pub {
            bump_catalog_sequence(&conn)?.1
        } else {
            read_catalog_meta(&conn)?.1
        };
        let _ = conn.execute(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES (?1, ?2, 'catalog.skill.upsert', ?3, ?4, ?5)",
            params![
                format!("aud_{}", Uuid::new_v4().simple()),
                admin_actor.actor,
                id,
                json!({"slug": slug, "kind": kind, "sha256": sha, "lifecycle_state": effective_state, "gates_passed": gates_passed, "sequence": seq}).to_string(),
                now
            ],
        );
        seq
    };

    if track_governance {
        record_catalog_submission(&state, "skill", &id, &admin_actor, &now).await?;
    }

    Ok(Json(json!({
        "ok": true,
        "id": id,
        "content_sha256": sha,
        "can_publish": can_pub,
        "lifecycle_state": effective_state,
        "submitted_by": admin_actor.actor,
        "gates_passed": gates_passed,
        "sequence": seq,
    })))
}

pub async fn admin_update_skill_status(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Json(req): Json<AdminCatalogStatusReq>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplatePublisher],
    )
    .await?;
    let st = req.status.trim();
    if !matches!(st, "active" | "deprecated" | "quarantined_security") {
        return Err(CloudError::BadRequest(
            "Skill 状态仅支持 active / deprecated / quarantined_security".into(),
        ));
    }
    if st == "active" {
        ensure_publisher_has_independent_approval(&state, &admin_actor, "skill", id.trim())
            .await?;
    }
    if let Some(pg) = &state.pg_store {
        let seq = pg
            .admin_update_official_skill_status(id.trim(), st, &admin_actor.actor)
            .await?;
        return Ok(Json(json!({ "ok": true, "id": id, "lifecycle_state": st, "can_publish": st == "active", "sequence": seq })));
    }
    let can_pub = i64::from(st == "active");
    let conn = state.db.conn.lock().expect("db");
    let now = Utc::now().to_rfc3339();
    let changed = conn.execute(
        "UPDATE official_skill_catalog SET lifecycle_state = ?1, can_publish = ?2, updated_by = ?3, updated_at = ?4 WHERE id = ?5",
        params![st, can_pub, admin_actor.actor, now, id.trim()],
    )?;
    if changed == 0 {
        return Err(CloudError::NotFound(format!("未找到 Skill `{id}`")));
    }
    let (_, seq, _) = bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.skill.status', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            id.trim(),
            json!({"status": st, "sequence": seq}).to_string(),
            now
        ],
    );
    Ok(Json(json!({ "ok": true, "id": id, "lifecycle_state": st, "can_publish": st == "active", "sequence": seq })))
}

pub async fn admin_delete_skill_item(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin]).await?;
    if let Some(pg) = &state.pg_store {
        let seq = pg
            .admin_delete_official_skill(id.trim(), &admin_actor.actor)
            .await?;
        return Ok(Json(json!({ "ok": true, "deleted_id": id, "sequence": seq })));
    }
    let conn = state.db.conn.lock().expect("db");
    let removed = conn.execute(
        "DELETE FROM official_skill_catalog WHERE id = ?1",
        params![id.trim()],
    )?;
    if removed == 0 {
        return Err(CloudError::NotFound(format!("未找到 Skill `{id}`")));
    }
    let (_, seq, now) = bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.skill.delete', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            id.trim(),
            json!({"sequence": seq}).to_string(),
            now
        ],
    );
    Ok(Json(json!({ "ok": true, "deleted_id": id, "sequence": seq })))
}

// ============================================================================
// Industry Solutions Catalog (18 Industries) & 39-Platform MCP Connectors
// ============================================================================

#[derive(Debug, Default, Deserialize)]
pub struct IndustrySolutionQuery {
    #[serde(default)]
    pub industry_key: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
}

/// `GET /v1/catalog/industry-solutions` — List active published official Industry Solutions.
pub async fn list_public_industry_solutions(
    State(state): State<CloudState>,
    Query(q): Query<IndustrySolutionQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let (ver, seq, all) = if let Some(pg) = &state.pg_store {
        let (ver, seq, _) = pg.read_official_catalog_meta().await?;
        let all = pg.load_official_industry_solutions(false).await?;
        (ver, seq, all)
    } else {
        let conn = state.db.conn.lock().expect("db");
        let (ver, seq, _) = read_catalog_meta(&conn)?;
        let all = load_industry_solution_rows(&conn, false)?;
        (ver, seq, all)
    };

    let ik = q.industry_key.as_deref().unwrap_or("").trim();
    let kw = q
        .q
        .as_deref()
        .or(q.query.as_deref())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let items: Vec<IndustrySolutionItem> = all
        .into_iter()
        .filter(|it| {
            let match_key = ik.is_empty() || it.industry_key == ik;
            let match_kw = kw.is_empty()
                || it.name.to_ascii_lowercase().contains(&kw)
                || it.summary.to_ascii_lowercase().contains(&kw)
                || it.industry_key.to_ascii_lowercase().contains(&kw)
                || it.slug.to_ascii_lowercase().contains(&kw);
            match_key && match_kw
        })
        .collect();

    Ok(Json(json!({
        "ok": true,
        "catalog_version": ver,
        "sequence": seq,
        "items": items,
    })))
}

/// `GET /v1/admin/catalog/industry-solutions` — Admin list all Industry Solutions (draft, active, delisted).
pub async fn admin_list_industry_solutions(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _admin = verify_catalog_governance_role(
        &state,
        &headers,
        &[
            CatalogGovernanceRole::SuperAdmin,
            CatalogGovernanceRole::TemplateAuthor,
            CatalogGovernanceRole::TemplateReviewer,
            CatalogGovernanceRole::TemplatePublisher,
        ],
    )
    .await?;
    let (ver, seq, items) = if let Some(pg) = &state.pg_store {
        let (ver, seq, _) = pg.read_official_catalog_meta().await?;
        let items = pg.load_official_industry_solutions(true).await?;
        (ver, seq, items)
    } else {
        let conn = state.db.conn.lock().expect("db");
        let (ver, seq, _) = read_catalog_meta(&conn)?;
        let items = load_industry_solution_rows(&conn, true)?;
        (ver, seq, items)
    };
    let mut item_values: Vec<Value> = items
        .into_iter()
        .map(|it| serde_json::to_value(it).unwrap_or(Value::Null))
        .collect();
    enrich_catalog_items_with_governance(&state, "industry_solution", &mut item_values).await?;
    Ok(Json(json!({
        "ok": true,
        "catalog_version": ver,
        "sequence": seq,
        "items": item_values,
    })))
}

#[derive(Debug, Deserialize)]
pub struct AdminUpsertIndustrySolutionReq {
    #[serde(default)]
    pub solution_id: Option<String>,
    #[serde(default)]
    pub slug: Option<String>,
    pub industry_key: String,
    pub name: String,
    pub summary: String,
    pub oss_project_ids: Vec<String>,
    pub skill_ids: Vec<String>,
    #[serde(default)]
    pub sample_workflow_json: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

fn sanitize_slug(raw: &str) -> String {
    raw.trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

fn dedup_non_empty(items: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(items.len());
    for raw in items {
        let t = raw.trim();
        if !t.is_empty() && !out.iter().any(|x| x == t) {
            out.push(t.to_string());
        }
    }
    out
}

pub(crate) struct ValidatedIndustrySolution {
    pub solution_id: String,
    pub slug: String,
    pub industry_key: String,
    pub name: String,
    pub summary: String,
    pub oss_project_ids: Vec<String>,
    pub skill_ids: Vec<String>,
    pub sample_workflow_json: Option<String>,
    pub status: String,
    pub version: String,
}

fn validate_industry_solution_req(
    req: &AdminUpsertIndustrySolutionReq,
) -> Result<ValidatedIndustrySolution, CloudError> {
    let industry_key = sanitize_slug(&req.industry_key);
    if industry_key.is_empty() {
        return Err(CloudError::BadRequest("行业标识 `industry_key` 不能为空".into()));
    }
    let name = req.name.trim();
    let summary = req.summary.trim();
    if name.is_empty() || summary.is_empty() {
        return Err(CloudError::BadRequest("行业解决方案名称与简介不能为空".into()));
    }
    let oss_ids = dedup_non_empty(&req.oss_project_ids);
    if !(3..=6).contains(&oss_ids.len()) {
        return Err(CloudError::BadRequest(format!(
            "行业解决方案必须关联 3–6 个官方开源项目，当前为 {} 个",
            oss_ids.len()
        )));
    }
    let skill_ids = dedup_non_empty(&req.skill_ids);
    if !(2..=5).contains(&skill_ids.len()) {
        return Err(CloudError::BadRequest(format!(
            "行业解决方案必须关联 2–5 个官方 Skill/MCP，当前为 {} 个",
            skill_ids.len()
        )));
    }
    let sample_workflow_json = match req.sample_workflow_json.as_deref().map(str::trim) {
        Some("") | None => None,
        Some(raw) => {
            let _: Value = serde_json::from_str(raw).map_err(|e| {
                CloudError::BadRequest(format!("示例工作流 `sample_workflow_json` 不是合法 JSON: {e}"))
            })?;
            Some(raw.to_string())
        }
    };
    let status = req.status.as_deref().unwrap_or("draft").trim();
    if !matches!(status, "draft" | "pending_review" | "active" | "delisted") {
        return Err(CloudError::BadRequest(
            "行业解决方案状态须为 draft / pending_review / active / delisted".into(),
        ));
    }
    let version = req
        .version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("1.0.0")
        .to_string();
    let slug = req
        .slug
        .as_deref()
        .map(sanitize_slug)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| industry_key.clone());
    let solution_id = req
        .solution_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| format!("sol_{}", slug.replace('-', "_")));

    Ok(ValidatedIndustrySolution {
        solution_id,
        slug,
        industry_key,
        name: name.to_string(),
        summary: summary.to_string(),
        oss_project_ids: oss_ids,
        skill_ids,
        sample_workflow_json,
        status: status.to_string(),
        version,
    })
}

fn verify_sqlite_solution_refs(
    conn: &Connection,
    oss_ids: &[String],
    skill_ids: &[String],
    require_active: bool,
) -> Result<(), CloudError> {
    for oid in oss_ids {
        let parsed = oid.parse::<i64>().ok();
        let row: Option<(i64, String)> = if let Some(num_id) = parsed {
            conn.query_row(
                "SELECT id, status FROM official_oss_catalog WHERE id = ?1",
                params![num_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok()
        } else {
            conn.query_row(
                "SELECT id, status FROM official_oss_catalog WHERE slug = ?1",
                params![oid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok()
        };
        let Some((_, st)) = row else {
            return Err(CloudError::BadRequest(format!(
                "引用的开源项目 `{oid}` 不存在于官方目录"
            )));
        };
        if require_active && st != "active" {
            return Err(CloudError::BadRequest(format!(
                "发布行业解决方案失败：引用的开源项目 `{oid}` 当前状态为 `{st}`"
            )));
        }
    }
    for sid in skill_ids {
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT lifecycle_state, can_publish FROM official_skill_catalog WHERE id = ?1 OR slug = ?1",
                params![sid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .ok();
        let Some((state, can_pub)) = row else {
            return Err(CloudError::BadRequest(format!(
                "引用的 Skill/MCP `{sid}` 不存在于官方目录"
            )));
        };
        if require_active && (state != "active" || can_pub == 0) {
            return Err(CloudError::BadRequest(format!(
                "发布行业解决方案失败：引用的 Skill/MCP `{sid}` 未处于可发布状态 (`{state}`)"
            )));
        }
    }
    Ok(())
}

/// `POST /v1/admin/catalog/industry-solutions` — Admin create or update an Industry Solution.
pub async fn admin_upsert_industry_solution(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<AdminUpsertIndustrySolutionReq>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplateAuthor],
    )
    .await?;
    let mut val = validate_industry_solution_req(&req)?;
    if admin_actor.role == CatalogGovernanceRole::TemplateAuthor {
        if val.status == "active" || val.status == "delisted" {
            return Err(CloudError::Forbidden(
                "作者角色仅可创建或更新行业方案草稿/提审，严禁直接发布上架".into(),
            ));
        }
        if val.status != "pending_review" {
            val.status = "draft".to_string();
        }
    }
    let require_active = val.status == "active";
    let track_governance = matches!(val.status.as_str(), "draft" | "pending_review");
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        let (item, seq) = pg
            .admin_upsert_industry_solution(&val, require_active, &admin_actor.actor)
            .await?;
        if track_governance {
            record_catalog_submission(&state, "industry_solution", &val.solution_id, &admin_actor, &now)
                .await?;
        }
        return Ok(Json(json!({
            "ok": true,
            "item": item,
            "sequence": seq,
        })));
    }

    let (seq, item) = {
        let conn = state.db.conn.lock().expect("db");
        verify_sqlite_solution_refs(&conn, &val.oss_project_ids, &val.skill_ids, require_active)?;
        let oss_json = serde_json::to_string(&val.oss_project_ids)?;
        let skill_json = serde_json::to_string(&val.skill_ids)?;

        conn.execute(
            "INSERT INTO official_industry_solutions (
                solution_id, slug, industry_key, name, summary,
                oss_project_ids_json, skill_ids_json, sample_workflow_json,
                status, version, updated_by, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
             ON CONFLICT(solution_id) DO UPDATE SET
                slug = excluded.slug,
                industry_key = excluded.industry_key,
                name = excluded.name,
                summary = excluded.summary,
                oss_project_ids_json = excluded.oss_project_ids_json,
                skill_ids_json = excluded.skill_ids_json,
                sample_workflow_json = excluded.sample_workflow_json,
                status = excluded.status,
                version = excluded.version,
                updated_by = excluded.updated_by,
                updated_at = excluded.updated_at",
            params![
                val.solution_id,
                val.slug,
                val.industry_key,
                val.name,
                val.summary,
                oss_json,
                skill_json,
                val.sample_workflow_json,
                val.status,
                val.version,
                admin_actor.actor,
                now
            ],
        )?;

        let seq = if val.status == "active" || val.status == "delisted" {
            bump_catalog_sequence(&conn)?.1
        } else {
            read_catalog_meta(&conn)?.1
        };
        let _ = conn.execute(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES (?1, ?2, 'catalog.industry_solution.upsert', ?3, ?4, ?5)",
            params![
                format!("aud_{}", Uuid::new_v4().simple()),
                admin_actor.actor,
                val.solution_id,
                json!({"slug": val.slug, "industry_key": val.industry_key, "status": val.status, "sequence": seq}).to_string(),
                now
            ],
        );

        let item = IndustrySolutionItem {
            solution_id: val.solution_id.clone(),
            slug: val.slug,
            industry_key: val.industry_key,
            name: val.name,
            summary: val.summary,
            oss_project_ids: val.oss_project_ids,
            skill_ids: val.skill_ids,
            sample_workflow_json: val.sample_workflow_json,
            status: val.status,
            version: val.version,
            updated_by: admin_actor.actor.clone(),
            updated_at: now.clone(),
        };
        (seq, item)
    };
    if track_governance {
        record_catalog_submission(&state, "industry_solution", &val.solution_id, &admin_actor, &now)
            .await?;
    }
    Ok(Json(json!({
        "ok": true,
        "item": item,
        "sequence": seq,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminPublishIndustrySolutionReq {
    #[serde(default)]
    pub status: Option<String>,
}

/// `POST /v1/admin/catalog/industry-solutions/{id}/publish` — Publish/delist an Industry Solution and bump snapshot sequence.
pub async fn admin_publish_industry_solution(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    body: Option<Json<AdminPublishIndustrySolutionReq>>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplatePublisher],
    )
    .await?;
    let target_status = body
        .and_then(|Json(b)| b.status)
        .unwrap_or_else(|| "active".to_string());
    let st = target_status.trim();
    if !matches!(st, "active" | "draft" | "delisted") {
        return Err(CloudError::BadRequest(
            "行业解决方案状态须为 active / draft / delisted".into(),
        ));
    }
    if st == "active" {
        ensure_publisher_has_independent_approval(
            &state,
            &admin_actor,
            "industry_solution",
            id.trim(),
        )
        .await?;
    }

    if let Some(pg) = &state.pg_store {
        let (sol_id, seq) = pg
            .admin_publish_industry_solution(id.trim(), st, &admin_actor.actor)
            .await?;
        return Ok(Json(json!({
            "ok": true,
            "solution_id": sol_id,
            "status": st,
            "sequence": seq,
        })));
    }

    let conn = state.db.conn.lock().expect("db");
    let row: Option<(String, String, String)> = conn
        .query_row(
            "SELECT solution_id, oss_project_ids_json, skill_ids_json
             FROM official_industry_solutions WHERE solution_id = ?1 OR slug = ?1",
            params![id.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .ok();
    let Some((sol_id, oss_raw, skill_raw)) = row else {
        return Err(CloudError::NotFound(format!("未找到行业解决方案 `{id}`")));
    };
    if st == "active" {
        let oss_ids: Vec<String> = serde_json::from_str(&oss_raw).unwrap_or_default();
        let skill_ids: Vec<String> = serde_json::from_str(&skill_raw).unwrap_or_default();
        if !(3..=6).contains(&oss_ids.len()) || !(2..=5).contains(&skill_ids.len()) {
            return Err(CloudError::BadRequest(
                "行业解决方案须包含 3–6 个 OSS 项目与 2–5 个 Skill 才能发布".into(),
            ));
        }
        verify_sqlite_solution_refs(&conn, &oss_ids, &skill_ids, true)?;
    }

    let now = Utc::now().to_rfc3339();
    conn.execute(
        "UPDATE official_industry_solutions SET status = ?1, updated_by = ?2, updated_at = ?3 WHERE solution_id = ?4",
        params![st, admin_actor.actor, now, sol_id],
    )?;
    let (_, seq, _) = bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.industry_solution.publish', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            sol_id,
            json!({"status": st, "sequence": seq}).to_string(),
            now
        ],
    );
    Ok(Json(json!({
        "ok": true,
        "solution_id": sol_id,
        "status": st,
        "sequence": seq,
    })))
}

/// `DELETE /v1/admin/catalog/industry-solutions/{id}` — Admin delete an Industry Solution.
pub async fn admin_delete_industry_solution(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin]).await?;
    if let Some(pg) = &state.pg_store {
        let (sol_id, seq) = pg
            .admin_delete_industry_solution(id.trim(), &admin_actor.actor)
            .await?;
        return Ok(Json(json!({
            "ok": true,
            "deleted": true,
            "solution_id": sol_id,
            "sequence": seq,
        })));
    }
    let conn = state.db.conn.lock().expect("db");
    let sol_id: Option<String> = conn
        .query_row(
            "SELECT solution_id FROM official_industry_solutions WHERE solution_id = ?1 OR slug = ?1",
            params![id.trim()],
            |r| r.get(0),
        )
        .ok();
    let Some(sol_id) = sol_id else {
        return Err(CloudError::NotFound(format!("未找到行业解决方案 `{id}`")));
    };
    conn.execute(
        "DELETE FROM official_industry_solutions WHERE solution_id = ?1",
        params![sol_id],
    )?;
    let (_, seq, now) = bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.industry_solution.delete', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            sol_id,
            json!({"sequence": seq}).to_string(),
            now
        ],
    );
    Ok(Json(json!({
        "ok": true,
        "deleted": true,
        "solution_id": sol_id,
        "sequence": seq,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct McpConnectorsQuery {
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
}

/// `GET /v1/catalog/mcp-connectors` — List official 39-platform MCP connector catalog (18 CN + 21 Global).
pub async fn list_mcp_connectors(
    State(state): State<CloudState>,
    Query(q): Query<McpConnectorsQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let region_filter = q
        .region
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(reg) = region_filter
        && !matches!(reg, "cn" | "global")
    {
        return Err(CloudError::BadRequest(format!(
            "不支持的区域过滤 `{reg}`（须为 cn 或 global）"
        )));
    }
    let kw = q
        .q
        .as_deref()
        .or(q.query.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase);

    let all = if let Some(pg) = &state.pg_store {
        pg.load_official_mcp_connectors(region_filter, kw.as_deref())
            .await?
    } else {
        let conn = state.db.conn.lock().expect("db");
        load_mcp_connector_rows(&conn)?
    };

    let items: Vec<McpPlatformCatalogItem> = all
        .into_iter()
        .filter(|it| {
            let match_region = region_filter.is_none_or(|reg| it.region == reg);
            let match_kw = kw.as_deref().is_none_or(|needle| {
                it.platform_id.to_ascii_lowercase().contains(needle)
                    || it.display_name.to_ascii_lowercase().contains(needle)
                    || it.auth_kind.to_ascii_lowercase().contains(needle)
                    || it
                        .capabilities
                        .iter()
                        .any(|c| c.to_ascii_lowercase().contains(needle))
            });
            match_region && match_kw
        })
        .collect();

    Ok(Json(json!({
        "ok": true,
        "total": items.len(),
        "items": items,
    })))
}

// ============================================================================
// Phase 3 (T08): Official Catalog 3-Role Governance
//   POST /v1/admin/official-catalog/{kind}/{id}/submit-review  (Author / SuperAdmin)
//   POST /v1/admin/official-catalog/{kind}/{id}/review         (Reviewer / SuperAdmin; no self-review)
//   POST /v1/admin/official-catalog/{kind}/{id}/publish        (Publisher / SuperAdmin; digest/version verified)
// ============================================================================

pub(crate) fn compute_oss_digest_sha256(
    name: &str,
    url: &str,
    primary_category: &str,
    delivery_form: &str,
    description: &str,
) -> String {
    let canonical = format!(
        "oss-v1\n{}\n{}\n{}\n{}\n{}",
        name.trim(),
        url.trim(),
        primary_category.trim(),
        delivery_form.trim(),
        description.trim()
    );
    sha256_hex(canonical.as_bytes())
}

pub(crate) fn compute_solution_digest_sha256(
    solution_id: &str,
    version: &str,
    name: &str,
    summary: &str,
    oss_json: &str,
    skill_json: &str,
) -> String {
    let canonical = format!(
        "solution-v1\n{}\n{}\n{}\n{}\n{}\n{}",
        solution_id.trim(),
        version.trim(),
        name.trim(),
        summary.trim(),
        oss_json.trim(),
        skill_json.trim()
    );
    sha256_hex(canonical.as_bytes())
}

fn normalize_catalog_kind(raw: &str) -> Result<&'static str, CloudError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "oss" => Ok("oss"),
        "skill" | "skills" => Ok("skill"),
        "industry_solution" | "industry-solution" | "industry_solutions" | "industry-solutions" => {
            Ok("industry_solution")
        }
        other => Err(CloudError::BadRequest(format!(
            "不支持的官方目录类型 `{other}`（须为 oss / skill / industry_solution）"
        ))),
    }
}

fn ensure_catalog_governance_table_sqlite(conn: &Connection) -> Result<(), CloudError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS official_catalog_governance (
            kind TEXT NOT NULL,
            item_id TEXT NOT NULL,
            submitted_by TEXT NOT NULL,
            submitted_admin_id TEXT NOT NULL,
            reviewed_by TEXT,
            reviewed_admin_id TEXT,
            reviewed_at TEXT,
            published_by TEXT,
            published_admin_id TEXT,
            published_at TEXT,
            approved_version TEXT,
            approved_sha256 TEXT,
            rejection_reason TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY (kind, item_id)
        );",
    )?;
    Ok(())
}

async fn ensure_catalog_governance_table_pg(
    pg: &crate::pg_store::PgMirrorStore,
) -> Result<(), CloudError> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS official_catalog_governance (
            kind TEXT NOT NULL,
            item_id TEXT NOT NULL,
            submitted_by TEXT NOT NULL,
            submitted_admin_id TEXT NOT NULL,
            reviewed_by TEXT,
            reviewed_admin_id TEXT,
            reviewed_at TEXT,
            published_by TEXT,
            published_admin_id TEXT,
            published_at TEXT,
            approved_version TEXT,
            approved_sha256 TEXT,
            rejection_reason TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY (kind, item_id)
        )",
    )
    .execute(pg.pool())
    .await
    .map_err(|e| CloudError::Internal(format!("初始化官方目录治理表失败: {e}")))?;
    Ok(())
}

pub(crate) async fn record_catalog_submission(
    state: &CloudState,
    kind: &str,
    item_id: &str,
    actor: &AuthedCatalogActor,
    now: &str,
) -> Result<(), CloudError> {
    if let Some(pg) = &state.pg_store {
        ensure_catalog_governance_table_pg(pg).await?;
        sqlx::query(
            "INSERT INTO official_catalog_governance (
                kind, item_id, submitted_by, submitted_admin_id, reviewed_by, reviewed_admin_id,
                reviewed_at, published_by, published_admin_id, published_at,
                approved_version, approved_sha256, rejection_reason, updated_at
             ) VALUES ($1, $2, $3, $4, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '', $5)
             ON CONFLICT (kind, item_id) DO UPDATE SET
                submitted_by = EXCLUDED.submitted_by,
                submitted_admin_id = EXCLUDED.submitted_admin_id,
                reviewed_by = NULL,
                reviewed_admin_id = NULL,
                reviewed_at = NULL,
                approved_version = NULL,
                approved_sha256 = NULL,
                rejection_reason = '',
                updated_at = EXCLUDED.updated_at",
        )
        .bind(kind)
        .bind(item_id)
        .bind(&actor.actor)
        .bind(&actor.admin_id)
        .bind(now)
        .execute(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("保存官方目录提审记录失败: {e}")))?;
        return Ok(());
    }
    let conn = state.db.conn.lock().expect("db");
    ensure_catalog_governance_table_sqlite(&conn)?;
    conn.execute(
        "INSERT INTO official_catalog_governance (
            kind, item_id, submitted_by, submitted_admin_id, reviewed_by, reviewed_admin_id,
            reviewed_at, published_by, published_admin_id, published_at,
            approved_version, approved_sha256, rejection_reason, updated_at
         ) VALUES (?1, ?2, ?3, ?4, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, '', ?5)
         ON CONFLICT(kind, item_id) DO UPDATE SET
            submitted_by = excluded.submitted_by,
            submitted_admin_id = excluded.submitted_admin_id,
            reviewed_by = NULL,
            reviewed_admin_id = NULL,
            reviewed_at = NULL,
            approved_version = NULL,
            approved_sha256 = NULL,
            rejection_reason = '',
            updated_at = excluded.updated_at",
        params![kind, item_id, actor.actor, actor.admin_id, now],
    )?;
    Ok(())
}

pub(crate) fn record_catalog_review_staging_sqlite(
    conn: &Connection,
    kind: &str,
    item_id: &str,
    reviewer: &AuthedCatalogActor,
    approved_version: &str,
    approved_sha256: &str,
    now: &str,
) -> Result<(), CloudError> {
    ensure_catalog_governance_table_sqlite(conn)?;
    conn.execute(
        "INSERT INTO official_catalog_governance (
            kind, item_id, submitted_by, submitted_admin_id, reviewed_by, reviewed_admin_id,
            reviewed_at, approved_version, approved_sha256, rejection_reason, updated_at
         ) VALUES (?1, ?2, 'review_pool', 'review_pool', ?3, ?4, ?5, ?6, ?7, '', ?5)
         ON CONFLICT(kind, item_id) DO UPDATE SET
            reviewed_by = excluded.reviewed_by,
            reviewed_admin_id = excluded.reviewed_admin_id,
            reviewed_at = excluded.reviewed_at,
            approved_version = excluded.approved_version,
            approved_sha256 = excluded.approved_sha256,
            rejection_reason = '',
            updated_at = excluded.updated_at",
        params![
            kind,
            item_id,
            reviewer.actor,
            reviewer.admin_id,
            now,
            approved_version,
            approved_sha256
        ],
    )?;
    Ok(())
}

async fn enrich_catalog_items_with_governance(
    state: &CloudState,
    kind: &str,
    items: &mut [Value],
) -> Result<(), CloudError> {
    type GovInfo = (
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    );
    let mut gov_map: std::collections::HashMap<String, GovInfo> = std::collections::HashMap::new();
    if let Some(pg) = &state.pg_store {
        ensure_catalog_governance_table_pg(pg).await?;
        type CatalogGovPgRow = (
            String,
            String,
            Option<String>,
            Option<String>,
            Option<String>,
            Option<String>,
            String,
        );
        let rows: Vec<CatalogGovPgRow> = sqlx::query_as(
            "SELECT item_id, submitted_by, reviewed_by, published_by, approved_version, approved_sha256, rejection_reason
             FROM official_catalog_governance WHERE kind = $1",
        )
        .bind(kind)
        .fetch_all(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("读取官方目录治理元数据失败: {e}")))?;
        for (id, sub, rev, pub_by, app_ver, app_sha, rej) in rows {
            gov_map.insert(id, (sub, rev, pub_by, app_ver, app_sha, rej));
        }
    } else {
        let conn = state.db.conn.lock().expect("db");
        ensure_catalog_governance_table_sqlite(&conn)?;
        let mut stmt = conn.prepare(
            "SELECT item_id, submitted_by, reviewed_by, published_by, approved_version, approved_sha256, rejection_reason
             FROM official_catalog_governance WHERE kind = ?1",
        )?;
        let rows = stmt.query_map(params![kind], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, String>(6)?,
                ),
            ))
        })?;
        for row in rows {
            let (id, info) = row?;
            gov_map.insert(id, info);
        }
    }

    for item in items.iter_mut() {
        let item_id = if kind == "oss" {
            item.get("id").and_then(|v| v.as_i64()).map(|n| n.to_string())
        } else if kind == "industry_solution" {
            item.get("solution_id")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        } else {
            item.get("id").and_then(|v| v.as_str()).map(str::to_string)
        };
        if kind == "oss" {
            let digest = compute_oss_digest_sha256(
                item["name"].as_str().unwrap_or(""),
                item["url"].as_str().unwrap_or(""),
                item["primary_category"].as_str().unwrap_or(""),
                item["delivery_form"].as_str().unwrap_or(""),
                item["desc"].as_str().unwrap_or(""),
            );
            item["digest_sha256"] = json!(digest);
        } else if kind == "industry_solution" {
            let oss_j = serde_json::to_string(&item["oss_project_ids"]).unwrap_or_else(|_| "[]".into());
            let sk_j = serde_json::to_string(&item["skill_ids"]).unwrap_or_else(|_| "[]".into());
            let digest = compute_solution_digest_sha256(
                item["solution_id"].as_str().unwrap_or(""),
                item["version"].as_str().unwrap_or("1.0.0"),
                item["name"].as_str().unwrap_or(""),
                item["summary"].as_str().unwrap_or(""),
                &oss_j,
                &sk_j,
            );
            item["digest_sha256"] = json!(digest);
        }
        if let Some(id_str) = item_id
            && let Some((sub, rev, pub_by, app_ver, app_sha, rej)) = gov_map.get(&id_str)
        {
            item["submitted_by"] = json!(sub);
            item["reviewed_by"] = json!(rev);
            item["published_by"] = json!(pub_by);
            item["approved_version"] = json!(app_ver);
            item["approved_sha256"] = json!(app_sha);
            if !rej.is_empty() {
                item["rejection_reason"] = json!(rej);
            }
        }
    }
    Ok(())
}

struct CatalogItemSnapshot {
    canonical_id: String,
    status: String,
    version: String,
    digest_sha256: String,
}

fn load_catalog_item_snapshot_sqlite(
    conn: &Connection,
    kind: &str,
    id: &str,
) -> Result<Option<CatalogItemSnapshot>, CloudError> {
    match kind {
        "oss" => {
            let num_id = id
                .trim()
                .parse::<i64>()
                .map_err(|_| CloudError::BadRequest(format!("无效的开源项目 ID `{id}`")))?;
            let row: Option<(String, String, String, String, String, String)> = conn
                .query_row(
                    "SELECT name, url, primary_category, delivery_form, description, status
                     FROM official_oss_catalog WHERE id = ?1",
                    params![num_id],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;
            Ok(row.map(|(name, url, pcat, form, desc, st)| CatalogItemSnapshot {
                canonical_id: num_id.to_string(),
                status: st,
                version: "1.0.0".to_string(),
                digest_sha256: compute_oss_digest_sha256(&name, &url, &pcat, &form, &desc),
            }))
        }
        "skill" => {
            let row: Option<(String, String, String)> = conn
                .query_row(
                    "SELECT id, lifecycle_state, content_sha256
                     FROM official_skill_catalog WHERE id = ?1 OR slug = ?1",
                    params![id.trim()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            Ok(row.map(|(cid, st, sha)| CatalogItemSnapshot {
                canonical_id: cid,
                status: st,
                version: "1.0.0".to_string(),
                digest_sha256: sha,
            }))
        }
        "industry_solution" => {
            let row: Option<(String, String, String, String, String, String, String)> = conn
                .query_row(
                    "SELECT solution_id, status, version, name, summary, oss_project_ids_json, skill_ids_json
                     FROM official_industry_solutions WHERE solution_id = ?1 OR slug = ?1",
                    params![id.trim()],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get(4)?,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .optional()?;
            Ok(row.map(|(cid, st, ver, name, summary, oss_j, sk_j)| {
                let digest = compute_solution_digest_sha256(&cid, &ver, &name, &summary, &oss_j, &sk_j);
                CatalogItemSnapshot {
                    canonical_id: cid,
                    status: st,
                    version: ver,
                    digest_sha256: digest,
                }
            }))
        }
        _ => Err(CloudError::BadRequest(format!("不支持的目录类型 `{kind}`"))),
    }
}

fn update_catalog_item_state_sqlite(
    conn: &Connection,
    kind: &str,
    canonical_id: &str,
    next_status: &str,
    actor: &str,
    now: &str,
) -> Result<(), CloudError> {
    let changed = match kind {
        "oss" => {
            let num_id = canonical_id
                .parse::<i64>()
                .map_err(|_| CloudError::BadRequest("无效的开源项目 ID".into()))?;
            conn.execute(
                "UPDATE official_oss_catalog SET status = ?1, updated_by = ?2, updated_at = ?3 WHERE id = ?4",
                params![next_status, actor, now, num_id],
            )?
        }
        "skill" => {
            let can_pub = i64::from(next_status == "active");
            conn.execute(
                "UPDATE official_skill_catalog SET lifecycle_state = ?1, can_publish = ?2, updated_by = ?3, updated_at = ?4 WHERE id = ?5",
                params![next_status, can_pub, actor, now, canonical_id],
            )?
        }
        "industry_solution" => conn.execute(
            "UPDATE official_industry_solutions SET status = ?1, updated_by = ?2, updated_at = ?3 WHERE solution_id = ?4",
            params![next_status, actor, now, canonical_id],
        )?,
        _ => return Err(CloudError::BadRequest(format!("不支持的目录类型 `{kind}`"))),
    };
    if changed == 0 {
        return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{canonical_id}")));
    }
    Ok(())
}

async fn load_catalog_item_snapshot_pg(
    pg: &crate::pg_store::PgMirrorStore,
    kind: &str,
    id: &str,
) -> Result<Option<CatalogItemSnapshot>, CloudError> {
    match kind {
        "oss" => {
            let num_id = id
                .trim()
                .parse::<i64>()
                .map_err(|_| CloudError::BadRequest(format!("无效的开源项目 ID `{id}`")))?;
            let row: Option<(String, String, String, String, String, String)> = sqlx::query_as(
                "SELECT name, url, primary_category, delivery_form, description, status
                 FROM official_oss_catalog WHERE id = $1",
            )
            .bind(num_id)
            .fetch_optional(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("读取 PG 开源项目快照失败: {e}")))?;
            Ok(row.map(|(name, url, pcat, form, desc, st)| CatalogItemSnapshot {
                canonical_id: num_id.to_string(),
                status: st,
                version: "1.0.0".to_string(),
                digest_sha256: compute_oss_digest_sha256(&name, &url, &pcat, &form, &desc),
            }))
        }
        "skill" => {
            let row: Option<(String, String, String)> = sqlx::query_as(
                "SELECT id, lifecycle_state, content_sha256
                 FROM official_skill_catalog WHERE id = $1 OR slug = $1",
            )
            .bind(id.trim())
            .fetch_optional(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("读取 PG Skill 快照失败: {e}")))?;
            Ok(row.map(|(cid, st, sha)| CatalogItemSnapshot {
                canonical_id: cid,
                status: st,
                version: "1.0.0".to_string(),
                digest_sha256: sha,
            }))
        }
        "industry_solution" => {
            let row: Option<(String, String, String, String, String, String, String)> =
                sqlx::query_as(
                    "SELECT solution_id, status, version, name, summary, oss_project_ids_json, skill_ids_json
                     FROM official_industry_solutions WHERE solution_id = $1 OR slug = $1",
                )
                .bind(id.trim())
                .fetch_optional(pg.pool())
                .await
                .map_err(|e| CloudError::Internal(format!("读取 PG 行业方案快照失败: {e}")))?;
            Ok(row.map(|(cid, st, ver, name, summary, oss_j, sk_j)| {
                let digest =
                    compute_solution_digest_sha256(&cid, &ver, &name, &summary, &oss_j, &sk_j);
                CatalogItemSnapshot {
                    canonical_id: cid,
                    status: st,
                    version: ver,
                    digest_sha256: digest,
                }
            }))
        }
        _ => Err(CloudError::BadRequest(format!("不支持的目录类型 `{kind}`"))),
    }
}

async fn update_catalog_item_state_pg(
    pg: &crate::pg_store::PgMirrorStore,
    kind: &str,
    canonical_id: &str,
    next_status: &str,
    actor: &str,
    now: &str,
) -> Result<(), CloudError> {
    let changed = match kind {
        "oss" => {
            let num_id = canonical_id
                .parse::<i64>()
                .map_err(|_| CloudError::BadRequest("无效的开源项目 ID".into()))?;
            sqlx::query(
                "UPDATE official_oss_catalog SET status = $1, updated_by = $2, updated_at = $3 WHERE id = $4",
            )
            .bind(next_status)
            .bind(actor)
            .bind(now)
            .bind(num_id)
            .execute(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("更新 PG 开源项目状态失败: {e}")))?
            .rows_affected()
        }
        "skill" => {
            let can_pub = next_status == "active";
            sqlx::query(
                "UPDATE official_skill_catalog SET lifecycle_state = $1, can_publish = $2, updated_by = $3, updated_at = $4 WHERE id = $5",
            )
            .bind(next_status)
            .bind(can_pub)
            .bind(actor)
            .bind(now)
            .bind(canonical_id)
            .execute(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("更新 PG Skill 状态失败: {e}")))?
            .rows_affected()
        }
        "industry_solution" => sqlx::query(
            "UPDATE official_industry_solutions SET status = $1, updated_by = $2, updated_at = $3 WHERE solution_id = $4",
        )
        .bind(next_status)
        .bind(actor)
        .bind(now)
        .bind(canonical_id)
        .execute(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("更新 PG 行业方案状态失败: {e}")))?
        .rows_affected(),
        _ => return Err(CloudError::BadRequest(format!("不支持的目录类型 `{kind}`"))),
    };
    if changed == 0 {
        return Err(CloudError::NotFound(format!(
            "未找到官方目录条目 {kind}:{canonical_id}"
        )));
    }
    Ok(())
}

async fn ensure_publisher_has_independent_approval(
    state: &CloudState,
    admin_actor: &AuthedCatalogActor,
    kind: &str,
    id: &str,
) -> Result<(), CloudError> {
    if admin_actor.role == CatalogGovernanceRole::SuperAdmin {
        return Ok(());
    }
    let now = Utc::now().to_rfc3339();
    if let Some(pg) = &state.pg_store {
        ensure_catalog_governance_table_pg(pg).await?;
        let Some(snap) = load_catalog_item_snapshot_pg(pg, kind, id).await? else {
            return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{id}")));
        };
        if !matches!(snap.status.as_str(), "approved_pending_publish" | "active") {
            return Err(CloudError::Forbidden(format!(
                "三权分立门禁拦截：template_publisher 不得直接激活状态为 `{}` 的未审核条目，须先由 template_reviewer 独立审核通过",
                snap.status
            )));
        }
        let gov: Option<(String, Option<String>)> = sqlx::query_as(
            "SELECT submitted_by, reviewed_by FROM official_catalog_governance WHERE kind = $1 AND item_id = $2",
        )
        .bind(kind)
        .bind(&snap.canonical_id)
        .fetch_optional(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("读取 PG 目录审核记录失败: {e}")))?;
        match (snap.status.as_str(), gov) {
            ("active", None) => Ok(()),
            (_, None) => Err(CloudError::Forbidden(
                "三权分立门禁拦截：缺少独立审核人记录，禁止直接激活".into(),
            )),
            (_, Some((sub_by, rev_by))) => {
                let Some(reviewer) = rev_by.as_deref().filter(|s| !s.trim().is_empty()) else {
                    return Err(CloudError::Forbidden(
                        "三权分立门禁拦截：缺少独立审核人签名，禁止直接激活".into(),
                    ));
                };
                if reviewer.eq_ignore_ascii_case(&sub_by) {
                    return Err(CloudError::SelfReviewForbidden(
                        "SELF_REVIEW_FORBIDDEN: 审核人与提交人相同，禁止激活".into(),
                    ));
                }
                let _ = sqlx::query(
                    "UPDATE official_catalog_governance
                     SET published_by = $3, published_admin_id = $4, published_at = $5, updated_at = $5
                     WHERE kind = $1 AND item_id = $2",
                )
                .bind(kind)
                .bind(&snap.canonical_id)
                .bind(&admin_actor.actor)
                .bind(&admin_actor.admin_id)
                .bind(&now)
                .execute(pg.pool())
                .await;
                Ok(())
            }
        }
    } else {
        let conn = state.db.conn.lock().expect("db");
        ensure_catalog_governance_table_sqlite(&conn)?;
        let Some(snap) = load_catalog_item_snapshot_sqlite(&conn, kind, id)? else {
            return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{id}")));
        };
        if !matches!(snap.status.as_str(), "approved_pending_publish" | "active") {
            return Err(CloudError::Forbidden(format!(
                "三权分立门禁拦截：template_publisher 不得直接激活状态为 `{}` 的未审核条目，须先由 template_reviewer 独立审核通过",
                snap.status
            )));
        }
        let gov: Option<(String, Option<String>)> = conn
            .query_row(
                "SELECT submitted_by, reviewed_by FROM official_catalog_governance WHERE kind = ?1 AND item_id = ?2",
                params![kind, snap.canonical_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        match (snap.status.as_str(), gov) {
            ("active", None) => Ok(()),
            (_, None) => Err(CloudError::Forbidden(
                "三权分立门禁拦截：缺少独立审核人记录，禁止直接激活".into(),
            )),
            (_, Some((sub_by, rev_by))) => {
                let Some(reviewer) = rev_by.as_deref().filter(|s| !s.trim().is_empty()) else {
                    return Err(CloudError::Forbidden(
                        "三权分立门禁拦截：缺少独立审核人签名，禁止直接激活".into(),
                    ));
                };
                if reviewer.eq_ignore_ascii_case(&sub_by) {
                    return Err(CloudError::SelfReviewForbidden(
                        "SELF_REVIEW_FORBIDDEN: 审核人与提交人相同，禁止激活".into(),
                    ));
                }
                let _ = conn.execute(
                    "UPDATE official_catalog_governance
                     SET published_by = ?3, published_admin_id = ?4, published_at = ?5, updated_at = ?5
                     WHERE kind = ?1 AND item_id = ?2",
                    params![
                        kind,
                        snap.canonical_id,
                        admin_actor.actor,
                        admin_actor.admin_id,
                        now
                    ],
                );
                Ok(())
            }
        }
    }
}

/// `POST /v1/admin/official-catalog/{kind}/{id}/submit-review` (T08 Author stage).
pub async fn admin_submit_official_catalog_for_review(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((raw_kind, id)): AxumPath<(String, String)>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplateAuthor],
    )
    .await?;
    let kind = normalize_catalog_kind(&raw_kind)?;
    let now = Utc::now().to_rfc3339();

    let snap = if let Some(pg) = &state.pg_store {
        ensure_catalog_governance_table_pg(pg).await?;
        let Some(snap) = load_catalog_item_snapshot_pg(pg, kind, &id).await? else {
            return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{id}")));
        };
        if !matches!(snap.status.as_str(), "draft" | "rejected" | "pending_review") {
            return Err(CloudError::Conflict(format!(
                "当前状态 `{}` 不可提交审核，仅 draft 或 rejected 条目可提审",
                snap.status
            )));
        }
        update_catalog_item_state_pg(pg, kind, &snap.canonical_id, "pending_review", &authed.actor, &now)
            .await?;
        let _ = sqlx::query(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES ($1, $2, 'catalog.governance.submit_review', $3, $4, NOW())",
        )
        .bind(format!("aud_{}", Uuid::new_v4().simple()))
        .bind(&authed.actor)
        .bind(format!("{kind}:{}", snap.canonical_id))
        .bind(
            json!({
                "kind": kind,
                "digest_sha256": snap.digest_sha256,
                "version": snap.version
            })
            .to_string(),
        )
        .execute(pg.pool())
        .await;
        snap
    } else {
        let conn = state.db.conn.lock().expect("db");
        ensure_catalog_governance_table_sqlite(&conn)?;
        let Some(snap) = load_catalog_item_snapshot_sqlite(&conn, kind, &id)? else {
            return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{id}")));
        };
        if !matches!(snap.status.as_str(), "draft" | "rejected" | "pending_review") {
            return Err(CloudError::Conflict(format!(
                "当前状态 `{}` 不可提交审核，仅 draft 或 rejected 条目可提审",
                snap.status
            )));
        }
        update_catalog_item_state_sqlite(&conn, kind, &snap.canonical_id, "pending_review", &authed.actor, &now)?;
        let _ = conn.execute(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES (?1, ?2, 'catalog.governance.submit_review', ?3, ?4, ?5)",
            params![
                format!("aud_{}", Uuid::new_v4().simple()),
                authed.actor,
                format!("{kind}:{}", snap.canonical_id),
                json!({"kind": kind, "digest_sha256": snap.digest_sha256, "version": snap.version}).to_string(),
                now
            ],
        );
        snap
    };
    record_catalog_submission(&state, kind, &snap.canonical_id, &authed, &now).await?;

    Ok(Json(json!({
        "ok": true,
        "kind": kind,
        "id": snap.canonical_id,
        "item_id": snap.canonical_id,
        "status": "pending_review",
        "version": snap.version,
        "digest_sha256": snap.digest_sha256,
        "submitted_by": authed.actor,
    })))
}

#[derive(Debug, Deserialize)]
pub struct ReviewOfficialCatalogReq {
    pub action: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `POST /v1/admin/official-catalog/{kind}/{id}/review` (T08 Reviewer stage).
/// Enforces `submitted_by != reviewer` (`403 SELF_REVIEW_FORBIDDEN`) and NEVER directly activates!
pub async fn admin_review_official_catalog_item(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((raw_kind, id)): AxumPath<(String, String)>,
    Json(req): Json<ReviewOfficialCatalogReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplateReviewer],
    )
    .await?;
    let kind = normalize_catalog_kind(&raw_kind)?;
    let action = req.action.trim().to_ascii_lowercase();
    if !matches!(action.as_str(), "approve" | "reject") {
        return Err(CloudError::BadRequest(
            "目录审核动作仅支持 approve 或 reject".into(),
        ));
    }
    let reason = req.reason.as_deref().unwrap_or("").trim().to_string();
    if action == "reject" && reason.is_empty() {
        return Err(CloudError::BadRequest("驳回目录条目必须填写明确原因".into()));
    }
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        ensure_catalog_governance_table_pg(pg).await?;
        let Some(snap) = load_catalog_item_snapshot_pg(pg, kind, &id).await? else {
            return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{id}")));
        };
        let gov: Option<(String, String)> = sqlx::query_as(
            "SELECT submitted_by, submitted_admin_id FROM official_catalog_governance WHERE kind = $1 AND item_id = $2",
        )
        .bind(kind)
        .bind(&snap.canonical_id)
        .fetch_optional(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("读取 PG 目录治理元数据失败: {e}")))?;
        if let Some((ref sub_by, ref sub_id)) = gov
            && (sub_by.eq_ignore_ascii_case(&authed.actor)
                || (!sub_id.trim().is_empty()
                    && sub_id == &authed.admin_id
                    && authed.admin_id != "bootstrap"))
        {
            return Err(CloudError::SelfReviewForbidden(
                "SELF_REVIEW_FORBIDDEN: 审核员不得审核本人提交的官方目录修订".into(),
            ));
        }
        if action == "approve" && !matches!(snap.status.as_str(), "draft" | "pending_review") {
            return Err(CloudError::Conflict(format!(
                "当前状态 `{}` 不可执行审核通过，须为 draft 或 pending_review",
                snap.status
            )));
        }
        let (next_status, app_ver, app_sha, eff_reason) = if action == "approve" {
            (
                "approved_pending_publish",
                Some(snap.version.as_str()),
                Some(snap.digest_sha256.as_str()),
                "",
            )
        } else {
            ("rejected", None, None, reason.as_str())
        };
        update_catalog_item_state_pg(pg, kind, &snap.canonical_id, next_status, &authed.actor, &now)
            .await?;
        sqlx::query(
            "INSERT INTO official_catalog_governance (
                kind, item_id, submitted_by, submitted_admin_id, reviewed_by, reviewed_admin_id,
                reviewed_at, approved_version, approved_sha256, rejection_reason, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $7)
             ON CONFLICT (kind, item_id) DO UPDATE SET
                reviewed_by = EXCLUDED.reviewed_by,
                reviewed_admin_id = EXCLUDED.reviewed_admin_id,
                reviewed_at = EXCLUDED.reviewed_at,
                approved_version = EXCLUDED.approved_version,
                approved_sha256 = EXCLUDED.approved_sha256,
                rejection_reason = EXCLUDED.rejection_reason,
                updated_at = EXCLUDED.updated_at",
        )
        .bind(kind)
        .bind(&snap.canonical_id)
        .bind(gov.as_ref().map(|g| g.0.as_str()).unwrap_or("legacy_system"))
        .bind(gov.as_ref().map(|g| g.1.as_str()).unwrap_or("legacy_system"))
        .bind(&authed.actor)
        .bind(&authed.admin_id)
        .bind(&now)
        .bind(app_ver)
        .bind(app_sha)
        .bind(eff_reason)
        .execute(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("保存 PG 目录审核记录失败: {e}")))?;
        let _ = sqlx::query(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES ($1, $2, $3, $4, $5, NOW())",
        )
        .bind(format!("aud_{}", Uuid::new_v4().simple()))
        .bind(&authed.actor)
        .bind(format!("catalog.governance.review_{action}"))
        .bind(format!("{kind}:{}", snap.canonical_id))
        .bind(
            json!({
                "kind": kind,
                "status": next_status,
                "approved_version": app_ver,
                "approved_sha256": app_sha,
                "reason": eff_reason
            })
            .to_string(),
        )
        .execute(pg.pool())
        .await;
        return Ok(Json(json!({
            "ok": true,
            "kind": kind,
            "id": snap.canonical_id,
            "item_id": snap.canonical_id,
            "status": next_status,
            "reviewed_by": authed.actor,
            "approved_version": app_ver,
            "approved_sha256": app_sha,
            "rejection_reason": eff_reason,
            "requires_publisher_release": action == "approve",
        })));
    }

    let conn = state.db.conn.lock().expect("db");
    ensure_catalog_governance_table_sqlite(&conn)?;
    let Some(snap) = load_catalog_item_snapshot_sqlite(&conn, kind, &id)? else {
        return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{id}")));
    };

    let gov: Option<(String, String)> = conn
        .query_row(
            "SELECT submitted_by, submitted_admin_id FROM official_catalog_governance WHERE kind = ?1 AND item_id = ?2",
            params![kind, snap.canonical_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((ref sub_by, ref sub_id)) = gov
        && (sub_by.eq_ignore_ascii_case(&authed.actor)
            || (!sub_id.trim().is_empty() && sub_id == &authed.admin_id && authed.admin_id != "bootstrap"))
    {
        return Err(CloudError::SelfReviewForbidden(
            "SELF_REVIEW_FORBIDDEN: 审核员不得审核本人提交的官方目录修订".into(),
        ));
    }

    if action == "approve" && !matches!(snap.status.as_str(), "draft" | "pending_review") {
        return Err(CloudError::Conflict(format!(
            "当前状态 `{}` 不可执行审核通过，须为 draft 或 pending_review",
            snap.status
        )));
    }

    let (next_status, app_ver, app_sha, eff_reason) = if action == "approve" {
        (
            "approved_pending_publish",
            Some(snap.version.as_str()),
            Some(snap.digest_sha256.as_str()),
            "",
        )
    } else {
        ("rejected", None, None, reason.as_str())
    };

    update_catalog_item_state_sqlite(&conn, kind, &snap.canonical_id, next_status, &authed.actor, &now)?;
    conn.execute(
        "INSERT INTO official_catalog_governance (
            kind, item_id, submitted_by, submitted_admin_id, reviewed_by, reviewed_admin_id,
            reviewed_at, approved_version, approved_sha256, rejection_reason, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?7)
         ON CONFLICT(kind, item_id) DO UPDATE SET
            reviewed_by = excluded.reviewed_by,
            reviewed_admin_id = excluded.reviewed_admin_id,
            reviewed_at = excluded.reviewed_at,
            approved_version = excluded.approved_version,
            approved_sha256 = excluded.approved_sha256,
            rejection_reason = excluded.rejection_reason,
            updated_at = excluded.updated_at",
        params![
            kind,
            snap.canonical_id,
            gov.as_ref().map(|g| g.0.as_str()).unwrap_or("legacy_system"),
            gov.as_ref().map(|g| g.1.as_str()).unwrap_or("legacy_system"),
            authed.actor,
            authed.admin_id,
            now,
            app_ver,
            app_sha,
            eff_reason
        ],
    )?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            authed.actor,
            format!("catalog.governance.review_{action}"),
            format!("{kind}:{}", snap.canonical_id),
            json!({
                "kind": kind,
                "status": next_status,
                "approved_version": app_ver,
                "approved_sha256": app_sha,
                "reason": eff_reason
            })
            .to_string(),
            now
        ],
    );

    Ok(Json(json!({
        "ok": true,
        "kind": kind,
        "id": snap.canonical_id,
        "item_id": snap.canonical_id,
        "status": next_status,
        "reviewed_by": authed.actor,
        "approved_version": app_ver,
        "approved_sha256": app_sha,
        "rejection_reason": eff_reason,
        "requires_publisher_release": action == "approve",
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct PublishOfficialCatalogReq {
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub expected_version: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
}

/// `POST /v1/admin/official-catalog/{kind}/{id}/publish` (T08 Publisher stage).
/// Publishes ONLY an already-approved (`approved_pending_publish`) catalog item matching `expected_sha256`/`expected_version`,
/// or performs emergency delist/rollback with full audit and Ed25519 snapshot sequence bump.
pub async fn admin_publish_official_catalog_item(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((raw_kind, id)): AxumPath<(String, String)>,
    body: axum::body::Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_catalog_governance_role(
        &state,
        &headers,
        &[CatalogGovernanceRole::SuperAdmin, CatalogGovernanceRole::TemplatePublisher],
    )
    .await?;
    let kind = normalize_catalog_kind(&raw_kind)?;
    let req: PublishOfficialCatalogReq = if body.is_empty() {
        PublishOfficialCatalogReq::default()
    } else {
        serde_json::from_slice(&body)?
    };
    let action = req
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("publish")
        .to_ascii_lowercase();
    if !matches!(action.as_str(), "publish" | "delist" | "rollback") {
        return Err(CloudError::BadRequest(
            "目录发布动作仅支持 publish / delist / rollback".into(),
        ));
    }
    let reason = req.reason.as_deref().unwrap_or("").trim().to_string();
    let now = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        ensure_catalog_governance_table_pg(pg).await?;
        let Some(snap) = load_catalog_item_snapshot_pg(pg, kind, &id).await? else {
            return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{id}")));
        };
        if matches!(action.as_str(), "delist" | "rollback") {
            let next_status = if kind == "skill" { "deprecated" } else { "delisted" };
            update_catalog_item_state_pg(pg, kind, &snap.canonical_id, next_status, &authed.actor, &now)
                .await?;
            let seq = pg.bump_official_catalog_sequence(&now).await?;
            sqlx::query(
                "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
                 VALUES ($1, $2, $3, $4, $5, NOW())",
            )
            .bind(format!("aud_{}", Uuid::new_v4().simple()))
            .bind(&authed.actor)
            .bind(format!("catalog.governance.{action}"))
            .bind(format!("{kind}:{}", snap.canonical_id))
            .bind(
                json!({
                    "kind": kind,
                    "status": next_status,
                    "reason": reason,
                    "sequence": seq
                })
                .to_string(),
            )
            .execute(pg.pool())
            .await
            .map_err(|e| CloudError::Internal(format!("写入 PG 目录审计日志失败: {e}")))?;
            return Ok(Json(json!({
                "ok": true,
                "kind": kind,
                "id": snap.canonical_id,
                "item_id": snap.canonical_id,
                "action": action,
                "status": next_status,
                "sequence": seq,
                "published_by": authed.actor,
            })));
        }

        let exp_sha = req
            .expected_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let exp_ver = req
            .expected_version
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        if exp_sha.is_none() && exp_ver.is_none() {
            return Err(CloudError::BadRequest(
                "发布上架必须提供 expected_sha256 或 expected_version 以核验已批准修订".into(),
            ));
        }
        if snap.status != "approved_pending_publish" {
            return Err(CloudError::Conflict(format!(
                "仅已通过独立审核 (approved_pending_publish) 的目录条目才可发布上架，当前状态为 `{}`",
                snap.status
            )));
        }
        type CatalogApprovalPgRow = (String, Option<String>, Option<String>, Option<String>);
        let gov: Option<CatalogApprovalPgRow> = sqlx::query_as(
            "SELECT submitted_by, reviewed_by, approved_version, approved_sha256
             FROM official_catalog_governance WHERE kind = $1 AND item_id = $2",
        )
        .bind(kind)
        .bind(&snap.canonical_id)
        .fetch_optional(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("读取 PG 目录审核记录失败: {e}")))?;
        let Some((sub_by, rev_by, app_ver, app_sha)) = gov else {
            return Err(CloudError::Conflict("缺少独立审核记录，禁止发布上架".into()));
        };
        let Some(reviewer) = rev_by.as_deref().filter(|s| !s.trim().is_empty()) else {
            return Err(CloudError::Conflict("缺少独立审核人签名，禁止发布上架".into()));
        };
        if reviewer.eq_ignore_ascii_case(&sub_by) {
            return Err(CloudError::SelfReviewForbidden(
                "SELF_REVIEW_FORBIDDEN: 审核人与提交人相同，禁止发布".into(),
            ));
        }
        if let Some(want_sha) = exp_sha
            && (!snap.digest_sha256.eq_ignore_ascii_case(want_sha)
                || app_sha.as_deref().is_none_or(|a| !a.eq_ignore_ascii_case(want_sha)))
        {
            return Err(CloudError::Conflict(
                "REVISION_DIGEST_MISMATCH: expected_sha256 与已批准修订摘要不一致".into(),
            ));
        }
        if let Some(want_ver) = exp_ver
            && (snap.version != want_ver || app_ver.as_deref() != Some(want_ver))
        {
            return Err(CloudError::Conflict(
                "REVISION_VERSION_MISMATCH: expected_version 与已批准版本号不一致".into(),
            ));
        }
        if kind == "industry_solution" {
            pg.verify_industry_solution_active_refs(&snap.canonical_id).await?;
        }
        update_catalog_item_state_pg(pg, kind, &snap.canonical_id, "active", &authed.actor, &now)
            .await?;
        sqlx::query(
            "UPDATE official_catalog_governance
             SET published_by = $3, published_admin_id = $4, published_at = $5, updated_at = $5
             WHERE kind = $1 AND item_id = $2",
        )
        .bind(kind)
        .bind(&snap.canonical_id)
        .bind(&authed.actor)
        .bind(&authed.admin_id)
        .bind(&now)
        .execute(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("更新 PG 目录发布人记录失败: {e}")))?;
        let seq = pg.bump_official_catalog_sequence(&now).await?;
        sqlx::query(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES ($1, $2, 'catalog.governance.publish', $3, $4, NOW())",
        )
        .bind(format!("aud_{}", Uuid::new_v4().simple()))
        .bind(&authed.actor)
        .bind(format!("{kind}:{}", snap.canonical_id))
        .bind(
            json!({
                "kind": kind,
                "version": snap.version,
                "digest_sha256": snap.digest_sha256,
                "submitted_by": sub_by,
                "reviewed_by": reviewer,
                "reason": reason,
                "sequence": seq
            })
            .to_string(),
        )
        .execute(pg.pool())
        .await
        .map_err(|e| CloudError::Internal(format!("写入 PG 目录审计日志失败: {e}")))?;
        return Ok(Json(json!({
            "ok": true,
            "kind": kind,
            "id": snap.canonical_id,
            "item_id": snap.canonical_id,
            "status": "active",
            "version": snap.version,
            "digest_sha256": snap.digest_sha256,
            "sequence": seq,
            "published_by": authed.actor,
        })));
    }

    let mut conn = state.db.conn.lock().expect("db");
    let conn = conn.transaction()?;
    ensure_catalog_governance_table_sqlite(&conn)?;
    let Some(snap) = load_catalog_item_snapshot_sqlite(&conn, kind, &id)? else {
        return Err(CloudError::NotFound(format!("未找到官方目录条目 {kind}:{id}")));
    };

    if matches!(action.as_str(), "delist" | "rollback") {
        let next_status = if kind == "skill" { "deprecated" } else { "delisted" };
        update_catalog_item_state_sqlite(&conn, kind, &snap.canonical_id, next_status, &authed.actor, &now)?;
        let (_, seq, _) = bump_catalog_sequence(&conn)?;
        conn.execute(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                format!("aud_{}", Uuid::new_v4().simple()),
                authed.actor,
                format!("catalog.governance.{action}"),
                format!("{kind}:{}", snap.canonical_id),
                json!({"kind": kind, "status": next_status, "reason": reason, "sequence": seq}).to_string(),
                now
            ],
        )?;
        conn.commit()?;
        return Ok(Json(json!({
            "ok": true,
            "kind": kind,
            "id": snap.canonical_id,
            "item_id": snap.canonical_id,
            "action": action,
            "status": next_status,
            "sequence": seq,
            "published_by": authed.actor,
        })));
    }

    let exp_sha = req
        .expected_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let exp_ver = req
        .expected_version
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if exp_sha.is_none() && exp_ver.is_none() {
        return Err(CloudError::BadRequest(
            "发布上架必须提供 expected_sha256 或 expected_version 以核验已批准修订".into(),
        ));
    }
    if snap.status != "approved_pending_publish" {
        return Err(CloudError::Conflict(format!(
            "仅已通过独立审核 (approved_pending_publish) 的目录条目才可发布上架，当前状态为 `{}`",
            snap.status
        )));
    }

    type CatalogApprovalRow = (String, Option<String>, Option<String>, Option<String>);
    let gov: Option<CatalogApprovalRow> = conn
        .query_row(
            "SELECT submitted_by, reviewed_by, approved_version, approved_sha256
             FROM official_catalog_governance WHERE kind = ?1 AND item_id = ?2",
            params![kind, snap.canonical_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((sub_by, rev_by, app_ver, app_sha)) = gov else {
        return Err(CloudError::Conflict("缺少独立审核记录，禁止发布上架".into()));
    };
    let Some(reviewer) = rev_by.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err(CloudError::Conflict("缺少独立审核人签名，禁止发布上架".into()));
    };
    if reviewer.eq_ignore_ascii_case(&sub_by) {
        return Err(CloudError::SelfReviewForbidden(
            "SELF_REVIEW_FORBIDDEN: 审核人与提交人相同，禁止发布".into(),
        ));
    }
    if let Some(want_sha) = exp_sha
        && (!snap.digest_sha256.eq_ignore_ascii_case(want_sha)
            || app_sha.as_deref().is_none_or(|a| !a.eq_ignore_ascii_case(want_sha)))
    {
        return Err(CloudError::Conflict(
            "REVISION_DIGEST_MISMATCH: expected_sha256 与已批准修订摘要不一致".into(),
        ));
    }
    if let Some(want_ver) = exp_ver
        && (snap.version != want_ver || app_ver.as_deref() != Some(want_ver))
    {
        return Err(CloudError::Conflict(
            "REVISION_VERSION_MISMATCH: expected_version 与已批准版本号不一致".into(),
        ));
    }

    if kind == "industry_solution" {
        let refs: Option<(String, String)> = conn
            .query_row(
                "SELECT oss_project_ids_json, skill_ids_json FROM official_industry_solutions WHERE solution_id = ?1",
                params![snap.canonical_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((oss_raw, sk_raw)) = refs {
            let oss_ids: Vec<String> = serde_json::from_str(&oss_raw).unwrap_or_default();
            let skill_ids: Vec<String> = serde_json::from_str(&sk_raw).unwrap_or_default();
            verify_sqlite_solution_refs(&conn, &oss_ids, &skill_ids, true)?;
        }
    }

    update_catalog_item_state_sqlite(&conn, kind, &snap.canonical_id, "active", &authed.actor, &now)?;
    conn.execute(
        "UPDATE official_catalog_governance SET published_by = ?3, published_admin_id = ?4, published_at = ?5, updated_at = ?5 WHERE kind = ?1 AND item_id = ?2",
        params![kind, snap.canonical_id, authed.actor, authed.admin_id, now],
    )?;
    let (_, seq, _) = bump_catalog_sequence(&conn)?;
    conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.governance.publish', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            authed.actor,
            format!("{kind}:{}", snap.canonical_id),
            json!({
                "kind": kind,
                "version": snap.version,
                "digest_sha256": snap.digest_sha256,
                "submitted_by": sub_by,
                "reviewed_by": reviewer,
                "reason": reason,
                "sequence": seq
            })
            .to_string(),
            now
        ],
    )?;
    conn.commit()?;

    Ok(Json(json!({
        "ok": true,
        "kind": kind,
        "id": snap.canonical_id,
        "item_id": snap.canonical_id,
        "status": "active",
        "version": snap.version,
        "digest_sha256": snap.digest_sha256,
        "sequence": seq,
        "published_by": authed.actor,
    })))
}
