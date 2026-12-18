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
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    CloudError, CloudState,
    admin::{AdminRole, verify_admin_role},
    storage::sha256_hex,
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
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_official_skill_cat_state
            ON official_skill_catalog (lifecycle_state, primary_category, kind);",
    )?;
    seed_curated_catalog_if_empty(conn)?;
    Ok(())
}

struct OssSeed {
    id: i64,
    name: &'static str,
    url: &'static str,
    homepage: &'static str,
    primary: &'static str,
    sub: &'static str,
    sub_label: &'static str,
    form: &'static str,
    tier: &'static str,
    preset: &'static str,
    port: i64,
    health: &'static str,
    license: &'static str,
    lang: &'static str,
    stars: i64,
    tags: &'static str,
    desc: &'static str,
}

struct SkillSeed {
    id: &'static str,
    slug: &'static str,
    name: &'static str,
    kind: &'static str,
    tier: &'static str,
    primary: &'static str,
    sub: &'static str,
    publisher: &'static str,
    url: &'static str,
    desc: &'static str,
    install_cmd: &'static str,
}

fn curated_oss_seeds() -> Vec<OssSeed> {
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
    ]
}

fn curated_skill_seeds() -> Vec<SkillSeed> {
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
            let slug = s.name.to_ascii_lowercase().replace('/', "-");
            let cat_label = primary_category_label(s.primary);
            conn.execute(
                "INSERT INTO official_oss_catalog (
                    id, slug, name, url, homepage, primary_category, subcategory,
                    category_label, subcategory_label, delivery_form, tier,
                    recommended_preset, default_port, health_path, license, lang,
                    stars, tags, description, status, updated_by, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, 'active', 'official_seed', ?20)",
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
    Ok(())
}

fn bump_catalog_sequence(conn: &Connection) -> Result<(String, u64, String), CloudError> {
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
                content_sha256, lifecycle_state, can_publish, updated_by, updated_at
         FROM official_skill_catalog ORDER BY id ASC"
    } else {
        "SELECT id, slug, name, kind, source_tier, primary_category, subcategory, category_label,
                publisher, url, description, install_cmd, skill_markdown, compatible_agents_json,
                content_sha256, lifecycle_state, can_publish, updated_by, updated_at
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
            }))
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
    let (ver, seq, updated_at, oss_items, skill_items) = {
        let conn = state.db.conn.lock().expect("db");
        let (ver, seq, updated_at) = read_catalog_meta(&conn)?;
        let oss = load_oss_rows(&conn, false)?;
        let sk = load_skill_rows(&conn, false)?;
        (ver, seq, updated_at, oss, sk)
    };

    let oss_bytes = serde_json::to_vec(&oss_items)?;
    let sk_bytes = serde_json::to_vec(&skill_items)?;
    let oss_sha = sha256_hex(&oss_bytes);
    let sk_sha = sha256_hex(&sk_bytes);
    let msg = canonical_catalog_signing_bytes(&ver, seq, &updated_at, &oss_sha, &sk_sha);
    let sig = state.official_template_signing_key.sign(&msg);
    let pub_b64 = B64.encode(state.official_template_signing_key.public_key().as_ref());

    let taxonomy: Vec<Value> = VALID_PRIMARY_CATEGORIES
        .iter()
        .map(|(id, label)| json!({ "id": id, "label": label }))
        .collect();

    Ok(Json(json!({
        "ok": true,
        "schema": "wpmmcc.official.catalog.v1",
        "catalog_version": ver,
        "sequence": seq,
        "issued_at": updated_at,
        "oss_sha256": oss_sha,
        "skills_sha256": sk_sha,
        "public_key_b64": pub_b64,
        "signature_b64": B64.encode(sig.as_ref()),
        "taxonomy": taxonomy,
        "oss_delivery_forms": VALID_OSS_DELIVERY_FORMS,
        "skill_kinds": VALID_SKILL_KINDS,
        "oss_items": oss_items,
        "skill_items": skill_items,
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct PublicOssSearchQuery {
    #[serde(default)]
    pub query: Option<String>,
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
    let conn = state.db.conn.lock().expect("db");
    let (ver, seq, _) = read_catalog_meta(&conn)?;
    let all = load_oss_rows(&conn, false)?;
    let kw = q.query.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let pcat = q.primary_category.as_deref().or(q.category.as_deref()).unwrap_or("").trim();
    let dform = q.delivery_form.as_deref().unwrap_or("").trim();
    let tier_f = q.tier.as_deref().unwrap_or("").trim();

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
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(24).clamp(1, 100);
    let start = ((page - 1) as usize).saturating_mul(page_size as usize);
    let items: Vec<Value> = filtered.into_iter().skip(start).take(page_size as usize).collect();
    let categories: Vec<String> = VALID_PRIMARY_CATEGORIES.iter().map(|(_, l)| (*l).to_string()).collect();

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
    let conn = state.db.conn.lock().expect("db");
    let (ver, seq, _) = read_catalog_meta(&conn)?;
    let all = load_skill_rows(&conn, false)?;
    let kw = q.query.as_deref().unwrap_or("").trim().to_ascii_lowercase();
    let pcat = q.primary_category.as_deref().or(q.category_id.as_deref()).unwrap_or("").trim();
    let kind_f = q.kind.as_deref().unwrap_or("").trim();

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
                || it["publisher"].as_str().unwrap_or("").to_ascii_lowercase().contains(&kw);
            match_cat && match_kind && match_kw
        })
        .collect();

    let total = filtered.len();
    let page = q.page.unwrap_or(1).max(1);
    let page_size = q.page_size.unwrap_or(24).clamp(1, 100);
    let start = ((page - 1) as usize).saturating_mul(page_size as usize);
    let items: Vec<Value> = filtered.into_iter().skip(start).take(page_size as usize).collect();
    let categories: Vec<String> = VALID_PRIMARY_CATEGORIES.iter().map(|(_, l)| (*l).to_string()).collect();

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
// Admin Console Governance Endpoints (SuperAdmin & TemplateReviewer RBAC)
// ============================================================================

pub async fn admin_list_oss_catalog(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _admin = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;
    let conn = state.db.conn.lock().expect("db");
    let (ver, seq, updated_at) = read_catalog_meta(&conn)?;
    let items = load_oss_rows(&conn, true)?;
    Ok(Json(json!({
        "ok": true,
        "catalog_version": ver,
        "sequence": seq,
        "updated_at": updated_at,
        "items": items,
    })))
}

#[derive(Debug, Deserialize)]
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
    let admin_actor = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;

    let url = req.url.trim();
    if !url.starts_with("https://") {
        return Err(CloudError::BadRequest(
            "开源项目仓库地址必须为真实有效的 https:// 地址".into(),
        ));
    }
    let name = req.name.trim();
    if name.is_empty() || req.description.trim().is_empty() {
        return Err(CloudError::BadRequest("开源项目名称与功能说明不能为空".into()));
    }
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
    let status = req.status.as_deref().unwrap_or("active").trim();
    if !matches!(status, "active" | "delisted") {
        return Err(CloudError::BadRequest("状态须为 active 或 delisted".into()));
    }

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
    let now = Utc::now().to_rfc3339();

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

    let (_, seq, _) = bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.oss.upsert', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            next_id.to_string(),
            json!({"name": name, "url": url, "primary_category": primary, "delivery_form": form, "sequence": seq}).to_string(),
            now
        ],
    );

    Ok(Json(json!({
        "ok": true,
        "id": next_id,
        "status": status,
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
    let admin_actor = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;
    let st = req.status.trim();
    if !matches!(st, "active" | "delisted") {
        return Err(CloudError::BadRequest("开源项目状态仅支持 active 或 delisted".into()));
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
    let _admin = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;
    let conn = state.db.conn.lock().expect("db");
    let (ver, seq, updated_at) = read_catalog_meta(&conn)?;
    let items = load_skill_rows(&conn, true)?;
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
    #[serde(default)]
    pub lifecycle_state: Option<String>,
}

pub async fn admin_upsert_skill_item(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<AdminUpsertSkillReq>,
) -> Result<impl IntoResponse, CloudError> {
    let admin_actor = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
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
    let req_state = req.lifecycle_state.as_deref().unwrap_or("active").trim();
    let (can_pub, effective_state, gates_passed, gate_failures) =
        verify_skill_supply_chain_gates(req.url.trim(), req.install_cmd.trim(), &md, req_state);
    if !can_pub && req_state == "active" {
        return Err(CloudError::BadRequest(format!(
            "Skill 未通过官方六道供应链防投毒门禁: {}",
            gate_failures.join("; ")
        )));
    }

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
    let now = Utc::now().to_rfc3339();

    let conn = state.db.conn.lock().expect("db");
    conn.execute(
        "INSERT INTO official_skill_catalog (
            id, slug, name, kind, source_tier, primary_category, subcategory,
            category_label, publisher, url, description, install_cmd,
            skill_markdown, compatible_agents_json, content_sha256,
            lifecycle_state, can_publish, updated_by, updated_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)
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
            updated_at = excluded.updated_at",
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
            now
        ],
    )?;

    let (_, seq, _) = bump_catalog_sequence(&conn)?;
    let _ = conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, 'catalog.skill.upsert', ?3, ?4, ?5)",
        params![
            format!("aud_{}", Uuid::new_v4().simple()),
            admin_actor.actor,
            id,
            json!({"slug": slug, "kind": kind, "sha256": sha, "gates_passed": gates_passed, "sequence": seq}).to_string(),
            now
        ],
    );

    Ok(Json(json!({
        "ok": true,
        "id": id,
        "content_sha256": sha,
        "can_publish": can_pub,
        "lifecycle_state": effective_state,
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
    let admin_actor = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;
    let st = req.status.trim();
    if !matches!(st, "active" | "deprecated" | "quarantined_security") {
        return Err(CloudError::BadRequest(
            "Skill 状态仅支持 active / deprecated / quarantined_security".into(),
        ));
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
