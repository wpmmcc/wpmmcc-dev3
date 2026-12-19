-- Phase 2B-M1: Official Catalog Review Pool (`fade_catalog_review_v1`),
-- 18 Pre-Seeded Industry Solutions (`official_industry_solutions`),
-- and 39-Platform MCP Connector Registry (`official_mcp_connectors`).

CREATE TABLE IF NOT EXISTS fade_catalog_review_v1 (
    source TEXT NOT NULL,
    ordinal BIGINT NOT NULL,
    original_id TEXT NOT NULL,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    slug TEXT NOT NULL,
    canonical_url TEXT,
    disposition TEXT NOT NULL CHECK (disposition IN ('pending', 'duplicate', 'rejected')),
    reason TEXT NOT NULL,
    matched_source TEXT,
    PRIMARY KEY (source, ordinal)
);

CREATE INDEX IF NOT EXISTS fade_catalog_review_status_v1
    ON fade_catalog_review_v1 (disposition, source);

CREATE TABLE IF NOT EXISTS official_industry_solutions (
    solution_id TEXT PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    industry_key TEXT NOT NULL,
    name TEXT NOT NULL,
    summary TEXT NOT NULL,
    oss_project_ids_json TEXT NOT NULL DEFAULT '[]',
    skill_ids_json TEXT NOT NULL DEFAULT '[]',
    sample_workflow_json TEXT,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('draft', 'active', 'delisted')),
    version TEXT NOT NULL DEFAULT '1.0.0',
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_official_industry_solutions_status
    ON official_industry_solutions (status, industry_key);

CREATE TABLE IF NOT EXISTS official_mcp_connectors (
    platform_id TEXT PRIMARY KEY,
    region TEXT NOT NULL CHECK (region IN ('cn', 'global')),
    display_name TEXT NOT NULL,
    transport_priority TEXT NOT NULL CHECK (transport_priority IN ('official_remote_http', 'self_hosted_container')),
    remote_mcp_url TEXT,
    oauth_pkce_supported BOOLEAN NOT NULL DEFAULT FALSE,
    container_image TEXT,
    auth_kind TEXT NOT NULL,
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'active',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_official_mcp_connectors_region
    ON official_mcp_connectors (region, status);
