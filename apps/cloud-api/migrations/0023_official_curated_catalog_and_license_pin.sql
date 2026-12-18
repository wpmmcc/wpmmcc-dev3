-- Official Cloud-Managed Real Open-Source Projects & Agent Skills/MCP/Plugins Catalog
-- + Instance Public-Key Pinning (`activated_org_pubkey_b64`) for License Security.

ALTER TABLE fade_org_instance_licenses
    ADD COLUMN IF NOT EXISTS activated_org_pubkey_b64 TEXT;

CREATE TABLE IF NOT EXISTS official_catalog_meta (
    singleton_id BIGINT PRIMARY KEY CHECK (singleton_id = 1),
    catalog_version TEXT NOT NULL,
    sequence BIGINT NOT NULL DEFAULT 1,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS official_oss_catalog (
    id BIGINT PRIMARY KEY,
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
    default_port BIGINT NOT NULL DEFAULT 3000,
    health_path TEXT NOT NULL DEFAULT '/health',
    license TEXT NOT NULL DEFAULT 'MIT',
    lang TEXT NOT NULL DEFAULT '',
    stars BIGINT NOT NULL DEFAULT 0,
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
    can_publish BOOLEAN NOT NULL DEFAULT TRUE,
    updated_by TEXT NOT NULL DEFAULT 'system',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_official_skill_cat_state
    ON official_skill_catalog (lifecycle_state, primary_category, kind);
