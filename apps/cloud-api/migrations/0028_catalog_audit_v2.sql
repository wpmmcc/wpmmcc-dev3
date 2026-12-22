-- First-pass catalog audit results shown next to review-pool rows in the admin console.
-- Advice only: a row here never approves or publishes a catalog item.

CREATE TABLE IF NOT EXISTS official_catalog_audit_v2 (
    resource_id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    ordinal BIGINT NOT NULL,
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
    UNIQUE (source, ordinal)
);

CREATE INDEX IF NOT EXISTS idx_official_catalog_audit_v2_recommendation
    ON official_catalog_audit_v2 (recommendation, source);
