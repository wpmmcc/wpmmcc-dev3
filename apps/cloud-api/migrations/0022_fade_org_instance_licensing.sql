-- FADE (F08-01 ~ F08-05): Per-Instance Organization Server Licensing, Activation & Renewal Ledger,
-- Client + Org-Server Multi-Arch Release Distribution Catalog, Dual-Approval Public Template Submissions,
-- and Historical Billing Migration Reconciliation.

ALTER TABLE billing_orders DROP CONSTRAINT IF EXISTS billing_orders_sku_check;
ALTER TABLE billing_orders ADD CONSTRAINT billing_orders_sku_check
    CHECK (
        sku IN ('org_instance_annual', 'membership_annual_15usd', 'relay_topup_1tb_3usd', 'project_modular')
        OR sku LIKE 'org_instance_annual:%'
        OR sku LIKE 'project_modular:%'
        OR sku LIKE 'traffic_topup_gb:%'
    );

CREATE TABLE IF NOT EXISTS fade_org_instance_licenses (
    license_id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL REFERENCES billing_orders(order_id) ON DELETE CASCADE,
    buyer_user_id TEXT NOT NULL REFERENCES users(id),
    org_instance_id TEXT NOT NULL UNIQUE,
    plan_sku TEXT NOT NULL DEFAULT 'org_instance_annual',
    status TEXT NOT NULL,
    signed_license_json TEXT NOT NULL,
    activated_at TEXT,
    expires_at TEXT NOT NULL,
    renewed_count BIGINT NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fade_org_inst_buyer
    ON fade_org_instance_licenses (buyer_user_id, status);

CREATE TABLE IF NOT EXISTS fade_org_instance_audit_events (
    event_id TEXT PRIMARY KEY,
    license_id TEXT NOT NULL,
    org_instance_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fade_org_inst_audit_inst
    ON fade_org_instance_audit_events (org_instance_id, created_at);

CREATE TABLE IF NOT EXISTS fade_payment_notification_nonces (
    notification_key TEXT PRIMARY KEY,
    order_id TEXT NOT NULL,
    processed_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fade_public_template_submissions (
    submission_id TEXT PRIMARY KEY,
    org_instance_id TEXT NOT NULL,
    source_org_template_id TEXT NOT NULL,
    name TEXT NOT NULL,
    resource_kind TEXT NOT NULL,
    version TEXT NOT NULL,
    status TEXT NOT NULL,
    bundle_json TEXT NOT NULL,
    org_signature_b64 TEXT NOT NULL,
    org_public_key_b64 TEXT NOT NULL,
    reviewed_by TEXT,
    published_public_template_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
