ALTER TABLE shared_project_members
    ADD COLUMN IF NOT EXISTS permissions_json TEXT NOT NULL DEFAULT '["dev","preview"]';

CREATE TABLE IF NOT EXISTS shared_project_entitlements (
    shared_project_id TEXT PRIMARY KEY REFERENCES shared_projects(id) ON DELETE CASCADE,
    seat_limit BIGINT NOT NULL DEFAULT 5,
    permissions_json TEXT NOT NULL DEFAULT '[]',
    last_order_id TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_shared_project_entitlements_order
    ON shared_project_entitlements (last_order_id);

CREATE TABLE IF NOT EXISTS modular_orders_meta (
    order_id TEXT PRIMARY KEY REFERENCES billing_orders(order_id) ON DELETE CASCADE,
    plan_type TEXT NOT NULL,
    shared_project_id TEXT,
    project_name TEXT,
    seat_count BIGINT,
    permissions_json TEXT NOT NULL DEFAULT '[]',
    traffic_gb BIGINT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_modular_orders_meta_project
    ON modular_orders_meta (shared_project_id, plan_type);

-- Startup replays this constraint before 0022, including on databases with instance orders.
ALTER TABLE billing_orders DROP CONSTRAINT IF EXISTS billing_orders_sku_check;
ALTER TABLE billing_orders ADD CONSTRAINT billing_orders_sku_check
    CHECK (
        sku IN ('org_instance_annual', 'membership_annual_15usd', 'relay_topup_1tb_3usd', 'project_modular')
        OR sku LIKE 'org_instance_annual:%'
        OR sku LIKE 'project_modular:%'
        OR sku LIKE 'traffic_topup_gb:%'
    );
