-- Phase 2D-M3 (Decision #21): Organization "Instance License + Account Seats" Commercial Model
-- & Legacy Personal Paywall Retirement.

ALTER TABLE billing_orders DROP CONSTRAINT IF EXISTS billing_orders_sku_check;
ALTER TABLE billing_orders ADD CONSTRAINT billing_orders_sku_check
    CHECK (
        sku IN (
            'org_instance_annual',
            'org_seat_addon',
            'membership_annual_15usd',
            'relay_topup_1tb_3usd',
            'project_modular'
        )
        OR sku LIKE 'org_instance_annual:%'
        OR sku LIKE 'org_seat_addon:%'
        OR sku LIKE 'project_modular:%'
        OR sku LIKE 'traffic_topup_gb:%'
    );

ALTER TABLE fade_org_instance_licenses
    ADD COLUMN IF NOT EXISTS seat_limit INTEGER;
