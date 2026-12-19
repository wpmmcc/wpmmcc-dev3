-- Phase 3 (T05 / D5): Server-side full search & pagination indexes + PostgreSQL pg_trgm.
-- Adds `templates.updated_at` (backfilled from `created_at`), visibility+recency keyset
-- composite indexes, normalized lower-case lookup indexes, and GIN trigram indexes on
-- `templates`, `official_oss_catalog`, and `official_skill_catalog`.
-- Short 1-2 character CJK queries (e.g. '订单', '工单', '博客') continue to execute
-- accurately via ILIKE while >= 3 char queries leverage the GIN pg_trgm indexes.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

ALTER TABLE templates
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ;

UPDATE templates
    SET updated_at = created_at
    WHERE updated_at IS NULL;

ALTER TABLE templates
    ALTER COLUMN updated_at SET DEFAULT NOW();

ALTER TABLE templates
    ALTER COLUMN updated_at SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_templates_status_vis_updated_id
    ON templates (status, visibility, updated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_templates_status_vis_official_updated_id
    ON templates (status, visibility, is_official DESC, updated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_templates_lower_name
    ON templates (LOWER(name));

CREATE INDEX IF NOT EXISTS idx_templates_lower_slug
    ON templates (LOWER(slug));

CREATE INDEX IF NOT EXISTS idx_templates_name_trgm
    ON templates USING GIN (LOWER(name) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_templates_slug_trgm
    ON templates USING GIN (LOWER(slug) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_templates_description_trgm
    ON templates USING GIN (LOWER(COALESCE(description, '')) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_templates_tags_trgm
    ON templates USING GIN (LOWER(COALESCE(tags_json, '')) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_templates_upstream_url_trgm
    ON templates USING GIN (LOWER(COALESCE(upstream_url, '')) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_official_oss_catalog_name_trgm
    ON official_oss_catalog USING GIN (LOWER(name) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_official_oss_catalog_slug_trgm
    ON official_oss_catalog USING GIN (LOWER(slug) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_official_oss_catalog_desc_trgm
    ON official_oss_catalog USING GIN (LOWER(COALESCE(description, '')) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_official_oss_catalog_tags_trgm
    ON official_oss_catalog USING GIN (LOWER(COALESCE(tags, '')) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_official_skill_catalog_name_trgm
    ON official_skill_catalog USING GIN (LOWER(name) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_official_skill_catalog_slug_trgm
    ON official_skill_catalog USING GIN (LOWER(slug) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_official_skill_catalog_desc_trgm
    ON official_skill_catalog USING GIN (LOWER(COALESCE(description, '')) gin_trgm_ops);

CREATE INDEX IF NOT EXISTS idx_official_skill_catalog_publisher_trgm
    ON official_skill_catalog USING GIN (LOWER(COALESCE(publisher, '')) gin_trgm_ops);
