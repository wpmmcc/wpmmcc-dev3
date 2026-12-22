-- Tags and license for Skill/MCP/plugin entries. Existing rows stay empty until an editor fills them.

ALTER TABLE official_skill_catalog ADD COLUMN IF NOT EXISTS tags TEXT NOT NULL DEFAULT '';
ALTER TABLE official_skill_catalog ADD COLUMN IF NOT EXISTS license TEXT NOT NULL DEFAULT '';
