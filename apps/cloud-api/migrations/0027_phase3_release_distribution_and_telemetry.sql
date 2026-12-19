-- Phase 3 Batch 4 (D01 / D02 / D04 / O05):
-- Unified official software release catalog, 3-role software publishing separation
-- (release_builder / release_verifier / release_publisher), atomic CAS channel revisions,
-- byte-range interval-merge delivery telemetry, and privacy-first opt-in personal telemetry.

ALTER TABLE admin_users DROP CONSTRAINT IF EXISTS admin_users_role_check;
ALTER TABLE admin_users ADD CONSTRAINT admin_users_role_check
    CHECK (role IN (
        'super_admin',
        'billing_admin',
        'template_reviewer',
        'release_builder',
        'release_verifier',
        'release_publisher'
    ));

CREATE TABLE IF NOT EXISTS software_releases (
    release_id TEXT PRIMARY KEY,
    component TEXT NOT NULL CHECK (component IN ('desktop_client', 'org_server')),
    version TEXT NOT NULL,
    build_number TEXT NOT NULL,
    git_commit TEXT NOT NULL,
    release_notes TEXT NOT NULL DEFAULT '',
    support_until TEXT,
    compatibility_json TEXT NOT NULL DEFAULT '{}',
    approval_ref TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL,
    created_by_admin_id TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE (component, version)
);
CREATE INDEX IF NOT EXISTS idx_software_releases_component_created
    ON software_releases (component, created_at DESC);

CREATE TABLE IF NOT EXISTS software_artifacts (
    artifact_id TEXT PRIMARY KEY,
    release_id TEXT NOT NULL REFERENCES software_releases(release_id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('installer', 'updater', 'offline_bundle')),
    os TEXT NOT NULL CHECK (os IN ('windows', 'darwin', 'linux')),
    arch TEXT NOT NULL CHECK (arch IN ('x64', 'arm64')),
    package_kind TEXT NOT NULL,
    object_key TEXT NOT NULL,
    filename TEXT NOT NULL DEFAULT '',
    content_type TEXT NOT NULL DEFAULT 'application/octet-stream',
    size_bytes BIGINT NOT NULL,
    sha256 TEXT NOT NULL,
    signature TEXT NOT NULL DEFAULT '',
    signing_key_id TEXT NOT NULL DEFAULT '',
    verification_report_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate', 'verified', 'published', 'revoked')),
    created_by TEXT NOT NULL DEFAULT '',
    created_by_admin_id TEXT NOT NULL DEFAULT '',
    verified_by TEXT,
    verified_by_admin_id TEXT,
    verified_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (release_id, purpose, os, arch, package_kind)
);
CREATE INDEX IF NOT EXISTS idx_software_artifacts_release_status
    ON software_artifacts (release_id, purpose, os, arch, status);

CREATE TABLE IF NOT EXISTS software_channel_revisions (
    revision_id TEXT PRIMARY KEY,
    component TEXT NOT NULL CHECK (component IN ('desktop_client', 'org_server')),
    channel TEXT NOT NULL CHECK (channel IN ('stable', 'preview', 'lts')),
    target_key TEXT NOT NULL,
    revision_seq BIGINT NOT NULL,
    release_id TEXT NOT NULL REFERENCES software_releases(release_id),
    artifact_id TEXT NOT NULL REFERENCES software_artifacts(artifact_id),
    updater_artifact_id TEXT REFERENCES software_artifacts(artifact_id),
    manifest_sha256 TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    previous_revision_seq BIGINT NOT NULL DEFAULT 0,
    published_by TEXT NOT NULL,
    revoked_at TEXT,
    revoke_reason TEXT,
    created_at TEXT NOT NULL,
    UNIQUE (component, channel, target_key, revision_seq)
);
CREATE INDEX IF NOT EXISTS idx_software_channel_rev_lookup
    ON software_channel_revisions (component, channel, target_key, revision_seq DESC);

CREATE TABLE IF NOT EXISTS download_delivery_events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES software_artifacts(artifact_id),
    entity_etag TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'portal',
    status_code INTEGER NOT NULL,
    range_start BIGINT NOT NULL,
    range_end BIGINT NOT NULL,
    total_bytes BIGINT NOT NULL,
    observed_at TEXT NOT NULL,
    day_utc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_download_delivery_events_session
    ON download_delivery_events (session_id, artifact_id, entity_etag);

CREATE TABLE IF NOT EXISTS download_delivery_sessions (
    session_id TEXT NOT NULL,
    artifact_id TEXT NOT NULL REFERENCES software_artifacts(artifact_id),
    entity_etag TEXT NOT NULL,
    total_bytes BIGINT NOT NULL,
    ranges_json TEXT NOT NULL DEFAULT '[]',
    started_at TEXT NOT NULL,
    completed_at TEXT,
    completed_day_utc TEXT,
    PRIMARY KEY (session_id, artifact_id, entity_etag)
);
CREATE INDEX IF NOT EXISTS idx_download_delivery_sessions_artifact
    ON download_delivery_sessions (artifact_id, started_at);

CREATE TABLE IF NOT EXISTS optin_install_events (
    event_id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL CHECK (event_type IN ('verified', 'installed', 'first_launch', 'upgraded')),
    component TEXT NOT NULL CHECK (component IN ('desktop_client', 'org_server')),
    version TEXT NOT NULL,
    platform TEXT NOT NULL,
    day_utc TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_optin_install_events_day
    ON optin_install_events (day_utc, component, version, platform, event_type);

CREATE TABLE IF NOT EXISTS daily_distribution_stats (
    day_utc TEXT NOT NULL,
    component TEXT NOT NULL,
    version TEXT NOT NULL,
    platform TEXT NOT NULL,
    channel TEXT NOT NULL,
    purpose TEXT NOT NULL,
    source TEXT NOT NULL,
    download_requests BIGINT NOT NULL DEFAULT 0,
    delivery_started BIGINT NOT NULL DEFAULT 0,
    delivery_completed_estimated BIGINT NOT NULL DEFAULT 0,
    delivery_errors BIGINT NOT NULL DEFAULT 0,
    delivery_unknown BIGINT NOT NULL DEFAULT 0,
    optin_verified BIGINT NOT NULL DEFAULT 0,
    optin_installed BIGINT NOT NULL DEFAULT 0,
    optin_first_launch BIGINT NOT NULL DEFAULT 0,
    optin_upgraded BIGINT NOT NULL DEFAULT 0,
    telemetry_schema_version TEXT NOT NULL DEFAULT '1.0',
    PRIMARY KEY (day_utc, component, version, platform, channel, purpose, source)
);
CREATE INDEX IF NOT EXISTS idx_daily_distribution_stats_lookup
    ON daily_distribution_stats (day_utc DESC, component, version, platform);
