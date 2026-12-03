-- RPscan MVP: SQLite schema version 1
-- Enable PRAGMA foreign_keys = ON for each connection in application code.

CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('passive', 'local-audit')),
    status TEXT NOT NULL CHECK (status IN ('complete', 'partial', 'failed', 'cancelled')),
    target_origin TEXT,
    target_base_path TEXT,
    local_root_label TEXT,
    authorization_reference TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    requests_to_target INTEGER NOT NULL DEFAULT 0,
    response_bytes INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT NOT NULL DEFAULT '{}',
    errors_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at);
CREATE INDEX IF NOT EXISTS idx_scans_target_origin ON scans(target_origin);

CREATE TABLE IF NOT EXISTS components (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    type TEXT NOT NULL,
    slug TEXT,
    name TEXT,
    version TEXT,
    version_confidence TEXT NOT NULL CHECK (version_confidence IN ('high', 'medium', 'low', 'unknown')),
    version_evidence_kind TEXT NOT NULL,
    installed_state TEXT NOT NULL,
    active_state TEXT NOT NULL,
    attributes_json TEXT NOT NULL DEFAULT '{}',
    limitations_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_components_scan ON components(scan_id);
CREATE INDEX IF NOT EXISTS idx_components_slug ON components(type, slug, version);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    source TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    method TEXT NOT NULL,
    excerpt TEXT,
    excerpt_sha256 TEXT,
    redaction_applied INTEGER NOT NULL CHECK (redaction_applied IN (0, 1)),
    integrity_hash TEXT,
    limitations_json TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_evidence_scan ON evidence(scan_id);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    component_id TEXT REFERENCES components(id) ON DELETE SET NULL,
    fingerprint TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    description TEXT NOT NULL,
    remediation_json TEXT NOT NULL DEFAULT '[]',
    limitations_json TEXT NOT NULL DEFAULT '[]',
    advisory_ids_json TEXT NOT NULL DEFAULT '[]',
    metadata_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);
CREATE INDEX IF NOT EXISTS idx_findings_status_severity ON findings(status, severity);

CREATE TABLE IF NOT EXISTS finding_evidence (
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_id TEXT NOT NULL REFERENCES evidence(id) ON DELETE CASCADE,
    PRIMARY KEY (finding_id, evidence_id)
);

CREATE TABLE IF NOT EXISTS engine_coverage (
    id TEXT PRIMARY KEY,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    engine_name TEXT NOT NULL,
    engine_version TEXT,
    status TEXT NOT NULL CHECK (status IN ('executed', 'skipped', 'not_available', 'failed', 'inconclusive')),
    started_at TEXT,
    finished_at TEXT,
    findings_count INTEGER NOT NULL DEFAULT 0,
    error_code TEXT,
    error_message_redacted TEXT,
    details_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_coverage_scan ON engine_coverage(scan_id);

CREATE TABLE IF NOT EXISTS provider_cache (
    cache_key TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    component_type TEXT NOT NULL,
    component_slug TEXT NOT NULL,
    component_version TEXT NOT NULL DEFAULT '',
    schema_version TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    provider_updated_at TEXT,
    expires_at TEXT NOT NULL,
    stale_until TEXT NOT NULL,
    raw_hash TEXT NOT NULL,
    normalized_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_provider_cache_expiry ON provider_cache(expires_at, stale_until);

CREATE TABLE IF NOT EXISTS advisory_records (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    provider_record_id TEXT NOT NULL,
    component_type TEXT NOT NULL,
    component_slug TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    cvss REAL,
    cve_ids_json TEXT NOT NULL DEFAULT '[]',
    affected_ranges_json TEXT NOT NULL DEFAULT '[]',
    fixed_versions_json TEXT NOT NULL DEFAULT '[]',
    references_json TEXT NOT NULL DEFAULT '[]',
    published_at TEXT,
    provider_updated_at TEXT,
    retrieved_at TEXT NOT NULL,
    source_url TEXT NOT NULL,
    raw_hash TEXT NOT NULL,
    UNIQUE(provider, provider_record_id)
);
CREATE INDEX IF NOT EXISTS idx_advisory_component ON advisory_records(component_type, component_slug);

INSERT OR IGNORE INTO schema_migrations(version, applied_at)
VALUES (1, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
