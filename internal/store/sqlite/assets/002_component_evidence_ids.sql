-- Migration 002: preserve component -> evidence references across history reloads.
ALTER TABLE components ADD COLUMN evidence_ids_json TEXT NOT NULL DEFAULT '[]';

INSERT OR IGNORE INTO schema_migrations(version, applied_at)
VALUES (2, strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));
