package sqlite

import (
	"context"
	"embed"
	"fmt"
)

// The migration is embedded so the binary can initialize a database anywhere.
// A test asserts it is byte-identical to sql/001_init.sql.
//
//go:embed assets/001_init.sql assets/002_component_evidence_ids.sql
var migrations embed.FS

const currentSchemaVersion = 2

// Migrate applies the append-only migrations in order. Migration 001 is
// idempotent; later migrations add columns and must not be edited after release.
func (s *Store) Migrate(ctx context.Context) error {
	initialSchema, err := migrations.ReadFile("assets/001_init.sql")
	if err != nil {
		return fmt.Errorf("store: read migration 001: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, string(initialSchema)); err != nil {
		return fmt.Errorf("store: apply migration 001: %w", err)
	}
	var version int
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&version); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	if version > currentSchemaVersion {
		return fmt.Errorf("store: database schema version %d is newer than this binary (%d)", version, currentSchemaVersion)
	}
	if version < 2 {
		migration2, err := migrations.ReadFile("assets/002_component_evidence_ids.sql")
		if err != nil {
			return fmt.Errorf("store: read migration 002: %w", err)
		}
		if _, err := s.db.ExecContext(ctx, string(migration2)); err != nil {
			return fmt.Errorf("store: apply migration 002: %w", err)
		}
	}
	if err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&version); err != nil {
		return fmt.Errorf("store: read schema version: %w", err)
	}
	if version != currentSchemaVersion {
		return fmt.Errorf("store: unexpected schema version %d (expected %d)", version, currentSchemaVersion)
	}
	return nil
}

// SchemaVersion returns the applied migration version.
func (s *Store) SchemaVersion(ctx context.Context) (int, error) {
	var v int
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version),0) FROM schema_migrations`).Scan(&v)
	return v, err
}
