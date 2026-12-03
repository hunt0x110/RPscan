// Package sqlite persists scan history, components, evidence, findings, coverage
// and the provider cache in a local SQLite database (no CGO).
package sqlite

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "modernc.org/sqlite"

	"github.com/hunt0x110/rpscan/internal/buildinfo"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/report"
)

// Store is a SQLite-backed implementation of contracts.Store.
type Store struct {
	db   *sql.DB
	Path string
	Now  func() time.Time
}

// Open opens (and creates) the database at path.
func Open(path string) (*Store, error) {
	dsn := path
	if path == ":memory:" {
		// MaxOpenConns(1) keeps one connection and therefore one isolated memory
		// database. Explicit pragmas are required because the file DSN below is
		// not used for this branch.
		dsn = "file::memory:?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)"
	} else {
		dsn = "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", path, err)
	}
	db.SetMaxOpenConns(1)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: ping %s: %w", path, err)
	}
	return &Store{db: db, Path: path, Now: time.Now}, nil
}

func (s *Store) Close() error { return s.db.Close() }

type sqlExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func (s *Store) SaveScan(ctx context.Context, scan contracts.ScanInfo, summary contracts.ScanSummary) error {
	return saveScan(ctx, s.db, scan, summary, nil)
}

func saveScan(ctx context.Context, ex sqlExecer, scan contracts.ScanInfo, summary contracts.ScanSummary, runErrors []contracts.RunError) error {
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return err
	}
	if runErrors == nil {
		runErrors = []contracts.RunError{}
	}
	errorsJSON, err := json.Marshal(runErrors)
	if err != nil {
		return err
	}
	var finished any
	if scan.FinishedAt != nil {
		finished = scan.FinishedAt.UTC().Format(time.RFC3339)
	}
	_, err = ex.ExecContext(ctx, `
INSERT INTO scans (id, schema_version, tool_version, mode, status, target_origin, target_base_path,
  local_root_label, authorization_reference, started_at, finished_at, requests_to_target,
  response_bytes, summary_json, errors_json)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET status=excluded.status, finished_at=excluded.finished_at,
  requests_to_target=excluded.requests_to_target, response_bytes=excluded.response_bytes,
  summary_json=excluded.summary_json, errors_json=excluded.errors_json`,
		scan.ID, report.SchemaVersion, buildinfo.Version, string(scan.Mode), scan.Status,
		scan.Target.Origin, scan.Target.BasePath, scan.Target.LocalRootLabel,
		scan.AuthorizationReference, scan.StartedAt.UTC().Format(time.RFC3339), finished,
		summary.RequestsToTarget, summary.ResponseBytes, string(summaryJSON), string(errorsJSON))
	return wrap(err, "save scan")
}

func (s *Store) SaveComponent(ctx context.Context, scanID string, c contracts.Component) error {
	return saveComponent(ctx, s.db, scanID, c)
}

func saveComponent(ctx context.Context, ex sqlExecer, scanID string, c contracts.Component) error {
	attrs, _ := json.Marshal(c.Attributes)
	lims, _ := json.Marshal(c.Limitations)
	evidenceIDs, _ := json.Marshal(c.EvidenceIDs)
	_, err := ex.ExecContext(ctx, `
INSERT INTO components (id, scan_id, type, slug, name, version, version_confidence,
  version_evidence_kind, installed_state, active_state, attributes_json, limitations_json,
  evidence_ids_json)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, scanID, string(c.Type), nullString(c.Slug), nullString(c.Name), nullString(c.Version),
		string(c.VersionConfidence), c.VersionEvidenceKind, c.InstalledState, c.ActiveState,
		string(attrs), string(lims), string(evidenceIDs))
	return wrap(err, "save component")
}

func (s *Store) SaveEvidence(ctx context.Context, scanID string, e contracts.Evidence) error {
	return saveEvidence(ctx, s.db, scanID, e)
}

func saveEvidence(ctx context.Context, ex sqlExecer, scanID string, e contracts.Evidence) error {
	lims, _ := json.Marshal(e.Limitations)
	_, err := ex.ExecContext(ctx, `
INSERT INTO evidence (id, scan_id, kind, source, observed_at, method, excerpt, excerpt_sha256,
  redaction_applied, integrity_hash, limitations_json)
VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
		e.ID, scanID, string(e.Kind), e.Source, e.ObservedAt.UTC().Format(time.RFC3339), e.Method,
		nullString(e.Excerpt), nullString(e.ExcerptSHA256), boolInt(e.RedactionApplied),
		nullString(e.IntegrityHash), string(lims))
	return wrap(err, "save evidence")
}

func (s *Store) SaveFinding(ctx context.Context, scanID string, f contracts.Finding) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err, "begin finding tx")
	}
	defer tx.Rollback()
	if err := saveFinding(ctx, tx, scanID, f); err != nil {
		return err
	}
	return wrap(tx.Commit(), "commit finding")
}

func saveFinding(ctx context.Context, ex sqlExecer, scanID string, f contracts.Finding) error {
	rem, _ := json.Marshal(f.Remediation)
	lims, _ := json.Marshal(f.Limitations)
	adv, _ := json.Marshal(f.AdvisoryIDs)
	meta, _ := json.Marshal(f.Metadata)
	_, err := ex.ExecContext(ctx, `
INSERT INTO findings (id, scan_id, component_id, fingerprint, rule_id, title, category, status,
  severity, confidence, description, remediation_json, limitations_json, advisory_ids_json,
  metadata_json, first_seen_at)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		f.ID, scanID, nullString(f.ComponentID), f.Fingerprint, f.RuleID, f.Title, f.Category,
		string(f.Status), string(f.Severity), string(f.Confidence), f.Description,
		string(rem), string(lims), string(adv), string(meta),
		f.FirstSeenAt.UTC().Format(time.RFC3339))
	if err != nil {
		return wrap(err, "save finding")
	}
	for _, eid := range f.EvidenceIDs {
		if _, err := ex.ExecContext(ctx,
			`INSERT OR IGNORE INTO finding_evidence (finding_id, evidence_id) VALUES (?,?)`,
			f.ID, eid); err != nil {
			return wrap(err, "link finding evidence")
		}
	}
	return nil
}

func (s *Store) SaveCoverage(ctx context.Context, scanID string, c contracts.EngineCoverage) error {
	return saveCoverage(ctx, s.db, scanID, c)
}

func saveCoverage(ctx context.Context, ex sqlExecer, scanID string, c contracts.EngineCoverage) error {
	details, _ := json.Marshal(c.Details)
	_, err := ex.ExecContext(ctx, `
INSERT INTO engine_coverage (id, scan_id, engine_name, engine_version, status, findings_count,
  error_code, error_message_redacted, details_json)
VALUES (?,?,?,?,?,?,?,?,?)`,
		scanID+"-"+c.EngineName, scanID, c.EngineName, nullString(c.Version), c.Status,
		c.Findings, nullString(c.ErrorCode), nullString(c.ErrorMessage), string(details))
	return wrap(err, "save coverage")
}

// SaveReport writes a complete scan in a single transaction. A failure at any
// point leaves no partially persisted history behind.
func (s *Store) SaveReport(ctx context.Context, rep contracts.Report) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return wrap(err, "begin report transaction")
	}
	defer tx.Rollback()
	if err := saveScan(ctx, tx, rep.Scan, rep.Summary, rep.Errors); err != nil {
		return err
	}
	for _, component := range rep.Components {
		if err := saveComponent(ctx, tx, rep.Scan.ID, component); err != nil {
			return err
		}
	}
	for _, item := range rep.Evidence {
		if err := saveEvidence(ctx, tx, rep.Scan.ID, item); err != nil {
			return err
		}
	}
	for _, finding := range rep.Findings {
		if err := saveFinding(ctx, tx, rep.Scan.ID, finding); err != nil {
			return err
		}
	}
	for _, coverage := range rep.Coverage {
		if err := saveCoverage(ctx, tx, rep.Scan.ID, coverage); err != nil {
			return err
		}
	}
	return wrap(tx.Commit(), "commit report")
}

func (s *Store) GetProviderCache(ctx context.Context, key string) (contracts.ProviderResult, bool, error) {
	var raw, expiresAt, staleUntil string
	err := s.db.QueryRowContext(ctx,
		`SELECT normalized_json, expires_at, stale_until FROM provider_cache WHERE cache_key = ?`,
		key).Scan(&raw, &expiresAt, &staleUntil)
	if err == sql.ErrNoRows {
		return contracts.ProviderResult{}, false, nil
	}
	if err != nil {
		return contracts.ProviderResult{}, false, wrap(err, "read provider cache")
	}
	var res contracts.ProviderResult
	if err := json.Unmarshal([]byte(raw), &res); err != nil {
		return contracts.ProviderResult{}, false, wrap(err, "decode provider cache")
	}
	now := s.Now().UTC()
	exp, err1 := time.Parse(time.RFC3339, expiresAt)
	stale, err2 := time.Parse(time.RFC3339, staleUntil)
	switch {
	case err1 != nil || err2 != nil:
		return contracts.ProviderResult{}, false, fmt.Errorf("store: corrupt cache timestamps")
	case now.Before(exp):
		res.CacheStatus = "fresh"
	case now.Before(stale):
		res.CacheStatus = "stale"
	default:
		return contracts.ProviderResult{}, false, nil
	}
	return res, true, nil
}

func (s *Store) PutProviderCache(ctx context.Context, key string, result contracts.ProviderResult, expiresAt, staleUntil string) error {
	stored := result
	stored.CacheStatus = "miss"
	raw, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO provider_cache (cache_key, provider, component_type, component_slug, component_version,
  schema_version, fetched_at, provider_updated_at, expires_at, stale_until, raw_hash, normalized_json)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
ON CONFLICT(cache_key) DO UPDATE SET fetched_at=excluded.fetched_at, expires_at=excluded.expires_at,
  stale_until=excluded.stale_until, normalized_json=excluded.normalized_json, raw_hash=excluded.raw_hash`,
		key, stored.Provider, "", "", "", "1.13.0",
		stored.RetrievedAt, nullString(stored.ProviderUpdated), expiresAt, staleUntil,
		cacheHash(stored), string(raw))
	return wrap(err, "write provider cache")
}

func cacheHash(r contracts.ProviderResult) string {
	h := fmt.Sprintf("%x", len(r.Advisories))
	if len(r.Advisories) > 0 {
		h = r.Advisories[0].RawHash
	}
	return h
}

// ScanRecord is a row in the history listing.
type ScanRecord struct {
	ID         string
	Mode       string
	Status     string
	Target     string
	StartedAt  string
	Findings   int
	Components int
}

// ListScans returns the most recent scans.
func (s *Store) ListScans(ctx context.Context, limit int) ([]ScanRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT s.id, s.mode, s.status, COALESCE(s.target_origin, s.local_root_label, ''), s.started_at,
  (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id),
  (SELECT COUNT(*) FROM components c WHERE c.scan_id = s.id)
FROM scans s ORDER BY s.started_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, wrap(err, "list scans")
	}
	defer rows.Close()
	var out []ScanRecord
	for rows.Next() {
		var r ScanRecord
		if err := rows.Scan(&r.ID, &r.Mode, &r.Status, &r.Target, &r.StartedAt, &r.Findings, &r.Components); err != nil {
			return nil, wrap(err, "scan row")
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// LoadScan reconstructs a complete report from persisted history. Corrupt JSON
// or inconsistent rows are errors; they are never silently presented as a
// clean scan.
func (s *Store) LoadScan(ctx context.Context, id string) (contracts.Report, error) {
	var rep contracts.Report
	var schemaVersion, toolVersion, mode, status string
	var origin, basePath, rootLabel, authRef sql.NullString
	var startedAt, finishedAt, summaryJSON, errorsJSON sql.NullString
	var requestsToTarget, responseBytes int64
	err := s.db.QueryRowContext(ctx, `
SELECT schema_version, tool_version, mode, status, target_origin, target_base_path,
       local_root_label, authorization_reference, started_at, finished_at,
       requests_to_target, response_bytes, summary_json, errors_json
FROM scans WHERE id = ?`, id).Scan(
		&schemaVersion, &toolVersion, &mode, &status, &origin, &basePath,
		&rootLabel, &authRef, &startedAt, &finishedAt, &requestsToTarget,
		&responseBytes, &summaryJSON, &errorsJSON)
	if err == sql.ErrNoRows {
		return rep, fmt.Errorf("store: scan %q not found", id)
	}
	if err != nil {
		return rep, wrap(err, "load scan")
	}
	started, err := time.Parse(time.RFC3339, startedAt.String)
	if err != nil {
		return rep, wrap(err, "parse scan started_at")
	}
	rep.SchemaVersion = schemaVersion
	rep.Tool = contracts.ToolInfo{Name: buildinfo.Name, Version: toolVersion}
	rep.Scan = contracts.ScanInfo{
		ID:                     id,
		StartedAt:              started,
		Mode:                   contracts.Mode(mode),
		Status:                 status,
		AuthorizationReference: authRef.String,
		Target: contracts.ReportTarget{
			Kind:           map[bool]string{true: "remote", false: "local"}[mode == string(contracts.ModeRemotePassive)],
			Origin:         origin.String,
			BasePath:       basePath.String,
			LocalRootLabel: rootLabel.String,
		},
	}
	if finishedAt.Valid && finishedAt.String != "" {
		parsed, err := time.Parse(time.RFC3339, finishedAt.String)
		if err != nil {
			return rep, wrap(err, "parse scan finished_at")
		}
		rep.Scan.FinishedAt = &parsed
	}
	rep.Summary.RequestsToTarget = int(requestsToTarget)
	rep.Summary.ResponseBytes = responseBytes
	if summaryJSON.Valid && summaryJSON.String != "" {
		if err := json.Unmarshal([]byte(summaryJSON.String), &rep.Summary); err != nil {
			return rep, wrap(err, "decode summary")
		}
	}
	if errorsJSON.Valid && errorsJSON.String != "" {
		if err := json.Unmarshal([]byte(errorsJSON.String), &rep.Errors); err != nil {
			return rep, wrap(err, "decode errors")
		}
	}

	componentRows, err := s.db.QueryContext(ctx, `
SELECT id, type, COALESCE(slug, ''), COALESCE(name, ''), COALESCE(version, ''),
       version_confidence, version_evidence_kind, installed_state, active_state,
       COALESCE(attributes_json, '{}'), COALESCE(limitations_json, '[]'),
       COALESCE(evidence_ids_json, '[]')
FROM components WHERE scan_id = ? ORDER BY id`, id)
	if err != nil {
		return rep, wrap(err, "load components")
	}
	for componentRows.Next() {
		var c contracts.Component
		var componentType, confidence, attrs, lims, evidenceIDs string
		if err := componentRows.Scan(&c.ID, &componentType, &c.Slug, &c.Name, &c.Version,
			&confidence, &c.VersionEvidenceKind, &c.InstalledState, &c.ActiveState,
			&attrs, &lims, &evidenceIDs); err != nil {
			componentRows.Close()
			return rep, wrap(err, "scan component")
		}
		c.Type = contracts.ComponentType(componentType)
		c.VersionConfidence = contracts.Confidence(confidence)
		if err := json.Unmarshal([]byte(attrs), &c.Attributes); err != nil {
			componentRows.Close()
			return rep, wrap(err, "decode component attributes")
		}
		if err := json.Unmarshal([]byte(lims), &c.Limitations); err != nil {
			componentRows.Close()
			return rep, wrap(err, "decode component limitations")
		}
		if err := json.Unmarshal([]byte(evidenceIDs), &c.EvidenceIDs); err != nil {
			componentRows.Close()
			return rep, wrap(err, "decode component evidence ids")
		}
		if c.EvidenceIDs == nil {
			c.EvidenceIDs = []string{}
		}
		rep.Components = append(rep.Components, c)
	}
	if err := componentRows.Err(); err != nil {
		componentRows.Close()
		return rep, wrap(err, "iterate components")
	}
	componentRows.Close()

	evidenceRows, err := s.db.QueryContext(ctx, `
SELECT id, kind, source, observed_at, method, COALESCE(excerpt, ''),
       COALESCE(excerpt_sha256, ''), redaction_applied, COALESCE(integrity_hash, ''),
       COALESCE(limitations_json, '[]')
FROM evidence WHERE scan_id = ? ORDER BY id`, id)
	if err != nil {
		return rep, wrap(err, "load evidence")
	}
	for evidenceRows.Next() {
		var e contracts.Evidence
		var kind, observed, redaction, lims string
		if err := evidenceRows.Scan(&e.ID, &kind, &e.Source, &observed, &e.Method,
			&e.Excerpt, &e.ExcerptSHA256, &redaction, &e.IntegrityHash, &lims); err != nil {
			evidenceRows.Close()
			return rep, wrap(err, "scan evidence")
		}
		e.Kind = contracts.EvidenceKind(kind)
		e.ObservedAt, err = time.Parse(time.RFC3339, observed)
		if err != nil {
			evidenceRows.Close()
			return rep, wrap(err, "parse evidence observed_at")
		}
		e.RedactionApplied = redaction == "1" || redaction == "true"
		if err := json.Unmarshal([]byte(lims), &e.Limitations); err != nil {
			evidenceRows.Close()
			return rep, wrap(err, "decode evidence limitations")
		}
		rep.Evidence = append(rep.Evidence, e)
	}
	if err := evidenceRows.Err(); err != nil {
		evidenceRows.Close()
		return rep, wrap(err, "iterate evidence")
	}
	evidenceRows.Close()

	findingRows, err := s.db.QueryContext(ctx, `
SELECT id, COALESCE(component_id, ''), fingerprint, rule_id, title, category, status,
       severity, confidence, description, COALESCE(remediation_json, '[]'),
       COALESCE(limitations_json, '[]'), COALESCE(advisory_ids_json, '[]'),
       COALESCE(metadata_json, '{}'), first_seen_at
FROM findings WHERE scan_id = ? ORDER BY id`, id)
	if err != nil {
		return rep, wrap(err, "load findings")
	}
	for findingRows.Next() {
		var f contracts.Finding
		var statusValue, severity, confidence, firstSeen string
		var remediation, limitations, advisoryIDs, metadata string
		if err := findingRows.Scan(&f.ID, &f.ComponentID, &f.Fingerprint, &f.RuleID, &f.Title,
			&f.Category, &statusValue, &severity, &confidence, &f.Description,
			&remediation, &limitations, &advisoryIDs, &metadata, &firstSeen); err != nil {
			findingRows.Close()
			return rep, wrap(err, "scan finding")
		}
		f.Status = contracts.FindingStatus(statusValue)
		f.Severity = contracts.Severity(severity)
		f.Confidence = contracts.Confidence(confidence)
		f.FirstSeenAt, err = time.Parse(time.RFC3339, firstSeen)
		if err != nil {
			findingRows.Close()
			return rep, wrap(err, "parse finding first_seen_at")
		}
		if err := json.Unmarshal([]byte(remediation), &f.Remediation); err != nil {
			findingRows.Close()
			return rep, wrap(err, "decode finding remediation")
		}
		if err := json.Unmarshal([]byte(limitations), &f.Limitations); err != nil {
			findingRows.Close()
			return rep, wrap(err, "decode finding limitations")
		}
		if err := json.Unmarshal([]byte(advisoryIDs), &f.AdvisoryIDs); err != nil {
			findingRows.Close()
			return rep, wrap(err, "decode finding advisory ids")
		}
		if err := json.Unmarshal([]byte(metadata), &f.Metadata); err != nil {
			findingRows.Close()
			return rep, wrap(err, "decode finding metadata")
		}
		f.EvidenceIDs = []string{}
		rep.Findings = append(rep.Findings, f)
	}
	if err := findingRows.Err(); err != nil {
		findingRows.Close()
		return rep, wrap(err, "iterate findings")
	}
	findingRows.Close()
	for i := range rep.Findings {
		linkRows, err := s.db.QueryContext(ctx,
			`SELECT evidence_id FROM finding_evidence WHERE finding_id = ? ORDER BY evidence_id`,
			rep.Findings[i].ID)
		if err != nil {
			return rep, wrap(err, "load finding evidence links")
		}
		for linkRows.Next() {
			var evidenceID string
			if err := linkRows.Scan(&evidenceID); err != nil {
				linkRows.Close()
				return rep, wrap(err, "scan finding evidence link")
			}
			rep.Findings[i].EvidenceIDs = append(rep.Findings[i].EvidenceIDs, evidenceID)
		}
		if err := linkRows.Err(); err != nil {
			linkRows.Close()
			return rep, wrap(err, "iterate finding evidence links")
		}
		linkRows.Close()
	}

	coverageRows, err := s.db.QueryContext(ctx, `
SELECT engine_name, COALESCE(engine_version, ''), status, findings_count,
       COALESCE(error_code, ''), COALESCE(error_message_redacted, ''), COALESCE(details_json, '{}')
FROM engine_coverage WHERE scan_id = ? ORDER BY engine_name`, id)
	if err != nil {
		return rep, wrap(err, "load coverage")
	}
	for coverageRows.Next() {
		var cov contracts.EngineCoverage
		var details string
		if err := coverageRows.Scan(&cov.EngineName, &cov.Version, &cov.Status, &cov.Findings,
			&cov.ErrorCode, &cov.ErrorMessage, &details); err != nil {
			coverageRows.Close()
			return rep, wrap(err, "scan coverage")
		}
		if err := json.Unmarshal([]byte(details), &cov.Details); err != nil {
			coverageRows.Close()
			return rep, wrap(err, "decode coverage details")
		}
		rep.Coverage = append(rep.Coverage, cov)
	}
	if err := coverageRows.Err(); err != nil {
		coverageRows.Close()
		return rep, wrap(err, "iterate coverage")
	}
	coverageRows.Close()

	rep.Summary.Components = len(rep.Components)
	rep.Summary.Findings = len(rep.Findings)
	if rep.Components == nil {
		rep.Components = []contracts.Component{}
	}
	if rep.Evidence == nil {
		rep.Evidence = []contracts.Evidence{}
	}
	if rep.Findings == nil {
		rep.Findings = []contracts.Finding{}
	}
	if rep.Coverage == nil {
		rep.Coverage = []contracts.EngineCoverage{}
	}
	if rep.Errors == nil {
		rep.Errors = []contracts.RunError{}
	}
	return rep, nil
}

func nullString(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func wrap(err error, what string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("store: %s: %w", what, err)
}
