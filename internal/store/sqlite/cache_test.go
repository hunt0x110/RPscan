package sqlite_test

import (
	"context"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

func TestProviderCacheFreshStaleAndExpired(t *testing.T) {
	store := openTestStore(t)
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	store.Now = func() time.Time { return now }
	ctx := context.Background()
	result := contracts.ProviderResult{
		Provider: "wpvulnerability", RetrievedAt: now.Format(time.RFC3339),
		Advisories: []contracts.Advisory{{ProviderRecordID: "adv-1", RawHash: "hash-1"}},
	}
	expires := now.Add(24 * time.Hour).Format(time.RFC3339)
	staleUntil := now.Add(7 * 24 * time.Hour).Format(time.RFC3339)
	if err := store.PutProviderCache(ctx, "key-1", result, expires, staleUntil); err != nil {
		t.Fatal(err)
	}

	got, ok, err := store.GetProviderCache(ctx, "key-1")
	if err != nil || !ok || got.CacheStatus != "fresh" || len(got.Advisories) != 1 {
		t.Fatalf("fresh cache mismatch: ok=%v err=%v result=%+v", ok, err, got)
	}

	now = now.Add(25 * time.Hour)
	got, ok, err = store.GetProviderCache(ctx, "key-1")
	if err != nil || !ok || got.CacheStatus != "stale" {
		t.Fatalf("stale cache mismatch: ok=%v err=%v result=%+v", ok, err, got)
	}

	now = now.Add(8 * 24 * time.Hour)
	if _, ok, err := store.GetProviderCache(ctx, "key-1"); err != nil || ok {
		t.Fatalf("expired cache should be absent: ok=%v err=%v", ok, err)
	}
}

func TestSaveReportRollsBackOnFailure(t *testing.T) {
	store := openTestStore(t)
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	rep := contracts.Report{
		SchemaVersion: "1.0.0",
		Scan: contracts.ScanInfo{
			ID: "scan-atomic", StartedAt: now, Mode: contracts.ModeLocalAudit,
			Status: contracts.ScanComplete, Target: contracts.ReportTarget{Kind: "local", LocalRootLabel: "root"},
		},
		Tool:       contracts.ToolInfo{Name: "rpscan", Version: "0.1.0"},
		Coverage:   []contracts.EngineCoverage{{EngineName: "e", Status: contracts.CoverageExecuted}},
		Components: []contracts.Component{},
		Evidence:   []contracts.Evidence{},
		Findings: []contracts.Finding{{
			ID: "fnd-atomic", Fingerprint: "fp", RuleID: "r", Title: "t", Category: "c",
			Status: contracts.StatusPotential, Severity: contracts.SeverityLow,
			Confidence: contracts.ConfidenceLow, EvidenceIDs: []string{"missing-evidence"},
			Description: "d", FirstSeenAt: now,
		}},
		Errors: []contracts.RunError{},
	}
	if err := store.SaveReport(context.Background(), rep); err == nil {
		t.Fatal("SaveReport unexpectedly succeeded with a missing evidence reference")
	}
	if _, err := store.LoadScan(context.Background(), rep.Scan.ID); err == nil {
		t.Fatal("partially persisted scan remained after a failed transaction")
	}
}

func TestFindingEvidenceForeignKeyIsEnforced(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	scan := contracts.ScanInfo{
		ID: "scan-fk", StartedAt: now, Mode: contracts.ModeLocalAudit,
		Status: contracts.ScanComplete, Target: contracts.ReportTarget{Kind: "local", LocalRootLabel: "root"},
	}
	if err := store.SaveScan(ctx, scan, contracts.ScanSummary{}); err != nil {
		t.Fatal(err)
	}
	finding := contracts.Finding{
		ID: "fnd-bad", Fingerprint: "fp", RuleID: "r", Title: "t", Category: "c",
		Status: contracts.StatusPotential, Severity: contracts.SeverityLow,
		Confidence: contracts.ConfidenceLow, EvidenceIDs: []string{"missing-evidence"},
		Description: "d", FirstSeenAt: now,
	}
	if err := store.SaveFinding(ctx, scan.ID, finding); err == nil {
		t.Fatal("finding linked to a missing evidence row unexpectedly succeeded")
	}
}
