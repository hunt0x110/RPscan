package sqlite_test

import (
	"context"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/store/sqlite"
)

func openTestStore(t *testing.T) *sqlite.Store {
	t.Helper()
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestSaveAndReloadScanReport(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()
	started := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	finished := started.Add(2 * time.Second)
	scan := contracts.ScanInfo{
		ID: "scan-test", StartedAt: started, FinishedAt: &finished,
		Mode: contracts.ModeRemotePassive, Status: contracts.ScanComplete,
		Target:                 contracts.ReportTarget{Kind: "remote", Origin: "https://example.test", BasePath: "/"},
		AuthorizationReference: "ticket-1",
	}
	summary := contracts.ScanSummary{RequestsToTarget: 2, ResponseBytes: 512, Components: 1, Findings: 1}
	if err := store.SaveScan(ctx, scan, summary); err != nil {
		t.Fatal(err)
	}
	component := contracts.Component{
		ID: "cmp-1", Type: contracts.ComponentPlugin, Slug: "demo", Version: "1.2.3",
		VersionConfidence: contracts.ConfidenceHigh, VersionEvidenceKind: "local_metadata",
		InstalledState: "confirmed_installed", ActiveState: "active", EvidenceIDs: []string{"ev-1"},
	}
	if err := store.SaveComponent(ctx, scan.ID, component); err != nil {
		t.Fatal(err)
	}
	item := contracts.Evidence{
		ID: "ev-1", Kind: contracts.EvidenceComponent, Source: "https://example.test/",
		ObservedAt: started, Method: "GET", Excerpt: "demo 1.2.3", RedactionApplied: true,
	}
	if err := store.SaveEvidence(ctx, scan.ID, item); err != nil {
		t.Fatal(err)
	}
	finding := contracts.Finding{
		ID: "fnd-1", Fingerprint: "fp-1", RuleID: "rule-1", Title: "Demo finding",
		Category: "test", Status: contracts.StatusPotential, Severity: contracts.SeverityMedium,
		Confidence: contracts.ConfidenceMedium, ComponentID: component.ID,
		EvidenceIDs: []string{item.ID}, AdvisoryIDs: []string{"provider:1"},
		Description: "description", Remediation: []string{"fix it"}, FirstSeenAt: started,
	}
	if err := store.SaveFinding(ctx, scan.ID, finding); err != nil {
		t.Fatal(err)
	}
	coverage := contracts.EngineCoverage{EngineName: "test-engine", Version: "1", Status: contracts.CoverageExecuted, Findings: 1}
	if err := store.SaveCoverage(ctx, scan.ID, coverage); err != nil {
		t.Fatal(err)
	}

	got, err := store.LoadScan(ctx, scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Scan.ID != scan.ID || got.Scan.Status != scan.Status || got.Scan.Mode != scan.Mode {
		t.Fatalf("scan round-trip mismatch: %+v", got.Scan)
	}
	if got.Summary.RequestsToTarget != 2 || got.Summary.ResponseBytes != 512 {
		t.Fatalf("summary round-trip mismatch: %+v", got.Summary)
	}
	if len(got.Components) != 1 || got.Components[0].Slug != "demo" || got.Components[0].EvidenceIDs[0] != "ev-1" {
		t.Fatalf("components round-trip mismatch: %+v", got.Components)
	}
	if len(got.Evidence) != 1 || got.Evidence[0].ID != "ev-1" {
		t.Fatalf("evidence round-trip mismatch: %+v", got.Evidence)
	}
	if len(got.Findings) != 1 || got.Findings[0].ID != "fnd-1" || len(got.Findings[0].EvidenceIDs) != 1 {
		t.Fatalf("findings round-trip mismatch: %+v", got.Findings)
	}
	if len(got.Coverage) != 1 || got.Coverage[0].EngineName != "test-engine" {
		t.Fatalf("coverage round-trip mismatch: %+v", got.Coverage)
	}
}

func TestLoadScanUnknownIDReturnsError(t *testing.T) {
	store := openTestStore(t)
	if _, err := store.LoadScan(context.Background(), "missing"); err == nil {
		t.Fatal("expected an error for an unknown scan id")
	}
}
