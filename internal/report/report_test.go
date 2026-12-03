package report_test

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/buildinfo"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/report"
)

func validReport() contracts.Report {
	started := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	finished := started.Add(time.Second)
	return contracts.Report{
		SchemaVersion: report.SchemaVersion,
		Scan: contracts.ScanInfo{
			ID: "scan-1", StartedAt: started, FinishedAt: &finished,
			Mode: contracts.ModeRemotePassive, Status: contracts.ScanComplete,
			Target: contracts.ReportTarget{Kind: "remote", Origin: "https://example.test", BasePath: "/"},
		},
		Tool:       contracts.ToolInfo{Name: buildinfo.Name, Version: buildinfo.Version},
		Coverage:   []contracts.EngineCoverage{},
		Components: []contracts.Component{},
		Evidence:   []contracts.Evidence{},
		Findings:   []contracts.Finding{},
		Errors:     []contracts.RunError{},
	}
}

func TestValidateReportAcceptsCompleteReport(t *testing.T) {
	rep := validReport()
	report.Build(&rep)
	if err := report.ValidateReport(rep); err != nil {
		t.Fatalf("ValidateReport() = %v", err)
	}
	var out bytes.Buffer
	if err := (report.JSONReporter{}).Write(context.Background(), rep, &out); err != nil {
		t.Fatal(err)
	}
	if err := report.ValidateReportJSON(out.Bytes()); err != nil {
		t.Fatalf("written JSON does not validate: %v", err)
	}
}

func TestValidateReportRejectsWrongToolIdentity(t *testing.T) {
	rep := validReport()
	rep.Tool.Name = "wp-sentinel"
	report.Build(&rep)
	if err := report.ValidateReport(rep); err == nil {
		t.Fatal("stale product identity unexpectedly validated")
	}
}

func TestValidateReportRejectsUnknownStatus(t *testing.T) {
	raw := []byte(`{"schema_version":"1.0.0","scan":{"id":"s","started_at":"2026-12-02T10:00:00Z","mode":"passive","status":"complete","target":{"kind":"remote"}},"tool":{"name":"rpscan","version":"0.1.0"},"summary":{"requests_to_target":0,"components":0,"findings":0},"coverage":[],"components":[],"evidence":[],"findings":[{"id":"f","rule_id":"r","title":"t","category":"c","status":"definitely_secure","severity":"low","confidence":"high","evidence_ids":[],"description":"d","first_seen_at":"2026-12-02T10:00:00Z"}],"errors":[]}`)
	if err := report.ValidateReportJSON(raw); err == nil {
		t.Fatal("unknown finding status unexpectedly validated")
	}
}

func TestEmbeddedSchemasMatchNormativeCopies(t *testing.T) {
	for _, name := range []string{"report.v1.schema.json", "finding.v1.schema.json", "scope.v1.schema.json"} {
		embedded, err := os.ReadFile("assets/" + name)
		if err != nil {
			t.Fatal(err)
		}
		normative, err := os.ReadFile("../../schemas/" + name)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(embedded, normative) {
			t.Errorf("%s differs from schemas/%s", name, name)
		}
	}
}
