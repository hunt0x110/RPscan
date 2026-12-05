package report_test

import (
	"testing"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/report"
)

func mkFinding(fp, rule, loc, sev string) contracts.Finding {
	f := contracts.Finding{
		ID:          "fnd-" + fp + rule,
		Fingerprint: fp,
		RuleID:      rule,
		Title:       rule,
		Severity:    contracts.Severity(sev),
		Status:      contracts.StatusPotential,
	}
	if loc != "" {
		f.Metadata = map[string]any{"location": loc}
	}
	return f
}

func mkReport(findings ...contracts.Finding) contracts.Report {
	return contracts.Report{
		SchemaVersion: report.SchemaVersion,
		Scan:          contracts.ScanInfo{Target: contracts.ReportTarget{Origin: "example"}},
		Findings:      findings,
	}
}

func TestCompareIdenticalReportsReportsOnlyPersistent(t *testing.T) {
	base := mkReport(
		mkFinding("a", "rule-a", "x.php:1", "high"),
		mkFinding("b", "rule-b", "y.php:2", "medium"),
	)
	current := mkReport(
		mkFinding("a", "rule-a", "x.php:1", "high"),
		mkFinding("b", "rule-b", "y.php:2", "medium"),
	)

	cmp := report.CompareReports(base, current)

	if cmp.NewCount != 0 {
		t.Fatalf("expected 0 new, got %d", cmp.NewCount)
	}
	if cmp.ResolvedCount != 0 {
		t.Fatalf("expected 0 resolved, got %d", cmp.ResolvedCount)
	}
	if cmp.PersistentCount != 2 {
		t.Fatalf("expected 2 persistent, got %d", cmp.PersistentCount)
	}
}

func TestCompareDetectsNewAndResolved(t *testing.T) {
	base := mkReport(
		mkFinding("fixed", "rule-fixed", "fix.php:5", "high"),
		mkFinding("kept", "rule-kept", "keep.php:9", "low"),
	)
	current := mkReport(
		mkFinding("kept", "rule-kept", "keep.php:9", "low"),
		mkFinding("fresh", "rule-fresh", "new.php:3", "critical"),
	)

	cmp := report.CompareReports(base, current)

	if cmp.NewCount != 1 || cmp.New[0].Fingerprint != "fresh" {
		t.Fatalf("expected 1 new finding 'fresh', got %+v", cmp.New)
	}
	if cmp.ResolvedCount != 1 || cmp.Resolved[0].Fingerprint != "fixed" {
		t.Fatalf("expected 1 resolved finding 'fixed', got %+v", cmp.Resolved)
	}
	if cmp.PersistentCount != 1 || cmp.Persistent[0].Fingerprint != "kept" {
		t.Fatalf("expected 1 persistent finding 'kept', got %+v", cmp.Persistent)
	}
}

func TestCompareDeduplicatesIdenticalFindings(t *testing.T) {
	// The same finding appears twice in the current report; it must be counted
	// once and must not be reported as new if it also exists in the base.
	base := mkReport(mkFinding("dup", "rule-dup", "d.php:1", "high"))
	current := mkReport(
		mkFinding("dup", "rule-dup", "d.php:1", "high"),
		mkFinding("dup", "rule-dup", "d.php:1", "high"),
	)

	cmp := report.CompareReports(base, current)

	if cmp.NewCount != 0 {
		t.Fatalf("duplicate finding reported as new: %+v", cmp.New)
	}
	if cmp.PersistentCount != 1 {
		t.Fatalf("expected duplicate to collapse to 1 persistent, got %d", cmp.PersistentCount)
	}
	if cmp.CurrentFindings != 1 {
		t.Fatalf("expected current findings deduplicated to 1, got %d", cmp.CurrentFindings)
	}
}

func TestCompareFallsBackToRuleAndLocationWithoutFingerprint(t *testing.T) {
	base := mkReport(mkFinding("", "rule-x", "same.php:10", "medium"))
	current := mkReport(mkFinding("", "rule-x", "same.php:10", "medium"))

	cmp := report.CompareReports(base, current)

	if cmp.NewCount != 0 || cmp.ResolvedCount != 0 {
		t.Fatalf("expected a no-fingerprint finding with identical rule+location to be persistent, got new=%d resolved=%d", cmp.NewCount, cmp.ResolvedCount)
	}
	if cmp.PersistentCount != 1 {
		t.Fatalf("expected 1 persistent, got %d", cmp.PersistentCount)
	}
}

func TestCompareDifferentLocationWithoutFingerprintIsNew(t *testing.T) {
	base := mkReport(mkFinding("", "rule-x", "a.php:10", "medium"))
	current := mkReport(mkFinding("", "rule-x", "b.php:20", "medium"))

	cmp := report.CompareReports(base, current)

	if cmp.NewCount != 1 || cmp.ResolvedCount != 1 {
		t.Fatalf("expected one new and one resolved for a moved finding, got new=%d resolved=%d", cmp.NewCount, cmp.ResolvedCount)
	}
}
