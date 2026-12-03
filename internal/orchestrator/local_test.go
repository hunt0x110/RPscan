package orchestrator_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/orchestrator"
	"github.com/hunt0x110/rpscan/internal/report"
)

func writeFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func fixtureWordPress(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFile(t, root, "wp-includes/version.php", "<?php\n$wp_version = '6.4.2';\n")
	writeFile(t, root, "wp-content/plugins/demo-plugin/demo-plugin.php", "<?php\n/*\nPlugin Name: Demo Plugin\nVersion: 2.3.4\n*/\n")
	writeFile(t, root, "wp-content/plugins/demo-plugin/lib/helper.php", "<?php\n// helper\n")
	writeFile(t, root, "wp-content/themes/demo-theme/style.css", "/*\nTheme Name: Demo Theme\nVersion: 1.6.0\n*/\n")
	writeFile(t, root, "wp-content/themes/demo-theme/index.php", "<?php\n")
	return root
}

func TestLocalAuditReadsCorePluginAndThemeMetadata(t *testing.T) {
	root := fixtureWordPress(t)
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	rep, err := orchestrator.RunLocal(context.Background(), orchestrator.LocalOptions{
		Root: root, SkipSemgrep: true,
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scan.Status != contracts.ScanComplete {
		t.Fatalf("status = %s", rep.Scan.Status)
	}
	byType := map[contracts.ComponentType]contracts.Component{}
	for _, component := range rep.Components {
		byType[component.Type] = component
	}
	core := byType[contracts.ComponentCore]
	if core.Version != "6.4.2" || core.VersionConfidence != contracts.ConfidenceHigh {
		t.Fatalf("core = %+v", core)
	}
	plugin := byType[contracts.ComponentPlugin]
	if plugin.Version != "2.3.4" || plugin.VersionConfidence != contracts.ConfidenceHigh || plugin.Name != "Demo Plugin" {
		t.Fatalf("plugin metadata = %+v", plugin)
	}
	theme := byType[contracts.ComponentTheme]
	if theme.Version != "1.6.0" || theme.VersionConfidence != contracts.ConfidenceHigh || theme.Name != "Demo Theme" {
		t.Fatalf("theme metadata = %+v", theme)
	}
	if err := report.ValidateReport(rep); err != nil {
		t.Fatalf("local report schema: %v", err)
	}
}

func TestLocalAuditRunsSemgrepAndKeepsCandidatesPotential(t *testing.T) {
	root := fixtureWordPress(t)
	writeFile(t, root, "wp-content/plugins/demo-plugin/demo-plugin.php", `<?php
/*
Plugin Name: Demo Plugin
Version: 2.3.4
*/
echo $_GET['name'];
`)
	rep, err := orchestrator.RunLocal(context.Background(), orchestrator.LocalOptions{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	var status string
	for _, cov := range rep.Coverage {
		if cov.EngineName == "semgrep-local" {
			status = cov.Status
		}
	}
	if status == contracts.CoverageNotAvailable {
		t.Skip("semgrep is not installed; coverage correctly reports not_available")
	}
	if status != contracts.CoverageExecuted {
		t.Fatalf("semgrep coverage = %s", status)
	}
	found := false
	for _, finding := range rep.Findings {
		if finding.RuleID == "rpscan-php-tainted-input-to-output" {
			found = true
			if finding.Status != contracts.StatusPotential {
				t.Fatalf("static finding status = %s, want potentially_vulnerable", finding.Status)
			}
			if len(finding.EvidenceIDs) == 0 {
				t.Fatal("static finding has no evidence")
			}
		}
	}
	if !found {
		t.Fatalf("expected static-analysis finding, got %+v", rep.Findings)
	}
	if err := report.ValidateReport(rep); err != nil {
		t.Fatal(err)
	}
}

func TestLocalAuditSkipsSymlinkEscapingRoot(t *testing.T) {
	root := fixtureWordPress(t)
	outside := t.TempDir()
	writeFile(t, outside, "secret.php", "<?php echo 'outside';\n")
	if err := os.Symlink(filepath.Join(outside, "secret.php"), filepath.Join(root, "escaped.php")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	rep, err := orchestrator.RunLocal(context.Background(), orchestrator.LocalOptions{
		Root: root, SkipSemgrep: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var inventory contracts.EngineCoverage
	for _, cov := range rep.Coverage {
		if cov.EngineName == "local-inventory" {
			inventory = cov
		}
	}
	if inventory.Details["symlink_skips"] != 1 {
		t.Fatalf("symlink skips = %v, want 1", inventory.Details["symlink_skips"])
	}
}
