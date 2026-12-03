package ui_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/hunt0x110/rpscan/internal/ui"
)

func TestBannerWideShowsIdentityAndRealState(t *testing.T) {
	var out bytes.Buffer
	ui.Banner(&out, ui.BannerInfo{
		Version: "0.1.0", Tagline: "Know Your Attack Surface. Validate Your Findings.",
		Schema: "1.0.0", OS: "linux", Arch: "amd64", Mode: "passive / read-only",
		Scope: "scope.yaml · READY", Width: 120, Style: ui.Style{},
		Primary: []ui.SourceStatus{
			{Name: "wpvulnerability", Status: "configured", Detail: "primary advisory source"},
			{Name: "wordpress.org", Status: "configured", Detail: "metadata only"},
		},
		Optional: []ui.SourceStatus{{Name: "semgrep", Status: "configured", Detail: "installed"}},
		Links:    []string{"https://github.com/hunt0x110", "https://x.com/rezhunting"},
	})
	text := out.String()
	for _, want := range []string{
		"RPSCAN", "CYBER OPERATIONS TERMINAL", "Know Your Attack Surface", "v0.1.0",
		"linux/amd64", "1.0.0", "passive / read-only", "scope.yaml", "wpvulnerability",
		"wordpress.org", "semgrep", "github.com/hunt0x110", "AUTHORIZED",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("banner is missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b[") {
		t.Fatal("plain style must not emit ANSI escapes")
	}
}

func TestBannerCompactForNarrowTerminal(t *testing.T) {
	var out bytes.Buffer
	ui.Banner(&out, ui.BannerInfo{
		Version: "0.1.0", Tagline: "Know Your Attack Surface. Validate Your Findings.",
		Schema: "1.0.0", OS: "linux", Arch: "amd64", Mode: "passive", Scope: "not loaded",
		Width: 60, Style: ui.Style{},
		Primary: []ui.SourceStatus{{Name: "wpvulnerability", Status: "configured"}},
	})
	text := out.String()
	if !strings.Contains(text, "RPSCAN") || !strings.Contains(text, "Know Your Attack Surface") {
		t.Fatalf("compact banner missing identity:\n%s", text)
	}
	if strings.Contains(text, "██████╗") {
		t.Fatalf("wide logo should not be used at 60 columns:\n%s", text)
	}
}

func TestMenuRendersGroupedOperationsAndSafetyWarning(t *testing.T) {
	var out bytes.Buffer
	ui.Menu(&out, ui.Style{}, 100, ui.MenuInfo{
		Title: "OPERATIONS CONSOLE",
		Sections: []ui.MenuSection{
			{Title: "REMOTE OPS", Options: []ui.MenuOption{
				{Key: "1", Label: "Passive reconnaissance", Description: "GET/HEAD scan with inventory and advisories.", Tag: "REMOTE"},
				{Key: "2", Label: "Offline reconnaissance", Description: "No provider network calls.", Tag: "OFFLINE"},
			}},
			{Title: "LOCAL OPS", Options: []ui.MenuOption{
				{Key: "3", Label: "Local WordPress audit", Description: "Metadata and Semgrep candidates.", Tag: "LOCAL"},
			}},
		},
		Warning: "AUTHORIZED TARGETS ONLY · PASSIVE GET/HEAD · NOT_DETECTED != SAFE",
		Hint:    "[h] help · [q] exit",
		Prompt:  "Select › ",
	})
	text := out.String()
	for _, want := range []string{"REMOTE OPS", "LOCAL OPS", "Passive reconnaissance", "GET/HEAD scan", "REMOTE", "NOT_DETECTED != SAFE", "[h] help", "Select ›"} {
		if !strings.Contains(text, want) {
			t.Errorf("menu missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "\x1b[") {
		t.Fatal("plain style menu emitted ANSI escapes")
	}
}

func TestSummaryRendersEvidenceAndSeverity(t *testing.T) {
	var out bytes.Buffer
	ui.Summary(&out, ui.Style{}, 100, ui.SummaryInfo{
		Title: "OPERATIONS SUMMARY", Status: "complete", Target: "http://127.0.0.1:18080/",
		Mode: "passive", Duration: "0.42s", Requests: 2, Components: 3, Findings: 2,
		Evidence: "7 records · 2/2 findings linked", ReportPath: "report.json", Schema: "1.0.0",
		Severity: map[string]int{"high": 1, "info": 1},
		FindingRows: []ui.SummaryFinding{{
			Severity: "high", Confidence: "medium", Status: "potentially_vulnerable",
			Rule: "rpscan-php-tainted-input-to-output", Title: "User-controlled input may reach output",
		}},
		Coverage: []ui.SummaryCoverage{{Engine: "semgrep-local", Status: "executed", Findings: 1}},
		Warnings: []string{"A version match is not proof of exploitability."},
	})
	text := out.String()
	for _, want := range []string{"OPERATIONS SUMMARY", "complete", "0.42s", "2/2 findings linked", "HIGH", "potentially_vulnerable", "semgrep-local", "not proof", "report.json"} {
		if !strings.Contains(text, want) {
			t.Errorf("summary missing %q:\n%s", want, text)
		}
	}
}

func TestDisplayWidthAndTruncateHandleUnicode(t *testing.T) {
	if got := ui.DisplayWidth("اسکن"); got != 4 {
		t.Fatalf("Persian width = %d, want 4", got)
	}
	if got := ui.DisplayWidth("テスト"); got != 6 {
		t.Fatalf("wide rune width = %d, want 6", got)
	}
	if got := ui.TruncateDisplay("سلام دنیا", 6); ui.DisplayWidth(got) > 6 {
		t.Fatalf("truncate exceeded width: %q", got)
	}
}
