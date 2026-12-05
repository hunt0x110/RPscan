package semgrep_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hunt0x110/rpscan/internal/analysis/semgrep"
)

// TestLabFixturesSeparateVulnerableFromSafe measures the bundled rules against
// the security-lab plugin fixtures. Ground truth:
//   - rpscan-lab-vuln has SQLi, XSS, unsafe file read and unserialize sinks
//   - rpscan-lab-safe implements the same features with prepare(), esc_html(),
//     a realpath allowlist and json_decode()
//
// The safe plugin must produce zero findings. A regression here means the rules
// cannot tell canonical WordPress hardening apart from real taint flow.
func TestLabFixturesSeparateVulnerableFromSafe(t *testing.T) {
	bin, ok := semgrep.Locate()
	if !ok {
		t.Skip("semgrep is not installed")
	}
	root, err := filepath.Abs("../../../rules/semgrep")
	if err != nil {
		t.Fatal(err)
	}
	plugins, err := filepath.Abs("../../../tests/security-lab/plugins")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(plugins); err != nil {
		t.Skipf("security-lab fixtures are not present: %v", err)
	}
	runner := &semgrep.Runner{Binary: bin, RulesPath: filepath.Join(root, "rpscan.yml")}
	result := runner.Scan(context.Background(), plugins)
	if result.Status != "executed" {
		t.Fatalf("status=%s error=%s", result.Status, result.Error)
	}

	safe, vuln := 0, 0
	rules := map[string]int{}
	for _, f := range result.Findings {
		path := filepath.ToSlash(f.Path)
		switch {
		case strings.Contains(path, "/rpscan-lab-safe/"):
			safe++
			t.Errorf("false positive in safe fixture: %s at %s:%d", f.RuleID, path, f.StartLine)
		case strings.Contains(path, "/rpscan-lab-vuln/"):
			vuln++
			rules[f.RuleID]++
		}
	}
	if safe != 0 {
		t.Fatalf("safe fixture produced %d findings, want 0", safe)
	}
	for _, want := range []string{
		"rpscan-php-tainted-input-to-sql",
		"rpscan-php-tainted-input-to-output",
		"rpscan-php-tainted-input-to-unserialize",
		"rpscan-php-tainted-input-to-command",
		"rpscan-php-tainted-input-to-file-path",
		"rpscan-wp-request-write-without-capability",
	} {
		if rules[want] == 0 {
			t.Errorf("vulnerable fixture did not trigger %s (rules seen: %v)", want, rules)
		}
	}
	if vuln < 5 {
		t.Fatalf("vulnerable fixture produced %d findings, want at least 5", vuln)
	}
}
