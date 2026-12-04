package semgrep_test

import (
	"bytes"
	"os"
	"testing"
)

// TestEmbeddedRulesMatchRepositoryCopy guards the shipped bundle. The binary
// embeds internal/analysis/semgrep/assets/rpscan.yml while the documented and
// semgrep-tested copy lives in rules/semgrep/rpscan.yml. If they drift, the
// binary silently runs different rules than the tested ones.
func TestEmbeddedRulesMatchRepositoryCopy(t *testing.T) {
	embedded, err := os.ReadFile("assets/rpscan.yml")
	if err != nil {
		t.Fatalf("read embedded rules: %v", err)
	}
	repo, err := os.ReadFile("../../../rules/semgrep/rpscan.yml")
	if err != nil {
		t.Fatalf("read repository rules: %v", err)
	}
	if !bytes.Equal(embedded, repo) {
		t.Fatalf("rules drifted: internal/analysis/semgrep/assets/rpscan.yml and rules/semgrep/rpscan.yml differ (%d vs %d bytes)", len(embedded), len(repo))
	}
}
