package semgrep_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hunt0x110/rpscan/internal/analysis/semgrep"
)

func TestBundledRulesMatchPositiveAndNegativeFixtures(t *testing.T) {
	bin, ok := semgrep.Locate()
	if !ok {
		t.Skip("semgrep is not installed; reported as not_available")
	}
	root, err := filepath.Abs("../../../rules/semgrep")
	if err != nil {
		t.Fatal(err)
	}
	rules := filepath.Join(root, "rpscan.yml")
	tests := filepath.Join(root, "tests")
	runner := &semgrep.Runner{Binary: bin, RulesPath: rules}
	result := runner.Scan(context.Background(), tests)
	if result.Status != "executed" {
		t.Fatalf("Semgrep status=%s error=%s", result.Status, result.Error)
	}
	if !result.Available || result.Version == "" || result.RulesHash == "" {
		t.Fatalf("missing provenance: %+v", result)
	}
	want := map[string]bool{
		"rpscan-php-tainted-input-to-output":      false,
		"rpscan-php-tainted-input-to-sql":         false,
		"rpscan-php-tainted-input-to-command":     false,
		"rpscan-php-tainted-input-to-unserialize": false,
	}
	for _, finding := range result.Findings {
		if _, ok := want[finding.RuleID]; ok {
			want[finding.RuleID] = true
		}
	}
	for rule, found := range want {
		if !found {
			t.Errorf("rule %s did not match its positive fixture; findings=%+v", rule, result.Findings)
		}
	}
	if len(result.Findings) != len(want) {
		t.Errorf("findings=%d, want %d (negative controls must not match): %+v", len(result.Findings), len(want), result.Findings)
	}
}

func TestEnsureRulesUsesPrivatePerUserCache(t *testing.T) {
	cacheHome := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", cacheHome)
	runner := &semgrep.Runner{}
	path, hash, err := runner.EnsureRules()
	if err != nil {
		t.Fatal(err)
	}
	if hash == "" {
		t.Fatal("empty rules hash")
	}
	if !strings.HasPrefix(path, cacheHome+string(os.PathSeparator)) {
		t.Fatalf("rules materialized outside private user cache: %s", path)
	}
	fileInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("rules file mode = %o, want 600", fileInfo.Mode().Perm())
	}
	dirInfo, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("rules directory mode = %o, want 700", dirInfo.Mode().Perm())
	}
}

func TestNormalizeKeepsStaticFindingsPotentialAndRelative(t *testing.T) {
	root, err := filepath.Abs("../../../rules/semgrep/tests")
	if err != nil {
		t.Fatal(err)
	}
	absolute := filepath.Join(root, "php-sqli.php")
	candidates, seeds := semgrep.Normalize(root, []semgrep.Finding{{
		RuleID: "rpscan-php-tainted-input-to-sql", Path: absolute,
		StartLine: 4, EndLine: 4, Message: "candidate", Severity: "WARNING", Snippet: `$wpdb->query($_GET['id'])`,
	}}, "1.184.0", "rules-hash")
	if len(candidates) != 1 || len(seeds) != 1 {
		t.Fatalf("candidates=%d seeds=%d", len(candidates), len(seeds))
	}
	if status := candidates[0].Metadata["suggested_status"]; status != "potentially_vulnerable" {
		t.Fatalf("suggested status = %v", status)
	}
	if len(candidates[0].Limitations) == 0 {
		t.Fatal("static candidate must carry an explicit runtime/exploitability limitation")
	}
	if _, err := os.Stat(seeds[0].Source); err == nil && filepath.IsAbs(seeds[0].Source) {
		t.Fatalf("evidence leaked an absolute path: %s", seeds[0].Source)
	}
	if seeds[0].Source != "php-sqli.php" {
		t.Fatalf("relative path = %q", seeds[0].Source)
	}
}

// TestScanFindsFixturesInsideTestsDirectory guards a real regression: Semgrep's
// built-in .semgrepignore defaults skip directories named tests/ when given a
// directory root, which would silently hide code from an audit.
func TestScanFindsFixturesInsideTestsDirectory(t *testing.T) {
	bin, ok := semgrep.Locate()
	if !ok {
		t.Skip("semgrep is not installed")
	}
	root, err := filepath.Abs("../../../rules/semgrep")
	if err != nil {
		t.Fatal(err)
	}
	runner := &semgrep.Runner{Binary: bin, RulesPath: filepath.Join(root, "rpscan.yml")}
	result := runner.Scan(context.Background(), filepath.Join(root, "tests", "php-sqli.php"))
	if result.Status != "executed" || len(result.Findings) != 1 {
		t.Fatalf("explicit fixture file was not scanned: status=%s findings=%d", result.Status, len(result.Findings))
	}
}

// TestScanSkipsSymlinks keeps an audit inside the requested root.
func TestScanSkipsSymlinks(t *testing.T) {
	bin, ok := semgrep.Locate()
	if !ok {
		t.Skip("semgrep is not installed")
	}
	root, err := filepath.Abs("../../../rules/semgrep")
	if err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	target := filepath.Join(outside, "evil.php")
	body, err := os.ReadFile(filepath.Join(root, "tests", "php-sqli.php"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, body, 0o600); err != nil {
		t.Fatal(err)
	}
	scanRoot := t.TempDir()
	if err := os.Symlink(target, filepath.Join(scanRoot, "linked.php")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	runner := &semgrep.Runner{Binary: bin, RulesPath: filepath.Join(root, "rpscan.yml")}
	result := runner.Scan(context.Background(), scanRoot)
	if result.Status != "executed" {
		t.Fatalf("status=%s error=%s", result.Status, result.Error)
	}
	if len(result.Findings) != 0 {
		t.Fatalf("symlinked file outside the root must not be scanned: %+v", result.Findings)
	}
}
