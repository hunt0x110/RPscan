package semgrep_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hunt0x110/rpscan/internal/analysis/semgrep"
)

// TestBundledRulesMatchPositiveAndNegativeFixtures derives expectations from the
// annotations inside rules/semgrep/tests: every `// ruleid:` line must produce a
// finding for that rule and every `// ok:` line must stay clean. The annotations
// are the ground truth, so adding a rule cannot silently skip coverage.
func TestBundledRulesMatchPositiveAndNegativeFixtures(t *testing.T) {
	bin, ok := semgrep.Locate()
	if !ok {
		t.Skip("semgrep is not installed; reported as not_available")
	}
	root, err := filepath.Abs("../../../rules/semgrep")
	if err != nil {
		t.Fatal(err)
	}
	tests := filepath.Join(root, "tests")
	runner := &semgrep.Runner{Binary: bin, RulesPath: filepath.Join(root, "rpscan.yml")}
	result := runner.Scan(context.Background(), tests)
	if result.Status != "executed" {
		t.Fatalf("Semgrep status=%s error=%s", result.Status, result.Error)
	}
	if !result.Available || result.Version == "" || result.RulesHash == "" {
		t.Fatalf("missing provenance: %+v", result)
	}

	got := map[string]bool{}
	for _, finding := range result.Findings {
		got[fmt.Sprintf("%s|%s|%d", finding.RuleID, filepath.Base(finding.Path), finding.StartLine)] = true
	}

	want := 0
	entries, err := os.ReadDir(tests)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".php") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(tests, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			lineNo := i + 1
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "// ruleid:") {
				rule := strings.TrimSpace(strings.TrimPrefix(trimmed, "// ruleid:"))
				want++
				key := fmt.Sprintf("%s|%s|%d", rule, entry.Name(), lineNo+1)
				if !got[key] {
					t.Errorf("annotation %s:%d did not produce %s", entry.Name(), lineNo+1, rule)
				}
				delete(got, key)
				continue
			}
			if strings.HasPrefix(trimmed, "// ok:") {
				rule := strings.TrimSpace(strings.TrimPrefix(trimmed, "// ok:"))
				for key := range got {
					parts := strings.SplitN(key, "|", 3)
					if parts[0] == rule && parts[1] == entry.Name() && parts[2] == fmt.Sprint(lineNo+1) {
						t.Errorf("negative control %s:%d matched %s", entry.Name(), lineNo+1, rule)
					}
				}
			}
		}
	}
	if want == 0 {
		t.Fatal("no // ruleid: annotations found")
	}
	for key := range got {
		t.Errorf("unexpected finding without an annotation: %s", key)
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
