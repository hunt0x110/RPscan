package cli_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hunt0x110/rpscan/internal/buildinfo"
	"github.com/hunt0x110/rpscan/internal/cli"
)

func runCLI(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Main(context.Background(), args, strings.NewReader(""), &stdout, &stderr, false)
	return code, stdout.String(), stderr.String()
}

func TestVersionNeedsNoNetworkAndPrintsProduct(t *testing.T) {
	code, stdout, stderr := runCLI(t, "version")
	if code != cli.ExitOK {
		t.Fatalf("exit = %d, want %d; stderr=%q", code, cli.ExitOK, stderr)
	}
	for _, want := range []string{"RPscan", buildinfo.Version, "report schema"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("version output missing %q:\n%s", want, stdout)
		}
	}
}

func TestSubcommandHelpIsHandledBySubcommand(t *testing.T) {
	for _, command := range []string{"scan", "audit-local", "sources", "validate-report", "scope", "history"} {
		t.Run(command, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, command, "--help")
			if code != cli.ExitOK {
				t.Fatalf("%s --help exit = %d; stderr=%q", command, code, stderr)
			}
			if !strings.Contains(stdout, "Usage") && !strings.Contains(stderr, "Usage") {
				t.Fatalf("%s --help did not print flag usage:\nstdout=%s\nstderr=%s", command, stdout, stderr)
			}
		})
	}
}

func TestScanRejectsStateChangingModeBeforeNetwork(t *testing.T) {
	code, _, stderr := runCLI(t, "scan", "--url", "https://example.test/", "--scope", "missing.yaml", "--mode", "safe-active")
	if code != cli.ExitConfig {
		t.Fatalf("exit = %d, want %d; stderr=%q", code, cli.ExitConfig, stderr)
	}
	if !strings.Contains(stderr, "passive") {
		t.Fatalf("error should explain the passive-only restriction: %q", stderr)
	}
}

func TestCompareClassifiesNewResolvedAndPersistent(t *testing.T) {
	dir := t.TempDir()
	base := filepath.Join(dir, "base.json")
	current := filepath.Join(dir, "current.json")
	baseJSON := `{"schema_version":"1.0.0","findings":[
		{"id":"f1","fingerprint":"fp-fixed","rule_id":"rule-fixed","title":"t","category":"c","status":"potentially_vulnerable","severity":"high"},
		{"id":"f2","fingerprint":"fp-kept","rule_id":"rule-kept","title":"t","category":"c","status":"potentially_vulnerable","severity":"low"}
	]}`
	currentJSON := `{"schema_version":"1.0.0","findings":[
		{"id":"f2","fingerprint":"fp-kept","rule_id":"rule-kept","title":"t","category":"c","status":"potentially_vulnerable","severity":"low"},
		{"id":"f3","fingerprint":"fp-new","rule_id":"rule-new","title":"t","category":"c","status":"potentially_vulnerable","severity":"critical"}
	]}`
	if err := os.WriteFile(base, []byte(baseJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte(currentJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	code, stdout, stderr := runCLI(t, "compare", "--base", base, "--current", current, "--json")
	if code != cli.ExitOK {
		t.Fatalf("exit = %d; stderr=%q", code, stderr)
	}
	for _, want := range []string{"\"new_count\": 1", "\"resolved_count\": 1", "\"persistent_count\": 1"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("compare JSON missing %q:\n%s", want, stdout)
		}
	}
}

func TestCompareRequiresBothReports(t *testing.T) {
	code, _, stderr := runCLI(t, "compare", "--base", "only-base.json")
	if code != cli.ExitConfig {
		t.Fatalf("exit = %d, want %d; stderr=%q", code, cli.ExitConfig, stderr)
	}
}

func TestUnknownCommandReturnsConfigurationError(t *testing.T) {
	code, _, _ := runCLI(t, "does-not-exist")
	if code != cli.ExitConfig {
		t.Fatalf("exit = %d, want %d", code, cli.ExitConfig)
	}
}
