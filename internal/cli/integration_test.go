package cli_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hunt0x110/rpscan/internal/cli"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/report"
)

func writeScope(t *testing.T, dir, target string) string {
	t.Helper()
	scope := fmt.Sprintf(`version: 1
engagement:
  name: "cli-fixture"
  authorization_reference: "cli-test"
  expires_at: "2099-01-01T00:00:00Z"
  lab_mode: true
targets:
  - base_url: "%s/"
    allowed_hosts: ["127.0.0.1"]
    allowed_path_prefixes: ["/"]
    max_requests: 10
    max_response_bytes: 2097152
    allow_passive_scan: true
    allow_local_audit: false
policy:
  allow_redirects_same_host: true
  max_redirects: 2
  allow_external_asset_fetch: false
  allow_state_changing_methods: false
  allow_private_targets: true
`, target)
	path := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(path, []byte(scope), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func runCLIWithInput(t *testing.T, input string, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := cli.Main(context.Background(), args, strings.NewReader(input), &stdout, &stderr, false)
	return code, stdout.String(), stderr.String()
}

func TestScanCommandWritesValidPrivateReportAndHistoryReloads(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<meta name="generator" content="WordPress 6.4.2">`)
		case "/wp-json/":
			fmt.Fprint(w, `{"namespaces":["wp/v2"]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	scopePath := writeScope(t, dir, server.URL)
	reportPath := filepath.Join(dir, "report.json")
	dbPath := filepath.Join(dir, "history.db")
	code, stdout, stderr := runCLI(t, "scan",
		"--url", server.URL+"/", "--scope", scopePath, "--out", reportPath,
		"--offline", "--allow-private-targets", "--db", dbPath)
	if code != cli.ExitOK {
		t.Fatalf("scan exit = %d\nstderr=%s\nstdout=%s", code, stderr, stdout)
	}
	info, err := os.Stat(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("report permissions = %o, want 600", info.Mode().Perm())
	}
	data, err := os.ReadFile(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := report.ValidateReportJSON(data); err != nil {
		t.Fatalf("written report invalid: %v", err)
	}
	var rep contracts.Report
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = runCLI(t, "history", "--db", dbPath, "--id", rep.Scan.ID, "--json")
	if code != cli.ExitOK {
		t.Fatalf("history exit = %d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, rep.Scan.ID) {
		t.Fatalf("history did not return persisted scan: %s", stdout)
	}
}

func TestScopeValidateAcceptsFlagsAfterSubcommand(t *testing.T) {
	dir := t.TempDir()
	scopePath := writeScope(t, dir, "http://127.0.0.1:12345")
	code, stdout, stderr := runCLI(t, "scope", "validate", "--scope", scopePath)
	if code != cli.ExitOK {
		t.Fatalf("scope validate exit = %d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "VALID") {
		t.Fatalf("scope validation output = %s", stdout)
	}
}

func TestAuditLocalCommand(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "wp-includes"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "wp-includes", "version.php"), []byte("<?php\n$wp_version = '6.4.2';\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "local.json")
	code, stdout, stderr := runCLI(t, "audit-local", "--path", root, "--out", out, "--no-semgrep", "--db", "none")
	if code != cli.ExitOK {
		t.Fatalf("audit-local exit = %d stderr=%s stdout=%s", code, stderr, stdout)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if err := report.ValidateReportJSON(data); err != nil {
		t.Fatal(err)
	}
}

func TestMenuExitAndSourcesStatus(t *testing.T) {
	code, stdout, stderr := runCLIWithInput(t, "0\n", "menu")
	if code != cli.ExitOK {
		t.Fatalf("menu exit = %d stderr=%s", code, stderr)
	}
	if !strings.Contains(strings.ToLower(stdout), "rpscan") || !strings.Contains(stdout, "Exit") {
		t.Fatalf("menu output incomplete: %s", stdout)
	}
	code, stdout, stderr = runCLI(t, "sources", "status")
	if code != cli.ExitOK {
		t.Fatalf("sources exit = %d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "wpvulnerability") || !strings.Contains(stdout, "wordpress.org") {
		t.Fatalf("sources output incomplete: %s", stdout)
	}
}

func TestMenuDisplaysGroupedOperationsAndRetriesInvalidInput(t *testing.T) {
	code, stdout, stderr := runCLIWithInput(t, "invalid\nq\n", "menu", "--lang", "en")
	if code != cli.ExitOK {
		t.Fatalf("menu exit=%d stderr=%s", code, stderr)
	}
	for _, want := range []string{"REMOTE OPS", "LOCAL OPS", "INTEL", "NOT_DETECTED != SAFE", "Invalid option."} {
		if !strings.Contains(stdout, want) {
			t.Errorf("menu missing %q:\n%s", want, stdout)
		}
	}
}

func TestJSONWithoutCommandDoesNotOpenInteractiveMenu(t *testing.T) {
	code, stdout, _ := runCLI(t, "--json")
	if code != cli.ExitConfig {
		t.Fatalf("--json without command exit=%d, want %d", code, cli.ExitConfig)
	}
	if strings.Contains(stdout, "RPSCAN") || strings.Contains(stdout, "OPERATIONS") {
		t.Fatalf("json mode printed a banner/menu:\n%s", stdout)
	}
	if !json.Valid([]byte(stdout)) {
		t.Fatalf("json mode output is not JSON:\n%s", stdout)
	}
}

func TestScanPrivateTargetPolicyExitsWithPolicyCode(t *testing.T) {
	dir := t.TempDir()
	scopePath := writeScope(t, dir, "http://127.0.0.1:12345")
	out := filepath.Join(dir, "private.json")
	code, _, stderr := runCLI(t, "scan", "--url", "http://127.0.0.1:12345/", "--scope", scopePath,
		"--out", out, "--offline", "--db", "none")
	if code != cli.ExitPolicy {
		t.Fatalf("private target exit=%d, want policy exit %d; stderr=%s", code, cli.ExitPolicy, stderr)
	}
}
