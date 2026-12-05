package orchestrator_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/orchestrator"
	"github.com/hunt0x110/rpscan/internal/report"
	"github.com/hunt0x110/rpscan/internal/scope"
	"github.com/hunt0x110/rpscan/internal/store/sqlite"
)

const coreAdvisory = `{"error":0,"message":null,"updated":1700000000,"data":{"core":"6.4.2","vulnerability":[{"uuid":"22222222-2222-2222-2222-222222222222","name":"Core test vulnerability","description":"fixture only","source":[{"id":"CVE-2026-0002","link":"https://example.test/core","date":"2026-01-01"}],"impact":[]}]}}`

func TestRunRemoteEndToEndWithFixtureProviders(t *testing.T) {
	var providerCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Query().Get("action") == "plugin_information":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"name":"Demo Plugin","version":"9.9.9","last_updated":"2026-01-01","active_installs":10}`)
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Set-Cookie", "wordpress_logged_in=SUPER_SECRET_COOKIE; Path=/")
			w.Header().Set("X-Powered-By", "PHP/8.2.1")
			fmt.Fprint(w, `<!doctype html><html><head>
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/themes/demo-theme/style.css?ver=1.6.0">
<script src="/wp-content/plugins/demo-plugin/app.js?ver=1.1.0"></script>
</head><body>fixture</body></html>`)
		case r.URL.Path == "/wp-json/":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"name":"fixture","namespaces":["wp/v2"]}`)
		case strings.HasPrefix(r.URL.Path, "/core/"):
			providerCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, coreAdvisory)
		case strings.HasPrefix(r.URL.Path, "/plugin/"), strings.HasPrefix(r.URL.Path, "/theme/"):
			providerCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			identity := "plugin"
			if strings.HasPrefix(r.URL.Path, "/theme/") {
				identity = "theme"
			}
			slug := strings.Trim(strings.TrimPrefix(r.URL.Path, "/"+identity+"/"), "/")
			fmt.Fprintf(w, `{"error":0,"message":null,"updated":1700000000,"data":{"%s":"%s","vulnerability":null}}`, identity, slug)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	u, err := scope.Normalize(server.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	target := &scope.Target{
		BaseURL: server.URL + "/", AllowedHosts: []string{u.Hostname()}, AllowedPrefixes: []string{"/"},
		MaxRequests: 20, MaxResponseBytes: 2 * 1024 * 1024, AllowPassiveScan: true,
	}
	scopeFile := &scope.File{
		Version: 1,
		Engagement: scope.Engagement{
			Name: "fixture", AuthorizationReference: "ticket-fixture",
			ExpiresAt: time.Now().Add(24 * time.Hour), LabMode: true,
		},
		Targets: []scope.Target{*target},
		Policy: scope.Policy{
			AllowRedirectsSameHost: true, MaxRedirects: 3, AllowPrivateTargets: true,
		},
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	rep, err := orchestrator.RunRemote(context.Background(), orchestrator.RemoteOptions{
		Scope: scopeFile, Target: target, URL: u,
		AllowPrivate: true, MaxRequests: 20, MaxResponseBytes: 2 * 1024 * 1024,
		Timeout: 3 * time.Second, TotalTimeout: 20 * time.Second, Concurrency: 2,
		ProviderURL: server.URL, WPOrgURL: server.URL,
		Store: store, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Scan.Status != contracts.ScanComplete {
		t.Fatalf("status=%s errors=%+v coverage=%+v", rep.Scan.Status, rep.Errors, rep.Coverage)
	}
	if providerCalls.Load() < 3 {
		t.Fatalf("provider calls = %d, want core/plugin/theme lookups", providerCalls.Load())
	}
	if rep.Summary.RequestsToTarget < 2 || rep.Summary.Components < 3 {
		t.Fatalf("summary mismatch: %+v", rep.Summary)
	}
	foundAffected := false
	for _, finding := range rep.Findings {
		if finding.Status == contracts.StatusAffectedVersion && strings.Contains(finding.RuleID, "wpvulnerability") {
			foundAffected = true
		}
	}
	if !foundAffected {
		t.Fatalf("no affected_version_match provider finding: %+v", rep.Findings)
	}
	if err := report.ValidateReport(rep); err != nil {
		t.Fatalf("remote report invalid: %v", err)
	}
	encoded, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "SUPER_SECRET_COOKIE") {
		t.Fatal("secret cookie leaked into report")
	}
	loaded, err := store.LoadScan(context.Background(), rep.Scan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Findings) != len(rep.Findings) || len(loaded.Components) != len(rep.Components) {
		t.Fatalf("persisted report mismatch: loaded findings=%d components=%d", len(loaded.Findings), len(loaded.Components))
	}
}

func TestRunRemoteOfflineSkipsProviders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			fmt.Fprint(w, `<meta name="generator" content="WordPress 6.4.2">`)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	u, _ := scope.Normalize(server.URL + "/")
	target := &scope.Target{
		BaseURL: server.URL + "/", AllowedHosts: []string{u.Hostname()}, AllowedPrefixes: []string{"/"},
		MaxRequests: 5, MaxResponseBytes: 4096, AllowPassiveScan: true,
	}
	scopeFile := &scope.File{Version: 1, Engagement: scope.Engagement{
		Name: "fixture", AuthorizationReference: "offline", ExpiresAt: time.Now().Add(time.Hour),
	}, Targets: []scope.Target{*target}, Policy: scope.Policy{MaxRedirects: 1}}
	rep, err := orchestrator.RunRemote(context.Background(), orchestrator.RemoteOptions{
		Scope: scopeFile, Target: target, URL: u, Offline: true, AllowPrivate: true,
		MaxRequests: 5, Timeout: time.Second, TotalTimeout: 5 * time.Second, Concurrency: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, cov := range rep.Coverage {
		if cov.EngineName == "wpvulnerability" && cov.Status != contracts.CoverageSkipped {
			t.Fatalf("offline wpvulnerability coverage = %s", cov.Status)
		}
	}
}

func TestRunRemotePreservesScopeViolationError(t *testing.T) {
	u, err := scope.Normalize("http://127.0.0.1:9/")
	if err != nil {
		t.Fatal(err)
	}
	target := &scope.Target{BaseURL: u.String(), AllowedHosts: []string{"127.0.0.1"}, AllowedPrefixes: []string{"/"}, MaxRequests: 2, MaxResponseBytes: 4096, AllowPassiveScan: true}
	scopeFile := &scope.File{Version: 1, Engagement: scope.Engagement{Name: "policy", AuthorizationReference: "ticket", ExpiresAt: time.Now().Add(time.Hour), LabMode: true}, Targets: []scope.Target{*target}, Policy: scope.Policy{MaxRedirects: 1, AllowPrivateTargets: true}}
	_, err = orchestrator.RunRemote(context.Background(), orchestrator.RemoteOptions{Scope: scopeFile, Target: target, URL: u, Offline: true, MaxRequests: 2, Timeout: time.Second, TotalTimeout: 5 * time.Second})
	if err == nil {
		t.Fatal("expected private-target error")
	}
	var violation *scope.Violation
	if !errors.As(err, &violation) {
		t.Fatalf("error type %T did not preserve scope.Violation: %v", err, err)
	}
}

// TestRemoteWordPressExposureProbes covers the bounded WordPress probes: they
// run only when the target looks like WordPress, and each observation becomes a
// finding without copying response bodies into evidence.
func TestRemoteWordPressExposureProbes(t *testing.T) {
	var paths []string
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><head><meta name="generator" content="WordPress 6.4.2"></head><body><a href="/wp-content/themes/x/style.css">x</a></body></html>`)
		case "/wp-json/":
			fmt.Fprint(w, `{"namespaces":["wp/v2"]}`)
		case "/wp-json/wp/v2/users":
			fmt.Fprint(w, `[{"id":1,"name":"admin","slug":"admin"}]`)
		case "/readme.html":
			fmt.Fprint(w, "<h1>WordPress</h1> Version 6.4.2")
		case "/xmlrpc.php":
			w.WriteHeader(http.StatusMethodNotAllowed)
			fmt.Fprint(w, "XML-RPC server accepts POST requests only.")
		case "/wp-content/debug.log":
			fmt.Fprint(w, "[01-Jan-2026 00:00:00 UTC] PHP Notice: fixture")
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	rep := runFixtureScan(t, server.URL)
	for _, want := range []string{
		"rpscan-rest-users-public",
		"rpscan-readme-public",
		"rpscan-xmlrpc-public",
		"rpscan-debug-log-public",
	} {
		found := false
		for _, finding := range rep.Findings {
			if finding.RuleID == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing finding %s", want)
		}
	}
	if rep.Summary.RequestsToTarget != 6 {
		t.Errorf("requests = %d, want 6 (root, REST index, four probes)", rep.Summary.RequestsToTarget)
	}
	for _, item := range rep.Evidence {
		if strings.Contains(item.Excerpt, "admin") || strings.Contains(item.Excerpt, "PHP Notice") {
			t.Fatalf("evidence leaked response body: %q", item.Excerpt)
		}
	}
	if err := report.ValidateReport(rep); err != nil {
		t.Fatalf("report invalid: %v", err)
	}
}

// TestRemoteSkipsWordPressProbesOnOtherTargets keeps the scanner from spraying
// WordPress paths at unrelated sites.
func TestRemoteSkipsWordPressProbesOnOtherTargets(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/" {
			fmt.Fprint(w, "<html><body>plain site</body></html>")
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	rep := runFixtureScan(t, server.URL)
	if got := hits.Load(); got != 2 {
		t.Fatalf("requests = %d, want 2 (root + REST index only)", got)
	}
	for _, finding := range rep.Findings {
		switch finding.RuleID {
		case "rpscan-rest-users-public", "rpscan-readme-public", "rpscan-xmlrpc-public", "rpscan-debug-log-public":
			t.Fatalf("non-WordPress target produced %s", finding.RuleID)
		}
	}
}

// runFixtureScan executes a minimal passive scan against a fixture server.
func runFixtureScan(t *testing.T, baseURL string) contracts.Report {
	t.Helper()
	u, err := scope.Normalize(baseURL + "/")
	if err != nil {
		t.Fatal(err)
	}
	target := &scope.Target{
		BaseURL: baseURL + "/", AllowedHosts: []string{u.Hostname()}, AllowedPrefixes: []string{"/"},
		MaxRequests: 20, MaxResponseBytes: 2 * 1024 * 1024, AllowPassiveScan: true,
	}
	scopeFile := &scope.File{
		Version: 1,
		Engagement: scope.Engagement{
			Name: "exposure-fixture", AuthorizationReference: "ticket-fixture",
			ExpiresAt: time.Now().Add(24 * time.Hour), LabMode: true,
		},
		Targets: []scope.Target{*target},
		Policy:  scope.Policy{AllowRedirectsSameHost: true, MaxRedirects: 3, AllowPrivateTargets: true},
	}
	store, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	if err := store.Migrate(context.Background()); err != nil {
		t.Fatal(err)
	}
	rep, err := orchestrator.RunRemote(context.Background(), orchestrator.RemoteOptions{
		Scope: scopeFile, Target: target, URL: u, Offline: true,
		AllowPrivate: true, MaxRequests: 20, MaxResponseBytes: 2 * 1024 * 1024,
		Timeout: 3 * time.Second, TotalTimeout: 20 * time.Second, Concurrency: 2,
		Store: store, Now: func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}
