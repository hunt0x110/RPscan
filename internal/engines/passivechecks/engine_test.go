package passivechecks_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/analyzer"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/engines/passivechecks"
	"github.com/hunt0x110/rpscan/internal/evidence"
)

func baseInput(now time.Time) (contracts.EngineInput, *analyzer.Emitter) {
	emit := analyzer.New()
	return contracts.EngineInput{
		Mode: contracts.ModeRemotePassive, Now: now,
		Root: &contracts.FetchResult{
			URL: "https://example.test/", Status: http.StatusOK, Headers: make(http.Header),
		},
		Evidence: evidence.New(),
		Emit:     emit,
	}, emit
}

func TestPassiveChecksEmitCandidates(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	in, emit := baseInput(now)
	candidates, err := (&passivechecks.Engine{}).Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	if len(candidates) == 0 {
		t.Fatal("expected a missing-header candidate")
	}
	if len(emit.Candidates()) != len(candidates) {
		t.Fatalf("emitted candidates = %d, returned = %d; findings would be dropped by orchestrator", len(emit.Candidates()), len(candidates))
	}
}

func TestCertificateExpiryUsesScanClock(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	in, _ := baseInput(now)
	for _, header := range []string{
		"Strict-Transport-Security", "Content-Security-Policy", "X-Content-Type-Options",
		"X-Frame-Options", "Referrer-Policy", "Permissions-Policy",
	} {
		in.Root.Headers.Set(header, "present")
	}
	in.Root.TLS = &contracts.TLSInfo{Version: "TLS 1.3", NotAfter: now.Add(10 * 24 * time.Hour), Verified: true}
	candidates, err := (&passivechecks.Engine{}).Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, candidate := range candidates {
		if candidate.RuleID == "rpscan-config-certificate-expiry" {
			found = true
		}
	}
	if !found {
		t.Fatalf("certificate expiry not evaluated against scan clock: %+v", candidates)
	}
}

func TestWordPressExposureChecks(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	in, emit := baseInput(now)
	in.Extra = map[string]*contracts.FetchResult{
		"rest-users": {
			URL: "https://example.test/wp-json/wp/v2/users?per_page=1", Status: http.StatusOK,
			Body: []byte(`[{"id":1,"name":"admin","slug":"admin"}]`),
		},
		"readme": {
			URL: "https://example.test/readme.html", Status: http.StatusOK,
			Body: []byte("<h1>WordPress</h1><br /> Version 6.4.2"),
		},
		"xmlrpc": {
			URL: "https://example.test/xmlrpc.php", Status: http.StatusMethodNotAllowed,
			Body: []byte("XML-RPC server accepts POST requests only."),
		},
		"debug-log": {
			URL: "https://example.test/wp-content/debug.log", Status: http.StatusOK,
			Body: []byte("[01-Jan-2030 00:00:00 UTC] PHP Notice: something"),
		},
	}
	candidates, err := (&passivechecks.Engine{}).Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]bool{}
	for _, c := range candidates {
		rules[c.RuleID] = true
	}
	for _, want := range []string{
		"rpscan-rest-users-public",
		"rpscan-readme-public",
		"rpscan-xmlrpc-public",
		"rpscan-debug-log-public",
	} {
		if !rules[want] {
			t.Errorf("expected rule %s, got %v", want, rules)
		}
	}
	// Bodies must never be copied into evidence: usernames, log lines and file
	// contents would leak into reports.
	for _, item := range in.Evidence.(interface{ Items() []contracts.Evidence }).Items() {
		if strings.Contains(item.Excerpt, "admin") || strings.Contains(item.Excerpt, "PHP Notice") {
			t.Fatalf("evidence excerpt leaked target data: %q", item.Excerpt)
		}
	}
	if len(emit.Candidates()) != len(candidates) {
		t.Fatalf("emitted candidates = %d, returned = %d", len(emit.Candidates()), len(candidates))
	}
}

func TestExposureChecksIgnoreNonWordPressResponses(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	in, _ := baseInput(now)
	in.Extra = map[string]*contracts.FetchResult{
		"rest-users": {URL: "https://example.test/wp-json/wp/v2/users", Status: http.StatusUnauthorized, Body: []byte(`{"code":"rest_cannot_view"}`)},
		"readme":     {URL: "https://example.test/readme.html", Status: http.StatusNotFound, Body: []byte("not found")},
		"xmlrpc":     {URL: "https://example.test/xmlrpc.php", Status: http.StatusNotFound, Body: []byte("<html>404</html>")},
		"debug-log":  {URL: "https://example.test/wp-content/debug.log", Status: http.StatusOK, Body: []byte("<!DOCTYPE html><html>home page</html>")},
	}
	candidates, err := (&passivechecks.Engine{}).Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range candidates {
		switch c.RuleID {
		case "rpscan-rest-users-public", "rpscan-readme-public", "rpscan-xmlrpc-public", "rpscan-debug-log-public":
			t.Fatalf("non-WordPress response produced %s", c.RuleID)
		}
	}
}
