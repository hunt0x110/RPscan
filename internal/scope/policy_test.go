package scope_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/scope"
)

const validScope = `version: 1
engagement:
  name: "test"
  authorization_reference: "ticket-1"
  expires_at: "2099-01-01T00:00:00Z"
  lab_mode: false
targets:
  - base_url: "https://example.test/"
    allowed_hosts: ["example.test"]
    allowed_path_prefixes: ["/app"]
    max_requests: 10
    max_response_bytes: 4096
    allow_passive_scan: true
    allow_local_audit: false
policy:
  allow_redirects_same_host: true
  max_redirects: 3
  allow_external_asset_fetch: false
  allow_state_changing_methods: false
  allow_private_targets: false
`

func parseValid(t *testing.T) *scope.File {
	t.Helper()
	f, err := scope.Parse([]byte(validScope))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestNormalizeRejectsDangerousURLs(t *testing.T) {
	cases := []string{
		"file:///etc/passwd",
		"https://user:pass@example.test/",
		"https://example.test/%2fadmin",
		"https://example.test/%5cadmin",
		"https://example.test/a/../b",
		"https://example.test/ok\x00",
	}
	for _, raw := range cases {
		t.Run(strings.ReplaceAll(raw, "/", "_"), func(t *testing.T) {
			if _, err := scope.Normalize(raw); err == nil {
				t.Fatalf("Normalize(%q) unexpectedly succeeded", raw)
			}
		})
	}
}

func TestMatchEnforcesHostAndPath(t *testing.T) {
	f := parseValid(t)
	if err := f.Validate(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Match("https://example.test/app/page", "passive"); err != nil {
		t.Fatalf("in-scope URL rejected: %v", err)
	}
	for _, raw := range []string{
		"https://other.test/app/page",
		"https://example.test/outside",
		"https://example.test/apple",
	} {
		_, _, err := f.Match(raw, "passive")
		var violation *scope.Violation
		if !errors.As(err, &violation) {
			t.Fatalf("Match(%q) error = %v, want a scope violation", raw, err)
		}
	}
}

func TestValidateRejectsPrivatePolicyWithoutLabMode(t *testing.T) {
	f := parseValid(t)
	f.Policy.AllowPrivateTargets = true
	f.Engagement.LabMode = false
	err := f.Validate(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC))
	if err == nil || !strings.Contains(err.Error(), "lab_mode") {
		t.Fatalf("Validate() = %v, want a lab_mode policy error", err)
	}
}

func TestValidateRejectsExpiredAndStateChangingScopes(t *testing.T) {
	f := parseValid(t)
	f.Engagement.ExpiresAt = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := f.Validate(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("expired scope unexpectedly validated")
	}

	f = parseValid(t)
	f.Policy.AllowStateChangingMethods = true
	if err := f.Validate(time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)); err == nil {
		t.Fatal("state-changing policy unexpectedly validated")
	}
}

func TestPathWithinPrefixUsesPathBoundaries(t *testing.T) {
	if !scope.PathWithinPrefix("/app", "/app") || !scope.PathWithinPrefix("/app", "/app/page") {
		t.Fatal("valid path prefix was rejected")
	}
	if scope.PathWithinPrefix("/app", "/apple") {
		t.Fatal("prefix match crossed a path boundary")
	}
}
