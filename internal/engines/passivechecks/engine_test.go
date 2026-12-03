package passivechecks_test

import (
	"context"
	"net/http"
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
