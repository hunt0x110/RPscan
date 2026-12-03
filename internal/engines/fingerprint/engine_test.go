package fingerprint_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/analyzer"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/engines/fingerprint"
	"github.com/hunt0x110/rpscan/internal/evidence"
)

func runEngine(t *testing.T, status int, body string) (contracts.EngineInput, *analyzer.Emitter, []contracts.FindingCandidate) {
	t.Helper()
	emit := analyzer.New()
	in := contracts.EngineInput{
		Mode: contracts.ModeRemotePassive,
		Now:  time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC),
		Root: &contracts.FetchResult{
			URL: "https://example.test/", Status: status, Headers: make(http.Header), Body: []byte(body),
		},
		Evidence: evidence.New(),
		Emit:     emit,
	}
	candidates, err := (&fingerprint.Engine{}).Run(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return in, emit, candidates
}

func TestFingerprintRecordsGeneratorAndComponent(t *testing.T) {
	_, emit, _ := runEngine(t, http.StatusOK, `<meta content="WordPress 6.4.2" name="generator">`)
	components := emit.Components()
	if len(components) != 1 || components[0].Version != "6.4.2" || components[0].VersionConfidence != contracts.ConfidenceHigh {
		t.Fatalf("component = %+v", components)
	}
	if len(components[0].EvidenceIDs) == 0 {
		t.Fatal("component has no evidence")
	}
}

func TestFingerprintDoesNotClaimNonWordPress(t *testing.T) {
	_, emit, _ := runEngine(t, http.StatusOK, `<html><body>static page</body></html>`)
	if len(emit.Components()) != 0 {
		t.Fatalf("non-WordPress page produced components: %+v", emit.Components())
	}
}

func TestFingerprintMapsWAFResponseToBlockedCandidate(t *testing.T) {
	_, emit, candidates := runEngine(t, http.StatusForbidden, `blocked`)
	if len(candidates) != 1 || len(emit.Candidates()) != 1 {
		t.Fatalf("candidates=%d emitted=%d", len(candidates), len(emit.Candidates()))
	}
	if candidates[0].Metadata["suggested_status"] != string(contracts.StatusBlocked) {
		t.Fatalf("suggested status = %v", candidates[0].Metadata["suggested_status"])
	}
}
