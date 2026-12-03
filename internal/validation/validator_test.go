package validation_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/validation"
)

func advisory() contracts.Advisory {
	return contracts.Advisory{
		Provider: "test", ProviderRecordID: "adv-1", ComponentType: contracts.ComponentPlugin,
		ComponentSlug: "demo",
		AffectedRanges: []contracts.VersionRange{
			{Introduced: "1.0.0", Fixed: "1.2.0", Operator: "ge+lt"},
		},
		FixedVersions: []string{"1.2.0"},
	}
}

func component(version string, confidence contracts.Confidence) contracts.Component {
	return contracts.Component{Type: contracts.ComponentPlugin, Slug: "demo", Version: version, VersionConfidence: confidence}
}

func TestEvaluateAdvisoryDistinguishesVersionMatchFromExploit(t *testing.T) {
	match := validation.EvaluateAdvisory(component("1.1.0", contracts.ConfidenceHigh), advisory())
	if !match.Matched || match.Status != contracts.StatusAffectedVersion {
		t.Fatalf("match = %+v, want affected_version_match", match)
	}
	if match.Confidence != contracts.ConfidenceHigh {
		t.Fatalf("confidence = %s, want high", match.Confidence)
	}
	if len(match.Limitations) == 0 {
		t.Fatal("version match should state that exploitability was not proven")
	}
}

func TestEvaluateAdvisoryFixedVersionDoesNotMatch(t *testing.T) {
	match := validation.EvaluateAdvisory(component("1.2.0", contracts.ConfidenceHigh), advisory())
	if match.Matched {
		t.Fatalf("fixed version unexpectedly matched: %+v", match)
	}
}

func TestLowConfidenceVersionCannotBecomeAffectedVersionMatch(t *testing.T) {
	match := validation.EvaluateAdvisory(component("1.1.0", contracts.ConfidenceLow), advisory())
	if match.Status != contracts.StatusPotential || match.Status == contracts.StatusAffectedVersion {
		t.Fatalf("low confidence status = %s, want potentially_vulnerable", match.Status)
	}
}

func TestUnknownVersionIsInconclusiveNotVulnerable(t *testing.T) {
	match := validation.EvaluateAdvisory(component("", contracts.ConfidenceUnknown), advisory())
	if match.Status != contracts.StatusInconclusive {
		t.Fatalf("unknown version status = %s, want inconclusive", match.Status)
	}
	if len(match.Limitations) == 0 {
		t.Fatal("unknown version must include a limitation")
	}
}

func TestValidatorRedactsMetadataBeforeSerialization(t *testing.T) {
	candidate := contracts.FindingCandidate{
		RuleID: "r", Title: "t", Category: "c", Severity: contracts.SeverityLow,
		InitialConfidence: contracts.ConfidenceLow, EvidenceIDs: []string{"ev-1"},
		Description: "d",
		Metadata: map[string]any{
			"detail":  "Authorization: Bearer SUPER_SECRET_TOKEN",
			"nested":  map[string]any{"cookie": "Cookie: session=SUPER_SECRET"},
			"headers": []any{"token=SUPER_SECRET"},
		},
	}
	evidence := []contracts.Evidence{{ID: "ev-1"}}
	finding, err := (validation.Default{Now: func() time.Time {
		return time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	}}).Validate(context.Background(), candidate, evidence, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(finding)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "SUPER_SECRET") {
		t.Fatalf("secret leaked in metadata: %s", encoded)
	}
}

func TestDedupeMergesEvidenceAndKeepsSeverityOrder(t *testing.T) {
	a := contracts.Finding{
		ID: "1", Fingerprint: "same", RuleID: "r", Severity: contracts.SeverityLow,
		EvidenceIDs: []string{"ev-1"},
	}
	b := contracts.Finding{
		ID: "2", Fingerprint: "same", RuleID: "r", Severity: contracts.SeverityLow,
		EvidenceIDs: []string{"ev-2"},
	}
	c := contracts.Finding{
		ID: "3", Fingerprint: "other", RuleID: "r2", Severity: contracts.SeverityCritical,
	}
	out := validation.Dedupe([]contracts.Finding{a, b, c})
	if len(out) != 2 {
		t.Fatalf("Dedupe length = %d, want 2", len(out))
	}
	if out[0].Severity != contracts.SeverityCritical {
		t.Fatalf("most severe finding not first: %+v", out)
	}
	if len(out[1].EvidenceIDs) != 2 {
		t.Fatalf("evidence was not merged: %+v", out[1].EvidenceIDs)
	}
}
