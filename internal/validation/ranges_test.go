package validation_test

import (
	"testing"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/validation"
)

func TestEvaluateAdvisoryOperatorCases(t *testing.T) {
	cases := []struct {
		name    string
		version string
		ranges  []contracts.VersionRange
		want    contracts.FindingStatus
		matched bool
	}{
		{"max-only-lt-inside", "1.1.0", []contracts.VersionRange{{Fixed: "1.2.0", Operator: "lt"}}, contracts.StatusAffectedVersion, true},
		{"max-only-lt-fixed", "1.2.0", []contracts.VersionRange{{Fixed: "1.2.0", Operator: "lt"}}, "", false},
		{"max-only-le-last", "1.2.0", []contracts.VersionRange{{LastAffected: "1.2.0", Operator: "le"}}, contracts.StatusAffectedVersion, true},
		{"exact-match", "1.0.0", []contracts.VersionRange{{Version: "1.0.0", Operator: "eq"}}, contracts.StatusAffectedVersion, true},
		{"exact-no-match", "1.0.1", []contracts.VersionRange{{Version: "1.0.0", Operator: "eq"}}, "", false},
		{"prerelease-before-fixed", "1.2.0-rc.1", []contracts.VersionRange{{Introduced: "1.0.0", Fixed: "1.2.0", Operator: "ge+lt"}}, contracts.StatusAffectedVersion, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			adv := advisory()
			adv.AffectedRanges = tc.ranges
			match := validation.EvaluateAdvisory(component(tc.version, contracts.ConfidenceHigh), adv)
			if match.Matched != tc.matched {
				t.Fatalf("matched = %v, want %v (%s)", match.Matched, tc.matched, match.Reason)
			}
			if tc.matched && match.Status != tc.want {
				t.Fatalf("status = %s, want %s", match.Status, tc.want)
			}
		})
	}
}

func TestUnsupportedRangeOperatorIsInconclusive(t *testing.T) {
	adv := advisory()
	adv.AffectedRanges = []contracts.VersionRange{{Introduced: "1.0.0", Fixed: "2.0.0", Operator: "ne"}}
	match := validation.EvaluateAdvisory(component("1.5.0", contracts.ConfidenceHigh), adv)
	if match.Status != contracts.StatusInconclusive || !match.Matched {
		t.Fatalf("unsupported operator = %+v, want inconclusive", match)
	}
}
