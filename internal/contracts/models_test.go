package contracts_test

import (
	"testing"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

func TestSeverityStringReturnsStableLowercaseValue(t *testing.T) {
	t.Parallel()
	cases := map[contracts.Severity]string{
		contracts.SeverityCritical: "critical",
		contracts.SeverityHigh:     "high",
		contracts.SeverityMedium:   "medium",
		contracts.SeverityLow:      "low",
		contracts.SeverityInfo:     "info",
		contracts.SeverityUnknown:  "unknown",
	}
	for severity, want := range cases {
		if got := severity.String(); got != want {
			t.Errorf("%q.String() = %q, want %q", string(severity), got, want)
		}
	}
}
