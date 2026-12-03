package validation

import (
	"context"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/id"
	"github.com/hunt0x110/rpscan/internal/redact"
)

// Default converts candidates into findings without inflating evidence.
type Default struct {
	Now func() time.Time
}

func (v Default) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now().UTC()
}

func (v Default) Validate(_ context.Context, c contracts.FindingCandidate, evs []contracts.Evidence, comp *contracts.Component, advisories []contracts.Advisory) (contracts.Finding, error) {
	status := contracts.StatusPotential
	if s, ok := c.Metadata["suggested_status"].(string); ok && s != "" {
		if validStatus(contracts.FindingStatus(s)) {
			status = contracts.FindingStatus(s)
		}
	}
	// A rule hit or header observation must never become a confirmed behavior.
	if c.ValidationRequired && status == contracts.StatusConfirmedBehavior {
		status = contracts.StatusPotential
	}
	limitations := append([]string{}, c.Limitations...)
	if len(evs) == 0 {
		limitations = append(limitations, "no evidence record was attached; confidence reduced")
		status = contracts.StatusInconclusive
	}
	loc, _ := c.Metadata["location"].(string)
	sink, _ := c.Metadata["sink"].(string)
	componentType, componentSlug := "", ""
	if comp != nil {
		componentType = string(comp.Type)
		componentSlug = comp.Slug
	}
	advisoryID := ""
	if len(c.AdvisoryIDs) > 0 {
		advisoryID = c.AdvisoryIDs[0]
	}
	evidenceIDs := c.EvidenceIDs
	if evidenceIDs == nil {
		evidenceIDs = []string{}
	}
	f := contracts.Finding{
		ID:          id.New("fnd"),
		Fingerprint: Fingerprint(c.RuleID, componentType, componentSlug, loc, sink, advisoryID),
		RuleID:      c.RuleID,
		Title:       c.Title,
		Category:    c.Category,
		Status:      status,
		Severity:    c.Severity,
		Confidence:  c.InitialConfidence,
		ComponentID: c.ComponentID,
		EvidenceIDs: evidenceIDs,
		AdvisoryIDs: c.AdvisoryIDs,
		Description: c.Description,
		Remediation: c.Remediation,
		Limitations: limitations,
		FirstSeenAt: v.now(),
		Metadata:    sanitizeMetadata(c.Metadata),
	}
	if len(advisories) > 0 && f.Severity == contracts.SeverityUnknown {
		f.Severity = advisories[0].Severity
	}
	return f, nil
}

func validStatus(s contracts.FindingStatus) bool {
	switch s {
	case contracts.StatusConfirmedBehavior, contracts.StatusAffectedVersion,
		contracts.StatusLikely, contracts.StatusPotential, contracts.StatusInconclusive,
		contracts.StatusNotDetected, contracts.StatusNotTested,
		contracts.StatusNotApplicable, contracts.StatusBlocked:
		return true
	}
	return false
}

// sanitizeMetadata strips internal control keys and recursively scrubs values
// before serialization. Metadata is not an unbounded secret bag.
func sanitizeMetadata(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := map[string]any{}
	for k, v := range m {
		if strings.HasPrefix(k, "suggested_") || k == "evidence_seed" {
			continue
		}
		out[k] = sanitizeValue(v)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func sanitizeValue(v any) any {
	switch value := v.(type) {
	case string:
		clean, _ := redact.String(value)
		return clean
	case []string:
		out := make([]string, len(value))
		for i, item := range value {
			clean, _ := redact.String(item)
			out[i] = clean
		}
		return out
	case []any:
		out := make([]any, len(value))
		for i, item := range value {
			out[i] = sanitizeValue(item)
		}
		return out
	case map[string]any:
		return sanitizeMetadata(value)
	default:
		return v
	}
}
