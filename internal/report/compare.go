package report

import (
	"fmt"
	"sort"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

// CompareRef is a stable, minimal reference to a finding used by the
// report comparison. It carries enough context for a human to act on it
// without embedding the full finding body.
type CompareRef struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Title       string `json:"title"`
	Category    string `json:"category,omitempty"`
	Severity    string `json:"severity"`
	Status      string `json:"status"`
	Location    string `json:"location,omitempty"`
}

// Comparison is the result of diffing two reports. Identity is the finding
// fingerprint; findings without a fingerprint fall back to
// rule_id + location so that re-running the same scan does not report the
// same finding as new.
type Comparison struct {
	BaseTarget      string       `json:"base_target,omitempty"`
	CurrentTarget   string       `json:"current_target,omitempty"`
	BaseSchema      string       `json:"base_schema_version,omitempty"`
	CurrentSchema   string       `json:"current_schema_version,omitempty"`
	BaseFindings    int          `json:"base_findings"`
	CurrentFindings int          `json:"current_findings"`
	New             []CompareRef `json:"new"`
	Resolved        []CompareRef `json:"resolved"`
	Persistent      []CompareRef `json:"persistent"`
	NewCount        int          `json:"new_count"`
	ResolvedCount   int          `json:"resolved_count"`
	PersistentCount int          `json:"persistent_count"`
}

// CompareReports diffs two reports by finding identity. The same finding
// present in both reports is classified persistent; one only in the current
// report is new; one only in the base report is resolved.
func CompareReports(base, current contracts.Report) Comparison {
	baseIndex := indexFindings(base.Findings)
	currentIndex := indexFindings(current.Findings)

	cmp := Comparison{
		BaseTarget:      base.Scan.Target.Origin,
		CurrentTarget:   current.Scan.Target.Origin,
		BaseSchema:      base.SchemaVersion,
		CurrentSchema:   current.SchemaVersion,
		BaseFindings:    len(baseIndex),
		CurrentFindings: len(currentIndex),
		New:             []CompareRef{},
		Resolved:        []CompareRef{},
		Persistent:      []CompareRef{},
	}

	for key, ref := range currentIndex {
		if _, ok := baseIndex[key]; ok {
			cmp.Persistent = append(cmp.Persistent, ref)
		} else {
			cmp.New = append(cmp.New, ref)
		}
	}
	for key, ref := range baseIndex {
		if _, ok := currentIndex[key]; !ok {
			cmp.Resolved = append(cmp.Resolved, ref)
		}
	}

	sortRefs(cmp.New)
	sortRefs(cmp.Resolved)
	sortRefs(cmp.Persistent)
	cmp.NewCount = len(cmp.New)
	cmp.ResolvedCount = len(cmp.Resolved)
	cmp.PersistentCount = len(cmp.Persistent)
	return cmp
}

// findingKey returns the stable identity of a finding. Fingerprints are
// preferred; without one the rule and location are combined. Duplicate
// findings inside a single report collapse to one key by construction.
func findingKey(f contracts.Finding) string {
	if f.Fingerprint != "" {
		return "fp:" + f.Fingerprint
	}
	return fmt.Sprintf("rl:%s|%s", f.RuleID, findingLocation(f))
}

func findingLocation(f contracts.Finding) string {
	if f.Metadata != nil {
		if loc, ok := f.Metadata["location"].(string); ok && loc != "" {
			return loc
		}
	}
	return ""
}

func indexFindings(findings []contracts.Finding) map[string]CompareRef {
	index := make(map[string]CompareRef, len(findings))
	for _, f := range findings {
		key := findingKey(f)
		// Preserve the first occurrence so a duplicated finding is counted once
		// and never becomes a false "new" result on the next run.
		if _, exists := index[key]; exists {
			continue
		}
		index[key] = CompareRef{
			Fingerprint: f.Fingerprint,
			RuleID:      f.RuleID,
			Title:       f.Title,
			Category:    f.Category,
			Severity:    f.Severity.String(),
			Status:      string(f.Status),
			Location:    findingLocation(f),
		}
	}
	return index
}

func sortRefs(refs []CompareRef) {
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].Severity != refs[j].Severity {
			return refs[i].Severity < refs[j].Severity
		}
		if refs[i].RuleID != refs[j].RuleID {
			return refs[i].RuleID < refs[j].RuleID
		}
		return refs[i].Location < refs[j].Location
	})
}
