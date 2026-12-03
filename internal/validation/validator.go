// Package validation turns candidates into findings. It never upgrades evidence
// it does not have, and never turns missing data into "safe".
package validation

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/versioncmp"
)

// Fingerprint is the stable cross-run identity of a finding. It deliberately
// excludes time, random IDs, query strings and credentials.
func Fingerprint(ruleID, componentType, componentSlug, location, sink, advisoryID string) string {
	parts := []string{
		strings.ToLower(strings.TrimSpace(ruleID)),
		strings.ToLower(strings.TrimSpace(componentType)),
		strings.ToLower(strings.TrimSpace(componentSlug)),
		normalizeLocation(location),
		strings.TrimSpace(sink),
		strings.TrimSpace(advisoryID),
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:])
}

func normalizeLocation(loc string) string {
	loc = strings.ReplaceAll(loc, "\\", "/")
	loc = strings.TrimPrefix(loc, "./")
	loc = strings.TrimPrefix(loc, "/")
	return strings.ToLower(loc)
}

// Dedupe removes findings with the same fingerprint, merging evidence and
// advisory references in a deterministic order.
func Dedupe(in []contracts.Finding) []contracts.Finding {
	seen := map[string]int{}
	out := make([]contracts.Finding, 0, len(in))
	for _, f := range in {
		key := f.Fingerprint
		if key == "" {
			key = Fingerprint(f.RuleID, "", "", f.ID, "", "")
		}
		if idx, ok := seen[key]; ok {
			out[idx].EvidenceIDs = mergeUnique(out[idx].EvidenceIDs, f.EvidenceIDs)
			out[idx].AdvisoryIDs = mergeUnique(out[idx].AdvisoryIDs, f.AdvisoryIDs)
			out[idx].Limitations = mergeUnique(out[idx].Limitations, f.Limitations)
			continue
		}
		seen[key] = len(out)
		out = append(out, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return severityRank(out[i].Severity) < severityRank(out[j].Severity)
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

func severityRank(s contracts.Severity) int {
	switch s {
	case contracts.SeverityCritical:
		return 0
	case contracts.SeverityHigh:
		return 1
	case contracts.SeverityMedium:
		return 2
	case contracts.SeverityLow:
		return 3
	case contracts.SeverityInfo:
		return 4
	default:
		return 5
	}
}

func mergeUnique(a, b []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(a)+len(b))
	for _, v := range append(append([]string{}, a...), b...) {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// Match is the outcome of comparing a component version with one advisory.
type Match struct {
	Advisory    contracts.Advisory
	Matched     bool
	Status      contracts.FindingStatus
	Confidence  contracts.Confidence
	Limitations []string
	Reason      string
}

// EvaluateAdvisory decides whether an advisory plausibly applies. A version
// match is never reported as confirmed exploit behavior.
func EvaluateAdvisory(c contracts.Component, a contracts.Advisory) Match {
	m := Match{Advisory: a, Status: contracts.StatusInconclusive, Confidence: contracts.ConfidenceUnknown}
	if len(a.AffectedRanges) == 0 {
		m.Reason = "advisory has no machine-readable affected version range"
		m.Limitations = append(m.Limitations, "affected range could not be interpreted; manual review required")
		m.Matched = true
		return m
	}
	if strings.TrimSpace(c.Version) == "" {
		m.Matched = true
		m.Reason = "component version is unknown; advisory applicability cannot be decided"
		m.Limitations = append(m.Limitations,
			"installed version was not observed; this is not evidence of a vulnerable install")
		return m
	}
	if c.VersionConfidence == contracts.ConfidenceLow || c.VersionConfidence == contracts.ConfidenceUnknown {
		m.Matched = true
		m.Status = contracts.StatusPotential
		m.Confidence = contracts.ConfidenceLow
		m.Reason = "observed version matches an advisory range, but version confidence is low"
		m.Limitations = append(m.Limitations,
			"version came from a weak indicator (for example an asset ?ver= query); confirm the installed version")
		return m
	}

	affected, inconclusive, err := inAnyRange(c.Version, a.AffectedRanges)
	if err != nil {
		m.Matched = true
		m.Status = contracts.StatusInconclusive
		m.Confidence = contracts.ConfidenceLow
		m.Reason = "version range could not be parsed: " + err.Error()
		m.Limitations = append(m.Limitations, "affected range semantics were not understood")
		return m
	}
	if !affected {
		if inconclusive {
			m.Matched = true
			m.Status = contracts.StatusInconclusive
			m.Confidence = contracts.ConfidenceLow
			m.Reason = "no affected range could be interpreted confidently; manual review required"
			m.Limitations = append(m.Limitations, "at least one affected range used unsupported or malformed semantics")
			return m
		}
		m.Reason = fmt.Sprintf("version %s is outside the affected range", c.Version)
		return m
	}
	if inconclusive {
		m.Matched = true
		m.Status = contracts.StatusInconclusive
		m.Confidence = contracts.ConfidenceLow
		m.Reason = "at least one affected range could not be interpreted"
		return m
	}
	m.Matched = true
	m.Status = contracts.StatusAffectedVersion
	m.Confidence = contracts.ConfidenceMedium
	if c.VersionConfidence == contracts.ConfidenceHigh {
		m.Confidence = contracts.ConfidenceHigh
	}
	m.Reason = fmt.Sprintf("version %s falls inside the advisory's affected range", c.Version)
	m.Limitations = append(m.Limitations,
		"version-range match confirms exposure, not exploitability; no payload was sent")
	return m
}

// inAnyRange evaluates the advisory range with the provider's operators.
func inAnyRange(version string, ranges []contracts.VersionRange) (affected bool, inconclusive bool, err error) {
	for _, r := range ranges {
		ok, err := inRange(version, r)
		if err != nil {
			inconclusive = true
			continue
		}
		if ok {
			return true, inconclusive, nil
		}
	}
	return false, inconclusive, nil
}

func inRange(version string, r contracts.VersionRange) (bool, error) {
	op := strings.ToLower(strings.TrimSpace(r.Operator))
	if op == "" {
		switch {
		case r.Introduced != "" && r.Fixed != "":
			op = "ge+lt"
		case r.Introduced != "" && r.LastAffected != "":
			op = "ge+le"
		case r.Introduced != "":
			op = "ge"
		case r.Fixed != "":
			op = "lt"
		case r.LastAffected != "":
			op = "le"
		case r.Version != "":
			op = "eq"
		default:
			return false, fmt.Errorf("empty range")
		}
	}

	switch op {
	case "eq":
		if r.Version == "" || r.Introduced != "" || r.Fixed != "" || r.LastAffected != "" {
			return false, fmt.Errorf("invalid eq range")
		}
		cmp, err := versioncmp.Compare(version, r.Version)
		return cmp == 0, err
	case "ge", "gt":
		if r.Introduced == "" || r.Fixed != "" || r.LastAffected != "" || r.Version != "" {
			return false, fmt.Errorf("invalid %s range", op)
		}
		cmp, err := versioncmp.Compare(version, r.Introduced)
		if err != nil {
			return false, err
		}
		if op == "gt" {
			return cmp > 0, nil
		}
		return cmp >= 0, nil
	case "lt":
		if r.Fixed == "" || r.Introduced != "" || r.LastAffected != "" || r.Version != "" {
			return false, fmt.Errorf("invalid lt range")
		}
		cmp, err := versioncmp.Compare(version, r.Fixed)
		return cmp < 0, err
	case "le":
		if r.LastAffected == "" || r.Introduced != "" || r.Fixed != "" || r.Version != "" {
			return false, fmt.Errorf("invalid le range")
		}
		cmp, err := versioncmp.Compare(version, r.LastAffected)
		return cmp <= 0, err
	case "ge+lt", "gt+lt", "ge+le", "gt+le":
		if r.Introduced == "" || r.Version != "" || (r.Fixed == "") == (r.LastAffected == "") {
			return false, fmt.Errorf("invalid %s range", op)
		}
		lower, err := versioncmp.Compare(version, r.Introduced)
		if err != nil {
			return false, err
		}
		if strings.HasPrefix(op, "gt") {
			if lower <= 0 {
				return false, nil
			}
		} else if lower < 0 {
			return false, nil
		}
		if strings.HasSuffix(op, "lt") {
			upper, err := versioncmp.Compare(version, r.Fixed)
			return upper < 0, err
		}
		upper, err := versioncmp.Compare(version, r.LastAffected)
		return upper <= 0, err
	default:
		return false, fmt.Errorf("unsupported range operator %q", op)
	}
}
