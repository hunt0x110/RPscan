// Package orchestrator runs scans: it collects, analyzes, validates, reports and
// persists. Engines never write reports themselves.
package orchestrator

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/analyzer"
	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/evidence"
	"github.com/hunt0x110/rpscan/internal/id"
	"github.com/hunt0x110/rpscan/internal/redact"
	"github.com/hunt0x110/rpscan/internal/validation"
)

// RunEngine executes one engine, recording coverage and returning the candidates
// it emitted. One engine failure never erases another engine's output.
func RunEngine(ctx context.Context, e contracts.Engine, in contracts.EngineInput, emit *analyzer.Emitter) (contracts.EngineCoverage, []contracts.FindingCandidate) {
	cov := contracts.EngineCoverage{EngineName: e.Name(), Version: e.Version(), Status: contracts.CoverageExecuted}
	before := len(emit.Candidates())
	_, err := e.Run(ctx, in)
	if err != nil {
		cov.Status = contracts.CoverageFailed
		cov.ErrorCode = "engine_error"
		cov.ErrorMessage = scrub(err.Error())
	}
	all := emit.Candidates()
	var mine []contracts.FindingCandidate
	if len(all) > before {
		mine = append(mine, all[before:]...)
	}
	cov.Findings = len(mine)
	return cov, mine
}

func scrub(s string) string {
	out, _ := redact.String(s)
	if len(out) > 500 {
		out = out[:500]
	}
	return out
}

// AdvisoryFinding builds a finding from a version-range match. It is
// deliberately labelled affected_version_match, never confirmed_behavior.
func AdvisoryFinding(comp contracts.Component, m validation.Match, evidenceID string, now time.Time) contracts.Finding {
	adv := m.Advisory
	ruleID := "advisory/" + adv.Provider + "/" + adv.ProviderRecordID
	title := adv.Title
	if strings.TrimSpace(title) == "" {
		title = "Known vulnerability affecting " + comp.Slug
	}
	limitations := append([]string{}, m.Limitations...)
	limitations = append(limitations,
		fmt.Sprintf("advisory data from %s retrieved %s; not independently verified against the target", adv.Provider, adv.RetrievedAt))
	if comp.InstalledState == "observed_public_asset" {
		limitations = append(limitations, "component presence was inferred from a public asset; activation is unproven")
	}
	rem := []string{}
	if len(adv.FixedVersions) > 0 {
		rem = append(rem, "Update "+labelFor(comp)+" to "+strings.Join(adv.FixedVersions, " or ")+" or later.")
	} else {
		rem = append(rem, "No fixed version is listed by the provider; apply the vendor guidance or remove the component.")
	}
	desc := fmt.Sprintf("%s (%s). %s", title, adv.ProviderRecordID, m.Reason)
	if adv.Description != "" {
		desc += " " + trim(adv.Description, 800)
	}
	meta := map[string]any{
		"provider":           adv.Provider,
		"provider_record_id": adv.ProviderRecordID,
		"source_url":         adv.SourceURL,
		"raw_hash":           adv.RawHash,
		"affected_ranges":    adv.AffectedRanges,
		"reason":             m.Reason,
	}
	if adv.CVSS != nil {
		meta["cvss"] = *adv.CVSS
	}
	return contracts.Finding{
		ID:          id.New("fnd"),
		Fingerprint: validation.Fingerprint(ruleID, string(comp.Type), comp.Slug, "", "", adv.ProviderRecordID),
		RuleID:      ruleID,
		Title:       title,
		Category:    "known_vulnerability",
		Status:      m.Status,
		Severity:    adv.Severity,
		Confidence:  m.Confidence,
		ComponentID: comp.ID,
		EvidenceIDs: []string{evidenceID},
		AdvisoryIDs: []string{adv.Provider + ":" + adv.ProviderRecordID},
		Description: desc,
		Remediation: rem,
		Limitations: limitations,
		FirstSeenAt: now,
		Metadata:    meta,
	}
}

func labelFor(c contracts.Component) string {
	if c.Slug != "" {
		return string(c.Type) + " " + c.Slug
	}
	if c.Name != "" {
		return c.Name
	}
	return string(c.Type)
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// SortFindings puts the most severe first, then by rule id for determinism.
func SortFindings(f []contracts.Finding) {
	rank := func(s contracts.Severity) int {
		switch s {
		case contracts.SeverityCritical:
			return 0
		case contracts.SeverityHigh:
			return 1
		case contracts.SeverityMedium:
			return 2
		case contracts.SeverityLow:
			return 3
		default:
			return 4
		}
	}
	sort.SliceStable(f, func(i, j int) bool {
		if f[i].Severity != f[j].Severity {
			return rank(f[i].Severity) < rank(f[j].Severity)
		}
		return f[i].RuleID < f[j].RuleID
	})
}

// RecordSeeds records evidence seeds and returns their ids.
func RecordSeeds(ctx context.Context, rec *evidence.Recorder, seeds []contracts.EvidenceSeed, observed time.Time) ([]string, error) {
	ids := make([]string, 0, len(seeds))
	for _, s := range seeds {
		eid, err := rec.Record(ctx, contracts.Evidence{
			Kind:             s.Kind,
			Source:           s.Source,
			ObservedAt:       observed,
			Method:           s.Method,
			Excerpt:          s.Excerpt,
			RedactionApplied: true,
			Limitations:      s.Limitations,
		})
		if err != nil {
			return nil, err
		}
		ids = append(ids, eid)
	}
	return ids, nil
}
