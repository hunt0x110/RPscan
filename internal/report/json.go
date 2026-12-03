package report

import (
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

// JSONReporter writes the versioned JSON report.
type JSONReporter struct{}

func (JSONReporter) Format() string { return "json" }

func (JSONReporter) Write(_ context.Context, r contracts.Report, dst io.Writer) error {
	if r.SchemaVersion == "" {
		r.SchemaVersion = SchemaVersion
	}
	enc := json.NewEncoder(dst)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return fmt.Errorf("report: encode JSON: %w", err)
	}
	return nil
}

// toJSONValue converts a typed report into the generic value the schema
// validator consumes, preserving exact JSON field semantics.
func toJSONValue(v any) (any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("report: marshal for validation: %w", err)
	}
	var out any
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("report: unmarshal for validation: %w", err)
	}
	return out, nil
}

// Build finalizes summary counters from the collected arrays.
func Build(r *contracts.Report) {
	r.SchemaVersion = SchemaVersion
	if r.Coverage == nil {
		r.Coverage = []contracts.EngineCoverage{}
	}
	if r.Components == nil {
		r.Components = []contracts.Component{}
	}
	if r.Evidence == nil {
		r.Evidence = []contracts.Evidence{}
	}
	if r.Findings == nil {
		r.Findings = []contracts.Finding{}
	}
	if r.Errors == nil {
		r.Errors = []contracts.RunError{}
	}
	r.Summary.Components = len(r.Components)
	r.Summary.Findings = len(r.Findings)
	byStatus := map[string]int{}
	bySeverity := map[string]int{}
	for _, f := range r.Findings {
		byStatus[string(f.Status)]++
		bySeverity[string(f.Severity)]++
	}
	if len(byStatus) > 0 {
		r.Summary.ByStatus = byStatus
	}
	if len(bySeverity) > 0 {
		r.Summary.BySeverity = bySeverity
	}
}
