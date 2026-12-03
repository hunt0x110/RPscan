package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

// ErrNothingToTriage means the report has no findings to annotate.
var ErrNothingToTriage = errors.New("ai: report has no findings to triage")

// TriageOptions carries the pieces triage needs; all of them are explicit so
// tests can run it without configuration files.
type TriageOptions struct {
	Config   Config
	Provider Provider
	Now      func() time.Time
}

type triageResponse struct {
	Findings []struct {
		FindingID          string   `json:"finding_id"`
		Explanation        string   `json:"explanation"`
		Impact             string   `json:"impact"`
		SuggestedNextSteps []string `json:"suggested_next_steps"`
		Remediation        []string `json:"remediation"`
		Priority           string   `json:"priority"`
		ConfidenceNote     string   `json:"confidence_note"`
	} `json:"findings"`
}

// TriageReport builds a bounded context, performs at most two attempts inside
// the configured request budget and returns notes that reference only findings
// that already exist in the report.
func TriageReport(ctx context.Context, opts TriageOptions, rep contracts.Report) (contracts.AIAssistance, error) {
	if !opts.Config.Enabled() {
		return contracts.AIAssistance{}, errors.New("ai: triage requested while AI is disabled")
	}
	if opts.Provider == nil {
		return contracts.AIAssistance{}, errors.New("ai: triage requires a provider")
	}
	if len(rep.Findings) == 0 {
		return contracts.AIAssistance{}, ErrNothingToTriage
	}
	now := opts.Now
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	userPrompt, shared, err := BuildContext(opts.Config, rep)
	if err != nil {
		return contracts.AIAssistance{}, err
	}
	known := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		known[f.ID] = true
	}
	budget := opts.Config.MaxRequests
	used := 0
	var lastErr error
	// The whole triage conversation is bounded, not only individual attempts.
	triageCtx, cancelTriage := context.WithTimeout(ctx, opts.Config.Timeout()*2)
	defer cancelTriage()
	for attempt := 0; attempt < 2 && used < budget; attempt++ {
		reqCtx, cancel := context.WithTimeout(triageCtx, opts.Config.Timeout())
		resp, callErr := opts.Provider.Complete(reqCtx, Request{
			System:    triageSystemPrompt,
			User:      userPrompt,
			MaxTokens: opts.Config.MaxOutputTokens,
		})
		cancel()
		used++
		if callErr != nil {
			lastErr = callErr
			if errors.Is(callErr, ErrProviderUnavailable) || errors.Is(callErr, ErrResponseTooLarge) ||
				errors.Is(callErr, context.DeadlineExceeded) || errors.Is(callErr, context.Canceled) || triageCtx.Err() != nil {
				break
			}
			continue
		}
		notes, parseErr := parseNotes(resp.Text, known)
		if parseErr != nil {
			lastErr = parseErr
			if attempt == 0 {
				userPrompt = userPrompt + "\n\nPrevious answer was rejected: " + parseErr.Error() + ". Return valid JSON only."
			}
			continue
		}
		model := resp.Model
		if model == "" {
			model = opts.Config.Model
		}
		return contracts.AIAssistance{
			Provider:    opts.Provider.Name(),
			Model:       model,
			Mode:        string(opts.Config.Mode),
			GeneratedAt: now().UTC(),
			Requests:    used,
			DataShared:  shared,
			Limitations: defaultLimitations(opts.Config),
			Findings:    notes,
		}, nil
	}
	if lastErr == nil {
		lastErr = errors.New("ai: request budget exhausted without a usable answer")
	}
	return contracts.AIAssistance{}, lastErr
}

func defaultLimitations(cfg Config) []string {
	out := []string{
		"AI text is advisory and machine-generated; it does not change finding status, severity or confidence.",
		"Only the listed data was sent to the configured provider; no full repository or site dump is transmitted.",
	}
	if !cfg.SendSourceCode {
		out = append(out, "Static-analysis code excerpts were withheld (send_source_code=false).")
	} else {
		out = append(out, "Static-analysis code excerpts were sent to the provider because send_source_code=true.")
	}
	return out
}

func parseNotes(text string, known map[string]bool) ([]contracts.AIFindingNote, error) {
	start := strings.Index(text, "{")
	end := strings.LastIndex(text, "}")
	if start < 0 || end <= start {
		return nil, errors.New("answer contained no JSON object")
	}
	var parsed triageResponse
	if err := json.Unmarshal([]byte(text[start:end+1]), &parsed); err != nil {
		return nil, fmt.Errorf("answer was not valid JSON: %v", err)
	}
	seen := map[string]bool{}
	notes := make([]contracts.AIFindingNote, 0, len(parsed.Findings))
	for _, item := range parsed.Findings {
		id := strings.TrimSpace(item.FindingID)
		if !known[id] || seen[id] {
			continue
		}
		explanation := truncateText(item.Explanation, 2000)
		if explanation == "" {
			continue
		}
		seen[id] = true
		notes = append(notes, contracts.AIFindingNote{
			FindingID:          id,
			Explanation:        explanation,
			Impact:             truncateText(item.Impact, 1000),
			SuggestedNextSteps: cleanList(item.SuggestedNextSteps, 3, 300),
			Remediation:        cleanList(item.Remediation, 3, 300),
			Priority:           normalisePriority(item.Priority),
			ConfidenceNote:     truncateText(item.ConfidenceNote, 400),
		})
	}
	if len(notes) == 0 {
		return nil, errors.New("answer did not reference any existing finding id")
	}
	return notes, nil
}

func cleanList(in []string, maxItems, maxLen int) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = truncateText(s, maxLen)
		if s == "" {
			continue
		}
		out = append(out, s)
		if len(out) == maxItems {
			break
		}
	}
	return out
}

func normalisePriority(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical", "high", "medium", "low", "info":
		return strings.ToLower(strings.TrimSpace(raw))
	default:
		return "unknown"
	}
}
