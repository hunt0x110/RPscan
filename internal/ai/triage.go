package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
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

// TriageReport builds bounded context per batch, performs at most
// Config.MaxRequests provider calls and returns notes that reference only
// findings that already exist in the report.
//
// Findings are triaged in small batches: one request that asks for 40
// annotations reliably overflows the output budget and the provider returns
// truncated JSON. Batching keeps every answer small, survives one rejected
// batch, and never spends more than the configured request budget.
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
	known := make(map[string]bool, len(rep.Findings))
	for _, f := range rep.Findings {
		known[f.ID] = true
	}
	batches := batchFindings(rep.Findings, batchSize(opts.Config))
	budget := opts.Config.MaxRequests
	used := 0
	var notes []contracts.AIFindingNote
	annotated := map[string]bool{}
	presented := 0
	model := opts.Config.Model
	limitations := defaultLimitations(opts.Config)
	failedBatches := 0
	var lastErr error
	triageCtx, cancelTriage := context.WithTimeout(ctx, opts.Config.Timeout()*2)
	defer cancelTriage()

	for _, batch := range batches {
		if used >= budget || triageCtx.Err() != nil {
			break
		}
		batchReport := rep
		batchReport.Findings = batch
		presented += len(batch)
		userPrompt, shared, err := BuildContext(opts.Config, batchReport)
		if err != nil {
			lastErr = err
			failedBatches++
			continue
		}
		if shared != nil && len(limitations) > 0 {
			// shared is identical for every batch; the first one is enough.
		}
		batchDone := false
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
					// A dead provider or a cancelled triage stops the whole run.
					used = budget
					break
				}
				continue
			}
			parsed, parseErr := parseNotes(resp.Text, known)
			if parseErr != nil {
				lastErr = parseErr
				userPrompt = userPrompt + "\n\nPrevious answer was rejected: " + parseErr.Error() + ". Return valid JSON only, with at most two short steps per finding."
				continue
			}
			for _, note := range parsed {
				if annotated[note.FindingID] {
					continue
				}
				annotated[note.FindingID] = true
				notes = append(notes, note)
			}
			if resp.Model != "" {
				model = resp.Model
			}
			batchDone = true
			break
		}
		if !batchDone {
			failedBatches++
		}
	}

	if len(notes) == 0 {
		if lastErr == nil {
			lastErr = errors.New("ai: request budget exhausted without a usable answer")
		}
		return contracts.AIAssistance{}, lastErr
	}
	if failedBatches > 0 {
		limitations = append(limitations, fmt.Sprintf("%d batch(es) were rejected by the parser or ran out of budget; those findings have no AI text.", failedBatches))
	}
	if presented < len(rep.Findings) {
		limitations = append(limitations, fmt.Sprintf("Annotated %d of %d findings within the request budget (%d request(s)); remaining findings keep their scanner-only description.", len(notes), len(rep.Findings), used))
	}
	return contracts.AIAssistance{
		Provider:    opts.Provider.Name(),
		Model:       model,
		Mode:        string(opts.Config.Mode),
		GeneratedAt: now().UTC(),
		Requests:    used,
		DataShared:  []string{SharedScanMetadata, SharedFindings, SharedEvidence},
		Limitations: limitations,
		Findings:    notes,
	}, nil
}

// batchSize keeps one answer comfortably inside the output budget. Each
// annotation costs a few hundred tokens at most, so the size scales with the
// configured cap and never exceeds the prompt-side finding limit.
func batchSize(cfg Config) int {
	size := cfg.MaxOutputTokens / 400
	if size < 2 {
		size = 2
	}
	if size > maxFindingsPerRequest {
		size = maxFindingsPerRequest
	}
	return size
}

// batchFindings splits findings into fixed-size chunks, highest severity first
// (the same order BuildContext uses).
func batchFindings(findings []contracts.Finding, size int) [][]contracts.Finding {
	ordered := append([]contracts.Finding{}, findings...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return severityRank(ordered[i].Severity) > severityRank(ordered[j].Severity)
	})
	var out [][]contracts.Finding
	for start := 0; start < len(ordered); start += size {
		end := start + size
		if end > len(ordered) {
			end = len(ordered)
		}
		out = append(out, ordered[start:end])
	}
	return out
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
