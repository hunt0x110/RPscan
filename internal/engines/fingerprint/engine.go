// Package fingerprint detects WordPress from passive HTTP observations.
package fingerprint

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/evidence"
	"github.com/hunt0x110/rpscan/internal/redact"
)

const Version = "1.0.0"

var (
	genNameFirst    = regexp.MustCompile(`(?i)<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s+([0-9][0-9A-Za-z._-]*)["']`)
	genContentFirst = regexp.MustCompile(`(?i)<meta[^>]+content=["']WordPress\s+([0-9][0-9A-Za-z._-]*)["'][^>]+name=["']generator["']`)
)

type Engine struct{}

func (e *Engine) Name() string    { return "wp-fingerprint" }
func (e *Engine) Version() string { return Version }
func (e *Engine) SupportedModes() []contracts.Mode {
	return []contracts.Mode{contracts.ModeRemotePassive}
}
func (e *Engine) RequiredCapabilities() []string { return []string{"http"} }

func (e *Engine) Run(ctx context.Context, in contracts.EngineInput) ([]contracts.FindingCandidate, error) {
	if in.Root == nil {
		return nil, errors.New("fingerprint: no root response")
	}
	res := in.Root
	body := string(res.Body)
	headers := res.Headers

	hints := []string{}
	if strings.Contains(body, "/wp-content/") {
		hints = append(hints, "wp-content path present in HTML")
	}
	if strings.Contains(body, "/wp-includes/") {
		hints = append(hints, "wp-includes path present in HTML")
	}
	if strings.Contains(body, "wp-json") {
		hints = append(hints, "wp-json reference present")
	}
	if strings.Contains(strings.ToLower(headers.Get("Link")), "api.w.org") {
		hints = append(hints, "Link header advertises the WordPress REST API")
	}
	if strings.Contains(strings.ToLower(body), "wp-block-") || strings.Contains(body, "wp-block-library-css") {
		hints = append(hints, "block editor stylesheet present")
	}

	version := ""
	for _, re := range []*regexp.Regexp{genNameFirst, genContentFirst} {
		if m := re.FindStringSubmatch(body); len(m) == 2 {
			version = m[1]
			hints = append(hints, "generator meta tag: WordPress "+version)
			break
		}
	}

	wpDetected := len(hints) > 0
	excerpt := "GET " + redact.URL(res.URL) + "\nstatus: " + itoa(res.Status) +
		"\n\n" + redact.HeaderExcerpt(headers) + "\n\n" + snippetNear(body, "generator", 300)
	eid, err := in.Evidence.Record(ctx, contracts.Evidence{
		Kind:             contracts.EvidenceHTTPObservation,
		Source:           res.URL,
		ObservedAt:       in.Now,
		Method:           "GET",
		Excerpt:          excerpt,
		ExcerptSHA256:    evidence.Hash([]byte(excerpt)),
		RedactionApplied: true,
		IntegrityHash:    evidence.Hash(res.Body),
		Limitations:      []string{"passive response only; no authenticated requests were made"},
	})
	if err != nil {
		return nil, err
	}

	in.Emit.AddObservation(contracts.Observation{
		Kind:       "fingerprint",
		Source:     res.URL,
		ObservedAt: in.Now,
		Confidence: contracts.ConfidenceHigh,
		EvidenceID: eid,
		Data: map[string]any{
			"wordpress_detected": wpDetected,
			"generator_version":  version,
			"hints":              hints,
			"http_status":        res.Status,
		},
	})

	if wpDetected {
		conf := contracts.ConfidenceUnknown
		kind := "wp_markers_without_version"
		if version != "" {
			conf = contracts.ConfidenceHigh
			kind = "meta_generator"
		}
		lims := []string{"presence of WordPress markers is not proof of the installed version"}
		if version != "" {
			lims = append(lims, "generator tag can be removed or spoofed by plugins or caching layers")
		}
		in.Emit.AddComponent(contracts.Component{
			Type:                contracts.ComponentCore,
			Name:                "WordPress",
			Version:             version,
			VersionConfidence:   conf,
			VersionEvidenceKind: kind,
			InstalledState:      "confirmed_installed",
			ActiveState:         "active",
			EvidenceIDs:         []string{eid},
			Limitations:         lims,
			Attributes:          map[string]string{"detection": strings.Join(hints, "; ")},
		})
	}

	var candidates []contracts.FindingCandidate
	if res.Status == 403 || res.Status == 429 || res.Status == 503 {
		c := contracts.FindingCandidate{
			RuleID:            "rpscan-coverage-blocked",
			Title:             "Target response was blocked by a control",
			Category:          "coverage",
			Severity:          contracts.SeverityInfo,
			InitialConfidence: contracts.ConfidenceHigh,
			EvidenceIDs:       []string{eid},
			Description:       "The initial request returned HTTP " + itoa(res.Status) + " which may indicate a WAF, CDN challenge or access rule. Results are limited.",
			Metadata: map[string]any{
				"suggested_status": string(contracts.StatusBlocked),
				"http_status":      res.Status,
			},
		}
		in.Emit.AddCandidate(c)
		candidates = append(candidates, c)
	}
	return candidates, nil
}

func snippetNear(body, needle string, n int) string {
	lower := strings.ToLower(body)
	i := strings.Index(lower, strings.ToLower(needle))
	if i < 0 {
		if len(body) > n {
			return body[:n]
		}
		return body
	}
	start := i - n/3
	if start < 0 {
		start = 0
	}
	end := i + n
	if end > len(body) {
		end = len(body)
	}
	return body[start:end]
}

func itoa(n int) string { return strconv.Itoa(n) }
