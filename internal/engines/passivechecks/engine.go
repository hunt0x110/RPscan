// Package passivechecks reports observable transport and header hygiene. These
// are configuration observations, not proven vulnerabilities.
package passivechecks

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/hunt0x110/rpscan/internal/contracts"
)

const Version = "1.0.0"

type Engine struct{}

func (e *Engine) Name() string    { return "passive-checks" }
func (e *Engine) Version() string { return Version }
func (e *Engine) SupportedModes() []contracts.Mode {
	return []contracts.Mode{contracts.ModeRemotePassive}
}
func (e *Engine) RequiredCapabilities() []string { return []string{"http"} }

var securityHeaders = []string{
	"strict-transport-security",
	"content-security-policy",
	"x-content-type-options",
	"x-frame-options",
	"referrer-policy",
	"permissions-policy",
}

func (e *Engine) Run(ctx context.Context, in contracts.EngineInput) ([]contracts.FindingCandidate, error) {
	if in.Root == nil {
		return nil, nil
	}
	var out []contracts.FindingCandidate
	res := in.Root
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	missing := []string{}
	for _, h := range securityHeaders {
		if strings.TrimSpace(res.Headers.Get(h)) == "" {
			missing = append(missing, h)
		}
	}
	// HSTS is only meaningful over HTTPS.
	if res.TLS == nil {
		missing = remove(missing, "strict-transport-security")
	}
	if len(missing) > 0 {
		eid, err := in.Evidence.Record(ctx, contracts.Evidence{
			Kind:             contracts.EvidenceConfigCheck,
			Source:           res.URL,
			ObservedAt:       in.Now,
			Method:           "header inspection (GET)",
			Excerpt:          "missing response headers: " + strings.Join(missing, ", "),
			RedactionApplied: true,
			Limitations:      []string{"absence of a header is a defence-in-depth observation, not a vulnerability"},
		})
		if err != nil {
			return nil, err
		}
		out = append(out, contracts.FindingCandidate{
			RuleID:            "rpscan-config-missing-security-headers",
			Title:             "Security response headers are missing",
			Category:          "configuration",
			Severity:          contracts.SeverityInfo,
			InitialConfidence: contracts.ConfidenceHigh,
			EvidenceIDs:       []string{eid},
			Description:       "The response did not include: " + strings.Join(missing, ", ") + ". These headers reduce impact of some client-side attacks but their absence alone does not make the site exploitable.",
			Remediation:       []string{"Add the missing headers at the web server or CDN layer after testing application compatibility."},
			Metadata: map[string]any{
				"suggested_status": string(contracts.StatusPotential),
				"missing_headers":  missing,
			},
		})
	}

	if powered := res.Headers.Get("X-Powered-By"); powered != "" {
		eid, err := in.Evidence.Record(ctx, contracts.Evidence{
			Kind:             contracts.EvidenceConfigCheck,
			Source:           res.URL,
			ObservedAt:       in.Now,
			Method:           "header inspection (GET)",
			Excerpt:          "x-powered-by: " + powered,
			RedactionApplied: true,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, contracts.FindingCandidate{
			RuleID:            "rpscan-config-version-disclosure",
			Title:             "Runtime version is disclosed in a response header",
			Category:          "information_disclosure",
			Severity:          contracts.SeverityInfo,
			InitialConfidence: contracts.ConfidenceHigh,
			EvidenceIDs:       []string{eid},
			Description:       "X-Powered-By disclosed: " + powered + ". Version disclosure eases targeted attacks but is not itself a vulnerability.",
			Metadata:          map[string]any{"suggested_status": string(contracts.StatusPotential), "value": powered},
		})
	}

	if tls := res.TLS; tls != nil {
		if strings.Contains(tls.Version, "1.0") || strings.Contains(tls.Version, "1.1") {
			eid, err := in.Evidence.Record(ctx, contracts.Evidence{
				Kind:             contracts.EvidenceConfigCheck,
				Source:           res.URL,
				ObservedAt:       in.Now,
				Method:           "TLS handshake inspection",
				Excerpt:          "negotiated " + tls.Version + " with " + tls.Cipher,
				RedactionApplied: true,
			})
			if err != nil {
				return nil, err
			}
			out = append(out, contracts.FindingCandidate{
				RuleID:            "rpscan-config-deprecated-tls",
				Title:             "Deprecated TLS version negotiated",
				Category:          "transport",
				Severity:          contracts.SeverityMedium,
				InitialConfidence: contracts.ConfidenceHigh,
				EvidenceIDs:       []string{eid},
				Description:       "The server negotiated " + tls.Version + ". Disable TLS 1.0/1.1 and prefer TLS 1.2 or 1.3.",
				Remediation:       []string{"Disable TLS 1.0 and 1.1 in the web server or CDN configuration."},
				Metadata:          map[string]any{"suggested_status": string(contracts.StatusPotential), "tls_version": tls.Version},
			})
		}
		if !tls.NotAfter.IsZero() && tls.NotAfter.Before(now.Add(30*24*time.Hour)) {
			eid, _ := in.Evidence.Record(ctx, contracts.Evidence{
				Kind:             contracts.EvidenceConfigCheck,
				Source:           res.URL,
				ObservedAt:       in.Now,
				Method:           "certificate inspection",
				Excerpt:          "certificate expires " + tls.NotAfter.UTC().Format(time.RFC3339),
				RedactionApplied: true,
			})
			out = append(out, contracts.FindingCandidate{
				RuleID:            "rpscan-config-certificate-expiry",
				Title:             "TLS certificate expires soon",
				Category:          "transport",
				Severity:          contracts.SeverityLow,
				InitialConfidence: contracts.ConfidenceHigh,
				EvidenceIDs:       []string{eid},
				Description:       "The leaf certificate expires within 30 days.",
				Metadata:          map[string]any{"suggested_status": string(contracts.StatusPotential)},
			})
		}
	}

	if rest, ok := in.Extra["wp-json"]; ok {
		status := rest.Status
		eid, err := in.Evidence.Record(ctx, contracts.Evidence{
			Kind:             contracts.EvidenceHTTPObservation,
			Source:           rest.URL,
			ObservedAt:       in.Now,
			Method:           "GET",
			Excerpt:          "REST API responded with HTTP " + itoa(status) + "; body bytes: " + itoa(len(rest.Body)),
			RedactionApplied: true,
			Limitations:      []string{"only the REST index was requested; no user enumeration was performed"},
		})
		if err != nil {
			return nil, err
		}
		switch {
		case status == 200:
			out = append(out, contracts.FindingCandidate{
				RuleID:            "rpscan-rest-api-public",
				Title:             "WordPress REST API index is publicly reachable",
				Category:          "exposure",
				Severity:          contracts.SeverityInfo,
				InitialConfidence: contracts.ConfidenceHigh,
				EvidenceIDs:       []string{eid},
				Description:       "The REST API index responded with HTTP 200. Public REST endpoints can disclose site metadata and users depending on configuration; this is not a vulnerability by itself.",
				Metadata:          map[string]any{"suggested_status": string(contracts.StatusPotential)},
			})
		case status == 401 || status == 403:
			out = append(out, contracts.FindingCandidate{
				RuleID:            "rpscan-rest-api-restricted",
				Title:             "WordPress REST API index is restricted",
				Category:          "coverage",
				Severity:          contracts.SeverityInfo,
				InitialConfidence: contracts.ConfidenceHigh,
				EvidenceIDs:       []string{eid},
				Description:       "The REST API index refused the request with HTTP " + itoa(status) + "; REST-based checks were not completed.",
				Metadata:          map[string]any{"suggested_status": string(contracts.StatusBlocked)},
			})
		}
	}
	out = append(out, e.wordpressExposureChecks(ctx, in)...)

	for _, candidate := range out {
		in.Emit.AddCandidate(candidate)
	}
	return out, nil
}

var readmeVersion = regexp.MustCompile(`(?i)version\s+([0-9]+(?:\.[0-9]+)+)`)

// wordpressExposureChecks turns the bounded WordPress probes into evidence. It
// never stores response bodies: usernames, log lines and version strings are
// summarised so a report cannot leak target data.
func (e *Engine) wordpressExposureChecks(ctx context.Context, in contracts.EngineInput) []contracts.FindingCandidate {
	var out []contracts.FindingCandidate
	now := in.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	if users, ok := in.Extra["rest-users"]; ok && users.Status == 200 {
		if count := jsonArrayLen(users.Body); count > 0 {
			eid, err := in.Evidence.Record(ctx, contracts.Evidence{
				Kind:             contracts.EvidenceHTTPObservation,
				Source:           users.URL,
				ObservedAt:       now,
				Method:           "GET",
				Excerpt:          "anonymous GET returned HTTP 200 with " + itoa(count) + " user record(s); values not stored",
				RedactionApplied: true,
				Limitations:      []string{"author enumeration is an exposure observation; whether it matters depends on the site's author model"},
			})
			if err == nil {
				out = append(out, contracts.FindingCandidate{
					RuleID:            "rpscan-rest-users-public",
					Title:             "Anonymous REST user enumeration is possible",
					Category:          "exposure",
					Severity:          contracts.SeverityLow,
					InitialConfidence: contracts.ConfidenceHigh,
					EvidenceIDs:       []string{eid},
					Description:       "The WordPress users REST route answered an unauthenticated request with user records. This discloses author identities and can help password and username attacks; it is not a vulnerability on its own.",
					Remediation:       []string{"Restrict /wp-json/wp/v2/users for anonymous users, or remove author enumeration if the site does not need it."},
					Metadata:          map[string]any{"suggested_status": string(contracts.StatusPotential), "user_count": count},
				})
			}
			out = out[:len(out)] // keep slice shape explicit
		}
	}

	if readme, ok := in.Extra["readme"]; ok && readme.Status == 200 {
		body := string(readme.Body)
		if strings.Contains(strings.ToLower(body), "wordpress") {
			version := ""
			if m := readmeVersion.FindStringSubmatch(body); len(m) == 2 {
				version = m[1]
			}
			excerpt := "readme.html is publicly readable"
			if version != "" {
				excerpt += "; it advertises WordPress " + version
			}
			eid, err := in.Evidence.Record(ctx, contracts.Evidence{
				Kind:             contracts.EvidenceHTTPObservation,
				Source:           readme.URL,
				ObservedAt:       now,
				Method:           "GET",
				Excerpt:          excerpt,
				RedactionApplied: true,
				Limitations:      []string{"readme.html is a hardening observation; WordPress core itself does not treat it as a vulnerability"},
			})
			if err == nil {
				out = append(out, contracts.FindingCandidate{
					RuleID:            "rpscan-readme-public",
					Title:             "WordPress readme.html is publicly readable",
					Category:          "information_disclosure",
					Severity:          contracts.SeverityInfo,
					InitialConfidence: contracts.ConfidenceHigh,
					EvidenceIDs:       []string{eid},
					Description:       "The default readme.html file is reachable and discloses the WordPress generation and, when present, its version. This lowers the cost of version-targeted attacks.",
					Remediation:       []string{"Remove readme.html from the web root as part of deployment, or block it at the edge."},
					Metadata:          map[string]any{"suggested_status": string(contracts.StatusPotential), "version": version},
				})
			}
		}
	}

	if xmlrpc, ok := in.Extra["xmlrpc"]; ok {
		body := strings.ToLower(string(xmlrpc.Body))
		reachable := xmlrpc.Status == 405 || (xmlrpc.Status == 200 && strings.Contains(body, "xml-rpc server accepts post requests only"))
		if reachable {
			eid, err := in.Evidence.Record(ctx, contracts.Evidence{
				Kind:             contracts.EvidenceHTTPObservation,
				Source:           xmlrpc.URL,
				ObservedAt:       now,
				Method:           "GET",
				Excerpt:          "xmlrpc.php answered HTTP " + itoa(xmlrpc.Status) + " to a GET request",
				RedactionApplied: true,
				Limitations:      []string{"reachability only; no XML-RPC method was called and no credentials were tested"},
			})
			if err == nil {
				out = append(out, contracts.FindingCandidate{
					RuleID:            "rpscan-xmlrpc-public",
					Title:             "XML-RPC endpoint is reachable",
					Category:          "exposure",
					Severity:          contracts.SeverityInfo,
					InitialConfidence: contracts.ConfidenceMedium,
					EvidenceIDs:       []string{eid},
					Description:       "xmlrpc.php accepts requests on this host. XML-RPC is a common brute-force and pingback abuse surface when it is not needed.",
					Remediation:       []string{"Disable XML-RPC if no integration requires it, or restrict it at the edge."},
					Metadata:          map[string]any{"suggested_status": string(contracts.StatusPotential)},
				})
			}
		}
	}

	if logRes, ok := in.Extra["debug-log"]; ok && logRes.Status == 200 && len(logRes.Body) > 0 {
		head := strings.ToLower(string(logRes.Body[:minInt(len(logRes.Body), 512)]))
		if !strings.Contains(head, "<html") && !strings.Contains(head, "<!doctype") && !strings.Contains(head, "<?php") {
			eid, err := in.Evidence.Record(ctx, contracts.Evidence{
				Kind:             contracts.EvidenceHTTPObservation,
				Source:           logRes.URL,
				ObservedAt:       now,
				Method:           "GET",
				Excerpt:          "wp-content/debug.log is publicly readable (" + itoa(len(logRes.Body)) + " bytes); content not stored",
				RedactionApplied: true,
				Limitations:      []string{"exposure only; the file may contain stale or non-sensitive entries"},
			})
			if err == nil {
				out = append(out, contracts.FindingCandidate{
					RuleID:            "rpscan-debug-log-public",
					Title:             "Debug log is publicly readable",
					Category:          "information_disclosure",
					Severity:          contracts.SeverityMedium,
					InitialConfidence: contracts.ConfidenceHigh,
					EvidenceIDs:       []string{eid},
					Description:       "A publicly readable wp-content/debug.log can expose file paths, database errors and plugin internals. Verify the content by hand before reporting it.",
					Remediation:       []string{"Move the log outside the web root, block /wp-content/debug.log and disable WP_DEBUG_LOG on production."},
					Metadata:          map[string]any{"suggested_status": string(contracts.StatusPotential), "bytes": len(logRes.Body)},
				})
			}
		}
	}

	return out
}

func jsonArrayLen(data []byte) int {
	var rows []json.RawMessage
	if err := json.Unmarshal(data, &rows); err != nil {
		return 0
	}
	return len(rows)
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func remove(list []string, v string) []string {
	out := list[:0]
	for _, s := range list {
		if s != v {
			out = append(out, s)
		}
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		return "-" + string(b)
	}
	return string(b)
}
