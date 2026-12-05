package semgrep

import (
	"fmt"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hunt0x110/rpscan/internal/contracts"
	"github.com/hunt0x110/rpscan/internal/redact"
)

// RuleInfo maps a rule id to the finding metadata RPscan reports.
type RuleInfo struct {
	Category    string
	Title       string
	CWE         string
	Severity    contracts.Severity
	Remediation []string
}

var ruleCatalog = map[string]RuleInfo{
	"rpscan-php-tainted-input-to-output": {
		Category: "xss_candidate",
		Title:    "User-controlled input may reach an output sink (XSS candidate)",
		CWE:      "CWE-79",
		Severity: contracts.SeverityMedium,
		Remediation: []string{
			"Escape output at the point of rendering with the context-appropriate WordPress function (esc_html, esc_attr, wp_kses_post).",
		},
	},
	"rpscan-php-tainted-input-to-sql": {
		Category: "sql_injection_candidate",
		Title:    "User-controlled input may reach a SQL sink (SQLi candidate)",
		CWE:      "CWE-89",
		Severity: contracts.SeverityHigh,
		Remediation: []string{
			"Use $wpdb->prepare() with placeholders for values; validate and allowlist identifiers that cannot be parameterized.",
		},
	},
	"rpscan-php-tainted-input-to-command": {
		Category: "command_injection_candidate",
		Title:    "User-controlled input may reach a command execution sink",
		CWE:      "CWE-78",
		Severity: contracts.SeverityHigh,
		Remediation: []string{
			"Avoid shell invocation; if unavoidable use escapeshellarg()/escapeshellcmd() and a strict allowlist.",
		},
	},
	"rpscan-php-tainted-input-to-file-path": {
		Category: "path_traversal_candidate",
		Title:    "User-controlled input may reach a filesystem path (path traversal / LFI candidate)",
		CWE:      "CWE-22",
		Severity: contracts.SeverityHigh,
		Remediation: []string{
			"Resolve the path with realpath(), require it to stay inside an allowed base directory and allowlist the accepted file names.",
		},
	},
	"rpscan-php-tainted-input-to-http-request": {
		Category: "ssrf_candidate",
		Title:    "User-controlled input may reach an outbound HTTP request (SSRF candidate)",
		CWE:      "CWE-918",
		Severity: contracts.SeverityHigh,
		Remediation: []string{
			"Use wp_safe_remote_* or validate the URL against a strict host allowlist before making the request.",
		},
	},
	"rpscan-wp-request-write-without-capability": {
		Category: "access_control_candidate",
		Title:    "Request data is written to options without a capability check",
		CWE:      "CWE-862",
		Severity: contracts.SeverityHigh,
		Remediation: []string{
			"Gate the write with current_user_can() for the required capability and verify a nonce before processing the request.",
		},
	},
	"rpscan-php-tainted-input-to-unserialize": {
		Category: "unsafe_deserialization_candidate",
		Title:    "User-controlled input may reach unserialize()",
		CWE:      "CWE-502",
		Severity: contracts.SeverityMedium,
		Remediation: []string{
			"Use JSON or another data-only format, or pass ['allowed_classes' => false] and validate the trust boundary.",
		},
	},
}

// Normalize maps Semgrep results to candidates. Every candidate stays at
// potentially_vulnerable: a rule hit is not proof of exploitability.
func Normalize(root string, findings []Finding, semgrepVersion, rulesHash string) ([]contracts.FindingCandidate, []contracts.EvidenceSeed) {
	candidates := make([]contracts.FindingCandidate, 0, len(findings))
	seeds := make([]contracts.EvidenceSeed, 0, len(findings))
	for _, f := range findings {
		info, ok := ruleCatalog[f.RuleID]
		if !ok {
			info = RuleInfo{
				Category: "static_analysis_candidate",
				Title:    "Static analysis rule matched: " + f.RuleID,
				Severity: contracts.SeverityLow,
			}
		}
		rel := relativePath(root, f.Path)
		snippet := redact.Excerpt(f.Snippet, 400)
		loc := fmt.Sprintf("%s:%d", rel, f.StartLine)
		seed := contracts.EvidenceSeed{
			Kind:    contracts.EvidenceStaticAnalysis,
			Source:  rel,
			Method:  "semgrep " + semgrepVersion,
			Excerpt: fmt.Sprintf("%s\n%s", loc, snippet),
			Limitations: []string{
				"static rule match only; data flow was not validated against runtime behavior",
			},
			Metadata: map[string]string{"rule_id": f.RuleID, "rules_hash": rulesHash, "path": rel},
		}
		seeds = append(seeds, seed)
		candidates = append(candidates, contracts.FindingCandidate{
			RuleID:            f.RuleID,
			Title:             info.Title,
			Category:          info.Category,
			Severity:          info.Severity,
			InitialConfidence: contracts.ConfidenceMedium,
			Limitations: []string{
				"static rule match only; runtime exploitability and sink context were not validated",
			},
			Description: fmt.Sprintf(
				"%s matched at %s. %s This is a candidate requiring manual review, not a confirmed vulnerability.",
				f.RuleID, loc, strings.TrimSpace(f.Message)),
			Remediation:        info.Remediation,
			ValidationRequired: true,
			Metadata: map[string]any{
				"suggested_status": string(contracts.StatusPotential),
				"location":         loc,
				"cwe":              info.CWE,
				"semgrep_severity": f.Severity,
				"rules_hash":       rulesHash,
				"evidence_seed":    len(seeds) - 1,
			},
		})
	}
	return candidates, seeds
}

func relativePath(root, p string) string {
	absRoot, err1 := filepath.Abs(root)
	absPath, err2 := filepath.Abs(p)
	if err1 == nil && err2 == nil {
		if rel, err := filepath.Rel(absRoot, absPath); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.ToSlash(rel)
		}
	}
	// Never leak an absolute path with a username.
	return filepath.ToSlash(filepath.Base(p))
}

// PlatformRuntime is reported in coverage details for reproducibility.
func PlatformRuntime() string { return runtime.Version() }
