// Package owasp maps the checks RPscan actually implements onto the OWASP Top
// 10:2025 categories. The matrix is deliberately conservative: a category is
// never reported as fully covered, and every partial entry states what it cannot
// see.
package owasp

import (
	"fmt"
	"sort"
	"strings"
)

// Version is the OWASP list this matrix targets.
const Version = "OWASP Top 10:2025"

// Status describes how far RPscan's support goes for one check.
type Status string

const (
	// StatusImplemented: the check runs and produces evidence.
	StatusImplemented Status = "implemented"
	// StatusPartial: a real check exists but only covers the observable subset.
	StatusPartial Status = "partial"
	// StatusHumanReview: no automated check exists; a human must review.
	StatusHumanReview Status = "human_review_required"
	// StatusNotImplemented: nothing is implemented yet.
	StatusNotImplemented Status = "not_implemented"
)

// Mode is where a check can run.
type Mode string

const (
	ModePassiveRemote Mode = "passive-remote"
	ModeLocal         Mode = "local"
	ModeStatic        Mode = "static"
	ModeConnector     Mode = "wordpress-connector"
)

// Check is one mapped capability.
type Check struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	Status      Status   `json:"status"`
	Modes       []Mode   `json:"modes"`
	Engine      string   `json:"engine,omitempty"`
	RuleIDs     []string `json:"rule_ids,omitempty"`
	Evidence    []string `json:"evidence_kinds,omitempty"`
	WhatItSays  string   `json:"what_it_reports"`
	Limitations []string `json:"limitations,omitempty"`
}

// Category is one OWASP top-level risk.
type Category struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Checks     []Check  `json:"checks"`
	NotCovered []string `json:"not_covered"`
}

// Matrix returns the full, ordered coverage matrix.
func Matrix() []Category {
	return []Category{
		{
			ID: "A01", Name: "Broken Access Control",
			Checks: []Check{
				{
					ID: "rpscan-rest-api-public", Title: "REST API reachable without authentication",
					Status: StatusPartial, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-rest-api-public"}, Evidence: []string{"http_observation"},
					WhatItSays: "Reports that the REST index answers unauthenticated GET/HEAD requests.",
					Limitations: []string{
						"Reachability is not an authorization bypass; RPscan does not test per-route capability checks.",
					},
				},
				{
					ID: "rpscan-wp-request-write-without-capability", Title: "Request-driven option write without a capability check",
					Status: StatusPartial, Modes: []Mode{ModeStatic}, Engine: "semgrep",
					RuleIDs:    []string{"rpscan-wp-request-write-without-capability"},
					Evidence:   []string{"static_analysis"},
					WhatItSays: "Flags functions that write WordPress options from request data and never gate the write on current_user_can().",
					Limitations: []string{
						"Function-level heuristic: it cannot prove the handler is reachable by an unprivileged caller.",
						"Capability checks written in forms other than a call statement or a simple if-guard are not recognised.",
						"Nonce-only handlers are outside this rule; the Connector check rpscan-access-nonce-only reports them for installed plugins.",
					},
				},
				{
					ID: "rpscan-php-tainted-input-to-file-path", Title: "Request input reaching a filesystem path",
					Status: StatusPartial, Modes: []Mode{ModeStatic}, Engine: "semgrep",
					RuleIDs:    []string{"rpscan-php-tainted-input-to-file-path"},
					Evidence:   []string{"static_analysis"},
					WhatItSays: "Flags request data flowing into file reads, writes, includes and directory calls.",
					Limitations: []string{
						"Candidate only: canonicalisation and base-directory checks need manual review.",
					},
				},
				{
					ID: "rpscan-php-tainted-input-to-http-request", Title: "Request input reaching an outbound HTTP request",
					Status: StatusPartial, Modes: []Mode{ModeStatic}, Engine: "semgrep",
					RuleIDs:    []string{"rpscan-php-tainted-input-to-http-request"},
					Evidence:   []string{"static_analysis"},
					WhatItSays: "Flags request data flowing into wp_remote_get/post/request (an SSRF surface). wp_safe_remote_* is not a sink.",
					Limitations: []string{
						"Candidate only: host allowlists, wp_safe_remote_* and network policy decide exploitability.",
					},
				},
				{
					ID: "rpscan-connector-capability-map", Title: "Plugin/theme capability surface",
					Status: StatusHumanReview, Modes: []Mode{ModeLocal},
					WhatItSays: "Capability and nonce logic in third-party PHP needs review; the Connector runs a nonce-without-capability check against installed plugin code.",
					Limitations: []string{
						"Automated authorization analysis exists only as the Connector check rpscan-access-nonce-only (nonce present, capability absent); object-level authorization is not evaluated.",
					},
				},
			},
			NotCovered: []string{"Object-level authorization in custom REST routes", "Role/capability escalation paths"},
		},
		{
			ID: "A02", Name: "Security Misconfiguration",
			Checks: []Check{
				{
					ID: "rpscan-config-missing-security-headers", Title: "Missing hardening headers",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-config-missing-security-headers"}, Evidence: []string{"http_observation"},
					WhatItSays: "Lists absent security-relevant response headers observed on the target.",
				},
				{
					ID: "rpscan-config-version-disclosure", Title: "Version disclosure",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-config-version-disclosure"}, Evidence: []string{"http_observation"},
					WhatItSays: "Reports generator/version hints in headers and HTML.",
				},
				{
					ID: "rpscan-readme-public", Title: "Public readme.html",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-readme-public"}, Evidence: []string{"http_observation"},
					WhatItSays:  "Reports a publicly readable readme.html and the WordPress version it advertises.",
					Limitations: []string{"Usually a hardening issue, not a vulnerability; the advertised version may be stale."},
				},
				{
					ID: "rpscan-xmlrpc-public", Title: "XML-RPC endpoint reachability",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-xmlrpc-public"}, Evidence: []string{"http_observation"},
					WhatItSays:  "Reports xmlrpc.php answering GET requests.",
					Limitations: []string{"Reachability only: no XML-RPC method is called and no credentials are tested."},
				},
				{
					ID: "rpscan-debug-log-public", Title: "Public debug.log",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-debug-log-public"}, Evidence: []string{"http_observation"},
					WhatItSays:  "Reports a publicly readable wp-content/debug.log and its size (content is not stored).",
					Limitations: []string{"Exposure only; the file may be stale or non-sensitive and needs manual review."},
				},
				{
					ID: "rpscan-connector-config-checks", Title: "WordPress configuration checks",
					Status: StatusImplemented, Modes: []Mode{ModeConnector}, Engine: "rpscan-connector",
					RuleIDs:     []string{"rpscan-wp-debug-enabled", "rpscan-wp-file-edit", "rpscan-wp-xmlrpc"},
					Evidence:    []string{"configuration_check"},
					WhatItSays:  "Reports WP_DEBUG, DISALLOW_FILE_EDIT, XML-RPC and REST user-enumeration state read from WordPress.",
					Limitations: []string{"Only runs when the RPscan Connector plugin is installed and paired."},
				},
			},
			NotCovered: []string{"Web server configuration files", "PHP ini hardening", "Object caching and proxy configuration"},
		},
		{
			ID: "A03", Name: "Software Supply Chain Failures",
			Checks: []Check{
				{
					ID: "rpscan-component-inventory", Title: "Core, plugin and theme inventory",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote, ModeLocal, ModeConnector},
					Engine: "wp-inventory", Evidence: []string{"component_observation"},
					WhatItSays:  "Records observed components, versions and the evidence that produced each version.",
					Limitations: []string{"A version observation is only as reliable as its evidence source."},
				},
				{
					ID: "rpscan-advisory-match", Title: "Advisory matching (WPVulnerability)",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote, ModeLocal}, Engine: "advisories",
					Evidence:   []string{"provider_advisory"},
					WhatItSays: "Matches observed versions against provider advisory ranges.",
					Limitations: []string{
						"A version-range match is exposure evidence, not exploitability proof.",
						"Provider coverage is incomplete and live lookups were not exercised in the release environment.",
					},
				},
				{
					ID: "rpscan-wporg-freshness", Title: "WordPress.org metadata freshness",
					Status: StatusPartial, Modes: []Mode{ModeLocal}, Engine: "wp-inventory",
					Evidence:    []string{"component_observation"},
					WhatItSays:  "Compares installed component versions with WordPress.org directory metadata.",
					Limitations: []string{"Premium and custom components are absent from the directory."},
				},
			},
			NotCovered: []string{"SBOM generation", "Build provenance and signature verification", "Composer/npm transitive dependencies"},
		},
		{
			ID: "A04", Name: "Cryptographic Failures",
			Checks: []Check{
				{
					ID: "rpscan-config-deprecated-tls", Title: "Deprecated TLS version",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-config-deprecated-tls"}, Evidence: []string{"http_observation"},
					WhatItSays: "Reports the negotiated TLS version observed during the scan.",
				},
				{
					ID: "rpscan-config-certificate-expiry", Title: "Certificate expiry",
					Status: StatusImplemented, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-config-certificate-expiry"}, Evidence: []string{"http_observation"},
					WhatItSays: "Reports certificates that expire soon or have already expired.",
				},
			},
			NotCovered: []string{"Password storage review", "Key management and secret rotation", "Weak cipher suites beyond the negotiated one"},
		},
		{
			ID: "A05", Name: "Injection",
			Checks: []Check{
				{
					ID: "rpscan-php-tainted-input-to-sql", Title: "Tainted input to SQL sink",
					Status: StatusPartial, Modes: []Mode{ModeStatic}, Engine: "semgrep",
					RuleIDs: []string{"rpscan-php-tainted-input-to-sql"}, Evidence: []string{"static_analysis"},
					WhatItSays:  "Flags PHP data flow from request input into a database sink without prepare().",
					Limitations: []string{"A candidate needs human confirmation; no target traffic is generated."},
				},
				{
					ID: "rpscan-php-tainted-input-to-output", Title: "Tainted input to output sink",
					Status: StatusPartial, Modes: []Mode{ModeStatic}, Engine: "semgrep",
					RuleIDs: []string{"rpscan-php-tainted-input-to-output"}, Evidence: []string{"static_analysis"},
					WhatItSays:  "Flags PHP data flow from request input into an output sink without escaping.",
					Limitations: []string{"Context-specific escaping cannot be judged by the rule alone."},
				},
				{
					ID: "rpscan-php-tainted-input-to-command", Title: "Tainted input to command sink",
					Status: StatusPartial, Modes: []Mode{ModeStatic}, Engine: "semgrep",
					RuleIDs: []string{"rpscan-php-tainted-input-to-command"}, Evidence: []string{"static_analysis"},
					WhatItSays: "Flags request input reaching system execution functions.",
				},
			},
			NotCovered: []string{"LDAP, XPath, template and header injection", "Second-order injection across requests", "Runtime confirmation of any candidate"},
		},
		{
			ID: "A06", Name: "Insecure Design",
			Checks: []Check{
				{
					ID: "rpscan-design-review", Title: "Design and business-logic review",
					Status: StatusHumanReview, Modes: []Mode{ModeLocal},
					WhatItSays:  "Design flaws (workflow bypass, missing rate limits, trust boundaries) require human review.",
					Limitations: []string{"No automated design analysis is claimed."},
				},
			},
			NotCovered: []string{"Threat modelling", "Business-logic abuse cases", "Abuse-rate and anti-automation design"},
		},
		{
			ID: "A07", Name: "Authentication Failures",
			Checks: []Check{
				{
					ID: "rpscan-rest-users-public", Title: "Anonymous REST user enumeration (remote)",
					Status: StatusPartial, Modes: []Mode{ModePassiveRemote}, Engine: "passive-checks",
					RuleIDs: []string{"rpscan-rest-users-public"}, Evidence: []string{"http_observation"},
					WhatItSays:  "Reports an unauthenticated /wp-json/wp/v2/users response that contains user records.",
					Limitations: []string{"Author enumeration is an exposure observation; user values are not stored in the report."},
				},
				{
					ID: "rpscan-connector-rest-users", Title: "REST user enumeration surface",
					Status: StatusPartial, Modes: []Mode{ModeConnector}, Engine: "rpscan-connector",
					RuleIDs: []string{"rpscan-wp-rest-users"}, Evidence: []string{"configuration_check"},
					WhatItSays:  "Reports whether the WordPress users REST route is reachable without authentication.",
					Limitations: []string{"Enumeration surface is not a credential attack; no login testing is performed."},
				},
			},
			NotCovered: []string{"Password policy", "MFA enforcement", "Session and cookie handling", "Credential stuffing resistance"},
		},
		{
			ID: "A08", Name: "Software or Data Integrity Failures",
			Checks: []Check{
				{
					ID: "rpscan-integrity-core-modified", Title: "Core file integrity",
					Status: StatusImplemented, Modes: []Mode{ModeLocal}, Engine: "core-integrity",
					RuleIDs: []string{"rpscan-integrity-core-modified"}, Evidence: []string{"local_file_hash"},
					WhatItSays:  "Compares local core file hashes with the official WordPress checksum list.",
					Limitations: []string{"Requires the optional network lookup; plugin and theme tampering is not verified."},
				},
				{
					ID: "rpscan-php-tainted-input-to-unserialize", Title: "Unsafe deserialization candidate",
					Status: StatusPartial, Modes: []Mode{ModeStatic}, Engine: "semgrep",
					RuleIDs: []string{"rpscan-php-tainted-input-to-unserialize"}, Evidence: []string{"static_analysis"},
					WhatItSays: "Flags request input passed to unserialize().",
				},
			},
			NotCovered: []string{"Plugin/theme repository signature checks", "Update channel tampering", "CI artifact integrity"},
		},
		{
			ID: "A09", Name: "Security Logging and Alerting Failures",
			Checks: []Check{
				{
					ID: "rpscan-job-audit-log", Title: "Audit trail for automated jobs",
					Status: StatusImplemented, Modes: []Mode{ModeLocal}, Engine: "jobs",
					Evidence:    []string{"audit_log"},
					WhatItSays:  "Every autonomous run is written to an append-only JSONL audit log.",
					Limitations: []string{"This logs RPscan's own actions; it does not review the target's logs."},
				},
				{
					ID: "rpscan-target-log-review", Title: "Target logging and alerting review",
					Status: StatusNotImplemented, Modes: []Mode{ModeLocal},
					WhatItSays:  "Nothing is implemented.",
					Limitations: []string{"Requires host log access outside RPscan's scope."},
				},
			},
			NotCovered: []string{"Log retention and tamper resistance", "Alert routing", "Detection coverage measurement"},
		},
		{
			ID: "A10", Name: "Mishandling of Exceptional Conditions",
			Checks: []Check{
				{
					ID: "rpscan-error-disclosure", Title: "Verbose error and debug output",
					Status: StatusPartial, Modes: []Mode{ModeConnector, ModePassiveRemote}, Engine: "rpscan-connector",
					RuleIDs: []string{"rpscan-wp-debug-enabled"}, Evidence: []string{"configuration_check", "http_observation"},
					WhatItSays:  "Reports WP_DEBUG state and, indirectly, version disclosure that aids error probing.",
					Limitations: []string{"No fault-injection or exception-path analysis is performed."},
				},
				{
					ID: "rpscan-exception-review", Title: "Exception-path and fail-open review",
					Status: StatusHumanReview, Modes: []Mode{ModeLocal},
					WhatItSays: "Fail-open branches and unhandled exceptions need code review.",
					Limitations: []string{
						"RPscan reports its own fail-closed behaviour but cannot inspect the target's exception paths.",
					},
				},
			},
			NotCovered: []string{"Fault injection", "Resource-exhaustion behaviour", "Partial-failure state consistency"},
		},
	}
}

// Validate asserts the matrix never overclaims. It is used by tests and by the
// CLI before printing coverage.
func Validate(matrix []Category) error {
	seen := map[string]bool{}
	expected := map[string]string{
		"A01": "Broken Access Control", "A02": "Security Misconfiguration",
		"A03": "Software Supply Chain Failures", "A04": "Cryptographic Failures",
		"A05": "Injection", "A06": "Insecure Design", "A07": "Authentication Failures",
		"A08": "Software or Data Integrity Failures", "A09": "Security Logging and Alerting Failures",
		"A10": "Mishandling of Exceptional Conditions",
	}
	if len(matrix) != len(expected) {
		return fmt.Errorf("owasp: matrix has %d categories, want %d", len(matrix), len(expected))
	}
	ids := map[string]bool{}
	for _, cat := range matrix {
		name, ok := expected[cat.ID]
		if !ok {
			return fmt.Errorf("owasp: unknown category %q", cat.ID)
		}
		if seen[cat.ID] {
			return fmt.Errorf("owasp: duplicate category %q", cat.ID)
		}
		seen[cat.ID] = true
		if cat.Name != name {
			return fmt.Errorf("owasp: %s name is %q, want %q", cat.ID, cat.Name, name)
		}
		for _, chk := range cat.Checks {
			if strings.TrimSpace(chk.ID) == "" || strings.TrimSpace(chk.Title) == "" {
				return fmt.Errorf("owasp: %s has an unnamed check", cat.ID)
			}
			if ids[chk.ID] {
				return fmt.Errorf("owasp: duplicate check id %q", chk.ID)
			}
			ids[chk.ID] = true
			if len(chk.Modes) == 0 {
				return fmt.Errorf("owasp: check %s has no mode", chk.ID)
			}
			switch chk.Status {
			case StatusImplemented, StatusPartial:
				if chk.Engine == "" {
					return fmt.Errorf("owasp: check %s claims %s without an engine", chk.ID, chk.Status)
				}
				if strings.TrimSpace(chk.WhatItSays) == "" {
					return fmt.Errorf("owasp: check %s claims %s without describing its output", chk.ID, chk.Status)
				}
			case StatusHumanReview, StatusNotImplemented:
				if len(chk.Limitations) == 0 {
					return fmt.Errorf("owasp: check %s must state its limitation", chk.ID)
				}
			default:
				return fmt.Errorf("owasp: check %s has unknown status %q", chk.ID, chk.Status)
			}
		}
		if len(cat.NotCovered) == 0 {
			return fmt.Errorf("owasp: %s must list what it does not cover", cat.ID)
		}
	}
	return nil
}

// Summary counts checks per status.
func Summary(matrix []Category) map[Status]int {
	out := map[Status]int{}
	for _, cat := range matrix {
		for _, chk := range cat.Checks {
			out[chk.Status]++
		}
	}
	return out
}

// Modes returns the sorted list of modes used by implemented checks.
func Modes(matrix []Category) []string {
	set := map[string]bool{}
	for _, cat := range matrix {
		for _, chk := range cat.Checks {
			if chk.Status != StatusImplemented && chk.Status != StatusPartial {
				continue
			}
			for _, m := range chk.Modes {
				set[string(m)] = true
			}
		}
	}
	out := make([]string, 0, len(set))
	for m := range set {
		out = append(out, m)
	}
	sort.Strings(out)
	return out
}
