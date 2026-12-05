# OWASP Top 10:2025 coverage

Generated from `rpscan owasp coverage --json` on the 0.3.0 build. The matrix is the source of truth: the CLI prints the same data.

Status values: `implemented` (runs and produces evidence), `partial` (real check, observable subset only), `human_review_required` (no automated check exists), `not_implemented`.

Summary: {'human_review_required': 3, 'implemented': 12, 'not_implemented': 1, 'partial': 12}

| Category | Implemented | Partial | Human review | Not implemented |
|---|---|---|---|---|
| A01 Broken Access Control | 0 | 4 | 1 | 0 |
| A02 Security Misconfiguration | 6 | 0 | 0 | 0 |
| A03 Software Supply Chain Failures | 2 | 1 | 0 | 0 |
| A04 Cryptographic Failures | 2 | 0 | 0 | 0 |
| A05 Injection | 0 | 3 | 0 | 0 |
| A06 Insecure Design | 0 | 0 | 1 | 0 |
| A07 Authentication Failures | 0 | 2 | 0 | 0 |
| A08 Software or Data Integrity Failures | 1 | 1 | 0 | 0 |
| A09 Security Logging and Alerting Failures | 1 | 0 | 0 | 1 |
| A10 Mishandling of Exceptional Conditions | 0 | 1 | 1 | 0 |

## A01 — Broken Access Control

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-rest-api-public` — REST API reachable without authentication | partial | passive-remote | passive-checks | Reachability is not an authorization bypass; RPscan does not test per-route capability checks. |
| `rpscan-wp-request-write-without-capability` — Request-driven option write without a capability check | partial | static | semgrep | Function-level heuristic: it cannot prove the handler is reachable by an unprivileged caller.<br>Capability checks written in forms other than a call statement or a simple if-guard are not recognised.<br>Nonce-only handlers are outside this rule; the Connector check `rpscan-access-nonce-only` reports them for installed plugins. |
| `rpscan-php-tainted-input-to-file-path` — Request input reaching a filesystem path | partial | static | semgrep | Candidate only: canonicalisation and base-directory checks need manual review. |
| `rpscan-php-tainted-input-to-http-request` — Request input reaching an outbound HTTP request | partial | static | semgrep | Flags `wp_remote_get/post/request` only; `wp_safe_remote_*` is not a sink. Host allowlists and network egress policy decide exploitability. |
| `rpscan-connector-capability-map` — Plugin/theme capability surface | human_review_required | local | — | Automated authorization analysis exists only as the Connector check `rpscan-access-nonce-only` (nonce present, capability absent); object-level authorization is not evaluated. |

Not covered: Object-level authorization in custom REST routes; Role/capability escalation paths

## A02 — Security Misconfiguration

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-config-missing-security-headers` — Missing hardening headers | implemented | passive-remote | passive-checks | — |
| `rpscan-config-version-disclosure` — Version disclosure | implemented | passive-remote | passive-checks | — |
| `rpscan-readme-public` — Public readme.html | implemented | passive-remote | passive-checks | Usually a hardening issue, not a vulnerability; the advertised version may be stale. |
| `rpscan-xmlrpc-public` — XML-RPC endpoint reachability | implemented | passive-remote | passive-checks | Reachability only: no XML-RPC method is called and no credentials are tested. |
| `rpscan-debug-log-public` — Public debug.log | implemented | passive-remote | passive-checks | Exposure only; the file may be stale or non-sensitive and needs manual review. |
| `rpscan-connector-config-checks` — WordPress configuration checks | implemented | wordpress-connector | rpscan-connector | Only runs when the RPscan Connector plugin is installed and paired. |

Not covered: Web server configuration files; PHP ini hardening; Object caching and proxy configuration

## A03 — Software Supply Chain Failures

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-component-inventory` — Core, plugin and theme inventory | implemented | passive-remote, local, wordpress-connector | wp-inventory | A version observation is only as reliable as its evidence source. |
| `rpscan-advisory-match` — Advisory matching (WPVulnerability) | implemented | passive-remote, local | advisories | A version-range match is exposure evidence, not exploitability proof.<br>Provider coverage is incomplete and live lookups were not exercised in the release environment. |
| `rpscan-wporg-freshness` — WordPress.org metadata freshness | partial | local | wp-inventory | Premium and custom components are absent from the directory. |

Not covered: SBOM generation; Build provenance and signature verification; Composer/npm transitive dependencies

## A04 — Cryptographic Failures

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-config-deprecated-tls` — Deprecated TLS version | implemented | passive-remote | passive-checks | — |
| `rpscan-config-certificate-expiry` — Certificate expiry | implemented | passive-remote | passive-checks | — |

Not covered: Password storage review; Key management and secret rotation; Weak cipher suites beyond the negotiated one

## A05 — Injection

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-php-tainted-input-to-sql` — Tainted input to SQL sink | partial | static | semgrep | A candidate needs human confirmation; no target traffic is generated. |
| `rpscan-php-tainted-input-to-output` — Tainted input to output sink | partial | static | semgrep | Context-specific escaping cannot be judged by the rule alone. |
| `rpscan-php-tainted-input-to-command` — Tainted input to command sink | partial | static | semgrep | — |

Not covered: LDAP, XPath, template and header injection; Second-order injection across requests; Runtime confirmation of any candidate

## A06 — Insecure Design

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-design-review` — Design and business-logic review | human_review_required | local | — | No automated design analysis is claimed. |

Not covered: Threat modelling; Business-logic abuse cases; Abuse-rate and anti-automation design

## A07 — Authentication Failures

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-rest-users-public` — Anonymous REST user enumeration (remote) | partial | passive-remote | passive-checks | Author enumeration is an exposure observation; user values are not stored in the report. |
| `rpscan-connector-rest-users` — REST user enumeration surface | partial | wordpress-connector | rpscan-connector | Enumeration surface is not a credential attack; no login testing is performed. |

Not covered: Password policy; MFA enforcement; Session and cookie handling; Credential stuffing resistance

## A08 — Software or Data Integrity Failures

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-integrity-core-modified` — Core file integrity | implemented | local | core-integrity | Requires the optional network lookup; plugin and theme tampering is not verified. |
| `rpscan-php-tainted-input-to-unserialize` — Unsafe deserialization candidate | partial | static | semgrep | — |

Not covered: Plugin/theme repository signature checks; Update channel tampering; CI artifact integrity

## A09 — Security Logging and Alerting Failures

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-job-audit-log` — Audit trail for automated jobs | implemented | local | jobs | This logs RPscan's own actions; it does not review the target's logs. |
| `rpscan-target-log-review` — Target logging and alerting review | not_implemented | local | — | Requires host log access outside RPscan's scope. |

Not covered: Log retention and tamper resistance; Alert routing; Detection coverage measurement

## A10 — Mishandling of Exceptional Conditions

| Check | Status | Modes | Engine | Limitations |
|---|---|---|---|---|
| `rpscan-error-disclosure` — Verbose error and debug output | partial | wordpress-connector, passive-remote | rpscan-connector | No fault-injection or exception-path analysis is performed. |
| `rpscan-exception-review` — Exception-path and fail-open review | human_review_required | local | — | RPscan reports its own fail-closed behaviour but cannot inspect the target's exception paths. |

Not covered: Fault injection; Resource-exhaustion behaviour; Partial-failure state consistency

No category is claimed as fully covered. Automated checks produce evidence-backed candidates; they do not prove exploitability.
