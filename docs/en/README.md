# RPscan — English guide

**Know Your Attack Surface. Validate Your Findings.**

RPscan is a passive, scope-restricted **WordPress security scanner and vulnerability assessment tool** for authorized penetration testing and bug bounty research. It is written in Go and produces evidence-backed JSON reports. It does not exploit targets.

> The screenshots in this guide are terminal-output renders generated from real RPscan commands. They are not mocked desktop screenshots.

## Contents

1. [Safety and authorization](#1-safety-and-authorization)
2. [Requirements](#2-requirements)
3. [Install and build](#3-install-and-build)
4. [Quick start](#4-quick-start)
5. [Remote passive scan](#5-remote-passive-scan)
6. [Local audit](#6-local-audit)
7. [Menu](#7-menu)
8. [Scope reference](#8-scope-reference)
9. [Data sources](#9-data-sources)
10. [Reports and evidence](#10-reports-and-evidence)
11. [Interpreting findings](#11-interpreting-findings)
12. [Troubleshooting](#12-troubleshooting)
13. [Limitations](#13-limitations)
14. [FAQ](#14-faq)
15. [Testing and verification](#15-testing-and-verification)
16. [Contributing](#16-contributing)
17. [Responsible use and disclosure](#17-responsible-use-and-disclosure)
18. [WordPress Connector guide](connector.md)

## 1. Safety and authorization

RPscan is for systems you own or are explicitly authorized to assess. A `scope.yaml` file records an internal authorization reference, but it is not a substitute for written permission. Before scanning:

- Confirm the target, time window, allowed tests, and reporting requirements.
- Use a scope that is as narrow as possible.
- Do not scan third-party domains, shared infrastructure, or internal metadata services.
- Do not use RPscan for exploitation, brute force, denial of service, credential attacks, or data modification.
- Stop if the target, redirect, or DNS answer leaves the authorized scope.

The default remote mode sends only `GET` and `HEAD`. It never sends a state-changing request.

## 2. Requirements

- Go **1.26.8** or a compatible newer toolchain
- A supported OS (Linux amd64 is the release target)
- Optional: Semgrep CLI for local static analysis
- No Docker, PostgreSQL, Git runtime, or paid API key for the base path

RPscan never installs Semgrep automatically and never downloads rules at scan time.

## 3. Install and build

```bash
git clone https://github.com/hunt0x110/RPscan.git
cd RPscan
go build -trimpath -o rpscan ./cmd/rpscan
./rpscan version
```

If you do not use Git, download the source archive and run the same build command. For release metadata:

```bash
go build -trimpath \
  -ldflags "-s -w -X github.com/hunt0x110/rpscan/internal/buildinfo.Commit=<commit>" \
  -o rpscan ./cmd/rpscan
```

### Install from a GitHub Release

When a tagged release is available, download the `linux_amd64` archive and its `.sha256` file from the [RPscan Releases page](https://github.com/hunt0x110/RPscan/releases/tag/v0.2.0), verify the checksum, extract it, and place `rpscan` on your `PATH`. Verify the downloaded checksum before running it; do not treat an unverified third-party binary as official.

## 4. Quick start

### 4.1 Print an example scope

```bash
./rpscan scope --example > scope.yaml
```

Edit it. Do not scan with the example host `staging.example.test`.

```yaml
version: 1
engagement:
  name: "authorized-staging-audit"
  authorization_reference: "ticket-SEC-1042"
  expires_at: "2027-01-31T23:59:59Z"
  lab_mode: false
targets:
  - base_url: "https://staging.example.test/"
    allowed_hosts:
      - "staging.example.test"
    allowed_path_prefixes:
      - "/"
    max_requests: 24
    max_response_bytes: 2097152
    allow_passive_scan: true
    allow_local_audit: false
policy:
  allow_redirects_same_host: true
  max_redirects: 3
  allow_external_asset_fetch: false
  allow_state_changing_methods: false
  allow_private_targets: false
```

Validate the scope before any request:

```bash
./rpscan scope validate --scope scope.yaml
```

![Scope validation](../images/en/scope.png)

### 4.2 Run the scan

```bash
./rpscan scan \
  --url https://staging.example.test/ \
  --scope scope.yaml \
  --out rpscan-report.json
```

### 4.3 Validate the report

```bash
./rpscan validate-report --input rpscan-report.json
```

## 5. Remote passive scan

![Quick passive scan](../images/en/quick-scan.png)

The scan performs a bounded root request, optional same-origin REST index request, passive parsing, component inventory, passive header/TLS observations, and advisory lookup for observable plugin/theme/core components.

Only these methods are accepted by the target client:

```text
GET, HEAD
```

Every request must satisfy:

- scheme is `http` or `https`
- host is in `allowed_hosts`
- path is under an allowed prefix
- port matches the authorized base URL
- no userinfo, control characters, encoded separators, or dot-segment escape
- all resolved IPs are public, unless lab mode and both private-target opt-ins are active
- request/byte/time/redirect/concurrency limits

Important flags:

| Flag | Default | Notes |
|---|---:|---|
| `--mode` | `passive` | Any other mode is rejected |
| `--max-requests` | scope value | May only lower the scope cap |
| `--max-response-bytes` | scope value | May only lower the scope cap |
| `--timeout` | `10s` | At most 30s |
| `--total-timeout` | `120s` | At most 10m |
| `--concurrency` | `4` | Must be 1..8 |
| `--offline` | false | Skip advisory providers |
| `--allow-private-targets` | false | Requires scope lab mode + policy opt-in |
| `--db` | user data path | `none` disables history |

![Component inventory](../images/en/inventory.png)

## 6. Local audit

![Local static analysis](../images/en/local-analysis.png)

```bash
./rpscan audit-local --path /path/to/wordpress --out rpscan-local-report.json
```

Local audit:

- reads core version from `wp-includes/version.php`
- reads plugin name/version from a main plugin PHP header
- reads theme name/version from `style.css`
- never follows a symlink outside the supplied root
- runs the bundled Semgrep rule bundle when Semgrep is installed
- reports Semgrep `not_available` rather than pretending the analysis ran

Semgrep rules cover four candidate families:

- tainted input to output (XSS candidate)
- tainted input to SQL sink (SQLi candidate)
- tainted input to command execution
- tainted input to `unserialize()`

All static results remain `potentially_vulnerable`.

Useful flags:

```text
--no-semgrep               skip static analysis
--rules FILE               use an explicit Semgrep rule file
--allow-provider-network   enable core checksum comparison
--db none                  disable local history
```

Checksum differences are suspicious observations, not malware proof. A symlinked parent outside the root is rejected.

## 7. Menu

![Main menu](../images/en/menu.png)

```bash
./rpscan menu
# or simply run rpscan in an interactive TTY
```

The console uses a framed Cyber Operations Terminal identity, live OS/schema/scope/source state, grouped real operations with explicit tags, non-color-only status labels, a safety boundary, and a final summary card driven by real scan metrics. Narrow terminals switch to a compact banner; `--json` and redirected machine output never receive the banner. There are no placeholder actions.

Use `--lang en|fa|ru` or `RPSCAN_LANG` to change menu language. `RPSCAN_NO_MENU=1` prevents automatic menu launch in a TTY.

[Open all 22 English screenshots from real runs](screenshots.md).

## 8. Scope reference

| Field | Meaning |
|---|---|
| `engagement.name` | Human-readable engagement label |
| `engagement.authorization_reference` | Ticket/contract reference; not permission itself |
| `engagement.expires_at` | RFC3339 expiry; required and enforced |
| `engagement.lab_mode` | Enables lab-only private target handling |
| `targets[].base_url` | Authorized root URL |
| `targets[].allowed_hosts` | Exact host allowlist |
| `targets[].allowed_path_prefixes` | Path prefixes; boundary-aware |
| `targets[].max_requests` | 1..100 |
| `targets[].max_response_bytes` | 1 KiB..8 MiB |
| `targets[].allow_passive_scan` | Required for remote scan |
| `targets[].allow_local_audit` | Reserved for local target policy |
| `policy.allow_redirects_same_host` | Allow only checked same-host redirects |
| `policy.max_redirects` | 0..5; each hop uses the request budget |
| `policy.allow_state_changing_methods` | Must be false |
| `policy.allow_private_targets` | Requires `lab_mode: true` |

A private target is accepted only if all three are true:

1. `engagement.lab_mode: true`
2. `policy.allow_private_targets: true`
3. CLI `--allow-private-targets`

## 9. Data sources

| Source | Use | Key |
|---|---|---|
| WPVulnerability | Primary advisory provider | None |
| WordPress.org Plugin Information API | Plugin metadata only | None |
| Semgrep CLI | Optional local rules | None |
| WPScan/Patchstack/NVD | Not enabled in 0.1 | — |

WPVulnerability endpoint mappings are verified against the OpenAPI snapshot in `docs/vendor/`. Provider failures, schema drift, 403/503 responses, and timeouts are errors, not “no vulnerabilities”. The cache is fresh for 24 hours and may be used stale for up to 7 days with a visible limitation.

![Advisory matching (fixture lab)](../images/en/advisories.png)

The advisory image is generated from a local fixture lab; it does not imply that the public provider was reachable during documentation generation.

## 10. Reports and evidence

![Report validation](../images/en/report.png)

Reports use schema version `1.0.0`, are validated before writing, and are written atomically with mode `0600`.

Core fields:

- `scan`: id, timestamps, mode, status, authorization reference, target label
- `tool`: `rpscan`, version, optional build commit
- `coverage`: every engine and its status
- `components`: observed hosts/plugins/themes and confidence
- `evidence`: scrubbed observation with source, time, method and limitations
- `findings`: status, severity, confidence, evidence IDs, remediation and limitations
- `errors`: recoverable/nonrecoverable run errors

Coverage statuses are `executed`, `skipped`, `not_available`, `failed`, and `inconclusive`. `partial` means at least one optional/required engine did not complete; it is not a clean result.

### Evidence and redaction

Evidence may contain a short scrubbed excerpt or an excerpt hash. It never intentionally stores full response bodies. Authorization, Cookie, API keys, tokens, nonces, passwords and email addresses are scrubbed. Do not add raw secrets to metadata, custom rules, or issue attachments.

## 11. Interpreting findings

![Finding status and limitations](../images/en/finding.png)

| Status | Meaning |
|---|---|
| `affected_version_match` | Observed version lies inside a provider range; exploitability is not proven |
| `potentially_vulnerable` | Static-analysis/weak indicator requiring review |
| `likely_vulnerable` | Stronger evidence, still not independent behavior proof |
| `inconclusive` | Missing, conflicting, or unsupported evidence |
| `blocked_by_control` | WAF/ACL/error prevented a conclusion |
| `not_detected` | The check ran and found no matching indicator; not a guarantee |
| `not_tested` | The check did not run |
| `not_applicable` | Preconditions are absent |
| `confirmed_behavior` | Reserved for independently validated behavior; not claimed from passive/static data in 0.1 |

Do not merge severity, confidence, exploitability, and site risk into one number. The report keeps them separate and includes limitations.

## 12. Troubleshooting

### “scope violation” or exit 3

The target/redirect is not authorized. Check the exact host, path, port, base URL, expiry, and private-target opt-ins. Do not loosen the allowlist just to make a scan pass.

### Provider coverage failed and exit 5

The target scan may still be valid, but an advisory provider failed. Check network access and `sources status --check`. Do not interpret provider failure as “no vulnerabilities”.

### Semgrep `not_available`

Install Semgrep yourself or use `--no-semgrep`. RPscan deliberately does not install it. An absent engine never becomes a PASS.

### TLS certificate error

The target certificate is invalid or untrusted. RPscan does not provide an insecure TLS switch. Fix the certificate or use an authorized lab with a trusted certificate.

### Permission denied on history

Choose a private path with `--db`/`RPSCAN_DB`; the default is under `$XDG_DATA_HOME` or `~/.local/share/rpscan`.

### Report cannot be written

The output directory must be writable. RPscan refuses to write a schema-invalid report. Exit code is `4`.

## 13. Limitations

- Passive/static analysis cannot prove all vulnerabilities.
- Asset `?ver=` can be a cache-buster; its version confidence is low.
- WordPress metadata and generator tags can be spoofed or stripped.
- CDNs/WAFs may hide or alter evidence.
- Advisory coverage depends on the provider and the identity/version quality.
- Backports and custom patches can make a version range match imprecise.
- Semgrep only covers the four bundled rule families.
- No authenticated or state-changing testing exists in 0.1.
- No HTML/SARIF report or telemetry.
- Public-provider availability is an external dependency.

## 14. FAQ

**Does RPscan find all vulnerabilities?** No. It increases coverage and evidence quality on a bounded surface. It is not an exploit or full assurance tool.

**Does “no findings” mean secure?** No. `not_detected` is not proof of safety.

**Can I scan a private lab?** Yes, with lab mode, private-target policy, and the CLI opt-in. Do not use this to reach arbitrary internal services.

**Does it need an API key?** No for WPVulnerability/WordPress.org metadata or Semgrep. WPScan/Patchstack are not enabled in 0.1.

**Does it send POST requests?** No. Target methods are restricted to GET/HEAD, and the state-changing policy must remain false.

**Is the report safe to share?** It is scrubbed, but treat target URLs, component inventory, and security posture as sensitive. Review before publishing.

## 15. Testing and verification

![Test suite](../images/en/tests.png)

The repository runs:

```bash
gofmt -l .
go test ./...
go vet ./...
go build ./...
go test -race ./...
```

Semgrep fixtures are positive/negative for all four rules. Run `bash scripts/test_semgrep_rules.sh`; the script invokes the Semgrep test harness per fixture because Semgrep 1.184.0/Python 3.14 has an upstream crash when a file config is combined with a directory target. The Go harness also executes all four fixtures directly. Real test results, commands and exit codes are recorded in `docs/test-results.md`.

The final interface and all 22 captured views are listed in the [English screenshot gallery](screenshots.md). Every image was produced by executing the final binary under a pseudo-TTY against the loopback fixture lab; no output text was manually drawn.

## 16. Contributing

Read `CONTRIBUTING.md`. Add a failing test first for behavior changes. Keep unit tests offline and non-destructive. Never weaken scope, redaction, or evidence controls.

## 17. Responsible use and disclosure

Use RPscan only with authorization. Follow the target program's rules, rate limits, privacy requirements, and disclosure timeline. Report RPscan vulnerabilities privately through GitHub Security Advisories; see `SECURITY.md`.

## 18. Version 0.2.0 — AI, connector and bounded jobs

The passive scanning, local audit, Semgrep and advisory behaviour described above is unchanged. 0.2.0 adds three **optional** modules. All of them are off by default; nothing below is required for a normal scan.

### 18.1 AI assistance (disabled by default)

```bash
./rpscan ai status
./rpscan ai configure --mode assisted --provider ollama-local --model qwen2.5:7b
./rpscan ai status --check
./rpscan ai triage --input report.json --out report.ai.json
```

- Assistant text is stored in the report's `ai_assistance` block. Finding `status`, `severity` and `confidence` are copied from the scanner and cannot be changed by the model.
- The prompt contains scan metadata, finding fields and redacted evidence excerpts. Static-analysis code excerpts are withheld unless `--allow-source-code` was passed to `ai configure`.
- `max_requests`, `max_input_bytes`, `timeout_seconds` and `max_output_tokens` are validated against hard limits when the configuration is loaded.
- A local Ollama model produces no outbound traffic. RPscan never downloads a model; if the configured model is missing it says so and leaves the manual path untouched.
- Remote endpoints must use HTTPS unless they are loopback addresses. The API key is read from a file you name, never from the configuration or a command-line argument.

### 18.2 WordPress connector plugin (optional, read-only)

The plugin in `wordpress-plugin/rpscan-connector` exposes `ping`, `inventory` and `checks` over three authenticated `GET` routes.

```bash
bash scripts/build_wordpress_plugin.sh          # dist/rpscan-connector-0.2.0.zip
./rpscan connector pair --site https://your-authorized-site.example
./rpscan connector inventory --site https://your-authorized-site.example
./rpscan connector forget --site https://your-authorized-site.example
```

Pairing prints the token once. It is stored locally with `0600` permissions and in WordPress only as a keyed HMAC. Requests require HTTPS, are rate-limited to 60 per minute per client and are audited. The plugin has no write route, no shell and no file access.

A connector inventory is evidence from the site, not a substitute for source analysis: run `rpscan audit-local --path` against a copy of the code for static analysis.

### 18.3 Bounded autonomous jobs (optional)

```bash
cp jobs.example.yaml jobs.yaml && $EDITOR jobs.yaml
./rpscan jobs run --spec jobs.yaml
```

The spec declares one target, one scope file, an interval, `max_runs` and `max_duration_seconds`. RPscan re-validates the scope on every run, stops at either budget, stops after two consecutive failures, and writes each action to a JSONL audit log (`RPSCAN_AUDIT_LOG`, default `~/.local/state/rpscan/audit.jsonl`). A job cannot add targets or widen scope, and autonomous mode never means unlimited authority.

### 18.4 OWASP Top 10:2025 coverage

```bash
./rpscan owasp coverage
./rpscan owasp coverage --category A05 --json
```

The matrix lists every check as `implemented`, `partial`, `human_review_required` or `not_implemented`, with the mode it runs in, the rule IDs behind it and what it cannot see. No category is claimed as fully covered.

### 18.5 Verification status for this release

Local verification is recorded in [`../test-results.md`](../test-results.md). Two items are explicitly `NOT_RUN`: the connector plugin was not installed into a live WordPress instance, and no live AI provider was called (both were exercised with loopback fixtures or static checks). GitHub Actions remains disabled for this repository because the publishing token lacks the *Workflows* permission.

## 19. Security lab (0.2.1)

A real, loopback-only WordPress 7.1.5 lab (PHP 8.5, SQLite drop-in) is included in
[`tests/security-lab/`](../../tests/security-lab/README.md), together with a vulnerable plugin
fixture, its safe counterpart and the measured results. Full evidence:
[`artifacts/security-lab/final-security-validation.md`](../../artifacts/security-lab/final-security-validation.md).

Measured on that lab:

- direct scanning detected the WordPress version, the public REST index and missing headers, but **none** of the six injected code flaws;
- the connector returned the full plugin/theme inventory and four configuration checks, with working pairing, revocation, rate limiting and audit;
- 0.2.2 static analysis flags 6 of 6 flaws in the correct category (including path traversal and a missing capability check) and produces **zero** findings on the safe counterpart;
- modelling WordPress sanitizers cut candidates on a clean WordPress tree from 200 to 36, and removed both false positives on the safe plugin.

The lab also found three real defects, fixed in 0.2.1: missing sanitizer modelling in the rules, a drifted embedded rule bundle, and a connector check that called the site over HTTP and always reported `unknown`.

## 20. Version 0.3.0 — remote exposure checks and ZIP audits

- The passive remote scan now also probes, only on targets that already look like WordPress: `/wp-json/wp/v2/users`, `/readme.html`, `/xmlrpc.php` and `/wp-content/debug.log`. Each is one bounded request inside the same scope, and no response body is stored.
- `rpscan audit-local --zip bundle.zip` audits an unpacked plugin, theme or site archive. Extraction refuses absolute paths, `..`, symlinks and oversized archives; a pure plugin/theme bundle is reported from its header metadata.
- The static rules model more WordPress sanitizers, cutting candidates on a clean tree from 44 to 36 while the lab fixtures stay at 6/6 with no false positives.
