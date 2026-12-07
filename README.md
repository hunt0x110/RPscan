# RPscan

[![CI](https://github.com/hunt0x110/RPscan/actions/workflows/ci.yml/badge.svg)](https://github.com/hunt0x110/RPscan/actions/workflows/ci.yml)

**Know Your Attack Surface. Validate Your Findings.**

RPscan is an evidence-first WordPress security scanner for **authorized** penetration testing, bug bounty work and lab audits. It performs bounded passive reconnaissance, audits a local installation, matches observed versions against vulnerability advisories and produces JSON reports where every finding is tied to evidence and an honest status.

It does not exploit targets, and it does not pretend that a version match is proof of a vulnerability.

![RPscan operations console](docs/images/en/menu.png)

---

## Versioning and release artifacts

The Go CLI and the WordPress connector are versioned independently. GitHub tags such as `v0.3.2` identify a CLI release; the connector's installable version is defined by the plugin header and `readme.txt`. A connector ZIP attached to an older CLI release is a historical snapshot and may not match the connector source currently in this repository. To build the connector from this checkout, run `bash scripts/build_wordpress_plugin.sh` and verify the resulting archive with `bash scripts/verify_plugin_package.sh`.

## What it does

| Capability | How it works | Default |
|---|---|---|
| Passive remote scan | Bounded `GET`/`HEAD` requests inside a declared scope file, including readme/xmlrpc/users/debug.log exposure probes | on |
| Local WordPress audit | Reads core/plugin/theme metadata and core checksums | on |
| PHP static analysis | Optional Semgrep rules for taint-shaped data flow (candidates only) | on if Semgrep is installed |
| Advisory matching | Version ranges from WPVulnerability, cached locally | on (`--offline` disables) |
| Evidence + JSON report | Versioned schema with evidence IDs, confidence and limitations | on |
| SQLite history | Local scan history and report reload | on |
| WordPress connector | Optional read-only plugin for inventory and config checks | off |
| AI triage | Optional explanations for existing findings | **off** |
| Bounded jobs | Repeat a pre-approved spec with an audit log | **off** |

## What it reports and what it does not

Findings carry one of these statuses: `confirmed_behavior`, `affected_version_match`, `likely_vulnerable`, `potentially_vulnerable`, `inconclusive`, `not_detected`, `not_tested`, `not_applicable`, `blocked_by_control`.

- A **version match** means the observed version falls inside an advisory range. It is exposure evidence, not exploitability proof.
- A **Semgrep candidate** means request-shaped data may reach a sink. It needs human confirmation.
- `NOT_DETECTED` is not a statement of safety. Coverage and limitations are printed with every run.

RPscan 0.3.2 does not brute-force credentials, does not send exploit payloads, does not modify targets and does not verify plugin/theme file integrity against upstream archives (core checksums only).

## Quick start

```bash
# 1. Build (Go 1.26+)
git clone https://github.com/hunt0x110/RPscan.git && cd RPscan
go build -trimpath -o rpscan ./cmd/rpscan

# 2. Create a scope file that names your authorization
cp scope.example.yaml scope.yaml && $EDITOR scope.yaml

# 3. Passive remote scan
./rpscan scan --url https://your-authorized-site.example \
  --scope scope.yaml --out report.json

# 4. Or audit a local installation / an unpacked ZIP bundle
./rpscan audit-local --path /var/www/html --out local-report.json
./rpscan audit-local --zip my-plugin.zip --out plugin-report.json

# 5. Validate the report against the published schema
./rpscan validate-report --input report.json

# 6. Compare two reports: what is new, resolved or still present
./rpscan compare --base report-before.json --current report-after.json
```

No API key is required for any of the above. The interactive console (`./rpscan` in a TTY) exposes the same operations with a keyboard-driven menu.

## Optional: AI assistance

AI is **disabled by default** and never needed for manual scanning.

```bash
# Local model through Ollama (no outbound traffic, no key)
ollama pull qwen2.5:7b
./rpscan ai configure --mode assisted --provider ollama-local --model qwen2.5:7b
./rpscan ai status --check

# Remote OpenAI-compatible API (key stays in a file, never in the config)
./rpscan ai configure --mode assisted --provider openai-compatible \
  --base-url https://api.example.com/v1 --model your-model \
  --api-key-file ~/.config/rpscan/api.key

# Annotate an existing report (writes a new file)
./rpscan ai triage --input report.json --out report.ai.json
```

Rules the implementation enforces:

- **Additive only.** AI text lands in `ai_assistance`. Finding status, severity and confidence keep their scanner values; the model cannot upgrade a candidate to a confirmed vulnerability.
- **Bounded context.** Only scan metadata, finding fields and redacted, length-capped evidence excerpts are sent. Static-analysis code excerpts stay on the machine unless you pass `--allow-source-code`.
- **Bounded cost.** Request count, input bytes, timeout and output tokens are capped in code and rejected at load time if they exceed hard limits.
- **Fail-visible.** A disabled, unreachable or misconfigured provider produces a clear message and leaves the manual path untouched.

## Optional: WordPress connector plugin

The `wordpress-plugin/rezhunting-security-evidence-connector` directory contains a real, standalone plugin. It gives a WordPress administrator a read-only security, health and performance dashboard inside wp-admin (105 registered checks with evidence, remediation and verification per check), and it exposes the same evidence to the CLI through four authenticated routes: `ping`, `inventory`, `checks` and `scan`.

```bash
./rpscan connector pair --site https://your-authorized-site.example
# paste the printed token into Settings → RezHunting Security Evidence Connector, then
./rpscan connector inventory --site https://your-authorized-site.example
./rpscan connector scan --site https://your-authorized-site.example --fail-on warn
```

- Tokens are printed once by the CLI, stored locally with `0600` permissions, and stored in WordPress only as a keyed HMAC.
- Remote sites must use HTTPS. Plain HTTP is allowed only for loopback lab hosts with an explicit opt-in.
- Every request is authenticated, rate-limited and audited. Routes are `GET`-only; the plugin contains no file editing, shell command, PHP evaluation or upload path.
- The plugin reports metadata WordPress already knows. Code analysis still happens locally with `rpscan audit-local`, and HTTP/TLS behaviour with `rpscan scan`; the three paths are complementary and every finding keeps its source engine.
- `rpscan connector scan --fail-on warn|fail` consumes the last dashboard scan, so CI can gate on the same report the administrator sees.

Step-by-step installation, pairing, severity/confidence semantics, export, comparison, AI limits, troubleshooting, revocation and lab cleanup: [`docs/en/connector.md`](docs/en/connector.md) (Persian: [`docs/fa/connector.md`](docs/fa/connector.md), Russian: [`docs/ru/connector.md`](docs/ru/connector.md)).

## Optional: bounded jobs

```bash
cp jobs.example.yaml jobs.yaml && $EDITOR jobs.yaml
./rpscan jobs run --spec jobs.yaml
```

A job repeats only what its spec declares: one target, one scope file, an interval, a run budget and a total duration. Scope is re-validated in code before every run, so editing `scope.yaml` later cannot silently widen a running job. Every action is appended to a JSONL audit log (`~/.local/state/rpscan/audit.jsonl` by default). Two consecutive failures stop the job.

## OWASP Top 10:2025

`./rpscan owasp coverage [--json]` prints the documented matrix: what is implemented, what is partial, what requires human review and what is not covered at all.

```
$ ./rpscan owasp coverage --category A03
A03 Software Supply Chain Failures
  implemented   Core, plugin and theme inventory
  implemented   Advisory matching (WPVulnerability)
  partial       WordPress.org metadata freshness
  not covered   SBOM generation · build provenance · Composer/npm dependencies
```

No category is claimed as fully covered, and no check claims to detect "all OWASP Top 10" issues.

## Documentation

- English: [`docs/en/README.md`](docs/en/README.md)
- فارسی: [`docs/fa/README.md`](docs/fa/README.md)
- Русский: [`docs/ru/README.md`](docs/ru/README.md)
- Security lab: [`tests/security-lab/`](tests/security-lab/README.md) · [Testing and verification](docs/testing.md) · [WordPress plugin screenshots](docs/plugin-screenshots.md)
- Screenshot galleries: [`docs/en/screenshots.md`](docs/en/screenshots.md), [`docs/fa/screenshots.md`](docs/fa/screenshots.md), [`docs/ru/screenshots.md`](docs/ru/screenshots.md)
- Architecture: [`ARCHITECTURE-FA.md`](ARCHITECTURE-FA.md) · ADRs: [`adr/`](adr/)
- Data sources: [`docs/data-sources.md`](docs/data-sources.md)

## Release

- Current release: [`v0.3.2`](https://github.com/hunt0x110/RPscan/releases/tag/v0.3.2)
- Earlier historical release: [`v0.1.0`](https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0)
- Downloads: Linux amd64 binary, tarball, WordPress plugin ZIP and `SHA256SUMS`

```bash
sha256sum -c SHA256SUMS
```

No GitHub Actions workflow is currently published in this repository. Run the checks locally and consult the concise, current summary in [`docs/testing.md`](docs/testing.md); session logs and generated reports are intentionally not committed.

## Limitations

- A passive scan sees only what an unauthenticated visitor sees.
- Provider coverage is incomplete; live advisory lookups are not exercised in offline test runs.
- Semgrep rules cover six taint patterns (SQL, output/XSS, command, unserialize, file path, outbound HTTP/SSRF) plus a capability check, not the whole injection space.
- The connector plugin runs in real WordPress labs: WordPress 7.1.5 / PHP 8.5.4 on SQLite (105 checks, visible admin UI) and on **MariaDB 11.8.6** including a **multisite** conversion (105 checks, 0 errors, `rpscan-core-multisite` PASS). HTTP-header checks execute in the plugin when the server can answer a self-probe (`PHP_CLI_SERVER_WORKERS>=2`). HTTPS/TLS is still `NOT_RUN` (loopback HTTP lab), and DoS resistance is never claimed.
- AI output is machine-generated prose. It is never treated as a finding.
- Static candidates are taint/heuristic over-approximations: on a clean WordPress 7.1.5 tree the 0.3.0 rules produced 30 unverified candidates. Path traversal and request-driven option writes without a capability check are covered as candidates; the Connector covers nonce-without-capability handlers in installed plugins, while other access-control logic still needs a human. `--zip` extraction rejects traversal, links and oversized archives.
- A passive direct scan cannot see plugin logic; in the documented fixture study, static rules identified the injected code flaws as candidates while direct HTTP checks did not. See [`docs/testing.md`](docs/testing.md) for the scope and limitations of the recorded tests.
- A live OpenAI-compatible provider (DeepSeek) is exercised with a local 0600 key: `ai status --check` reports the endpoint reachable, and `ai triage` annotates a real 44-finding report without changing any scanner-owned field. Provider cost and availability are the operator's responsibility.

## Responsible use

Use RPscan only against systems you own or are explicitly authorized to test. The scope file records an authorization reference and an expiry; scans refuse to start without them. Do not point the scanner at third-party sites.

## Contact

- GitHub: [@hunt0x110](https://github.com/hunt0x110)
- LinkedIn: [rezhunting](https://www.linkedin.com/in/rezhunting)
- X: [@rezhunting](https://x.com/rezhunting)
- Security reports: see [`SECURITY.md`](SECURITY.md)

CLI license: MIT. WordPress connector license: GPL-2.0-or-later (see `wordpress-plugin/rezhunting-security-evidence-connector/LICENSE`).
