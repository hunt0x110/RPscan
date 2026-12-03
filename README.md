# RPscan

**Know Your Attack Surface. Validate Your Findings.**

RPscan is an evidence-first **WordPress security scanner and vulnerability assessment tool** for **authorized penetration testing, security assessments, and bug bounty work**. It combines passive WordPress discovery, component inventory, known-vulnerability matching, PHP static analysis, and bounded local file-integrity checks in one Go CLI.

> RPscan does not exploit targets. Its default mode is passive, read-only, scope-restricted, and non-destructive. Finding nothing is not proof that a site is secure.

- Version: **0.1.0**
- Binary: `rpscan`
- Report schema: `1.0.0`
- License: MIT
- Repository: <https://github.com/hunt0x110/RPscan>

## What is implemented

- **Remote passive scan** with `GET`/`HEAD` only.
- Scope authorization with expiry, host, path, port, redirect, DNS, private-IP, request, byte, timeout, and concurrency controls.
- WordPress fingerprinting and observed component inventory.
- Plugin/theme slugs only from asset paths actually present in the response.
- WPVulnerability advisory provider with OpenAPI-validated normalization, version ranges, provenance, and 24-hour fresh / 7-day stale cache.
- WordPress.org Plugin Information API as **metadata only**, never as a vulnerability source.
- Local WordPress audit: core/plugin/theme metadata, optional Semgrep analysis for four PHP weakness families, optional core checksum comparison.
- Versioned JSON reports validated against an embedded JSON Schema.
- Atomic SQLite persistence and history reload.
- English, Persian, and Russian documentation.
- No paid API key is required for the base path.

## What is not claimed

- RPscan is not an exploitation framework, fuzzer, brute-forcer, or payload generator.
- A version match is **not** proof of exploitability.
- A Semgrep rule hit is a **candidate** for manual review, not a confirmed vulnerability.
- HTML/SARIF reports, authenticated scanning, and safe-active testing are outside the 0.1 MVP.
- WordPress.org directory metadata does not prove the version installed on a target.
- A checksum difference can be a custom patch or partial update; it is not malware proof.

## Requirements

- Go **1.26.8** or a compatible newer Go toolchain
- Linux, macOS, or another platform supported by Go
- Semgrep is **optional** and is never installed automatically

No Docker, database server, Git runtime, or paid service is required to run RPscan.

## Build

```bash
go build -trimpath -o rpscan ./cmd/rpscan
./rpscan version
```

Optional release build metadata:

```bash
go build -trimpath \
  -ldflags "-s -w -X github.com/hunt0x110/rpscan/internal/buildinfo.Commit=<commit>" \
  -o rpscan ./cmd/rpscan
```

### Install from a release

Download the `linux_amd64` binary or archive and its `.sha256` checksum from [RPscan v0.1.0](https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0), verify it, extract it, and put `rpscan` on your `PATH`. The published binary SHA-256 is `ff2be9d4ef36edcb1c96d8063b7f3d0e5d35eea3b675b7df6805fa77965805e1`. Verify the downloaded asset before running it; do not treat an unverified third-party binary as official.

## Quick start

### 1. Create and review an authorization scope

```bash
./rpscan scope --example > scope.yaml
```

Edit `scope.yaml`. Use a real authorization reference for the engagement, a real expiry, and only targets you are explicitly authorized to assess. `scope --example` prints the built-in example; it does not grant authorization.

Validate it before scanning:

```bash
./rpscan scope validate --scope scope.yaml
```

### 2. Run a passive remote scan

```bash
./rpscan scan \
  --url https://staging.example.test/ \
  --scope scope.yaml \
  --out rpscan-report.json
```

Useful options:

```text
--offline                  skip advisory provider network calls
--max-requests N           lower the scope request cap
--max-response-bytes N     lower the scope byte cap
--timeout 10s              per-request timeout
--total-timeout 120s       whole-scan timeout
--concurrency 4            parallel target requests (1..8)
--db PATH                  SQLite history path; "none" disables it
--allow-private-targets    lab targets only, with both scope opt-ins
```

A private target is accepted only when **all** of these are true:

1. `engagement.lab_mode: true`
2. `policy.allow_private_targets: true`
3. `--allow-private-targets` is passed

### 3. Audit a local WordPress tree

```bash
./rpscan audit-local --path /path/to/wordpress --out rpscan-local-report.json
```

Local analysis never follows symlinks outside the supplied root. Core checksum verification is opt-in because it uses the network:

```bash
./rpscan audit-local \
  --path /path/to/wordpress \
  --allow-provider-network \
  --out rpscan-local-report.json
```

Skip Semgrep explicitly:

```bash
./rpscan audit-local --path /path/to/wordpress --no-semgrep --db none
```

Use an explicit rule file:

```bash
./rpscan audit-local --path /path/to/wordpress --rules ./rules/semgrep/rpscan.yml
```

### 4. Validate a report

```bash
./rpscan validate-report --input rpscan-report.json
```

### 5. Inspect stored history

```bash
./rpscan history
./rpscan history --id <scan-id>
```

The default database is `~/.local/share/rpscan/rpscan.db` (or `$XDG_DATA_HOME/rpscan/rpscan.db`). Set `RPSCAN_DB` or pass `--db`. Use `--db none` to disable persistence.

## Menu

Run `rpscan` in an interactive terminal, or explicitly:

```bash
rpscan menu
```

The menu invokes the same real command paths as the CLI. It does not expose placeholder actions. Supported languages: English, Persian, Russian (`--lang en|fa|ru`, `RPSCAN_LANG`).

The interface uses a framed **Cyber Operations Terminal** identity: a responsive RPscan wordmark, live OS/schema/scope/source state, grouped operations with explicit tags, safety-boundary warnings, and a final summary card with real requests, duration, components, findings, evidence links and limitations. Narrow terminals switch to a compact banner; redirected output and `--json` never receive the interactive banner.

![RPscan cyber operations console](docs/images/en/menu.png)

## Commands

```text
rpscan version
rpscan scan --url URL --scope FILE [flags]
rpscan audit-local --path DIR [flags]
rpscan sources status [--check]
rpscan scope validate --scope FILE
rpscan scope --example
rpscan validate-report --input REPORT.json
rpscan history [--db FILE] [--id SCAN_ID]
rpscan menu
```

Exit codes:

| Code | Meaning |
|---:|---|
| `0` | Completed with required engines executed |
| `1` | Runtime/cancellation failure |
| `2` | Invalid configuration, scope, or CLI input |
| `3` | Scope/policy violation |
| `4` | Invalid/unwritable report or persistence failure |
| `5` | Partial run, for example an unavailable optional engine or provider |

## Reports and status semantics

Reports are JSON `schema_version: 1.0.0` and are validated before being written. Reports are created with mode `0600` by default.

Evidence kinds:

- `http_observation`
- `component_observation`
- `provider_advisory`
- `static_analysis`
- `local_file_hash`
- `configuration_check`

Finding statuses separate observation, version exposure, and proof:

- `affected_version_match`: observed version falls inside a provider range; exploitability is not proven.
- `potentially_vulnerable`: static-analysis candidate or low-confidence indicator.
- `inconclusive`: missing/unsupported evidence or range semantics.
- `blocked_by_control`: WAF/access response limited coverage.
- `not_detected`: the check ran; this is not a security guarantee.
- `confirmed_behavior`: reserved for independently validated behavior; RPscan 0.1 does not claim it from passive/static data.

Every reported finding must have evidence. Secrets, cookies, authorization headers, API keys, nonces, and email addresses are scrubbed before evidence or metadata persistence.

## Data sources

| Source | Role | Required key |
|---|---|---|
| [WPVulnerability](https://docs.wpvulnerability.com/) | Primary advisory source | No |
| [WordPress.org Plugin Information API](https://developer.wordpress.org/reference/functions/plugins_api/) | Plugin directory metadata only | No |
| Semgrep CLI | Optional local static analysis | No |
| WPScan / Patchstack / NVD | Not enabled in 0.1 | — |

The WPVulnerability OpenAPI snapshot used for implementation is stored in `docs/vendor/`. Provider failures, 403/503 responses, malformed payloads, and timeouts are provider errors — never “no vulnerabilities”.

## Testing

```bash
gofmt -l .
go test ./...
go vet ./...
go build ./...
go test -race ./...
```

Semgrep rule fixtures:

```bash
semgrep --version
bash scripts/test_semgrep_rules.sh
```

The script runs the Semgrep test harness on each annotated fixture file. Semgrep 1.184.0/Python 3.14 has an upstream crash when a file config is combined with a directory target; the per-file invocation avoids that path bug without changing the rules. The repository also verifies all four positive and negative fixtures through a direct JSON harness in `internal/analysis/semgrep/runner_test.go`.

Test evidence is recorded in [`docs/test-results.md`](docs/test-results.md); progress is recorded in [`artifacts/progress-report.md`](artifacts/progress-report.md).

## Documentation

- [English guide](docs/en/README.md)
- [راهنمای فارسی](docs/fa/README.md)
- [Руководство на русском](docs/ru/README.md)
- [English screenshot gallery](docs/en/screenshots.md)
- [گالری تصاویر فارسی](docs/fa/screenshots.md)
- [Галерея скриншотов](docs/ru/screenshots.md)
- [Architecture and contracts (FA)](ARCHITECTURE-FA.md)
- [MVP specification (FA)](MVP-SPEC-FA.md)
- [Test matrix (FA)](TEST-MATRIX-FA.md)
- [Data sources](docs/data-sources.md)

All 19 final views per language were generated from the executed binary under a pseudo-TTY with color/progress output enabled. They are automated terminal-output renders, not mocked desktop screenshots:

- [English screenshot gallery](docs/en/screenshots.md)
- [گالری تصاویر فارسی](docs/fa/screenshots.md)
- [Галерея скриншотов](docs/ru/screenshots.md)
- [English images](docs/images/en/)
- [Persian images](docs/images/fa/)
- [Russian images](docs/images/ru/)

## Responsible use

Run RPscan only against systems you own or are explicitly authorized to test. A scope file is an internal authorization reference, not a substitute for written permission. Respect program rules, rate limits, privacy, and disclosure requirements. Do not use the tool for unsolicited internet-wide scanning, exploitation, credential attacks, or destructive testing.

## Security

Please report vulnerabilities in RPscan privately through GitHub Security Advisories. See [`SECURITY.md`](SECURITY.md). Do not include real target data or secrets in a public issue.

## License and credits

MIT — see [`LICENSE`](LICENSE). Copyright Rez Hunting (`hunt0x110`).

- GitHub: <https://github.com/hunt0x110>
- LinkedIn: <https://www.linkedin.com/in/rezhunting>
- X: <https://x.com/rezhunting>
