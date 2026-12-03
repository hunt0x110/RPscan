# RPscan implementation and acceptance plan

Product: **RPscan** (`rpscan`)  
Repository: `https://github.com/hunt0x110/RPscan`  
Version: `0.1.0`  
Last local verification: 2026-12-03  
Status values: `PASS`, `FAIL`, `NOT_RUN`, `BLOCKED`, `WAIVED`.

## Non-negotiable scope

- Passive remote scans only: `GET`/`HEAD`, scope-restricted, bounded time/bytes/requests.
- Local analysis reads only inside the supplied root and never follows symlinks outside it.
- Static-analysis or version-range matches never become `confirmed_behavior`.
- No exploit, brute force, destructive request, credential attack, or automatic remediation.
- No secret may enter source, reports, logs, fixtures, screenshots, or GitHub.
- Provider outages and unavailable optional tools are reported as partial/not_available, never as secure.

## Phase status

| Phase | Scope | Status | Evidence |
|---|---|---|---|
| 0 | Scope/architecture/ADR/OpenAPI baseline | PASS | All normative documents read; WPVulnerability 1.13.0 snapshot hash recorded |
| 1 | CLI, scope, report, schema foundation | PASS | `cmd/rpscan`, all command paths, exit codes, subcommand help, menu |
| 2 | Scoped HTTP and SSRF controls | PASS | Scope/HTTP regression tests; redirect, DNS/IP, timeout and byte controls |
| 3 | Fingerprint, inventory, passive checks | PASS | Engine tests and fixture E2E |
| 4 | Provider, matching, provenance, cache | PASS | WPVulnerability/WordPress.org fixtures, cache tests, atomic persistence |
| 5 | Local Semgrep and file integrity | PASS | Four rule fixtures, local integration, symlink/checksum tests |
| 6 | Evidence validation, persistence, dedupe | PASS | Schema round-trip, transaction rollback, history reload |
| 7 | End-to-end and regression | PASS | `httptest` WordPress lab, redaction, SQLite, race detector |
| 8 | Terminal UI, documentation, images, CI, release files | PASS | Final CYBER OPERATIONS TERMINAL UI; 57 images (19×3), trilingual docs, CI/release workflows, templates |
| 9 | GitHub publication and remote verification | BLOCKED | Pre-publication gate PASS; MCP/REST write returned `403` because the token is read-only |
| 10 | Tag/release `v0.1.0` and asset verification | BLOCKED | Requires a write-capable token and successful source publication |

## Detailed completion checklist

### Baseline and decisions

- [x] Read MVP, contracts, architecture, test matrix and ADRs.
- [x] Record Go, Semgrep, OS and baseline build failure.
- [x] Capture WPVulnerability OpenAPI 1.13.0 under `docs/vendor/`.
- [x] Preserve existing files; no destructive reset.
- [x] Rebrand reports, schemas, rules and runtime metadata to RPscan.
- [x] Record dependency/license inventory in `docs/dependencies.md`.

### CLI and scope

- [x] Add `cmd/rpscan/main.go` and signal-aware context cancellation.
- [x] Implement `version`, `scan`, `audit-local`, `sources status`, `scope validate`, `history`, `validate-report`, `menu`.
- [x] Return documented exit codes: 0/1/2/3/4/5.
- [x] Support `--help` for each subcommand, including flags after `scope validate`.
- [x] Enforce passive-only mode and lab-only private target opt-in.
- [x] Validate scope before network access and reject expired/overbroad input.
- [x] Write schema-valid reports atomically with mode `0600`.
- [x] Menu exposes only implemented actions and supports en/fa/ru.

### HTTP and SSRF

- [x] Reject userinfo, non-HTTP schemes, out-of-scope hosts/paths/ports and encoded separators.
- [x] Validate all resolved addresses; block loopback/private/reserved unless both lab opt-ins.
- [x] Pin dial to the vetted IP; keep TLS verification enabled with TLS >= 1.2.
- [x] Re-authorize every redirect and count each redirect against the request budget.
- [x] Enforce request, concurrency, total-time, per-request-time and streamed byte limits.
- [x] Prove GET/HEAD-only behaviour with tests.
- [x] Make a zero redirect budget an explicit deny.

### Engines and providers

- [x] Detect WordPress and versions only from recorded observations.
- [x] Extract plugin/theme slugs only from paths actually present in HTML.
- [x] Keep `?ver=` versions at low confidence.
- [x] Parse local plugin/theme headers with high confidence when present.
- [x] Report missing security headers/TLS/REST exposure as observations, not confirmed vulnerabilities.
- [x] Avoid external asset fetches.
- [x] Implement WPVulnerability envelope/identity/range validation against OpenAPI 1.13.0.
- [x] Handle `impact` as object or empty array; support CVSS v3/v4 severity.
- [x] Preserve provider id, source, timestamps and raw hash.
- [x] Cache fresh for 24h and stale-if-error for 7d with visible status.
- [x] WordPress.org is metadata only, never advisory input.
- [x] Version matches become `affected_version_match`, low-confidence versions at most `potentially_vulnerable`.
- [x] Unsupported/malformed ranges become `inconclusive`, not a confirmed match.

### Local analysis and integrity

- [x] Run local Semgrep only from a pinned embedded rule bundle or explicit user file.
- [x] Materialize rules in a private per-user directory with hash, no download.
- [x] Four rule families have positive and negative fixtures.
- [x] Rule hits map to `potentially_vulnerable`, with relative paths and scrubbed evidence.
- [x] Semgrep absence is `not_available`; timeout/parse failure is `failed`.
- [x] Core checksum differences are suspicious integrity observations, never malware proof.
- [x] Reject symlinked parent/path escapes in checksum verification.

### Persistence and reporting

- [x] Append-only SQLite migrations with foreign keys.
- [x] Save/reload full scan report in one transaction.
- [x] Provider cache survives restart and exposes freshness.
- [x] Corrupt/missing cache never becomes an empty advisory result.
- [x] DB failure maps to exit code 4 and partial/error report.
- [x] JSON schema embedded and equal to the normative schema copies.
- [x] Recursive metadata/evidence redaction.

### End-to-end and release

- [x] Local `httptest` WordPress lab covers healthy, provider match, REST, redaction, persistence.
- [x] Local WordPress tree covers core/plugin/theme inventory and PHP fixtures.
- [x] Validate JSON report and re-read from SQLite.
- [x] Secret scan over repository, report, logs and docs.
- [x] Compute internal benchmark precision/recall per rule.
- [x] README plus complete `docs/en`, `docs/fa`, `docs/ru`.
- [x] LICENSE, SECURITY, CONTRIBUTING, CHANGELOG, `.gitignore`, `.env.example`.
- [x] GitHub Actions build/test/vet/race and Semgrep fixture test.
- [x] Issue/PR templates and dependency/license inventory.
- [x] Redesign the banner, menu and summary card with real runtime state, responsive width and color-independent labels.
- [x] Generate 57 real terminal-output images from the final binary under a pseudo-TTY (19 per language).
- [x] Run formatting, 120-test suite, vet, build, race, Semgrep and CLI/TTY smoke tests.
- [ ] Publish the verified tree to `hunt0x110/RPscan` through GitHub MCP.
- [ ] Re-read remote files/commit and record the real SHA.
- [ ] Create and verify tag/release `v0.1.0`, or record a precise `BLOCKED` reason.
- [ ] Produce final reports with the real commit/release evidence.

## Current acceptance decision

**Local implementation status:** PASS  
**Final mission status:** `BLOCKED` by GitHub write permission. All locally possible UI, test, docs and release-candidate work is complete; source, images, tag and release remain unpublished.  
**No capability outside the 0.1 MVP is claimed.**

### Blocking evidence

- Prepared initial source payload: 88 text files, 387,203 bytes; the final UI/docs tree is larger and remains local.
- MCP `push_files` returned `403 Resource not accessible by personal access token` while creating the Git tree.
- A harmless Git blob write probe returned the same `403`.
- Remote HEAD remains `dbaca1aeec73ceec5883b78d06e68a6efc0e8cf5be73eb111e0fd3b6474d12f2`.
- No source commit, tag or release exists.
- Local release candidate: 12,279,970 bytes; SHA-256 `0b5b3dd18bf9ffe8cf82b5be57d302d3e5917aea20725671207055b2a1cb336d` (NOT_PUBLISHED).
- Required unblock: a fine-grained token scoped to `hunt0x110/RPscan` with **Contents: Read and write**.

## Known external limitations

- GitHub write is `BLOCKED` because the current token is read-only; no commit/tag/release was created.
- Public WPVulnerability live lookup is `NOT_RUN` because the endpoint was unavailable from this environment; fixtures verify normalization and matching.
- No authorized real WordPress target was provided; a loopback `httptest` lab is used.
- The remote GitHub Copilot MCP endpoint is unavailable here; the official local GitHub MCP server is used.
- MCP file tools are text-only; binary PNGs require the official GitHub Contents API.
- GitHub MCP 2.3.0 has no release-creation tool; release creation requires REST API permission.
