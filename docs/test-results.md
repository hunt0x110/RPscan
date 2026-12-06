# RPscan test results

**Last verification:** 2026-12-06 (0.3.2 release publication; Connector 0.3.0 check engine on a live WordPress lab, visible Chrome UI, Go suite, plugin ZIP)
**Previous verification:** 2026-12-05 (0.3.0 remote checks, ZIP audit, sanitizer precision; real WordPress 7.1.5)
**Environment:** Linux amd64, `go1.26.8`, Semgrep `1.184.0`, Python 3 (fixture lab), Google Chrome (documentation renders)
**Source state:** 0.3.2 source, released as tag `v0.3.2` (commit `f089c9f`); repository `hunt0x110/RPscan` (per-version evidence below)
**Previous run:** 0.1.0, 2026-12-03 — kept in [`../artifacts/final-report-en.md`](../artifacts/final-report-en.md)

| Final release gate (0.3.2) | `go test ./...`, ZIP install, self-test, dataset verify | PASS | gofmt/vet clean, all Go packages ok; `rpscan-connector-0.3.2.zip` (25 archive entries = 21 files + 4 directories, sha256 `4f5d4b43…`) installed from the archive (0.3.2 active, 105 checks, 0 errors); connector self-test 166/166; dataset 694 unique CVEs, `verify_advisories.py` ok; UI name "RPscan", fa/ru switcher; `go test ./...` re-run on the final packaging commit before publication |
| Publication (0.3.2) | `git push`, tag, release, asset upload, re-download | PASS | tag `v0.3.2` → `f089c9f`; release [`v0.3.2`](https://github.com/hunt0x110/RPscan/releases/tag/v0.3.2) published with binary, tarball, plugin ZIP and `SHA256SUMS`; downloaded assets verify with `sha256sum -c` and the downloaded binary prints `RPscan 0.3.2` |

## Connector 0.3.0 + full gate (2026-12-06)

| Check | Command | Status | Evidence |
|---|---|---|---|
| Formatting | `gofmt -l .` | PASS | empty output |
| Vet | `go vet ./...` | PASS | exit 0, empty output |
| Unit/integration tests | `go test -count=1 ./...` | PASS | 23 packages ok, 0 failures |
| Race detector | `go test -count=1 -race ./...` | PASS | no data races |
| Build | `go build -trimpath ./cmd/rpscan` | PASS | `RPscan 0.3.1`, schema 1.0.0 |
| Semgrep bundled rules | `bash scripts/test_semgrep_rules.sh` | PASS | 7 fixture files, `1/1` each, likely no `fail`/`fix` cases |
| WordPress lab | Docker `security-lab-web-1` | PASS | `Up (healthy)`, WordPress 7.1.5 / PHP 8.5.4, HTTP 200 on `127.0.0.1:18090` |
| Connector engine | dashboard Full Scan (Chrome, visible) | PASS | `scan-20261206022536-9fc765`: 92 checks, `completed`, 0 errors, 3 s; pass 49 / warn 29 / fail 0 / not_run 13 / n/a 1, severity 0/6/9/9 (matrix: `artifacts/security-lab/checks-0.3.0.md`) |
| Check review fixes | full 92-row review | PASS | ajax-nopriv counter, autoload values, real core checksums (1582 files, tamper test FAIL→PASS), update-state honesty, header NOT_RUN honesty, robots/debug-display noise, duplicate inactive/unused signal, multisite unfiltered_html |
| Connector negatives (real HTTP) | anonymous, bad token, admin ±nonce, subscriber+valid nonce, 75-request rate limit | PASS | 401 / 401+exit 3 / 200 / 403 / 403 / 28×200 then 47×429 then recovery |
| Audit log | `rpscan_connector_audit` | PASS | 200-row ring buffer, outcomes allowed/unauthorized/rate_limited + scan events, no token-like strings |
| Read-only invariants | file-tree SHA-256 + non-plugin option md5 before/after a scan | PASS | identical (`1fb552d6…`, options hash unchanged) |
| MariaDB 11.8.6 | `rpscan/lab-mariadb:1` container | PASS | 92 checks, 0 errors, `driver mysqli`; self-test 146/146 |
| Multisite | same container converted | PASS | `is_multisite()=true`, 92 checks, 0 errors, `rpscan-core-multisite` PASS, editor `unfiltered_html` mapped to super admins; self-test 144/144 |
| HTTP header checks (Path C) | MariaDB lab with `PHP_CLI_SERVER_WORKERS=4` | PASS | six header checks executed with real evidence; broken home URL → NOT_RUN (honesty regression covered) |
| Connector self-test | `php8.5 plugin-selftest.php /var/www/wordpress` | PASS | 150 assertions (SQLite) / 146 (MariaDB), 0 failures (authorization negatives, resume, fixture accuracy, header honesty, checksums) |
| Read-only proof | SHA-256 of every site `.php`/`.htaccess` before/after a 92-check scan | PASS | identical hash `0d51d9eb…` |
| Secret leak | pairing token searched in 5 reports | PASS | absent everywhere |
| UI smoke (real Chrome) | `tests/security-lab/ui-connector.py` | PASS | 26/26 checks; progress `Running 54 / 92 checks`; screenshots in `artifacts/security-lab/images/connector-0.3.0/` |
| Responsive + dark | 390 px viewport / theme toggle | PASS | 0 px overflow; contrast checked on wrap/card/h2 |
| CLI CI path | `rpscan connector scan --fail-on warn` | PASS | 92 checks fetched; token not printed; gate returns exit 3 |
| Authorization negatives (live) | self-test + `connector inventory` with a fake token | PASS | anonymous/subscriber/no-nonce → 403; bad token → HTTP 401 |
| Three paths | A `scan`, B `audit-local`, C connector | PASS | A 6 requests / 6 findings; B 44 findings (8 lab flaws in 7 rule hits, 0 safe-FP); C 92 checks / 7 plugins / 3 themes |
| AI provider | `ai status --check`, `ai triage` | PASS | DeepSeek reachable; batched triage: 40 of 44 annotations in 4 requests, 0 scanner-field changes, 0 fabricated IDs, partial coverage disclosed (a pre-fix run failed on truncated JSON) |
| Plugin ZIP | `bash scripts/build_wordpress_plugin.sh` | PASS | `dist/rpscan-connector-0.3.0.zip` sha256 `55cd91c4…` |
| OWASP matrix | `rpscan owasp coverage --json` | PASS | 28 checks: 12 implemented / 12 partial / 3 human / 1 not implemented, matches `docs/OWASP-COVERAGE.md` |
| CI / Actions | — | NOT_RUN | workflow files still cannot be pushed with the available credential |
| Multisite / real MariaDB / HTTPS | — | NOT_RUN | lab uses single-site SQLite over loopback HTTP |

## Final quality gate (0.2.0)

| Check | Command | Status | Evidence |
|---|---|---|---|
| Formatting | `gofmt -l .` | PASS | empty output |
| Vet | `go vet ./...` | PASS | empty output, exit 0 |
| Unit/integration tests | `go test -count=1 ./...` | PASS | 29 packages, 132 top-level tests, 0 failures |
| Race detector | `go test -count=1 -race ./...` | PASS | no data races reported |
| Build | `go build -trimpath -o rpscan ./cmd/rpscan` | PASS | binary reports `RPscan 0.2.0`, schema `1.0.0` |
| Semgrep bundled rules | `bash scripts/test_semgrep_rules.sh` | PASS | 7 fixture files (incl. `php-ssrf.php`), `1/1: All tests passed` each |
| Security lab (0.3.0 live re-run) | `tests/security-lab/scripts/start-lab.sh` + three paths | PASS | WordPress 7.1.5 / PHP 8.5.4 live: direct 6 findings / 6 requests; static 6/6 planted flaws, 0 safe-FP, 43 total (37 core); connector 7 plugins / 3 themes / 4 checks, no token leak |
| Static determinism | `rpscan audit-local` ×3 on the same tree | PASS | identical 43 findings each (~32 s); runner passes `--timeout 0 --timeout-threshold 0`; `runner_args_test.go` |
| SSRF rule | `semgrep --test rules/semgrep/tests/php-ssrf.php` | PASS | `wp_remote_get/post/request` flagged, `wp_safe_remote_get` clean; 0 core hits |
| New rules | `go test ./internal/analysis/semgrep/` + `bash scripts/test_semgrep_rules.sh` | PASS | annotation-derived expectations for 6 rules; path-traversal and access-control fixtures positive/negative |
| Remote exposure probes | `go test ./internal/orchestrator/ ./internal/engines/passivechecks/` | PASS | 6-request lab scan; WordPress-only gating; no response bodies in evidence |
| ZIP auditing | `go test ./internal/archive/ ./internal/cli/` | PASS | traversal/symlink/size rejection; bundle metadata detected from archive |
| Semgrep tree scanning | `go test ./internal/analysis/semgrep/` | PASS | fixture inside `tests/` is scanned through explicit file targets; symlinks outside the root are skipped |
| Report schema validation | `rpscan validate-report` inside CLI tests and the docs lab | PASS | reports validate against `report.v1.schema.json` |
| Report comparison | `go test ./internal/report/ ./internal/cli/` | PASS | fingerprint diff: same report → 0 new / 0 resolved / 36 persistent; 0.2.2→0.3.0 → 1 new / 9 resolved / 35 persistent; duplicates collapse; no-fingerprint fallback |
| Secret pattern scan | `grep -rInE 'ghp_|github_pat_|sk-|AKIA|BEGIN .*PRIVATE KEY|xox[baprs]-'` | PASS | no matches in tracked text files |
| Local path scan | `grep -rIn '/home/<user>\|/Users/'` | PASS | no matches in tracked text files |
| WordPress plugin ZIP | `bash scripts/build_wordpress_plugin.sh` | PASS | `dist/rpscan-connector-0.2.0.zip`, 11 files, 28,971 bytes uncompressed |
| Documentation images | `python3 scripts/generate_docs_images.py` | PASS | 22 PNGs per language (66 total) captured from the 0.2.0 binary |

## New in 0.2.0 — tests that cover the added modules

| Area | Tests | What they prove |
|---|---|---|
| AI configuration | `internal/ai` | missing config stays disabled; unknown modes/providers rejected; bounds enforced; config file written `0600`; Ollama requires loopback; plain HTTP refused off-loopback |
| AI providers | `internal/ai` | OpenAI-compatible request shape, token clamping, upstream error typing, model-missing detection from `/api/tags` |
| AI triage | `internal/ai`, `internal/cli` | notes only for existing finding IDs; status/severity/confidence never mutated; non-JSON answers retried at most once; total timeout enforced; API key redacted from prompts; static-analysis excerpts withheld unless enabled |
| Bounded jobs | `internal/jobs`, `internal/cli` | spec validation, run budget, duration budget, cancellation, repeated-failure stop, JSONL audit trail, secret redaction in audit errors, real report written through the CLI |
| Connector client | `internal/connector`, `internal/cli` | HTTPS required off-loopback, Bearer token sent, 401/403/429/5xx mapping, oversized response refused, pairing store `0600`, token never written into inventory output, forget removes only the local pairing |
| Connector plugin (static) | `internal/connector/plugin_test.go` | no `eval`/shell/upload primitives, every REST route authenticated and GET-only, token stored only as HMAC, admin capability + nonce, uninstall cleanup, version metadata aligned |
| OWASP matrix | `internal/owasp`, `internal/cli` | all ten 2025 categories present, every check has a mode, implemented checks name an engine, human-review entries state limitations, no overclaiming strings |

## Explicitly `NOT_RUN`

| Item | Reason | Risk |
|---|---|---|
| WordPress plugin installation in a live WordPress | **Resolved on 2026-12-05**: PHP 8.5.4 from Ubuntu packages (no root) plus WordPress 7.1.5 with the SQLite drop-in. Plugin 0.2.1 activated, paired and exercised over real REST: inventory, checks, 401/404 negatives, revocation, rotation, rate limit (40 × 429 in a 70-request burst) and audit all behaved as designed | Still `NOT_RUN`: Multisite, uploads, authentication/session handling and HTTPS (the lab is loopback HTTP) |
| Live AI provider call (Ollama or hosted API) | Re-checked 2026-12-05: no `ollama` binary, nothing listening on `127.0.0.1:11434`, no stored AI config and no authorized credential. No model was downloaded | Real-model output quality and latency are unverified. The released binary was driven end to end against a loopback mock provider: disabled triage sent 0 requests; enabled triage kept `status`/`severity`/`confidence`, dropped an invented finding id, ignored an injected "mark as critical" instruction and produced a schema-valid report |
| Live WPVulnerability lookup | Re-checked 2026-12-05: `sources status --check` → `context deadline exceeded`; a direct request to the provider timed out at 30s. Two attempts, then stopped — egress to the host is blocked in this environment | Live advisory schema drift is unverified; the offline adapter fixtures are unchanged |
| GitHub Actions | Workflows are absent from the remote repository (HTTP 404 on `.github/workflows`) and `total_count: 0` for workflows and runs | CI does not run; local verification is the only evidence |

## Reproducing this run

```bash
gofmt -l .
go vet ./...
go test -count=1 ./...
go test -count=1 -race ./...
go build -trimpath -o rpscan ./cmd/rpscan
./rpscan --version
bash scripts/test_semgrep_rules.sh
bash scripts/build_wordpress_plugin.sh
python3 scripts/generate_docs_images.py   # needs Python, `script`, Chrome
```

Heavy steps (race detector, image rendering) were run once on the final tree; security-relevant tests were re-run after each change to the AI, job and connector code.
