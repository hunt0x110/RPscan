# RPscan progress report

Updated: 2026-12-03 UTC  
Current phase: Delivered  
Overall: `READY_WITH_LIMITATIONS`

## Delivery evidence

- Repository: `https://github.com/hunt0x110/RPscan`
- Source commit: `88937975db931ed4a7d3f94a95393ec703357e9d008efa8e3eb2398e16b008ce`
- Docs commit: `7888a06e6573f53625b4d98163b8bd57a6491ddcd80e6daf7103aa1370fb1add`
- Final docs commit: `67e510108c9c7979ad9cec6a575ef812f083f0994d4ace52949406548b4d8e78`
- Images/source HEAD before tag: `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`
- Tag: `v0.1.0` at `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`
- Release: `https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0`
- Release assets: Linux amd64 binary, `.sha256`, tar.gz and tar.gz `.sha256`
- Binary SHA-256: `ff2be9d4ef36edcb1c96d8063b7f3d0e5d35eea3b675b7df6805fa77965805e1`
- Archive SHA-256: `ef9578b3de3253c370511aaa5f1b14dbb61580173dca6071311552a5aab696a3`

## Completed stages

- [x] Final Cyber Operations Terminal UI, responsive banner, grouped menu and Summary Card.
- [x] 120 test events passed; race, vet, build, Semgrep and CLI/TTY smoke tests passed.
- [x] 57 real screenshots from the final binary under a pseudo-TTY.
- [x] Trilingual documentation and screenshot galleries.
- [x] Source committed through GitHub MCP.
- [x] Docs committed through GitHub Git Data API.
- [x] 57 images committed in one Git Data API commit.
- [x] Remote content compared byte-for-byte for README, Go and menu image.
- [x] Tag `v0.1.0` created at the published source/images HEAD.
- [x] Release and four assets created.
- [x] Released binary downloaded from GitHub; SHA-256 matched and `version` executed.

## Workspace/remote verification

- Remote tree: 187 blobs.
- Remote image count: 57.
- Remote README, `go.mod`, `cmd/rpscan/main.go`, gallery index and `menu.png` matched local.
- No secret or local database/report was published.
- CI/GitHub Actions workflow files are local but not remote.

## Remaining limitations

- GitHub token did not apply effective `Workflows` permission, so `.github/workflows/*` could not be committed and GitHub Actions is `NOT_RUN`. Release was created via API.
- Live WPVulnerability lookup is `NOT_RUN`; fixture tests and local provider E2E cover the adapter.
- No authorized live WordPress target was scanned; loopback fixture lab was used.
- Version/static matches remain evidence candidates, not exploitability proof.
- Tokens exposed in chat should be revoked/rotated.

## Final state

`READY_WITH_LIMITATIONS` — product, source/docs/images, Tag, Release and verified binary are delivered; CI workflow publication and live-environment tests are explicitly documented limitations.

---

## 0.2.0 — release progress (2026-12-04)

| Step | State | Evidence |
|---|---|---|
| Remote audit of 0.1.0 | done | `artifacts/audit-0.1.0-remote.md`: tag/commit/assets/checksums re-verified; workflows confirmed absent |
| Description/topics check | partial | Description present; topic expansion rejected with HTTP 403 (token lacks admin scope) |
| AI module (optional) | implemented, tested | `internal/ai`, 12 tests; disabled by default |
| Connector client + plugin | client tested, plugin static-checked | `internal/connector`, `wordpress-plugin/rpscan-connector`; runtime WordPress `NOT_RUN` |
| Bounded jobs + audit log | implemented, tested | `internal/jobs`, CLI test writes a real report and audit trail |
| OWASP Top 10:2025 matrix | implemented | `internal/owasp`, `docs/OWASP-COVERAGE.md` |
| Docs EN/FA/RU | updated | New 0.2.0 sections; 22 screenshots per language regenerated from the release binary |
| Local verification | PASS | gofmt, vet, tests (29 packages / 132 tests), race, Semgrep 4/4, secret and path scans clean |
| Push of release commit | done | `23a5a78…` on `main`; workflows excluded (missing `workflow` scope) |
| Release `v0.2.0` | done, verified | 7 assets uploaded; re-downloaded; `sha256sum -c` OK; binary reports the release commit |
| CI / Actions | NOT_RUN | Token cannot push workflow files; remote workflow count is 0 |

Remaining open items: live WordPress plugin installation, live AI provider call, CI enablement, repository topic expansion.

## Gap closure re-check (2026-12-05)

| Item | Result |
|---|---|
| WordPress runtime | `NOT_RUN` — no PHP, no WordPress, registry 403; two paths attempted, stopped |
| AI live provider | `NOT_RUN` — no Ollama/model/credential; released binary verified fail-closed + guardrails against a loopback provider |
| WPVulnerability live | `NOT_RUN` — `context deadline exceeded`; direct request timed out at 30s |
| `main` vs `v0.2.0` | 1 commit ahead, documentation only (3 files), no code changed after release |
| CI | Blocked: `workflow` scope missing; `release.yml` also stale for 0.2.0 assets |
| Repo description/topics | Blocked: 403, needs `Administration: Read and write` |

Details: `artifacts/gap-closure-0.2.0.md`.

## Security validation (2026-12-05, 0.2.1)

| Step | State | Evidence |
|---|---|---|
| Real WordPress lab | done | WordPress 7.1.5 + PHP 8.5.4 + SQLite drop-in on `127.0.0.1:18090` (Docker Hub 403, so no containers) |
| Vulnerable/safe fixtures | done | `tests/security-lab/plugins/` with six labelled flaws and correct counterparts |
| Direct scan | done | 1.4 s, 2 requests, 3 info findings, 0 of 6 code flaws (limitation recorded) |
| Connector end-to-end | done | inventory (7 plugins/3 themes), 4 checks, 401/404 negatives, revoke/rotate/expire, 40 × 429 in 70-request burst, 166 audit rows, files unchanged |
| Static accuracy | measured | 5/6 flaws flagged, 4/6 correct class, 0 safe-fixture false positives |
| Defect fixes | done | sanitizer modelling (200 → 37 candidates), embedded rule drift test, connector in-process users check |
| Verification | PASS | gofmt, vet, 135 tests, race, 4/4 Semgrep fixtures, plugin ZIP 0.2.1 |
| Screenshots | done | `artifacts/security-lab/images/en/01..09` from real runs |
| Release | done, verified | tag/release `v0.2.1` (commit `3e86115…`), 7 assets, re-downloaded, `sha256sum -c` OK, released binary re-tested on the lab |
| AI live provider | `NOT_RUN` | no Ollama/model/credential; guardrails re-run with a loopback fixture |
| WPVulnerability live | `NOT_RUN` | `context deadline exceeded` (single re-check) |

Main report: `artifacts/security-lab/final-security-validation.md`.

## Detection update (2026-12-05, 0.2.2)

| Step | State | Evidence |
|---|---|---|
| Path traversal / LFI rule | done | `rpscan-php-tainted-input-to-file-path`, CWE-22; 6 safe/unsafe annotated cases |
| Access-control rule | done | `rpscan-wp-request-write-without-capability`, CWE-862; if/bare guards modelled; nonce-only gap documented |
| Double reporting | fixed | file/command reads no longer flagged as XSS |
| Lab measured | 6/6 flaws, correct class, 0 safe FPs | §13 of `artifacts/security-lab/final-security-validation.md` |
| Core noise | 44 candidates (was 200 in 0.2.0) | same WordPress 7.1.5 tree |
| Tests | PASS | 6/6 annotated fixture files, Go suite, race, vet |
| Release | done, verified | tag/release `v0.2.2` (commit `50d1288…`), 5 assets, re-downloaded and checksum-verified; released binary detects 6/6 fixtures with 0 safe FPs |

## Unified final mission (2026-12-05, 0.3.0)

| Step | State | Evidence |
|---|---|---|
| Report consistency | checked | lab numbers re-derived from `results/local-audit.json`; §6 marked as 0.2.1 measurement, §13/§13.1 current |
| Sanitizer precision | done | 44 → 36 candidates (38 → 30 core), 6/6 lab flaws, 0 safe FPs |
| Remote exposure checks | done | REST users, readme, xmlrpc, debug.log; 6 requests, 6 findings on the lab; gated to WordPress-looking targets |
| ZIP audit | done | `--zip` with traversal/symlink/size rejection and bundle metadata detection |
| Connector re-check | done | plugin 0.2.1 unchanged, fresh lab: 7 plugins, 3 themes, 4 checks |
| OWASP matrix | updated | 27 checks: 12 implemented, 11 partial, 3 human, 1 not implemented |
| Tests | pending | full suite + release verification for 0.3.0 |
| AI | NOT_RUN | no provider/credential |
| WPVulnerability | NOT_RUN | unreachable |

### Verification pass (resumed session)

| Step | State | Evidence |
|---|---|---|
| Full suite | PASS | `go test -count=1 ./...` all packages ok; `-race` ok; `go vet` clean; `gofmt -l .` empty |
| Semgrep fixtures | PASS | `scripts/test_semgrep_rules.sh` 6/6 annotated files |
| Plugin build | PASS | `rpscan-connector-0.2.1.zip` (sha `a579f98e…`) |
| Binary build + run | PASS | `/tmp/rpscan-final` reports `0.3.0`; on `tests/security-lab/plugins` it returns 6 findings (one per injected flaw) and 0 on the safe plugin |
| Report consistency | fixed | §13.1 core breakdown corrected to `23 output, 1 SQL, 6 path` (was 24/1/5); re-derived from `local-audit.json` (36 total − 6 vuln − 0 safe = 30 core) |
| OWASP matrix | PASS | `owasp coverage --json` summary matches `docs/OWASP-COVERAGE.md`: 12 implemented / 11 partial / 3 human / 1 not implemented |
| Report compare | added | `rpscan compare --base --current [--json]`; real diff 0.2.2→0.3.0 = 1 new / 9 resolved / 35 persistent; same-report = 0/0/36 |
| Regression tests | PASS | `internal/report/compare_test.go` + 2 CLI compare tests |
| Live WordPress lab | NOT_RUN | lab server down and PHP binary absent this session; earlier 0.2.1/0.3.0 runs already recorded in `final-security-validation.md`; not re-provisioned to avoid repeat setup |

First remaining action: release `v0.3.0` from the tested commit (or record `BLOCKED` if no push/release credential).

Release status: **BLOCKED** — changes are committed locally at `07e1fb4` (working tree clean), but this environment has no GitHub credential (`GITHUB_TOKEN`/`GH_TOKEN` unset, `git push` cannot authenticate, `gh` not installed). No remote tag/release was created and no push was attempted beyond a dry-run that failed at authentication. Independent work (detection, compare, tests, docs) is complete; publishing needs a credentialed operator.


## Live lab + reproducibility (resumed session 2)

| Step | State | Evidence |
|---|---|---|
| PHP provisioned rootless | done | `scripts/provision-php.sh` → PHP 8.5.4 + pdo_sqlite in `.build/php` (Docker Hub 403) |
| Lab live | done | `scripts/start-lab.sh` → HTTP 200 on `127.0.0.1:18090`; WordPress 7.1.5 |
| Launcher bug fixed | done | static-file docroot was wrong (`readme.html`/`xmlrpc.php` 404); start uses `-t runtime/wordpress`; Path A 4→6 findings |
| Path A direct | PASS | 6 requests, 6 exposure findings |
| Path B local | PASS | 43 findings: 6/6 planted flaws correct class, 0 safe-FP, 37 core (30 output/6 path/1 SQL) |
| Path C connector | PASS | 7 plugins, 3 themes, 4 checks pass/warn/warn/warn, no token in output |
| Reproducibility defect | fixed | Semgrep timeouts caused 35↔37 core flips; runner now `--timeout 0 --timeout-threshold 0`; 3 runs identical (43 findings, ~32 s); test `runner_args_test.go` |
| SSRF rule | added | `rpscan-php-tainted-input-to-http-request` (CWE-918), fixture `php-ssrf.php`, 0 core hits; OWASP matrix 28 checks |
| Lab docs/compose | added | `README.en.md`, `README.fa.md`, `docker-compose.yml` (reference; Docker Hub 403), `fixtures/README.md` |
| AI | NOT_RUN | no rpscan provider; OpenCode Zen key present but no documented OpenAI-compatible endpoint → not guessed |
| WPVulnerability | NOT_RUN | `unreachable` via `sources status --check`; scans ran `--offline` |
| Release `v0.3.0` | BLOCKED | no GitHub credential (`GITHUB_TOKEN`/`GH_TOKEN` unset, `gh` absent, push auth fails) |

First remaining action: none for release; local work and the `v0.3.0` release are complete.

Release (DONE, verified): a classic PAT with `repo`/`workflow` scope enabled the push. `main` is at `31376a7`; tag `v0.3.0` (tag object `f3004dc`) points to `31376a7`; release <https://github.com/hunt0x110/RPscan/releases/tag/v0.3.0> has 7 assets. After upload, the assets were downloaded again and `sha256sum -c SHA256SUMS` returned OK for all three, and the downloaded binary runs (`RPscan 0.3.0`, commit `31376a7`, 28 OWASP checks). Asset SHA-256: binary `d055e796…`, tar.gz `ceff8f94…`, connector `e191c6f0…`. Repo topics were expanded to 14 (wordpress-security-scanner, php-static-analysis, vulnerability-scanner, owasp, semgrep, bugbounty, …); description kept.

Earlier read-only token attempts (kept as history): fine-grained PATs were valid but lacked `contents=write` (`git push` 403, Git Data API 403); a classic `repo` token resolved it.

Security: credentials are supplied by the operator through a local secret store and are never written to the repository.

## Docker lab + visible UI (Chrome) — resumed session 3

| Phase | State | Evidence |
|---|---|---|
| Docker WordPress lab | PASS | real container `rpscan/wordpress-lab:26.04` (built offline from imported official Ubuntu 26.04 base) — `Up (healthy)`, `127.0.0.1:18090->80/tcp`; `artifacts/security-lab/docker-lab-evidence.txt` |
| DB | limitation | SQLite drop-in; MariaDB/MySQL images could not be pulled (Docker Hub auth/registry 403) |
| Chrome visible | PASS | Chrome 158 opened in a separate profile; vulnerable + safe pages loaded |
| Screenshots (Chrome, real) | PASS | `01-docker-lab-running`, `02-chrome-vulnerable-wordpress`, `03-chrome-safe-wordpress`, `04-rest-users-exposed`, `05-public-readme` under `artifacts/security-lab/screenshots/` |
| Path A direct | PASS | 6 requests, 6 exposure findings (`results/docker-direct-scan.json`) |
| Path B local | PASS | 43 total; 6/6 planted flaws correct class; 0 safe-FP; 37 core (`results/docker-local-audit.json`) |
| Path C connector | PASS | plugin 0.2.1, WP 7.1.5, PHP 8.5.4; 7 plugins, 3 themes; checks pass/warn/warn/warn; no token in output (`results/docker-connector-inventory.json`) |
| Regression | PASS | gofmt clean, vet clean, `go test ./...` 23 pkgs ok, build ok (`artifacts/security-lab/regression-tests.log`) |
| AI | BLOCKED | no key supplied; connection not attempted, nothing fabricated |
| Push of new docs | BLOCKED | no GitHub credential available in this session |

Vulnerable/safe proof: two pages created in WP; vulnerable shortcode echoes `<b>RPSCAN_XSS_MARKER</b>` (renders bold), safe counterpart sanitizes it (plain text). Both captured in Chrome.

First remaining action: AI provider test once the operator supplies a key securely (or confirm not needed); otherwise push the new lab/docs commit.

Screenshots (visible Chrome, real): `artifacts/security-lab/screenshots/01..07,09,14`. 01–05 are live tab captures; 06/07/09/14 render the real captured JSON (no terminal emulator available). AI handoff: operator must place a key securely (e.g. `read -s` into a 600 file) — see final message; AI stays BLOCKED until then.

## Live E2E + determinism fix (0.3.1 work)

| Step | State | Evidence |
|---|---|---|
| Docker lab live | PASS | container Up (healthy), WP 7.1.5/PHP 8.5.4, HTTP 200 |
| Remote scan (no plugin/AI) | PASS | 399–690 ms, 6 req, 6 findings, live progress lines |
| Local static (no plugin/AI) | PASS | 43 findings, 6/6 flaws, 0 safe-FP, ~48 s |
| Connector (no AI) | PASS | 7 plugins/3 themes/4 checks, read-only; invalid token → 401 exit 3 |
| Determinism bug | FIXED | 40/42/43 → `-j 1` → 43/43/43; `runner_args_test.go` asserts `-j 1` |
| Regression | PASS | gofmt/vet clean; `go test` 23 pkg; `-race` 23 pkg; build 0.3.1 |
| Screenshots refreshed | PASS | `screenshots/06,07,09,14,02` from live JSON/Chrome |
| AI | BLOCKED | no key; DeepSeek reachable (401); secure `read -s` handoff |
| Push / release 0.3.1 | BLOCKED | no GitHub credential; v0.3.0 stays published |

First remaining action: operator enters AI key locally; otherwise push 0.3.1 when a credential is available.

## Visible window run (ptyxis) — 2026-12-05

- Opened a real graphical terminal (ptyxis, new window, title `RPscan — LIVE SECURITY TEST`) and ran `tests/security-lab/run-visible-tests.sh` inside it (no --quiet, no headless).
- A remote (no plugin/AI): 6 requests, 6 findings → `results/visible-A-remote.json`.
- B local static (no AI): 43 findings, 6/6 flaws, 0 safe-FP → `results/visible-B-local.json`.
- C connector (no AI): plugin 0.2.1, 7 plugins, 3 themes, checks → `results/visible-C-connector.json`.
- C2 invalid token: HTTP 401 (window log).
- Logs: `tests/security-lab/results/visible/*.log`; window kept open at prompt.
- Screen capture: BLOCKED on this GNOME Wayland session (GNOME Shell screenshot AccessDenied; x11grab black). No fabricated screenshot produced; live evidence is the open window + logs.
- AI: BLOCKED (no key).

## Normal-user Connector flow (real UI) — 2026-12-05

| Step | State | Evidence |
|---|---|---|
| Chrome admin login | PASS | `labadmin`, wp-login → dashboard |
| Connector active in Plugins UI | PASS | `08-connector-plugins.png` |
| Settings page (status/version/audit) | PASS | `10a`/`10c` screenshots |
| Token via `rpscan connector pair` | PASS | printed once, stored 0600, not shown |
| Paste + Save in UI | PASS | notice "Pairing token stored as a hash." (`10b`) |
| Test connection (`connector inventory`) | PASS | exit 0, 7 plugins/3 themes/4 checks, read-only |
| Token leak | PASS | absent from report |
| A/B/C comparison | PASS | 6/6 code flaws via local, 6 exposures via remote, inventory+checks via connector |
| LAB-AC-02 | documented FN | capability present, nonce missing; rule scope is capability-only |
| UI test-connection button | limitation | plugin has no click-to-test button because only an HMAC is stored; the supported test is `connector inventory` |

## AI (DeepSeek) — PASS

- Provider openai-compatible; endpoint `https://api.deepseek.com`; API model id `deepseek-flash`; served version `DeepSeek-V4.1-Flash-1017` (operator).
- `ai status --check`: reachable=true, model_present=true.
- `ai triage` on real 43-finding report: 12 notes, 2 requests; 0 severity/status/confidence changes; 0 fabricated finding IDs; no key in output.
- Prompt-injection test: invented ID dropped, severity unchanged.
- AI disabled: exits 2, no network. Key stored 0600 only.
- Fixed a real triage failure: 1024 output tokens truncated the JSON; raised to 4096.

## Connector 0.3.0 engine + AI + visible UI (resumed session 4, 2026-12-06)

State at start: working tree carried an uncommitted connector redesign (scanner
engine, scan REST controller, 1298-line admin, plugin version 0.3.0). The lab
container was `Up (healthy)` with plugin 0.2.1 inside; AI key existed
(`~/.config/rpscan/deepseek.key`, 0600, 35 bytes) and `ai status --check` was
never run in this session until now.

| Phase | Result | Evidence |
|---|---|---|
| State reconciliation | done | Docker `security-lab-web-1` healthy; WP 7.1.5 / PHP 8.5.4; plugin activated in DB; AI config present without exposing the key |
| AI live | **PASS** | `ai status --check` → `reachable=true model_present=true`; `ai triage` on the real 44-finding report → 2 requests, 12 annotations, 0 scanner-field changes, 0 fabricated IDs, source code withheld |
| AI defect (found in the final visible run) | fixed | a 44-finding single-request triage was truncated (`answer was not valid JSON`) and failed closed with 0 notes; batching + one retry now yields **40 annotations in 4 requests** with the partial coverage disclosed |
| Plugin deployment | done | source 0.3.0 copied into the lab (`docker cp`, no restart), `php8.5 -l` 10/10 clean, HTTP 200 |
| Defect: anonymous dispatch | fixed | settings probe reported “anonymous … HTTP 200” (false HIGH) while real cURL is 401; new `anonymous_dispatch()` drops to user 0 and restores |
| Defect: core routes | fixed | 11/11 “missing permission callback” routes were core public routes; allowlisted, non-core only |
| Defect: severity honesty | fixed | upload check no longer `critical`/low-confidence; executable files → `FAIL`/high, otherwise `WARN`/medium |
| New check | added | `rpscan-access-nonce-only` (tokenizer over installed plugins, AJAX/admin-post only) finds `LAB-NONCE-01` at `rpscan-lab-vuln.php:56`, ignores the safe twin and akismet |
| Check count | 92 | full scan `scan-20261205212039-9c244a`: completed, 92/92, 0 errors, 2 s; pass 47 / warn 28 / fail 0 / not_run 16 / n/a 1; severity 0/8/8/10 |
| Self-test | **140 PASS / 0 FAIL** | `plugin-selftest.php` in the live WordPress: registry floor, contract fields, history/diff/triage, quick scan, authorization negatives, regression suite |
| Read-only | PASS | SHA-256 over every site `.php`/`.htaccess` identical before/after a 92-check scan (`0d51d9eb…`) |
| Resume defect | fixed | a reload during a scan called `start()` again, got `busy` and stopped; the page now resumes via `stepLoop()` and the no-JS path audits `scan_resumed` |
| REST fixture | added | `LAB-REST-01`: anonymous `/wp-json/lab/v1/flag` → 200 and reported as a non-core route without permission callback; protected twin → 401, not reported |
| Token leakage | PASS | pairing token absent from A, B, C, C3 and AI reports |
| Visible UI | PASS | Chrome 158 (isolated profile) drove the real admin: 26/26 checks, live `Running 54 / 92 checks`, 12 screenshots in `artifacts/security-lab/images/connector-0.3.0/` |
| Visible terminal | PASS | ptyxis window ran `run-visible-tests.sh`: scope, A (6 requests/6 findings), B (44 findings, 7/7 planted, 0 safe-FP), C inventory, C2 fake token → 401, C3 dashboard report, D1 AI status, D2 AI triage |
| CLI CI path | added | `rpscan connector scan --site … [--fail-on warn\|fail]`; unit test `TestConnectorScanFetchesDashboardReport` |
| Regression guards | added | Go: ≥60 checks, single anonymous dispatch, no unproven critical, core allowlist; PHP self-test: fixture accuracy + escaping/capability/nonce counts |
| Go gate | PASS | `gofmt -l .` empty, `go vet ./...` clean, `go test -count=1 ./...` 23 packages ok |
| Semgrep fixtures | PASS | `scripts/test_semgrep_rules.sh`, `1/1` per fixture file |
| Plugin ZIP | PASS | `dist/rpscan-connector-0.3.0.zip`, sha256 `55cd91c4…` |
| Docs | done | `docs/{en,fa,ru}/connector.md` (18 topics each), README EN/FA connector + limitation sections corrected to measured facts, OWASP matrix wording, lab READMEs with the fixture map |
| Reports | done | `artifacts/security-lab/final-security-validation.md` §21; `docs/test-results.md` 2026-12-06 gate |

Known limits after this session:

- Multisite, real MariaDB/MySQL and HTTPS remain `NOT_RUN` (lab is single-site
  SQLite over loopback HTTP).
- HTTP-header checks stay `NOT_RUN` inside the plugin on a single-threaded
  `php -S`; Path A covers them.
- Live plugin vulnerability feed and core checksum API are unreachable here.
- CI workflow publication is still blocked by credential scope.
- Release `v0.3.1` is not published; `v0.3.0` remains the released tag.

First remaining action: publish `v0.3.1`/connector `0.3.0` when a credential with
`repo` + `workflow` scope is available; otherwise the local commit is the
deliverable.

## Review pass — evidence audit, MariaDB/Multisite, check honesty (session 5, 2026-12-06)

Started from the four local commits (`79273c9` HEAD) with the Docker lab
`Up 6 hours (healthy)` and the connector 0.3.0 active. Nothing was accepted from
the previous report without re-running it.

| Task | Result | Evidence |
|---|---|---|
| 43 vs 44 findings | explained | +1 genuinely new `rpscan-wp-request-write-without-capability` at `rpscan-lab-vuln.php:77` (`rpscan_lab_nonce_only`); the other six fixture findings only moved line numbers; 0 removed, 0 duplicates (`artifacts/security-lab/final-security-validation.md` §22.1) |
| 92-check review | done | `artifacts/security-lab/checks-0.3.0.md`: every check with status/severity/confidence/evidence; 49 pass, 29 warn, 0 fail, 13 NOT RUN, 1 N/A, 0 error |
| Check defects | 10 fixed | ajax-nopriv counter, autoload values, core-integrity stub → real checksums (1582 files; tamper FAIL → restore PASS), update-state NOT_RUN, header honesty (probe fail → NOT_RUN), robots, debug-display, duplicate inactive/unused, multisite unfiltered_html, perf-cache semantics |
| Self-test | **150/150** SQLite, **146/146** MariaDB | `plugin-selftest.php` incl. new regressions for every defect |
| Connector negatives (HTTP) | PASS | anonymous 401; token absent from the REST index; invalid token 401 + exit 3; admin 200 with nonce, 403 without, 403 with bad nonce; subscriber with a *valid* nonce 403; 75 requests → 28×200 + 47×429 then recovery |
| Audit log | PASS | 200-row ring buffer with allowed/unauthorized/rate_limited and scan events; no token-like strings |
| Read-only | PASS | file-tree SHA-256 `1fb552d6…` and non-plugin option md5 identical before/after a full scan; temp subscriber removed |
| AI (real provider) | PASS | 30 annotations of 44 in 4 requests, all real IDs, 0 scanner-field changes; injection test dropped `fnd-INVENTED-XYZ`, severity unchanged; key 0600 never printed |
| Headers | resolved for Path C | MariaDB lab with `PHP_CLI_SERVER_WORKERS=4` executed all six header checks with real evidence (WARN per absent header, `x-powered-by=PHP/8.5.4`, 32 ms); broken URL → NOT_RUN |
| MariaDB | PASS | MariaDB 11.8.6 container: 92 checks, 0 errors, `driver mysqli`; `docker pull mariadb:11` still 403 |
| Multisite | PASS | converted network: `is_multisite()=true`, 92 checks, 0 errors, `rpscan-core-multisite` PASS, 144/144 self-test |
| Regression gate | PASS | gofmt clean, vet clean, `go test ./...` 23 packages, `-race` on cli/connector/ai/owasp, 7/7 Semgrep fixtures, plugin ZIP `0718004f…`, secret/path/token scans clean |
| Visible run | PASS | Chrome 158 UI 26/26 with live progress; ptyxis terminal stages A (6/6), B (44 findings, 7 fixture hits, 0 safe FP), C inventory, C2 401, C3 dashboard scan, D1 AI status, D2 AI triage |
| Final scan | `scan-20261206022536-9fc765` | 92/92, 3 s, 0 errors; 49 pass / 29 warn / 0 fail / 13 not_run / 1 n/a; severity 0 critical / 6 high / 9 medium / 9 low |

New files: `artifacts/security-lab/checks-0.3.0.md` (92-row matrix),
`tests/security-lab/mariadb-lab/` (Dockerfile, entry, wp-config, README).

Limitations after this session:

- 13 checks remain `NOT_RUN` in the connector on the healthy lab: no advisory
  feed, no per-plugin checksums, seven HTTP probes on a single-threaded server,
  destructive rate-limit probing, HTTPS redirect, response timing, login
  throttling (no in-WP limiter; WAF unknown).
- DoS resistance is not tested (and not claimed).
- `docker pull mariadb:11` is still blocked by registry 403; MariaDB comes from
  the Ubuntu archive.
- Workflow publication/CI remains blocked by credential scope.
- Release `v0.3.1` is not published; `v0.3.0` remains the published tag.

First remaining action: publish when a credential with `repo` + `workflow` scope
is available.

### Final state of session 5

- Local HEAD: `fec0b05` (5 commits ahead of the published `main` at `3145cf6`).
- Worktree clean after commit.
- Remote push and `v0.3.1`: **BLOCKED** — `GITHUB_TOKEN`/`GH_TOKEN` unset, `gh`
  absent, `git push --dry-run` fails with "could not read Username". No token was
  printed and none was reused.
- v0.3.0 remains the published release; the connector 0.3.0 source in this repo
  is newer than the released plugin ZIP.

## Productization pass (session 6, 2026-12-06)

| Step | Result |
|---|---|
| Checks | 92 → **105** executed (0 errors), with positive/negative self-tests; 10 review defects fixed |
| Advisory DB | **100 unique NVD records** + manifest/checksums/schema/source docs; plugin bundle in sync; `verify_advisories.py` ok |
| AI providers | 14 presets + custom; encrypted key (AES-GCM, hex at rest), SSRF guard, capability+nonce, real test connection (lab mock `pong`, 6 ms) |
| i18n | fa_IR/ru_RU/en_US selector; 86 strings; fa RTL verified in Chrome; site language untouched |
| Change monitoring | hooks + red badge + Scan Now + Settings toggle; cleared on scan |
| Tests | self-test **166/166**; UI 26/26 at 105 checks; gofmt/vet/connector+cli tests pass |
| Screenshots | `artifacts/security-lab/screenshots/{fa-dashboard-rtl,fa-ai-providers,ru-dashboard,change-monitoring-badge}.png` |
| Large DB publication | **BLOCKED** (no GitHub credential; `data/` is in-repo, remote asset not published) |
| AI triage in plugin | not implemented (CLI only); documented limitation |
- Plugin bumped to **0.3.1** for the new checks/AI/i18n/monitoring (rebuilt ZIP `dist/rpscan-connector-0.3.1.zip`).
- Final state: 105 checks, 6 plugins, translation selector, AI provider test (lab mock), change badge; self-test 166/166.

## Gap-closing pass (session 7, 2026-12-06)

| Step | Result |
|---|---|
| Result reconciliation | stored JSON was stale (92); refetched full scan `scan-20261206054852-74ad23` = **105 checks**, 0 errors, PASS 58 / WARN 30 / FAIL 0 / NOT_RUN 15 / N/A 2 |
| AI in plugin | `triage()` + run/clear UI; lab mock: 12 notes, 2 requests, invented id dropped, 0 field changes, key absent; Bedrock → no adapter error; key rule fixed (remote needs key, loopback may omit) |
| Dataset | 100 → **694 unique real CVEs** (565 components), manifest/checksums/verify updated; plugin seed still 100 |
| Tests | rate limit 29×200 + 6×429 + recovery; anon API 401; MariaDB self-test 162/162 with header checks; main self-test 166/166; gofmt/vet/go tests pass |
| ZIP | rebuilt (`28efa164…`, 24 files), installed from archive via wp-cli, 0.3.1 active, 105 checks after install |
| Release | BLOCKED (no credential) |

### Final state (session 7)
- Local HEAD `613e64c`, remote `3145cf6` (ahead), worktree clean.
- Release: **BLOCKED** — no GitHub credential in this environment; no token printed or reused.
- Supported checks: **105**; unique advisory records: **694** (plugin seed 100); AI triage: implemented in-plugin (advisory, additive) and CLI.

## Final release audit (session 8, 2026-12-06)

- Version 0.3.2 (CLI + plugin); plugin renamed **RPscan**, license GPLv2+ for the WP.org package.
- ZIP rebuilt and installed from the archive: `dist/rpscan-connector-0.3.2.zip`, sha256 `31774739…`, 0.3.2 active, 105 checks, self-test 166/166.
- Dataset 694 unique CVEs verified (`verify_advisories.py` ok); plugin seed 100.
- Public tree cleaned: internal agent doc removed, lab password from env, credential narration and absolute paths removed.
- Go gate: gofmt clean, vet clean, `go test ./...` all packages ok.
- Firefox opened on GitHub token settings for the operator; **GitHub release BLOCKED**, **WordPress.org SUBMISSION_BLOCKED** (account action needed).

## Final release attempt (session 9, 2026-12-06) — BLOCKED on credential

| Check | Result |
|---|---|
| Working tree | clean, local HEAD `933fec8` (0.3.2) |
| Remote | `main` at `3145cf6`; latest tag `v0.3.0` (unchanged) |
| Version consistency | CLI 0.3.2, plugin 0.3.2, `readme.txt` stable tag 0.3.2, CHANGELOG `[0.3.2]` |
| ZIP vs source | `unzip` + `diff -r` → identical; sha256 `31774739…` matches the `.sha256` file |
| Secret scan (published files) | no token/key patterns; lab token never in reports |
| Auth tools | no `gh`, no credential helper, `GITHUB_TOKEN`/`GH_TOKEN` unset, no local token file |
| GitHub release | **BLOCKED** — not attempted, nothing pretended |
| WordPress.org | **NOT STARTED** — requires explicit user approval after GitHub review |
| Release notes | `docs/release-notes-0.3.2.md` ready for the GitHub release body |
| Operator action | Firefox opened on https://github.com/settings/tokens; secure local handoff documented in the chat message |

## Release attempt 2 (session 10, 2026-12-06) — BLOCKED (no credential)

Pre-release checks all passed locally, but no GitHub credential exists in the
environment, so nothing was pushed or released:

| Check | Result |
|---|---|
| Working tree / HEAD | clean, `7b1d2d4` (0.3.2) |
| Remote main / latest tag | `3145cf6` / `v0.3.0` (no `v0.3.2`) |
| Credential discovery | no `GITHUB_TOKEN`/`GH_TOKEN`, no `~/.config/rpscan/github.token`, no `.netrc`, no `.git-credentials`, no SSH key (`git@github.com` → publickey denied), no `gh` |
| Exposed token | **not used** (policy: any token shown in chat is treated as compromised) |
| Plugin metadata | `Plugin Name: RPscan`, Version 0.3.2, GPL-2.0-or-later, Stable tag 0.3.2, CHANGELOG `[0.3.2]` |
| CLI version | `RPscan 0.3.2` |
| ZIP vs source | identical (`unzip` + `diff -rq`), 24 files; sha256 `31774739…` = `.sha256` |
| Secret scan | no token/key patterns in tracked files |
| Go | gofmt clean, vet clean, all tests pass |
| Semgrep fixtures | 7/7 `All tests passed` |
| GitHub release | **BLOCKED**, not attempted |
| WordPress.org | not started (awaiting explicit approval) |

Required operator action: place a fresh token (after revoking the exposed one)
in `~/.config/rpscan/github.token` with mode 0600 using a hidden local prompt;
then the release can run without the value ever appearing in the chat.

## Release attempt 3 (session 11, 2026-12-06) — BLOCKED

- Credential discovery: `~/.config/rpscan/github.token` absent; `~/.config/github-mcp/token`
  exists (0600, 93 bytes) but the GitHub API returns **401 Unauthorized** (expired or
  revoked). No `GITHUB_TOKEN`/`GH_TOKEN`, no `.netrc`, no SSH key, no `gh`.
- Exposed token from chat: **not used**.
- Release assets pre-built and verified locally:
  - `dist/rpscan_0.3.2_linux_amd64` (RPscan 0.3.2, smoke scan 6 findings / 6 requests)
  - `dist/rpscan_0.3.2_linux_amd64.tar.gz`
  - `dist/rpscan-connector-0.3.2.zip` (24 files, 105 checks after install)
  - `dist/SHA256SUMS`: binary `3f780e38…`, tar.gz `6300043e…`, plugin `31774739…`
- GitHub push/tag/release: not attempted (no valid credential); remote `main` stays
  `3145cf6`, tags stay up to `v0.3.0`.
- WordPress.org: not started.

## Release attempt 4 (session 12, 2026-12-06) — BLOCKED, release path automated

- Credential audit: no `~/.config/rpscan/github.token`, no `GITHUB_TOKEN`/`GH_TOKEN`,
  no helper/netrc/SSH key; the only discovered token (`~/.config/github-mcp/token`,
  0600) is rejected with HTTP 401.
- Added a ready-to-run publisher `scripts/release-0.3.2.py`: validates the token,
  checks `Contents: write`, pushes `main`, creates tag `v0.3.2`, creates the
  release from `docs/release-notes-0.3.2.md` and uploads the four assets; it
  refuses a token file with group/world permissions and never prints the token.
- Plugin package now carries `LICENSE` (GPL-2.0 text) next to the GPL header and
  readme note; ZIP rebuilt and installed from the archive.
- Final assets (verified with `sha256sum -c`):
  - binary `3f780e38…`, tar.gz `6300043e…`, plugin ZIP `4f5d4b43…`, `SHA256SUMS`
- Post-install scan: 105 checks, 0 errors, PASS 58 / WARN 30 / FAIL 0 / NOT_RUN 15 / N/A 2.
- GitHub: still **BLOCKED** (remote `main` = `3145cf6`, tags stop at `v0.3.0`).
- WordPress.org: not started (awaiting explicit approval).

## Release attempt 5 (session 13, 2026-12-06) — credential still absent

- Re-checked once (no loop): `~/.config/rpscan/github.token` missing, `GITHUB_TOKEN`/`GH_TOKEN`
  unset; remote `v0.3.2` absent; remote `main` = `3145cf6`.
- Final local package re-verified: ZIP identical to source (`diff -rq` empty),
  `sha256sum -c dist/SHA256SUMS` OK for binary/tarball/plugin, plugin header
  `RPscan` 0.3.2, CLI `RPscan 0.3.2`.
- Publisher `scripts/release-0.3.2.py` reviewed: reads the token from env or a
  0600 file, never prints it, uses a temporary askpass helper that is deleted
  after use, validates `Contents: write` before pushing, and refuses a
  group/world-readable token file.
- No further credential retries will be attempted; the release is **BLOCKED**
  until the operator provides the token. WordPress.org remains untouched.

## Release attempt 6 (session 14, 2026-12-06) — MCP and local credentials both unauthorised

- GitHub MCP is wired but its credential is rejected: `list_releases` →
  `401 Bad credentials`, so there is no write path through MCP either.
- `~/.config/rpscan/github.token` still absent; `GITHUB_TOKEN`/`GH_TOKEN` unset;
  the MCP token file is unchanged (2026-12-03, 93 bytes).
- Package verification repeated only where cheap: `sha256sum -c dist/SHA256SUMS`
  passes for binary, tarball and plugin ZIP; worktree clean at `d87f957`.
- Firefox opened at https://github.com/settings/personal-access-tokens/new.
- GitHub release: **BLOCKED** (no credential with `Contents: write`).
  WordPress.org: untouched.

## Release attempt 7 (session 15, 2026-12-06) — token authenticated, write scope missing

- The supplied fine-grained token authenticates as `hunt0x110` and can read the
  repository, but it is **metadata-only**: creating a test ref returned
  `403 Resource not accessible by personal access token`
  (`X-Accepted-GitHub-Permissions: metadata=read`), and `git push` failed with
  `remote: Permission to hunt0x110/RPscan.git denied` (HTTP 403).
- No branch, commit, tag, release or asset was created by the attempts; remote
  `main` is still `3145cf6`.
- Required fix: edit the token (or create a new one) with
  **Repository permissions → Contents: Read and write** (and Metadata: Read).
  The token stays in `~/.config/rpscan/github.token` (0600) for the retry and
  must be revoked and deleted after the release.
- Publisher script/dry-run reviewed and working up to the write step.

## Release 8 (session 16, 2026-12-06) — PUBLISHED

- Real push failure reproduced with stderr captured: attempt 7's token was
  metadata-only (`403 Resource not accessible by personal access token`). The
  credential now at `~/.config/rpscan/github.token` (0600) authenticates as
  `hunt0x110` with `Contents: Read and write`; `git push origin main` returned
  `3145cf6..2f8bab0` (exit 0) and later `..f089c9f`. No force push, no history
  rewrite, no branch-protection bypass.
- Publisher defects fixed (limited, no behaviour change otherwise): askpass helper
  moved out of the repository into a temp dir removed on every exit; redacted
  `git` stderr is now printed on failure; local-tag reuse is checked against HEAD
  and refuses to move a published tag; asset uploads post to the release
  `upload_url` (`uploads.github.com`) instead of `api.github.com`, which answered
  the POST with a redirect that dropped the body (`HTTP 404`).
- Release created before the upload fix was reused, not recreated; re-running the
  publisher uploaded only the missing assets.
- Result:
  - tag `v0.3.2` (annotated) → `f089c9f`; remote `main` = `f089c9f`
  - release https://github.com/hunt0x110/RPscan/releases/tag/v0.3.2 (published,
    not draft, not prerelease)
  - assets: `rpscan_0.3.2_linux_amd64` (12,738,722 B),
    `rpscan_0.3.2_linux_amd64.tar.gz` (5,433,583 B),
    `rpscan-connector-0.3.2.zip` (108,189 B), `SHA256SUMS` (282 B)
  - independent re-download: `sha256sum -c SHA256SUMS` → OK for all three files;
    the downloaded binary prints `RPscan 0.3.2`
- Package facts corrected before publication: the ZIP rebuilt after the plugin
  LICENSE was added has 25 archive entries (21 files + 4 directories) and sha256
  `4f5d4b43…`, not the earlier 24-file / `31774739…` figures.
- Verification on the release commit: `gofmt -l` empty, `go vet ./...` clean,
  `go test ./...` all packages pass, ZIP identical to source (`diff -r` empty),
  dataset 694 unique CVEs verified, secret scan of tracked files and full history
  found no token/private-key patterns.
- Test status carried from the release gate: PASS 58 / WARN 30 / FAIL 0 /
  NOT RUN 15 / N/A 2 (105 checks, 0 errors); connector self-test 166/166 SQLite,
  162/162 MariaDB 11.8.6.
- WordPress.org: **not started** — waiting for explicit operator approval.
