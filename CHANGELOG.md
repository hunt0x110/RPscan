# Changelog

All notable changes to RPscan are documented here. The format follows Keep a Changelog and the project uses semantic versioning for released versions.

## [0.3.5] - 2026-12-07

WordPress.org review fixes for the submission that was under review as `rpscan`
0.3.4. Nothing internal is renamed: option names, the pairing HMAC option, the AI
key-derivation salt and the `rpscan/v1` REST namespace are unchanged, so an
in-place upgrade keeps settings, pairings and encrypted keys.

### Changed

- The plugin is now **RezHunting Security Evidence Connector** with slug and text
  domain `rezhunting-security-evidence-connector`, matching the plugin header,
  the readme title, `Domain Path: /languages` and the language file names. The
  previous name was too close to an existing security scanner project.
- The plugin author and readme contributor are the WordPress.org account that
  owns the submission (`rezhunting`).

### Fixed

- **AI is off by default and the off state is enforced server-side.** The mode
  was previously stored but never read, so Test Connection and AI Triage still
  built a request. Both now consult `RPscan_AI::enabled()` before any HTTP call,
  an unrecognised mode falls back to `disabled`, and the admin handlers check the
  gate too, so a crafted POST is refused as well.
- AI Triage now needs a separate, explicit data-transfer consent checkbox.
  Enabling AI no longer implies permission to send findings.
- File-location checks no longer assume `ABSPATH` is the document root. A new
  `RPscan_Scanner::exposure()` helper resolves the document root and the
  WordPress root, requires a real path prefix (so `/var/www/html-backup` is no
  longer "inside" `/var/www/html`), and returns `unknown` — reported as NOT RUN —
  when reachability cannot be proven.
- The bundled advisory dataset was decoded from an unset variable, so the
  supply-chain version comparison silently resolved to NOT RUN and the dataset
  check reported FAIL. It is now read and validated, which restores the plugin
  and theme advisory comparisons.

### Added

- `== External Services ==` in `readme.txt` documents every outbound request with
  the data sent, the trigger, the consent model and the provider's own terms and
  privacy links: the two WordPress.org APIs and the optional configured AI
  endpoint, including the endpoint host of every built-in provider.
- Behaviour tests in `tests/plugin/` (run with `tests/plugin/run-all.sh`) prove
  the AI gate sends no request while disabled, that consent is required, that no
  invented finding id is accepted, that the encrypted key and pairing HMAC round
  trip, and that file-location answers are correct for a normal install, a
  subdirectory install, a shared-name-prefix sibling and an unresolvable path —
  on PHP 7.4 and 8.3.
- `scripts/verify_plugin_package.sh` checks the identity, text domain, version,
  contributor, disclosure and archive contents of a built ZIP.

### Security

- Inline `<style>` and `<script>` blocks in the admin were extracted to
  `assets/css/admin.css` and `assets/js/admin.js`, registered through
  `admin_enqueue_scripts` / `wp_enqueue_style()` / `wp_enqueue_script()` and
  loaded only on this plugin's own seven admin screens. The REST nonce and root
  now reach the script through `wp_localize_script()` instead of a printed
  inline script.

## [0.3.4] - 2026-12-06

### Changed

- The plugin display name is exactly `rpscan` (plugin header and readme title) so
  the name, the directory slug and the text domain are identical. Version 0.3.3,
  which is awaiting review, announced `RPscan`; this supersedes it. No option,
  pairing token, REST route, AI key or scan data changes.

## [0.3.3] - 2026-12-06

### Fixed

- WordPress.org reports `WordPress.WP.I18n.TextDomainMismatch` because the
  directory slug `rpscan` (derived from the plugin name) did not match the text
  domain `rpscan-connector`. The plugin header, all translation calls and the
  bundled `.pot`/`.po`/`.mo` names now use `rpscan`. Nothing else moves: the REST
  namespace `rpscan/v1`, option names, pairing tokens, admin page slugs and the
  AI key derivation string are unchanged, so existing installs keep their
  encrypted keys, scan history and pairing. The `rpscan-connector` text domain
  mentioned in the 0.3.2 entry below is superseded by this change; that entry is
  kept as the historical description of 0.3.2.

## [0.3.2] - 2026-12-06

### Changed

- The Connector is now presented as **RPscan** everywhere a user sees it: plugin
  header, admin menu, page titles, help heading and `readme.txt`. The directory,
  text domain and REST namespace stay `rpscan-connector`/`rpscan/v1` so existing
  pairings and CLI stores keep working.
- Plugin license switched to **GPL-2.0-or-later** (the repository keeps its MIT
  license for the Go tooling) so the plugin header and `readme.txt` satisfy the
  WordPress.org directory requirement.
- Removed the internal agent onboarding document from the public tree and took
  the disposable lab password out of documentation and scripts (`LAB_PASS` is
  read from the environment now).
- Public reports no longer narrate credential incidents; they state the
  operator-managed secret handling only.

### Fixed

- `RPscan_AI::triage()` now requires an API key for non-loopback providers and
  allows keyless local endpoints (LM Studio, vLLM, Ollama).
- Header checks no longer conclude "header absent" from a failed self-probe;
  they return `NOT_RUN` (regression covered by the connector self-test).

### Released

Published as [v0.3.2](https://github.com/hunt0x110/RPscan/releases/tag/v0.3.2) with
`rpscan_0.3.2_linux_amd64`, `rpscan_0.3.2_linux_amd64.tar.gz`,
`rpscan-connector-0.3.2.zip` and `SHA256SUMS`:

| Asset | SHA-256 |
|---|---|
| `rpscan_0.3.2_linux_amd64` | `3f780e382eef853be971452674f0b78057bd8e19effc3bcdfb8b60e796d2934c` |
| `rpscan_0.3.2_linux_amd64.tar.gz` | `6300043edfe402c0e0ec60a9bafb910ab65454c709e3803bfbb631a129f449d9` |
| `rpscan-connector-0.3.2.zip` | `4f5d4b43ea47f3186e733fb9211281d928cd58ef1b34d28d44d3d07cb53eee77` |

## [0.3.1] - 2026-12-06

### Added

- **WordPress Connector 0.3.0** (ships from the same commit): an independent,
  read-only check engine with **92 registered checks** across core/version,
  configuration, access control, supply chain, files, HTTP, database and
  performance. Every check returns `PASS`/`WARN`/`FAIL`/`NOT RUN`/`N/A`/`ERROR`
  with a stable ID, evidence, remediation, verification steps, a finding ID, a
  severity and a confidence; a check that did not execute is never a pass.
- Dashboards and pages: security/health/performance verdicts, severity and status
  counts, last-scan state, Start/Quick/Full/Re-scan-Failed/Export/JSON/Cancel,
  live per-check progress, findings filters, finding detail with triage states,
  history with new/resolved/still-open comparison, settings, AI, diagnostics and
  help. Light/dark theme, responsive down to 390 px, RTL-safe tables.
- `rpscan connector scan --site ... [--fail-on warn|fail] [--out FILE]`: fetches
  the last dashboard scan (the same report the administrator sees) so CI can
  consume or gate on it. Documented evidence is never reshaped; the pairing token
  is not printed and not written into the report.
- Check `rpscan-access-nonce-only`: a bounded tokenizer pass over installed
  plugin code finds AJAX/admin-post handlers that verify a nonce, write state and
  never check a capability, and reports `file:line [hook]`.
- Lab fixtures `LAB-NONCE-01` (nonce verified, capability absent) and
  `LAB-REST-01` (anonymous REST route) plus their safe twins, so the nonce-only
  and REST-authorization checks each have a positive and a negative case.

### Fixed

- Connector REST probes no longer evaluate routes as the logged-in administrator
  while claiming to be anonymous. The settings check reported a false `HIGH`
  "REST settings exposure → HTTP 200" while real anonymous HTTP returns 401; all
  in-process probes now drop to user 0 and restore the previous user.
- The REST route check no longer reports WordPress core public routes (REST
  index, batch, oEmbed, block editor, abilities) as missing authorization; only
  non-core routes without a permission callback are reported.
- `rpscan-upload-php-exec` no longer claims `critical` severity for a missing
  guard file. It scans uploads for executable files (`FAIL`/high with evidence)
  and otherwise reports a medium, medium-confidence hardening gap.
- Reloading the dashboard during a scan no longer stops it: the page resumes the
  stored run through the status endpoint (the no-JS fallback resumes too and
  records `scan_resumed` in the audit trail).
- The first nonce-only heuristic flagged admin page callbacks whose capability is
  enforced by the menu (akismet `display_start_page()`); the check is now limited
  to AJAX/admin-post callbacks.

### Fixed — AI triage robustness

- Triage now works in batches instead of asking for every annotation in one
  answer. A real 44-finding report made the provider return truncated JSON
  ("answer was not valid JSON: unexpected end of JSON input") and the whole run
  failed; the same report now yields **40 annotations in 4 requests** with a
  disclosed "Annotated 40 of 44 findings within the request budget" limitation.
  A rejected batch is retried once with a stricter instruction, other batches
  still succeed, the request budget is never exceeded, and scanner-owned fields
  are still untouched. Covered by `TestTriageBatchesFindings`,
  `TestTriageRetriesTruncatedBatch` and `TestTriageReportsBudgetTruncation`.

### Added — productization pass (connector 0.3.1)

- **105 checks** (92 → 105): auth keys/salts (hashed evidence), expired
  transients, revisions, admin email domain, XML-RPC pingback, mu-plugins,
  unexpected root PHP files, uploads guard contents, cache headers, compression,
  mixed content, bundled-advisory matching and dataset status.
- **Bundled advisory dataset**: 100 unique real NVD records with schema,
  manifest, SHA-256 checksums, source attribution and build/verify scripts.
  Matching uses CPE version ranges; the lab reports 0 matches for 6 plugins
  (honest PASS, not a safety guarantee).
- **AI provider manager** (settings page): 14 presets plus a custom
  OpenAI-compatible endpoint; protocols openai/anthropic/gemini/ollama; key
  encrypted with AES-256-GCM using a site-derived key and never displayed;
  replace/delete; SSRF guard; "Test connection" verifies real model text.
- **fa_IR / ru_RU / en_US** selector with RTL layout for Persian and compiled
  MO files; only RPscan pages switch locale.
- **Change monitoring**: hooks mark plugin/theme/core/post changes, a red
  "Needs scan" badge lists them with a Scan Now button, and a completed scan
  clears the list. Toggle in Settings, no cron.

### Fixed — check honesty (review pass)

- `rpscan-access-ajax-count` counted the hook `wp_ajax_nopriv`, which does not
  exist (actions are `wp_ajax_nopriv_{action}`), so it always reported zero and
  now lists the real actions.
- `rpscan-db-autoload-size` queried `autoload='yes'` only; WordPress 6.6+ writes
  `on`/`auto-on`, which produced "0 autoloaded options". All enabled spellings
  are counted (101 options / 40–48 KiB on the lab).
- `rpscan-supply-core-integrity` is now a real md5 comparison against the
  WordPress.org checksum list (1582 files on the lab). A tampered
  `wp-includes/version.php` is reported as FAIL with the file name.
- Plugin/theme/core update checks distinguish "never fetched" from "checked, no
  update"; an all-up-to-date site is no longer reported as NOT RUN.
- Header checks refuse to conclude "header absent" when the self-probe failed:
  framing and technology headers now return NOT RUN like the other header checks.
- `robots.txt` served virtually by WordPress is PASS (it is the default), and
  `WP_DEBUG_DISPLAY` only warns while `WP_DEBUG` is on.
- Inactive plugins are inventory (pass/info); the duplicate warning stays on
  `rpscan-supply-unused-plugins`. Absent object/page cache is a WARN with a
  "performance observation, not a security result" note. `unfiltered_html` on
  multisite is reported as super-admin-only instead of "single-site default".

### Verified on real databases and networks

- MariaDB 11.8.6 container: 92 checks, 0 errors, `driver mysqli`; multisite
  conversion: `rpscan-core-multisite` PASS with 92 checks, 0 errors.
- Real HTTP negatives: anonymous 401, bad token 401 (exit 3), admin 200 with a
  nonce / 403 without, subscriber with a valid nonce 403, 75-request burst →
  47 × 429 and recovery after the window, 200 audit rows without secrets.
- Read-only invariants: file-tree hash and non-plugin option hash identical
  before and after a full scan.

### Verification (this commit)

- Connector self-test inside real WordPress: **150 assertions (SQLite) / 146 (MariaDB), 0 failures**
  (registry ≥60, no duplicate IDs, contract fields, authorization negatives,
  anonymous-dispatch regression, severity honesty, fixture accuracy, escaping).
- Visible Chrome run of the real admin UI: 26/26 UI checks, progress
  `Running 54 / 92 checks`. Screenshots were captured in the local lab;
  generated run output is intentionally not retained in the public repository.
- Read-only proof: SHA-256 over every site `.php`/`.htaccess` is identical before
  and after a 92-check scan; the pairing token appears in no report.
- Go suite, `-race`, `gofmt`, `go vet`, Semgrep fixtures and the plugin ZIP build
  all pass.

- Static audits are now reproducible. Semgrep's default parallel jobs (`-j 7`)
  let a complex file's taint analysis be skipped under load, so the same tree
  returned 40, 42 or 43 findings between runs (`wp-admin/widgets-form.php`,
  `wp-admin/includes/plugin-install.php`). The runner now forces `-j 1` in
  addition to the existing `--timeout 0 --timeout-threshold 0`; three
  consecutive audits return an identical 43 findings. Locked by
  `internal/analysis/semgrep/runner_args_test.go`.

## [0.3.0] - 2026-12-05

### Added

- Remote passive exposure checks, only on targets that already look like WordPress: anonymous REST user enumeration (`/wp-json/wp/v2/users`), public `readme.html` (with advertised version), reachable `xmlrpc.php`, and a publicly readable `wp-content/debug.log`. Response bodies are never copied into evidence.
- `audit-local --zip BUNDLE.zip`: audits a plugin/theme/site archive without installing it. Extraction rejects absolute paths, `..` traversal, symlinks, special files, more than 20,000 files, files over 64 MiB and archives over 512 MiB. A bundle that is not a full WordPress tree is reported as a plugin/theme component with its header metadata.
- `compare --base BASE.json --current CURRENT.json`: diffs two reports by finding fingerprint (rule+location fallback) into new, resolved and persistent findings, so a re-run never re-reports an unchanged finding as new. `--json` emits the comparison for CI.
- Static rule `rpscan-php-tainted-input-to-http-request` (CWE-918): flags request data flowing into `wp_remote_get`/`wp_remote_post`/`wp_remote_request` (SSRF surface). `wp_safe_remote_*` is deliberately not a sink. Positive and negative cases are in `rules/semgrep/tests/php-ssrf.php`.
- OWASP Top 10:2025 matrix entries for the four new remote checks (27 checks total).

### Changed

- More WordPress sanitizers modelled in the static rules (`wp_json_encode`, `sanitize_url`, `esc_url_raw`, `sanitize_hex_color`, `wp_kses_data`, `number_format_i18n`, `sanitize_file_name`). Candidates on the clean WordPress 7.1.5 lab tree dropped from 44 to 36 (38 to 30 core) while the lab fixtures stay at 6/6 with zero false positives.

### Known limitations

- Nonce-only gaps and most access-control logic are still not detected by the
  static rules; the Connector check `rpscan-access-nonce-only` covers nonce-only
  handlers in installed plugins at runtime.
- Remote checks report exposure, not exploitability; `debug.log` presence is only tested at its default path.
- ZIP auditing does not install or execute the bundle and does not resolve Composer dependencies.

## [0.2.2] - 2026-12-05

### Added

- `rpscan-php-tainted-input-to-file-path` (CWE-22): request data flowing into `file_get_contents`, `file_put_contents`, `fopen`, `readfile`, `include`/`require`, `unlink`, `copy`, `scandir`, `glob` and `WP_Filesystem` get/put contents. `basename()`, `sanitize_file_name()`, `intval()`/`absint()`, integer casts and `validate_file()` stop the flow.
- `rpscan-wp-request-write-without-capability` (CWE-862): functions that write WordPress options from `$_POST`/`$_REQUEST` and never gate the write on `current_user_can()` (bare call or simple if-guard) are reported as `access_control_candidate`.
- Request-driven option writes are no longer double-reported as XSS when the tainted value comes back from `file_get_contents`/`readfile`/`shell_exec`/`system`/`exec`/`passthru`.

### Changed

- Lab ground truth now covers six injected flaws and they are all detected: SQLi, XSS, path traversal, command injection, unsafe deserialization and a missing capability check. LFI is reported under its own category instead of an output sink.
- On a clean WordPress 7.1.5 tree the bundle produces 44 candidates (down from 200 in 0.2.0) and no findings on the safe lab plugin. The 38 core candidates remain taint/heuristic candidates, not findings.

### Known limitations

- Missing-nonce-only gaps (capability present, nonce absent) are not reported: Semgrep OSS cannot correlate two separate statements in the same function without taint over the guard. The lab fixture for this case is recorded as a known false negative.
- The access-control rule is a function-level heuristic; it cannot prove that a handler is reachable by an unprivileged caller.
- Six new path-traversal candidates in WordPress admin screens are guarded by capabilities and validated file names, but the rule does not model those guards.

## [0.2.1] - 2026-12-05

### Fixed

- Semgrep rules now model WordPress sanitizers. `$wpdb->prepare()`, `esc_html()`/`esc_attr()`/`esc_url()`/`esc_js()`/`wp_kses*`, `sanitize_*`, `intval()`/`absint()`, integer casts, `esc_sql()`, `escapeshellarg()`/`escapeshellcmd()` and `wp_parse_id_list()` stop taint flow. On a real WordPress 7.1.5 tree this reduced static candidates from 200 to 37 (81.5%) and removed both false positives on the deliberately safe lab plugin, while the vulnerable fixture is still detected.
- The embedded rule bundle (`internal/analysis/semgrep/assets/rpscan.yml`) had silently drifted from the documented/tested copy in `rules/semgrep/rpscan.yml`; they are identical again and a test now fails if they diverge.
- RPscan Connector: the REST user-enumeration check called the site's own URL with `wp_remote_get()`. On a single-threaded PHP server this deadlocks until the 5s timeout, and behind loopback-blocking hosts it always reported `unknown`. It now dispatches `/wp/v2/users` in-process with `rest_do_request()` and reports the real permission decision.

### Added

- `tests/security-lab/`: reproducible WordPress lab fixtures (one vulnerable plugin with SQLi, XSS, path traversal, command injection and unsafe deserialization; one safe counterpart; one metadata-less plugin) and a measured run against a real WordPress 7.1.5 / PHP 8.5 instance.
- Rule regression tests for sanitizer handling and lab fixtures, plus a drift test for the embedded bundle.
- Plugin invariant test that forbids nested HTTP calls from connector checks.

## [0.2.0] - 2026-12-04

### Added

- **Optional AI assistance** (`internal/ai`): OpenAI-compatible and local Ollama providers behind one interface, disabled by default, hard request/byte/timeout/token caps, redacted and length-capped prompt context, and a strict parser that only accepts notes for findings that already exist.
- `ai_assistance` block in reports. AI text is additive: finding status, severity and confidence keep their scanner values, and the field is schema-validated.
- `rpscan ai status|configure|triage` commands and an in-menu AI triage/provider-setup flow.
- **WordPress Connector plugin** (`wordpress-plugin/rpscan-connector`): authenticated, rate-limited, audited, GET-only routes for `ping`, `inventory` and `checks`; keyed-HMAC token storage; HTTPS enforcement with loopback-only lab opt-in.
- `rpscan connector pair|inventory|list|forget` client with a `0600` pairing store and token fingerprints.
- **Bounded autonomous jobs** (`internal/jobs`): declarative spec, per-run scope re-validation, run/duration budgets, repeated-failure stop, append-only JSONL audit log, and `rpscan jobs run`.
- **OWASP Top 10:2025 coverage matrix** (`internal/owasp`) with implemented/partial/human-review/not-implemented checks, per-check limitations, explicit gaps and `rpscan owasp coverage [--json]`.
- Screenshots for AI status, OWASP coverage and connector pairings in all three documentation languages.

### Changed

- Menu reorganised to 13 real operations (connector, AI triage, AI setup, jobs, OWASP) in English, Persian and Russian.
- `README.md` and `README-FA.md` rewritten around what the tool actually does, with optional modules and limitations stated explicitly.
- The plugin/theme inventory now reports the real tool version in SQLite history instead of a hardcoded `0.1.0`.

### Security

- AI is unreachable unless a configuration file enables it; provider construction and triage both refuse to run while disabled.
- Static-analysis code excerpts are withheld from AI prompts unless `--allow-source-code` is set.
- Connector tokens are printed once, stored locally with `0600`, and stored in WordPress only as `hash_hmac` output; admin actions require `manage_options` plus nonces.
- Jobs cannot add targets or widen scope: every run re-validates the scope file and the spec's limits in code.

### Known limitations

- No WordPress runtime was available in the build environment: the connector plugin passes static security checks, but installation and request behaviour are recorded as `NOT_RUN`.
- Ollama and remote AI providers are exercised with loopback fixtures in tests, not against a live model.
- Semgrep coverage is still the four bundled candidate rules; no category is claimed as fully covered under OWASP Top 10:2025.
- A version match remains exposure evidence, not exploitability proof.

## [0.1.0] - 2026-12-02

### Added

- Passive WordPress remote scanning with strict scope, redirect, DNS/IP, byte, request, timeout and concurrency controls.
- WordPress fingerprinting and observed plugin/theme inventory with confidence and evidence.
- WPVulnerability OpenAPI 1.13.0 adapter with version-range evaluation, provenance, fresh/stale cache and fail-closed error handling.
- WordPress.org Plugin Information API support for directory metadata only.
- Local WordPress audit for core, plugin and theme metadata; optional Semgrep analysis for XSS, SQLi, command injection and unsafe deserialization candidates.
- Optional core checksum comparison with symlink/path-escape protection.
- Versioned JSON report schema and report validation.
- Atomic SQLite persistence, history reload and provider cache.
- Interactive menu in English, Persian and Russian.
- English, Persian and Russian documentation and localized terminal-output images.
- Security regression tests for scope, redirects, private targets, response caps, TLS, cancellation, redaction, secret leakage and persistence.

### Security

- Target requests are `GET`/`HEAD` only.
- Redirects are re-authorized and counted against the request budget.
- TLS verification stays enabled; no insecure CLI flag is provided.
- Private targets require lab mode, scope policy and CLI opt-in.
- Rule bundles are materialized in a private per-user cache with restrictive permissions.
- Reports are written atomically with mode `0600`.

### Known limitations

- No exploitation, safe-active checks, authenticated scanning, HTML/SARIF reports or paid provider integrations in this release.
- A version match is exposure evidence, not proof of exploitability.
- Semgrep coverage is limited to the four bundled candidate rules.
- Checksum mismatch is not malware proof.
