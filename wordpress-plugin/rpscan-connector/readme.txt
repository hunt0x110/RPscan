=== rpscan ===
Contributors: hunt0x110
Tags: security, security-audit, wordpress-security, inventory, read-only
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.3.4
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Read-only WordPress security, health and performance dashboard with an authenticated REST connector for the RPscan CLI.

== Description ==

RPscan gives WordPress administrators a security, health and performance dashboard
inside wp-admin. An authenticated REST interface exposes the same read-only
evidence to the RPscan CLI.

The plugin is read-only with respect to site content and non-RPscan configuration. It does not modify site files, posts or users. It writes only its own non-autoloaded settings, scan history and audit options.

== What you get ==

* Dashboard with the last scan status, security / health / performance verdicts,
  severity counts and the checks that need attention.
* Quick Scan, Full Scan and "Re-scan failed checks" with real per-check progress,
  a cancel button and a stored history.
* 105 independent checks (WordPress 7.1.5 / PHP 8.5.4 lab): core and version state,
  debug configuration, access control, REST route permissions, plugin/theme
  supply chain, file exposure, upload handling, HTTP security headers, database
  health, caching and performance observations.
* Every check has a stable ID, a status (PASS, WARN, FAIL, NOT RUN, N/A, ERROR),
  a separate severity and confidence, evidence, remediation and a verification
  step. A check that did not execute is never reported as PASS.
* Findings list with server-side filters (severity, status, category,
  confidence, text) and a detail page with human triage
  (open / needs review / confirmed / accepted).
* History and a new / resolved / still-open comparison between the last two runs.
* HTML and JSON export.
* Optional AI triage from RPscan's provider settings. API keys are encrypted at
  rest with AES-256-GCM and are never shown again after saving. AI notes are
  advisory only and do not change scanner-owned status, severity or confidence.

== REST surface ==

All routes are authenticated with a bearer pairing token (HMAC stored, raw token
never persisted), HTTPS-only except explicitly enabled loopback labs, rate
limited, and excluded from the REST index:

* `GET /wp-json/rpscan/v1/ping`
* `GET /wp-json/rpscan/v1/inventory`
* `GET /wp-json/rpscan/v1/checks`
* `GET /wp-json/rpscan/v1/scan` — the last dashboard scan report, also
  available as `rpscan connector scan --site ... --fail-on warn` for CI

The dashboard scan itself runs through `POST /wp-json/rpscan/v1/admin/scan`,
which requires the `manage_options` capability **and** a valid REST nonce.

== Security model ==

* Capability checks on every admin action; a nonce is required for state changes
  but is never treated as authorization on its own.
* Sanitized input, escaped output, prepared database access through WordPress
  APIs, no shell, no `eval`, no caller-supplied URL.
* The connector cannot be turned into an SSRF primitive: HTTP probes (when
  available) only target the site's own `home_url()`.
* Reports, exports and the audit trail never contain a token, key, password or
  user record.
* Rate limiting and bounded scan slices; a single concurrent scan with cancel.
* Uninstall removes every option the plugin created.

== Installation ==

1. In WordPress admin, go to Plugins → Add New, search for RPscan, then select Install and Activate.
2. Open RPscan in wp-admin and run a Quick Scan or Full Scan.
3. Optional: review the Privacy section before configuring an AI provider or starting AI Triage.
4. Optional CLI pairing: `rpscan connector pair --site https://your-site.example`
   prints a token once; paste it into Settings → RPscan → Pairing and save.
5. Run `rpscan connector inventory --site https://your-site.example --store store.json`.

For manual ZIP installation, choose Plugins → Add New → Upload Plugin, select
the downloaded `rpscan-connector-0.3.4.zip`, and activate it.

Remote sites must use HTTPS. Plain HTTP is refused unless the request is to a
loopback host and "Local labs" is enabled on the settings page.

== Privacy ==

The plugin does not send scan findings to RPscan maintainers. Dashboard checks run
inside your WordPress site. No external AI provider is contacted unless an
administrator configures a provider and explicitly starts Test Connection or
AI Triage.

* Test Connection sends a short, fixed test prompt to the configured endpoint.
* AI Triage sends selected check metadata (finding ID, check ID, title, category,
  status, severity and confidence) plus an evidence excerpt capped at 300
  characters per finding. Requests are batched and limited by the configured
  request budget.
* The selected provider may process or retain request data under its own terms
  and privacy policy. Review those terms before enabling a hosted provider. Do not
  send findings containing secrets or personal data to an external provider.
  A local model endpoint can be configured for processing within your own
  environment.
* The plugin does not send scan reports to RPscan maintainers and does not
  query a live vulnerability feed from wp-admin.
* Two read-only checks query WordPress.org APIs from your server while a scan
  runs: the core checksum API (sends only the WordPress version and locale) and
  the core version-check API (sends no site data). The answer is cached for 12
  hours. No findings, site URLs or user data leave the site through these calls.

== Upgrade Notice ==

= 0.3.4 =
Display name aligned with the directory slug. No functional, data or settings change.

= 0.3.3 =
Text domain alignment for WordPress.org; no data, pairing or settings change.

= 0.3.2 =
Security, health and performance checks with clearer read-only wording, optional
AI triage transparency and refreshed supply-chain data. Back up the database and
review the Privacy section before enabling a hosted AI provider.

== Limitations ==

* Observations come from inside WordPress only. Server, edge and network
  behaviour is outside this plugin; use the RPscan CLI external scan for it.
* Response-header checks are NOT RUN on a single-threaded PHP server (the
  self-request would deadlock). That is reported honestly, not as PASS.
* No live vulnerability feed is queried. A version is evidence, not proof of
  exploitability.
* DDoS and login-throttling resistance cannot be proven with a few requests and
  are never claimed.
* The plugin does not analyse PHP source; use `rpscan audit-local` for that.

== Screenshots ==

1. Dashboard after a full scan: last scan status, verdicts and severity counts.
2. Findings list with filters and evidence details.
3. AI provider settings with the encrypted key field and Test connection.
4. Persian dashboard with a right-to-left layout.
5. Change monitoring badge listing components that need a rescan.
6. Russian dashboard showing the localized interface.

== Frequently Asked Questions ==

= Does it change my site? =
No. Scans are read-only. The only database writes are the plugin's own
non-autoloaded options (last scan, history, audit trail, settings).

= Can a normal editor read the reports? =
No. Every page and export requires `manage_options`.

= Where is the AI key? =
The plugin's AI provider settings store the key encrypted with AES-256-GCM using a site-derived key. The saved key is not displayed again. Replace or delete it from settings when rotating credentials. AI is optional; its notes never replace the scanner's findings or severity.

= What are the test fixtures in the repository? =
`tests/security-lab/` contains deliberately vulnerable plugins used only to
measure detection quality in an isolated lab. They are not part of the plugin
package and must never be installed on a production site.

== Changelog ==

= 0.3.4 =
* The plugin display name is now exactly `rpscan`, matching the directory slug,
  in the plugin header and the readme title.

= 0.3.3 =
* Fix: the text domain now matches the WordPress.org slug (`rpscan`), so
  translations load from the directory and the directory scanner no longer
  reports TextDomainMismatch.
* The bundled fa_IR/ru_RU catalogues ship as `rpscan-<locale>.po/.mo`.

= 0.3.2 =
* The plugin is presented as **RPscan** (header, menu, page titles, help).
* License switched to GPLv2 or later for the WordPress.org directory.
* New: optional in-plugin AI triage of the last scan (advisory notes only),
  provider manager with an encrypted key and a real test connection.
* New: Persian (fa_IR) and Russian (ru_RU) UI with RTL, change monitoring with a
  "Needs scan" badge, and a bundled 100-record advisory seed.
* Fixed: 10 check-quality defects (AJAX counter, autoload query, real core
  checksums, update-state honesty, header NOT_RUN honesty).

= 0.3.0 =
* New: dashboard with security / health / performance verdicts, severity and
  status metrics, last scan state and inventory summary.
* New: 92-check read-only engine with an incremental, cancellable scan runner.
* New: per-check evidence, remediation, verification, finding IDs and human
  triage states.
* New: findings filters, detail page, history and previous-run comparison.
* New: HTML and JSON export, plus `GET /scan` for CI consumption.
* New: AI settings page (non-secret settings only) and help/diagnostics pages.
* New: light/dark theme, responsive layout, RTL-safe table alignment.
* Security: REST controller requires capability + nonce + per-user rate limit.
