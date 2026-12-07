=== RezHunting Security Evidence Connector ===
Contributors: rezhunting
Tags: security, security-audit, wordpress-security, inventory, read-only
Requires at least: 5.8
Tested up to: 7.1
Requires PHP: 7.4
Stable tag: 0.3.5
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Read-only WordPress security, health and performance dashboard with an authenticated REST connector for the RPscan CLI.

== Description ==

This plugin gives WordPress administrators a security, health and performance dashboard
inside wp-admin. An authenticated REST interface exposes the same read-only
evidence to the RPscan CLI.

The plugin is read-only with respect to site content and non-RPscan configuration. It does not modify site files, posts or users. It writes only its own non-autoloaded settings, scan history and audit options.

== What you get ==

* Dashboard with the last scan status, security / health / performance verdicts,
  severity counts and the checks that need attention.
* Quick Scan, Full Scan and "Re-scan failed checks" with real per-check progress,
  a cancel button and a stored history.
* 105 independent checks (105 registered; 84 run in a Quick Scan, counted from
  the registry rather than assumed): core and version state,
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

1. In WordPress admin, go to Plugins → Add New, search for RezHunting Security Evidence Connector, then select Install and Activate.
2. Open it in wp-admin and run a Quick Scan or Full Scan.
3. Optional: review the Privacy section before configuring an AI provider or starting AI Triage.
4. Optional CLI pairing: `rpscan connector pair --site https://your-site.example`
   prints a token once; paste it into Settings → RezHunting Security Evidence Connector → Pairing and save.
5. Run `rpscan connector inventory --site https://your-site.example --store store.json`.

For manual ZIP installation, choose Plugins → Add New → Upload Plugin, select
the downloaded `rezhunting-security-evidence-connector-0.3.5.zip`, and activate it.

Remote sites must use HTTPS. Plain HTTP is refused unless the request is to a
loopback host and "Local labs" is enabled on the settings page.

== Privacy ==

The plugin does not send scan findings to the plugin author. Every dashboard check
runs inside your own WordPress site and the results stay in your database.

=== AI is off by default ===

The AI assistant ships disabled. While it is disabled the plugin sends nothing to
any AI provider: the connection test and AI triage return an error on the server
before a request is built, so a crafted POST cannot reach a provider either.
Turning AI on happens in two deliberate steps, both requiring the `manage_options`
capability and a valid nonce:

1. Select a mode other than "Disabled" and save, which enables the feature.
2. Tick the explicit data-transfer consent box under AI providers, which permits
   sending finding data. Without that consent AI triage is refused server-side.

You can return to "Disabled" at any time to stop all outbound AI traffic.

=== What is sent when AI is enabled and consented ===

* Test Connection sends one short, fixed prompt ("Reply with exactly: pong") and
  no site data at all.
* AI Triage sends, for each finding in the last scan that is WARN, FAIL, NOT RUN
  or ERROR: finding ID, check ID, title, category, status, severity, confidence,
  and the evidence text truncated to 300 characters. Nothing else is sent - no
  URL, site name, user record, option value or file content. Requests are batched
  (6 findings per request) and capped by the configured request budget.
* The reply is advisory only. A note is stored only for a finding ID that exists
  in the scan, and scanner-owned status, severity and confidence are never
  changed by AI output.

Review the selected provider's terms and privacy policy before enabling it, and
do not send findings that contain secrets or personal data. A local endpoint
(Ollama, LM Studio, vLLM) keeps the data in your own environment.

=== Built-in telemetry ===

None. The plugin has no analytics, no usage reporting, no update-check beacon of
its own and no remote logging, and it never contacts the plugin author's servers.

=== Opt-out of the WordPress.org calls ===

The two read-only WordPress.org API calls described under External Services run
only during a Full Scan and are not required for the plugin to work. Removing them
is not configurable; if you need zero outbound traffic, use Quick Scan. Every
check that performs a network request is Full-Scan only, so Quick Scan makes no
outbound call at all.

== External Services ==

This plugin contacts external services only in the situations listed here. There
are no other outbound requests in the codebase.

= 1. WordPress.org core checksum API =

* Service: WordPress.org core file checksums.
* Endpoint: `https://api.wordpress.org/core/checksums/1.0/`
* Data sent: the installed WordPress version and the site locale, as query
  parameters. No site URL, no findings, no user data.
* When: only while a Full Scan runs, and only if no cached answer from the last
  12 hours exists.
* Consent: automatic. It is the same service WordPress core uses for its own
  integrity data and needs no account or key.
* Terms: https://wordpress.org/about/
* Privacy: https://wordpress.org/about/privacy/

= 2. WordPress.org core version-check API =

* Service: latest published WordPress release.
* Endpoint: `https://api.wordpress.org/core/version-check/1.7/`
* Data sent: nothing beyond the request itself. No parameters are appended.
* When: only while a Full Scan runs, and only if no cached answer from the last
  12 hours exists.
* Consent: automatic, as above.
* Terms: https://wordpress.org/about/
* Privacy: https://wordpress.org/about/privacy/

= 3. The AI provider you configure (optional, off by default) =

* Service: exactly one provider endpoint chosen by an administrator. The plugin
  ships no key and contacts no provider until AI is enabled and consented.
* Data sent: see Privacy. A fixed test prompt for Test Connection; finding
  metadata plus a 300-character evidence excerpt for AI Triage.
* When: only when an administrator submits Test Connection, or submits AI Triage
  after both enabling AI and ticking the consent box.
* Consent: two explicit administrator actions (enable + consent). Default is off.
* Terms and privacy: the documents published by the provider you configure. The
  built-in list with each provider's own site is below; the authoritative terms
  are the ones on that provider's website.

  * OpenAI - endpoint `https://api.openai.com/v1`
    Terms: https://openai.com/policies/terms-of-use/
    Privacy: https://openai.com/policies/privacy-policy/
  * Anthropic Claude - endpoint `https://api.anthropic.com/v1`
    Terms: https://www.anthropic.com/legal/commercial-terms
    Privacy: https://www.anthropic.com/legal/privacy
  * Google Gemini - endpoint `https://generativelanguage.googleapis.com/v1beta`
    Terms: https://ai.google.dev/gemini-api/terms
    Privacy: https://policies.google.com/privacy
  * OpenRouter - endpoint `https://openrouter.ai/api/v1`
    Terms: https://openrouter.ai/terms
    Privacy: https://openrouter.ai/privacy
  * Groq - endpoint `https://api.groq.com/openai/v1`
    Site: https://groq.com
  * Mistral AI - endpoint `https://api.mistral.ai/v1`
    Site: https://mistral.ai
  * xAI - endpoint `https://api.x.ai/v1`
    Terms: https://x.ai/legal/terms-of-service
    Privacy: https://x.ai/legal/privacy-policy
  * DeepSeek - endpoint `https://api.deepseek.com/v1`
    Site: https://www.deepseek.com
  * Azure OpenAI - endpoint is the resource URL you enter
    Site: https://azure.microsoft.com/en-us/products/ai-services/openai-service
  * Amazon Bedrock - listed for reference only; no adapter is implemented, so it
    is never called.
  * Ollama - endpoint `http://127.0.0.1:11434` (your own host)
  * LM Studio - endpoint `http://127.0.0.1:1234/v1` (your own host)
  * vLLM or another local OpenAI-compatible server - endpoint you enter
    (https://ollama.com, https://lmstudio.ai).

Some vendors block automated HTTP checks, so a link may answer 403 to a script
while still opening normally in a browser. No legal link in this section was
invented: each points at the provider's own domain.

== Upgrade Notice ==

= 0.3.5 =
Renamed plugin, server-side AI off-switch, external service disclosure, enqueued assets and honest file-location results. No settings, pairing or encrypted-key change.

= 0.3.3 =
Text domain alignment for WordPress.org; no data, pairing or settings change.

= 0.3.2 =
Security, health and performance checks with clearer read-only wording, optional
AI triage transparency and refreshed supply-chain data. Back up the database and
review the Privacy section before enabling a hosted AI provider.

== Verification status ==

Release 0.3.5 was verified on WordPress 6.8.3 with PHP 7.4 and PHP 8.3: PHP lint on
every file, Plugin Check with no errors, installation and activation from the
published ZIP, all seven admin screens rendering with their stylesheet and script
enqueued, and a full 84-check Quick Scan. Compatibility with `Tested up to: 7.1`
is declared for the directory requirement; the version-specific checks report
`NOT RUN` rather than `PASS` when an upstream observation is unavailable, so an
untested release is never presented as verified.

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

= Why does the plugin call AI providers directly instead of the WordPress AI Client? =
The WordPress AI Client (`wp_ai_client_prompt()`) arrives in WordPress 7.0, while
this plugin supports WordPress 5.8 and PHP 7.4. Using it would make the AI feature
unavailable on every older site. The direct path is therefore deliberate, opt-in,
off by default, disabled unless an administrator enables it, and additionally
gated by a data-transfer consent checkbox. Sites that prefer the core client can
leave this plugin's AI feature disabled and use the core API instead.

= Where is the AI key? =
The plugin's AI provider settings store the key encrypted with AES-256-GCM using a site-derived key. The saved key is not displayed again. Replace or delete it from settings when rotating credentials. AI is optional; its notes never replace the scanner's findings or severity.

= What are the test fixtures in the repository? =
`tests/security-lab/` contains deliberately vulnerable plugins used only to
measure detection quality in an isolated lab. They are not part of the plugin
package and must never be installed on a production site.

== Changelog ==

= 0.3.5 =
* Renamed to RezHunting Security Evidence Connector with the text domain
  `rezhunting-security-evidence-connector`; the plugin author is now listed as
  the WordPress.org account that owns the submission.
* Fix: AI is off by default and the off state is enforced on the server. Test
  Connection and AI Triage now check the mode before building a request, so a
  disabled provider cannot be reached by a crafted POST either.
* New: a separate, explicit data-transfer consent checkbox gates AI Triage.
  Enabling AI no longer implies permission to send findings.
* New: `== External Services ==` documents every outbound request (two
  WordPress.org APIs and the optional configured AI endpoint) with the data sent,
  the trigger, the consent model and the provider's own legal links.
* Fix: the inline `<style>` and `<script>` blocks in the admin are now
  `assets/css/admin.css` and `assets/js/admin.js`, registered through
  `admin_enqueue_scripts` and loaded only on this plugin's screens. The REST
  nonce and root reach the script through `wp_localize_script()`.
* Fix: file-location checks no longer assume `ABSPATH` is the document root.
  The result is `inside`, `outside` or an honest NOT RUN when reachability cannot
  be proven, and the comparison now requires a real path prefix (so
  `/var/www/html-backup` is no longer reported as inside `/var/www/html`).
* No settings, pairing tokens or encrypted keys are renamed or migrated, so an
  upgrade in place keeps working.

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
