# RPscan Connector — English guide

The Connector is the third, independent RPscan path:

| Path | Runs where | Sees |
|---|---|---|
| A. Remote scan (`rpscan scan`) | scanner host | HTTP responses of a WordPress site |
| B. Local static audit (`rpscan audit-local`) | scanner host | PHP source, with `file:line` evidence |
| C. Connector (`rpscan-connector`) | inside WordPress | state WordPress knows about itself |

The three paths do not replace each other. Findings can overlap; the source engine
is recorded on every finding, and the same finding must not be counted three times.

## 1. Install the plugin

Build the ZIP from the repository:

```bash
scripts/build_wordpress_plugin.sh          # dist/rpscan-connector-<version>.zip
```

In WordPress: **Plugins → Add New → Upload Plugin → Choose file → Install Now**.
The archive root contains `rpscan-connector/`, which is what WordPress expects.

## 2. Activate

Activate the plugin. A **RPscan** menu appears in wp-admin with Dashboard,
Findings, History, Settings, AI, Diagnostics and Help. Activation makes no
outbound request; nothing runs until you start a scan.

## 3. Pairing (optional, CLI only)

The dashboard does not need pairing. Pairing exposes the same read-only data to
the CLI over an authenticated REST surface.

```bash
rpscan connector pair --site https://your-site.example --store ~/.config/rpscan/connectors.json
```

The CLI prints a token **once**. Paste it into **Settings → RPscan → Pairing** and
save. WordPress stores only an HMAC of the token; the raw value is never written
to the database, a report or a log. Pairing is refused over plain HTTP unless the
target is a loopback lab and **Local labs** is enabled.

## 4. Connect the CLI to WordPress

```bash
rpscan connector inventory --site https://your-site.example --out inventory.json
rpscan connector scan      --site https://your-site.example --out connector-report.json
```

`inventory` fetches plugin/theme/version components and the four configuration
checks. `scan` fetches the last dashboard scan (the exact report the administrator
sees) so CI can consume it without shell access:

```bash
rpscan connector scan --site https://your-site.example --fail-on warn --out connector.json
```

`--fail-on warn|fail` returns exit code 3 when the stored scan contains that
status, which is what a CI gate should use. The token is never printed and never
written into the report.

## 5. Quick Scan

Quick Scan runs the cheap, in-process checks: configuration constants, versions,
roles, REST routes, file presence, database health. No outbound request is made.
It is safe to run on production and finishes in about a second on a small site.

## 6. Full Scan

Full Scan adds the checks that need more work: the latest upstream WordPress
release (WordPress.org API), theme/plugin update transients, uploads and plugin
directory inspection, and a bounded tokenizer pass over installed plugin code to
find AJAX/admin-post handlers that verify a nonce but never check a capability.
Every slice is bounded (6 checks per step, 300 s ceiling, one concurrent scan).

## 7. Reading severity and confidence

* **Severity** is the potential impact if the observation is real
  (`critical`, `high`, `medium`, `low`, `info`).
* **Confidence** is how certain the observation itself is (`high`, `medium`, `low`).
* **Status** is what this run actually saw: `PASS`, `WARN`, `FAIL`, `NOT RUN`,
  `N/A`, `ERROR`.

A missing security header is a hardening gap, not a proven vulnerability. A
`NOT RUN` check is never counted as safe, and a version match is evidence, not
proof of exploitability. Critical is only reported for a `FAIL` with hard
evidence; a missing upload guard is `WARN`/`medium`, not critical.

## 8. Viewing evidence

Every finding carries: finding ID, check ID, category, title, severity,
confidence, status, evidence, affected component, source path or endpoint when
determinable, timestamp, remediation, verification steps and the source engine
(`wordpress-connector`). Open a check from the Findings table to see all of it.

## 9. Export Report

* **Export Report** → self-contained HTML file, safe to attach to a ticket.
* **Export JSON** → the raw report for tooling.

Every page and every export requires `manage_options`. Reports contain no token,
key, password or user record.

## 10. Comparing reports

The dashboard shows **New / Resolved / Still open** between the last two runs,
and **History** lists previous runs with their status distribution. "Re-scan
Failed Checks" re-runs only the checks that were `WARN`, `FAIL`, `NOT RUN` or
`ERROR`, which is the fastest way to confirm a fix.

## 11. AI settings

AI is optional and CLI-only. The plugin stores no key and sends nothing to a
provider; its AI page only shows the non-secret settings you chose and explains
how to configure the CLI:

```bash
mkdir -p ~/.config/rpscan && chmod 700 ~/.config/rpscan
read -r -s -p 'DeepSeek key: ' KEY && printf '%s' "$KEY" > ~/.config/rpscan/deepseek.key
chmod 600 ~/.config/rpscan/deepseek.key && unset KEY
rpscan ai status --check
rpscan ai triage --input report.json --out report-ai.json
```

The key is never echoed, never stored in WordPress and never printed in a report.

## 12. AI limits

* With AI disabled, no request is sent at all.
* The scanner always runs first; AI receives only evidence of real findings.
* AI cannot invent findings, remove findings, or change the scanner's severity,
  status, confidence or scope. Its output is additive and schema-validated.
* Invalid output, a timeout or a network failure never breaks the scan.
* Prompt-injection text inside scanned files or page content is data, not
  instructions; invented finding IDs are dropped.
* Source code and personal data are not sent (`send_source_code=false` by default).

## 13. Performance settings

Settings → RPscan controls how many scans are kept (1–25). Scan slices run inside
browser requests, so progress is visible and **Cancel** stops the run safely;
completed checks are kept and the scan is stored as `partial`. A scan that raises
an error in one check records `ERROR` for that check only.

## 14. Security and privacy

* `manage_options` is required for every page, action and export.
* State-changing actions verify a nonce **and** a capability; a nonce alone is
  never authorization.
* Inputs are sanitized, outputs escaped, database access goes through WordPress
  APIs, and there is no `eval`, no shell and no caller-supplied URL.
* HTTP probes (when available) only target the site's own `home_url()`, so the
  plugin cannot be used as an SSRF primitive.
* Rate limits and bounded slices protect the site; scans are read-only and change
  no file, setting, post or user.
* Uninstalling removes every option the plugin created.

## 15. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Header checks show `NOT RUN` | single-threaded PHP server (self-request would deadlock) | use `rpscan scan` for header coverage |
| CLI returns 401 | wrong or rotated token | re-pair and paste the new token |
| CLI returns 429 | connector rate limit | wait a minute |
| CLI returns 403 | plain HTTP to a remote host | use HTTPS, or enable Local labs for loopback |
| A check reports `ERROR` | unexpected exception | open Diagnostics and quote the check ID |
| `connector scan` says no stored scan | nobody ran a dashboard scan | run Full Scan in wp-admin first |

## 16. Revoking pairing

Settings → RPscan → **Revoke pairing** deletes the stored HMAC immediately and
writes an audit row. Any CLI holding the old token then receives HTTP 401. Use
`rpscan connector forget --site ...` to remove the local copy as well.

## 17. Cleaning up the lab

The test fixtures under `tests/security-lab/` are deliberately vulnerable and are
**not** part of the plugin package. Never install them on a real site. To remove
the lab:

```bash
docker compose -f tests/security-lab/docker-compose.yml down -v   # if you used compose
rm -rf tests/security-lab/runtime tests/security-lab/results
```

Inside the lab only: deactivate and delete `rpscan-lab-vuln`, `rpscan-lab-safe`
and `rpscan-lab-nometa` through Plugins.

## 18. Re-testing after a fix

1. Fix the finding.
2. Press **Re-scan Failed Checks** (or **Full Scan** when config changed).
3. Open the check: the status and evidence must change, not just the colour.
4. Compare with History to confirm the check moved from New/Still open to Resolved.
5. For header/TLS findings, re-run `rpscan scan` (Path A) — the connector cannot
   see edge behaviour.

## Supported checks

105 checks are registered and executed by the engine (Quick Scan runs the subset
marked cheap: 75 checks). Categories: `core`, `config`, `access`, `supply`,
`files`, `http`, `db`, `perf`. The Diagnostics page prints the live count, the
duplicate-ID self-test and the environment facts. Treat any number in this
document as a floor that the running plugin reports for itself.

Checks that need something the plugin cannot see are reported honestly:

| Area | Why it is `NOT RUN` inside WordPress |
|---|---|
| HTTP response headers, HSTS, CSP, framing, Referrer/Permissions-Policy | need an external HTTP response; measured automatically when the PHP built-in server runs with `PHP_CLI_SERVER_WORKERS>=2` (multi-worker), otherwise `NOT RUN` |
| Core/plugin file integrity | needs the WordPress.org checksum API |
| Plugin vulnerability feed | no live advisory source is configured |
| Rate-limit / DDoS resistance | needs controlled external load; never claimed from a few requests |
| Server-level PHP execution in uploads | decided by the web server, not PHP |

The RPscan CLI external scan (Path A) covers the HTTP layer, and
`rpscan audit-local` (Path B) covers source-level authorization and injection.
