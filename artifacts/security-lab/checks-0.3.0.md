# Connector 0.3.0 — executed check matrix

Scan `scan-20261206022536-9fc765` · mode `full` · status `completed` · 92 checks · 3 s · errors 0

Status split: pass=49, warn=29, fail=0, not_run=13, not_applicable=1, error=0. Severity counts cover warn/fail only: critical=0, high=6, medium=9, low=9, info=5.

`NOT RUN` means the check could not observe the fact in this environment; it is never a pass.

| # | Check ID | Category | Status | Severity | Confidence | Evidence |
|---|---|---|---|---|---|---|
| 1 | `rpscan-core-auto-updates` | core | **WARN** | low | high | AUTOMATIC_UPDATER_DISABLED is true |
| 2 | `rpscan-core-cron-disabled` | core | **WARN** | low | medium | WP-Cron runs on page loads |
| 3 | `rpscan-core-debug-display` | core | **PASS** | high | high | WP_DEBUG_DISPLAY is true but WP_DEBUG is off, so WordPress does not display PHP errors |
| 4 | `rpscan-core-debug-log` | core | **PASS** | medium | high | no debug.log present |
| 5 | `rpscan-core-file-mods` | core | **WARN** | medium | high | DISALLOW_FILE_MODS is not set (admins can install plugins) |
| 6 | `rpscan-core-generator` | core | **WARN** | low | medium | wp_generator is hooked into wp_head (exposes the version) |
| 7 | `rpscan-core-latest` | core | **PASS** | high | medium | cached upstream release 7.1.5 (checked 2026-12-05T19:20:21+00:00) |
| 8 | `rpscan-core-multisite` | core | **PASS** | info | high | single site |
| 9 | `rpscan-core-php-display-errors` | core | **PASS** | high | high | display_errors=off |
| 10 | `rpscan-core-php-version` | core | **PASS** | info | high | PHP 8.5.4 |
| 11 | `rpscan-core-updates` | core | **PASS** | info | medium | no core upgrade offered (checked 2026-12-05T16:17:06+00:00; current branch may be the latest) |
| 12 | `rpscan-core-version` | core | **PASS** | info | high | running WordPress 7.1.5 |
| 13 | `rpscan-wp-debug-enabled` | core | **PASS** | high | high | WP_DEBUG is not enabled |
| 14 | `rpscan-wp-file-edit` | core | **WARN** | high | high | DISALLOW_FILE_EDIT is not set |
| 15 | `rpscan-config-admin-count` | config | **PASS** | medium | high | 1 administrator account(s) |
| 16 | `rpscan-config-admin-username` | config | **PASS** | medium | high | no user named "admin" |
| 17 | `rpscan-config-app-passwords` | config | **WARN** | low | medium | application passwords are available |
| 18 | `rpscan-config-cookie-httponly` | config | **NOT_APPLICABLE** | low | low | WordPress core always sets HttpOnly on auth cookies; the actual Set-Cookie line is only observable on a login response and is validated by the RPscan CLI external scan |
| 19 | `rpscan-config-cookie-secure` | config | **WARN** | medium | medium | auth cookies are not marked Secure because the site is served without HTTPS |
| 20 | `rpscan-config-default-role` | config | **PASS** | low | high | default_role=subscriber |
| 21 | `rpscan-config-force-ssl-admin` | config | **WARN** | medium | high | FORCE_SSL_ADMIN is not enabled (admin session may travel over HTTP) |
| 22 | `rpscan-config-home-scheme` | config | **WARN** | medium | high | home_url scheme is http |
| 23 | `rpscan-config-https` | config | **WARN** | high | high | request is plain HTTP |
| 24 | `rpscan-config-login-rate-limit` | config | **NOT_RUN** | medium | low | no in-WordPress login protection detected; an edge/WAF rule may still exist and is validated externally, so this is NOT RUN rather than FAIL |
| 25 | `rpscan-config-permalink` | config | **PASS** | info | high | permalink = /%postname%/ |
| 26 | `rpscan-config-registration` | config | **PASS** | medium | high | public registration is disabled |
| 27 | `rpscan-wp-xmlrpc` | config | **WARN** | medium | medium | xmlrpc_enabled filter resolves to true |
| 28 | `rpscan-access-ajax-count` | access | **WARN** | info | high | 2 unauthenticated (nopriv) AJAX action(s) registered: lab_lookup, lab_safe_lookup |
| 29 | `rpscan-access-app-passwords-route` | access | **PASS** | medium | high | anonymous (user 0) GET /wp/v2/users/me/application-passwords → HTTP 501 |
| 30 | `rpscan-access-connector-capability` | access | **PASS** | info | high | connector admin actions require manage_options + nonce (self-audit) |
| 31 | `rpscan-access-nonce-only` | access | **WARN** | high | medium | 1 AJAX/admin-post handler(s) verify a nonce, write state and never check a capability: rpscan-lab-vuln/rpscan-lab-vuln.php:75 rpscan_lab_nonce_only() [lab_nonce_only] |
| 32 | `rpscan-access-report-control` | access | **PASS** | info | high | reports are only rendered/exported to users with manage_options (self-audit) |
| 33 | `rpscan-access-rest-open` | access | **WARN** | high | medium | 1 non-core route(s) have no permission callback: /lab/v1/flag; 13 core route(s) are public by design (REST index, oEmbed, editor) and are not counted |
| 34 | `rpscan-access-rest-routes` | access | **PASS** | info | high | 143 REST routes registered |
| 35 | `rpscan-access-rest-settings` | access | **PASS** | high | high | anonymous (user 0) GET /wp/v2/settings → HTTP 401 |
| 36 | `rpscan-access-role-risk` | access | **PASS** | medium | high | only administrator holds manage_options |
| 37 | `rpscan-access-token-age` | access | **PASS** | medium | high | token issued 0 day(s) ago |
| 38 | `rpscan-access-unfiltered-html` | access | **WARN** | medium | high | the editor role has unfiltered_html (WordPress single-site default; relevant when you do not trust every editor) |
| 39 | `rpscan-wp-rest-users` | access | **WARN** | medium | high | anonymous (user 0) GET /wp/v2/users → HTTP 200 with user records |
| 40 | `rpscan-supply-core-integrity` | supply | **PASS** | high | high | 1582 core file(s) matched the WordPress 7.1.5 checksum list (md5, 62176 KiB read) |
| 41 | `rpscan-supply-inventory` | supply | **PASS** | info | high | 10 component(s) enumerated for CLI/CI export |
| 42 | `rpscan-supply-plugin-integrity` | supply | **NOT_RUN** | medium | low | WordPress does not publish per-plugin checksums; only bundled plugins appear in the core checksum list (covered by rpscan-supply-core-integrity), so third-party plugin integrity was NOT verified |
| 43 | `rpscan-supply-plugin-writable` | supply | **WARN** | high | medium | the plugin directory is writable by the PHP user (web-shell writes are possible if WordPress is compromised) |
| 44 | `rpscan-supply-plugins-active` | supply | **PASS** | info | high | 3 active plugin(s) |
| 45 | `rpscan-supply-plugins-inactive` | supply | **PASS** | info | high | 4 inactive plugin(s) installed (inventory; the hygiene warning is rpscan-supply-unused-plugins) |
| 46 | `rpscan-supply-plugins-noversion` | supply | **WARN** | low | high | 1 plugin(s) have no detectable version |
| 47 | `rpscan-supply-plugins-outdated` | supply | **PASS** | high | high | 0 plugin update(s) available (checked 7 plugin(s) at 2026-12-06T02:03:27+00:00) |
| 48 | `rpscan-supply-plugins-total` | supply | **PASS** | info | high | 7 plugin(s) installed |
| 49 | `rpscan-supply-plugins-vulns` | supply | **NOT_RUN** | critical | low | no live advisory source is configured in this environment; absence of a match is NOT proof of safety |
| 50 | `rpscan-supply-theme-active` | supply | **PASS** | info | high | active theme: Twenty Twenty-Five 1.5 |
| 51 | `rpscan-supply-theme-inactive` | supply | **WARN** | low | high | 2 inactive theme(s) installed |
| 52 | `rpscan-supply-themes-outdated` | supply | **PASS** | medium | high | 0 theme update(s) available (checked 3 theme(s) at 2026-12-05T16:17:09+00:00) |
| 53 | `rpscan-supply-themes-total` | supply | **PASS** | info | high | 3 theme(s) installed |
| 54 | `rpscan-supply-unused-plugins` | supply | **WARN** | low | high | 4 installed but inactive plugin(s) |
| 55 | `rpscan-files-advanced-cache` | files | **PASS** | info | high | no advanced-cache.php drop-in |
| 56 | `rpscan-files-backups` | files | **PASS** | high | high | no common backup archives in wp-content |
| 57 | `rpscan-files-debug-log` | files | **PASS** | medium | high | no debug.log |
| 58 | `rpscan-files-install-php` | files | **WARN** | high | medium | wp-admin/install.php exists; it refuses to run once installed, but its exposure is unnecessary |
| 59 | `rpscan-files-license` | files | **PASS** | info | high | license.txt exists |
| 60 | `rpscan-files-readme` | files | **WARN** | info | high | readme.html is present and advertises the WordPress version if served; exposure must be confirmed externally (Path A) |
| 61 | `rpscan-files-robots` | files | **PASS** | info | high | no static robots.txt; WordPress serves a virtual /robots.txt through do_robots() |
| 62 | `rpscan-files-sitemap` | files | **PASS** | info | medium | WordPress sitemap provider is enabled (/wp-sitemap.xml served by core) |
| 63 | `rpscan-files-uploads-htaccess` | files | **WARN** | low | medium | no uploads/.htaccess (PHP execution may not be blocked) |
| 64 | `rpscan-files-uploads-php` | files | **PASS** | critical | high | 0 PHP file(s) found under the uploads directory |
| 65 | `rpscan-files-wpconfig-backups` | files | **PASS** | critical | high | no common wp-config.php backup copy found |
| 66 | `rpscan-files-wpconfig-perms` | files | **WARN** | medium | high | wp-config.php mode = 664 |
| 67 | `rpscan-upload-max-size` | files | **PASS** | low | high | upload_max_filesize=2M |
| 68 | `rpscan-upload-mime` | files | **PASS** | medium | medium | 96 extension group(s) allowed, no executable extension registered |
| 69 | `rpscan-upload-php-exec` | files | **WARN** | medium | medium | no executable file found under uploads (scanned 0 file(s)), but no .htaccess guard is present; server-level blocking can only be confirmed externally |
| 70 | `rpscan-http-csp` | http | **NOT_RUN** | medium | low | HTTP header not measured: skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A) |
| 71 | `rpscan-http-framing` | http | **NOT_RUN** | medium | low | HTTP header not measured: skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A) |
| 72 | `rpscan-http-hsts` | http | **NOT_RUN** | low | low | HTTP header not measured: skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A) |
| 73 | `rpscan-http-https-redirect` | http | **NOT_RUN** | medium | low | redirect behaviour is validated by the RPscan CLI external scan |
| 74 | `rpscan-http-permissions` | http | **NOT_RUN** | low | low | HTTP header not measured: skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A) |
| 75 | `rpscan-http-rate-limit` | http | **NOT_RUN** | low | low | rate-limit behaviour is not probed destructively; DDoS resistance needs external validation |
| 76 | `rpscan-http-referrer` | http | **NOT_RUN** | low | low | HTTP header not measured: skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A) |
| 77 | `rpscan-http-rest-index` | http | **WARN** | info | high | anonymous (user 0) GET /wp-json/ → HTTP 200 with 143 advertised route(s) |
| 78 | `rpscan-http-tech-headers` | http | **NOT_RUN** | low | low | HTTP header not measured: skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A) |
| 79 | `rpscan-http-xcto` | http | **NOT_RUN** | low | low | HTTP header not measured: skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A) |
| 80 | `rpscan-db-autoload-size` | db | **PASS** | medium | medium | 102 autoloaded options, ~48 KiB |
| 81 | `rpscan-db-connection` | db | **PASS** | high | high | database connection is healthy |
| 82 | `rpscan-db-cron-events` | db | **PASS** | info | high | 5 cron timestamp bucket(s) |
| 83 | `rpscan-db-engine` | db | **PASS** | info | high | driver WP_MySQL_On_SQLite (SQLite drop-in; lab configuration, not production parity) |
| 84 | `rpscan-db-error-log` | db | **PASS** | medium | medium | WP_DEBUG_LOG is not enabled |
| 85 | `rpscan-db-prefix` | db | **WARN** | low | high | table prefix is the default wp_ |
| 86 | `rpscan-db-suspicious-options` | db | **PASS** | high | low | 0 option name(s) matched suspicious patterns |
| 87 | `rpscan-db-tables` | db | **PASS** | high | high | posts/users/options/comments tables are present |
| 88 | `rpscan-perf-memory-limit` | perf | **PASS** | info | high | memory_limit=-1 |
| 89 | `rpscan-perf-object-cache` | perf | **WARN** | info | high | no external object cache (performance observation, not a security result) |
| 90 | `rpscan-perf-opcache` | perf | **PASS** | info | medium | OPcache is enabled |
| 91 | `rpscan-perf-page-cache` | perf | **WARN** | info | medium | no page cache drop-in detected (performance observation, not a security result) |
| 92 | `rpscan-perf-response-time` | perf | **NOT_RUN** | info | low | HTTP header not measured: skipped on a single-threaded PHP server to avoid a self-request deadlock; validate this header with the RPscan CLI external scan (Path A) |
