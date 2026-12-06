# RPscan security lab

A disposable, loopback-only WordPress target used to measure RPscan's three
detection paths on code we control. It is not a real site and holds no real data.

## What it is

| Component | Version | How |
|---|---|---|
| WordPress | 7.1.5 | `runtime/wordpress` (from `wordpress.org/latest.tar.gz`) |
| PHP | 8.5.4 CLI | `scripts/provision-php.sh` (rootless `apt-get download` + `dpkg-deb -x`) |
| Database | SQLite via `sqlite-database-integration` 3.1.3 | no MySQL needed |
| Fixtures | `plugins/rpscan-lab-{vuln,safe,nometa}` | deliberately vulnerable + safe twin |

The lab only ever listens on `127.0.0.1:18090`. It is never published to a
public interface.

## Tested path (works without Docker)

Docker Hub returns HTTP 403 in the build environment, so the executed path uses
a rootless PHP build plus the bundled SQLite drop-in:

```bash
cd tests/security-lab
scripts/provision-php.sh        # downloads PHP 8.5 + pdo_sqlite into .build/php
scripts/start-lab.sh            # starts 127.0.0.1:18090, prints the HTTP code
scripts/stop-lab.sh             # stops it
```

`start-lab.sh` sets the document root to `runtime/wordpress` so static files
(`readme.html`, `xmlrpc.php`) are served correctly while everything else is
routed to WordPress.

## Docker path (executed here)

`docker-compose.yml` builds a real loopback-only WordPress container from a
locally imported **official Ubuntu 26.04 base** (`rpscan/ubuntu-base:26.04`) plus
the Ubuntu archive. No Docker Hub image is pulled (its auth endpoint returns 403
here). PHP 8.5 + the SQLite drop-in serve WordPress 7.1.5 on
`127.0.0.1:18090`, with a healthcheck and resource limits.

```bash
# one-time: import the official base rootfs (if not already present)
curl -sSL -o /tmp/ubuntu-base-26.04.tar.gz \
  http://cdimage.ubuntu.com/ubuntu-base/releases/26.04/release/ubuntu-base-26.04-base-amd64.tar.gz
docker import /tmp/ubuntu-base-26.04.tar.gz rpscan/ubuntu-base:26.04

docker compose up -d --build    # builds rpscan/wordpress-lab:26.04 and starts it
docker compose ps               # expect: Up (healthy)
docker compose down             # stop; add -v to remove volumes
```

MariaDB/MySQL is **not** used: those images cannot be pulled (registry 403), so
WordPress uses the bundled SQLite drop-in. This is a documented substitution,
not a silent swap.

The vulnerable and safe demo pages are created with WP-CLI (both lab plugins are
activated; `[lab_greet]` reflects input, `[lab_safe_greet]` sanitizes it).

## Run the three detection paths

```bash
RPSCAN=/path/to/rpscan
SITE=http://127.0.0.1:18090

# A. direct passive scan, no plugin
$RPSCAN scan --url "$SITE/" --scope scope.lab.yaml \
  --out results/direct-scan-live.json --offline --allow-private-targets --db none

# B. local static audit of the live tree
$RPSCAN audit-local --path runtime/wordpress --out results/local-audit-live.json --db none

# C. connector (the plugin must be active and paired)
$RPSCAN connector inventory --site "$SITE" --allow-loopback-http \
  --store runtime/connectors-v3.json --out results/connector-inventory-live.json
$RPSCAN connector scan --site "$SITE" --allow-loopback-http \
  --store runtime/connectors-v3.json --out results/connector-scan.json
```

`bash run-lab.sh` runs A and B together and `bash run-visible-tests.sh` runs all
stages (A, B, C, the invalid-token negative, the dashboard report and the AI
stage when a key exists) in a visible terminal window. See `results/` for the
JSON output and `../artifacts/security-lab/final-security-validation.md` for
measured results.

## Vulnerable fixture map

| ID | Flaw | Where | Detected by |
|---|---|---|---|
| `LAB-SQLI-01` | `$_GET['name']` concatenated into SQL | `rpscan-lab-vuln` `lab_lookup` | B (`rpscan-php-tainted-input-to-sql`) |
| `LAB-XSS-01` | `$_GET['q']` echoed unescaped | `[lab_greet]` shortcode | B (`rpscan-php-tainted-input-to-output`) |
| `LAB-AC-01` | option write with no capability and no nonce | `admin_post_lab_set_flag` | B (capability rule) |
| `LAB-AC-02` | capability present, nonce missing | `admin_post_lab_set_note` | documented false negative of the capability rule |
| `LAB-LFI-01` | `file_get_contents($_GET['file'])` | `lab_read` | B (`rpscan-php-tainted-input-to-file-path`) |
| `LAB-DESER-01` | `unserialize($_POST['payload'])` | `lab_import` | B (`rpscan-php-tainted-input-to-unserialize`) |
| `LAB-CMD-01` | `shell_exec('ping -c 1 ' . $_GET['host'])` | `lab_ping` | B (`rpscan-php-tainted-input-to-command`) |
| `LAB-NONCE-01` | nonce verified, capability never checked | `lab_nonce_only` | C (`rpscan-access-nonce-only`, evidence `file:line [hook]`) |
| `LAB-REST-01` | REST route registered with `__return_true` returning an option | `lab/v1/flag` | C (`rpscan-access-rest-open`, anonymous GET → HTTP 200) |

`rpscan-lab-safe` contains a corrected twin of every flaw, including
`lab_safe_nonce_only` and `lab-safe/v1/flag` (capability-gated; anonymous HTTP
401), so the false-positive count can be measured (currently 0).

**Never install these fixtures on a real site.** They are not part of the plugin
package.

## Scope and safety

`scope.lab.yaml` allows only `127.0.0.1`, `max_requests: 40`, passive-only and
no state-changing methods. Do not widen it to scan anything you are not
authorized to test.

## Normal-user connector flow (what was actually run)

1. Open `http://127.0.0.1:18090/wp-admin/` and log in with the **lab-only** admin
   account `labadmin` (fake password `LabPass!2026`; reset with
   `wp user update labadmin --user_pass=...`). These credentials are disposable
   and must never be reused on a real site.
2. Settings → **RPscan Connector** shows pairing status, transport and the audit log.
3. Generate a token once: `rpscan connector pair --site http://127.0.0.1:18090 --store store.json`.
4. Paste the token into the settings page (password field), enable the loopback
   opt-in, and **Save token** — only an HMAC is stored.
5. Test the connection: `rpscan connector inventory --site http://127.0.0.1:18090 --allow-loopback-http --store store.json`.
   Revoke/rotate from the same page at any time.

The connector is read-only: inventory (plugins/themes/versions) and configuration
checks only. It does **not** do code analysis; use `audit-local` for that.

## MariaDB / multisite lab

`mariadb-lab/` builds the same WordPress tree on a real MariaDB 11.8 server
(loopback `127.0.0.1:18091`). It is the only way to test multisite here, and with
`PHP_CLI_SERVER_WORKERS=4` it lets the connector's HTTP-header checks run a
self-probe instead of reporting `NOT RUN`. See `mariadb-lab/README.md`.
