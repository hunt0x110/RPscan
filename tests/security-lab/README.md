# RPscan security lab

A real, local-only WordPress installation used to measure what RPscan detects,
what it misses and how often it is wrong. Everything here targets
`127.0.0.1`; nothing is exposed publicly.

Measured results and the full evidence set live in
[`../../artifacts/security-lab/final-security-validation.md`](../../artifacts/security-lab/final-security-validation.md).

## What is in this directory

| Path | Purpose |
|---|---|
| `plugins/rpscan-lab-vuln` | Intentionally vulnerable fixture: SQLi, reflected XSS, path traversal, command injection, unsafe deserialization, and a missing capability/nonce check |
| `plugins/rpscan-lab-safe` | The same features written correctly: `$wpdb->prepare()`, `esc_html()`, `realpath()` allowlist, `escapeshellarg()`, `json_decode()`, `current_user_can()` + nonce |
| `plugins/rpscan-lab-nometa` | Installed, inactive plugin with no `Version` header (inventory robustness) |
| `scope.lab.yaml` | RPscan scope limited to `127.0.0.1` with `lab_mode: true` |
| `results/` | Real outputs from the measured run: direct scan, local audit (before/after the rule fix), connector inventory, AI-guardrail transcript |
| `run-lab.sh` | Re-runs the scan/audit/connector sequence against an already-running lab |

The WordPress source, PHP build, database, salts and pairing tokens live in
`runtime/` and are git-ignored.

## Ground truth

| ID | Flaw | Where | Expected detection path |
|---|---|---|---|
| LAB-SQLI-01 | `$_GET['name']` concatenated into `$wpdb->get_results()` | vuln plugin | static analysis |
| LAB-XSS-01 | `$_GET['q']` echoed unescaped in a shortcode | vuln plugin | static analysis |
| LAB-LFI-01 | `file_get_contents($_GET['file'])` without an allowlist | vuln plugin | static analysis (`path_traversal_candidate`) |
| LAB-CMD-01 | `shell_exec('ping -c 1 ' . $_GET['host'])` | vuln plugin | static analysis |
| LAB-DESER-01 | `unserialize($_POST['payload'])` | vuln plugin | static analysis |
| LAB-AC-01 | `admin_post` handler writes `$_POST` into an option with no capability or nonce check | vuln plugin | static analysis (`access_control_candidate`) |
| LAB-AC-02 | `admin_post` handler checks a capability but verifies no nonce | vuln plugin | **known gap** — no rule, reported as a false negative |
| LAB-SAFE-* | Safe counterparts of all six | safe plugin | must produce **no** findings |

## Reproducing the lab

Tested on Ubuntu 26.04 without root and without Docker (Docker Hub returns 403
in this environment). PHP comes from Ubuntu's own packages, extracted into a
prefix; WordPress uses the official SQLite drop-in, so no database server is
needed.

```bash
# 1. PHP 8.5 from Ubuntu packages, extracted without root
mkdir -p /tmp/phpdeb /tmp/php-root && cd /tmp/phpdeb
apt-get download php8.5-cli php8.5-common php8.5-mbstring php8.5-sqlite3 \
                 php8.5-xml php8.5-curl php8.5-zip libargon2-1
for f in *.deb; do dpkg-deb -x "$f" /tmp/php-root; done
export PHP=/tmp/php-root/usr/bin/php8.5
export LD_LIBRARY_PATH=/tmp/php-root/usr/lib/x86_64-linux-gnu
$PHP -v

# 2. WordPress + SQLite drop-in + WP-CLI into a scratch runtime directory
mkdir -p runtime && cd runtime
curl -sSLO https://wordpress.org/latest.tar.gz && tar xzf latest.tar.gz
curl -sSLO https://downloads.wordpress.org/plugin/sqlite-database-integration.zip
unzip -q sqlite-database-integration.zip
cp -r sqlite-database-integration wordpress/wp-content/plugins/
cp sqlite-database-integration/db.copy wordpress/wp-content/db.php
curl -sSLO https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar

# 3. php.ini with the extensions WordPress needs (pdo before pdo_sqlite)
cat > php.ini <<'INI'
extension_dir=/tmp/php-root/usr/lib/php/20250925
extension=pdo
extension=pdo_sqlite
extension=sqlite3
extension=mbstring
extension=xml
extension=dom
extension=curl
extension=zip
extension=phar
date.timezone=UTC
INI

# 4. wp-config.php with random salts, loopback home URL and the SQLite drop-in
#    (see the measured run for the exact generated file; never commit it)

# 5. Serve and install
$PHP -c php.ini -S 127.0.0.1:18090 -t wordpress wordpress/index.php &
$PHP -c php.ini wp-cli.phar core install --url=http://127.0.0.1:18090 \
  --title="RPscan Security Lab" --admin_user=labadmin \
  --admin_password="$(python3 -c 'import secrets;print(secrets.token_urlsafe(18))')" \
  --admin_email=lab@example.test --skip-email --path=wordpress

# 6. Fixtures
cp -r ../plugins/rpscan-lab-vuln ../plugins/rpscan-lab-safe ../plugins/rpscan-lab-nometa \
      wordpress/wp-content/plugins/
$PHP -c php.ini wp-cli.phar plugin activate rpscan-lab-vuln rpscan-lab-safe --path=wordpress
```

`run-lab.sh` performs the measurement phase against that running lab.

## Cleanup

```bash
kill "$(cat runtime/server.pid)" 2>/dev/null
rm -rf runtime            # WordPress, database, salts, pairing tokens
rm -rf /tmp/php-root /tmp/phpdeb
```

## Safety

The vulnerable plugin runs only on loopback and only for measurement. Do not
copy it to a public site, and do not reuse the lab's generated passwords,
salts or pairing tokens anywhere else.
