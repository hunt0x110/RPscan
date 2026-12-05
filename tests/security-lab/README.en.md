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

## Reference Docker path (not run here)

`docker-compose.yml` mirrors the same loopback-only lab with `mariadb` +
`wordpress:php8.3-apache`, healthchecks and resource limits. It is provided for
users whose registry access works; it was **not executed** in this environment
because image pulls return 403.

```bash
docker compose up -d      # only if you can pull the images
docker compose down -v    # removes disposable volumes
```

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
  --store runtime/connectors.json --out results/connector-inventory-live.json
```

`bash run-lab.sh` runs A and B together; see `results/` for the JSON output and
`../artifacts/security-lab/final-security-validation.md` for measured results.

## Scope and safety

`scope.lab.yaml` allows only `127.0.0.1`, `max_requests: 40`, passive-only and
no state-changing methods. Do not widen it to scan anything you are not
authorized to test.
