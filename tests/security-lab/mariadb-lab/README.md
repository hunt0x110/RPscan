# MariaDB + Multisite lab (optional, isolated)

The main lab (`tests/security-lab/docker-compose.yml`) runs WordPress on the
SQLite drop-in. SQLite cannot run a WordPress multisite network and is not
production parity for database behaviour, so this second, disposable lab uses a
real **MariaDB 11.8** server. It is never published beyond `127.0.0.1`.

## Build

The image reuses the same WordPress tree, router and wp-cli as the SQLite lab:

```bash
cd tests/security-lab
mkdir -p mariadb-lab/build
cp -a runtime/wordpress mariadb-lab/build/wordpress
cp runtime/router.php runtime/wp-cli.phar mariadb-lab/build/
rm -f mariadb-lab/build/wordpress/wp-content/db.php
rm -rf mariadb-lab/build/wordpress/wp-content/plugins/sqlite-database-integration
cp mariadb-lab/*.php mariadb-lab/Dockerfile mariadb-lab/entry.sh mariadb-lab/build/
(cd mariadb-lab/build && docker build -t rpscan/lab-mariadb:1 .)
```

`docker.io/library/mariadb` cannot be pulled in this environment (registry 403),
so MariaDB is installed from the Ubuntu archive inside the image.

## Run

```bash
docker run -d --name rpscan-mariadb-lab \
  -e PHP_CLI_SERVER_WORKERS=4 \
  --memory 768m --cpus 1.5 --security-opt no-new-privileges:true \
  -p 127.0.0.1:18091:80 rpscan/lab-mariadb:1
```

`PHP_CLI_SERVER_WORKERS=4` makes the PHP built-in server multi-worker, which is
what lets the connector's HTTP-header checks perform a self-probe instead of
reporting `NOT RUN`.

## Install and test

```bash
docker exec rpscan-mariadb-lab php8.5 /var/www/wp-cli.phar --path=/var/www/wordpress --allow-root \
  core install --url=http://127.0.0.1:18091 --title="RPscan MariaDB Lab" \
  --admin_user=labadmin --admin_password='${LAB_PASS}' --admin_email=labadmin@example.invalid --skip-email
docker cp ../../wordpress-plugin/rezhunting-security-evidence-connector rpscan-mariadb-lab:/var/www/wordpress/wp-content/plugins/
docker exec rpscan-mariadb-lab php8.5 /var/www/wp-cli.phar --path=/var/www/wordpress --allow-root \
  plugin activate rezhunting-security-evidence-connector
docker cp plugin-selftest.php rpscan-mariadb-lab:/var/www/
docker exec -e LAB_HOST=127.0.0.1:18091 rpscan-mariadb-lab php8.5 /var/www/plugin-selftest.php /var/www/wordpress
```

For the header checks the site URL must point at the server *inside* the
container (port 80), not at the published host port:

```bash
docker exec rpscan-mariadb-lab sed -i "s|127.0.0.1:18091|127.0.0.1|g" /var/www/wordpress/wp-config.php
```

## Multisite

```bash
docker exec rpscan-mariadb-lab php8.5 /var/www/wp-cli.phar --path=/var/www/wordpress --allow-root \
  core multisite-convert --title="RPscan Multisite Lab" --base=/
```

If wp-cli only prints the `define(...)` block, add `MULTISITE`,
`SUBDOMAIN_INSTALL=false`, `DOMAIN_CURRENT_SITE=127.0.0.1:18091`,
`PATH_CURRENT_SITE=/`, `SITE_ID_CURRENT_SITE=1`, `BLOG_ID_CURRENT_SITE=1`
to `wp-config.php` and re-run the command. `rpscan-core-multisite` then reports
"multisite is enabled" and network-wide capability rules apply.

## Verified on this lab

- 92 checks, 0 errors on MariaDB 11.8.6 / PHP 8.5.4 (`driver mysqli`).
- `plugin-selftest.php`: 146 assertions, 0 failures (single site, workers=4).
- Multisite conversion: 92 checks, 0 errors, `rpscan-core-multisite` PASS.
- Header checks execute with real evidence (WARN for absent HSTS/CSP/XCTO/
  Referrer-Policy/Permissions-Policy and `x-powered-by: PHP/8.5.4`).

## Cleanup

```bash
docker rm -f rpscan-mariadb-lab
docker rmi rpscan/lab-mariadb:1     # optional
rm -rf mariadb-lab/build
```
