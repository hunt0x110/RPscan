# Real MariaDB WordPress lab (isolated from the SQLite lab).
FROM rpscan/ubuntu-base:26.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      php8.5-cli php8.5-mysql php8.5-mbstring php8.5-curl \
      mariadb-server curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# The WordPress tree, router and wp-cli are the same lab artefacts used by the
# SQLite lab; prepare them next to this file before building (see README.md).
COPY wordpress /var/www/wordpress
COPY router.php /var/www/router.php
COPY wp-cli.phar /var/www/wp-cli.phar
COPY wp-config.php /var/www/wordpress/wp-config.php
COPY entry.sh /var/www/entry.sh
RUN rm -f /var/www/wordpress/wp-content/db.php \
 && rm -rf /var/www/wordpress/wp-content/plugins/sqlite-database-integration \
 && chmod +x /var/www/entry.sh
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=5s --start-period=45s --retries=10 \
  CMD curl -fsS http://127.0.0.1/ >/dev/null || exit 1
CMD ["/var/www/entry.sh"]
