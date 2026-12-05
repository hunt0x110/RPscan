# Real WordPress lab image, built from an official Ubuntu 26.04 base rootfs
# imported into Docker (Docker Hub auth is blocked in this environment).
# DB is the WordPress SQLite drop-in that ships in the runtime tree; MariaDB
# images could not be pulled (registry 403), so SQLite is used deliberately.
FROM rpscan/ubuntu-base:26.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      php8.5-cli php8.5-sqlite3 php8.5-mbstring \
      ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /var/www
COPY runtime/wordpress /var/www/wordpress
COPY runtime/router.php /var/www/router.php

# Loopback-facing; compose publishes only on 127.0.0.1.
EXPOSE 80
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=10 \
  CMD curl -fsS http://127.0.0.1/ >/dev/null || exit 1

CMD ["php8.5", "-S", "0.0.0.0:80", "-t", "/var/www/wordpress", "/var/www/router.php"]
