#!/bin/sh
set -e
# Start MariaDB locally inside the container (loopback only).
mkdir -p /run/mysqld && chown mysql:mysql /run/mysqld
if [ ! -d /var/lib/mysql/mysql ]; then
  mariadb-install-db --user=mysql --datadir=/var/lib/mysql >/tmp/mariadb-install.log 2>&1
fi
mariadbd --user=mysql --datadir=/var/lib/mysql --bind-address=127.0.0.1 \
  --socket=/run/mysqld/mysqld.sock --skip-name-resolve >/tmp/mariadb.log 2>&1 &
for i in $(seq 1 60); do
  if mariadb --protocol=socket -uroot -e 'SELECT 1' >/dev/null 2>&1; then break; fi
  sleep 1
done
mariadb --protocol=socket -uroot -e "
  CREATE DATABASE IF NOT EXISTS wordpress;
  CREATE USER IF NOT EXISTS 'wordpress'@'127.0.0.1' IDENTIFIED BY 'labpass';
  GRANT ALL ON wordpress.* TO 'wordpress'@'127.0.0.1';
  FLUSH PRIVILEGES;" || true
exec php8.5 -S 0.0.0.0:80 -t /var/www/wordpress /var/www/router.php
