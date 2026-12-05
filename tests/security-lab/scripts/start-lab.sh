#!/usr/bin/env bash
# Start the local WordPress lab on 127.0.0.1:18090 (loopback only).
# Docroot MUST be runtime/wordpress so static files (readme.html, xmlrpc.php)
# are served by PHP's built-in server after the router returns false.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${ROOT}/.build"
PHPBIN="${BUILD}/php/usr/bin/php8.5"
EXTDIR="${BUILD}/php/usr/lib/php/20250925"
LDP="${BUILD}/php/usr/lib/x86_64-linux-gnu"
SITE="${SITE:-127.0.0.1:18090}"
[ -x "${PHPBIN}" ] || { echo "PHP missing; run scripts/provision-php.sh" >&2; exit 1; }
mkdir -p "${BUILD}"
cat > "${BUILD}/lab.ini" <<INI
extension_dir=${EXTDIR}
extension=pdo
extension=pdo_sqlite
extension=sqlite3
memory_limit=256M
error_reporting=E_ALL & ~E_DEPRECATED & ~E_NOTICE & ~E_WARNING
log_errors=Off
display_errors=Off
date.timezone=UTC
INI
if [ -f "${BUILD}/server.pid" ] && kill -0 "$(cat "${BUILD}/server.pid")" 2>/dev/null; then
  echo "already running (pid $(cat "${BUILD}/server.pid"))"
  exit 0
fi
LD_LIBRARY_PATH="${LDP}" nohup "${PHPBIN}" -c "${BUILD}/lab.ini" \
  -S "${SITE}" -t "${ROOT}/runtime/wordpress" "${ROOT}/runtime/router.php" \
  > "${BUILD}/server.log" 2>&1 &
echo $! > "${BUILD}/server.pid"
sleep 2
curl -sS -o /dev/null -w "lab HTTP %{http_code} on http://${SITE}/\n" --max-time 8 "http://${SITE}/"
