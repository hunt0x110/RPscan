#!/usr/bin/env bash
# Provision a local PHP CLI + SQLite extension without root, into .build/php.
# Needed because Docker Hub returns 403 in this environment. Reproducible on Ubuntu.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD="${ROOT}/.build"
DEBS="${BUILD}/debs"
PHPROOT="${BUILD}/php"
mkdir -p "${DEBS}" "${PHPROOT}"
cd "${DEBS}"
if ! ls ./*.deb >/dev/null 2>&1; then
  apt-get download php8.5-cli php8.5-common php8.5-sqlite3 php8.5-readline libargon2-1
fi
for d in ./*.deb; do dpkg-deb -x "${d}" "${PHPROOT}"; done
echo "PHP provisioned at ${PHPROOT}/usr/bin/php8.5"
