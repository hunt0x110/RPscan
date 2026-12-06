#!/usr/bin/env bash
# Build the installable RPscan Connector ZIP.
#
# The archive root must contain rpscan-connector/, which is what WordPress
# expects from Plugins → Add New → Upload Plugin.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${ROOT}/wordpress-plugin/rpscan-connector"
OUT_DIR="${ROOT}/dist"
VERSION="$(sed -n "s/^ \* Version: *//p" "${SRC}/rpscan-connector.php" | head -1 | tr -d '[:space:]')"

if [[ -z "${VERSION}" ]]; then
  echo "cannot read plugin version from rpscan-connector.php" >&2
  exit 1
fi
if ! command -v zip >/dev/null 2>&1; then
  echo "zip(1) is required" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
cp -r "${SRC}" "${TMP}/rpscan-connector"
# Never ship editor or OS noise, and never ship hidden files: the WordPress.org
# plugin checker rejects them, and .translations.json is build metadata for
# scripts/compile_mo.py rather than a runtime file.
find "${TMP}/rpscan-connector" -name '.DS_Store' -delete
find "${TMP}/rpscan-connector" -name '*.swp' -delete
find "${TMP}/rpscan-connector" -name '.*' -delete
# Fixed timestamps keep the archive byte-identical between identical builds.
find "${TMP}/rpscan-connector" -exec touch -t 198001010000 {} +

ARCHIVE="${OUT_DIR}/rpscan-connector-${VERSION}.zip"
rm -f "${ARCHIVE}"
# Sorted entry order keeps the archive byte-identical between identical builds.
( cd "${TMP}" && find rpscan-connector -print | LC_ALL=C sort > "${TMP}.list" \
  && zip -qrX "${ARCHIVE}" -@ < "${TMP}.list" )

echo "built ${ARCHIVE}"
( cd "${OUT_DIR}" && sha256sum "rpscan-connector-${VERSION}.zip" > "rpscan-connector-${VERSION}.zip.sha256" )
cat "${OUT_DIR}/rpscan-connector-${VERSION}.zip.sha256"
