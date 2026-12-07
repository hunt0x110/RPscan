#!/usr/bin/env bash
# Build the installable RezHunting Security Evidence Connector ZIP.
#
# The archive root must contain rezhunting-security-evidence-connector/, which is what WordPress
# expects from Plugins → Add New → Upload Plugin.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${ROOT}/wordpress-plugin/rezhunting-security-evidence-connector"
OUT_DIR="${ROOT}/dist"
VERSION="$(sed -n "s/^ \* Version: *//p" "${SRC}/rezhunting-security-evidence-connector.php" | head -1 | tr -d '[:space:]')"

if [[ -z "${VERSION}" ]]; then
  echo "cannot read plugin version from the plugin header" >&2
  exit 1
fi
if ! command -v zip >/dev/null 2>&1; then
  echo "zip(1) is required" >&2
  exit 1
fi

mkdir -p "${OUT_DIR}"
TMP="$(mktemp -d)"
trap 'rm -rf "${TMP}"' EXIT
cp -r "${SRC}" "${TMP}/rezhunting-security-evidence-connector"
# Never ship editor or OS noise, and never ship hidden files: the WordPress.org
# plugin checker rejects them, and .translations.json is build metadata for
# scripts/compile_mo.py rather than a runtime file.
find "${TMP}/rezhunting-security-evidence-connector" -name '.DS_Store' -delete
find "${TMP}/rezhunting-security-evidence-connector" -name '*.swp' -delete
find "${TMP}/rezhunting-security-evidence-connector" -name '.*' -delete
# Fixed timestamps keep the archive byte-identical between identical builds.
find "${TMP}/rezhunting-security-evidence-connector" -exec touch -t 198001010000 {} +

ARCHIVE="${OUT_DIR}/rezhunting-security-evidence-connector-${VERSION}.zip"
rm -f "${ARCHIVE}"
# Sorted entry order keeps the archive byte-identical between identical builds.
( cd "${TMP}" && find rezhunting-security-evidence-connector -print | LC_ALL=C sort > "${TMP}.list" \
  && zip -qrX "${ARCHIVE}" -@ < "${TMP}.list" )

echo "built ${ARCHIVE}"
( cd "${OUT_DIR}" && sha256sum "rezhunting-security-evidence-connector-${VERSION}.zip" > "rezhunting-security-evidence-connector-${VERSION}.zip.sha256" )
cat "${OUT_DIR}/rezhunting-security-evidence-connector-${VERSION}.zip.sha256"
