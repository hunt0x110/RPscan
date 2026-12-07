#!/usr/bin/env bash
# Verify the WordPress.org submission package against the plugin identity.
#
# Checks the things a WordPress.org reviewer checks by hand: the display name, the
# directory slug, the text domain, the language file names, the version in three
# places, the contributor list, the external-service disclosure and the contents
# of the final ZIP. Exits non-zero on the first hard mismatch so it can gate a
# release.
#
#   scripts/verify_plugin_package.sh [path/to/plugin.zip]
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SLUG="rezhunting-security-evidence-connector"
NAME="RezHunting Security Evidence Connector"
SRC="${ROOT}/wordpress-plugin/${SLUG}"
ZIP="${1:-${ROOT}/dist/${SLUG}-0.3.5.zip}"

fail=0
pass=0
ok()   { printf 'PASS  %s\n' "$1"; pass=$((pass + 1)); }
bad()  { printf 'FAIL  %s\n' "$1"; fail=$((fail + 1)); }
check(){ if [ "$2" = "$3" ]; then ok "$1 ($3)"; else bad "$1: expected '$3', got '$2'"; fi; }

# ---- identity ------------------------------------------------------------- */
header_name="$(sed -n 's/^ \* Plugin Name: *//p' "${SRC}/${SLUG}.php" | head -1)"
header_domain="$(sed -n 's/^ \* Text Domain: *//p' "${SRC}/${SLUG}.php" | head -1)"
header_version="$(sed -n 's/^ \* Version: *//p' "${SRC}/${SLUG}.php" | head -1)"
header_author="$(sed -n 's/^ \* Author: *//p' "${SRC}/${SLUG}.php" | head -1)"
header_domainpath="$(sed -n 's/^ \* Domain Path: *//p' "${SRC}/${SLUG}.php" | head -1)"
readme_title="$(sed -n 's/^=== \(.*\) ===$/\1/p' "${SRC}/readme.txt" | head -1)"
readme_stable="$(sed -n 's/^Stable tag: *//p' "${SRC}/readme.txt" | head -1)"
readme_contrib="$(sed -n 's/^Contributors: *//p' "${SRC}/readme.txt" | head -1)"
const_version="$(sed -n "s/^define( 'RPSCAN_CONNECTOR_VERSION', '\(.*\)' );/\1/p" "${SRC}/${SLUG}.php" | head -1)"

check "plugin directory is the slug" "$(basename "${SRC}")" "${SLUG}"
check "main plugin file is <slug>.php" "${SLUG}.php" "$(basename "${SRC}/${SLUG}.php")"
check "plugin header display name" "${header_name}" "${NAME}"
check "readme title matches display name" "${readme_title}" "${NAME}"
check "header text domain" "${header_domain}" "${SLUG}"
check "header Domain Path" "${header_domainpath}" "/languages"
check "header version" "${header_version}" "0.3.5"
check "version constant" "${const_version}" "0.3.5"
check "readme Stable tag" "${readme_stable}" "0.3.5"
check "readme Contributors is the WordPress.org owner" "${readme_contrib}" "rezhunting"
check "plugin author is the WordPress.org owner" "${header_author}" "rezhunting"

if grep -q "^= ${header_version} =" "${SRC}/readme.txt"; then
	ok "changelog has a ${header_version} section"
else
	bad "changelog has no ${header_version} section"
fi

# ---- text domain hygiene -------------------------------------------------- */
stale="$(grep -rlE "'rpscan'[[:space:]]*\)|'rpscan-connector'[[:space:]]*\)" --include='*.php' "${SRC}" || true)"
if [ -z "${stale}" ]; then
	ok "no PHP file still passes a stale translation domain"
else
	bad "stale translation domain in: ${stale}"
fi

if [ -f "${SRC}/languages/${SLUG}.pot" ] \
	&& [ -f "${SRC}/languages/${SLUG}-fa_IR.mo" ] \
	&& [ -f "${SRC}/languages/${SLUG}-ru_RU.mo" ]; then
	ok "language files are named <text-domain>-<locale>"
else
	bad "language files are not named <text-domain>-<locale>"
fi
unexpected="$(find "${SRC}/languages" -maxdepth 1 -type f ! -name "${SLUG}*" ! -name '.translations.json' -printf '%f ' || true)"
if [ -z "${unexpected}" ]; then
	ok "no foreign-named language files remain"
else
	bad "unexpected files in languages/: ${unexpected}"
fi

# ---- external service disclosure ------------------------------------------ */
for section in "== External Services ==" "== Privacy =="; do
	if grep -qF "${section}" "${SRC}/readme.txt"; then ok "readme.txt has ${section}"; else bad "readme.txt is missing ${section}"; fi
done
for host in api.wordpress.org api.openai.com api.anthropic.com generativelanguage.googleapis.com; do
	if grep -qF "${host}" "${SRC}/readme.txt"; then ok "readme.txt documents ${host}"; else bad "readme.txt does not document ${host}"; fi
done

if grep -qiE 'https?://(example\.(com|org)|placeholder)[^ )]*/(terms|privacy|legal)' "${SRC}/readme.txt"; then
	bad "readme.txt still contains placeholder legal links"
else
	ok "no placeholder legal links in readme.txt"
fi

# ---- no inline admin assets ----------------------------------------------- */
if awk '/^[[:space:]]*(\*|\/\/|\/\*)/{next} /private function html_report\(/{seen=1} /<style>/{if(!seen){found=1}} END{exit found}' "${SRC}/includes/class-rpscan-admin.php"; then
	ok "wp-admin markup carries no inline <style> block"
else
	bad "an inline <style> block appears before html_report()"
fi
for asset in "assets/css/admin.css" "assets/js/admin.js"; do
	if [ -s "${SRC}/${asset}" ]; then ok "shipped asset ${asset} exists"; else bad "missing shipped asset ${asset}"; fi
done

# ---- the built archive ---------------------------------------------------- */
if [ ! -f "${ZIP}" ]; then
	bad "archive not found: ${ZIP}"
	printf '\n%d passed, %d failed\n' "${pass}" "${fail}"
	exit 1
fi
check "archive file name" "$(basename "${ZIP}")" "${SLUG}-${header_version}.zip"

if unzip -l "${ZIP}" | awk '{print $4}' | grep -v '^$' | cut -d/ -f1 | sort -u | grep -qx "${SLUG}"; then
	ok "archive root is ${SLUG}/"
else
	bad "archive root is not a single ${SLUG}/ directory"
fi

if unzip -l "${ZIP}" | awk '{print $4}' | grep -q '/\.' ; then
	bad "archive contains hidden files"
else
	ok "archive contains no hidden files"
fi

TMPZIP="$(mktemp -d)"
trap 'rm -rf "${TMPZIP}"' EXIT
unzip -q "${ZIP}" -d "${TMPZIP}"
if diff -r --exclude='.translations.json' "${SRC}" "${TMPZIP}/${SLUG}" >/dev/null; then
	ok "archive contents match the tested source tree"
else
	bad "archive contents differ from the source tree"
	diff -r --exclude='.translations.json' "${SRC}" "${TMPZIP}/${SLUG}" | head -10
fi

printf '\n%s\n' "$(cd "$(dirname "${ZIP}")" && sha256sum "$(basename "${ZIP}")")"
printf '%d passed, %d failed\n' "${pass}" "${fail}"
[ "${fail}" -eq 0 ]
