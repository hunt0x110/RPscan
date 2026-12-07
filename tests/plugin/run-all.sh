#!/usr/bin/env bash
# Run the plugin behaviour tests under both supported PHP branches and in both
# install layouts the WordPress.org review asked about.
#
#   tests/plugin/run-all.sh
#
# Requires docker with the php:7.4-cli and php:8.3-cli images. Everything runs in
# a container, so the host PHP version does not matter and no WordPress install is
# needed: tests/plugin/bootstrap.php provides the handful of WordPress functions
# the classes under test actually call.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
PHP74="${PHP74_IMAGE:-docker.arvancloud.ir/library/php:7.4-cli}"
PHP83="${PHP83_IMAGE:-docker.arvancloud.ir/library/php:8.3-cli}"
status=0

run() {
	local label="$1"; shift
	echo "--- ${label} ---"
	if "$@"; then
		echo "RESULT: PASS (${label})"
	else
		echo "RESULT: FAIL (${label})"
		status=1
	fi
}

# Layout A: WordPress not at the document root (the harness directory stands in
# for ABSPATH), which is the shape the old ABSPATH comparison assumed.
for php in "${PHP74}" "${PHP83}"; do
	run "PHP ${php##*:} / layout: install elsewhere" \
		docker run --rm -v "${ROOT}:/w:ro" -w /w "${php}" php tests/plugin/run-tests.php
done

# Layout B: WordPress installed in a subdirectory of the document root.
SUBDIR="$(mktemp -d)"
mkdir -p "${SUBDIR}/docroot/wp"
for php in "${PHP74}" "${PHP83}"; do
	run "PHP ${php##*:} / layout: subdirectory install" \
		docker run --rm -v "${ROOT}:/w:ro" -v "${SUBDIR}:/subdir" -w /w \
			-e RPSCAN_TEST_ABSPATH=/subdir/docroot/wp "${php}" php tests/plugin/run-tests.php
done
rm -rf "${SUBDIR}"

exit "${status}"
