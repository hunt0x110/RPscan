#!/usr/bin/env bash
# Measure RPscan against the local WordPress security lab.
#
# Requires a running lab on http://127.0.0.1:18090 (see README.md) and an
# RPscan binary. Nothing here talks to a remote host: the scope file only
# allows 127.0.0.1.
#
# Usage: RPSCAN=/path/to/rpscan bash run-lab.sh
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RPSCAN="${RPSCAN:-rpscan}"
SITE="${SITE:-http://127.0.0.1:18090}"
STORE="${STORE:-${ROOT}/runtime/connectors.json}"
RESULTS="${ROOT}/results"

cd "${ROOT}"
mkdir -p "${RESULTS}"

if ! curl -sS -o /dev/null --max-time 3 "${SITE}/"; then
  echo "lab is not running at ${SITE}; see tests/security-lab/README.md" >&2
  exit 1
fi

echo "== version =="
"${RPSCAN}" --version

echo
echo "== direct passive scan (no connector plugin needed) =="
"${RPSCAN}" scan --url "${SITE}/" --scope scope.lab.yaml \
  --out "${RESULTS}/direct-scan.json" --offline --allow-private-targets --db none

echo
echo "== local audit with Semgrep =="
"${RPSCAN}" audit-local --path runtime/wordpress --out "${RESULTS}/local-audit.json" --db none

echo
echo "== connector inventory (read-only) =="
if [ ! -f "${STORE}" ]; then
  echo "no pairing in ${STORE}; run: ${RPSCAN} connector pair --site ${SITE} --store ${STORE}" >&2
  echo "then store the same token in WordPress with RPscan_Auth::store_token()." >&2
  exit 2
fi
"${RPSCAN}" connector inventory --site "${SITE}" --allow-loopback-http \
  --store "${STORE}" --out "${RESULTS}/connector-inventory.json"

echo
echo "Artifacts written to ${RESULTS}"
echo "Summarise with: python3 summarize.py ${RESULTS}"
