#!/usr/bin/env bash
# Visible end-to-end run for RPscan. Intended to be launched inside a graphical
# terminal window so a human can watch each real scan. No --quiet, no --headless.
#
# Stages:
#   A  remote scan          (no plugin, no AI)
#   B  local static audit   (no plugin, no AI)
#   C  connector inventory  (real plugin, pairing token, no AI)
#   C2 connector negative   (invalid token must be rejected)
#   C3 connector scan       (fetch the dashboard report the admin saw)
#   D  AI assistance        (only when a 0600 key file is configured locally)
set -o pipefail

# Set the window title (OSC) so the terminal tab/window is clearly labelled.
printf '\033]0;RPscan — LIVE SECURITY TEST\007'
printf '\033]2;RPscan — LIVE SECURITY TEST\007'

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# Discover the real binary (no assumptions beyond known build outputs).
R=""
for c in "${RPSCAN:-}" /tmp/rpscan-final /tmp/rpscan "$ROOT/../../dist/rpscan" "$ROOT/../../.build-rpscan"; do
  if [ -n "$c" ] && [ -x "$c" ]; then R="$c"; break; fi
done
if [ -z "$R" ]; then
  echo "No binary found; building ./cmd/rpscan ..."
  ( cd "$ROOT/../.." && go build -trimpath -o /tmp/rpscan-final ./cmd/rpscan ) || {
    echo "build failed"; printf 'Press Enter to close... '; read -r _; exit 1; }
  R=/tmp/rpscan-final
fi

SITE="${SITE:-http://127.0.0.1:18090}"
LOGDIR="$ROOT/results/visible"
mkdir -p "$LOGDIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
STORE="${STORE:-runtime/connectors-v3.json}"

banner() { printf '\n\033[1;36m%s\033[0m\n' "$*"; }

run() {
  local name="$1" log="$2"; shift 2
  banner "### $name"
  printf '$ %s\n\n' "$*"
  "$@" 2>&1 | tee "$log"
  local rc=${PIPESTATUS[0]}
  printf '\n[%s] exit=%d   log=%s\n' "$name" "$rc" "$log"
  return 0
}

banner "RPscan — LIVE SECURITY TEST"
echo "binary : $R"
"$R" --version | sed 's/^/         /'
echo "target : $SITE"
echo "time   : $STAMP (UTC)"
echo "modes  : A remote | B local static | C connector | C2/C3 negative + dashboard report | D AI (optional)"

# Sanity: the lab must answer before we claim a live run.
if ! curl -fsS -o /dev/null --max-time 5 "$SITE/"; then
  echo "ERROR: $SITE is not reachable; is the Docker lab up?"; printf 'Press Enter to close... '; read -r _; exit 1
fi
echo "lab    : HTTP 200 from $SITE"

banner "PHASE 1 — scope validation (what the scanner is allowed to touch)"
run "SCOPE" "$LOGDIR/scope-$STAMP.log" \
  "$R" scope validate --scope scope.lab.yaml

banner "PHASE 2 — A: remote scan, no plugin, no AI"
echo "Watch: scope -> WordPress detection -> endpoint probes -> engines ->"
echo "       response review -> dedup -> evidence -> report."
run "A. REMOTE SCAN" "$LOGDIR/A-remote-$STAMP.log" \
  "$R" scan --url "$SITE/" --scope scope.lab.yaml \
    --out results/visible-A-remote.json --offline --allow-private-targets --db none

banner "PHASE 3 — B: local static audit, no plugin, no AI"
echo "Watch: file discovery -> taint analysis -> rule hits -> evidence with file:line."
run "B. LOCAL STATIC AUDIT" "$LOGDIR/B-local-$STAMP.log" \
  "$R" audit-local --path runtime/wordpress \
    --out results/visible-B-local.json --db none

banner "PHASE 4 — C: connector inventory (real plugin + pairing token)"
run "C. CONNECTOR INVENTORY" "$LOGDIR/C-connector-$STAMP.log" \
  "$R" connector inventory --site "$SITE" --allow-loopback-http \
    --store "$STORE" --out results/visible-C-connector.json

banner "PHASE 5 — C2: invalid token must be rejected (expect HTTP 401 / exit 3)"
BAD="$(printf 'a%.0s' $(seq 1 40))"
printf '{"version":1,"connectors":[{"site":"%s","token":"%s","created_at":"2026-01-01T00:00:00Z","expires_at":"2027-01-01T00:00:00Z"}]}' \
  "$SITE" "$BAD" > /tmp/rpscan-badtoken.json
run "C2. CONNECTOR NEGATIVE (invalid token)" "$LOGDIR/C2-badtoken-$STAMP.log" \
  "$R" connector inventory --site "$SITE" --allow-loopback-http \
    --store /tmp/rpscan-badtoken.json --out /tmp/rpscan-bad.json

banner "PHASE 6 — C3: fetch the dashboard scan the WordPress admin sees"
run "C3. CONNECTOR SCAN REPORT" "$LOGDIR/C3-scan-$STAMP.log" \
  "$R" connector scan --site "$SITE" --allow-loopback-http \
    --store "$STORE" --out results/visible-C3-scan.json

banner "PHASE 7 — D: AI assistance (optional, only with a local 0600 key)"
KEY="${RPSCAN_AI_KEY_FILE:-$HOME/.config/rpscan/deepseek.key}"
if [ -s "$KEY" ] && [ "$(stat -c '%a' "$KEY" 2>/dev/null)" = "600" ]; then
  echo "key file present (0600, value never printed)"
  run "D1. AI STATUS" "$LOGDIR/D1-ai-status-$STAMP.log" \
    "$R" ai status --check
  run "D2. AI TRIAGE (additive annotations on the real B report)" "$LOGDIR/D2-ai-triage-$STAMP.log" \
    "$R" ai triage --input results/visible-B-local.json --out results/visible-B-local-ai.json
else
  echo "AI: NOT RUN — no 0600 key file at $KEY (scanner results are unaffected)"
fi

banner "SUMMARY"
echo "A report : results/visible-A-remote.json"
echo "B report : results/visible-B-local.json"
echo "C report : results/visible-C-connector.json"
echo "C3 report: results/visible-C3-scan.json"
echo "AI report: results/visible-B-local-ai.json (when stage D ran)"
echo "logs     : results/visible/*-$STAMP.log"

banner "Window stays open. Press Enter to close."
read -r _ || true
