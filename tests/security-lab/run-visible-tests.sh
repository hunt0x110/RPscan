#!/usr/bin/env bash
# Visible end-to-end run for RPscan. Intended to be launched inside a graphical
# terminal window so a human can watch each real scan. No --quiet, no --headless.
set -o pipefail

# Set the window title (OSC) so the terminal tab/window is clearly labelled.
printf '\033]0;RPscan — LIVE SECURITY TEST\007'
printf '\033]2;RPscan — LIVE SECURITY TEST\007'

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

# Discover the real binary (no assumptions beyond known build outputs).
R=""
for c in "${RPSCAN:-}" /tmp/rpscan-final /tmp/rpscan "$ROOT/../../dist/rpscan"; do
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
echo "modes  : A remote (no plugin, no AI) | B local static (no AI) | C connector (no AI)"

# Sanity: the lab must answer before we claim a live run.
if ! curl -fsS -o /dev/null --max-time 5 "$SITE/"; then
  echo "ERROR: $SITE is not reachable; is the Docker lab up?"; printf 'Press Enter to close... '; read -r _; exit 1
fi
echo "lab    : HTTP 200 from $SITE"

# A. Remote scan (no connector, no AI)
run "A. REMOTE SCAN (no plugin, no AI)" "$LOGDIR/A-remote-$STAMP.log" \
  "$R" scan --url "$SITE/" --scope scope.lab.yaml \
    --out results/visible-A-remote.json --offline --allow-private-targets --db none

# B. Local static audit (no connector, no AI)
run "B. LOCAL STATIC AUDIT (no plugin, no AI)" "$LOGDIR/B-local-$STAMP.log" \
  "$R" audit-local --path runtime/wordpress \
    --out results/visible-B-local.json --db none

# C. Connector inventory (real plugin, no AI)
run "C. CONNECTOR INVENTORY (plugin, no AI)" "$LOGDIR/C-connector-$STAMP.log" \
  "$R" connector inventory --site "$SITE" --allow-loopback-http \
    --store runtime/connectors.json --out results/visible-C-connector.json

# C2. Connector negative: 32+ char invalid token must be rejected (expect exit 3 / HTTP 401)
BAD="$(printf 'a%.0s' $(seq 1 40))"
printf '{"version":1,"connectors":[{"site":"%s","token":"%s","created_at":"2026-01-01T00:00:00Z","expires_at":"2027-01-01T00:00:00Z"}]}' \
  "$SITE" "$BAD" > /tmp/rpscan-badtoken.json
run "C2. CONNECTOR NEGATIVE (invalid token -> expect 401)" "$LOGDIR/C2-badtoken-$STAMP.log" \
  "$R" connector inventory --site "$SITE" --allow-loopback-http \
    --store /tmp/rpscan-badtoken.json --out /tmp/rpscan-bad.json

banner "SUMMARY"
echo "A report : results/visible-A-remote.json"
echo "B report : results/visible-B-local.json"
echo "C report : results/visible-C-connector.json"
echo "logs     : results/visible/*-$STAMP.log"
echo "AI       : disabled in this run (no key); AI tests are separate."

banner "Window stays open. Press Enter to close."
read -r _ || true
