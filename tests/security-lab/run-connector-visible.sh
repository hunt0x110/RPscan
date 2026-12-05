#!/usr/bin/env bash
set -o pipefail
printf '\033]0;RPscan — CONNECTOR TEST\007'; printf '\033]2;RPscan — CONNECTOR TEST\007'
cd "$(dirname "${BASH_SOURCE[0]}")"
R=/tmp/rpscan-final; [ -x "$R" ] || R=/tmp/rpscan
echo "RPscan Connector — TEST CONNECTION (UI-paired token)"
echo "target: http://127.0.0.1:18090"
echo
"$R" connector inventory --site http://127.0.0.1:18090 --allow-loopback-http \
  --store runtime/store-visible.json --out results/visible-C-ui-connector.json
rc=$?
echo
echo "[exit=$rc]"
printf 'Window stays open. Press Enter to close... '; read -r _ || true
