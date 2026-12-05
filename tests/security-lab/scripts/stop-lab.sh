#!/usr/bin/env bash
# Stop the local WordPress lab.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PIDF="${ROOT}/.build/server.pid"
if [ -f "${PIDF}" ]; then
  kill "$(cat "${PIDF}")" 2>/dev/null || true
  rm -f "${PIDF}"
  echo "stopped"
else
  echo "not running"
fi
