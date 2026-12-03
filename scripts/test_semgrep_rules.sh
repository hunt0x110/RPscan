#!/usr/bin/env bash
# Semgrep 1.184.0 currently crashes when --test receives a directory target
# together with a file config. Running each annotated fixture file exercises the
# same Semgrep test harness without that upstream path bug.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rules="$root/rules/semgrep/rpscan.yml"
fixtures="$root/rules/semgrep/tests"

semgrep --version
for fixture in "$fixtures"/*.php; do
  printf '\n== %s ==\n' "$(basename "$fixture")"
  semgrep --test --config "$rules" "$fixture"
done
