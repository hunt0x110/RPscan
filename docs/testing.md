# Testing and verification

**Current public release:** RPscan 0.3.2  
**Last release verification recorded:** 6 December 2026

This page summarizes reproducible checks and the limits of the recorded lab run. Detailed per-session logs, generated JSON reports and agent progress files are not committed. The lab scripts generate local output when run.

## Connector scan recorded for 0.3.2

The recorded full scan registered **105 checks** and completed with **0 execution errors**.

| Status | Count |
|---|---:|
| PASS | 58 |
| WARN | 30 |
| FAIL | 0 |
| NOT RUN | 15 |
| N/A | 2 |
| **Total** | **105** |

These counts describe one isolated lab run, not a guarantee of security. `WARN` items require review; `NOT RUN` items are coverage gaps and must not be interpreted as passing checks.

## Other recorded checks

- Go formatting, `go vet`, `go test ./...` and the race-enabled Go test suite completed successfully for the release source.
- Semgrep fixture tests: **7/7 passed**.
- WordPress connector self-test: **166/166 assertions** in the recorded 0.3.2 release gate. The available MariaDB 11.8.6 / Multisite evidence belongs to the earlier 0.3.0 connector engine; re-run that matrix on the current ZIP before claiming current-version MariaDB compatibility.
- The advisory data includes a bundled seed of 100 NVD records. The repository's advisory dataset records 694 unique CVEs and includes a manifest and checksum verification tooling.
- Release assets were downloaded from the public GitHub release and checked against `SHA256SUMS`.

These are the recorded results for the tagged release. Re-run the commands below after changing source code; do not assume past results cover later edits.

## Reproduce the local checks

Run from the repository root with the documented tool versions installed:

```bash
gofmt -l .
go vet ./...
go test -count=1 ./...
go test -count=1 -race ./...
go build -trimpath -o rpscan ./cmd/rpscan
bash scripts/test_semgrep_rules.sh
bash scripts/build_wordpress_plugin.sh
python3 scripts/verify_advisories.py
```

For the WordPress connector self-test, see `tests/security-lab/README.md` and use an isolated WordPress instance. The intentionally vulnerable fixture plugins in `tests/security-lab/plugins/` are for a lab only; never install them on a production site.

## Limitations

- HTTPS/TLS, WAF/CDN behavior and resilience under external-edge load have not been verified against a real production edge. Do not interpret the connector's rate limit as proof of DDoS resistance.
- The plugin uses its bundled advisory seed; it does not query a live vulnerability feed from inside wp-admin.
- Amazon Bedrock does not have an adapter in this release. A provider should be treated as supported only after its real Test Connection succeeds.
- Persian and Russian translations cover the main UI, but some longer help text remains English.
- Fifteen checks were `NOT RUN` in the recorded full scan. Review their reasons in the scan output before making a site-specific security decision.
- No GitHub Actions workflow is currently published in this repository; the checks above need to be run locally.
