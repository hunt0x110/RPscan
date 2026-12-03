# Vendor API schema snapshots

## WPVulnerability OpenAPI 1.13.0

- Source documentation: <https://docs.wpvulnerability.com/>
- Snapshot: `wpvulnerability-openapi-2026-12-01.yaml`
- Retrieved: 2026-12-01 (snapshot date used by the contract documents)
- Schema version: OpenAPI `3.1.0`; API `info.version: 1.13.0`
- SHA-256: `68a64624a3141887d46feaa4d607956f3c027a6584499047f6afd2374f19ccad`
- Usage: RPscan parses the documented envelope (`error`, `message`, `data`, `updated`) and the core/plugin/theme lookup paths. The adapter does not use the bulk `/all/` endpoints.
- Data license/attribution: API data is retrieved at runtime from WPVulnerability and is not redistributed in this repository. Review WPVulnerability's current terms and attribution requirements before redistributing provider data. No vulnerability records are bundled.

The file is a schema/contract snapshot, not a vulnerability feed. If the upstream API changes, fail closed and record the new fetch date, version and hash rather than silently overwriting this provenance note.

## Optional providers

WPScan and Patchstack are not enabled in RPscan 0.1. Their OpenAPI documents should be captured separately only after implementing and reviewing an opt-in adapter with the appropriate license and access plan. Do not hard-code endpoint templates from memory.
