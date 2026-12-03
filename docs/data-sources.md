# Data Sources & API Integration Notes

Reviewed: 2026-12-02. Full details are in `../MVP-SPEC-FA.md`, `../source-registry.example.yaml`, and `REFERENCES-FA.md`.

## MVP-enabled providers

### WPVulnerability
- Official docs/OpenAPI: https://docs.wpvulnerability.com/
- Production server documented: `https://www.wpvulnerability.net`
- Normal core/plugin/theme lookups are publicly available; `/all/` bulk-update endpoints require an API key according to the current docs.
- Snapshot used by this implementation: `docs/vendor/wpvulnerability-openapi-2026-12-01.yaml`, OpenAPI 3.1 / API version 1.13.0, SHA-256 `68a64624a3141887d46feaa4d607956f3c027a6584499047f6afd2374f19ccad`.
- Do not hard-code endpoint templates from memory. Re-fetch the official schema before changing endpoint mappings. Save new schemas with a dated filename and record retrieval date and SHA-256; never silently overwrite provenance.
- Response envelope fields documented by the API: `error`, `message`, `data`, `updated`. Schema changes must fail closed as provider error.

### WordPress.org Plugin Information API
- API endpoint: `https://api.wordpress.org/plugins/info/1.2/`
- Documentation: https://developer.wordpress.org/reference/functions/plugins_api/
- `plugin_information` and `request[slug]` identify directory metadata for a plugin slug.
- Metadata such as the directory version or last update is not a vulnerability advisory and does not prove which version is installed on a target.

## Optional after MVP

### WPScan
- Official API docs: https://wpscan.com/docs/api/v3/
- Token header: `Authorization: Token token=<API_TOKEN>`.
- Current docs enumerate core, plugin, theme and status paths; plan entitlement may restrict some endpoints. Never assume paid/Enterprise routes are available.

### Patchstack
- Overview: https://docs.patchstack.com/api-solutions/threat-intelligence-api/overview/
- Current extended OpenAPI: https://docs.patchstack.com/schemas/threat-intel-extended.yaml
- Authentication header: `PSKey`; API access is described as requiring activation/custom pricing. Derive host and paths from the OpenAPI currently published by Patchstack.

## Data hygiene

- Never log tokens or Authorization headers.
- Provider cache TTL: 24 hours; stale-if-error up to 7 days, clearly marked stale.
- Persist normalized records, provenance and hashes; full raw response storage is off by default.
- Do not use any third-party advisory source to make an absolute claim unless component identity/version confidence is sufficient.
