# Changelog

All notable changes to RPscan are documented here. The format follows Keep a Changelog and the project uses semantic versioning for released versions.

## [0.1.0] - 2026-12-02

### Added

- Passive WordPress remote scanning with strict scope, redirect, DNS/IP, byte, request, timeout and concurrency controls.
- WordPress fingerprinting and observed plugin/theme inventory with confidence and evidence.
- WPVulnerability OpenAPI 1.13.0 adapter with version-range evaluation, provenance, fresh/stale cache and fail-closed error handling.
- WordPress.org Plugin Information API support for directory metadata only.
- Local WordPress audit for core, plugin and theme metadata; optional Semgrep analysis for XSS, SQLi, command injection and unsafe deserialization candidates.
- Optional core checksum comparison with symlink/path-escape protection.
- Versioned JSON report schema and report validation.
- Atomic SQLite persistence, history reload and provider cache.
- Interactive menu in English, Persian and Russian.
- English, Persian and Russian documentation and localized terminal-output images.
- Security regression tests for scope, redirects, private targets, response caps, TLS, cancellation, redaction, secret leakage and persistence.

### Security

- Target requests are `GET`/`HEAD` only.
- Redirects are re-authorized and counted against the request budget.
- TLS verification stays enabled; no insecure CLI flag is provided.
- Private targets require lab mode, scope policy and CLI opt-in.
- Rule bundles are materialized in a private per-user cache with restrictive permissions.
- Reports are written atomically with mode `0600`.

### Known limitations

- No exploitation, safe-active checks, authenticated scanning, HTML/SARIF reports or paid provider integrations in this release.
- A version match is exposure evidence, not proof of exploitability.
- Semgrep coverage is limited to the four bundled candidate rules.
- Checksum mismatch is not malware proof.
