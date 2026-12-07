# Security policy

## Supported versions

Security fixes are provided for the current stable RPscan CLI release line, `0.3.x`.
Older release lines may not receive security fixes unless an advisory explicitly says
otherwise. The WordPress connector has its own version in the plugin header and
`readme.txt`; its version number is independent of the Go CLI release tag.

## Reporting a vulnerability in RPscan

Please report suspected vulnerabilities privately through **GitHub Security Advisories** for `hunt0x110/RPscan`:

<https://github.com/hunt0x110/RPscan/security/advisories/new>

Do not open a public issue containing exploit details, credentials, target data, or private reports. If GitHub private reporting is unavailable, contact the maintainer through the GitHub profile without including secrets.

Include:

- RPscan version and commit
- Go version and OS
- A minimal reproduction using a local fixture or lab target
- Impact and preconditions
- Relevant logs with secrets removed
- Whether the issue affects the report, scope guard, provider handling, local audit, persistence, or CLI

## Scope of security review

RPscan is a passive scanner for authorized work. Reports are especially welcome for:

- Scope or SSRF bypasses
- Redirect or DNS-rebinding mistakes
- GET/HEAD-only policy bypasses
- Secret leakage in reports, logs, evidence, metadata, or screenshots
- Path traversal or symlink escape in local audit/checksum code
- Provider schema confusion that upgrades a weak signal into a confirmed finding
- Command construction issues in the Semgrep adapter
- SQLite migration, transaction, or evidence-integrity issues
- False `complete` status when an optional engine failed

## Safe research rules

- Test only against systems you own or are explicitly authorized to test.
- Use local fixtures and controlled lab targets.
- Do not run destructive payloads, brute force, denial of service, or credential attacks.
- Do not access, modify, or exfiltrate third-party data.
- Redact API keys, cookies, nonces, personal data, and real customer targets from reports.

## Secret handling

Production credentials should be supplied through environment variables or a secret manager. Never commit `.env`, database history, generated scan reports, API tokens, authorization headers, cookies, or private scope details. RPscan stores provider credentials only in user-managed environment variables; it does not write them into reports or config.
