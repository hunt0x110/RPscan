# RPscan WordPress Connector

The standalone WordPress plugin lives in the `rpscan-connector/` subdirectory.
Current source version: **0.3.2**.

It provides a read-only security, health and performance dashboard in wp-admin
with 105 registered checks, evidence, status, severity, confidence, remediation
and verification steps. Some checks can be `NOT RUN`; that status is not a pass.
The plugin also exposes authenticated REST routes for the RPscan Go CLI.

## Build the WordPress ZIP

Run from the repository root:

```bash
bash scripts/build_wordpress_plugin.sh
```

This packages the current source, including the bundled `screenshot-*.png`
files, into `dist/rpscan-connector-0.3.2.zip` and writes a SHA-256 sidecar.
Rebuild this ZIP after source or screenshot changes; the prebuilt GitHub Release
asset may not include later README/screenshot-only edits.

Before submitting to WordPress.org, install the resulting ZIP in a clean WordPress
test site, run Plugin Check, validate `rpscan-connector/readme.txt`, and inspect
all six screenshots. Never include API keys, pairing tokens, local logs or lab
reports in the submission archive.

## License

The WordPress plugin is **GPL-2.0-or-later**, with its full license in
`rpscan-connector/LICENSE`. The Go CLI at the repository root is licensed under
MIT; the plugin and the CLI have separate license notices.
