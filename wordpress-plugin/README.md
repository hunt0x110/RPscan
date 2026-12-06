# RPscan WordPress Connector

The standalone WordPress plugin lives in the `rpscan-connector/` subdirectory.
Current source version: **0.3.2**.

It provides a security, health and performance dashboard inside wp-admin with
105 registered checks, evidence, status, severity, confidence, remediation and
verification steps. Some checks can be `NOT RUN`; that status is not a pass.
The plugin also exposes authenticated REST routes for the RPscan Go CLI.

## Build the WordPress ZIP

Run from the repository root:

```bash
bash scripts/build_wordpress_plugin.sh
```

This packages only `wordpress-plugin/rpscan-connector/` into
`dist/rpscan-connector-0.3.2.zip` and writes a SHA-256 sidecar. The existing
GitHub Release asset may predate later documentation-only changes; rebuild and
install the ZIP before using it for WordPress.org submission.

## WordPress.org screenshots

The six screenshots are stored separately in `wordpress-plugin/assets/` and are
intentionally excluded from the installable ZIP. When WordPress.org approves the
plugin and provisions its SVN repository, copy these images into the repository's
top-level `assets/` directory (alongside `trunk/`, **not** `trunk/assets/`). The
filenames match the screenshot captions in `rpscan-connector/readme.txt`.

Before submission, install the newly built ZIP in a clean WordPress test site,
run Plugin Check, validate `rpscan-connector/readme.txt`, and review the actual
package contents. Never include API keys, pairing tokens, local logs or lab
reports in the submission archive.

## License

The WordPress plugin is **GPL-2.0-or-later**, with its full license in
`rpscan-connector/LICENSE`. The Go CLI at the repository root is licensed under
MIT; the plugin and the CLI have separate license notices.
