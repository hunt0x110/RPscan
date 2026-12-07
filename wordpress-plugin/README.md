# RezHunting Security Evidence Connector (WordPress plugin)

The standalone WordPress plugin lives in the `rezhunting-security-evidence-connector/` subdirectory.
Current source version: **0.3.5**.

It provides a security, health and performance dashboard inside wp-admin with
105 registered checks, evidence, status, severity, confidence, remediation and
verification steps. Some checks can be `NOT RUN`; that status is not a pass.
The plugin also exposes authenticated REST routes for the RPscan Go CLI.

## Build the WordPress ZIP

Run from the repository root:

```bash
bash scripts/build_wordpress_plugin.sh
```

This packages only `wordpress-plugin/rezhunting-security-evidence-connector/` into
`dist/rezhunting-security-evidence-connector-0.3.5.zip` and writes a SHA-256 sidecar. The existing
GitHub Release asset may predate later documentation-only changes; rebuild and
install the ZIP before using it for WordPress.org submission.

## WordPress.org screenshots

The six screenshots are stored separately in `wordpress-plugin/assets/` and are
intentionally excluded from the installable ZIP. When WordPress.org approves the
plugin and provisions its SVN repository, copy these images into the repository's
top-level `assets/` directory (alongside `trunk/`, **not** `trunk/assets/`). The
filenames match the screenshot captions in `rezhunting-security-evidence-connector/readme.txt`.

Before submission, install the newly built ZIP in a clean WordPress test site,
run Plugin Check, validate `rezhunting-security-evidence-connector/readme.txt`, and review the actual
package contents. Never include API keys, pairing tokens, local logs or lab
reports in the submission archive.

Two scripts make that repeatable:

```bash
./tests/plugin/run-all.sh            # behaviour tests, PHP 7.4 + 8.3, two install layouts
./scripts/verify_plugin_package.sh   # identity, text domain, readme and ZIP contents
```

## License

The WordPress plugin is **GPL-2.0-or-later**, with its full license in
`rezhunting-security-evidence-connector/LICENSE`. The Go CLI at the repository root is licensed under
MIT; the plugin and the CLI have separate license notices.
