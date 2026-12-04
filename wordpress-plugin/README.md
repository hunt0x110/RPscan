# RPscan Connector (WordPress plugin)

A read-only evidence connector for the RPscan CLI. Version **0.2.1**.

The plugin registers three authenticated `GET` routes under `rpscan/v1`:

| Route | Returns |
|---|---|
| `/wp-json/rpscan/v1/ping` | plugin, WordPress and PHP versions, site URL, `read_only: true` |
| `/wp-json/rpscan/v1/inventory` | installed plugins/themes with version, active state and update availability |
| `/wp-json/rpscan/v1/checks` | WP_DEBUG, DISALLOW_FILE_EDIT, XML-RPC and REST user-enumeration state |

It does **not** read files, query the database, list users, execute code, upload
anything or change settings. Static analysis stays in the local Go scanner.

## Install

```bash
# Build the installable ZIP (no build tooling required)
bash scripts/build_wordpress_plugin.sh
# dist/rpscan-connector-0.2.1.zip
```

Then in WordPress: **Plugins → Add New → Upload Plugin** and activate.

Or copy the directory directly:

```bash
cp -r wordpress-plugin/rpscan-connector /var/www/html/wp-content/plugins/
```

## Pair

```bash
./rpscan connector pair --site https://your-authorized-site.example --label lab
```

The CLI prints a 256-bit token **once** and stores it locally in
`~/.config/rpscan/connectors.json` with `0600` permissions. Paste the token into
**Settings → RPscan Connector** and save. WordPress stores only
`hash_hmac('sha256', token, wp_salt('rpscan_connector'))`, so a database dump
alone cannot be replayed.

```bash
./rpscan connector inventory --site https://your-authorized-site.example
./rpscan connector list
```

## Security properties

| Property | Implementation |
|---|---|
| Authentication | `Authorization: Bearer <token>` compared with `hash_equals` against the stored HMAC |
| Transport | HTTPS required; plain HTTP only for `localhost`/`127.0.0.1`/`::1` with an explicit settings opt-in |
| Authorization | Only the connector routes are registered; admin actions require `manage_options` |
| CSRF | Admin forms use `check_admin_referer` and nonces |
| Rate limiting | 60 requests per 60 seconds per client address |
| Audit | Ring buffer of 200 request outcomes, visible in the settings page |
| Data exposure | No users, options values, file contents or secrets are returned |
| Attack surface | No `eval`, shell, upload, file write, or state-changing REST route |

## Revoke

1. **Settings → RPscan Connector → Revoke pairing** (deletes the stored hash).
2. `./rpscan connector forget --site https://your-authorized-site.example` (deletes the local token).
3. Deactivate/uninstall: `uninstall.php` deletes the pairing hash, the audit rows
   and the transport opt-in.

## Verification status

- Static checks are enforced by Go tests in `internal/connector/plugin_test.go`
  (no dangerous primitives, every route authenticated, GET-only, token never
  persisted raw, admin capability + nonce, metadata versions aligned).
- **Runtime WordPress testing is `NOT_RUN`**: the build environment had no PHP
  runtime and no reachable container registry. This is documented as a
  limitation, not reported as a pass.

## License

MIT, matching the RPscan repository.
