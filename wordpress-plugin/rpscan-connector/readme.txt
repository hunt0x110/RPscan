=== RPscan Connector ===
Contributors: hunt0x110
Tags: security, read-only, inventory, audit
Requires at least: 5.8
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 0.2.1
License: MIT
License URI: https://opensource.org/licenses/MIT

Read-only evidence connector for the RPscan WordPress security scanner.

== Description ==

RPscan Connector lets the local RPscan CLI (Go) collect inventory and
configuration evidence from a WordPress installation over an authenticated,
read-only REST surface.

It is deliberately small:

* three GET endpoints (`ping`, `inventory`, `checks`)
* token authentication with a keyed hash (the raw token is never stored)
* fixed-window rate limiting and an audit trail of connector requests
* no file editing, no shell, no PHP evaluation, no content or user data

The plugin does not analyse code. Static analysis is performed locally by the
RPscan CLI against a source copy you provide.

== Installation ==

1. Upload `rpscan-connector.zip` through Plugins → Add New → Upload Plugin, or
   copy the `rpscan-connector` directory into `wp-content/plugins/`.
2. Activate the plugin.
3. On the RPscan host run `rpscan connector pair --site https://your-site.example`.
   The CLI prints a token once.
4. Paste the token into Settings → RPscan Connector and save.
5. Run `rpscan connector inventory --site https://your-site.example`.

Remote sites must use HTTPS. Plain HTTP is refused unless the request is to a
loopback host and "Local labs" is enabled on the settings page.

== Frequently Asked Questions ==

= Does this plugin change my site? =

No. It registers read-only routes and stores two options: the token hash and a
bounded audit trail. Nothing else is written.

= Can RPscan read my PHP files through this plugin? =

No. The plugin reports metadata WordPress already knows. To analyse code, point
`rpscan audit-local --path` at a copy of the installation.

= How do I revoke access? =

Settings → RPscan Connector → Revoke pairing. Then remove the local pairing with
`rpscan connector forget --site https://your-site.example`.

== Changelog ==

= 0.2.1 =
* REST user-enumeration check now dispatches in-process instead of calling the site over HTTP.

= 0.2.0 =
* Initial public release: authenticated read-only inventory and checks.
