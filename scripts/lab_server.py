#!/usr/bin/env python3
"""Local documentation/test lab for RPscan.

Serves a WordPress-like fixture, WordPress.org metadata, and WPVulnerability
fixture advisories on loopback only. It never contacts the internet.
"""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


HOME = """<!doctype html>
<html><head>
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/themes/demo-theme/style.css?ver=1.6.0">
<script src="/wp-content/plugins/demo-plugin/app.js?ver=1.1.0"></script>
</head><body><h1>RPscan fixture lab</h1></body></html>"""

CORE_ADVISORY = {
    "error": 0,
    "message": None,
    "updated": 1700000000,
    "data": {
        "core": "6.4.2",
        "vulnerability": [
            {
                "uuid": "22222222-2222-2222-2222-222222222222",
                "name": "Core fixture vulnerability",
                "description": "Fixture-only advisory used to demonstrate version matching.",
                "source": [
                    {
                        "id": "CVE-2026-0002",
                        "link": "https://example.test/core-advisory",
                        "date": "2026-01-01",
                    }
                ],
                "impact": [],
            }
        ],
    },
}

PLUGIN_ADVISORY = {
    "error": 0,
    "message": None,
    "updated": 1700000000,
    "data": {
        "plugin": "demo-plugin",
        "name": "Demo Plugin",
        "vulnerability": [
            {
                "uuid": "33333333-3333-3333-3333-333333333333",
                "name": "Plugin fixture vulnerability",
                "description": "Fixture-only range affecting observed demo-plugin versions.",
                "operator": {
                    "min_version": "1.0.0",
                    "min_operator": "ge",
                    "max_version": "1.2.0",
                    "max_operator": "lt",
                    "unfixed": "0",
                    "closed": "0",
                },
                "source": [
                    {
                        "id": "CVE-2026-0003",
                        "link": "https://example.test/plugin-advisory",
                        "date": "2026-01-02",
                    }
                ],
                "impact": {"cvss3": {"version": "3.1", "score": "8.8", "severity": "high"}},
            }
        ],
    },
}


def envelope(identity: str, value: str) -> dict:
    return {
        "error": 0,
        "message": None,
        "updated": 1700000000,
        "data": {identity: value, "vulnerability": None},
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "RPscanFixture/1.0"

    def log_message(self, *_args) -> None:
        return

    def _send(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, payload: dict) -> None:
        self._send(200, "application/json", json.dumps(payload).encode())

    def do_GET(self) -> None:  # noqa: N802
        if self.path.startswith("/?action=plugin_information"):
            self._json(
                {
                    "name": "Demo Plugin",
                    "version": "9.9.9",
                    "last_updated": "2026-01-01",
                    "active_installs": 10,
                }
            )
            return
        if self.path == "/":
            self._send(200, "text/html; charset=utf-8", HOME.encode())
            return
        if self.path == "/wp-json/":
            self._json({"name": "RPscan fixture", "namespaces": ["wp/v2"]})
            return
        if self.path.startswith("/core/"):
            self._json(CORE_ADVISORY)
            return
        if self.path.startswith("/plugin/demo-plugin/"):
            self._json(PLUGIN_ADVISORY)
            return
        if self.path.startswith("/plugin/"):
            slug = self.path.removeprefix("/plugin/").strip("/")
            self._json(envelope("plugin", slug))
            return
        if self.path.startswith("/theme/"):
            slug = self.path.removeprefix("/theme/").strip("/")
            self._json(envelope("theme", slug))
            return
        self._send(404, "text/plain", b"not found")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18080)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"RPscan fixture lab listening on http://127.0.0.1:{args.port}/", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
