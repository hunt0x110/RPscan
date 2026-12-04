#!/usr/bin/env python3
"""Render real security-lab terminal output into PNG evidence images.

Every image is produced from a command executed here, under a pseudo-TTY, and
converted with the same HTML/SGR renderer used for the documentation images.
No text is drawn by hand.
"""

from __future__ import annotations

import importlib.util
import os
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
LAB = ROOT / "tests" / "security-lab"
RUNTIME = LAB / "runtime"
PHP = "/tmp/php-root/usr/bin/php8.5"
OUT = ROOT / "artifacts" / "security-lab" / "images"
BUILD = ROOT / "artifacts" / "security-lab" / ".build"

spec = importlib.util.spec_from_file_location("gdi", ROOT / "scripts" / "generate_docs_images.py")
gdi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gdi)

gdi.IMAGES = OUT
gdi.BUILD = BUILD
BUILD.mkdir(parents=True, exist_ok=True)
OUT.mkdir(parents=True, exist_ok=True)

BIN = sys.argv[1] if len(sys.argv) > 1 else "/tmp/rpscan-lab"
os.environ.setdefault("LD_LIBRARY_PATH", "/tmp/php-root/usr/lib/x86_64-linux-gnu")
STORE = RUNTIME / "connectors.json"
WPCLI = [PHP, "-c", str(RUNTIME / "php.ini"), str(RUNTIME / "wp-cli.phar")]
ENV_NOTE = "local loopback only"


def wp(*args: str) -> str:
    """Run WP-CLI against the lab."""
    cmd = " ".join([str(part) for part in (*WPCLI, *args, "--path=wordpress")])
    return gdi.run_tty(["/bin/sh", "-c", f"cd {RUNTIME} && {cmd}"])


def render(name: str, title: str, subtitle: str, output: str) -> None:
    gdi.render(title, subtitle, output, "en", name)
    print(f"rendered {name}")


def main() -> int:
    if not RUNTIME.exists():
        print("lab runtime is missing; see tests/security-lab/README.md", file=sys.stderr)
        return 2

    setup = "\n".join([
        "WordPress version: " + wp("core", "version").strip(),
        "",
        "Installed plugins:",
        wp("plugin", "list", "--fields=name,status,version"),
        "",
        "Themes:",
        wp("theme", "list", "--fields=name,status,version"),
    ])
    render("01-lab-setup", "WordPress lab is running", f"Real WordPress 7.1.5 on PHP 8.5 with the SQLite drop-in · {ENV_NOTE}", setup)

    render("02-help-version", "Build identity", "Released RPscan binary used for every measurement below", gdi.run_tty([BIN, "--version"], cwd=ROOT))

    direct = gdi.run_tty([
        BIN, "scan", "--url", "http://127.0.0.1:18090/", "--scope", "scope.lab.yaml",
        "--out", "results/shot-direct.json", "--offline", "--allow-private-targets", "--db", "none",
    ], cwd=LAB, columns=118)
    render("03-direct-scan", "Direct scan without the connector", "Passive GET/HEAD against the loopback lab: fingerprint, inventory, headers, REST exposure", direct)

    audit = gdi.run_tty([BIN, "audit-local", "--path", "runtime/wordpress", "--out", "results/shot-audit.json", "--db", "none"], cwd=LAB, columns=118)
    render("04-local-audit", "Local audit with Semgrep", "Static candidates on the WordPress tree, including both lab plugin fixtures", audit)

    inventory = gdi.run_tty([
        BIN, "connector", "inventory", "--site", "http://127.0.0.1:18090",
        "--allow-loopback-http", "--store", str(STORE), "--out", "results/shot-inventory.json",
    ], cwd=LAB, columns=110)
    render("05-connector-inventory", "Connector inventory through the plugin", "Authenticated read-only REST round trip: ping, inventory and configuration checks", inventory)

    checks = gdi.run_tty(["/bin/sh", "-c",
        f"cd {LAB} && python3 -m json.tool results/connector-inventory-0.2.1.json | sed -n '/\"checks\"/,/^    }}/p' | head -60"])
    render("06-connector-checks", "Configuration checks returned by the plugin", "WP_DEBUG, file editor, XML-RPC and REST user enumeration, each with evidence", checks)

    auth = gdi.run_tty(["/bin/sh", "-c", " && ".join([
        "cd " + str(LAB),
        "echo '--- no token ---'",
        "curl -sS -o - -w '\\nHTTP %{http_code}\\n' http://127.0.0.1:18090/wp-json/rpscan/v1/ping",
        "echo '--- wrong token ---'",
        "curl -sS -o - -w '\\nHTTP %{http_code}\\n' -H 'Authorization: Bearer wrong-token-000000000000000000000000000000' http://127.0.0.1:18090/wp-json/rpscan/v1/ping",
        "echo '--- POST to a GET-only route ---'",
        "curl -sS -o - -w '\\nHTTP %{http_code}\\n' -X POST http://127.0.0.1:18090/wp-json/rpscan/v1/inventory",
    ])])
    render("07-auth-negatives", "Authentication and method negatives", "Real HTTP status codes from the running plugin", auth)

    render("08-tests", "Regression suite after the fixes", "go test output on the changed packages (real run, not recorded earlier)", gdi.run_tty(["/bin/sh", "-c",
        "cd " + str(ROOT) + " && go test -count=1 ./internal/analysis/semgrep/ ./internal/connector/ ./internal/cli/"], columns=110))

    render("09-summary", "Measured comparison", "Direct scan, connector inventory and static-analysis accuracy from the JSON results", gdi.run_tty(["/bin/sh", "-c",
        f"cd {LAB} && python3 summarize.py"], columns=110))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
