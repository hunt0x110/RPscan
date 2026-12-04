#!/usr/bin/env python3
"""Summarise RPscan security-lab results and audit static-analysis accuracy.

Usage: python3 summarize.py [results-dir]

Reads the JSON produced by run-lab.sh (direct scan, local audit, connector
inventory) and prints the comparison numbers used in the final report. Exits
non-zero when the deliberately safe plugin produced any finding, so a
false-positive regression fails the run.
"""

from __future__ import annotations

import collections
import json
import pathlib
import sys

RULES = pathlib.Path(__file__).resolve().parents[2] / "rules" / "semgrep" / "rpscan.yml"


def load(path: pathlib.Path) -> dict:
    return json.loads(path.read_text())


def main() -> int:
    results = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else pathlib.Path(__file__).parent / "results"
    audit_path = results / "local-audit.json"
    direct_path = results / "direct-scan.json"
    inventory_path = results / "connector-inventory.json"

    if direct_path.exists():
        direct = load(direct_path)
        print("== direct scan ==")
        print(f"requests={direct['summary']['requests_to_target']} components={len(direct['components'])} findings={len(direct['findings'])}")
        for comp in direct["components"]:
            print(f"  component {comp['type']:<16} version={comp.get('version') or '-':<10} confidence={comp['version_confidence']}")
        for finding in direct["findings"]:
            print(f"  finding   {finding['rule_id']} ({finding['severity']}/{finding['confidence']})")

    if inventory_path.exists():
        inventory = load(inventory_path)
        print("\n== connector inventory ==")
        print(f"plugin={inventory['plugin']['plugin_version']} wordpress={inventory['plugin']['wordpress_version']} php={inventory['plugin']['php_version']}")
        print(f"plugins={len(inventory['inventory']['plugins'])} themes={len(inventory['inventory']['themes'])}")
        for check in inventory.get("checks", {}).get("checks", []):
            print(f"  check {check['id']:<32} {check['status']}")

    if not audit_path.exists():
        print("\n(no local-audit.json yet)")
        return 0

    audit = load(audit_path)
    evidence = {item["id"]: item for item in audit["evidence"]}
    by_rule = collections.Counter(f["rule_id"] for f in audit["findings"])
    lab, safe = [], []
    for finding in audit["findings"]:
        source = evidence[finding["evidence_ids"][0]]["source"]
        if "rpscan-lab-vuln" in source:
            lab.append((finding["rule_id"], source))
        elif "rpscan-lab-safe" in source:
            safe.append((finding["rule_id"], source))

    print("\n== static analysis ==")
    print(f"findings total={len(audit['findings'])}")
    for rule, count in sorted(by_rule.items()):
        print(f"  {rule:<40} {count}")
    print(f"vulnerable fixture findings={len(lab)} safe fixture findings={len(safe)}")
    for rule, source in lab:
        print(f"  vuln {rule:<40} {source.split('/')[-2]}")
    for rule, source in safe:
        print(f"  FALSE POSITIVE {rule:<30} {source.split('/')[-2]}")
    if safe:
        print("\nFAIL: the safe fixture must not produce findings")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
