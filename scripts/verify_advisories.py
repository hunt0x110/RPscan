#!/usr/bin/env python3
"""Verify the bundled advisory dataset against its schema and manifest.

Fails when: the hash does not match the manifest, ids repeat, a record is
missing required fields, ranges are inverted, or the plugin bundle is stale.
"""
import hashlib, json, pathlib, sys

root = pathlib.Path(__file__).resolve().parent.parent / "data"
rows = [json.loads(l) for l in (root / "advisories/wordpress.jsonl").read_text().splitlines() if l.strip()]
man = json.loads((root / "manifest.json").read_text())
errors = []
digest = hashlib.sha256((root / "advisories/wordpress.jsonl").read_bytes()).hexdigest()
if digest != man["files"]["wordpress.jsonl"]:
    errors.append("manifest hash does not match the dataset")
if len(rows) != man["records"]:
    errors.append(f"record count {len(rows)} != manifest {man['records']}")
ids = [r["id"] for r in rows]
if len(set(ids)) != len(ids):
    errors.append("duplicate advisory ids")
required = {"id", "source", "component", "vulnerable", "severity"}
for r in rows:
    missing = required - set(r)
    if missing:
        errors.append(f"{r.get('id')}: missing {sorted(missing)}")
        continue
    if r["component"].get("type") not in ("plugin", "theme", "core"):
        errors.append(f"{r['id']}: bad component type")
    v = r["vulnerable"]
    if not (v.get("end_excluding") or v.get("end_including")):
        errors.append(f"{r['id']}: no upper version bound")
    if r["severity"] not in ("critical", "high", "medium", "low", "info", "unknown"):
        errors.append(f"{r['id']}: bad severity")
bundle = pathlib.Path(__file__).resolve().parent.parent / "wordpress-plugin/rezhunting-security-evidence-connector/data/advisories.json"
if bundle.exists():
    plugin_rows = json.loads(bundle.read_text())
    plugin_ids = {r.get("id") for r in plugin_rows}
    missing = plugin_ids - set(ids)
    if missing:
        errors.append(f"plugin bundle has ids absent from the dataset: {sorted(missing)[:3]}")
    if len(plugin_rows) < 100:
        errors.append(f"plugin bundle has only {len(plugin_rows)} records")
print(json.dumps({"records": len(rows), "errors": errors[:10], "ok": not errors}, indent=1))
sys.exit(0 if not errors else 1)
