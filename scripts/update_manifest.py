#!/usr/bin/env python3
"""Rewrite data/manifest.json and data/checksums/SHA256SUMS from the dataset."""
import datetime, hashlib, json, pathlib, sys

root = pathlib.Path(__file__).resolve().parent.parent / "data"
dataset = root / "advisories" / "wordpress.jsonl"
if not dataset.exists():
    sys.exit("dataset missing: " + str(dataset))
rows = [json.loads(line) for line in dataset.read_text().splitlines() if line.strip()]
digest = hashlib.sha256(dataset.read_bytes()).hexdigest()
man = {
    "schema_version": "1.0.0",
    "dataset": "wordpress",
    "records": len(rows),
    "unique_advisories": len({r["id"] for r in rows}),
    "components": len({r["component"]["slug"] for r in rows}),
    "sources": ["NVD CVE API 2.0"],
    "license": "NVD data is a U.S. Government work in the public domain",
    "generated_at": datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "files": {"wordpress.jsonl": digest},
    "match_semantics": "version ranges use start_including/start_excluding/end_excluding/end_including; a record matches when the installed version falls inside the range",
    "limitations": [
        "NVD enrichment is incomplete for 2025-2026 records; this seed is built from CPE-enriched records and is not a live feed.",
        "Record count is not a claim about how many issues exist on any site.",
        "Affected-version ranges come from NVD CPE configurations; consult the advisory before acting.",
    ],
}
(root / "manifest.json").write_text(json.dumps(man, indent=1) + "\n")
(root / "checksums" / "SHA256SUMS").write_text(f"{digest}  advisories/wordpress.jsonl\n")
print(json.dumps({"records": man["records"], "sha256": digest, "components": man["components"]}))
