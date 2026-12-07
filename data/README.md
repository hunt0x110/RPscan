# RPscan advisory data

| File | Purpose |
|---|---|
| `advisories/wordpress.jsonl` | bundled seed dataset (one JSON record per line) |
| `schema/advisory.schema.json` | record schema shared by every source |
| `manifest.json` | record count, hashes, sources, license, limitations |
| `checksums/SHA256SUMS` | integrity check for the dataset file |
| `sources/nvd.md` | provenance and attribution for the bundled source |

## Verify

```bash
cd data && sha256sum -c checksums/SHA256SUMS
python3 ../scripts/verify_advisories.py
```

## Update

```bash
curl -s "https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=WordPress%20plugin&resultsPerPage=2000" -o /tmp/nvd.json
python3 scripts/build_advisories.py --input /tmp/nvd.json --out data/advisories/wordpress.jsonl --limit 100
python3 scripts/update_manifest.py        # rewrites manifest + checksums
```

The connector never downloads this file at runtime. It ships a copy under
`wordpress-plugin/rezhunting-security-evidence-connector/data/advisories.json` for offline matching.
