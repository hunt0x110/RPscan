#!/usr/bin/env python3
"""Build the bundled WordPress advisory dataset from the NVD 2.0 API.

Real data only: every record is a CVE from NVD with its CPE version range,
CVSS score, CWE and references. NVD data is public domain (U.S. Government
work); see data/sources/nvd.md for attribution.

Usage: python3 scripts/build_advisories.py --input nvd-page.json --out data/advisories/wordpress.jsonl --limit 100
"""
import argparse, json, hashlib, datetime, re, sys

def severity_from_score(score):
    if score is None: return None
    if score >= 9.0: return "critical"
    if score >= 7.0: return "high"
    if score >= 4.0: return "medium"
    if score > 0: return "low"
    return "info"

def cvss(cve):
    m = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in m.get(key, []):
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            if score is not None:
                raw = (entry.get("baseSeverity") or severity_from_score(float(score)) or "unknown")
                return float(score), str(raw).lower(), key
    return None, None, None

def cwes(cve):
    out = []
    for w in cve.get("weaknesses", []):
        for d in w.get("description", []):
            if d.get("value", "").startswith("CWE-"):
                out.append(d["value"])
    return sorted(set(out))[:3]

def pick_component(cve):
    best = None
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"): continue
                crit = m.get("criteria", "")
                parts = crit.split(":")
                if len(parts) < 6: continue
                vendor, product = parts[3], parts[4]
                if product in ("wordpress", "wordpress_core"): continue
                lo = m.get("versionStartIncluding") or m.get("versionStartExcluding")
                hi = m.get("versionEndExcluding") or m.get("versionEndIncluding")
                if not hi: continue
                score = 2 if (m.get("versionEndExcluding") or m.get("versionEndIncluding")) else 1
                cand = (score, vendor, product, lo, hi,
                        m.get("versionStartExcluding") is not None,
                        m.get("versionEndExcluding") is not None)
                if best is None or cand[0] > best[0]:
                    best = cand
    return best

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=100)
    args = ap.parse_args()
    data = json.load(open(args.input))
    seen_adv, seen_comp, rows = set(), set(), []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve", {})
        cid = cve.get("id")
        if not cid or cid in seen_adv: continue
        comp = pick_component(cve)
        if not comp: continue
        score, sev, metric = cvss(cve)
        if score is None: continue
        _, vendor, product, lo, hi, lo_excl, hi_excl = comp
        slug = product.replace("_", "-").lower()
        if slug in ("wordpress",): continue
        # diversity: one record per component+range family
        key = (slug, lo, hi)
        if key in seen_comp: continue
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        refs = [r.get("url") for r in cve.get("references", []) if r.get("url")][:3]
        rows.append({
            "id": cid,
            "source": "NVD",
            "source_url": f"https://nvd.nist.gov/vuln/detail/{cid}",
            "component": {"type": "plugin", "vendor": vendor, "slug": slug},
            "vulnerable": {"start_including": lo, "start_excluding": "0" if lo_excl else None,
                            "end_excluding": hi if hi_excl else None,
                            "end_including": None if hi_excl else hi},
            "cvss": score, "severity": sev, "cvss_metric": metric,
            "cwe": cwes(cve),
            "title": desc[:180],
            "description": desc[:1500],
            "references": refs,
            "published": cve.get("published"), "modified": cve.get("lastModified"),
            "license": "public-domain (NVD)",
            "provenance": "nvd-api-2.0",
        })
        seen_adv.add(cid); seen_comp.add(key)
        if len(rows) >= args.limit: break
    rows.sort(key=lambda r: (r["severity"] != "critical", r["severity"] != "high", r["published"]), reverse=False)
    out = "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in rows) + "\n"
    open(args.out, "w").write(out)
    print(json.dumps({"records": len(rows), "unique_cve": len(seen_adv),
                      "sha256": hashlib.sha256(out.encode()).hexdigest(),
                      "generated_at": datetime.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"}, indent=1))

if __name__ == "__main__":
    sys.exit(main())
