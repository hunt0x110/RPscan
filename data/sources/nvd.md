# Source: NVD CVE API 2.0

- Endpoint: `https://services.nvd.nist.gov/rest/json/cves/2.0`
- Query used: `keywordSearch=WordPress plugin`, `resultsPerPage=2000`
- Retrieved: 2026-12-06 (UTC) — record counts and hashes are in `data/manifest.json`
- License: NVD data is a U.S. Government work in the public domain.
- Attribution: National Vulnerability Database, NIST.
- Mapping: CVE description → title/description, CPE configurations → component
  slug and version range, CVSS metric → score/severity, weaknesses → CWE,
  references → references.

## Known limitations

- NVD enrichment is incomplete for recent (2025–2026) records: most of those
  CVEs have no CPE configurations yet, so they cannot carry a version range.
  The bundled seed therefore uses records whose CPE data exists; historical
  records are included and are not presented as current.
- The dataset is a seed for offline matching, not a feed. An advisory match is
  evidence to review, never proof of exploitability.
- No data was scraped from sources whose terms forbid redistribution
  (WPScan, Patchstack, Wordfence). Those sources need an account/API key and
  were not used.
