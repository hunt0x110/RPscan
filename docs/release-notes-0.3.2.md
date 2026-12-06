# RPscan 0.3.2 — release notes

RPscan is a passive WordPress security scanner (Go CLI) plus an optional
WordPress connector plugin ("RPscan") that runs the same read-only evidence
inside wp-admin. Detection works without any AI provider.

## Highlights

- **105 connector checks** (was 92) across core/version, configuration, access
  control, supply chain, files/uploads, HTTP, database and performance, each with
  a stable ID, status, severity, confidence, evidence, remediation and a
  verification step. A check that did not run is `NOT RUN`, never `PASS`.
- **Bundled advisory dataset**: 100 real NVD records ship for offline matching;
  the repository holds 694 unique CVEs (565 components) with a manifest,
  SHA-256 checksums and build/verify scripts.
- **Optional AI triage inside the plugin**: real findings and evidence only, in
  small batches, JSON-validated; invented IDs are dropped and scanner-owned
  fields never change. Provider manager supports OpenAI, Anthropic, Gemini,
  DeepSeek, OpenRouter, Groq, Mistral, xAI, Azure, Ollama, LM Studio, vLLM and a
  custom OpenAI-compatible endpoint. Keys are stored with AES-256-GCM and never
  displayed. Amazon Bedrock has no adapter yet and is reported as unsupported.
- **Persian (fa_IR) and Russian (ru_RU)** UI with a plugin-scoped language
  selector and RTL layout; the site language is not changed.
- **Change monitoring**: plugin/theme/core/post changes are marked, listed with
  a "Needs scan" badge and a Scan Now button, and cleared by a completed scan.
- Check-quality fixes: AJAX counter, autoload query on modern WordPress, real
  core checksums (1582 files), update-state honesty, header checks return
  `NOT RUN` when the probe fails.

## Verification (real lab)

- Full scan `scan-20261206054852-74ad23`: 105 checks, 0 errors,
  PASS 58 / WARN 30 / FAIL 0 / NOT RUN 15 / N/A 2.
- Connector self-test: 166/166 on SQLite, 162/162 on MariaDB 11.8.6.
- Go: `gofmt`, `go vet`, `go test ./...` pass.
- Read-only: file-tree and non-plugin option hashes unchanged across a scan.
- Bundle: `rpscan-connector-0.3.2.zip` (25 archive entries: 21 files + 4
directories), sha256
  `4f5d4b43ea47f3186e733fb9211281d928cd58ef1b34d28d44d3d07cb53eee77`.
- Assets published with `SHA256SUMS`:
  - `rpscan_0.3.2_linux_amd64` — `3f780e382eef853be971452674f0b78057bd8e19effc3bcdfb8b60e796d2934c`
  - `rpscan_0.3.2_linux_amd64.tar.gz` — `6300043edfe402c0e0ec60a9bafb910ab65454c709e3803bfbb631a129f449d9`
  - `rpscan-connector-0.3.2.zip` — `4f5d4b43ea47f3186e733fb9211281d928cd58ef1b34d28d44d3d07cb53eee77`

## Known limitations

- HTTPS/TLS, WAF/CDN behaviour and DDoS resistance are not tested on a real edge;
  the loopback lab is plain HTTP and no stress test is run.
- No live vulnerability feed is queried by the plugin; bundled data is a seed.
- Bedrock has no adapter. Other providers are only "supported" after a real test
  connection returns model text.
- Plugin translations cover 86 UI strings; long help paragraphs remain English.

JWT/secret handling: no credential, token or key is stored in this repository.
