# RPscan 0.1.0 final report

**Date:** 2026-12-03 UTC  
**Final status:** `READY_WITH_LIMITATIONS`  
**Repository:** <https://github.com/hunt0x110/RPscan>  
**Release commit:** `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`  
**Tag:** `v0.1.0`  
**Release:** <https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0>

## Executive summary

RPscan 0.1.0 was published as an evidence-first WordPress security scanner with a professional Cyber Operations Terminal UI, trilingual documentation, 57 real terminal renders, and a downloadable Linux binary. The release assets were downloaded from GitHub, their SHA-256 values matched the published checksums, and the downloaded binary executed successfully.

One external limitation remains: GitHub rejected publishing the CI/release workflow files because the token did not apply the separate `Workflows` permission. GitHub Actions is therefore `NOT_RUN` for this release; the release was created directly with the GitHub API. All other delivery criteria passed.

## Deliverables

- Repository: <https://github.com/hunt0x110/RPscan>
- Release: <https://github.com/hunt0x110/RPscan/releases/tag/v0.1.0>
- Binary: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64>
- Binary checksum: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.sha256>
- Archive: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.tar.gz>
- Archive checksum: <https://github.com/hunt0x110/RPscan/releases/download/v0.1.0/rpscan_0.1.0_linux_amd64.tar.gz.sha256>

```text
binary  ff2be9d4ef36edcb1c96d8063b7f3d0e5d35eea3b675b7df6805fa77965805e1
archive ef9578b3de3253c370511aaa5f1b14dbb61580173dca6071311552a5aab696a3
```

The downloaded binary reports RPscan 0.1.0, report schema 1.0.0 and commit `bc2898…`.

## UI and capabilities

- Framed responsive Cyber Operations Terminal banner with real version, schema, OS/architecture, mode, scope and source state.
- Grouped real operations with REMOTE/OFFLINE/LOCAL/INTEL/HISTORY/SYSTEM tags.
- Selected-operation feedback, invalid-input retry, clean exit and EOF handling.
- Summary Card with real duration, requests, components, findings, evidence linkage, coverage and limitations.
- Color-independent status text; compact banner for narrow terminals.
- No interactive banner in `--json`; machine-readable output remains clean.
- Passive GET/HEAD scanning, Scope Guard, WordPress fingerprint/inventory, WPVulnerability matching, WordPress.org metadata, optional Semgrep, checksum integrity, JSON reports and SQLite history.

## Verification

Verification time: `2026-12-03T01:07Z`  
Environment: Ubuntu Linux, Go `1.26.8`, Semgrep `1.184.0`.

| Check | Result |
|---|---|
| `gofmt -l .` | PASS |
| `go test -count=1 ./...` | PASS, 120 test events / 25 packages |
| `go test -count=1 -race ./...` | PASS |
| `go vet ./...` | PASS |
| `go build` | PASS |
| Semgrep fixtures | PASS, four fixtures `1/1` |
| Remote fixture E2E | PASS |
| SQLite/redaction/schema tests | PASS |
| Relative links | PASS, 124 checked, 0 missing |
| Images | PASS, 57 PNGs, 19 per language |
| Release asset download and checksum | PASS |
| Downloaded binary execution | PASS |

## Publication evidence

- Source commit: `88937975db931ed4a7d3f94a95393ec703357e9d008efa8e3eb2398e16b008ce`
- Docs commit: `7888a06e6573f53625b4d98163b8bd57a6491ddcd80e6daf7103aa1370fb1add`
- Final docs commit: `67e510108c9c7979ad9cec6a575ef812f083f0994d4ace52949406548b4d8e78`
- Images/source HEAD before tag: `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180`
- Tag `v0.1.0` points to `bc2898…`.
- Remote tree: 187 blobs, including 57 images.
- README, code, gallery indexes and menu image matched local content byte-for-byte.

Documentation:

- English: `README.md`, `docs/en/README.md`
- Persian: `README-FA.md`, `docs/fa/README.md`
- Russian: `docs/ru/README.md`
- Galleries: `docs/{en,fa,ru}/screenshots.md`
- Images: `docs/images/{en,fa,ru}/`

## Limitations

- **CI/GitHub Actions:** workflow files exist locally, but GitHub rejected their tree due missing effective `Workflows` token permission. Workflows are absent remotely and Actions is `NOT_RUN`; Release was created through the API.
- **Live provider:** WPVulnerability live lookup is `NOT_RUN`; adapter behavior was verified with local fixtures.
- **Real target:** no authorized live WordPress site was scanned; the E2E lab used loopback fixtures.
- A version match or Semgrep hit is not proof of exploitability.
- Tokens previously exposed in chat should be revoked/rotated.
- No paid API key is required for the base path.

## Final status

**`READY_WITH_LIMITATIONS`** — the product, source/docs/images and verified downloadable release are complete; CI workflow and live-environment tests remain explicitly documented as limitations.
