# RPscan 0.2.0 — final release report

**Date:** 2026-12-04 UTC
**Status:** `RELEASED_WITH_LIMITATIONS`
**Repository:** <https://github.com/hunt0x110/RPscan>
**Release:** <https://github.com/hunt0x110/RPscan/releases/tag/v0.2.0>
**Release commit (tag `v0.2.0`):** `23a5a78c1860139693d51326aa5e640cb676a9b8af541401bb66ee512322f976`
**Previous stable:** `v0.1.0` — unchanged, still verifiable

## 1. Audit of 0.1.0 against the remote repository

Full detail: [`audit-0.1.0-remote.md`](audit-0.1.0-remote.md).

Verified independently on 2026-12-04:

| Item | Result |
|---|---|
| Tag `v0.1.0` | Points to `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180` |
| Release `v0.1.0` | Present, published, not draft; 4 assets |
| Asset checksums | Downloaded again; binary `ff2be9d4…` and archive `ef9578b3…` match the published values |
| Downloaded binary | Runs and reports 0.1.0 with commit `bc2898…` |
| Documentation images | 19 PNGs per language on the remote (57 total) |
| About description | Present (the earlier "no description" note was stale) |
| Topics | Only `wordpress` and `wordpress-security` — thin |
| GitHub Actions | `.github/workflows` returns 404 remotely; workflow and run counts are 0 → `NOT_RUN`, as declared |

Real defects found and fixed in 0.2.0:

1. SQLite history inserted the literal tool version `0.1.0`, so history would keep lying after an upgrade. Now uses `buildinfo.Version` and `report.SchemaVersion`.
2. Semgrep silently skipped any directory named `tests/` when given a directory root (its built-in `.semgrepignore` defaults). The runner now expands a directory to explicit files in batches and skips symlinks outside the root. Both behaviours are covered by tests.

## 2. What 0.2.0 actually contains

### Unchanged manual path (default)

Passive scope-bound remote scan, local WordPress audit, optional Semgrep candidates, WPVulnerability matching, evidence-backed JSON reports and SQLite history. No key, no network provider, no AI.

### New optional modules (all disabled by default)

| Module | Where | Real behaviour |
|---|---|---|
| AI providers | `internal/ai` | OpenAI-compatible and local Ollama behind one interface; request/byte/timeout/token caps validated at load; loopback enforced for `ollama-local`; plain HTTP refused off-loopback |
| AI triage | `internal/ai`, `rpscan ai triage` | Adds `ai_assistance` to reports. Only finding IDs that already exist are accepted. `status`, `severity`, `confidence` are never touched. Source excerpts withheld unless opted in |
| Connector client | `internal/connector`, `rpscan connector …` | Token generation, `0600` pairing store, Bearer requests, HTTPS enforcement, typed error mapping, 2 MiB response cap |
| Connector plugin | `wordpress-plugin/rpscan-connector` | Three authenticated `GET` routes, HMAC token storage, 60/min rate limit, audit ring buffer, capability + nonce on admin actions, no shell/eval/upload/write path |
| Bounded jobs | `internal/jobs`, `rpscan jobs run` | Declarative spec, per-run scope re-validation, run/duration budgets, stop after two consecutive failures, JSONL audit log |
| OWASP matrix | `internal/owasp`, `rpscan owasp coverage` | 10 categories, 21 checks: 9 implemented, 8 partial, 3 human-review, 1 not-implemented; every category lists what it does not cover |

### Interface

The console keeps the Cyber Operations Terminal design and now exposes 13 real operations (connector, AI triage, AI setup, jobs, OWASP coverage added). Screenshots: 22 per language, captured from the released binary.

## 3. Verification (local, real output)

| Check | Result |
|---|---|
| `gofmt -l .` | empty |
| `go vet ./...` | clean |
| `go test -count=1 ./...` | PASS — 29 packages, 132 top-level tests, 0 failures |
| `go test -count=1 -race ./...` | PASS |
| Build | `RPscan 0.2.0`, schema `1.0.0`, commit `23a5a78…` |
| Semgrep bundled rules | 4/4 fixtures pass |
| Secret pattern scan | no matches |
| Local absolute-path scan | no matches |
| Relative documentation links | 126 checked, 0 missing |
| Documentation images | 66 PNGs (22 × 3 languages) |
| Plugin ZIP | `rpscan-connector-0.2.0.zip`, 11 entries, `rpscan-connector/` at archive root |
| Downloaded release binary | Real passive scan against the loopback fixture produced a schema-valid report |

Details: [`../docs/test-results.md`](../docs/test-results.md).

## 4. Published assets (verified after upload and after re-download)

| Asset | Size | SHA-256 |
|---|---|---|
| `rpscan_0.2.0_linux_amd64` | 12,538,018 | `122baad509e58cedfc5769a0317dfe6c37fb4a8d007ff01155a7cbcae371de79` |
| `rpscan_0.2.0_linux_amd64.sha256` | 91 | `7460408f63e1853667b4beda5a9605876ab1b98742393c377bb27440cfc49e05` |
| `rpscan_0.2.0_linux_amd64.tar.gz` | 5,354,510 | `9f811e1183fac1aec142673284d1e4f0dabaa3ad9e741cb2daa0ab48bf8e3eca` |
| `rpscan_0.2.0_linux_amd64.tar.gz.sha256` | 98 | `7420fe5175edaff6d02ccbbca6ed3c7c1f2289bf4bcffe597520478a1533bbac` |
| `rpscan-connector-0.2.0.zip` | 12,660 | `6a403d85194a478f22a2963c6c6e5aa51d7a8ac8231cbf21bc955b1aab2c3c1b` |
| `rpscan-connector-0.2.0.zip.sha256` | 93 | `1fdc7b5bdd7f08a7fb2defe3d77861ab91192a98dbb8d70f7fff0319ad44c224` |
| `SHA256SUMS` | 282 | `72947f46fe82b3c4cf79f0cac18eb9c0250772fdb7a0251eb09a8cecc15f1234` |

After upload, every asset was downloaded from the release URL again and `sha256sum -c SHA256SUMS` returned `OK` for the binary, the archive and the plugin ZIP. The downloaded binary reports version 0.2.0 and the release commit.

## 5. Repository metadata

- Description: pre-existing evidence-first description was left as is (it still matches the product).
- Topics: currently `wordpress`, `wordpress-security`. An expansion to 18 accurate topics was prepared and **rejected with HTTP 403** — the publishing token has contents write but not repository administration. This is a real, unresolved gap, not a claim.
- Homepage: `https://github.com/hunt0x110` (unchanged for the same reason).

## 6. GitHub Actions

Still `NOT_RUN`. The local workflow files are valid YAML and exist in the working tree, but the first push was rejected:

```
refusing to allow a Personal Access Token to create or update workflow
`.github/workflows/ci.yml` without `workflow` scope
```

The workflows were therefore excluded from the release commit (kept locally, listed in `.git/info/exclude`). Remote workflow and run counts remain 0. No CI success is claimed anywhere.

## 7. Explicitly not done

| Item | Why |
|---|---|
| WordPress plugin installed in a live WordPress | No PHP runtime in this environment; Docker Hub returned 403, so no lab container could start. Only static checks and the Go client contract are verified |
| Live AI provider call | No model installed and no hosted credential available; both provider shapes are covered against loopback HTTP fixtures |
| Live WPVulnerability lookup | Offline fixtures, as in 0.1.0 |
| User-facing claim of full OWASP coverage | Rejected by design: the matrix lists gaps per category |

## 8. Final status

`RELEASED_WITH_LIMITATIONS` — the release exists, its assets are verifiable, and the new modules are implemented and tested to the extent stated. The WordPress runtime test, live AI calls and CI remain open items, and repository topics cannot be expanded with the current token.

## 9. Gap closure re-check (2026-12-05)

Evidence: [`gap-closure-0.2.0.md`](gap-closure-0.2.0.md). No new version or asset was produced.

| Gap | Result | Remaining dependency |
|---|---|---|
| Live WordPress connector | `NOT_RUN` — no PHP runtime, no WordPress install, no reachable container registry (Docker Hub 403) | PHP ≥ 7.4 + WordPress ≥ 5.8 runtime |
| Live AI provider | `NOT_RUN` — no Ollama, no local model, no authorized credential. Loopback end-to-end run with the released binary confirmed fail-closed behaviour and immutability of status/severity/confidence | A local model or an authorized API credential |
| Live WPVulnerability | `NOT_RUN` — `context deadline exceeded` via the scanner and a 30s timeout via curl; egress blocked. Two attempts, then stopped | Network path to `www.wpvulnerability.net` |
| CI | Still absent; `main` is 1 docs-only commit ahead of `v0.2.0` (3 files, no code). Workflow push needs **Workflows: Read and write** | `workflow` grant; `release.yml` also needs the plugin ZIP + `SHA256SUMS` before enabling |
| Description/topics/homepage | Still pre-0.2.0; `PATCH /repos` and `PUT /topics` return 403 | **Administration: Read and write** on the token |

Minor observation, not fixed: `ai configure` stores a policy-violating endpoint (remote plain HTTP, or non-loopback `ollama-local`), but provider construction refuses it before any request and `ai triage` exits 2 without writing output.
