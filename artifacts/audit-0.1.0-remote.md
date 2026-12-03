# RPscan 0.1.0 — remote audit against published evidence

**Audit date:** 2026-12-04 UTC
**Scope:** published `v0.1.0` release, repository metadata, remote files, and the reports that describe them.
**Method:** GitHub REST API reads, an anonymous `git clone`, download of all four release assets, local SHA-256 verification, execution of the downloaded binary, file/PNG counts, a secret-pattern scan and a local-path scan.

This file records what could be verified, what could not, and what was fixed in 0.2.0. The 0.1.0 tag and release were not modified.

## 1. Repository metadata (verified)

| Claim in 0.1.0 reports | Remote value | Verdict |
|---|---|---|
| Description set | `Evidence-first WordPress security scanner for authorized testing…` | **Verified** |
| Topics set | `wordpress`, `wordpress-security` | **Verified but thin**: only two topics, so the earlier "About page has no description/topics" note was stale. Discoverability was still poor |
| Homepage | `https://github.com/hunt0x110` | Set, but not a documentation page |
| Default branch | `main` | Verified |
| License | MIT | Verified |

## 2. Tag, commit and release (verified)

| Item | Remote value | Verdict |
|---|---|---|
| Tag `v0.1.0` | points to commit `bc289820158fb06f3eab1dfb220f6713f88247b82cf826ce5887020b14891180` | **Verified** |
| Release `v0.1.0` | id 468132235, published 2026-12-03T17:54:21Z, not draft, not prerelease | **Verified** |
| Release note commit | `bc2898…` | Matches the tag |
| Source commit cited in report | `8893797…` | Exists in history; the tag intentionally points at the later docs/screenshot commit |
| Assets | binary, binary checksum, tarball, tarball checksum | **Verified, 4 assets** |

## 3. Download and checksum verification (independently re-run)

All four assets were downloaded again on 2026-12-04 and hashed locally:

```
ff2be9d4ef36edcb1c96d8063b7f3d0e5d35eea3b675b7df6805fa77965805e1  rpscan_0.1.0_linux_amd64
ef9578b3de3253c370511aaa5f1b14dbb61580173dca6071311552a5aab696a3  rpscan_0.1.0_linux_amd64.tar.gz
```

Both match the published `.sha256` files and the release note. The downloaded binary runs and reports `RPscan 0.1.0`, schema `1.0.0`, and commit `bc289820…`. **Verified.**

## 4. Documentation images (verified)

The remote tree contains 19 PNGs per language (57 total) under `docs/images/{en,fa,ru}/`, matching the local count. **Verified.**

## 5. GitHub Actions (contradiction resolved)

- `.github/workflows/` exists locally but returns **HTTP 404** on the remote tree.
- `GET /actions/workflows` returns `total_count: 0`; `GET /actions/runs` returns `total_count: 0`.

The 0.1.0 report said workflows were rejected for missing the `Workflows` token permission. That explanation is consistent with the remote state: the workflows were never published, so Actions never ran. **`NOT_RUN`, declared and confirmed.**

## 6. Real defects found during the audit

1. **Hardcoded historical version in persistence.** `internal/store/sqlite/store.go` inserted the literal strings `"1.0.0"` / `"0.1.0"` for schema and tool version instead of the build values. After any version bump, SQLite history would silently keep claiming 0.1.0. Fixed in 0.2.0 (uses `report.SchemaVersion` and `buildinfo.Version`).
2. **Topics were too sparse for the tool's actual surface.** Two topics do not reflect a Go scanner with local audit, static analysis, a connector plugin and AI triage. Expanded in 0.2.0 to match features that actually exist.
3. **README overstated readiness by omitting optional modules entirely** while listing a long feature table. Rewritten for 0.2.0 with an explicit implemented/optional/not-implemented split.
4. **No runtime evidence for the WordPress side.** 0.1.0 had no connector plugin, so this was not a false claim — it is a gap that 0.2.0 addresses with a real plugin, while explicitly marking runtime installation as `NOT_RUN`.

## 7. Claims that could not be independently confirmed

| Claim (0.1.0 report) | Status |
|---|---|
| "120 test events / 25 packages" | Re-run locally on the 0.1.0 tree was not repeated; 0.2.0 reports its own measured numbers |
| "Relative links PASS, 124 checked" | Not re-run for 0.1.0; 0.2.0 docs were checked separately |
| "Live WPVulnerability lookup NOT_RUN" | Declared limitation, consistent with the offline fixtures in the repo |

## 8. Secret and local-path scan (re-run on the 0.2.0 tree)

A pattern scan for GitHub/OpenAI/AWS tokens, private-key headers and Slack tokens, plus a scan for `/home/<user>` paths, found **no matches** in tracked text files. Report files and configuration stores are `0600` and git-ignored.

## 9. Conclusion

The 0.1.0 release artifacts are internally consistent and independently verifiable: tag, commit, assets and checksums all match. The only published claim that was wrong in spirit was the state of the About page (it did have a description; it lacked useful topics). CI is the only declared and confirmed gap, and it remains a gap for 0.2.0 unless a token with the `Workflows` permission is supplied.
