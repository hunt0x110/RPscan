# Dependency and license inventory

Reviewed: 2026-12-02  
Toolchain: Go 1.26.8

RPscan keeps the runtime dependency set deliberately small. All versions are pinned in `go.mod` and `go.sum`. The license texts are available in the Go module cache and upstream repositories.

## Direct runtime dependencies

| Module | Purpose | License |
|---|---|---|
| `github.com/santhosh-tekuri/jsonschema/v6 v6.0.3` | JSON Schema Draft 2020-12 validation | Apache-2.0 |
| `gopkg.in/yaml.v3 v3.0.1` | Strict scope YAML parsing | MIT / Apache-2.0 (dual-licensed) |
| `modernc.org/sqlite v1.64.0` | Pure-Go SQLite driver | BSD-3-Clause; bundled SQLite is public domain |
| `golang.org/x/text v0.14.0` | Unicode display-width/layout handling for the trilingual terminal UI | BSD-3-Clause |

## Required indirect dependencies

| Module | Purpose | License |
|---|---|---|
| `github.com/dustin/go-humanize v1.1.0` | SQLite dependency | MIT |
| `github.com/google/uuid v1.6.0` | SQLite dependency | BSD-3-Clause |
| `github.com/mattn/go-isatty v0.0.24` | SQLite dependency | MIT |
| `github.com/ncruces/go-strftime v1.1.0` | SQLite dependency | MIT |
| `github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec` | SQLite dependency | BSD-3-Clause |
| `golang.org/x/sys v0.49.0` | SQLite dependency | BSD-3-Clause |
| `modernc.org/libc v1.80.1` | SQLite dependency | BSD-3-Clause |
| `modernc.org/mathutil v1.7.1` | SQLite dependency | BSD-3-Clause |
| `modernc.org/memory v1.12.1` | SQLite dependency | BSD-3-Clause |

## Optional external tool

**Semgrep CLI** is not a Go module and is not installed by RPscan. It is used only when the user already provides it. Semgrep and its rule engine are distributed under their own upstream licenses; consult the installed Semgrep distribution for the exact terms. RPscan ships only its own four rule definitions in `rules/semgrep/rpscan.yml`.

## Development/test-only modules

The Go module graph may include test or tooling-only modules such as `github.com/google/pprof` (Apache-2.0), `github.com/dlclark/regexp2` (MIT), `golang.org/x/tools` (BSD-3-Clause), and `github.com/hashicorp/golang-lru/v2` (MPL-2.0). They are not imported by the RPscan binary unless the dependency graph changes; `go list -m all` includes them for module graph completeness. Re-run this inventory when dependencies change.

## Redistribution notes

- MIT and BSD clauses require preserving copyright/license notices in source and binary redistributions.
- Apache-2.0 requires preserving notices and the license text.
- MPL-2.0 applies file-by-file only if MPL-covered source is distributed; no RPscan source file is copied from an MPL project.
- The built-in WPVulnerability OpenAPI file is an API schema snapshot, not vulnerability data. Its source URL, retrieval date and SHA-256 are recorded in `docs/vendor/README.md` and `docs/data-sources.md`.
- Advisory data from WPVulnerability is fetched at runtime and is not redistributed inside this repository.

## Size/impact rationale

The only substantial compiled dependency tree is `modernc.org/sqlite`, chosen to avoid CGO and native SQLite installation. Semgrep analysis is an optional external process, keeping the base binary and install path lightweight.
