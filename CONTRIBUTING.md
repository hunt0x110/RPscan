# Contributing to RPscan

RPscan is security-sensitive software. Contributions should be small, tested, evidence-based, and explicit about limitations.

## Development checks

Before opening a pull request, run:

```bash
gofmt -w .
go test ./...
go vet ./...
go build ./...
go test -race ./...
```

If Semgrep is installed and the local version supports `--test`:

```bash
bash scripts/test_semgrep_rules.sh
```

The Go test suite also runs the four positive and four negative Semgrep fixtures through a direct JSON harness.

## Test-driven changes

- Add or update a failing test before changing production behavior.
- Security regressions need a test that demonstrates the original weakness.
- Unit tests must not call the public internet or a real customer target.
- Use `httptest`, local files, and redacted provider fixtures.
- Do not weaken or delete a test to make a build green. Mark a test `NOT_RUN`/`BLOCKED` only with a documented reason.

## Scope and safety rules

- Never add destructive, brute-force, exploit, persistence, or credential-attack behavior to the default path.
- Target HTTP remains `GET`/`HEAD` only unless a future accepted ADR changes that policy.
- Every target request must pass through `internal/netx` and its scope/dial/redirect checks.
- Do not add a generic `--insecure` TLS switch.
- Do not fetch external assets merely because they appear in target HTML.
- Local audit must not read or persist files outside the supplied root.
- Keep secrets out of source, tests, fixtures, reports, logs, screenshots, and evidence.

## Provider and report changes

- Provider changes must fail closed on malformed JSON, missing required envelope fields, identity mismatch, HTTP 403/503, and schema drift.
- A version-range match is `affected_version_match`, not `confirmed_behavior`.
- Static-analysis hits remain `potentially_vulnerable` until an independent validation path proves more.
- Preserve provider provenance: provider record ID, source URL, retrieval time, provider update time, and raw hash.
- Update the versioned schema and embedded schema copies together.
- Add fixture coverage for every new error path.

## Documentation and images

- Write documentation for the actual implemented behavior, not the roadmap.
- Keep English, Persian, and Russian documentation links working.
- Localize screenshots with the language folder; use real command output rendered from executed commands.
- Do not add fake badges, unverified metrics, or claims of “no false positives” / “finds all vulnerabilities”.

## License

By contributing, you agree that your contribution is licensed under the repository's MIT license.
