## Summary

Describe the change and why it is needed.

## Verification

- [ ] Added/updated a failing test before production behavior changed
- [ ] `gofmt -l .` is clean
- [ ] `go test ./...` passes
- [ ] `go vet ./...` passes
- [ ] `go build ./...` passes
- [ ] `go test -race ./...` passes (when supported)
- [ ] Semgrep fixture tests pass or the limitation is documented

## Security review

- [ ] No new state-changing target request
- [ ] Scope/redirect/DNS/private-IP controls remain fail-closed
- [ ] No secret, cookie, token, nonce, or personal data added to code/tests/reports
- [ ] Local paths cannot escape the authorized root
- [ ] Findings do not overstate certainty
- [ ] Documentation matches actual behavior

## Breaking changes / limitations

List any schema, CLI, provider, or behavior changes.
