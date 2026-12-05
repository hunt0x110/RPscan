# RPscan screenshots — English

Every image was captured from the final binary under a pseudo-TTY against the loopback fixture lab. These are automated terminal-output renders, not mocked desktop screenshots.

| Preview | Description |
|---|---|
| [![Cyber operations console](../images/en/menu.png)](../images/en/menu.png) | **Cyber operations console**<br>Framed identity banner, grouped real operations, safety boundary and links. |
| [![CLI reference](../images/en/help.png)](../images/en/help.png) | **CLI reference**<br>The complete command and safety surface. |
| [![Build identity](../images/en/version.png)](../images/en/version.png) | **Build identity**<br>Product version, report schema and Go runtime. |
| [![Data sources](../images/en/sources.png)](../images/en/sources.png) | **Data sources**<br>Real provider and optional-engine availability; no credentials printed. |
| [![Scope validation](../images/en/scope.png)](../images/en/scope.png) | **Scope validation**<br>Authorization, expiry and target boundaries checked before network access. |
| [![WordPress fingerprint](../images/en/fingerprint.png)](../images/en/fingerprint.png) | **WordPress fingerprint**<br>Evidence-backed core detection from the real lab report. |
| [![Component inventory](../images/en/inventory.png)](../images/en/inventory.png) | **Component inventory**<br>Observed plugin/theme components, confidence and evidence. |
| [![Passive laboratory scan](../images/en/quick-scan.png)](../images/en/quick-scan.png) | **Passive laboratory scan**<br>Bounded GET/HEAD scan against the loopback fixture. |
| [![Advisory matching (fixture lab)](../images/en/advisories.png)](../images/en/advisories.png) | **Advisory matching (fixture lab)**<br>Real orchestrator with local provider fixtures; version match is not exploit proof. |
| [![Local WordPress audit](../images/en/local-audit.png)](../images/en/local-audit.png) | **Local WordPress audit**<br>Core/plugin/theme metadata with static analysis explicitly skipped. |
| [![Local Semgrep analysis](../images/en/local-analysis.png)](../images/en/local-analysis.png) | **Local Semgrep analysis**<br>Candidate findings remain potentially_vulnerable and carry evidence. |
| [![Finding detail](../images/en/finding.png)](../images/en/finding.png) | **Finding detail**<br>One real finding with status, confidence and evidence IDs. |
| [![Finding rows](../images/en/findings.png)](../images/en/findings.png) | **Finding rows**<br>Severity, confidence, status and limitations remain separate. |
| [![Report validation](../images/en/report.png)](../images/en/report.png) | **Report validation**<br>Versioned JSON is checked before publication. |
| [![Scan history](../images/en/history.png)](../images/en/history.png) | **Scan history**<br>SQLite persistence and report summary reload. |
| [![Controlled scope error](../images/en/error.png)](../images/en/error.png) | **Controlled scope error**<br>A loopback target is refused without the explicit lab opt-in. |
| [![Verification suite](../images/en/tests.png)](../images/en/tests.png) | **Verification suite**<br>Actual Go test output from the repository. |
| [![File integrity coverage](../images/en/integrity.png)](../images/en/integrity.png) | **File integrity coverage**<br>Checksum differences are observations, not malware proof. |
| [![Version and help](../images/en/cli.png)](../images/en/cli.png) | **Version and help**<br>Network-free build identity plus the complete CLI help. |
| [![AI disabled by default](../images/en/ai.png)](../images/en/ai.png) | **AI disabled by default**<br>No provider, no key: the assisted path stays opt-in and reversible. |
| [![OWASP Top 10:2025 coverage](../images/en/owasp.png)](../images/en/owasp.png) | **OWASP Top 10:2025 coverage**<br>Implemented, partial and human-review checks for one category, with explicit gaps. |
| [![WordPress connector pairings](../images/en/connector.png)](../images/en/connector.png) | **WordPress connector pairings**<br>Local pairing store; tokens appear only as short fingerprints. |

## Connector 0.3.0 — real WordPress admin (visible Chrome 158)

Captured from the live lab (`127.0.0.1:18090`, WordPress 7.1.5 / PHP 8.5.4) in a
visible Chrome window over the DevTools protocol — no headless mode, no mockup.
A full scan of **92 checks** ran from the UI while these were taken.

| Image | What it shows |
|---|---|
| [![Dashboard after the scan](../../artifacts/security-lab/images/connector-0.3.0/c3-dashboard-after-scan.png)](../../artifacts/security-lab/images/connector-0.3.0/c3-dashboard-after-scan.png) | **Dashboard after a 92-check full scan**<br>Security/health/performance verdicts, 0 critical / 7 high / 8 medium / 10 low, 48 pass / 27 warn / 0 fail / 16 NOT RUN, the nonce-only finding with `file:line` evidence, and the changes since the previous run. |
| [![Scan progress](../../artifacts/security-lab/images/connector-0.3.0/c2-scan-progress.png)](../../artifacts/security-lab/images/connector-0.3.0/c2-scan-progress.png) | **Live progress**<br>`Running 54 / 92 checks — rpscan-http-csp` while the browser is still on the page. |
| [![Findings table](../../artifacts/security-lab/images/connector-0.3.0/c4-findings.png)](../../artifacts/security-lab/images/connector-0.3.0/c4-findings.png) | **Findings with server-side filters**<br>Severity, status, category, confidence and text filters applied on the server. |
| [![Finding detail](../../artifacts/security-lab/images/connector-0.3.0/c5-finding-detail.png)](../../artifacts/security-lab/images/connector-0.3.0/c5-finding-detail.png) | **Finding detail**<br>Evidence, affected component, remediation, verification steps and the human triage state. |
| [![History](../../artifacts/security-lab/images/connector-0.3.0/c6-history.png)](../../artifacts/security-lab/images/connector-0.3.0/c6-history.png) | **History**<br>Previous runs with their status distribution, used for the comparison. |
| [![Diagnostics](../../artifacts/security-lab/images/connector-0.3.0/c8-diagnostics.png)](../../artifacts/security-lab/images/connector-0.3.0/c8-diagnostics.png) | **Diagnostics**<br>92 registered checks, no duplicate IDs, HMAC-only pairing, no AI key stored, audit row count. |
| [![Settings and pairing](../../artifacts/security-lab/images/connector-0.3.0/c7-settings.png)](../../artifacts/security-lab/images/connector-0.3.0/c7-settings.png) | **Settings**<br>Pairing state, transport policy, history depth and the redacted audit trail. |
| [![Mobile layout](../../artifacts/security-lab/images/connector-0.3.0/c11-mobile-dashboard.png)](../../artifacts/security-lab/images/connector-0.3.0/c11-mobile-dashboard.png) | **390 px viewport**<br>0 px horizontal overflow, tables stay readable. |
| [![Dark mode](../../artifacts/security-lab/images/connector-0.3.0/c12-dark-dashboard.png)](../../artifacts/security-lab/images/connector-0.3.0/c12-dark-dashboard.png) | **Dark mode**<br>Contrast checked on wrap, card and heading colours. |
