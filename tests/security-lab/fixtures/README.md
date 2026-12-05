# RPscan security lab (fixtures)

These fixtures are **deliberately vulnerable**, controlled code used only to
measure RPscan. They are never installed into a real site and must not be
exposed publicly. Each has an exact safe counterpart so false positives can be
measured on code that does the same thing correctly.

The scanner reads them; nothing here is executed against a network except the
loopback lab described in `../README.en.md`.

## Scenario manifest

| ID | Class | File | Planted flaw | Expected RPscan rule | Safe counterpart |
|---|---|---|---|---|---|
| LAB-SQLI-01 | SQL injection | `rpscan-lab-vuln/rpscan-lab-vuln.php:31` | `$_GET['name']` concatenated into `$wpdb->get_results()` | `rpscan-php-tainted-input-to-sql` | `$wpdb->prepare()` in `rpscan-lab-safe` |
| LAB-XSS-01 | Reflected XSS | `…vuln…:36` | `echo $_GET['q']` in a shortcode | `rpscan-php-tainted-input-to-output` | `esc_html()` |
| LAB-AC-01 | Missing capability | `…vuln…:40` | `update_option()` from `$_POST` with no capability check | `rpscan-wp-request-write-without-capability` | `current_user_can()` + nonce |
| LAB-AC-02 | Missing nonce (known gap) | `…vuln…:49` | option write with capability but no nonce | *not detected (documented false negative)* | nonce verified |
| LAB-LFI-01 | Path traversal / LFI | `…vuln…:55` | `file_get_contents($path)` from `$_GET['file']`, no allowlist | `rpscan-php-tainted-input-to-file-path` | `realpath()` + base-prefix check |
| LAB-CMD-01 | Command injection | `…vuln…:61` | `shell_exec('ping … ' . $_GET['host'])` | `rpscan-php-tainted-input-to-command` | `escapeshellarg()` |
| LAB-DESER-01 | Unsafe deserialization | `…vuln…:66` | `unserialize($_POST['payload'])` | `rpscan-php-tainted-input-to-unserialize` | `json_decode()` |

`rpscan-lab-nometa` (no `Version:` header) checks inventory robustness.

## Reproduced in this session (RPscan 0.3.0, live lab)

| Metric | Value |
|---|---|
| Planted flaws (detectable by static rules) | 6 (SQLi, XSS, AC, LFI, CMD, DESER) |
| Detected in correct category | 6 / 6 |
| Findings on the safe counterpart | 0 |
| Known false negative | LAB-AC-02 (nonce-only gap) |

SSRF is covered separately by the annotated Semgrep fixture
`../../rules/semgrep/tests/php-ssrf.php` (`wp_remote_get` vs `wp_safe_remote_get`).
Unrestricted file upload and CSRF have **no rule yet** and are documented gaps,
not silent passes.
