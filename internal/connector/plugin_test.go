package connector_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// pluginDir resolves the shipped WordPress plugin relative to this package.
func pluginDir(t *testing.T) string {
	t.Helper()
	root := filepath.Join("..", "..", "wordpress-plugin", "rezhunting-security-evidence-connector")
	if _, err := os.Stat(root); err != nil {
		t.Fatalf("plugin directory missing: %v", err)
	}
	return root
}

func readAll(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".php") {
			return nil
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		rel, _ := filepath.Rel(dir, path)
		files[rel] = string(data)
		return nil
	})
	if err != nil {
		t.Fatalf("walk plugin: %v", err)
	}
	if len(files) < 6 {
		t.Fatalf("expected at least 6 PHP files, found %d", len(files))
	}
	return files
}

// TestPluginHasNoDangerousExecutionSurface fails if the plugin grows a remote
// code execution primitive.
func TestPluginHasNoDangerousExecutionSurface(t *testing.T) {
	files := readAll(t, pluginDir(t))
	forbidden := []string{"eval(", "shell_exec(", "system(", "passthru(", "popen(", "proc_open(", "assert(", "create_function(", "unserialize(", "base64_decode("}
	for name, body := range files {
		lower := strings.ToLower(body)
		for _, bad := range forbidden {
			if strings.Contains(lower, strings.ToLower(bad)) {
				t.Fatalf("%s contains forbidden primitive %q", name, bad)
			}
		}
	}
}

// TestEveryRestRouteIsAuthenticated checks that no route is registered without a
// permission callback.
func TestEveryRestRouteIsAuthenticated(t *testing.T) {
	files := readAll(t, pluginDir(t))
	registers := 0
	for name, body := range files {
		registers += strings.Count(body, "register_rest_route(")
		if strings.Contains(body, "register_rest_route(") && !strings.Contains(body, "'permission_callback'") {
			t.Fatalf("%s registers a route without a permission callback", name)
		}
		if strings.Contains(body, "permission_callback") && strings.Contains(body, "__return_true") {
			t.Fatalf("%s exposes a public route via __return_true", name)
		}
	}
	if registers == 0 {
		t.Fatalf("no REST route found; the connector would expose nothing")
	}
	rest := files["includes/class-rpscan-rest.php"]
	if !strings.Contains(rest, "WP_REST_Server::READABLE") {
		t.Fatalf("connector routes must be GET-only")
	}
	for _, method := range []string{"CREATABLE", "EDITABLE", "DELETABLE"} {
		if strings.Contains(rest, method) {
			t.Fatalf("connector must not register %s routes", method)
		}
	}
}

// TestTokenHandlingNeverStoresRawToken verifies the pairing design.
func TestTokenHandlingNeverStoresRawToken(t *testing.T) {
	files := readAll(t, pluginDir(t))
	auth := files["includes/class-rpscan-auth.php"]
	for _, want := range []string{"hash_hmac", "hash_equals", "wp_salt"} {
		if !strings.Contains(auth, want) {
			t.Fatalf("auth layer must use %s", want)
		}
	}
	admin := files["includes/class-rpscan-admin.php"]
	if strings.Contains(admin, "update_option( 'rpscan_connector_token'") {
		t.Fatalf("admin must not persist the raw token")
	}
	if !strings.Contains(admin, "RPscan_Auth::store_token") {
		t.Fatalf("admin should delegate token storage to the auth layer")
	}
	for name, body := range files {
		if regexp.MustCompile(`error_log\s*\(`).MatchString(body) {
			t.Fatalf("%s writes to error_log; tokens must not reach logs", name)
		}
	}
}

// TestAdminActionsUseCapabilityAndNonce checks the write paths that do exist.
func TestAdminActionsUseCapabilityAndNonce(t *testing.T) {
	admin := readAll(t, pluginDir(t))["includes/class-rpscan-admin.php"]
	if strings.Count(admin, "current_user_can( self::CAPABILITY )") < 2 {
		t.Fatalf("both admin actions must check manage_options")
	}
	if strings.Count(admin, "check_admin_referer(") < 2 {
		t.Fatalf("both admin actions must verify a nonce")
	}
	if !strings.Contains(admin, "esc_html") || !strings.Contains(admin, "esc_url") {
		t.Fatalf("admin output must be escaped")
	}
}

// TestPluginMetadataMatchesRelease keeps the plugin header and the Go connector
// in step.
func TestPluginMetadataMatchesRelease(t *testing.T) {
	files := readAll(t, pluginDir(t))
	main := files["rezhunting-security-evidence-connector.php"]
	if !strings.Contains(main, "Version:           0.3.5") {
		t.Fatalf("plugin header version must be 0.3.5")
	}
	if !strings.Contains(main, "define( 'RPSCAN_CONNECTOR_VERSION', '0.3.5' );") {
		t.Fatalf("plugin constant version must be 0.3.5")
	}
	if !strings.Contains(main, "defined( 'ABSPATH' ) || exit;") {
		t.Fatalf("plugin must block direct access")
	}
	readme, err := os.ReadFile(filepath.Join(pluginDir(t), "readme.txt"))
	if err != nil {
		t.Fatalf("readme.txt missing: %v", err)
	}
	if !strings.Contains(string(readme), "Stable tag: 0.3.5") {
		t.Fatalf("readme stable tag must be 0.3.5")
	}
	uninstall := files["uninstall.php"]
	for _, option := range []string{"rpscan_connector_token_hash", "rpscan_connector_audit", "rpscan_connector_allow_insecure_local"} {
		if !strings.Contains(uninstall, option) {
			t.Fatalf("uninstall must delete %s", option)
		}
	}
}

// TestHTTPSPolicyIsEnforcedInCode documents the transport rule in the source.
func TestHTTPSPolicyIsEnforcedInCode(t *testing.T) {
	files := readAll(t, pluginDir(t))
	auth := files["includes/class-rpscan-auth.php"]
	if !strings.Contains(auth, "is_ssl()") || !strings.Contains(auth, "localhost") {
		t.Fatalf("transport policy must require HTTPS except for loopback labs")
	}
	rest := files["includes/class-rpscan-rest.php"]
	if !strings.Contains(rest, "transport_allowed") || !strings.Contains(rest, "rate_limit_ok") {
		t.Fatalf("every request must pass transport and rate-limit checks")
	}
	if !strings.Contains(rest, "RPscan_Audit::record") {
		t.Fatalf("connector requests must be audited")
	}
}

// TestChecksAvoidNestedHTTPCalls guards a real regression found in the lab: the
// REST user-enumeration check used wp_remote_get() against the site's own URL,
// which deadlocks a single-threaded PHP server and fails behind hosts that block
// loopback traffic, always yielding "unknown". Checks must stay in-process.
func TestChecksAvoidNestedHTTPCalls(t *testing.T) {
	files := readAll(t, pluginDir(t))
	checks := files["includes/class-rpscan-checks.php"]
	for _, forbidden := range []string{"wp_remote_get(", "wp_remote_post(", "wp_remote_request("} {
		if strings.Contains(checks, forbidden) {
			t.Fatalf("connector checks must not call %s against the site itself", forbidden)
		}
	}
	if !strings.Contains(checks, "rest_do_request(") {
		t.Fatalf("REST user enumeration should use in-process rest_do_request()")
	}
	if !strings.Contains(checks, "new WP_REST_Request(") {
		t.Fatalf("in-process dispatch should build a WP_REST_Request")
	}
}

// TestScannerRegistryMeetsCoverageFloor keeps the independent check engine from
// silently shrinking. The documented floor is 60 real checks; the engine ships
// more, and a drop below the floor is a regression, not a refactor.
func TestScannerRegistryMeetsCoverageFloor(t *testing.T) {
	files := readAll(t, pluginDir(t))
	scanner := files["includes/class-rpscan-scanner.php"]
	if scanner == "" {
		t.Fatalf("scanner engine is missing")
	}
	ids := regexp.MustCompile(`'id' => '(rpscan-[a-z0-9-]+)'`).FindAllStringSubmatch(scanner, -1)
	seen := map[string]bool{}
	for _, m := range ids {
		seen[m[1]] = true
	}
	if len(seen) < 60 {
		t.Fatalf("scanner must register at least 60 distinct checks, found %d", len(seen))
	}
	for _, id := range []string{"rpscan-core-version", "rpscan-access-nonce-only", "rpscan-upload-php-exec", "rpscan-http-csp", "rpscan-db-tables"} {
		if !seen[id] {
			t.Fatalf("expected check %q to be registered", id)
		}
	}
	for _, forbidden := range []string{"eval(", "shell_exec(", "system(", "passthru(", "unserialize("} {
		if strings.Contains(scanner, forbidden) {
			t.Fatalf("scanner must not contain %q", forbidden)
		}
	}
}

// TestScannerDispatchesRESTAsAnonymous guards a real false positive: the
// settings check used rest_do_request() inside an authenticated admin request,
// so it evaluated the route as the administrator while the evidence claimed
// "anonymous", reporting a fake exposure. Every in-process probe must go
// through the helper that drops to user 0 and restores the previous user.
func TestScannerDispatchesRESTAsAnonymous(t *testing.T) {
	files := readAll(t, pluginDir(t))
	scanner := files["includes/class-rpscan-scanner.php"]
	if !strings.Contains(scanner, "private static function anonymous_dispatch(") {
		t.Fatalf("scanner needs an anonymous REST dispatch helper")
	}
	if !strings.Contains(scanner, "wp_set_current_user( 0 )") || !strings.Contains(scanner, "wp_set_current_user( $previous )") {
		t.Fatalf("anonymous dispatch must drop to user 0 and restore the previous user")
	}
	if n := strings.Count(scanner, "$res = rest_do_request("); n != 1 {
		t.Fatalf("rest_do_request() must only be called inside the helper, found %d call sites", n)
	}
}

// TestScannerDoesNotClaimUnprovenCritical keeps severity honest: a check may
// only report critical severity for a FAIL that carries hard evidence. A
// missing upload guard is a hardening gap, not a confirmed critical finding.
func TestScannerDoesNotClaimUnprovenCritical(t *testing.T) {
	files := readAll(t, pluginDir(t))
	scanner := files["includes/class-rpscan-scanner.php"]
	if strings.Contains(scanner, "'rpscan-upload-php-exec', 'files', 'PHP execution in uploads', 'warn', 'critical'") {
		t.Fatalf("missing upload guard must not be reported as critical")
	}
	if !strings.Contains(scanner, "'fail', 'high', 'high', count( $found )") {
		t.Fatalf("executable files in uploads must be reported as a high-confidence failure")
	}
	if !strings.Contains(scanner, "private static function is_core_public_route(") {
		t.Fatalf("core public routes must be allowlisted instead of reported as missing authorization")
	}
}

// TestTextDomainMatchesWordPressOrgSlug guards the one mismatch the WordPress.org
// scanner reports as TextDomainMismatch. The directory slug is the text domain,
// so the plugin header, the readme title, every translation call and the bundled
// language files must all agree. The AI key derivation string, the option names
// and the REST namespace are deliberately not part of the text domain and must
// stay unchanged so existing installs keep their encrypted keys and pairings.
func TestTextDomainMatchesWordPressOrgSlug(t *testing.T) {
	files := readAll(t, pluginDir(t))
	main := files["rezhunting-security-evidence-connector.php"]
	if !strings.Contains(main, "Plugin Name:       RezHunting Security Evidence Connector\n") {
		t.Fatalf("plugin display name must be RezHunting Security Evidence Connector")
	}
	readmeHead, rerr := os.ReadFile(filepath.Join(pluginDir(t), "readme.txt"))
	if rerr != nil {
		t.Fatalf("readme.txt missing: %v", rerr)
	}
	if !strings.Contains(string(readmeHead), "=== RezHunting Security Evidence Connector ===") {
		t.Fatalf("readme title must match the plugin display name")
	}
	if !strings.Contains(main, "Text Domain:       rezhunting-security-evidence-connector\n") {
		t.Fatalf("plugin header text domain must be rezhunting-security-evidence-connector to match the WordPress.org slug")
	}
	if !strings.Contains(main, "Domain Path:       /languages\n") {
		t.Fatalf("plugin header must declare Domain Path: /languages")
	}
	if !strings.Contains(main, "'languages/rezhunting-security-evidence-connector-'") {
		t.Fatalf("bundled language files must be named <text-domain>-<locale>.mo")
	}
	for name, body := range files {
		for _, stale := range []string{"'rpscan-connector' )", "'rpscan-connector')", "'rpscan' )", "'rpscan')"} {
			if strings.Contains(body, stale) {
				t.Fatalf("%s still passes a stale translation domain (%s)", name, stale)
			}
		}
	}
	if !strings.Contains(files["includes/class-rpscan-ai.php"], "'rpscan-connector-ai|'") {
		t.Fatalf("the AI key derivation string must stay stable so stored keys remain readable")
	}
	if !strings.Contains(files["includes/class-rpscan-rest.php"], "'rpscan/v1'") {
		t.Fatalf("the REST namespace must stay rpscan/v1")
	}
	langs, err := filepath.Glob(filepath.Join(pluginDir(t), "languages", "rezhunting-security-evidence-connector-*.mo"))
	if err != nil || len(langs) < 2 {
		t.Fatalf("expected bundled <text-domain>-<locale>.mo files, got %v (%v)", langs, err)
	}
}
