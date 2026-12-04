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
	root := filepath.Join("..", "..", "wordpress-plugin", "rpscan-connector")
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
	main := files["rpscan-connector.php"]
	if !strings.Contains(main, "Version:           0.2.1") {
		t.Fatalf("plugin header version must be 0.2.1")
	}
	if !strings.Contains(main, "define( 'RPSCAN_CONNECTOR_VERSION', '0.2.1' );") {
		t.Fatalf("plugin constant version must be 0.2.1")
	}
	if !strings.Contains(main, "defined( 'ABSPATH' ) || exit;") {
		t.Fatalf("plugin must block direct access")
	}
	readme, err := os.ReadFile(filepath.Join(pluginDir(t), "readme.txt"))
	if err != nil {
		t.Fatalf("readme.txt missing: %v", err)
	}
	if !strings.Contains(string(readme), "Stable tag: 0.2.1") {
		t.Fatalf("readme stable tag must be 0.2.1")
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
