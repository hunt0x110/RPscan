package connector_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestAIDisabledIsEnforcedOnTheServer guards the WordPress.org review finding
// that disabling AI only hid a button. Every path that can build a provider
// request must consult the mode first, and the mode must default to disabled.
func TestAIDisabledIsEnforcedOnTheServer(t *testing.T) {
	files := readAll(t, pluginDir(t))
	ai := files["includes/class-rpscan-ai.php"]
	if ai == "" {
		t.Fatal("AI class missing")
	}

	// The master switch exists and fails closed.
	if !strings.Contains(ai, "public static function mode()") {
		t.Fatal("RPscan_AI::mode() must exist: the master switch has to be a real method")
	}
	if !strings.Contains(ai, "return in_array( $mode, array( 'assisted', 'bounded' ), true ) ? $mode : 'disabled';") {
		t.Fatal("an unrecognised mode must fall back to disabled")
	}
	if !strings.Contains(ai, "public static function enabled()") {
		t.Fatal("RPscan_AI::enabled() must exist")
	}
	if !strings.Contains(ai, "public static function consent()") {
		t.Fatal("RPscan_AI::consent() must exist so enabling AI is not treated as consent")
	}

	// test_connection() and triage() must bail out before any HTTP call.
	for _, fn := range []string{"public static function test_connection()", "public static function triage( $scan )"} {
		idx := strings.Index(ai, fn)
		if idx < 0 {
			t.Fatalf("%s missing", fn)
		}
		body := ai[idx:]
		if end := strings.Index(body, "\n\t}\n"); end > 0 {
			body = body[:end]
		}
		gate := strings.Index(body, "self::enabled()")
		http := strings.Index(body, "wp_remote_post(")
		if gate < 0 {
			t.Fatalf("%s must check self::enabled()", fn)
		}
		if http >= 0 && gate > http {
			t.Fatalf("%s checks self::enabled() only after building a request", fn)
		}
	}
	if !strings.Contains(ai, "rpscan_ai_disabled") || !strings.Contains(ai, "rpscan_ai_no_consent") {
		t.Fatal("disabled and unconsented triage need distinct error codes")
	}

	// The admin handlers must not bypass the class-level gate.
	admin := files["includes/class-rpscan-admin.php"]
	if !strings.Contains(admin, "RPscan_AI::enabled()") {
		t.Fatal("the admin handlers must consult the enabled gate themselves")
	}
}

// TestAdminShipsNoInlineAssetBlocks guards the second review finding: the
// stylesheet and scan driver must be real files registered through the enqueue
// API, not printed into every admin page.
func TestAdminShipsNoInlineAssetBlocks(t *testing.T) {
	files := readAll(t, pluginDir(t))
	admin := files["includes/class-rpscan-admin.php"]
	if admin == "" {
		t.Fatal("admin class missing")
	}

	for _, fn := range []string{"styles()", "script()"} {
		if strings.Contains(admin, "private function "+fn) {
			t.Fatalf("inline %s helper must be gone", fn)
		}
	}
	if !strings.Contains(admin, "public function enqueue_assets( $hook )") {
		t.Fatal("enqueue_assets() must exist")
	}
	for _, call := range []string{"wp_enqueue_style(", "wp_enqueue_script(", "wp_localize_script("} {
		if !strings.Contains(admin, call) {
			t.Fatalf("missing %s", call)
		}
	}
	bootstrap := files["rezhunting-security-evidence-connector.php"]
	if !strings.Contains(bootstrap, "'admin_enqueue_scripts'") {
		t.Fatal("the bootstrap must hook admin_enqueue_scripts")
	}

	// The assets must exist and be non-trivial.
	for _, asset := range []string{"assets/css/admin.css", "assets/js/admin.js"} {
		path := filepath.Join(pluginDir(t), filepath.FromSlash(asset))
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("%s missing: %v", asset, err)
		}
		if info.Size() < 512 {
			t.Fatalf("%s looks like a stub (%d bytes)", asset, info.Size())
		}
	}
	js, err := os.ReadFile(filepath.Join(pluginDir(t), "assets", "js", "admin.js"))
	if err != nil {
		t.Fatalf("read admin.js: %v", err)
	}
	if !strings.Contains(string(js), "window.rpscanCfg") {
		t.Fatal("admin.js must take its REST root and nonce from wp_localize_script()")
	}
	if strings.Contains(string(js), "<?php") {
		t.Fatal("admin.js must not contain PHP")
	}

	// Only the self-contained export document may carry a stylesheet.
	for name, body := range files {
		if strings.Contains(name, "class-rpscan-admin.php") {
			continue
		}
		if strings.Contains(body, "<style>") {
			t.Fatalf("%s still prints an inline <style> block", name)
		}
	}
	// Every literal <style> block must live inside html_report(), which produces a
	// standalone downloaded document rather than wp-admin markup. Comment lines are
	// stripped first so prose that *mentions* <style> is not mistaken for markup.
	var code []string
	for _, line := range strings.Split(admin, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") {
			continue
		}
		code = append(code, line)
	}
	stripped := strings.Join(code, "\n")
	report := strings.Index(stripped, "private function html_report(")
	if report < 0 {
		t.Fatal("html_report() missing")
	}
	for i := 0; ; {
		next := strings.Index(stripped[i:], "<style>")
		if next < 0 {
			break
		}
		pos := i + next
		if pos < report {
			t.Fatalf("a <style> block appears before html_report() at offset %d; wp-admin markup must not carry one", pos)
		}
		i = pos + 1
	}
}

// TestFileLocationChecksDoNotAssumeABSPATHIsTheDocumentRoot guards the third
// review finding. A path must be proven inside or outside a resolved web root;
// anything else stays unknown rather than being reported as private.
func TestFileLocationChecksDoNotAssumeABSPATHIsTheDocumentRoot(t *testing.T) {
	files := readAll(t, pluginDir(t))
	scanner := files["includes/class-rpscan-scanner.php"]
	if scanner == "" {
		t.Fatal("scanner class missing")
	}

	if strings.Contains(scanner, "0 === strpos( (string) realpath( $path ), (string) realpath( ABSPATH ) )") {
		t.Fatal("the prefix comparison without a trailing separator must be gone: " +
			"it reports /var/www/html-backup as inside /var/www/html")
	}
	if !strings.Contains(scanner, "private static function exposure( $path )") {
		t.Fatal("the scanner needs a single, tested path-exposure helper")
	}
	for _, want := range []string{"'inside'", "'outside'", "'unknown'", "DOCUMENT_ROOT"} {
		if !strings.Contains(scanner, want) {
			t.Fatalf("exposure() must distinguish %s", want)
		}
	}
	if !strings.Contains(scanner, "DIRECTORY_SEPARATOR;\n\t\t\tif ( 0 === strpos( $real, $root ) )") &&
		!strings.Contains(scanner, "rtrim( $root, DIRECTORY_SEPARATOR ) . DIRECTORY_SEPARATOR") {
		t.Fatal("the containment test must normalise the root with a trailing separator")
	}
	// Only proven states may produce a verdict.
	if !strings.Contains(scanner, "'unknown' === $where['state'] ? 'not_run'") {
		t.Fatal("an unprovable location must be NOT RUN, never PASS or WARN")
	}
}

// TestExternalServicesAreDocumented keeps readme.txt honest about every outbound
// request the code actually makes.
func TestExternalServicesAreDocumented(t *testing.T) {
	readme, err := os.ReadFile(filepath.Join(pluginDir(t), "readme.txt"))
	if err != nil {
		t.Fatalf("readme.txt missing: %v", err)
	}
	body := string(readme)
	if !strings.Contains(body, "== External Services ==") {
		t.Fatal("readme.txt must document external services")
	}

	files := readAll(t, pluginDir(t))
	var used []string
	for name, src := range files {
		for _, host := range []string{
			"api.wordpress.org", "api.openai.com", "api.anthropic.com",
			"generativelanguage.googleapis.com", "api.deepseek.com",
			"openrouter.ai", "api.groq.com", "api.mistral.ai", "api.x.ai",
		} {
			if strings.Contains(src, host) && !contains(used, host) {
				used = append(used, host)
			}
		}
		_ = name
	}
	if len(used) == 0 {
		t.Fatal("expected at least the WordPress.org API hosts in the source")
	}
	for _, host := range used {
		if !strings.Contains(body, host) {
			t.Fatalf("readme.txt does not document the outbound host %s that the code contacts", host)
		}
	}

	// The Privacy section must not promise the opposite of the code.
	if !strings.Contains(body, "AI is off by default") && !strings.Contains(body, "ships disabled") {
		t.Fatal("the Privacy section must state that AI is off by default")
	}
	if strings.Contains(body, "does not query a live vulnerability feed from wp-admin") &&
		!strings.Contains(body, "== External Services ==") {
		t.Fatal("external calls must be disclosed even when they are not a vulnerability feed")
	}
}

func contains(hay []string, needle string) bool {
	for _, h := range hay {
		if h == needle {
			return true
		}
	}
	return false
}
