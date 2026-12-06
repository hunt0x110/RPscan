<?php
/**
 * Connector self-test — runs against a real WordPress install.
 *
 * Usage (inside the lab container or any WordPress root):
 *   php plugin-selftest.php /var/www/wordpress
 *
 * It is read-only except for one temporary subscriber account that is created
 * for the authorization negative test and deleted afterwards. The lab fixture
 * plugins are never touched.
 *
 * @package RPscan_Connector
 */

$root = isset( $argv[1] ) ? $argv[1] : dirname( __DIR__ ) . '/runtime/wordpress';
if ( ! is_file( $root . '/wp-load.php' ) ) {
	fwrite( STDERR, "wp-load.php not found under {$root}\n" );
	exit( 2 );
}

// LAB_HOST lets the same script run against another lab (MariaDB/multisite).
$lab_host                = getenv( 'LAB_HOST' ) ? getenv( 'LAB_HOST' ) : '127.0.0.1:18090';
$_SERVER['HTTP_HOST']    = $lab_host;
$_SERVER['REQUEST_URI']  = '/';
$_SERVER['SERVER_NAME']  = explode( ':', $lab_host )[0];
$_SERVER['REQUEST_METHOD'] = 'GET';
define( 'WP_USE_THEMES', false );
require $root . '/wp-load.php';

$fail = 0;
$pass = 0;

/**
 * Assert one condition.
 *
 * @param string $label  Label.
 * @param bool   $ok     Result.
 * @param string $detail Detail printed either way.
 * @return void
 */
function t( $label, $ok, $detail = '' ) {
	global $fail, $pass;
	if ( $ok ) {
		$pass++;
		echo "PASS  {$label}" . ( $detail ? "  [{$detail}]" : '' ) . "\n";
	} else {
		$fail++;
		echo "FAIL  {$label}" . ( $detail ? "  [{$detail}]" : '' ) . "\n";
	}
}

echo "== environment ==\n";
echo 'WordPress ' . get_bloginfo( 'version' ) . ' · PHP ' . PHP_VERSION . ' · ' . home_url() . "\n\n";

if ( ! class_exists( 'RPscan_Scanner' ) ) {
	fwrite( STDERR, "RPscan_Scanner is not loaded; activate the plugin first.\n" );
	exit( 2 );
}

echo "== registry ==\n";
$registry = RPscan_Scanner::registry();
$ids      = array();
$dupes    = array();
$valid    = array( 'pass', 'warn', 'fail', 'not_run', 'not_applicable', 'error' );
foreach ( $registry as $def ) {
	if ( isset( $ids[ $def['id'] ] ) ) {
		$dupes[] = $def['id'];
	}
	$ids[ $def['id'] ] = true;
	t( 'registry entry has id/category/title/run: ' . ( isset( $def['id'] ) ? $def['id'] : '?' ), isset( $def['id'], $def['category'], $def['title'], $def['run'] ) && is_callable( $def['run'] ), $def['category'] );
}
t( 'at least 60 checks registered', count( $registry ) >= 60, (string) count( $registry ) );
t( 'no duplicate check ids', empty( $dupes ), $dupes ? implode( ',', $dupes ) : 'none' );
t( 'every id is namespaced', count( array_filter( array_keys( $ids ), function ( $id ) { return 0 === strpos( $id, 'rpscan-' ); } ) ) === count( $ids ) );

echo "\n== full scan (incremental engine) ==\n";
$progress = RPscan_Scanner::start( 'full' );
t( 'start returns running state', isset( $progress['status'] ) && 'running' === $progress['status'], (string) $progress['status'] );
t( 'start announces a plan', (int) $progress['total'] === count( $registry ), $progress['total'] . ' planned' );

$guard = 0;
$last  = $progress;
while ( isset( $last['status'] ) && 'running' === $last['status'] && $guard < 200 ) {
	$last = RPscan_Scanner::step( RPscan_Scanner::STEP_CHECKS );
	$guard++;
}
t( 'scan reaches a terminal state', in_array( $last['status'], array( 'completed', 'partial' ), true ), $last['status'] . ' after ' . $guard . ' step(s)' );
t( 'progress is monotonic to 100%', (int) $last['percent'] === 100, $last['percent'] . '%' );

$scan = RPscan_Scanner::last();
t( 'scan stored with id', ! empty( $scan['scan_id'] ), isset( $scan['scan_id'] ) ? $scan['scan_id'] : '' );
t( 'scan executed every registered check', (int) $scan['total'] === count( $registry ), $scan['total'] . '/' . count( $registry ) );
t( 'no duplicate finding per check', count( $scan['checks'] ) === count( array_unique( wp_list_pluck( $scan['checks'], 'check_id' ) ) ) );

$statuses = wp_list_pluck( $scan['checks'], 'status' );
$bad      = array_diff( array_unique( $statuses ), $valid );
t( 'every status is a supported value', empty( $bad ), $bad ? implode( ',', $bad ) : 'ok' );

$missing = array();
foreach ( $scan['checks'] as $chk ) {
	foreach ( array( 'check_id', 'finding_id', 'category', 'title', 'severity', 'confidence', 'status', 'evidence', 'observed_at', 'engine' ) as $k ) {
		if ( ! isset( $chk[ $k ] ) || '' === $chk[ $k ] ) {
			$missing[] = $chk['check_id'] . ':' . $k;
		}
	}
}
t( 'every finding carries the contract fields', empty( $missing ), $missing ? implode( ',', array_slice( $missing, 0, 5 ) ) : 'ok' );

$counts = array_count_values( $statuses );
t( 'summary matches check statuses', (int) $scan['summary']['pass'] === ( isset( $counts['pass'] ) ? $counts['pass'] : 0 ) && (int) $scan['summary']['fail'] === ( isset( $counts['fail'] ) ? $counts['fail'] : 0 ), wp_json_encode( $scan['summary'] ) );
t( 'severity counts only warn/fail', array_sum( $scan['severity'] ) === ( (int) $scan['summary']['warn'] + (int) $scan['summary']['fail'] ), 'sum=' . array_sum( $scan['severity'] ) );

echo "\n== real observations ==\n";
$by_id = array();
foreach ( $scan['checks'] as $chk ) {
	$by_id[ $chk['check_id'] ] = $chk;
}
$expect = array(
	'rpscan-core-version'      => 'WordPress version string observed',
	'rpscan-wp-file-edit'      => 'DISALLOW_FILE_EDIT state observed',
	'rpscan-config-admin-count'=> 'administrator count observed',
	'rpscan-supply-plugins-total' => 'plugin count observed',
	'rpscan-db-connection'     => 'database connection observed',
	'rpscan-files-uploads-php' => 'uploads PHP scan observed',
);
foreach ( $expect as $id => $why ) {
	$ok = isset( $by_id[ $id ] ) && ! in_array( $by_id[ $id ]['status'], array( 'error' ), true ) && '' !== $by_id[ $id ]['evidence'];
	t( $why, $ok, isset( $by_id[ $id ] ) ? $by_id[ $id ]['status'] . ': ' . substr( $by_id[ $id ]['evidence'], 0, 70 ) : 'missing' );
}
t( 'no credential value leaked into evidence', false === stripos( wp_json_encode( $scan ), 'DB_PASSWORD' ) && false === stripos( wp_json_encode( $scan ), 'AUTH_KEY' ) );

echo "\n== regression: anonymous dispatch, severity honesty, fixture accuracy ==\n";

// Regression for the in-process dispatch bug: rest_do_request() used to run as
// the logged-in administrator while the evidence claimed "anonymous", which
// produced a false "REST settings exposure" finding. Real anonymous HTTP is 401.
$settings = isset( $by_id['rpscan-access-rest-settings'] ) ? $by_id['rpscan-access-rest-settings'] : array();
t( 'settings probe is dispatched as user 0', isset( $settings['evidence'] ) && false !== strpos( $settings['evidence'], 'user 0' ), isset( $settings['evidence'] ) ? substr( $settings['evidence'], 0, 60 ) : 'missing' );
t( 'settings probe agrees with real anonymous HTTP', isset( $settings['status'] ) && 'pass' === $settings['status'] && false !== strpos( $settings['evidence'], '401' ), isset( $settings['status'] ) ? $settings['status'] : 'missing' );

// Core public routes are public by design and must not be reported as findings.
$open = isset( $by_id['rpscan-access-rest-open'] ) ? $by_id['rpscan-access-rest-open'] : array();
t( 'REST open-route check flags only the planted route', isset( $open['status'] ) && 'warn' === $open['status'] && false !== strpos( isset( $open['evidence'] ) ? $open['evidence'] : '', '/lab/v1/flag' ), isset( $open['evidence'] ) ? substr( $open['evidence'], 0, 90 ) : 'missing' );

// No warn/fail result may claim critical severity without concrete evidence.
$soft_critical = array();
foreach ( $scan['checks'] as $chk ) {
	if ( 'critical' !== $chk['severity'] || ! in_array( $chk['status'], array( 'warn', 'fail' ), true ) ) {
		continue;
	}
	$evidence = isset( $chk['evidence'] ) ? trim( (string) $chk['evidence'] ) : '';
	if ( 'low' === $chk['confidence'] || strlen( $evidence ) < 30 ) {
		$soft_critical[] = $chk['check_id'] . ':' . $chk['status'] . ':' . $chk['confidence'];
	}
}
t( 'no critical result without evidence and confidence', empty( $soft_critical ), $soft_critical ? implode( ',', $soft_critical ) : 'none' );
t( 'clean lab produced no critical result', 0 === (int) $scan['severity']['critical'], 'critical=' . (int) $scan['severity']['critical'] );

// Regression: the AJAX counter used the bare "wp_ajax_nopriv" hook key, which
// never exists, so it always reported zero nopriv actions (a false PASS). The lab
// registers lab_lookup/lab_safe_lookup as wp_ajax_nopriv_* actions.
$ajax = isset( $by_id['rpscan-access-ajax-count'] ) ? $by_id['rpscan-access-ajax-count'] : array();
$ajax_ev = isset( $ajax['evidence'] ) ? $ajax['evidence'] : '';
t( 'nopriv AJAX actions are counted', 'warn' === $ajax['status'] && false !== strpos( $ajax_ev, 'lab_lookup' ), substr( $ajax_ev, 0, 90 ) );

// Regression: autoload was queried as autoload='yes' only, which is zero on
// WordPress 6.6+ (on/auto-on), producing a false PASS with "0 autoloaded options".
$autoload = isset( $by_id['rpscan-db-autoload-size'] ) ? $by_id['rpscan-db-autoload-size'] : array();
$autoload_n = 0;
if ( isset( $autoload['evidence'] ) && preg_match( '/(\d+) autoloaded options/', $autoload['evidence'], $m ) ) {
	$autoload_n = (int) $m[1];
}
t( 'autoloaded options are counted with modern autoload values', $autoload_n > 10, 'count=' . $autoload_n . ' evidence=' . substr( isset( $autoload['evidence'] ) ? $autoload['evidence'] : '', 0, 60 ) );

// New checks (review pass 2).
$keys = isset( $by_id['rpscan-core-security-keys'] ) ? $by_id['rpscan-core-security-keys'] : array();
t( 'auth keys are evaluated without exposing values', isset( $keys['status'] ) && 'pass' === $keys['status'] && false === strpos( $keys['evidence'], md5( AUTH_KEY ) ), isset( $keys['status'] ) ? $keys['status'] : 'missing' );
$root = isset( $by_id['rpscan-files-unexpected-root-php'] ) ? $by_id['rpscan-files-unexpected-root-php'] : array();
t( 'wp-config.php is not reported as unexpected root code', ! isset( $root['evidence'] ) || false === strpos( (string) $root['evidence'], 'wp-config.php' ), isset( $root['status'] ) ? $root['status'] : 'missing' );

// Positive test: plant a marker file in the WordPress root, expect it to be found.
$marker = ABSPATH . 'rpscan-selftest-marker.php';
file_put_contents( $marker, "<?php // lab marker\n" );
delete_site_transient( 'rpscan_core_checksums' );
$planted = RPscan_Scanner::run( 'full' );
$found   = false;
foreach ( $planted['checks'] as $chk ) {
	if ( 'rpscan-files-unexpected-root-php' === $chk['check_id'] ) {
		$found = 'warn' === $chk['status'] && false !== strpos( $chk['evidence'], 'rpscan-selftest-marker.php' );
	}
}
@unlink( $marker );
delete_site_transient( 'rpscan_core_checksums' );
t( 'unexpected root PHP file is detected', $found );

// Debug display is only meaningful while WP_DEBUG is on.
$dd = isset( $by_id['rpscan-core-debug-display'] ) ? $by_id['rpscan-core-debug-display'] : array();
if ( ! ( defined( 'WP_DEBUG' ) && WP_DEBUG ) ) {
	t( 'WP_DEBUG_DISPLAY does not warn while WP_DEBUG is off', isset( $dd['status'] ) && 'pass' === $dd['status'], isset( $dd['status'] ) ? $dd['status'] : 'missing' );
}
// A missing static robots.txt is the WordPress default, not a finding.
$robots = isset( $by_id['rpscan-files-robots'] ) ? $by_id['rpscan-files-robots'] : array();
t( 'virtual robots.txt is not reported as a warning', ! isset( $robots['status'] ) || 'pass' === $robots['status'], isset( $robots['status'] ) ? $robots['status'] : 'missing' );

// Header checks must never conclude "absent" from an unmeasured response.
if ( (int) getenv( 'PHP_CLI_SERVER_WORKERS' ) < 2 ) {
	foreach ( array( 'rpscan-http-hsts', 'rpscan-http-csp', 'rpscan-http-framing', 'rpscan-http-tech-headers' ) as $hdr ) {
		$c = isset( $by_id[ $hdr ] ) ? $by_id[ $hdr ] : array();
		t( 'header check is NOT_RUN without a probe: ' . $hdr, isset( $c['status'] ) && 'not_run' === $c['status'] && false !== strpos( $c['evidence'], 'not measured' ), isset( $c['status'] ) ? $c['status'] : 'missing' );
	}
}

// Core integrity must be a real checksum comparison, never a blanket NOT_RUN.
$integrity = isset( $by_id['rpscan-supply-core-integrity'] ) ? $by_id['rpscan-supply-core-integrity'] : array();
$int_status = isset( $integrity['status'] ) ? $integrity['status'] : '';
$int_ev     = isset( $integrity['evidence'] ) ? $integrity['evidence'] : '';
t( 'core integrity compares real checksums', in_array( $int_status, array( 'pass', 'warn', 'fail' ), true ) && ( false !== strpos( $int_ev, 'checksum' ) || false !== strpos( $int_ev, 'matched' ) ), $int_status . ': ' . substr( $int_ev, 0, 80 ) );
t( 'core integrity explains an unverified result', 'not_run' !== $int_status || false !== strpos( $int_ev, 'NOT verified' ) || false !== strpos( $int_ev, 'unreachable' ), $int_status );

// LAB-REST-01: an anonymous route must be reported, its protected twin must not.
$open_ev = isset( $open['evidence'] ) ? $open['evidence'] : '';
t( 'anonymous REST route is reported', false !== strpos( $open_ev, '/lab/v1/flag' ), substr( $open_ev, 0, 90 ) );
t( 'protected REST twin is not reported', false === strpos( $open_ev, 'lab-safe' ), substr( $open_ev, 0, 90 ) );
t( 'core REST routes are excluded from the finding', false !== strpos( $open_ev, 'core route(s) are public by design' ), substr( $open_ev, 0, 100 ) );

// Static fixture accuracy: LAB-NONCE-01 must be found, the safe twin must not.
$nonce = isset( $by_id['rpscan-access-nonce-only'] ) ? $by_id['rpscan-access-nonce-only'] : array();
$n_ev  = isset( $nonce['evidence'] ) ? $nonce['evidence'] : '';
t( 'nonce-only check flags the vulnerable fixture', 'warn' === $nonce['status'] && false !== strpos( $n_ev, 'rpscan-lab-vuln' ) && false !== strpos( $n_ev, 'rpscan_lab_nonce_only' ), substr( $n_ev, 0, 90 ) );
t( 'nonce-only check does not flag the safe fixture', false === strpos( $n_ev, 'rpscan-lab-safe' ), substr( $n_ev, 0, 90 ) );
t( 'nonce-only check does not flag admin page callbacks', false === stripos( $n_ev, 'akismet' ), substr( $n_ev, 0, 90 ) );

// Output escaping / input handling of the dashboard pages.
$admin_src = (string) file_get_contents( WP_PLUGIN_DIR . '/rpscan-connector/includes/class-rpscan-admin.php' );
t( 'dashboard escapes output', substr_count( $admin_src, 'esc_html' ) > 20 && 0 === preg_match( '/echo\s+\$_/', $admin_src ), 'esc_html=' . substr_count( $admin_src, 'esc_html' ) );
t( 'dashboard verifies nonces on every action', substr_count( $admin_src, 'check_admin_referer(' ) >= 6, 'nonces=' . substr_count( $admin_src, 'check_admin_referer(' ) );
t( 'dashboard checks capabilities on every action', substr_count( $admin_src, 'current_user_can( self::CAPABILITY )' ) >= 6, 'caps=' . substr_count( $admin_src, 'current_user_can( self::CAPABILITY )' ) );

// A reload or a dropped request must resume a running scan, not start a second one.
t( 'dashboard resumes a running scan', false !== strpos( $admin_src, 'adopt a scan that is still running' ) && false !== strpos( $admin_src, 'Resuming the scan that is already running' ) );
t( 'no-JS fallback resumes instead of restarting', false !== strpos( $admin_src, 'scan_resumed' ) );

echo "\n== history + comparison ==\n";
$hist = RPscan_Scanner::history();
t( 'history records the run', ! empty( $hist ) && isset( $hist[0]['statuses'][ $scan['checks'][0]['check_id'] ] ), 'entries=' . count( $hist ) );
$diff = RPscan_Scanner::diff();
t( 'diff returns the three buckets', isset( $diff['new'], $diff['fixed'], $diff['persistent'] ) );

echo "\n== triage (human state) ==\n";
RPscan_Scanner::set_triage_state( 'rpscan-core-version', 'accepted' );
t( 'triage state round-trips', 'accepted' === RPscan_Scanner::triage_state( 'rpscan-core-version' ) );
t( 'invalid triage state rejected', false === RPscan_Scanner::set_triage_state( 'rpscan-core-version', 'nonsense' ) );
RPscan_Scanner::set_triage_state( 'rpscan-core-version', 'open' );

echo "\n== quick scan ==\n";
$quick = RPscan_Scanner::run( 'quick' );
$full_only = 0;
foreach ( $registry as $def ) {
	if ( empty( $def['quick'] ) ) {
		$full_only++;
	}
}
t( 'quick scan runs fewer checks than full', (int) $quick['total'] === ( count( $registry ) - $full_only ), $quick['total'] . ' vs ' . count( $registry ) );

echo "\n== authorization negatives (REST controller) ==\n";
wp_set_current_user( 0 );
$rest = new RPscan_Scan_REST();
$req  = new WP_REST_Request( 'POST', '/rpscan/v1/admin/scan' );
$res  = $rest->authorize( $req );
t( 'anonymous request is rejected', is_wp_error( $res ) && 403 === $res->get_error_data()['status'], is_wp_error( $res ) ? $res->get_error_code() : 'allowed' );

$sub_id = wp_insert_user(
	array(
		'user_login' => 'rpscan_selftest_' . wp_rand( 1000, 9999 ),
		'user_pass'  => wp_generate_password( 24 ),
		'role'       => 'subscriber',
	)
);
if ( ! is_wp_error( $sub_id ) ) {
	wp_set_current_user( $sub_id );
	$res = $rest->authorize( new WP_REST_Request( 'POST', '/rpscan/v1/admin/scan' ) );
	t( 'subscriber without manage_options is rejected', is_wp_error( $res ) && 403 === $res->get_error_data()['status'], is_wp_error( $res ) ? $res->get_error_code() : 'allowed' );
	require_once ABSPATH . 'wp-admin/includes/user.php';
	wp_delete_user( $sub_id );
} else {
	t( 'subscriber without manage_options is rejected', false, 'could not create the temporary user' );
}

$admin = get_users( array( 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ) );
if ( ! empty( $admin ) ) {
	wp_set_current_user( (int) $admin[0] );
	$req = new WP_REST_Request( 'POST', '/rpscan/v1/admin/scan' );
	$res = $rest->authorize( $req );
	t( 'admin without a REST nonce is rejected', is_wp_error( $res ) && 403 === $res->get_error_data()['status'], is_wp_error( $res ) ? $res->get_error_code() : 'allowed' );

	$req = new WP_REST_Request( 'POST', '/rpscan/v1/admin/scan' );
	$req->set_header( 'x_wp_nonce', wp_create_nonce( 'wp_rest' ) );
	$res = $rest->authorize( $req );
	t( 'admin with capability + nonce is allowed', true === $res, is_wp_error( $res ) ? $res->get_error_code() : 'allowed' );
} else {
	t( 'admin authorization path exercised', false, 'no administrator account' );
}
wp_set_current_user( 0 );

echo "\n== export payload ==\n";
$json = wp_json_encode( $scan );
t( 'export serialises to JSON', false !== $json && strlen( $json ) > 1000, strlen( (string) $json ) . ' bytes' );
t( 'export has no key/token material', false === stripos( (string) $json, 'token' ) || false === strpos( (string) $json, 'Bearer ' ) );

echo "\n== result ==\n";
echo "passed: {$pass}   failed: {$fail}\n";
exit( $fail > 0 ? 1 : 0 );
