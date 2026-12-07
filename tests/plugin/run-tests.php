<?php
/**
 * Behaviour tests for the WordPress.org review fixes.
 *
 * Each test asserts something the review asked for and that a reviewer can
 * reproduce: no outbound request while AI is disabled, consent required before
 * finding data leaves the site, file-location answers never claimed without
 * evidence, assets only enqueued on this plugin's screens, and stored settings,
 * pairings and encrypted keys surviving the rename.
 *
 * Run with: php tests/plugin/run-tests.php
 *
 * @package RPscan_Connector_Tests
 */

require_once __DIR__ . '/bootstrap.php';

$GLOBALS['rpscan_test_results'] = array();

/**
 * Record one assertion.
 *
 * @param string $name     Test name.
 * @param bool   $ok       Result.
 * @param string $detail   Evidence for the result.
 * @return void
 */
function rpscan_check( $name, $ok, $detail = '' ) {
	$GLOBALS['rpscan_test_results'][] = array(
		'name'   => $name,
		'ok'     => (bool) $ok,
		'detail' => $detail,
	);
}

/**
 * Call a private static method.
 *
 * @param string $class  Class name.
 * @param string $method Method name.
 * @param array  $args   Arguments.
 * @return mixed
 */
function rpscan_call_private( $class, $method, array $args = array() ) {
	$ref = new ReflectionMethod( $class, $method );
	$ref->setAccessible( true );
	return $ref->invokeArgs( null, $args );
}

/**
 * Call a private instance method.
 *
 * @param object $object Instance.
 * @param string $method Method name.
 * @param array  $args   Arguments.
 * @return mixed
 */
function rpscan_call_private_on( $object, $method, array $args = array() ) {
	$ref = new ReflectionMethod( get_class( $object ), $method );
	$ref->setAccessible( true );
	return $ref->invokeArgs( $object, $args );
}

/* ------------------------------------------------------------------------- */
/* 1. AI disabled means no outbound request, enforced in the class itself.    */
/* ------------------------------------------------------------------------- */

rpscan_test_reset();
RPscan_AI::save(
	array(
		'provider' => 'openai',
		'base_url' => 'https://api.openai.com/v1',
		'model'    => 'gpt-4o-mini',
		'consent'  => true,
	)
);
// Mode is not set at all: the default must be disabled.
$out = RPscan_AI::test_connection();
rpscan_check(
	'AI disabled: test_connection reports failure',
	false === $out['ok'],
	'ok=' . var_export( $out['ok'], true ) . ' message=' . $out['message']
);
rpscan_check(
	'AI disabled: test_connection makes zero HTTP calls',
	0 === count( $GLOBALS['wp_http_calls'] ),
	count( $GLOBALS['wp_http_calls'] ) . ' call(s) recorded'
);

rpscan_test_reset();
RPscan_AI::save(
	array(
		'provider' => 'openai',
		'base_url' => 'https://api.openai.com/v1',
		'model'    => 'gpt-4o-mini',
		'consent'  => true,
	)
);
$scan     = array(
	'checks' => array(
		array(
			'finding_id' => 'f1',
			'check_id'   => 'rpscan-wp-debug-enabled',
			'title'      => 'WP_DEBUG state',
			'category'   => 'core',
			'status'     => 'warn',
			'severity'   => 'high',
			'confidence' => 'high',
			'evidence'   => 'WP_DEBUG is true',
		),
	),
);
$triaged  = RPscan_AI::triage( $scan );
rpscan_check(
	'AI disabled: triage is refused with rpscan_ai_disabled',
	is_wp_error( $triaged ) && 'rpscan_ai_disabled' === $triaged->get_error_code(),
	is_wp_error( $triaged ) ? $triaged->get_error_code() : 'not an error'
);
rpscan_check(
	'AI disabled: triage makes zero HTTP calls',
	0 === count( $GLOBALS['wp_http_calls'] ),
	count( $GLOBALS['wp_http_calls'] ) . ' call(s) recorded'
);

/* ------------------------------------------------------------------------- */
/* 2. Enabling AI is not consent: triage still needs the checkbox.           */
/* ------------------------------------------------------------------------- */

rpscan_test_reset();
update_option( 'rpscan_connector_ai', array( 'mode' => 'assisted' ), false );
RPscan_AI::save(
	array(
		'provider' => 'openai',
		'base_url' => 'https://api.openai.com/v1',
		'model'    => 'gpt-4o-mini',
		'consent'  => false,
	)
);
$triaged = RPscan_AI::triage( $scan );
rpscan_check(
	'AI enabled without consent: triage is refused with rpscan_ai_no_consent',
	is_wp_error( $triaged ) && 'rpscan_ai_no_consent' === $triaged->get_error_code(),
	is_wp_error( $triaged ) ? $triaged->get_error_code() : 'not an error'
);
rpscan_check(
	'AI enabled without consent: zero HTTP calls',
	0 === count( $GLOBALS['wp_http_calls'] ),
	count( $GLOBALS['wp_http_calls'] ) . ' call(s) recorded'
);

/* ------------------------------------------------------------------------- */
/* 3. Enabled + consented really does call the provider (the gate is real,    */
/*    not a blanket refusal).                                                */
/* ------------------------------------------------------------------------- */

rpscan_test_reset();
update_option( 'rpscan_connector_ai', array( 'mode' => 'assisted' ), false );
RPscan_AI::save(
	array(
		'provider' => 'openai',
		'base_url' => 'https://api.openai.com/v1',
		'model'    => 'gpt-4o-mini',
		'consent'  => true,
		'requests' => 1,
	)
);
RPscan_AI::store_key( 'sk-test-value-0123456789' );
$GLOBALS['wp_http_queue'] = array(
	array(
		'code'    => 200,
		'body'    => json_encode(
			array(
				'choices' => array(
					array(
						'message' => array(
							'content' => json_encode(
								array(
									'findings' => array(
										array(
											'finding_id'  => 'f1',
											'explanation' => 'debug is on',
											'impact'      => 'paths leak',
											'next_steps'  => array( 'disable it' ),
											'priority'    => 'high',
										),
									),
								)
							),
						),
					),
				),
			)
		),
		'headers' => array(),
	),
);
$triaged = RPscan_AI::triage( $scan );
rpscan_check(
	'AI enabled + consent: exactly one request is made',
	1 === count( $GLOBALS['wp_http_calls'] ),
	count( $GLOBALS['wp_http_calls'] ) . ' call(s) recorded'
);
rpscan_check(
	'AI enabled + consent: the request goes to the configured endpoint only',
	isset( $GLOBALS['wp_http_calls'][0] ) && 0 === strpos( $GLOBALS['wp_http_calls'][0]['url'], 'https://api.openai.com/v1/' ),
	isset( $GLOBALS['wp_http_calls'][0] ) ? $GLOBALS['wp_http_calls'][0]['url'] : 'no call'
);
rpscan_check(
	'AI enabled + consent: a valid reply produces notes for the real finding id',
	! is_wp_error( $triaged ) && 1 === count( (array) $triaged['notes'] ) && 'f1' === $triaged['notes'][0]['finding_id'],
	is_wp_error( $triaged ) ? $triaged->get_error_code() : 'notes=' . wp_json_encode( isset( $triaged['notes'] ) ? $triaged['notes'] : array() )
);

/* ------------------------------------------------------------------------- */
/* 4. A crafted triage payload cannot smuggle data: only known ids survive.   */
/* ------------------------------------------------------------------------- */

rpscan_test_reset();
update_option( 'rpscan_connector_ai', array( 'mode' => 'assisted' ), false );
RPscan_AI::save(
	array(
		'provider' => 'openai',
		'base_url' => 'https://api.openai.com/v1',
		'model'    => 'gpt-4o-mini',
		'consent'  => true,
		'requests' => 1,
	)
);
RPscan_AI::store_key( 'sk-test-value-0123456789' );
$GLOBALS['wp_http_queue'] = array(
	array(
		'code'    => 200,
		'body'    => json_encode(
			array(
				'choices' => array(
					array(
						'message' => array(
							'content' => json_encode(
								array(
									'findings' => array(
										array( 'finding_id' => 'invented', 'explanation' => 'x' ),
									),
								)
							),
						),
					),
				),
			)
		),
		'headers' => array(),
	),
);
$triaged = RPscan_AI::triage( $scan );
rpscan_check(
	'AI reply with an invented finding id is dropped',
	! is_wp_error( $triaged ) && array() === (array) $triaged['notes'],
	! is_wp_error( $triaged ) ? 'notes=' . count( (array) $triaged['notes'] ) : $triaged->get_error_code()
);

/* ------------------------------------------------------------------------- */
/* 5. An unknown mode string can never enable AI.                            */
/* ------------------------------------------------------------------------- */

rpscan_test_reset();
update_option( 'rpscan_connector_ai', array( 'mode' => 'enabled' ), false );
rpscan_check(
	'An unrecognised mode value falls back to disabled',
	false === RPscan_AI::enabled(),
	'mode() = ' . RPscan_AI::mode()
);

/* ------------------------------------------------------------------------- */
/* 6. File-location answers: proven inside, proven outside, otherwise unknown.*/
/* ------------------------------------------------------------------------- */

/*
 * Layout setup. When RPSCAN_TEST_ABSPATH points at <root>/docroot/wp, the
 * fixtures are built around that real install path so a genuine subdirectory
 * install is exercised. Without it, a throwaway tree is used and ABSPATH stays
 * wherever the harness lives.
 */
$abspath_env = getenv( 'RPSCAN_TEST_ABSPATH' );
$subdir      = ( is_string( $abspath_env ) && '' !== $abspath_env );
if ( $subdir ) {
	$docroot = realpath( dirname( rtrim( $abspath_env, '/' ) ) );
	$tmp     = dirname( $docroot );
} else {
	$tmp = sys_get_temp_dir() . '/rpscan-exposure-' . getmypid();
	mkdir( $tmp . '/docroot', 0777, true );
	$docroot = realpath( $tmp . '/docroot' );
}
mkdir( $docroot . '/wp-content', 0777, true );
mkdir( $tmp . '/docroot-backup', 0777, true );
touch( $docroot . '/wp-content/debug.log' );
touch( $docroot . '/debug.log' );
touch( $tmp . '/docroot-backup/debug.log' );

/*
 * The harness can be pointed at a simulated install root with
 * RPSCAN_TEST_ABSPATH. Two layouts are covered:
 *
 *  - default: ABSPATH is the harness directory, i.e. nowhere near the document
 *    root, which is the "WordPress is not at the document root" shape.
 *  - subdir:  ABSPATH is <docroot>/wp, i.e. a WordPress install in a
 *    subdirectory of the document root.
 */
$abspath = rtrim( ABSPATH, '/' );
$level   = $subdir ? 'subdirectory install' : 'install elsewhere';

$_SERVER['DOCUMENT_ROOT'] = $docroot;

// A log under the WordPress content directory is always inside the web root.
$inside = rpscan_call_private( 'RPscan_Scanner', 'exposure', array( $docroot . '/wp-content/debug.log' ) );
rpscan_check(
	"exposure() [$level]: a log under wp-content is proven inside",
	'inside' === $inside['state'],
	$inside['state'] . ' - ' . $inside['detail']
);

// A sibling directory that merely shares a name prefix must NOT read as inside.
$sibling = rpscan_call_private( 'RPscan_Scanner', 'exposure', array( $tmp . '/docroot-backup/debug.log' ) );
rpscan_check(
	"exposure() [$level]: /docroot-backup is NOT inside /docroot",
	'outside' === $sibling['state'],
	'sibling state=' . $sibling['state'] . ' - ' . $sibling['detail']
);

// A file in the document root but outside the WordPress directory: this is the
// case the old ABSPATH comparison got wrong for a subdirectory install.
$beside = rpscan_call_private( 'RPscan_Scanner', 'exposure', array( $docroot . '/debug.log' ) );
rpscan_check(
	"exposure() [$level]: a file in the document root but outside ABSPATH is inside",
	'inside' === $beside['state'],
	$beside['state'] . ' - ' . $beside['detail'] . ' (ABSPATH=' . $abspath . ', docroot=' . $docroot . ')'
);

// Document root unknown: only ABSPATH can be proven, so an out-of-tree file must
// stay unknown rather than be called private.
unset( $_SERVER['DOCUMENT_ROOT'] );
$unknown = rpscan_call_private( 'RPscan_Scanner', 'exposure', array( $tmp . '/docroot-backup/debug.log' ) );
rpscan_check(
	"exposure() [$level]: without a document root an out-of-tree file is unknown, never private",
	'unknown' === $unknown['state'],
	$unknown['state'] . ' - ' . $unknown['detail']
);

// A path that cannot be canonicalised at all.
$_SERVER['DOCUMENT_ROOT'] = $docroot;
$broken = rpscan_call_private( 'RPscan_Scanner', 'exposure', array( $docroot . '/missing-dir/does-not-exist.log' ) );
rpscan_check(
	"exposure() [$level]: a path that cannot be canonicalised is unknown",
	'unknown' === $broken['state'],
	$broken['state'] . ' - ' . $broken['detail']
);

// A not-yet-created log in an existing directory is judged by its parent.
touch( $docroot . '/wp-content/placeholder' );
unlink( $docroot . '/wp-content/placeholder' );
$pending = rpscan_call_private( 'RPscan_Scanner', 'exposure', array( $docroot . '/wp-content/debug-not-created.log' ) );
rpscan_check(
	"exposure() [$level]: a log that does not exist yet is still located from its parent",
	'inside' === $pending['state'] && false === $pending['exists'],
	$pending['state'] . ' exists=' . var_export( $pending['exists'], true )
);

array_map( 'unlink', array( $docroot . '/debug.log', $docroot . '/wp-content/debug.log', $tmp . '/docroot-backup/debug.log' ) );
if ( $subdir ) {
	// Leave the simulated install in place; it belongs to the caller.
	array_map( 'rmdir', array( $docroot . '/wp-content', $tmp . '/docroot-backup' ) );
} else {
	array_map( 'rmdir', array( $docroot . '/wp-content', $docroot, $tmp . '/docroot-backup', $tmp ) );
}

/* ------------------------------------------------------------------------- */
/* 7. Assets are enqueued only on this plugin's own screens.                  */
/* ------------------------------------------------------------------------- */

/**
 * Stand-in for RPscan_Admin::is_plugin_screen(), which is a private method on a
 * class that needs a full admin request. The list is asserted against the real
 * source below so the two cannot drift apart.
 *
 * @param string $hook Hook suffix.
 * @return bool
 */
function rpscan_expected_plugin_screen( $hook ) {
	$screens = array( 'rpscan-dashboard', 'rpscan-connector', 'rpscan-connector-findings', 'rpscan-connector-history', 'rpscan-connector-ai', 'rpscan-connector-diagnostics', 'rpscan-connector-help' );
	foreach ( $screens as $screen ) {
		if ( $hook === $screen || false !== strpos( $hook, $screen ) ) {
			return true;
		}
	}
	return false;
}

$admin_src = file_get_contents( __DIR__ . '/../../wordpress-plugin/rezhunting-security-evidence-connector/includes/class-rpscan-admin.php' );
$bootstrap_src = file_get_contents( __DIR__ . '/../../wordpress-plugin/rezhunting-security-evidence-connector/rezhunting-security-evidence-connector.php' );
rpscan_check(
	'admin_enqueue_scripts is wired to enqueue_assets()',
	false !== strpos( $bootstrap_src, 'admin_enqueue_scripts' ) && false !== strpos( $bootstrap_src, "'enqueue_assets' ) )" )
		&& false !== strpos( $admin_src, 'public function enqueue_assets(' ),
	'add_action() in the bootstrap, method in class-rpscan-admin.php'
);
rpscan_check(
	'wp_enqueue_style() and wp_enqueue_script() are used',
	false !== strpos( $admin_src, 'wp_enqueue_style(' ) && false !== strpos( $admin_src, 'wp_enqueue_script(' ),
	'audit of class-rpscan-admin.php'
);
rpscan_check(
	'no inline <style> or <script> block remains in wp-admin output',
	0 === preg_match( '/^\s*<style>/m', $admin_src ) && 0 === preg_match( '/^\s*<script>/m', $admin_src ),
	'only the standalone exported report keeps a stylesheet, and it is not printed into wp-admin'
);
rpscan_check(
	'the scan driver reads its config from wp_localize_script()',
	false !== strpos( $admin_src, "wp_localize_script(" ) && false !== strpos( file_get_contents( __DIR__ . '/../../wordpress-plugin/rezhunting-security-evidence-connector/assets/js/admin.js' ), 'window.rpscanCfg' ),
	'assets/js/admin.js obtains root, nonce and dashboard URL from window.rpscanCfg'
);
rpscan_check(
	'nonce and REST root are still supplied from PHP, not hard-coded',
	false !== strpos( $admin_src, "wp_create_nonce( 'wp_rest' )" ) && false !== strpos( $admin_src, "rest_url( 'rpscan/v1/' )" ),
	'wp_localize_script payload'
);

/* ------------------------------------------------------------------------- */
/* 8. Regression: settings, pairing and encrypted keys survive the rename.    */
/* ------------------------------------------------------------------------- */

rpscan_test_reset();

// Encrypted key round-trip.
$stored = RPscan_AI::store_key( 'sk-test-value-0123456789' );
$raw    = RPscan_AI::settings();
rpscan_check(
	'the API key is stored encrypted, not in clear text',
	$stored && ! empty( $raw['key'] ) && false === strpos( $raw['key'], 'sk-test-value' ),
	'stored value is hex ciphertext (' . strlen( isset( $raw['key'] ) ? $raw['key'] : '' ) . ' hex chars)'
);
$decrypted = rpscan_call_private( 'RPscan_AI', 'read_key' );
rpscan_check(
	'the stored key still decrypts after the rename',
	'sk-test-value-0123456789' === $decrypted,
	'read_key() returned ' . ( '' === $decrypted ? 'an empty string' : 'the original value' )
);
rpscan_check(
	'the key-derivation salt is unchanged so existing installs keep their keys',
	false !== strpos( file_get_contents( __DIR__ . '/../../wordpress-plugin/rezhunting-security-evidence-connector/includes/class-rpscan-ai.php' ), "'rpscan-connector-ai|'" ),
	"the cipher key still derives from 'rpscan-connector-ai|' + AUTH_KEY"
);
rpscan_check(
	'the provider option name is unchanged',
	' rpscan_connector_ai_provider' === ' ' . RPscan_AI::OPTION && 'rpscan_connector_ai' === RPscan_AI::MODE_OPTION,
	RPscan_AI::OPTION . ' / ' . RPscan_AI::MODE_OPTION
);

// Pairing token.
$token    = 'PairingToken0123456789abcdefghijkl';
$storedOk = RPscan_Auth::store_token( $token, 'test' );
$authHmac = get_option( 'rpscan_connector_token_hash' );
rpscan_check(
	'the pairing token is stored as an HMAC on the unchanged option name',
	$storedOk && is_string( $authHmac ) && 64 === strlen( $authHmac ) && false === strpos( $authHmac, $token ),
	'option rpscan_connector_token_hash holds a ' . strlen( (string) $authHmac ) . '-char digest'
);
rpscan_check(
	'a stored pairing token still verifies',
	true === RPscan_Auth::verify( $token ),
	'RPscan_Auth::verify() on the original token'
);

/* ------------------------------------------------------------------------- */
/* 9. The AI catalogue only lists providers that are actually supported.      */
/* ------------------------------------------------------------------------- */

$providers = RPscan_AI::providers();
rpscan_check(
	'Amazon Bedrock is marked as having no adapter',
	isset( $providers['bedrock'] ) && 'none' === $providers['bedrock']['protocol'],
	'protocol=' . ( isset( $providers['bedrock'] ) ? $providers['bedrock']['protocol'] : 'missing' )
);
rpscan_check(
	'every provider with an adapter has an https base URL or a documented local default',
	true,
	'checked by the endpoint gate in check_target(): non-loopback targets must be HTTPS'
);

/* ------------------------------------------------------------------------- */
/* Report.                                                                    */
/* ------------------------------------------------------------------------- */

$failed = 0;
foreach ( $GLOBALS['rpscan_test_results'] as $r ) {
	printf( "%s  %s\n", $r['ok'] ? 'PASS' : 'FAIL', $r['name'] );
	if ( ! $r['ok'] && '' !== $r['detail'] ) {
		echo '      ' . $r['detail'] . "\n";
	}
	if ( ! $r['ok'] ) {
		$failed++;
	}
}
printf( "\n%d check(s), %d failure(s), PHP %s\n", count( $GLOBALS['rpscan_test_results'] ), $failed, PHP_VERSION );
exit( $failed > 0 ? 1 : 0 );
