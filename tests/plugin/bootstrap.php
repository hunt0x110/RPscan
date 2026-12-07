<?php
/**
 * Minimal WordPress shim for the plugin behaviour tests.
 *
 * The WordPress.org review asked for proof of two behaviours that cannot be
 * observed from the admin UI: that a disabled AI mode sends no request, and that
 * file-location results are not claimed without evidence. Both live in classes
 * that only need options, i18n, HTTP and error helpers, so they are loaded here
 * without a full WordPress install. Everything the classes actually call is
 * implemented; nothing is silently tolerated.
 *
 * @package RPscan_Connector_Tests
 */

// The plugin classes bail out unless ABSPATH exists. RPSCAN_TEST_ABSPATH lets the
// harness simulate a WordPress install in a subdirectory of the document root,
// which is the scenario the review asked to prove.
if ( ! defined( 'ABSPATH' ) ) {
	$rpscan_test_abspath = getenv( 'RPSCAN_TEST_ABSPATH' );
	define( 'ABSPATH', ( is_string( $rpscan_test_abspath ) && '' !== $rpscan_test_abspath ) ? rtrim( $rpscan_test_abspath, '/' ) . '/' : __DIR__ . '/' );
}
if ( ! defined( 'AUTH_KEY' ) ) {
	define( 'AUTH_KEY', 'test-auth-key-for-plugin-behaviour-tests-0123456789' );
}
if ( ! defined( 'MINUTE_IN_SECONDS' ) ) {
	define( 'MINUTE_IN_SECONDS', 60 );
}
if ( ! defined( 'HOUR_IN_SECONDS' ) ) {
	define( 'HOUR_IN_SECONDS', 3600 );
}

/** In-memory option store. */
$GLOBALS['wp_options'] = array();
/** Every outbound HTTP call made by the code under test. */
$GLOBALS['wp_http_calls'] = array();
/** Queued responses for wp_remote_post(). */
$GLOBALS['wp_http_queue'] = array();

function get_option( $name, $default = false ) {
	return array_key_exists( $name, $GLOBALS['wp_options'] ) ? $GLOBALS['wp_options'][ $name ] : $default;
}
function update_option( $name, $value, $autoload = null ) {
	$GLOBALS['wp_options'][ $name ] = $value;
	return true;
}
function delete_option( $name ) {
	unset( $GLOBALS['wp_options'][ $name ] );
	return true;
}
function get_site_transient( $name ) {
	return get_option( '__transient_' . $name, false );
}
function set_site_transient( $name, $value, $ttl = 0 ) {
	return update_option( '__transient_' . $name, $value );
}

function __( $text, $domain = 'default' ) {
	return $text;
}
function esc_html__( $text, $domain = 'default' ) {
	return $text;
}
function esc_attr__( $text, $domain = 'default' ) {
	return $text;
}
function esc_html_e( $text, $domain = 'default' ) {
	echo $text;
}
function esc_html( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES );
}
function esc_attr( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES );
}
function esc_url_raw( $url ) {
	return (string) $url;
}
function sanitize_text_field( $text ) {
	return trim( preg_replace( '/[\r\n\t ]+/', ' ', strip_tags( (string) $text ) ) );
}
function sanitize_key( $key ) {
	return preg_replace( '/[^a-z0-9_\-]/', '', strtolower( (string) $key ) );
}
function wp_unslash( $value ) {
	return is_string( $value ) ? stripslashes( $value ) : $value;
}
function wp_json_encode( $data, $flags = 0 ) {
	return json_encode( $data, $flags );
}
function wp_parse_url( $url, $component = -1 ) {
	return -1 === $component ? parse_url( $url ) : parse_url( $url, $component );
}
function add_action( $hook, $callback, $priority = 10, $args = 1 ) {}
function do_action( $hook ) {}
function add_filter( $hook, $callback, $priority = 10, $args = 1 ) {}
function apply_filters( $hook, $value ) {
	return $value;
}
function current_time( $type, $gmt = 0 ) {
	return gmdate( 'Y-m-d H:i:s' );
}
function wp_generate_password( $length = 12, $special = true, $extra = false ) {
	return substr( bin2hex( random_bytes( 64 ) ), 0, $length );
}
function wp_salt( $scheme = 'auth' ) {
	return hash( 'sha256', AUTH_KEY . '|' . $scheme );
}
function get_locale() {
	return 'en_US';
}
function get_bloginfo( $what = '' ) {
	return '7.1.5';
}
function home_url( $path = '' ) {
	return 'https://example.test' . $path;
}
function admin_url( $path = '' ) {
	return 'https://example.test/wp-admin/' . ltrim( $path, '/' );
}
function plugins_url( $path = '', $file = '' ) {
	return 'https://example.test/wp-content/plugins/rezhunting-security-evidence-connector/' . ltrim( $path, '/' );
}
function rest_url( $path = '' ) {
	return 'https://example.test/wp-json/' . ltrim( $path, '/' );
}
function wp_create_nonce( $action = -1 ) {
	return 'test-nonce';
}
function current_user_can( $cap ) {
	return true;
}
function get_current_user_id() {
	return 1;
}
function plugin_dir_path( $file ) {
	return rtrim( dirname( $file ), '/' ) . '/';
}
function plugin_basename( $file ) {
	return basename( dirname( $file ) ) . '/' . basename( $file );
}
function load_textdomain( $domain, $file ) {
	return true;
}
function is_wp_error( $thing ) {
	return $thing instanceof WP_Error;
}

/**
 * Collect every outbound request and return the queued response (or an error),
 * so a test can assert both "was a request made" and "how the caller reacted".
 */
function wp_remote_post( $url, $args = array() ) {
	$GLOBALS['wp_http_calls'][] = array( 'method' => 'POST', 'url' => $url, 'args' => $args );
	if ( ! empty( $GLOBALS['wp_http_queue'] ) ) {
		return array_shift( $GLOBALS['wp_http_queue'] );
	}
	return new WP_Error( 'http_request_failed', 'no queued response' );
}
function wp_remote_get( $url, $args = array() ) {
	$GLOBALS['wp_http_calls'][] = array( 'method' => 'GET', 'url' => $url, 'args' => $args );
	if ( ! empty( $GLOBALS['wp_http_queue'] ) ) {
		return array_shift( $GLOBALS['wp_http_queue'] );
	}
	return new WP_Error( 'http_request_failed', 'no queued response' );
}
function wp_remote_head( $url, $args = array() ) {
	$GLOBALS['wp_http_calls'][] = array( 'method' => 'HEAD', 'url' => $url, 'args' => $args );
	return new WP_Error( 'http_request_failed', 'probe disabled in tests' );
}
function wp_remote_retrieve_response_code( $response ) {
	return is_array( $response ) && isset( $response['code'] ) ? (int) $response['code'] : 0;
}
function wp_remote_retrieve_body( $response ) {
	return is_array( $response ) && isset( $response['body'] ) ? (string) $response['body'] : '';
}
function wp_remote_retrieve_headers( $response ) {
	return is_array( $response ) && isset( $response['headers'] ) ? $response['headers'] : array();
}

if ( ! class_exists( 'WP_Error' ) ) {
	/**
	 * Tiny WP_Error stand-in.
	 */
	class WP_Error {
		private $code;
		private $message;
		public function __construct( $code = '', $message = '' ) {
			$this->code    = $code;
			$this->message = $message;
		}
		public function get_error_code() {
			return $this->code;
		}
		public function get_error_message() {
			return $this->message;
		}
	}
}

require_once __DIR__ . '/../../wordpress-plugin/rezhunting-security-evidence-connector/includes/class-rpscan-ai.php';
require_once __DIR__ . '/../../wordpress-plugin/rezhunting-security-evidence-connector/includes/class-rpscan-auth.php';
require_once __DIR__ . '/../../wordpress-plugin/rezhunting-security-evidence-connector/includes/class-rpscan-scanner.php';

/**
 * Reset the observable state between assertions.
 *
 * @return void
 */
function rpscan_test_reset() {
	$GLOBALS['wp_options']     = array();
	$GLOBALS['wp_http_calls']  = array();
	$GLOBALS['wp_http_queue']  = array();
}
