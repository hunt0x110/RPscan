<?php
/**
 * Read-only configuration checks.
 *
 * Every check reports what WordPress can see about itself. Nothing is changed
 * and no credential or secret value is included in the evidence.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Configuration observations for the RPscan CLI.
 */
class RPscan_Checks {

	/**
	 * Run every check.
	 *
	 * @return array
	 */
	public static function collect() {
		return array(
			'generated_at' => gmdate( 'c' ),
			'checks'       => array(
				self::wp_debug(),
				self::file_edit(),
				self::xmlrpc(),
				self::rest_users(),
			),
			'limitations'  => array(
				'These are configuration observations, not vulnerability confirmations.',
				'A passing check does not prove the site is safe; other layers were not examined.',
				'REST user enumeration is evaluated by an in-process anonymous dispatch of /wp/v2/users; server-level rules outside WordPress are not visible.',
			),
		);
	}

	/**
	 * WP_DEBUG exposes stack traces and paths when it is enabled.
	 *
	 * @return array
	 */
	private static function wp_debug() {
		$on = defined( 'WP_DEBUG' ) && WP_DEBUG;
		return array(
			'id'          => 'rpscan-wp-debug-enabled',
			'category'    => 'misconfiguration',
			'status'      => $on ? 'warn' : 'pass',
			'title'       => 'WP_DEBUG state',
			'evidence'    => $on ? 'WP_DEBUG is true in wp-config.php' : 'WP_DEBUG is not enabled',
			'remediation' => $on ? 'Disable WP_DEBUG on production and log errors to a private file.' : '',
			'confidence'  => 'high',
		);
	}

	/**
	 * DISALLOW_FILE_EDIT prevents the built-in PHP editor.
	 *
	 * @return array
	 */
	private static function file_edit() {
		$blocked = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;
		return array(
			'id'          => 'rpscan-wp-file-edit',
			'category'    => 'misconfiguration',
			'status'      => $blocked ? 'pass' : 'warn',
			'title'       => 'Built-in plugin/theme editor',
			'evidence'    => $blocked ? 'DISALLOW_FILE_EDIT is true' : 'DISALLOW_FILE_EDIT is not set, so the admin editor is available',
			'remediation' => $blocked ? '' : 'Set DISALLOW_FILE_EDIT to true in wp-config.php.',
			'confidence'  => 'high',
		);
	}

	/**
	 * XML-RPC stays a common brute-force and pingback surface.
	 *
	 * @return array
	 */
	private static function xmlrpc() {
		$enabled = (bool) apply_filters( 'xmlrpc_enabled', true );
		return array(
			'id'          => 'rpscan-wp-xmlrpc',
			'category'    => 'misconfiguration',
			'status'      => $enabled ? 'warn' : 'pass',
			'title'       => 'XML-RPC availability',
			'evidence'    => $enabled ? 'xmlrpc_enabled filter resolves to true' : 'XML-RPC is disabled by a filter',
			'remediation' => $enabled ? 'Disable XML-RPC if no integration needs it, or restrict it at the edge.' : '',
			'confidence'  => 'medium',
		);
	}

	/**
	 * Probe the users REST route the way an anonymous visitor would.
	 *
	 * @return array
	 */
	private static function rest_users() {
		$base = array(
			'id'          => 'rpscan-wp-rest-users',
			'category'    => 'authentication',
			'title'       => 'REST user enumeration',
			'remediation' => 'Restrict /wp-json/wp/v2/users for anonymous users if author enumeration is not required.',
		);
		// Dispatch the route in-process instead of calling the site over HTTP.
		// A nested HTTP request to the same host deadlocks single-threaded
		// setups (PHP development server, single PHP-FPM worker) and fails
		// behind hosts that block loopback traffic, which would report
		// "unknown" instead of the real permission decision.
		$request = new WP_REST_Request( 'GET', '/wp/v2/users' );
		$request->set_param( 'per_page', 1 );
		$response = rest_do_request( $request );
		if ( is_wp_error( $response ) ) {
			return array_merge(
				$base,
				array(
					'status'     => 'unknown',
					'evidence'   => 'in-process REST dispatch failed: ' . sanitize_text_field( $response->get_error_message() ),
					'confidence' => 'low',
				)
			);
		}
		$code = (int) $response->get_status();
		$body = $response->get_data();
		if ( 200 === $code && is_array( $body ) && ! empty( $body ) ) {
			return array_merge(
				$base,
				array(
					'status'     => 'warn',
					'evidence'   => 'anonymous in-process GET /wp/v2/users returned 200 with user records',
					'confidence' => 'high',
				)
			);
		}
		if ( in_array( $code, array( 401, 403, 404 ), true ) ) {
			return array_merge(
				$base,
				array(
					'status'     => 'pass',
					'evidence'   => 'anonymous in-process GET /wp/v2/users returned HTTP ' . $code,
					'confidence' => 'high',
				)
			);
		}
		return array_merge(
			$base,
			array(
				'status'     => 'unknown',
				'evidence'   => 'unexpected HTTP ' . $code . ' from the in-process users route',
				'confidence' => 'low',
			),
		);
	}
}
