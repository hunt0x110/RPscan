<?php
/**
 * Authenticated dashboard scan controller.
 *
 * The scan engine runs in short slices so the browser can show real progress
 * instead of a frozen request. Authorization never relies on the nonce alone:
 * every call requires the manage_options capability, a valid REST nonce and a
 * per-user rate limit.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * REST endpoints used only by the WordPress admin dashboard.
 */
class RPscan_Scan_REST {

	const NAMESPACE_V1 = 'rpscan/v1';
	const RL_LIMIT     = 120;
	const RL_WINDOW    = 60;

	/**
	 * Register routes.
	 *
	 * @return void
	 */
	public function register_routes() {
		register_rest_route(
			self::NAMESPACE_V1,
			'/admin/scan',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle' ),
				'permission_callback' => array( $this, 'authorize' ),
				'show_in_index'       => false,
				'args'                => array(
					'action' => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'start', 'step', 'cancel', 'status' ),
						'sanitize_callback' => 'sanitize_key',
					),
					'mode'   => array(
						'required'          => false,
						'type'              => 'string',
						'enum'              => array( 'quick', 'full', 'retry' ),
						'sanitize_callback' => 'sanitize_key',
					),
				),
			)
		);
	}

	/**
	 * Capability + nonce + rate limit. Nonce alone is never sufficient.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	public function authorize( $request ) {
		if ( ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
			return new WP_Error( 'rpscan_forbidden', 'You are not allowed to run scans.', array( 'status' => 403 ) );
		}
		$nonce = $request->get_header( 'x_wp_nonce' );
		if ( ! is_string( $nonce ) || ! wp_verify_nonce( $nonce, 'wp_rest' ) ) {
			return new WP_Error( 'rpscan_bad_nonce', 'A valid REST nonce is required.', array( 'status' => 403 ) );
		}
		$key   = 'rpscan_scan_rl_' . get_current_user_id();
		$count = (int) get_transient( $key );
		if ( $count >= self::RL_LIMIT ) {
			return new WP_Error( 'rpscan_rate_limited', 'Too many scan requests; wait a moment.', array( 'status' => 429 ) );
		}
		set_transient( $key, $count + 1, self::RL_WINDOW );
		return true;
	}

	/**
	 * Dispatch one scan action.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public function handle( $request ) {
		$action = (string) $request->get_param( 'action' );
		$out    = array( 'ok' => true );

		switch ( $action ) {
			case 'start':
				$mode = (string) $request->get_param( 'mode' );
				if ( 'retry' === $mode ) {
					$out = RPscan_Scanner::start( 'full', RPscan_Scanner::failed_ids() );
				} else {
					$out = RPscan_Scanner::start( 'quick' === $mode ? 'quick' : 'full' );
				}
				break;
			case 'step':
				$out = RPscan_Scanner::step( RPscan_Scanner::STEP_CHECKS );
				break;
			case 'cancel':
				$out = RPscan_Scanner::cancel();
				break;
			case 'status':
			default:
				$out = RPscan_Scanner::progress();
				break;
		}

		return new WP_REST_Response( $out, 200 );
	}
}
