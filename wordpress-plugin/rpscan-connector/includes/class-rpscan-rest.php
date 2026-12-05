<?php
/**
 * Authenticated, read-only REST surface.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Registers the connector routes.
 */
class RPscan_REST {

	const NAMESPACE_V1 = 'rpscan/v1';

	/**
	 * Register routes. Every route is GET, authenticated and never in the index.
	 *
	 * @return void
	 */
	public function register_routes() {
		$routes = array(
			'ping'      => array( $this, 'ping' ),
			'inventory' => array( $this, 'inventory' ),
			'checks'    => array( $this, 'checks' ),
			'scan'      => array( $this, 'scan' ),
		);
		foreach ( $routes as $name => $callback ) {
			register_rest_route(
				self::NAMESPACE_V1,
				'/' . $name,
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => $callback,
					'permission_callback' => array( $this, 'authorize' ),
					'show_in_index'       => false,
					'args'                => array(),
				)
			);
		}
	}

	/**
	 * Authenticate a connector request.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return true|WP_Error
	 */
	public function authorize( $request ) {
		$route = $this->route_name( $request );
		if ( ! RPscan_Auth::transport_allowed() ) {
			RPscan_Audit::record( $route, 'insecure_transport', 'HTTPS required' );
			return new WP_Error( 'rpscan_insecure_transport', 'HTTPS is required for connector requests.', array( 'status' => 403 ) );
		}
		if ( ! RPscan_Auth::rate_limit_ok() ) {
			RPscan_Audit::record( $route, 'rate_limited', 'client exceeded the window' );
			return new WP_Error( 'rpscan_rate_limited', 'Too many connector requests.', array( 'status' => 429 ) );
		}
		$token = RPscan_Auth::request_token( $request );
		if ( '' === $token || ! RPscan_Auth::verify( $token ) ) {
			RPscan_Audit::record( $route, 'unauthorized', 'token missing or invalid' );
			return new WP_Error( 'rpscan_unauthorized', 'A valid pairing token is required.', array( 'status' => 401 ) );
		}
		RPscan_Audit::record( $route, 'allowed', '' );
		return true;
	}

	/**
	 * Route name for audit rows.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return string
	 */
	private function route_name( $request ) {
		$route = $request->get_route();
		$pos   = strrpos( $route, '/' );
		return false === $pos ? $route : substr( $route, $pos + 1 );
	}

	/**
	 * Handshake payload: identity only, no site content.
	 *
	 * @return WP_REST_Response
	 */
	public function ping() {
		return new WP_REST_Response(
			array(
				'plugin_version'    => RPSCAN_CONNECTOR_VERSION,
				'wordpress_version' => get_bloginfo( 'version' ),
				'php_version'       => PHP_VERSION,
				'site_url'          => home_url(),
				'read_only'         => true,
				'server_time'       => gmdate( 'c' ),
			),
			200
		);
	}

	/**
	 * Component inventory.
	 *
	 * @return WP_REST_Response
	 */
	public function inventory() {
		return new WP_REST_Response( RPscan_Inventory::collect(), 200 );
	}

	/**
	 * Configuration checks.
	 *
	 * @return WP_REST_Response
	 */
	public function checks() {
		return new WP_REST_Response( RPscan_Checks::collect(), 200 );
	}

	/**
	 * Last dashboard scan (read-only). Lets CI consume the same report the
	 * WordPress administrator sees, without shell access to the site.
	 *
	 * @return WP_REST_Response
	 */
	public function scan() {
		$scan = RPscan_Scanner::last();
		$inv  = RPscan_Inventory::collect();
		return new WP_REST_Response(
			array(
				'scan'      => $scan,
				'inventory' => $inv,
				'plugin'    => array(
					'plugin_version'    => RPSCAN_CONNECTOR_VERSION,
					'wordpress_version' => get_bloginfo( 'version' ),
					'read_only'         => true,
				),
				'server_time' => gmdate( 'c' ),
			),
			200
		);
	}
}
