<?php
/**
 * Append-only audit trail for connector requests.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Keeps a bounded ring buffer of connector activity in a non-autoloaded option.
 */
class RPscan_Audit {

	const OPTION   = 'rpscan_connector_audit';
	const MAX_ROWS = 200;

	/**
	 * Record one request outcome.
	 *
	 * @param string $route   Route name.
	 * @param string $outcome allowed|unauthorized|rate_limited|insecure_transport|error.
	 * @param string $detail  Short, non-secret detail.
	 * @return void
	 */
	public static function record( $route, $outcome, $detail = '' ) {
		$rows = get_option( self::OPTION, array() );
		if ( ! is_array( $rows ) ) {
			$rows = array();
		}
		$rows[] = array(
			'time'    => time(),
			'route'   => substr( sanitize_key( $route ), 0, 32 ),
			'outcome' => substr( sanitize_key( $outcome ), 0, 32 ),
			'ip'      => RPscan_Auth::client_ip(),
			'detail'  => substr( sanitize_text_field( $detail ), 0, 120 ),
		);
		if ( count( $rows ) > self::MAX_ROWS ) {
			$rows = array_slice( $rows, -self::MAX_ROWS );
		}
		update_option( self::OPTION, $rows, false );
	}

	/**
	 * Last N audit rows, newest first.
	 *
	 * @param int $limit Number of rows.
	 * @return array
	 */
	public static function recent( $limit = 20 ) {
		$rows = get_option( self::OPTION, array() );
		if ( ! is_array( $rows ) ) {
			return array();
		}
		return array_reverse( array_slice( $rows, -1 * max( 1, (int) $limit ) ) );
	}
}
