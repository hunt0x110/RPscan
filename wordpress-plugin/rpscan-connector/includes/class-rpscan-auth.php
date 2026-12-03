<?php
/**
 * Pairing-token authentication and request throttling.
 *
 * The plugin stores only an HMAC of the token, keyed with the site's own salt.
 * A stolen database dump alone cannot be used to authenticate.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Token verification, HTTPS policy and rate limiting.
 */
class RPscan_Auth {

	const OPTION_HASH  = 'rpscan_connector_token_hash';
	const OPTION_LABEL = 'rpscan_connector_token_label';
	const OPTION_ISSUED = 'rpscan_connector_token_issued';
	const TRANSIENT_RL = 'rpscan_connector_rl';
	const RATE_LIMIT   = 60;
	const RATE_WINDOW  = 60;

	/**
	 * Compute the stored HMAC for a token.
	 *
	 * @param string $token Raw token.
	 * @return string
	 */
	public static function hash_token( $token ) {
		return hash_hmac( 'sha256', $token, wp_salt( 'rpscan_connector' ) );
	}

	/**
	 * Store a new token hash. The raw token is never persisted.
	 *
	 * @param string $token Raw token from the RPscan CLI.
	 * @param string $label Optional label.
	 * @return bool
	 */
	public static function store_token( $token, $label = '' ) {
		$token = trim( (string) $token );
		// 32-128 chars, URL-safe alphabet. Mirrors the Go client's validation.
		if ( ! preg_match( '/^[A-Za-z0-9_-]{32,128}$/', $token ) ) {
			return false;
		}
		update_option( self::OPTION_HASH, self::hash_token( $token ), false );
		update_option( self::OPTION_LABEL, sanitize_text_field( $label ), false );
		update_option( self::OPTION_ISSUED, time(), false );
		return true;
	}

	/**
	 * Whether a token is configured.
	 *
	 * @return bool
	 */
	public static function has_token() {
		$hash = get_option( self::OPTION_HASH, '' );
		return is_string( $hash ) && '' !== $hash;
	}

	/**
	 * Revoke the stored token.
	 *
	 * @return void
	 */
	public static function revoke_token() {
		delete_option( self::OPTION_HASH );
		delete_option( self::OPTION_LABEL );
		delete_option( self::OPTION_ISSUED );
	}

	/**
	 * Extract the bearer token from the request.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return string
	 */
	public static function request_token( $request ) {
		$header = $request->get_header( 'authorization' );
		if ( ! is_string( $header ) || '' === $header ) {
			return '';
		}
		if ( ! preg_match( '/^Bearer\s+(\S+)$/i', trim( $header ), $m ) ) {
			return '';
		}
		return $m[1];
	}

	/**
	 * Compare the presented token with the stored HMAC in constant time.
	 *
	 * @param string $presented Presented token.
	 * @return bool
	 */
	public static function verify( $presented ) {
		$stored = get_option( self::OPTION_HASH, '' );
		if ( ! is_string( $stored ) || '' === $stored ) {
			return false;
		}
		return hash_equals( $stored, self::hash_token( $presented ) );
	}

	/**
	 * Whether plain HTTP is acceptable for this request. Only loopback hosts
	 * may opt in, and only when the site explicitly enables it.
	 *
	 * @return bool
	 */
	public static function transport_allowed() {
		if ( is_ssl() ) {
			return true;
		}
		$allow = (bool) get_option( 'rpscan_connector_allow_insecure_local', false );
		if ( ! $allow ) {
			return false;
		}
		$host = wp_parse_url( home_url(), PHP_URL_HOST );
		return in_array( $host, array( 'localhost', '127.0.0.1', '::1' ), true );
	}

	/**
	 * Fixed-window rate limit per client address.
	 *
	 * @return bool True when the request may proceed.
	 */
	public static function rate_limit_ok() {
		$key   = 'rpscan_connector_rl_' . md5( self::client_ip() );
		$count = (int) get_transient( $key );
		if ( $count >= self::RATE_LIMIT ) {
			return false;
		}
		if ( 0 === $count ) {
			set_transient( $key, 1, self::RATE_WINDOW );
		} else {
			set_transient( $key, $count + 1, self::RATE_WINDOW );
		}
		return true;
	}

	/**
	 * Client IP for rate limiting and audit. Not used for authorization.
	 *
	 * @return string
	 */
	public static function client_ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : 'unknown';
	}
}
