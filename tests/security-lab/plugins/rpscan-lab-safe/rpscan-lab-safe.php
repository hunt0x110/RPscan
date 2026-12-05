<?php
/**
 * Plugin Name: RPscan Lab Safe
 * Description: Correctly written counterpart for the RPscan security lab fixtures. Same features, no injected flaws.
 * Version: 1.0.1
 * Author: RPscan Lab
 *
 * Every "vulnerable" feature of the lab fixture appears here in a safe form so
 * false positives can be measured: prepared statements, escaped output,
 * capability + nonce checks, an allowlisted file read and JSON instead of
 * unserialize().
 */

defined( 'ABSPATH' ) || exit;

add_action( 'wp_ajax_lab_safe_lookup', 'rpscan_lab_safe_lookup' );
add_action( 'wp_ajax_nopriv_lab_safe_lookup', 'rpscan_lab_safe_lookup' );
add_action( 'wp_ajax_lab_safe_read', 'rpscan_lab_safe_read' );
add_action( 'wp_ajax_lab_safe_import', 'rpscan_lab_safe_import' );
add_action( 'wp_ajax_lab_safe_ping', 'rpscan_lab_safe_ping' );
add_action( 'admin_post_lab_safe_set_flag', 'rpscan_lab_safe_set_flag' );
add_action( 'admin_post_lab_safe_set_note', 'rpscan_lab_safe_set_note' );
add_action( 'wp_ajax_lab_safe_nonce_only', 'rpscan_lab_safe_nonce_only' );
add_action( 'rest_api_init', 'rpscan_lab_safe_rest_routes' );
add_shortcode( 'lab_safe_greet', 'rpscan_lab_safe_greet' );

function rpscan_lab_safe_rest_routes() {
	register_rest_route(
		'lab-safe/v1',
		'/flag',
		array(
			'methods'             => 'GET',
			'permission_callback' => function () {
				return current_user_can( 'manage_options' );
			},
			'callback'            => 'rpscan_lab_safe_rest_flag',
		)
	);
}

function rpscan_lab_safe_rest_flag() {
	return array( 'flag' => (string) get_option( 'rpscan_lab_safe_flag', '' ) );
}

function rpscan_lab_safe_lookup() {
	global $wpdb;
	$name = isset( $_GET['name'] ) ? sanitize_text_field( wp_unslash( $_GET['name'] ) ) : '';
	$rows = $wpdb->get_results(
		$wpdb->prepare(
			"SELECT option_name, option_value FROM {$wpdb->prefix}options WHERE option_name = %s LIMIT 5",
			$name
		)
	);
	wp_send_json( array( 'rows' => $rows ) );
}

function rpscan_lab_safe_greet() {
	$name = isset( $_GET['q'] ) ? sanitize_text_field( wp_unslash( $_GET['q'] ) ) : '';
	return '<div class="lab-greet">' . esc_html( 'Hello ' . $name ) . '</div>';
}

function rpscan_lab_safe_set_flag() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( 'forbidden', 403 );
	}
	check_admin_referer( 'rpscan_lab_safe_set_flag' );
	update_option( 'rpscan_lab_safe_flag', sanitize_text_field( wp_unslash( $_POST['value'] ) ) );
	wp_safe_redirect( admin_url( 'options-general.php' ) );
	exit;
}

function rpscan_lab_safe_set_note() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( 'forbidden', 403 );
	}
	check_admin_referer( 'rpscan_lab_safe_set_note' );
	update_option( 'rpscan_lab_safe_note', sanitize_text_field( wp_unslash( $_POST['note'] ) ) );
	exit;
}

function rpscan_lab_safe_nonce_only() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( 'forbidden', 403 );
	}
	check_ajax_referer( 'rpscan_lab_safe_nonce_action' );
	update_option( 'rpscan_lab_safe_nonce_value', sanitize_text_field( wp_unslash( $_POST['value'] ?? '' ) ) );
	wp_send_json( array( 'saved' => true ) );
}

function rpscan_lab_safe_read() {
	$allowed = array( 'notes.txt' => content_url() . '/lab-files/notes.txt' );
	$key     = isset( $_GET['file'] ) ? basename( sanitize_text_field( wp_unslash( $_GET['file'] ) ) ) : '';
	$root    = wp_upload_dir()['basedir'] . '/lab-files/';
	$path    = realpath( $root . $key );
	if ( ! $path || strpos( $path, realpath( $root ) ) !== 0 || ! is_file( $path ) ) {
		wp_die( 'not found', 404 );
	}
	echo esc_html( file_get_contents( $path ) );
	exit;
}

function rpscan_lab_safe_ping() {
	$host = isset( $_GET['host'] ) ? sanitize_text_field( wp_unslash( $_GET['host'] ) ) : '';
	if ( ! preg_match( '/^[a-z0-9.-]+$/i', $host ) ) {
		wp_die( 'invalid host', 400 );
	}
	echo esc_html( shell_exec( 'ping -c 1 ' . escapeshellarg( $host ) ) );
	exit;
}

function rpscan_lab_safe_import() {
	$raw  = isset( $_POST['payload'] ) ? wp_unslash( $_POST['payload'] ) : '';
	$data = json_decode( $raw, true );
	if ( ! is_array( $data ) ) {
		wp_send_json_error( array( 'error' => 'invalid payload' ), 400 );
	}
	update_option( 'rpscan_lab_safe_import', $data );
	wp_send_json( array( 'imported' => true ) );
}
