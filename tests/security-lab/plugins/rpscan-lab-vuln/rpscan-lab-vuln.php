<?php
/**
 * Plugin Name: RPscan Lab Vulnerable
 * Description: Intentionally vulnerable fixture for the RPscan security lab. Local loopback only. Never install on a public site.
 * Version: 1.0.0
 * Author: RPscan Lab
 *
 * Finding map (ground truth for the lab):
 *   LAB-SQLI-01   admin-ajax `lab_lookup` concatenates $_GET['name'] into SQL
 *   LAB-XSS-01    shortcode [lab_greet] echoes $_GET['q'] unescaped
 *   LAB-AC-01     admin-post `lab_set_flag` writes an option with no capability
 *                 check and no nonce
 *   LAB-LFI-01    admin-ajax `lab_read` reads $_GET['file'] without an allowlist
 *   LAB-DESER-01  admin-ajax `lab_import` unserializes $_POST['payload']
 *   LAB-NONCE-01  admin-ajax `lab_nonce_only` verifies a nonce but never checks
 *                 a capability, so any logged-in user can change the option
 *   LAB-REST-01   REST route `lab/v1/flag` is registered with __return_true and
 *                 returns an option value to anonymous callers
 */

defined( 'ABSPATH' ) || exit;

add_action( 'wp_ajax_lab_lookup', 'rpscan_lab_lookup' );
add_action( 'wp_ajax_nopriv_lab_lookup', 'rpscan_lab_lookup' );
add_action( 'wp_ajax_lab_read', 'rpscan_lab_read' );
add_action( 'wp_ajax_lab_import', 'rpscan_lab_import' );
add_action( 'wp_ajax_lab_ping', 'rpscan_lab_ping' );
add_action( 'admin_post_lab_set_flag', 'rpscan_lab_set_flag' );
add_action( 'admin_post_lab_set_note', 'rpscan_lab_set_note' );
add_action( 'wp_ajax_lab_nonce_only', 'rpscan_lab_nonce_only' );
add_action( 'rest_api_init', 'rpscan_lab_rest_routes' );
add_shortcode( 'lab_greet', 'rpscan_lab_greet' );

function rpscan_lab_rest_routes() {
	register_rest_route(
		'lab/v1',
		'/flag',
		array(
			'methods'             => 'GET',
			'permission_callback' => '__return_true',
			'callback'            => 'rpscan_lab_rest_flag',
		)
	);
}

function rpscan_lab_rest_flag() {
	return array( 'flag' => (string) get_option( 'rpscan_lab_flag', '' ) );
}

function rpscan_lab_lookup() {
	global $wpdb;
	$name = $_GET['name'];
	$rows = $wpdb->get_results( "SELECT option_name, option_value FROM {$wpdb->prefix}options WHERE option_name = '" . $name . "'" );
	wp_send_json( array( 'rows' => $rows ) );
}

function rpscan_lab_greet() {
	echo '<div class="lab-greet">Hello ' . $_GET['q'] . '</div>';
}

function rpscan_lab_set_flag() {
	update_option( 'rpscan_lab_flag', sanitize_text_field( wp_unslash( $_POST['value'] ) ) );
	wp_safe_redirect( admin_url( 'options-general.php' ) );
	exit;
}

function rpscan_lab_set_note() {
	if ( ! current_user_can( 'manage_options' ) ) {
		wp_die( 'forbidden', 403 );
	}
	update_option( 'rpscan_lab_note', sanitize_text_field( wp_unslash( $_POST['note'] ) ) );
	exit;
}

function rpscan_lab_nonce_only() {
	check_ajax_referer( 'lab_nonce_action' );
	update_option( 'rpscan_lab_nonce_value', sanitize_text_field( wp_unslash( $_POST['value'] ?? '' ) ) );
	wp_send_json( array( 'saved' => true ) );
}

function rpscan_lab_read() {
	$path = $_GET['file'];
	echo file_get_contents( $path );
	exit;
}

function rpscan_lab_ping() {
	$host = $_GET['host'];
	echo shell_exec( 'ping -c 1 ' . $host );
	exit;
}

function rpscan_lab_import() {
	$data = unserialize( $_POST['payload'] );
	update_option( 'rpscan_lab_import', $data );
	wp_send_json( array( 'imported' => true ) );
}
