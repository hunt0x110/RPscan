<?php
/**
 * Plugin Name:       RPscan Connector
 * Plugin URI:        https://github.com/hunt0x110/RPscan
 * Description:       Read-only evidence connector for the RPscan WordPress security scanner. Exposes an authenticated inventory and configuration checks; it never edits files, settings or content.
 * Version:           0.2.1
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            hunt0x110
 * Author URI:        https://github.com/hunt0x110
 * License:           MIT
 * License URI:       https://opensource.org/licenses/MIT
 * Text Domain:       rpscan-connector
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

define( 'RPSCAN_CONNECTOR_VERSION', '0.2.1' );
define( 'RPSCAN_CONNECTOR_FILE', __FILE__ );
define( 'RPSCAN_CONNECTOR_DIR', plugin_dir_path( __FILE__ ) );

require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-auth.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-audit.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-inventory.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-checks.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-rest.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-admin.php';

/**
 * Boot the connector.
 *
 * @return void
 */
function rpscan_connector_boot() {
	$rest = new RPscan_REST();
	add_action( 'rest_api_init', array( $rest, 'register_routes' ) );

	if ( is_admin() ) {
		$admin = new RPscan_Admin();
		add_action( 'admin_menu', array( $admin, 'register_menu' ) );
		add_action( 'admin_post_rpscan_connector_save', array( $admin, 'handle_save' ) );
		add_action( 'admin_post_rpscan_connector_revoke', array( $admin, 'handle_revoke' ) );
	}
}
add_action( 'plugins_loaded', 'rpscan_connector_boot' );

/**
 * Activation only records defaults; it never scans or changes site behaviour.
 *
 * @return void
 */
function rpscan_connector_activate() {
	if ( false === get_option( 'rpscan_connector_created', false ) ) {
		add_option( 'rpscan_connector_created', time(), '', false );
	}
	if ( false === get_option( 'rpscan_connector_audit', false ) ) {
		add_option( 'rpscan_connector_audit', array(), '', false );
	}
}
register_activation_hook( __FILE__, 'rpscan_connector_activate' );

/**
 * Deactivation removes only the transient rate-limit state.
 *
 * @return void
 */
function rpscan_connector_deactivate() {
	delete_transient( 'rpscan_connector_rl' );
}
register_deactivation_hook( __FILE__, 'rpscan_connector_deactivate' );
