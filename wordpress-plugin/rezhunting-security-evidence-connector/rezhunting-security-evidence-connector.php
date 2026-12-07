<?php
/**
 * Plugin Name:       RezHunting Security Evidence Connector
 * Plugin URI:        https://github.com/hunt0x110/RPscan
 * Description:       Read-only WordPress security, health and performance checks with an authenticated evidence connector. It does not modify site files, posts, users or settings owned by other plugins.
 * Version:           0.3.5
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            rezhunting
 * Author URI:        https://profiles.wordpress.org/rezhunting/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       rezhunting-security-evidence-connector
 * Domain Path:       /languages
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

define( 'RPSCAN_CONNECTOR_VERSION', '0.3.5' );
define( 'RPSCAN_CONNECTOR_FILE', __FILE__ );
define( 'RPSCAN_CONNECTOR_DIR', plugin_dir_path( __FILE__ ) );

require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-auth.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-audit.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-inventory.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-checks.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-scanner.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-monitor.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-ai.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-rest.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-scan-rest.php';
require_once RPSCAN_CONNECTOR_DIR . 'includes/class-rpscan-admin.php';

/**
 * Boot the connector.
 *
 * @return void
 */
/**
 * Load the plugin translations and, on RPscan admin pages only, switch the
 * request to the locale the administrator selected for this plugin. The site
 * language itself is never changed.
 *
 * @return void
 */
function rpscan_connector_i18n() {
	$locale = (string) get_option( 'rpscan_connector_locale', 'en_US' );
	$file   = RPSCAN_CONNECTOR_DIR . 'languages/rezhunting-security-evidence-connector-' . $locale . '.mo';
	if ( in_array( $locale, array( 'fa_IR', 'ru_RU' ), true ) && is_readable( $file ) ) {
		// Loading the .mo directly keeps the site language untouched while the
		// plugin pages use the locale the administrator selected.
		load_textdomain( 'rezhunting-security-evidence-connector', $file );
		return;
	}
	// No explicit plugin locale: WordPress loads the catalogue for the site locale
	// automatically because the header declares Domain Path: /languages. Calling
	// load_plugin_textdomain() here as well is redundant since WordPress 4.6 and
	// is reported as discouraged by Plugin Check.
}
add_action( 'init', 'rpscan_connector_i18n' );

/**
 * Whether the selected plugin locale is right-to-left.
 *
 * @return bool
 */
function rpscan_connector_is_rtl() {
	$locale = (string) get_option( 'rpscan_connector_locale', 'en_US' );
	return 'fa_IR' === $locale || ( function_exists( 'is_rtl' ) && is_rtl() );
}
add_action( 'init', 'rpscan_connector_i18n' );

function rpscan_connector_boot() {
	RPscan_Monitor::register_hooks();

	$rest = new RPscan_REST();
	add_action( 'rest_api_init', array( $rest, 'register_routes' ) );

	$scan_rest = new RPscan_Scan_REST();
	add_action( 'rest_api_init', array( $scan_rest, 'register_routes' ) );

	if ( is_admin() ) {
		$admin = new RPscan_Admin();
		add_action( 'admin_menu', array( $admin, 'register_menu' ) );
		add_action( 'admin_enqueue_scripts', array( $admin, 'enqueue_assets' ) );
		add_action( 'admin_post_rpscan_connector_save', array( $admin, 'handle_save' ) );
		add_action( 'admin_post_rpscan_connector_revoke', array( $admin, 'handle_revoke' ) );
		add_action( 'admin_post_rpscan_scan_run', array( $admin, 'handle_scan' ) );
		add_action( 'admin_post_rpscan_export', array( $admin, 'handle_export' ) );
		add_action( 'admin_post_rpscan_triage', array( $admin, 'handle_triage' ) );
		add_action( 'admin_post_rpscan_ai_save', array( $admin, 'handle_ai_save' ) );
		add_action( 'admin_post_rpscan_ai_provider', array( $admin, 'handle_ai_provider' ) );
		add_action( 'admin_post_rpscan_ai_triage', array( $admin, 'handle_ai_triage' ) );
		add_action( 'admin_post_rpscan_ai_notes_clear', array( $admin, 'handle_ai_notes_clear' ) );
		add_action( 'admin_post_rpscan_perf_save', array( $admin, 'handle_perf_save' ) );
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
