<?php
/**
 * Read-only component inventory.
 *
 * Uses WordPress's own APIs only. No file contents, database rows, user records
 * or secrets are collected.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Collects core/plugin/theme metadata.
 */
class RPscan_Inventory {

	/**
	 * Build the inventory payload.
	 *
	 * @return array
	 */
	public static function collect() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$plugins  = self::plugins();
		$themes   = self::themes();
		$payload  = array(
			'wordpress_version' => get_bloginfo( 'version' ),
			'php_version'       => PHP_VERSION,
			'server'            => isset( $_SERVER['SERVER_SOFTWARE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) : '',
			'plugins'           => $plugins,
			'themes'            => $themes,
			'generated_at'      => gmdate( 'c' ),
			'limitations'       => array(
				'Inventory is what WordPress reports about itself; files are not read.',
				'Plugin versions are only as accurate as plugin headers.',
				'Premium and custom components have no directory metadata to compare against.',
			),
		);
		return $payload;
	}

	/**
	 * Installed plugins with active state and update availability.
	 *
	 * @return array
	 */
	private static function plugins() {
		$all     = get_plugins();
		$active  = (array) get_option( 'active_plugins', array() );
		$updates = get_site_transient( 'update_plugins' );
		$out     = array();
		foreach ( $all as $file => $data ) {
			$slug = dirname( $file );
			if ( '.' === $slug || '' === $slug ) {
				$slug = basename( $file, '.php' );
			}
			$update = false;
			if ( is_object( $updates ) && isset( $updates->response[ $file ] ) ) {
				$update = true;
			}
			$out[] = array(
				'type'             => 'plugin',
				'slug'             => sanitize_text_field( $slug ),
				'name'             => sanitize_text_field( $data['Name'] ),
				'version'          => sanitize_text_field( $data['Version'] ),
				'active'           => in_array( $file, $active, true ),
				'update_available' => $update,
			);
		}
		return $out;
	}

	/**
	 * Installed themes with active state.
	 *
	 * @return array
	 */
	private static function themes() {
		$out    = array();
		$active = get_stylesheet();
		foreach ( wp_get_themes() as $slug => $theme ) {
			$out[] = array(
				'type'             => 'theme',
				'slug'             => sanitize_text_field( $slug ),
				'name'             => sanitize_text_field( $theme->get( 'Name' ) ),
				'version'          => sanitize_text_field( $theme->get( 'Version' ) ),
				'active'           => ( $slug === $active ),
				'update_available' => false,
			);
		}
		return $out;
	}
}
