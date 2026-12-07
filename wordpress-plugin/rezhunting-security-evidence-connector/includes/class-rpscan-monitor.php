<?php
/**
 * Component change monitoring.
 *
 * Records the installed component fingerprint at each completed scan and marks
 * plugin/theme/core changes as "needs scan" through WordPress hooks. Nothing
 * runs on a public page: hooks fire on admin/upgrade events, the pending list is
 * a bounded option, and no cron job is scheduled.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Lightweight change marker + baseline.
 */
class RPscan_Monitor {

	const OPT_BASELINE = 'rpscan_connector_baseline';
	const OPT_PENDING  = 'rpscan_connector_pending';
	const OPT_ENABLED  = 'rpscan_connector_monitor';
	const MAX_PENDING  = 20;

	/**
	 * Fingerprint of installed components (slug → version + active flag).
	 *
	 * @return array
	 */
	public static function snapshot() {
		$plugins = array();
		foreach ( (array) get_plugins() as $file => $meta ) {
			$slug = strtolower( str_replace( '_', '-', dirname( $file ) ) );
			if ( '.' === $slug ) { $slug = strtolower( basename( $file, '.php' ) ); }
			$plugins[ $slug ] = array(
				'version' => isset( $meta['Version'] ) ? (string) $meta['Version'] : '',
				'active'  => is_plugin_active( $file ) ? 1 : 0,
			);
		}
		ksort( $plugins );
		$theme = function_exists( 'wp_get_theme' ) ? wp_get_theme() : null;
		return array(
			'core'    => get_bloginfo( 'version' ),
			'plugins' => $plugins,
			'theme'   => array(
				'stylesheet' => (string) get_option( 'stylesheet' ),
				'version'    => $theme ? (string) $theme->get( 'Version' ) : '',
			),
			'time'    => time(),
		);
	}

	/**
	 * Store the current snapshot as the baselines and clear pending markers.
	 *
	 * @return void
	 */
	public static function store_baseline() {
		update_option( self::OPT_BASELINE, self::snapshot(), false );
		delete_option( self::OPT_PENDING );
	}

	/**
	 * Mark a component as changed. Duplicate events collapse into one row.
	 *
	 * @param string $type  plugin|theme|core|content|settings.
	 * @param string $label Human label (slug or title).
	 * @return void
	 */
	public static function mark( $type, $label = '' ) {
		if ( '1' !== (string) get_option( self::OPT_ENABLED, '1' ) ) {
			return;
		}
		$rows = get_option( self::OPT_PENDING, array() );
		if ( ! is_array( $rows ) ) { $rows = array(); }
		$key = sanitize_key( $type ) . ':' . sanitize_key( $label );
		$now = time();
		foreach ( $rows as $i => $row ) {
			if ( $row['key'] === $key ) {
				$rows[ $i ]['time'] = $now;
				$rows[ $i ]['count'] = (int) $row['count'] + 1;
				update_option( self::OPT_PENDING, $rows, false );
				return;
			}
		}
		$rows[] = array(
			'key'   => $key,
			'type'  => sanitize_key( $type ),
			'label' => sanitize_text_field( $label ),
			'time'  => $now,
			'count' => 1,
		);
		if ( count( $rows ) > self::MAX_PENDING ) { $rows = array_slice( $rows, -self::MAX_PENDING ); }
		update_option( self::OPT_PENDING, $rows, false );
	}

	/**
	 * Pending changes, newest first.
	 *
	 * @return array
	 */
	public static function pending() {
		$rows = get_option( self::OPT_PENDING, array() );
		return is_array( $rows ) ? array_reverse( $rows ) : array();
	}

	/**
	 * Whether monitoring is enabled.
	 *
	 * @return bool
	 */
	public static function enabled() {
		return '1' === (string) get_option( self::OPT_ENABLED, '1' );
	}

	/**
	 * Register hooks. Called once on plugins_loaded.
	 *
	 * @return void
	 */
	public static function register_hooks() {
		// Cool-down guard: upgrade hooks fire many times per request batch.
		add_action( 'activated_plugin', function ( $file ) {
			$slug = strtolower( str_replace( '_', '-', dirname( $file ) ) );
			self::mark( 'plugin', '.' === $slug ? basename( $file, '.php' ) : $slug );
		} );
		add_action( 'deactivated_plugin', function ( $file ) {
			$slug = strtolower( str_replace( '_', '-', dirname( $file ) ) );
			self::mark( 'plugin', '.' === $slug ? basename( $file, '.php' ) : $slug );
		} );
		add_action( 'upgrader_process_complete', function ( $upgrader, $options ) {
			if ( ! is_array( $options ) ) { return; }
			$type = isset( $options['type'] ) ? (string) $options['type'] : '';
			if ( 'core' === $type ) { self::mark( 'core', 'wordpress' ); return; }
			if ( in_array( $type, array( 'plugin', 'theme' ), true ) ) {
				foreach ( (array) ( isset( $options['plugins'] ) ? $options['plugins'] : array() ) as $file ) {
					self::mark( 'plugin', strtolower( str_replace( '_', '-', dirname( (string) $file ) ) ) );
				}
				foreach ( (array) ( isset( $options['themes'] ) ? $options['themes'] : array() ) as $theme ) {
					self::mark( 'theme', (string) $theme );
				}
			}
		}, 10, 2 );
		add_action( 'switch_theme', function ( $stylesheet ) {
			self::mark( 'theme', (string) $stylesheet );
		} );
		add_action( 'save_post', function ( $post_id, $post ) {
			if ( wp_is_post_revision( $post_id ) || ( defined( 'DOING_AUTOSAVE' ) && DOING_AUTOSAVE ) ) { return; }
			if ( isset( $post->post_status ) && 'publish' === $post->post_status ) {
				self::mark( 'content', get_post_type( $post_id ) );
			}
		}, 10, 2 );
	}
}
