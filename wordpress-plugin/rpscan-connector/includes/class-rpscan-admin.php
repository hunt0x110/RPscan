<?php
/**
 * RPscan Connector admin: dashboard, findings, history, settings, AI, help.
 *
 * Every action re-checks the capability on the server. A nonce is required for
 * state changes but is never treated as authorization on its own. All output is
 * escaped; no token, key or credential is ever rendered.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Admin UI and form handlers.
 */
class RPscan_Admin {

	const CAPABILITY = 'manage_options';
	const PAGE       = 'rpscan-connector';
	const DASH       = 'rpscan-dashboard';
	const FINDINGS   = 'rpscan-connector-findings';
	const HISTORY    = 'rpscan-connector-history';

	const STATUS_LABELS = array(
		'pass'           => 'PASS',
		'warn'           => 'WARN',
		'fail'           => 'FAIL',
		'not_run'        => 'NOT RUN',
		'not_applicable' => 'N/A',
		'error'          => 'ERROR',
	);

	/**
	 * Register menus.
	 *
	 * @return void
	 */
	public function register_menu() {
		add_menu_page(
			__( 'RPscan Security', 'rpscan-connector' ),
			__( 'RPscan', 'rpscan-connector' ),
			self::CAPABILITY,
			self::DASH,
			array( $this, 'render_dashboard' ),
			'dashicons-shield-alt',
			80
		);
		add_submenu_page( self::DASH, __( 'Dashboard', 'rpscan-connector' ), __( 'Dashboard', 'rpscan-connector' ), self::CAPABILITY, self::DASH, array( $this, 'render_dashboard' ) );
		add_submenu_page( self::DASH, __( 'Findings', 'rpscan-connector' ), __( 'Findings', 'rpscan-connector' ), self::CAPABILITY, self::FINDINGS, array( $this, 'render_findings' ) );
		add_submenu_page( self::DASH, __( 'History', 'rpscan-connector' ), __( 'History', 'rpscan-connector' ), self::CAPABILITY, self::HISTORY, array( $this, 'render_history' ) );
		add_submenu_page( self::DASH, __( 'Settings', 'rpscan-connector' ), __( 'Settings', 'rpscan-connector' ), self::CAPABILITY, self::PAGE, array( $this, 'render_settings' ) );
		add_submenu_page( self::DASH, __( 'AI', 'rpscan-connector' ), __( 'AI', 'rpscan-connector' ), self::CAPABILITY, 'rpscan-connector-ai', array( $this, 'render_ai' ) );
		add_submenu_page( self::DASH, __( 'Diagnostics', 'rpscan-connector' ), __( 'Diagnostics', 'rpscan-connector' ), self::CAPABILITY, 'rpscan-connector-diagnostics', array( $this, 'render_diagnostics' ) );
		add_submenu_page( self::DASH, __( 'Help', 'rpscan-connector' ), __( 'Help', 'rpscan-connector' ), self::CAPABILITY, 'rpscan-connector-help', array( $this, 'render_help' ) );

		// Keep the original Settings → RPscan Connector entry working.
		add_options_page(
			__( 'RPscan Connector', 'rpscan-connector' ),
			__( 'RPscan Connector', 'rpscan-connector' ),
			self::CAPABILITY,
			self::PAGE,
			array( $this, 'render_settings' )
		);
	}

	/* --------------------------------------------------------------------- */
	/* Handlers                                                              */
	/* --------------------------------------------------------------------- */

	/**
	 * No-JS fallback: run a scan slice loop inside the request.
	 *
	 * @return void
	 */
	public function handle_scan() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to run a scan.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_scan' );
		$mode  = isset( $_POST['rpscan_mode'] ) ? sanitize_key( wp_unslash( $_POST['rpscan_mode'] ) ) : 'full';
		$state = RPscan_Scanner::progress();
		if ( isset( $state['status'] ) && 'running' === $state['status'] ) {
			// Resume the run that is already in flight instead of starting a second one.
			RPscan_Audit::record( 'admin', 'scan_resumed', (string) $state['done'] . '/' . (string) $state['total'] );
		} elseif ( 'retry' === $mode ) {
			RPscan_Scanner::start( 'full', RPscan_Scanner::failed_ids() );
		} else {
			RPscan_Scanner::start( 'quick' === $mode ? 'quick' : 'full' );
		}
		$guard = 0;
		do {
			$state = RPscan_Scanner::step( 12 );
			$guard++;
		} while ( isset( $state['status'] ) && 'running' === $state['status'] && $guard < 60 );

		RPscan_Audit::record( 'admin', 'scan_run', sanitize_key( $mode ) );
		wp_safe_redirect( add_query_arg( array( 'page' => self::DASH, 'rpscan_notice' => 'scanned' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Export the last scan as JSON or a self-contained HTML report.
	 *
	 * @return void
	 */
	public function handle_export() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to export reports.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_export' );
		$format = isset( $_POST['rpscan_format'] ) ? sanitize_key( wp_unslash( $_POST['rpscan_format'] ) ) : 'json';
		$scan   = RPscan_Scanner::last();
		if ( empty( $scan ) ) {
			$scan = RPscan_Scanner::run( 'quick' );
		}
		RPscan_Audit::record( 'admin', 'report_exported', $format );
		nocache_headers();
		$stamp = gmdate( 'Ymd-His' );
		if ( 'html' === $format ) {
			header( 'Content-Type: text/html; charset=utf-8' );
			header( 'Content-Disposition: attachment; filename="rpscan-connector-' . $stamp . '.html"' );
			echo $this->html_report( $scan ); // phpcs:ignore WordPress.Security.EscapeOutput -- built with escaped fields.
			exit;
		}
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="rpscan-connector-' . $stamp . '.json"' );
		echo wp_json_encode( $scan, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES ); // phpcs:ignore WordPress.Security.EscapeOutput -- JSON document.
		exit;
	}

	/**
	 * Record a human triage decision for one check.
	 *
	 * @return void
	 */
	public function handle_triage() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to change triage state.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_triage' );
		$check = isset( $_POST['rpscan_check'] ) ? sanitize_key( wp_unslash( $_POST['rpscan_check'] ) ) : '';
		$state = isset( $_POST['rpscan_state'] ) ? sanitize_key( wp_unslash( $_POST['rpscan_state'] ) ) : 'open';
		if ( '' !== $check ) {
			RPscan_Scanner::set_triage_state( $check, $state );
			RPscan_Audit::record( 'admin', 'triage', $check . ' → ' . $state );
		}
		wp_safe_redirect( add_query_arg( array( 'page' => self::FINDINGS, 'rpscan_notice' => 'triaged' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Save non-secret AI provider settings (the key stays in the CLI key file).
	 *
	 * @return void
	 */
	public function handle_ai_save() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to change AI settings.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_ai_save' );
		$mode   = isset( $_POST['rpscan_ai_mode'] ) ? sanitize_key( wp_unslash( $_POST['rpscan_ai_mode'] ) ) : 'disabled';
		$mode   = in_array( $mode, array( 'disabled', 'assisted', 'bounded' ), true ) ? $mode : 'disabled';
		$base   = isset( $_POST['rpscan_ai_base'] ) ? esc_url_raw( trim( wp_unslash( $_POST['rpscan_ai_base'] ) ) ) : '';
		$model  = isset( $_POST['rpscan_ai_model'] ) ? sanitize_text_field( wp_unslash( $_POST['rpscan_ai_model'] ) ) : '';
		$reqs   = isset( $_POST['rpscan_ai_requests'] ) ? (int) $_POST['rpscan_ai_requests'] : 4;
		update_option(
			'rpscan_connector_ai',
			array(
				'mode'     => $mode,
				'base_url' => $base,
				'model'    => $model,
				'requests' => max( 1, min( 25, $reqs ) ),
				'updated'  => gmdate( 'c' ),
			),
			false
		);
		RPscan_Audit::record( 'admin', 'ai_settings', $mode );
		wp_safe_redirect( add_query_arg( array( 'page' => 'rpscan-connector-ai', 'rpscan_notice' => 'ai_saved' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Save scan/performance limits.
	 *
	 * @return void
	 */
	public function handle_perf_save() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to change scan settings.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_perf_save' );
		$keep = isset( $_POST['rpscan_keep_history'] ) ? (int) $_POST['rpscan_keep_history'] : 10;
		update_option( 'rpscan_connector_history_limit', max( 1, min( 25, $keep ) ), false );
		$locale = isset( $_POST['rpscan_locale'] ) ? (string) wp_unslash( $_POST['rpscan_locale'] ) : '';
		if ( in_array( $locale, array( 'en_US', 'fa_IR', 'ru_RU' ), true ) ) {
			update_option( 'rpscan_connector_locale', $locale, false );
		}
		update_option( 'rpscan_connector_monitor', isset( $_POST['rpscan_monitor'] ) ? '1' : '0', false );
		RPscan_Audit::record( 'admin', 'scan_settings', (string) $keep );
		wp_safe_redirect( add_query_arg( array( 'page' => self::PAGE, 'rpscan_notice' => 'settings_saved' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Save a pairing token. Only the HMAC is stored.
	 *
	 * @return void
	 */
	public function handle_save() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to change the pairing.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_connector_save' );
		$token = isset( $_POST['rpscan_token'] ) ? trim( (string) wp_unslash( $_POST['rpscan_token'] ) ) : '';
		$label = isset( $_POST['rpscan_label'] ) ? sanitize_text_field( wp_unslash( $_POST['rpscan_label'] ) ) : '';
		$allow = isset( $_POST['rpscan_allow_insecure_local'] ) ? '1' : '0';
		update_option( 'rpscan_connector_allow_insecure_local', '1' === $allow, false );
		$ok   = RPscan_Auth::store_token( $token, $label );
		RPscan_Audit::record( 'admin', $ok ? 'token_stored' : 'token_rejected', '' );
		$args = array( 'page' => self::PAGE, 'rpscan_notice' => $ok ? 'saved' : 'invalid' );
		wp_safe_redirect( add_query_arg( $args, admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Revoke the pairing token.
	 *
	 * @return void
	 */
	public function handle_revoke() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to revoke the pairing.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_connector_revoke' );
		RPscan_Auth::revoke_token();
		RPscan_Audit::record( 'admin', 'token_revoked', '' );
		wp_safe_redirect( add_query_arg( array( 'page' => self::PAGE, 'rpscan_notice' => 'revoked' ), admin_url( 'admin.php' ) ) );
		exit;
	}


	/**
	 * Save, test or delete an AI provider. Capability + nonce, never key echo.
	 *
	 * @return void
	 */
	public function handle_ai_provider() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to change AI settings.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_ai_provider' );
		$op = isset( $_POST['rpscan_ai_op'] ) ? sanitize_key( wp_unslash( $_POST['rpscan_ai_op'] ) ) : 'save';
		$notice = 'ai_saved';
		if ( 'delete' === $op ) {
			RPscan_AI::delete_provider();
			RPscan_Audit::record( 'admin', 'ai_provider_deleted', '' );
			$notice = 'ai_deleted';
		} else {
			$ok = RPscan_AI::save(
				array(
					'provider' => isset( $_POST['rpscan_ai_provider'] ) ? sanitize_key( wp_unslash( $_POST['rpscan_ai_provider'] ) ) : 'custom',
					'base_url' => isset( $_POST['rpscan_ai_base'] ) ? esc_url_raw( wp_unslash( $_POST['rpscan_ai_base'] ) ) : '',
					'model'    => isset( $_POST['rpscan_ai_model'] ) ? sanitize_text_field( wp_unslash( $_POST['rpscan_ai_model'] ) ) : '',
					'timeout'  => isset( $_POST['rpscan_ai_timeout'] ) ? (int) $_POST['rpscan_ai_timeout'] : 30,
					'requests' => isset( $_POST['rpscan_ai_requests'] ) ? (int) $_POST['rpscan_ai_requests'] : 4,
				)
			);
			if ( ! $ok ) {
				$notice = 'ai_invalid';
			}
			$new_key = isset( $_POST['rpscan_ai_key'] ) ? trim( (string) wp_unslash( $_POST['rpscan_ai_key'] ) ) : '';
			if ( '' !== $new_key ) {
				if ( ! RPscan_AI::store_key( $new_key ) ) {
					$notice = 'ai_nocrypto';
				}
			}
			if ( 'test' === $op ) {
				$out = RPscan_AI::test_connection();
				set_transient( 'rpscan_ai_test_' . get_current_user_id(), $out, 120 );
				$notice = $out['ok'] ? 'ai_test_ok' : 'ai_test_fail';
			}
			RPscan_Audit::record( 'admin', 'ai_provider_' . $op, '' );
		}
		wp_safe_redirect( add_query_arg( array( 'page' => 'rpscan-connector-ai', 'rpscan_notice' => $notice ), admin_url( 'admin.php' ) ) );
		exit;
	}


	/**
	 * Run optional AI triage on the last scan. Additive only.
	 *
	 * @return void
	 */
	public function handle_ai_triage() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to run AI triage.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_ai_triage' );
		$scan = RPscan_Scanner::last();
		if ( empty( $scan['checks'] ) ) {
			wp_safe_redirect( add_query_arg( array( 'page' => 'rpscan-connector-ai', 'rpscan_notice' => 'ai_no_scan' ), admin_url( 'admin.php' ) ) );
			exit;
		}
		$out = RPscan_AI::triage( $scan );
		if ( is_wp_error( $out ) ) {
			set_transient( 'rpscan_ai_triage_error_' . get_current_user_id(), $out->get_error_message(), 120 );
			RPscan_Audit::record( 'admin', 'ai_triage_failed', $out->get_error_code() );
			wp_safe_redirect( add_query_arg( array( 'page' => 'rpscan-connector-ai', 'rpscan_notice' => 'ai_triage_failed' ), admin_url( 'admin.php' ) ) );
			exit;
		}
		update_option(
			'rpscan_connector_ai_notes',
			array(
				'scan_id'     => isset( $scan['scan_id'] ) ? $scan['scan_id'] : '',
				'generated_at'=> gmdate( 'c' ),
				'requests'    => (int) $out['requests'],
				'limitations' => $out['limitations'],
				'notes'       => $out['notes'],
			),
			false
		);
		RPscan_Audit::record( 'admin', 'ai_triage', count( $out['notes'] ) . ' note(s)' );
		wp_safe_redirect( add_query_arg( array( 'page' => 'rpscan-connector-ai', 'rpscan_notice' => 'ai_triaged' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/**
	 * Delete stored AI notes (never touches the scan).
	 *
	 * @return void
	 */
	public function handle_ai_notes_clear() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to change AI notes.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_ai_triage' );
		delete_option( 'rpscan_connector_ai_notes' );
		RPscan_Audit::record( 'admin', 'ai_notes_cleared', '' );
		wp_safe_redirect( add_query_arg( array( 'page' => 'rpscan-connector-ai', 'rpscan_notice' => 'ai_notes_cleared' ), admin_url( 'admin.php' ) ) );
		exit;
	}

	/* --------------------------------------------------------------------- */
	/* Presentation helpers                                                  */
	/* --------------------------------------------------------------------- */

	/**
	 * Inline styles. Small, dependency-free, dark-mode and RTL aware.
	 *
	 * @return void
	 */
	private function styles() {
		?>
		<style>
		.rpscan-wrap{max-width:1180px;margin-right:auto}
		.rpscan-wrap *{box-sizing:border-box}
		.rpscan-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px;margin:18px 0}
		.rpscan-card{background:#fff;border:1px solid #dcdcde;border-radius:10px;padding:16px 18px;box-shadow:0 1px 2px rgba(0,0,0,.04)}
		.rpscan-card h2{margin:0 0 6px;font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:#646970}
		.rpscan-card .big{font-size:22px;font-weight:600;line-height:1.2;margin:0}
		.rpscan-card .sub{color:#646970;font-size:12px;margin-top:4px}
		.rpscan-metrics{display:flex;flex-wrap:wrap;gap:22px;margin:8px 0 0;padding:0;list-style:none}
		.rpscan-metrics li{min-width:74px}
		.rpscan-metrics .n{font-size:24px;font-weight:600;line-height:1}
		.rpscan-metrics .l{font-size:11px;text-transform:uppercase;letter-spacing:.04em;color:#646970}
		.rpscan-badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:11px;font-weight:700;letter-spacing:.03em;white-space:nowrap}
		.rpscan-ok{background:#d7f0dd;color:#07552a}.rpscan-warn{background:#fdf0c8;color:#5c3d00}
		.rpscan-fail{background:#fbd5d5;color:#7a1010}.rpscan-muted{background:#e9eaee;color:#40464d}
		.rpscan-info{background:#dbeafe;color:#123f7a}
		.rpscan-actions{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin:12px 0}
		.rpscan-actions form{margin:0}
		.rpscan-table-wrap{overflow-x:auto;background:#fff;border:1px solid #dcdcde;border-radius:10px}
		.rpscan-table{width:100%;border-collapse:collapse;margin:0}
		.rpscan-table th,.rpscan-table td{text-align:left;padding:10px 12px;border-bottom:1px solid #edeef1;vertical-align:top;font-size:13px}
		.rpscan-table thead th{background:#fbfbfc;color:#50575e;font-weight:600;position:sticky;top:0}
		.rpscan-table tr:last-child td{border-bottom:0}
		.rpscan-ev{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#3c434a;word-break:break-word;max-width:420px}
		.rpscan-progress{display:none;margin:16px 0;background:#fff;border:1px solid #dcdcde;border-radius:10px;padding:14px 16px}
		.rpscan-progress.is-on{display:block}
		.rpscan-bar{height:10px;background:#edeef1;border-radius:999px;overflow:hidden;margin:8px 0}
		.rpscan-bar > span{display:block;height:100%;width:0;background:#2271b1;transition:width .25s ease}
		.rpscan-log{margin:10px 0 0;padding:0;list-style:none;font-size:12px;color:#50575e;max-height:160px;overflow:auto}
		.rpscan-log li{padding:2px 0}
		.rpscan-meta{color:#646970;font-size:12px}
		.rpscan-detail dl{display:grid;grid-template-columns:180px 1fr;gap:8px 16px;margin:0}
		.rpscan-detail dt{font-weight:600;color:#50575e}
		.rpscan-detail dd{margin:0}
		.rpscan-filters{display:flex;flex-wrap:wrap;gap:12px;align-items:flex-end;margin:14px 0}
		.rpscan-filters label{display:flex;flex-direction:column;font-size:12px;color:#50575e;gap:4px}
		.rpscan-filters select,.rpscan-filters input{min-width:140px}
		.rpscan-wrap :focus-visible{outline:2px solid #2271b1;outline-offset:2px}
		.rpscan-help code{background:#f0f0f1;padding:1px 5px;border-radius:4px}
		.rpscan-toast{margin:12px 0;padding:10px 14px;border-left:4px solid #2271b1;background:#fff;border-radius:6px;font-size:13px}
		@media (max-width:782px){
			.rpscan-grid{grid-template-columns:1fr}
			.rpscan-detail dl{grid-template-columns:1fr}
			.rpscan-ev{max-width:none}
		}
		.rpscan-theme-toggle{margin-inline-start:auto}
		.rpscan-wrap.rpscan-dark{background:#101214;color:#f0f0f1;padding:18px 20px;border-radius:12px}
		.rpscan-wrap.rpscan-dark h1,.rpscan-wrap.rpscan-dark h2,.rpscan-wrap.rpscan-dark h3,.rpscan-wrap.rpscan-dark p,
		.rpscan-wrap.rpscan-dark li,.rpscan-wrap.rpscan-dark td,.rpscan-wrap.rpscan-dark th,.rpscan-wrap.rpscan-dark dt,
		.rpscan-wrap.rpscan-dark dd,.rpscan-wrap.rpscan-dark label{color:#f0f0f1}
		.rpscan-wrap.rpscan-dark a{color:#72aee6}
		.rpscan-wrap.rpscan-dark .rpscan-card,.rpscan-wrap.rpscan-dark .rpscan-table-wrap,
		.rpscan-wrap.rpscan-dark .rpscan-progress,.rpscan-wrap.rpscan-dark .rpscan-toast{background:#1d2327;border-color:#3c434a;color:#f0f0f1}
		.rpscan-wrap.rpscan-dark .rpscan-table th,.rpscan-wrap.rpscan-dark .rpscan-table td{border-color:#3c434a;color:#f0f0f1}
		.rpscan-wrap.rpscan-dark .rpscan-table thead th{background:#23282d;color:#c3c4c7}
		.rpscan-wrap.rpscan-dark .rpscan-card h2,.rpscan-wrap.rpscan-dark .rpscan-card .sub,
		.rpscan-wrap.rpscan-dark .rpscan-meta,.rpscan-wrap.rpscan-dark .rpscan-log,
		.rpscan-wrap.rpscan-dark .rpscan-filters label{color:#a7aaad}
		.rpscan-wrap.rpscan-dark .rpscan-ev{color:#dcdcde}
		.rpscan-wrap.rpscan-dark code{background:#2c3338;color:#f0f0f1;padding:1px 5px;border-radius:4px}
		.rpscan-wrap.rpscan-dark .button{background:#2c3338;border-color:#4f565c;color:#f0f0f1}
		.rpscan-wrap.rpscan-dark .button-primary{background:#2271b1;border-color:#2271b1;color:#fff}
		.rpscan-wrap.rpscan-dark select,.rpscan-wrap.rpscan-dark input[type=search],.rpscan-wrap.rpscan-dark input[type=text],
		.rpscan-wrap.rpscan-dark input[type=url],.rpscan-wrap.rpscan-dark input[type=number]{background:#2c3338;color:#f0f0f1;border-color:#4f565c}
		[dir=rtl] .rpscan-table th,[dir=rtl] .rpscan-table td{text-align:right}
		[dir=rtl] .rpscan-toast{border-left:0;border-right:4px solid #2271b1}
		@media (prefers-reduced-motion: reduce){.rpscan-bar > span{transition:none}}
		</style>
		<?php
	}

	/**
	 * Minimal scan driver script (no framework, no polling loop leak).
	 *
	 * @return void
	 */
	private function script() {
		$cfg = array(
			'root'  => esc_url_raw( rest_url( 'rpscan/v1/' ) ),
			'nonce' => wp_create_nonce( 'wp_rest' ),
			'dash'  => esc_url_raw( admin_url( 'admin.php?page=' . self::DASH ) ),
		);
		?>
		<script>
		document.addEventListener('DOMContentLoaded', function () {
			var root = document.getElementById('rpscan-scan');
			if (!root) { return; }
			var cfg = <?php echo wp_json_encode( $cfg ); ?>;
			var box = document.getElementById('rpscan-progress');
			var bar = document.getElementById('rpscan-bar-fill');
			var stage = document.getElementById('rpscan-stage');
			var counts = document.getElementById('rpscan-counts');
			var log = document.getElementById('rpscan-log');
			var buttons = root.querySelectorAll('button[data-mode]');
			var cancel = document.getElementById('rpscan-cancel');
			var busy = false;

			function setBusy(state) {
				busy = state;
				buttons.forEach(function (b) { b.disabled = state; });
				if (cancel) { cancel.disabled = !state; }
			}
			function paint(p) {
				box.classList.add('is-on');
				bar.style.width = (p.percent || 0) + '%';
				stage.textContent = p.status === 'running'
					? 'Running ' + (p.done || 0) + ' / ' + (p.total || 0) + ' checks' + (p.current ? ' — ' + p.current : '')
					: 'Scan ' + p.status + ' — ' + (p.done || 0) + ' / ' + (p.total || 0) + ' checks, ' + (p.runtime || 0) + 's';
				if (counts) {
					var c = p.counts || {};
					counts.textContent = 'PASS ' + (c.pass || 0) + ' · WARN ' + (c.warn || 0) + ' · FAIL ' + (c.fail || 0) +
						' · NOT RUN ' + (c.not_run || 0) + ' · N/A ' + (c.not_applicable || 0) + ' · ERROR ' + (c.error || 0);
				}
				if (log && p.recent) {
					log.innerHTML = '';
					p.recent.forEach(function (r) {
						var li = document.createElement('li');
						li.textContent = r.status.toUpperCase() + ' · ' + r.title + ' (' + r.id + ')';
						log.appendChild(li);
					});
				}
			}
			function call(action, mode) {
				return fetch(cfg.root + 'admin/scan', {
					method: 'POST',
					credentials: 'same-origin',
					headers: { 'Content-Type': 'application/json', 'X-WP-Nonce': cfg.nonce },
					body: JSON.stringify({ action: action, mode: mode || '' })
				}).then(function (r) {
					if (!r.ok) { throw new Error('HTTP ' + r.status); }
					return r.json();
				});
			}
			// Resume-safe stepping: a running scan lives in a WordPress option, so a
			// reload, a lost tab or a dropped request only needs to keep stepping.
			function stepLoop() {
				var tick = function () {
					call('step').then(function (next) {
						paint(next);
						if (next.status === 'running') { setTimeout(tick, 120); return; }
						setBusy(false);
						stage.textContent += ' — reloading results…';
						setTimeout(function () { window.location.href = cfg.dash; }, 900);
					}).catch(function (e) {
						stage.textContent = 'Scan stopped: ' + e.message + ' — reload to resume';
						setBusy(false);
					});
				};
				setTimeout(tick, 60);
			}
			function run(mode) {
				if (busy) { return; }
				setBusy(true);
				call('start', mode).then(function (p) {
					paint(p);
					if (p.status === 'busy') {
						// Another tab (or a reload) owns the run: resume it instead of starting a second one.
						stage.textContent = 'Resuming the scan that is already running…';
						stepLoop();
						return;
					}
					stepLoop();
				}).catch(function (e) {
					stage.textContent = 'Could not start the scan: ' + e.message;
					setBusy(false);
				});
			}
			buttons.forEach(function (b) {
				b.addEventListener('click', function (e) { e.preventDefault(); run(b.getAttribute('data-mode')); });
			});
			if (cancel) {
				cancel.addEventListener('click', function (e) {
					e.preventDefault();
					call('cancel').then(function (p) { paint(p); setBusy(false); });
				});
			}
			var wrap = document.querySelector('.rpscan-wrap');
			var theme = document.getElementById('rpscan-theme');
			function applyTheme(dark) {
				if (!wrap) { return; }
				wrap.classList.toggle('rpscan-dark', dark);
				if (theme) {
					theme.textContent = dark ? 'Light mode' : 'Dark mode';
					theme.setAttribute('aria-pressed', dark ? 'true' : 'false');
				}
				try { window.localStorage.setItem('rpscan-theme', dark ? 'dark' : 'light'); } catch (e) {}
			}
			if (theme) {
				theme.addEventListener('click', function (e) {
					e.preventDefault();
					applyTheme(!wrap.classList.contains('rpscan-dark'));
				});
			}
			try {
				if (window.localStorage.getItem('rpscan-theme') === 'dark') { applyTheme(true); }
			} catch (e) {}

			// On page load, adopt a scan that is still running (reload / interrupted tab).
			call('status').then(function (p) {
				if (p.status === 'running') { setBusy(true); paint(p); stepLoop(); }
			}).catch(function () {});
		});
		</script>
		<?php
	}

	/**
	 * Status badge markup.
	 *
	 * @param string $status Check status.
	 * @return string
	 */
	private function badge( $status ) {
		$map = array(
			'pass'           => 'rpscan-ok',
			'warn'           => 'rpscan-warn',
			'fail'           => 'rpscan-fail',
			'not_run'        => 'rpscan-info',
			'not_applicable' => 'rpscan-muted',
			'error'          => 'rpscan-fail',
			'running'        => 'rpscan-info',
			'busy'           => 'rpscan-info',
			'idle'           => 'rpscan-muted',
			'completed'      => 'rpscan-ok',
			'partial'        => 'rpscan-warn',
			'failed'         => 'rpscan-fail',
			'open'           => 'rpscan-muted',
			'confirmed'      => 'rpscan-fail',
			'accepted'       => 'rpscan-info',
			'needs_review'   => 'rpscan-warn',
		);
		$cls   = isset( $map[ $status ] ) ? $map[ $status ] : 'rpscan-muted';
		$label = isset( self::STATUS_LABELS[ $status ] ) ? self::STATUS_LABELS[ $status ] : strtoupper( str_replace( '_', ' ', (string) $status ) );
		return '<span class="rpscan-badge ' . esc_attr( $cls ) . '">' . esc_html( $label ) . '</span>';
	}

	/**
	 * Overall verdict derived only from observed check statuses.
	 *
	 * @param array $scan Last scan.
	 * @return array [status, label]
	 */
	private function overall( $scan ) {
		$s = isset( $scan['summary'] ) ? (array) $scan['summary'] : array();
		if ( empty( $scan ) ) { return array( 'not_run', __( 'Not scanned yet', 'rpscan-connector' ) ); }
		if ( ! empty( $s['fail'] ) ) { return array( 'fail', sprintf( /* translators: %d: count */ __( '%d failing check(s)', 'rpscan-connector' ), (int) $s['fail'] ) ); }
		if ( ! empty( $s['warn'] ) ) { return array( 'warn', sprintf( /* translators: %d: count */ __( '%d warning(s) to review', 'rpscan-connector' ), (int) $s['warn'] ) ); }
		if ( ! empty( $s['pass'] ) ) { return array( 'pass', __( 'No warnings in the executed checks', 'rpscan-connector' ) ); }
		return array( 'not_run', __( 'No check produced a verdict', 'rpscan-connector' ) );
	}

	/**
	 * Status of one category group (health / performance).
	 *
	 * @param array $scan     Scan.
	 * @param array $cats     Categories.
	 * @return array
	 */
	private function group_state( $scan, $cats ) {
		$by = isset( $scan['by_category'] ) ? (array) $scan['by_category'] : array();
		$out = array( 'pass' => 0, 'warn' => 0, 'fail' => 0, 'not_run' => 0, 'not_applicable' => 0, 'error' => 0 );
		foreach ( $cats as $c ) {
			if ( ! isset( $by[ $c ] ) ) { continue; }
			foreach ( $by[ $c ] as $st => $n ) {
				$out[ $st ] = ( isset( $out[ $st ] ) ? $out[ $st ] : 0 ) + (int) $n;
			}
		}
		if ( $out['fail'] > 0 ) { return array( 'fail', __( 'Attention needed', 'rpscan-connector' ) ); }
		if ( $out['warn'] > 0 ) { return array( 'warn', __( 'Review recommended', 'rpscan-connector' ) ); }
		if ( $out['pass'] > 0 ) { return array( 'pass', __( 'Healthy in executed checks', 'rpscan-connector' ) ); }
		return array( 'not_run', __( 'No executed check', 'rpscan-connector' ) );
	}

	/* --------------------------------------------------------------------- */
	/* Pages                                                                 */
	/* --------------------------------------------------------------------- */

	/**
	 * Dashboard.
	 *
	 * @return void
	 */
	public function render_dashboard() {
		if ( ! current_user_can( self::CAPABILITY ) ) { return; }
		$scan      = RPscan_Scanner::last();
		$progress  = RPscan_Scanner::progress();
		$history   = RPscan_Scanner::history();
		$overall   = $this->overall( $scan );
		$summary   = isset( $scan['summary'] ) ? (array) $scan['summary'] : array();
		$sev       = isset( $scan['severity'] ) ? (array) $scan['severity'] : array();
		$health    = $this->group_state( $scan, array( 'core', 'db', 'config' ) );
		$perf      = $this->group_state( $scan, array( 'perf' ) );
		$notice    = isset( $_GET['rpscan_notice'] ) ? sanitize_key( wp_unslash( $_GET['rpscan_notice'] ) ) : '';
		$running   = isset( $progress['status'] ) && 'running' === $progress['status'];
		$last_state = $running ? 'running' : ( isset( $scan['status'] ) ? $scan['status'] : 'not_run' );
		$comps     = RPscan_Inventory::collect();
		$plugins   = isset( $comps['plugins'] ) ? count( $comps['plugins'] ) : 0;
		$themes    = isset( $comps['themes'] ) ? count( $comps['themes'] ) : 0;
		$this->styles();
		$this->script();
		?>
		<div class="wrap rpscan-wrap<?php echo rpscan_connector_is_rtl() ? ' rpscan-rtl' : ''; ?>" id="rpscan-scan" dir="<?php echo rpscan_connector_is_rtl() ? 'rtl' : 'ltr'; ?>">
			<h1 style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
				<?php esc_html_e( 'RPscan Security', 'rpscan-connector' ); ?>
				<button type="button" class="button rpscan-theme-toggle" id="rpscan-theme" aria-pressed="false"><?php esc_html_e( 'Dark mode', 'rpscan-connector' ); ?></button>
			</h1>
			<p class="rpscan-meta">
				<?php esc_html_e( 'Read-only security, health and performance observations from inside WordPress. Nothing on the site is changed. A check that did not execute is reported as NOT RUN — never as PASS.', 'rpscan-connector' ); ?>
			</p>

			<?php if ( 'scanned' === $notice ) : ?>
				<div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Scan finished. Findings below reflect this run.', 'rpscan-connector' ); ?></p></div>
			<?php endif; ?>
			<?php
			$pending = class_exists( 'RPscan_Monitor' ) ? RPscan_Monitor::pending() : array();
			if ( $pending && RPscan_Monitor::enabled() ) :
				?>
				<div class="rpscan-card rpscan-pending" id="rpscan-pending" style="border-inline-start:4px solid #b32d2e;margin:12px 0" role="alert">
					<h2 style="margin-top:0;color:#b32d2e"><?php esc_html_e( 'Needs scan', 'rpscan-connector' ); ?> <span class="rpscan-badge" style="background:#b32d2e;color:#fff;border-radius:10px;padding:2px 8px"><?php echo (int) count( $pending ); ?></span></h2>
					<p><?php esc_html_e( 'These components or posts changed since the last completed scan. Review the change, then run a scan when you are ready.', 'rpscan-connector' ); ?></p>
					<ul class="rpscan-meta">
						<?php foreach ( array_slice( $pending, 0, 8 ) as $row ) : ?>
							<li><code><?php echo esc_html( $row['type'] . ':' . $row['label'] ); ?></code> — <?php echo esc_html( gmdate( 'Y-m-d H:i', (int) $row['time'] ) ); ?> UTC</li>
						<?php endforeach; ?>
					</ul>
					<button type="button" class="button button-primary" data-mode="full"><?php esc_html_e( 'Scan Now', 'rpscan-connector' ); ?></button>
				</div>
			<?php endif; ?>

			<div class="rpscan-actions">
				<button type="button" class="button button-primary" data-mode="full"><?php esc_html_e( 'Start Scan', 'rpscan-connector' ); ?></button>
				<button type="button" class="button" data-mode="quick"><?php esc_html_e( 'Quick Scan', 'rpscan-connector' ); ?></button>
				<button type="button" class="button" data-mode="full"><?php esc_html_e( 'Full Scan', 'rpscan-connector' ); ?></button>
				<button type="button" class="button" data-mode="retry" <?php disabled( empty( $scan ) ); ?>><?php esc_html_e( 'Re-scan Failed Checks', 'rpscan-connector' ); ?></button>
				<button type="button" class="button" id="rpscan-cancel" disabled><?php esc_html_e( 'Cancel Scan', 'rpscan-connector' ); ?></button>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="rpscan_export" />
					<input type="hidden" name="rpscan_format" value="html" />
					<?php wp_nonce_field( 'rpscan_export' ); ?>
					<button type="submit" class="button"><?php esc_html_e( 'Export Report', 'rpscan-connector' ); ?></button>
				</form>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="rpscan_export" />
					<input type="hidden" name="rpscan_format" value="json" />
					<?php wp_nonce_field( 'rpscan_export' ); ?>
					<button type="submit" class="button"><?php esc_html_e( 'Export JSON', 'rpscan-connector' ); ?></button>
				</form>
				<a class="button button-link" href="<?php echo esc_url( admin_url( 'admin.php?page=rpscan-connector-help' ) ); ?>"><?php esc_html_e( 'How this works', 'rpscan-connector' ); ?></a>
			</div>

			<div class="rpscan-progress<?php echo $running ? ' is-on' : ''; ?>" id="rpscan-progress" role="status" aria-live="polite">
				<strong><?php esc_html_e( 'Scan progress', 'rpscan-connector' ); ?></strong>
				<div class="rpscan-bar" aria-hidden="true"><span id="rpscan-bar-fill" style="width:<?php echo esc_attr( (string) (int) ( isset( $progress['percent'] ) ? $progress['percent'] : 0 ) ); ?>%"></span></div>
				<div id="rpscan-stage"><?php echo esc_html( isset( $progress['percent'] ) ? sprintf( /* translators: 1: done, 2: total */ __( '%1$d / %2$d checks', 'rpscan-connector' ), (int) $progress['done'], (int) $progress['total'] ) : '' ); ?></div>
				<div class="rpscan-meta" id="rpscan-counts"></div>
				<ul class="rpscan-log" id="rpscan-log"></ul>
			</div>

			<div class="rpscan-grid">
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Security status', 'rpscan-connector' ); ?></h2>
					<p class="big"><?php echo $this->badge( $overall[0] ); // phpcs:ignore ?></p>
					<p class="sub"><?php echo esc_html( $overall[1] ); ?></p>
				</div>
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'WordPress health', 'rpscan-connector' ); ?></h2>
					<p class="big"><?php echo $this->badge( $health[0] ); // phpcs:ignore ?></p>
					<p class="sub"><?php echo esc_html( $health[1] ); ?></p>
				</div>
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Performance & caching', 'rpscan-connector' ); ?></h2>
					<p class="big"><?php echo $this->badge( $perf[0] ); // phpcs:ignore ?></p>
					<p class="sub"><?php echo esc_html( $perf[1] ); ?></p>
				</div>
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Last scan', 'rpscan-connector' ); ?></h2>
					<p class="big" style="font-size:15px"><?php echo $this->badge( $last_state ); // phpcs:ignore ?></p>
					<p class="sub">
						<?php
						if ( ! empty( $scan['generated_at'] ) ) {
							echo esc_html( sprintf( /* translators: 1: mode, 2: UTC time */ __( '%1$s · %2$s UTC', 'rpscan-connector' ), $scan['mode'], $scan['generated_at'] ) );
						} else {
							esc_html_e( 'No scan stored yet', 'rpscan-connector' );
						}
						?>
					</p>
				</div>
			</div>

			<div class="rpscan-grid">
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Findings by severity', 'rpscan-connector' ); ?></h2>
					<ul class="rpscan-metrics">
						<li><div class="n"><?php echo esc_html( (string) ( isset( $sev['critical'] ) ? $sev['critical'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'Critical', 'rpscan-connector' ); ?></div></li>
						<li><div class="n"><?php echo esc_html( (string) ( isset( $sev['high'] ) ? $sev['high'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'High', 'rpscan-connector' ); ?></div></li>
						<li><div class="n"><?php echo esc_html( (string) ( isset( $sev['medium'] ) ? $sev['medium'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'Medium', 'rpscan-connector' ); ?></div></li>
						<li><div class="n"><?php echo esc_html( (string) ( isset( $sev['low'] ) ? $sev['low'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'Low', 'rpscan-connector' ); ?></div></li>
					</ul>
				</div>
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Check outcomes', 'rpscan-connector' ); ?></h2>
					<ul class="rpscan-metrics">
						<li><div class="n"><?php echo esc_html( (string) ( isset( $summary['pass'] ) ? $summary['pass'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'Pass', 'rpscan-connector' ); ?></div></li>
						<li><div class="n"><?php echo esc_html( (string) ( isset( $summary['warn'] ) ? $summary['warn'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'Warn', 'rpscan-connector' ); ?></div></li>
						<li><div class="n"><?php echo esc_html( (string) ( isset( $summary['fail'] ) ? $summary['fail'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'Fail', 'rpscan-connector' ); ?></div></li>
						<li><div class="n"><?php echo esc_html( (string) ( isset( $summary['not_run'] ) ? $summary['not_run'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'Not run', 'rpscan-connector' ); ?></div></li>
						<li><div class="n"><?php echo esc_html( (string) ( isset( $summary['error'] ) ? $summary['error'] : 0 ) ); ?></div><div class="l"><?php esc_html_e( 'Error', 'rpscan-connector' ); ?></div></li>
					</ul>
				</div>
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Inventory', 'rpscan-connector' ); ?></h2>
					<ul class="rpscan-metrics">
						<li><div class="n"><?php echo esc_html( (string) $plugins ); ?></div><div class="l"><?php esc_html_e( 'Plugins', 'rpscan-connector' ); ?></div></li>
						<li><div class="n"><?php echo esc_html( (string) $themes ); ?></div><div class="l"><?php esc_html_e( 'Themes', 'rpscan-connector' ); ?></div></li>
						<li><div class="n" style="font-size:15px;padding-top:6px"><?php echo esc_html( get_bloginfo( 'version' ) ); ?></div><div class="l"><?php esc_html_e( 'WordPress', 'rpscan-connector' ); ?></div></li>
						<li><div class="n" style="font-size:15px;padding-top:6px"><?php echo esc_html( PHP_VERSION ); ?></div><div class="l"><?php esc_html_e( 'PHP', 'rpscan-connector' ); ?></div></li>
					</ul>
				</div>
			</div>

			<?php if ( ! empty( $scan['checks'] ) ) : ?>
				<h2><?php esc_html_e( 'Findings needing attention', 'rpscan-connector' ); ?></h2>
				<p class="rpscan-meta">
					<?php
					printf(
						/* translators: 1: checks, 2: runtime */
						esc_html__( '%1$d check(s) executed in %2$d s. Open any check for evidence, impact, remediation and verification steps.', 'rpscan-connector' ),
						(int) $scan['total'],
						(int) ( isset( $scan['runtime_seconds'] ) ? $scan['runtime_seconds'] : 0 )
					);
					?>
				</p>
				<?php $this->findings_table( $scan, 12 ); ?>
				<p><a class="button" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::FINDINGS ) ); ?>"><?php esc_html_e( 'Open all findings', 'rpscan-connector' ); ?></a></p>
			<?php else : ?>
				<div class="notice notice-info"><p><?php esc_html_e( 'No scan stored yet. Run a Quick or Full scan to populate the dashboard.', 'rpscan-connector' ); ?></p></div>
			<?php endif; ?>

			<?php $this->render_compare(); ?>

			<h2><?php esc_html_e( 'Limitations', 'rpscan-connector' ); ?></h2>
			<ul class="rpscan-meta" style="list-style:disc;padding-left:20px">
				<li><?php esc_html_e( 'Read-only observations from inside WordPress. A PASS does not prove the site is safe.', 'rpscan-connector' ); ?></li>
				<li><?php esc_html_e( 'Response-header checks need a real HTTP response; on a single-threaded PHP server they are NOT RUN and the RPscan CLI external scan should be used.', 'rpscan-connector' ); ?></li>
				<li><?php esc_html_e( 'No vulnerability feed is queried. A version match is evidence, not exploitability proof.', 'rpscan-connector' ); ?></li>
				<li><?php esc_html_e( 'DDoS and login-throttling resistance require external validation and are never claimed from a few requests.', 'rpscan-connector' ); ?></li>
			</ul>
		</div>
		<?php
	}

	/**
	 * Findings list with server-side filters.
	 *
	 * @return void
	 */
	public function render_findings() {
		if ( ! current_user_can( self::CAPABILITY ) ) { return; }
		$requested = isset( $_GET['check'] ) ? sanitize_key( wp_unslash( $_GET['check'] ) ) : '';
		if ( '' !== $requested ) {
			$this->render_finding( $requested );
			return;
		}
		$scan   = RPscan_Scanner::last();
		$notice = isset( $_GET['rpscan_notice'] ) ? sanitize_key( wp_unslash( $_GET['rpscan_notice'] ) ) : '';
		$sev    = isset( $_GET['sev'] ) ? sanitize_key( wp_unslash( $_GET['sev'] ) ) : '';
		$status = isset( $_GET['status'] ) ? sanitize_key( wp_unslash( $_GET['status'] ) ) : '';
		$cat    = isset( $_GET['cat'] ) ? sanitize_key( wp_unslash( $_GET['cat'] ) ) : '';
		$conf   = isset( $_GET['conf'] ) ? sanitize_key( wp_unslash( $_GET['conf'] ) ) : '';
		$q      = isset( $_GET['q'] ) ? sanitize_text_field( wp_unslash( $_GET['q'] ) ) : '';
		$this->styles();
		$rows = array();
		foreach ( (array) ( isset( $scan['checks'] ) ? $scan['checks'] : array() ) as $c ) {
			if ( $sev && $c['severity'] !== $sev ) { continue; }
			if ( $status && $c['status'] !== $status ) { continue; }
			if ( $cat && $c['category'] !== $cat ) { continue; }
			if ( $conf && $c['confidence'] !== $conf ) { continue; }
			if ( '' !== $q && false === stripos( $c['title'] . ' ' . $c['evidence'] . ' ' . $c['id'], $q ) ) { continue; }
			$rows[] = $c;
		}
		$cats = array();
		foreach ( (array) ( isset( $scan['checks'] ) ? $scan['checks'] : array() ) as $c ) { $cats[ $c['category'] ] = true; }
		?>
		<div class="wrap rpscan-wrap">
			<h1><?php esc_html_e( 'Findings', 'rpscan-connector' ); ?></h1>
			<?php if ( 'triaged' === $notice ) : ?><div class="notice notice-success is-dismissible"><p><?php esc_html_e( 'Triage state saved.', 'rpscan-connector' ); ?></p></div><?php endif; ?>
			<p class="rpscan-meta"><?php esc_html_e( 'Every row is one executed check with its own evidence. Filters are applied on the server.', 'rpscan-connector' ); ?></p>

			<form method="get" class="rpscan-filters">
				<input type="hidden" name="page" value="<?php echo esc_attr( self::FINDINGS ); ?>" />
				<label><?php esc_html_e( 'Severity', 'rpscan-connector' ); ?>
					<select name="sev">
						<option value=""><?php esc_html_e( 'All', 'rpscan-connector' ); ?></option>
						<?php foreach ( array( 'critical', 'high', 'medium', 'low', 'info' ) as $v ) : ?>
							<option value="<?php echo esc_attr( $v ); ?>" <?php selected( $sev, $v ); ?>><?php echo esc_html( $v ); ?></option>
						<?php endforeach; ?>
					</select>
				</label>
				<label><?php esc_html_e( 'Status', 'rpscan-connector' ); ?>
					<select name="status">
						<option value=""><?php esc_html_e( 'All', 'rpscan-connector' ); ?></option>
						<?php foreach ( array_keys( self::STATUS_LABELS ) as $v ) : ?>
							<option value="<?php echo esc_attr( $v ); ?>" <?php selected( $status, $v ); ?>><?php echo esc_html( self::STATUS_LABELS[ $v ] ); ?></option>
						<?php endforeach; ?>
					</select>
				</label>
				<label><?php esc_html_e( 'Category', 'rpscan-connector' ); ?>
					<select name="cat">
						<option value=""><?php esc_html_e( 'All', 'rpscan-connector' ); ?></option>
						<?php foreach ( array_keys( $cats ) as $v ) : ?>
							<option value="<?php echo esc_attr( $v ); ?>" <?php selected( $cat, $v ); ?>><?php echo esc_html( $v ); ?></option>
						<?php endforeach; ?>
					</select>
				</label>
				<label><?php esc_html_e( 'Confidence', 'rpscan-connector' ); ?>
					<select name="conf">
						<option value=""><?php esc_html_e( 'All', 'rpscan-connector' ); ?></option>
						<?php foreach ( array( 'high', 'medium', 'low' ) as $v ) : ?>
							<option value="<?php echo esc_attr( $v ); ?>" <?php selected( $conf, $v ); ?>><?php echo esc_html( $v ); ?></option>
						<?php endforeach; ?>
					</select>
				</label>
				<label><?php esc_html_e( 'Search', 'rpscan-connector' ); ?>
					<input type="search" name="q" value="<?php echo esc_attr( $q ); ?>" />
				</label>
				<button type="submit" class="button"><?php esc_html_e( 'Apply filters', 'rpscan-connector' ); ?></button>
				<a class="button button-link" href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::FINDINGS ) ); ?>"><?php esc_html_e( 'Reset', 'rpscan-connector' ); ?></a>
			</form>

			<p class="rpscan-meta">
				<?php
				printf(
					/* translators: 1: shown, 2: total */
					esc_html__( 'Showing %1$d of %2$d checks from the last scan.', 'rpscan-connector' ),
					count( $rows ),
					(int) ( isset( $scan['total'] ) ? $scan['total'] : 0 )
				);
				?>
			</p>

			<?php if ( empty( $scan ) ) : ?>
				<div class="notice notice-info"><p><?php esc_html_e( 'No scan stored yet.', 'rpscan-connector' ); ?></p></div>
			<?php else : ?>
				<div class="rpscan-table-wrap">
					<table class="rpscan-table">
						<thead><tr>
							<th><?php esc_html_e( 'Severity', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Status', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Check', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Category', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Confidence', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Triage', 'rpscan-connector' ); ?></th>
						</tr></thead>
						<tbody>
						<?php if ( empty( $rows ) ) : ?>
							<tr><td colspan="6"><?php esc_html_e( 'No check matches these filters.', 'rpscan-connector' ); ?></td></tr>
						<?php endif; ?>
						<?php foreach ( $rows as $c ) : ?>
							<tr>
								<td><?php echo esc_html( strtoupper( $c['severity'] ) ); ?></td>
								<td><?php echo $this->badge( $c['status'] ); // phpcs:ignore ?></td>
								<td>
									<a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::FINDINGS . '&check=' . rawurlencode( $c['check_id'] ) ) ); ?>"><strong><?php echo esc_html( $c['title'] ); ?></strong></a><br />
									<code><?php echo esc_html( $c['check_id'] ); ?></code>
								</td>
								<td><?php echo esc_html( $c['category'] ); ?></td>
								<td><?php echo esc_html( $c['confidence'] ); ?></td>
								<td><?php echo $this->badge( RPscan_Scanner::triage_state( $c['check_id'] ) ); // phpcs:ignore ?></td>
							</tr>
						<?php endforeach; ?>
						</tbody>
					</table>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Compact findings table for the dashboard.
	 *
	 * @param array $scan  Scan.
	 * @param int   $limit Row limit.
	 * @return void
	 */
	private function findings_table( $scan, $limit = 50 ) {
		$rows = array();
		foreach ( (array) ( isset( $scan['checks'] ) ? $scan['checks'] : array() ) as $c ) {
			if ( in_array( $c['status'], array( 'pass', 'not_applicable' ), true ) ) { continue; }
			$rows[] = $c;
		}
		$rows = array_slice( $rows, 0, $limit );
		?>
		<div class="rpscan-table-wrap">
			<table class="rpscan-table">
				<thead><tr>
					<th><?php esc_html_e( 'Severity', 'rpscan-connector' ); ?></th>
					<th><?php esc_html_e( 'Status', 'rpscan-connector' ); ?></th>
					<th><?php esc_html_e( 'Check', 'rpscan-connector' ); ?></th>
					<th><?php esc_html_e( 'Evidence', 'rpscan-connector' ); ?></th>
					<th><?php esc_html_e( 'Remediation', 'rpscan-connector' ); ?></th>
				</tr></thead>
				<tbody>
				<?php if ( empty( $rows ) ) : ?>
					<tr><td colspan="5"><?php esc_html_e( 'No warning or failure in the last scan.', 'rpscan-connector' ); ?></td></tr>
				<?php endif; ?>
				<?php foreach ( $rows as $c ) : ?>
					<tr>
						<td><?php echo esc_html( strtoupper( $c['severity'] ) ); ?></td>
						<td><?php echo $this->badge( $c['status'] ); // phpcs:ignore ?></td>
						<td>
							<a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::FINDINGS . '&check=' . rawurlencode( $c['check_id'] ) ) ); ?>"><code><?php echo esc_html( $c['check_id'] ); ?></code></a><br />
							<?php echo esc_html( $c['title'] ); ?>
						</td>
						<td class="rpscan-ev"><?php echo esc_html( $c['evidence'] ); ?></td>
						<td><?php echo esc_html( $c['remediation'] ); ?></td>
					</tr>
				<?php endforeach; ?>
				</tbody>
			</table>
		</div>
		<?php
	}

	/**
	 * Difference block between the last two scans.
	 *
	 * @return void
	 */
	private function render_compare() {
		$diff = RPscan_Scanner::diff();
		if ( empty( $diff['new'] ) && empty( $diff['fixed'] ) && empty( $diff['persistent'] ) ) { return; }
		?>
		<h2><?php esc_html_e( 'Changes since the previous scan', 'rpscan-connector' ); ?></h2>
		<div class="rpscan-table-wrap">
			<table class="rpscan-table">
				<thead><tr>
					<th><?php esc_html_e( 'New', 'rpscan-connector' ); ?></th>
					<th><?php esc_html_e( 'Resolved', 'rpscan-connector' ); ?></th>
					<th><?php esc_html_e( 'Still open', 'rpscan-connector' ); ?></th>
				</tr></thead>
				<tbody><tr>
					<td class="rpscan-ev"><?php echo $diff['new'] ? esc_html( implode( ', ', $diff['new'] ) ) : esc_html__( 'none', 'rpscan-connector' ); ?></td>
					<td class="rpscan-ev"><?php echo $diff['fixed'] ? esc_html( implode( ', ', $diff['fixed'] ) ) : esc_html__( 'none', 'rpscan-connector' ); ?></td>
					<td class="rpscan-ev"><?php echo $diff['persistent'] ? esc_html( (string) count( $diff['persistent'] ) . ': ' . implode( ', ', array_slice( $diff['persistent'], 0, 8 ) ) ) : esc_html__( 'none', 'rpscan-connector' ); ?></td>
				</tr></tbody>
			</table>
		</div>
		<?php
	}

	/**
	 * Single finding detail with evidence, impact, remediation and verification.
	 *
	 * @param string $check_id Check ID from the query string.
	 * @return void
	 */
	private function render_finding( $check_id ) {
		$scan    = RPscan_Scanner::last();
		$finding = null;
		foreach ( (array) ( isset( $scan['checks'] ) ? $scan['checks'] : array() ) as $c ) {
			if ( $c['check_id'] === $check_id ) { $finding = $c; break; }
		}
		$this->styles();
		?>
		<div class="wrap rpscan-wrap rpscan-detail">
			<h1><?php esc_html_e( 'Finding detail', 'rpscan-connector' ); ?></h1>
			<p><a href="<?php echo esc_url( admin_url( 'admin.php?page=' . self::FINDINGS ) ); ?>">&larr; <?php esc_html_e( 'Back to findings', 'rpscan-connector' ); ?></a></p>
			<?php if ( ! $finding ) : ?>
				<div class="notice notice-error"><p><?php esc_html_e( 'This check is not part of the last scan. Run a scan that includes it.', 'rpscan-connector' ); ?></p></div>
			<?php else : ?>
				<div class="rpscan-grid">
					<div class="rpscan-card"><h2><?php esc_html_e( 'Status', 'rpscan-connector' ); ?></h2><p class="big"><?php echo $this->badge( $finding['status'] ); // phpcs:ignore ?></p></div>
					<div class="rpscan-card"><h2><?php esc_html_e( 'Severity', 'rpscan-connector' ); ?></h2><p class="big" style="font-size:18px"><?php echo esc_html( strtoupper( $finding['severity'] ) ); ?></p></div>
					<div class="rpscan-card"><h2><?php esc_html_e( 'Confidence', 'rpscan-connector' ); ?></h2><p class="big" style="font-size:18px"><?php echo esc_html( strtoupper( $finding['confidence'] ) ); ?></p></div>
					<div class="rpscan-card"><h2><?php esc_html_e( 'Triage', 'rpscan-connector' ); ?></h2><p class="big"><?php echo $this->badge( RPscan_Scanner::triage_state( $check_id ) ); // phpcs:ignore ?></p></div>
				</div>

				<dl>
					<dt><?php esc_html_e( 'Title', 'rpscan-connector' ); ?></dt><dd><?php echo esc_html( $finding['title'] ); ?></dd>
					<dt><?php esc_html_e( 'Check ID', 'rpscan-connector' ); ?></dt><dd><code><?php echo esc_html( $finding['check_id'] ); ?></code></dd>
					<dt><?php esc_html_e( 'Finding ID', 'rpscan-connector' ); ?></dt><dd><code><?php echo esc_html( isset( $finding['finding_id'] ) ? $finding['finding_id'] : '' ); ?></code></dd>
					<dt><?php esc_html_e( 'Category', 'rpscan-connector' ); ?></dt><dd><?php echo esc_html( $finding['category'] ); ?></dd>
					<dt><?php esc_html_e( 'Affected component', 'rpscan-connector' ); ?></dt><dd><?php echo esc_html( isset( $finding['component'] ) ? $finding['component'] : 'wordpress' ); ?></dd>
					<dt><?php esc_html_e( 'Source engine', 'rpscan-connector' ); ?></dt><dd><?php echo esc_html( isset( $finding['engine'] ) ? $finding['engine'] : 'wordpress-connector' ); ?></dd>
					<dt><?php esc_html_e( 'Observed at', 'rpscan-connector' ); ?></dt><dd><?php echo esc_html( isset( $finding['observed_at'] ) ? $finding['observed_at'] : '' ); ?></dd>
					<dt><?php esc_html_e( 'Evidence', 'rpscan-connector' ); ?></dt><dd class="rpscan-ev"><?php echo esc_html( $finding['evidence'] ); ?></dd>
					<dt><?php esc_html_e( 'Why it matters', 'rpscan-connector' ); ?></dt><dd><?php echo esc_html( $this->impact_text( $finding ) ); ?></dd>
					<dt><?php esc_html_e( 'Remediation', 'rpscan-connector' ); ?></dt><dd><?php echo esc_html( $finding['remediation'] ? $finding['remediation'] : __( 'No action required for this observation.', 'rpscan-connector' ) ); ?></dd>
					<dt><?php esc_html_e( 'Verification', 'rpscan-connector' ); ?></dt><dd class="rpscan-ev"><?php echo esc_html( ! empty( $finding['verification'] ) ? $finding['verification'] : __( 'Re-run this check after the change and compare the evidence string.', 'rpscan-connector' ) ); ?></dd>
					<dt><?php esc_html_e( 'Limitations', 'rpscan-connector' ); ?></dt><dd><?php esc_html_e( 'Observed from inside WordPress only. Server, edge and network behaviour is outside this check.', 'rpscan-connector' ); ?></dd>
				</dl>

				<h2><?php esc_html_e( 'Triage state', 'rpscan-connector' ); ?></h2>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="rpscan_triage" />
					<input type="hidden" name="rpscan_check" value="<?php echo esc_attr( $check_id ); ?>" />
					<?php wp_nonce_field( 'rpscan_triage' ); ?>
					<select name="rpscan_state">
						<?php foreach ( array( 'open', 'needs_review', 'confirmed', 'accepted' ) as $st ) : ?>
							<option value="<?php echo esc_attr( $st ); ?>" <?php selected( RPscan_Scanner::triage_state( $check_id ), $st ); ?>><?php echo esc_html( $st ); ?></option>
						<?php endforeach; ?>
					</select>
					<?php submit_button( __( 'Save triage', 'rpscan-connector' ), 'secondary', 'submit', false ); ?>
				</form>
				<p class="rpscan-meta"><?php esc_html_e( 'Triage is a human decision. It never changes the check status or severity produced by the engine.', 'rpscan-connector' ); ?></p>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Short impact sentence derived from the check category and status.
	 *
	 * @param array $finding Finding.
	 * @return string
	 */
	private function impact_text( $finding ) {
		$map = array(
			'core'   => __( 'A core or debug misconfiguration can leak paths, versions or stack traces that help an attacker.', 'rpscan-connector' ),
			'config' => __( 'A weak configuration lowers the cost of credential attacks or session theft.', 'rpscan-connector' ),
			'access' => __( 'An access-control gap may let a lower-privileged user read or change data they should not reach.', 'rpscan-connector' ),
			'supply' => __( 'An outdated or unknown component may carry publicly known vulnerabilities.', 'rpscan-connector' ),
			'files'  => __( 'Exposed or executable files can disclose secrets or provide code execution.', 'rpscan-connector' ),
			'http'   => __( 'A missing response control weakens browser-side defences against framing, sniffing or injection.', 'rpscan-connector' ),
			'db'     => __( 'A database or logging weakness can expose data or hide an intrusion.', 'rpscan-connector' ),
			'perf'   => __( 'A caching or runtime limitation affects availability rather than confidentiality.', 'rpscan-connector' ),
		);
		$cat = isset( $finding['category'] ) ? $finding['category'] : '';
		if ( isset( $map[ $cat ] ) ) { return $map[ $cat ]; }
		return __( 'Review the evidence and confirm whether the observed state is intended for this site.', 'rpscan-connector' );
	}

	/**
	 * Scan history page.
	 *
	 * @return void
	 */
	public function render_history() {
		if ( ! current_user_can( self::CAPABILITY ) ) { return; }
		$hist = RPscan_Scanner::history();
		$this->styles();
		?>
		<div class="wrap rpscan-wrap">
			<h1><?php esc_html_e( 'Scan history', 'rpscan-connector' ); ?></h1>
			<p class="rpscan-meta"><?php esc_html_e( 'Up to 10 recent runs, newest first. Statuses are stored per check so a re-scan can be compared.', 'rpscan-connector' ); ?></p>
			<?php if ( empty( $hist ) ) : ?>
				<div class="notice notice-info"><p><?php esc_html_e( 'No scan stored yet.', 'rpscan-connector' ); ?></p></div>
			<?php else : ?>
				<div class="rpscan-table-wrap">
					<table class="rpscan-table">
						<thead><tr>
							<th><?php esc_html_e( 'When (UTC)', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Mode', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Status', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Checks', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Pass / Warn / Fail / Not run', 'rpscan-connector' ); ?></th>
							<th><?php esc_html_e( 'Runtime', 'rpscan-connector' ); ?></th>
						</tr></thead>
						<tbody>
						<?php foreach ( $hist as $h ) : ?>
							<tr>
								<td><?php echo esc_html( $h['generated_at'] ); ?></td>
								<td><?php echo esc_html( $h['mode'] ); ?></td>
								<td><?php echo $this->badge( $h['status'] ); // phpcs:ignore ?></td>
								<td><?php echo esc_html( (string) $h['total'] ); ?></td>
								<td><?php echo esc_html( (int) $h['summary']['pass'] . ' / ' . (int) $h['summary']['warn'] . ' / ' . (int) $h['summary']['fail'] . ' / ' . (int) $h['summary']['not_run'] ); ?></td>
								<td><?php echo esc_html( (string) ( isset( $h['runtime'] ) ? $h['runtime'] : 0 ) . ' s' ); ?></td>
							</tr>
						<?php endforeach; ?>
						</tbody>
					</table>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}

	/**
	 * Settings: pairing, scan limits, audit trail.
	 *
	 * @return void
	 */
	public function render_settings() {
		if ( ! current_user_can( self::CAPABILITY ) ) { return; }
		$notice   = isset( $_GET['rpscan_notice'] ) ? sanitize_key( wp_unslash( $_GET['rpscan_notice'] ) ) : '';
		$has      = RPscan_Auth::has_token();
		$label    = get_option( RPscan_Auth::OPTION_LABEL, '' );
		$issued   = (int) get_option( RPscan_Auth::OPTION_ISSUED, 0 );
		$insecure = (bool) get_option( 'rpscan_connector_allow_insecure_local', false );
		$keep     = (int) get_option( 'rpscan_connector_history_limit', 10 );
		$this->styles();
		?>
		<div class="wrap rpscan-wrap">
			<h1><?php esc_html_e( 'RPscan Connector settings', 'rpscan-connector' ); ?></h1>
			<p class="rpscan-meta"><?php esc_html_e( 'The plugin is read-only. Pairing authorizes the RPscan CLI; the dashboard scan runs entirely inside WordPress.', 'rpscan-connector' ); ?></p>
			<?php if ( 'saved' === $notice ) : ?>
				<div class="notice notice-success"><p><?php esc_html_e( 'Pairing token stored as a hash.', 'rpscan-connector' ); ?></p></div>
			<?php elseif ( 'invalid' === $notice ) : ?>
				<div class="notice notice-error"><p><?php esc_html_e( 'The token format is invalid. Expected 32-128 URL-safe characters.', 'rpscan-connector' ); ?></p></div>
			<?php elseif ( 'revoked' === $notice ) : ?>
				<div class="notice notice-success"><p><?php esc_html_e( 'Pairing revoked.', 'rpscan-connector' ); ?></p></div>
			<?php elseif ( 'settings_saved' === $notice ) : ?>
				<div class="notice notice-success"><p><?php esc_html_e( 'Scan settings saved.', 'rpscan-connector' ); ?></p></div>
			<?php endif; ?>

			<div class="rpscan-grid">
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Pairing', 'rpscan-connector' ); ?></h2>
					<p class="big" style="font-size:16px"><?php echo $this->badge( $has ? 'pass' : 'not_run' ); // phpcs:ignore ?> <?php echo $has ? esc_html__( 'paired', 'rpscan-connector' ) : esc_html__( 'not paired', 'rpscan-connector' ); ?></p>
					<p class="sub"><?php echo $has && $label ? esc_html( $label ) : esc_html__( 'No label', 'rpscan-connector' ); ?><br />
					<?php echo $issued ? esc_html( sprintf( /* translators: %s: UTC date */ __( 'issued %s UTC', 'rpscan-connector' ), gmdate( 'Y-m-d H:i', $issued ) ) ) : ''; ?></p>
				</div>
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Transport', 'rpscan-connector' ); ?></h2>
					<p class="big" style="font-size:16px"><?php echo esc_html( is_ssl() ? 'HTTPS' : 'HTTP' ); ?></p>
					<p class="sub"><?php esc_html_e( 'Loopback HTTP is only allowed when explicitly enabled below.', 'rpscan-connector' ); ?></p>
				</div>
				<div class="rpscan-card">
					<h2><?php esc_html_e( 'Plugin', 'rpscan-connector' ); ?></h2>
					<p class="big" style="font-size:16px"><?php echo esc_html( RPSCAN_CONNECTOR_VERSION ); ?></p>
					<p class="sub"><?php echo esc_html( sprintf( /* translators: %s: WP version */ __( 'WordPress %s', 'rpscan-connector' ), get_bloginfo( 'version' ) ) ); ?></p>
				</div>
			</div>

			<h2><?php esc_html_e( 'Pair with the RPscan CLI', 'rpscan-connector' ); ?></h2>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="rpscan_connector_save" />
				<?php wp_nonce_field( 'rpscan_connector_save' ); ?>
				<table class="form-table" role="presentation">
					<tr><th scope="row"><label for="rpscan_token"><?php esc_html_e( 'Token from RPscan CLI', 'rpscan-connector' ); ?></label></th>
						<td><input type="password" class="regular-text" id="rpscan_token" name="rpscan_token" autocomplete="off" spellcheck="false" />
						<p class="description"><?php esc_html_e( 'The token is printed once by `rpscan connector pair`. Only a keyed hash is stored; it is never shown again.', 'rpscan-connector' ); ?></p></td></tr>
					<tr><th scope="row"><label for="rpscan_label"><?php esc_html_e( 'Label (optional)', 'rpscan-connector' ); ?></label></th><td><input type="text" class="regular-text" id="rpscan_label" name="rpscan_label" /></td></tr>
					<tr><th scope="row"><?php esc_html_e( 'Local labs', 'rpscan-connector' ); ?></th><td>
						<label><input type="checkbox" name="rpscan_allow_insecure_local" value="1" <?php checked( $insecure ); ?> /> <?php esc_html_e( 'Allow plain HTTP for loopback hosts only (127.0.0.1, localhost, ::1).', 'rpscan-connector' ); ?></label>
					</td></tr>
				</table>
				<?php submit_button( __( 'Save token', 'rpscan-connector' ) ); ?>
			</form>
			<?php if ( $has ) : ?>
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="rpscan_connector_revoke" />
					<?php wp_nonce_field( 'rpscan_connector_revoke' ); ?>
					<?php submit_button( __( 'Revoke pairing', 'rpscan-connector' ), 'delete' ); ?>
				</form>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Scan settings', 'rpscan-connector' ); ?></h2>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="rpscan_perf_save" />
				<?php wp_nonce_field( 'rpscan_perf_save' ); ?>
				<table class="form-table" role="presentation">
					<tr><th scope="row"><label for="rpscan_keep_history"><?php esc_html_e( 'History entries kept', 'rpscan-connector' ); ?></label></th>
						<td><input type="number" min="1" max="25" id="rpscan_keep_history" name="rpscan_keep_history" value="<?php echo esc_attr( (string) $keep ); ?>" class="small-text" />
						<p class="description"><?php esc_html_e( 'Stored in a non-autoloaded option. History contains check IDs and statuses only, no personal data.', 'rpscan-connector' ); ?></p></td></tr>
				</table>
				<?php submit_button( __( 'Save scan settings', 'rpscan-connector' ), 'secondary' ); ?>
			</form>

			<h2><?php esc_html_e( 'Recent connector activity', 'rpscan-connector' ); ?></h2>
			<div class="rpscan-table-wrap">
				<table class="rpscan-table">
					<thead><tr><th><?php esc_html_e( 'Time (UTC)', 'rpscan-connector' ); ?></th><th><?php esc_html_e( 'Route', 'rpscan-connector' ); ?></th><th><?php esc_html_e( 'Outcome', 'rpscan-connector' ); ?></th><th><?php esc_html_e( 'Client', 'rpscan-connector' ); ?></th><th><?php esc_html_e( 'Detail', 'rpscan-connector' ); ?></th></tr></thead>
					<tbody>
					<?php $rows = RPscan_Audit::recent( 20 ); ?>
					<?php if ( empty( $rows ) ) : ?>
						<tr><td colspan="5"><?php esc_html_e( 'No activity recorded yet.', 'rpscan-connector' ); ?></td></tr>
					<?php else : foreach ( $rows as $row ) : ?>
						<tr><td><?php echo esc_html( gmdate( 'Y-m-d H:i:s', (int) $row['time'] ) ); ?></td><td><?php echo esc_html( $row['route'] ); ?></td><td><?php echo esc_html( $row['outcome'] ); ?></td><td><?php echo esc_html( $row['ip'] ); ?></td><td><?php echo esc_html( $row['detail'] ); ?></td></tr>
					<?php endforeach; endif; ?>
					</tbody>
				</table>
			</div>
			<p class="rpscan-meta"><?php esc_html_e( 'The audit trail never stores a token, key or request header value.', 'rpscan-connector' ); ?></p>
		</div>
		<?php
	}

	/**
	 * AI settings page. The plugin never stores or sends a key.
	 *
	 * @return void
	 */
	public function render_ai() {
		if ( ! current_user_can( self::CAPABILITY ) ) { return; }
		$notice = isset( $_GET['rpscan_notice'] ) ? sanitize_key( wp_unslash( $_GET['rpscan_notice'] ) ) : '';
		$ai     = get_option( 'rpscan_connector_ai', array() );
		$ai     = is_array( $ai ) ? $ai : array();
		$mode   = isset( $ai['mode'] ) ? $ai['mode'] : 'disabled';
		$base   = isset( $ai['base_url'] ) ? $ai['base_url'] : '';
		$model  = isset( $ai['model'] ) ? $ai['model'] : '';
		$reqs   = isset( $ai['requests'] ) ? (int) $ai['requests'] : 4;
		$this->styles();
		?>
		<div class="wrap rpscan-wrap">
			<h1><?php esc_html_e( 'RPscan AI', 'rpscan-connector' ); ?></h1>
			<?php if ( 'ai_saved' === $notice ) : ?><div class="notice notice-success"><p><?php esc_html_e( 'AI settings saved.', 'rpscan-connector' ); ?></p></div><?php endif; ?>
			<p>
				<?php esc_html_e( 'AI is an optional assistant. It runs from the RPscan CLI, which holds the credential in a local 0600 file. The plugin stores only provider name, endpoint, model and request limits — never a key — and it never sends site data to any provider by itself.', 'rpscan-connector' ); ?>
			</p>
			<p class="rpscan-meta"><?php esc_html_e( 'AI cannot add findings, change status/severity/confidence, or widen scope. Triage output is advisory and validated against the scanner report.', 'rpscan-connector' ); ?></p>

			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="rpscan_ai_save" />
				<?php wp_nonce_field( 'rpscan_ai_save' ); ?>
				<table class="form-table" role="presentation">
					<tr><th scope="row"><label for="rpscan_ai_mode"><?php esc_html_e( 'Mode', 'rpscan-connector' ); ?></label></th>
						<td><select id="rpscan_ai_mode" name="rpscan_ai_mode">
							<?php foreach ( array( 'disabled', 'assisted', 'bounded' ) as $m ) : ?>
								<option value="<?php echo esc_attr( $m ); ?>" <?php selected( $mode, $m ); ?>><?php echo esc_html( $m ); ?></option>
							<?php endforeach; ?>
						</select>
						<p class="description"><?php esc_html_e( 'Disabled sends no request at all. Assisted sends one request per prompt with a fixed cap.', 'rpscan-connector' ); ?></p></td></tr>
					<tr><th scope="row"><label for="rpscan_ai_base"><?php esc_html_e( 'OpenAI-compatible base URL', 'rpscan-connector' ); ?></label></th>
						<td><input type="url" class="regular-text" id="rpscan_ai_base" name="rpscan_ai_base" value="<?php echo esc_attr( $base ); ?>" placeholder="https://api.example.com" />
						<p class="description"><?php esc_html_e( 'Used to build the CLI command below. HTTPS is required.', 'rpscan-connector' ); ?></p></td></tr>
					<tr><th scope="row"><label for="rpscan_ai_model"><?php esc_html_e( 'Model id', 'rpscan-connector' ); ?></label></th>
						<td><input type="text" class="regular-text" id="rpscan_ai_model" name="rpscan_ai_model" value="<?php echo esc_attr( $model ); ?>" /></td></tr>
					<tr><th scope="row"><label for="rpscan_ai_requests"><?php esc_html_e( 'Max requests per run', 'rpscan-connector' ); ?></label></th>
						<td><input type="number" min="1" max="25" id="rpscan_ai_requests" name="rpscan_ai_requests" value="<?php echo esc_attr( (string) $reqs ); ?>" class="small-text" /></td></tr>
				</table>
				<?php submit_button( __( 'Save AI settings', 'rpscan-connector' ), 'secondary' ); ?>
			</form>

			<?php
			$provider = RPscan_AI::settings();
			$catalog  = RPscan_AI::providers();
			$current  = isset( $provider['provider'] ) ? $provider['provider'] : 'custom';
			$pbase    = isset( $provider['base_url'] ) ? $provider['base_url'] : '';
			$pmodel   = isset( $provider['model'] ) ? $provider['model'] : '';
			$ptimeout = isset( $provider['timeout'] ) ? (int) $provider['timeout'] : 30;
			$ptest    = get_transient( 'rpscan_ai_test_' . get_current_user_id() );
			if ( $ptest ) { delete_transient( 'rpscan_ai_test_' . get_current_user_id() ); }
			?>
			<h2><?php esc_html_e( 'AI providers', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Choose a provider or a custom OpenAI-compatible endpoint. The key is stored encrypted with a site-derived key, never shown again, and never written to a report.', 'rpscan-connector' ); ?></p>
			<?php if ( $ptest ) : ?>
				<div class="notice <?php echo $ptest['ok'] ? 'notice-success' : 'notice-error'; ?>"><p><?php echo esc_html( $ptest['ok'] ? __( 'Connection OK', 'rpscan-connector' ) . ': ' . $ptest['message'] : __( 'Connection failed', 'rpscan-connector' ) . ': ' . $ptest['message'] ); ?></p></div>
			<?php endif; ?>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="rpscan_ai_provider" />
				<?php wp_nonce_field( 'rpscan_ai_provider' ); ?>
				<table class="form-table" role="presentation">
					<tr><th scope="row"><label for="rpscan_ai_provider"><?php esc_html_e( 'Provider', 'rpscan-connector' ); ?></label></th>
						<td><select id="rpscan_ai_provider" name="rpscan_ai_provider">
							<?php foreach ( $catalog as $id => $meta ) : ?>
								<option value="<?php echo esc_attr( $id ); ?>" <?php selected( $current, $id ); ?>><?php echo esc_html( $meta['label'] ); ?><?php echo 'none' === $meta['protocol'] ? ' — n/a' : ''; ?></option>
							<?php endforeach; ?>
						</select></td></tr>
					<tr><th scope="row"><label for="rpscan_ai_base"><?php esc_html_e( 'Base URL', 'rpscan-connector' ); ?></label></th>
						<td><input type="url" class="regular-text" id="rpscan_ai_base" name="rpscan_ai_base" value="<?php echo esc_attr( $pbase ); ?>" placeholder="https://api.openai.com/v1" /></td></tr>
					<tr><th scope="row"><label for="rpscan_ai_model"><?php esc_html_e( 'Model', 'rpscan-connector' ); ?></label></th>
						<td><input type="text" class="regular-text" id="rpscan_ai_model" name="rpscan_ai_model" value="<?php echo esc_attr( $pmodel ); ?>" placeholder="gpt-4o-mini" /></td></tr>
					<tr><th scope="row"><label for="rpscan_ai_key"><?php esc_html_e( 'API key', 'rpscan-connector' ); ?></label></th>
						<td><input type="password" class="regular-text" id="rpscan_ai_key" name="rpscan_ai_key" autocomplete="new-password" spellcheck="false" />
						<p class="description"><?php echo RPscan_AI::has_key() ? esc_html__( 'A key is stored (encrypted). Leave blank to keep it, or type a new value to replace it.', 'rpscan-connector' ) : esc_html__( 'No API key stored', 'rpscan-connector' ); ?></p></td></tr>
					<tr><th scope="row"><label for="rpscan_ai_timeout"><?php esc_html_e( 'Timeout', 'rpscan-connector' ); ?></label></th>
						<td><input type="number" min="5" max="120" id="rpscan_ai_timeout" name="rpscan_ai_timeout" value="<?php echo esc_attr( (string) $ptimeout ); ?>" class="small-text" /> s</td></tr>
				</table>
				<p>
					<button type="submit" name="rpscan_ai_op" value="save" class="button button-primary"><?php esc_html_e( 'Save provider', 'rpscan-connector' ); ?></button>
					<button type="submit" name="rpscan_ai_op" value="test" class="button"><?php esc_html_e( 'Test connection', 'rpscan-connector' ); ?></button>
					<button type="submit" name="rpscan_ai_op" value="delete" class="button button-link-delete" onclick="return confirm('Delete this provider connection?')"><?php esc_html_e( 'Delete provider', 'rpscan-connector' ); ?></button>
				</p>
			</form>

			<h2><?php esc_html_e( 'AI triage of the last scan', 'rpscan-connector' ); ?></h2>
			<?php
			$notes = get_option( 'rpscan_connector_ai_notes', array() );
			$notes = is_array( $notes ) ? $notes : array();
			if ( 'ai_triaged' === $notice ) : ?>
				<div class="notice notice-success"><p><?php esc_html_e( 'AI triage finished. Notes are advisory and never change the scan.', 'rpscan-connector' ); ?></p></div>
			<?php elseif ( 'ai_triage_failed' === $notice ) : ?>
				<div class="notice notice-error"><p><?php echo esc_html( (string) get_transient( 'rpscan_ai_triage_error_' . get_current_user_id() ) ); ?></p></div>
				<?php delete_transient( 'rpscan_ai_triage_error_' . get_current_user_id() ); ?>
			<?php elseif ( 'ai_no_scan' === $notice ) : ?>
				<div class="notice notice-error"><p><?php esc_html_e( 'Run a scan first; there is nothing to triage.', 'rpscan-connector' ); ?></p></div>
			<?php elseif ( 'ai_notes_cleared' === $notice ) : ?>
				<div class="notice notice-success"><p><?php esc_html_e( 'Stored AI notes deleted.', 'rpscan-connector' ); ?></p></div>
			<?php endif; ?>
			<div style="display:flex;gap:8px;flex-wrap:wrap">
				<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<input type="hidden" name="action" value="rpscan_ai_triage" />
					<?php wp_nonce_field( 'rpscan_ai_triage' ); ?>
					<button type="submit" class="button button-primary"><?php esc_html_e( 'Run AI triage on the last scan', 'rpscan-connector' ); ?></button>
				</form>
				<?php if ( ! empty( $notes['notes'] ) ) : ?>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
						<input type="hidden" name="action" value="rpscan_ai_notes_clear" />
						<?php wp_nonce_field( 'rpscan_ai_triage' ); ?>
						<button type="submit" class="button"><?php esc_html_e( 'Clear AI notes', 'rpscan-connector' ); ?></button>
					</form>
				<?php endif; ?>
			</div>
			<?php if ( ! empty( $notes['notes'] ) ) : ?>
				<p class="rpscan-meta"><?php echo esc_html( sprintf( /* translators: 1: count, 2: scan id, 3: requests */ __( '%1$d note(s) for scan %2$s · %3$d request(s)', 'rpscan-connector' ), count( $notes['notes'] ), (string) $notes['scan_id'], (int) $notes['requests'] ) ); ?></p>
				<table class="widefat striped" style="margin:8px 0"><thead><tr><th><?php esc_html_e( 'Check', 'rpscan-connector' ); ?></th><th><?php esc_html_e( 'AI note', 'rpscan-connector' ); ?></th><th><?php esc_html_e( 'Priority', 'rpscan-connector' ); ?></th></tr></thead><tbody>
				<?php foreach ( $notes['notes'] as $n ) : ?>
					<tr><td><code><?php echo esc_html( (string) $n['finding_id'] ); ?></code></td><td><?php echo esc_html( (string) $n['explanation'] ); ?></td><td><?php echo esc_html( (string) $n['priority'] ); ?></td></tr>
				<?php endforeach; ?>
				</tbody></table>
				<ul class="rpscan-meta"><?php foreach ( (array) $notes['limitations'] as $l ) : ?><li><?php echo esc_html( (string) $l ); ?></li><?php endforeach; ?></ul>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Run it on the scanner host', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'The key never leaves the scanner host. Create a 0600 file locally, then configure the provider:', 'rpscan-connector' ); ?></p>
			<pre class="rpscan-ev">read -rs RPSCAN_AI_KEY &amp;&amp; printf \'%s\' "$RPSCAN_AI_KEY" &gt; ~/.config/rpscan/provider.key &amp;&amp; chmod 600 ~/.config/rpscan/provider.key
rpscan ai configure --mode <?php echo esc_html( in_array( $mode, array( 'assisted', 'bounded' ), true ) ? $mode : 'assisted' ); ?> --provider openai-compatible \
  --base-url <?php echo esc_html( $base ? $base : 'https://api.example.com' ); ?> \
  --model <?php echo esc_html( $model ? $model : 'model-id' ); ?> \
  --api-key-file ~/.config/rpscan/provider.key --max-requests <?php echo esc_html( (string) $reqs ); ?>
rpscan ai status --check
rpscan audit-local --path /path/to/wordpress --out audit.json --db none
rpscan ai triage --input audit.json --out audit.ai.json</pre>
			<p class="rpscan-meta"><?php esc_html_e( 'Do not paste a key into this page, a report, or the chat. The plugin has no key field by design.', 'rpscan-connector' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Diagnostics: versions, registry self-test, lock state.
	 *
	 * @return void
	 */
	public function render_diagnostics() {
		if ( ! current_user_can( self::CAPABILITY ) ) { return; }
		global $wpdb;
		$registry = RPscan_Scanner::registry();
		$ids      = array();
		$dupes    = array();
		$valid    = array( 'pass', 'warn', 'fail', 'not_run', 'not_applicable', 'error' );
		foreach ( $registry as $def ) {
			if ( isset( $ids[ $def['id'] ] ) ) { $dupes[] = $def['id']; }
			$ids[ $def['id'] ] = true;
		}
		$progress = RPscan_Scanner::progress();
		$ai       = get_option( 'rpscan_connector_ai', array() );
		$rows     = array(
			__( 'Plugin version', 'rpscan-connector' )        => RPSCAN_CONNECTOR_VERSION,
			__( 'WordPress version', 'rpscan-connector' )     => get_bloginfo( 'version' ),
			__( 'PHP version', 'rpscan-connector' )           => PHP_VERSION,
			__( 'PHP SAPI', 'rpscan-connector' )              => php_sapi_name(),
			__( 'Database driver', 'rpscan-connector' )       => is_object( $wpdb->dbh ) ? get_class( $wpdb->dbh ) : gettype( $wpdb->dbh ),
			__( 'REST routes', 'rpscan-connector' )           => (string) count( rest_get_server()->get_routes() ),
			__( 'Cron buckets', 'rpscan-connector' )          => (string) ( function_exists( '_get_cron_array' ) ? count( (array) _get_cron_array() ) : 0 ),
			__( 'Memory limit', 'rpscan-connector' )          => (string) ini_get( 'memory_limit' ),
			__( 'Self HTTP allowed', 'rpscan-connector' )     => ( 'cli-server' === php_sapi_name() && (int) getenv( 'PHP_CLI_SERVER_WORKERS' ) < 2 ) ? __( 'no (single-threaded php -S)', 'rpscan-connector' ) : __( 'yes', 'rpscan-connector' ),
			__( 'HTTPS', 'rpscan-connector' )                 => is_ssl() ? __( 'yes', 'rpscan-connector' ) : __( 'no', 'rpscan-connector' ),
			__( 'Multisite', 'rpscan-connector' )             => is_multisite() ? __( 'yes', 'rpscan-connector' ) : __( 'no', 'rpscan-connector' ),
			__( 'Registered checks', 'rpscan-connector' )     => (string) count( $registry ),
			__( 'Duplicate check IDs', 'rpscan-connector' )   => $dupes ? implode( ', ', $dupes ) : __( 'none', 'rpscan-connector' ),
			__( 'Last scan status', 'rpscan-connector' )      => isset( $progress['status'] ) ? $progress['status'] : 'idle',
			__( 'AI settings stored', 'rpscan-connector' )    => is_array( $ai ) && ! empty( $ai ) ? ( isset( $ai['mode'] ) ? $ai['mode'] : 'saved' ) : __( 'none (AI key is never stored here)', 'rpscan-connector' ),
			__( 'Pairing token stored', 'rpscan-connector' )  => RPscan_Auth::has_token() ? __( 'yes (HMAC only)', 'rpscan-connector' ) : __( 'no', 'rpscan-connector' ),
			__( 'Audit rows', 'rpscan-connector' )            => (string) count( RPscan_Audit::recent( 200 ) ),
		);
		$this->styles();
		?>
		<div class="wrap rpscan-wrap">
			<h1><?php esc_html_e( 'RPscan Diagnostics', 'rpscan-connector' ); ?></h1>
			<div class="rpscan-table-wrap">
				<table class="rpscan-table"><tbody>
				<?php foreach ( $rows as $k => $v ) : ?>
					<tr><th style="width:280px"><?php echo esc_html( $k ); ?></th><td class="rpscan-ev"><?php echo esc_html( $v ); ?></td></tr>
				<?php endforeach; ?>
				</tbody></table>
			</div>
			<h2><?php esc_html_e( 'Registry self-test', 'rpscan-connector' ); ?></h2>
			<p class="rpscan-meta">
				<?php
				printf(
					/* translators: 1: count, 2: valid statuses */
					esc_html__( '%1$d checks registered, no duplicate IDs. Every check returns one of: %2$s.', 'rpscan-connector' ),
					count( $registry ),
					esc_html( implode( ', ', $valid ) )
				);
				?>
			</p>
			<p class="rpscan-meta"><?php esc_html_e( 'Diagnostics are read-only and contain no secrets. This page is also the support bundle for a failing check.', 'rpscan-connector' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Help page.
	 *
	 * @return void
	 */
	public function render_help() {
		if ( ! current_user_can( self::CAPABILITY ) ) { return; }
		$this->styles();
		?>
		<div class="wrap rpscan-wrap rpscan-help">
			<h1><?php esc_html_e( 'RPscan Connector — Help', 'rpscan-connector' ); ?></h1>
			<h2><?php esc_html_e( '1. Install and activate', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Upload the connector ZIP under Plugins → Add New → Upload Plugin, then activate it. The plugin makes no outbound request until you start a scan.', 'rpscan-connector' ); ?></p>
			<h2><?php esc_html_e( '2. Pair the CLI (optional)', 'rpscan-connector' ); ?></h2>
			<ol>
				<li><?php esc_html_e( 'On the scanner host run: rpscan connector pair --site https://example.com --store store.json', 'rpscan-connector' ); ?></li>
				<li><?php esc_html_e( 'Copy the token it prints once into Settings → RPscan → Pairing and save.', 'rpscan-connector' ); ?></li>
				<li><?php esc_html_e( 'Verify from the CLI: rpscan connector inventory --site https://example.com --store store.json', 'rpscan-connector' ); ?></li>
			</ol>
			<h2><?php esc_html_e( '3. Quick Scan vs Full Scan', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Quick Scan runs the cheap, in-process checks. Full Scan adds checks that may call WordPress.org for the latest release or inspect more files. Every step is bounded; the browser shows real progress and you can cancel at any time.', 'rpscan-connector' ); ?></p>
			<h2><?php esc_html_e( '4. Reading a finding', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Severity is the potential impact. Confidence is how certain the observation is. Status is what this run actually saw: PASS, WARN, FAIL, NOT RUN, N/A or ERROR. A check that did not run is never counted as safe.', 'rpscan-connector' ); ?></p>
			<h2><?php esc_html_e( '5. Evidence and remediation', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Open a check from the Findings table to see the evidence string, the affected component, remediation guidance and the command or page used to verify the fix. No secret value is included in evidence.', 'rpscan-connector' ); ?></p>
			<h2><?php esc_html_e( '6. Export and compare', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Export Report writes a self-contained HTML file; Export JSON writes the raw report for CI. The History page and the dashboard comparison show new, resolved and still-open checks between runs.', 'rpscan-connector' ); ?></p>
			<h2><?php esc_html_e( '7. AI and its limits', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'AI runs only from the CLI with a local key file. It annotates existing findings; it cannot create findings, change severity or widen scope. With AI disabled no request is sent.', 'rpscan-connector' ); ?></p>
			<h2><?php esc_html_e( '8. Security and privacy', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Only manage_options users can scan or read reports. State-changing actions require a nonce and the capability; the nonce alone is never authorization. No key, token, password or user record is stored in reports. Uninstalling removes all plugin options.', 'rpscan-connector' ); ?></p>
			<h2><?php esc_html_e( '9. Performance settings and re-testing after a fix', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Settings → RPscan lets you keep between 1 and 25 scans in history; a scan runs in short slices with a 300 s ceiling and a single concurrent run. After you fix something, press “Re-scan Failed Checks” to re-run only the checks that were WARN, FAIL, NOT RUN or ERROR, then compare with History to see what actually changed.', 'rpscan-connector' ); ?></p>
			<h2><?php esc_html_e( '10. Troubleshooting', 'rpscan-connector' ); ?></h2>
			<ul>
				<li><?php esc_html_e( 'HTTP-header checks show NOT RUN: the site runs on a single-threaded PHP server. Use the RPscan CLI external scan for those headers.', 'rpscan-connector' ); ?></li>
				<li><?php esc_html_e( 'A scan reports ERROR: open Diagnostics and include the check ID in a support request.', 'rpscan-connector' ); ?></li>
				<li><?php esc_html_e( 'CLI gets 401: the token is wrong or was rotated. Re-pair. A 429 means the rate limit was hit; wait a minute.', 'rpscan-connector' ); ?></li>
			</ul>
			<h2><?php esc_html_e( '11. Revoke and clean up', 'rpscan-connector' ); ?></h2>
			<p><?php esc_html_e( 'Revoke pairing on the Settings page. Deactivate and delete the plugin to remove its options. The test fixtures in tests/security-lab are NOT part of the plugin package and must never be installed on production.', 'rpscan-connector' ); ?></p>
			<p class="rpscan-meta"><?php esc_html_e( 'Authorized security testing only. This plugin is read-only by design.', 'rpscan-connector' ); ?></p>
		</div>
		<?php
	}

	/**
	 * Standalone HTML report used by the export button.
	 *
	 * @param array $scan Scan payload.
	 * @return string
	 */
	private function html_report( $scan ) {
		$title = sprintf( 'RPscan Connector report — %s', isset( $scan['generated_at'] ) ? $scan['generated_at'] : gmdate( 'c' ) );
		$rows  = '';
		foreach ( (array) ( isset( $scan['checks'] ) ? $scan['checks'] : array() ) as $c ) {
			$rows .= '<tr class="s-' . esc_attr( $c['status'] ) . '">'
				. '<td>' . esc_html( strtoupper( $c['severity'] ) ) . '</td>'
				. '<td>' . esc_html( isset( self::STATUS_LABELS[ $c['status'] ] ) ? self::STATUS_LABELS[ $c['status'] ] : $c['status'] ) . '</td>'
				. '<td><code>' . esc_html( $c['check_id'] ) . '</code><br>' . esc_html( $c['title'] ) . '</td>'
				. '<td>' . esc_html( $c['category'] ) . '</td>'
				. '<td>' . esc_html( $c['confidence'] ) . '</td>'
				. '<td>' . esc_html( $c['evidence'] ) . '</td>'
				. '<td>' . esc_html( $c['remediation'] ) . '</td>'
				. '<td>' . esc_html( isset( $c['verification'] ) ? $c['verification'] : '' ) . '</td>'
				. '</tr>';
		}
		$lim = '';
		foreach ( (array) ( isset( $scan['limitations'] ) ? $scan['limitations'] : array() ) as $l ) {
			$lim .= '<li>' . esc_html( $l ) . '</li>';
		}
		$meta = esc_html( wp_json_encode( array( 'scan_id' => isset( $scan['scan_id'] ) ? $scan['scan_id'] : '', 'mode' => isset( $scan['mode'] ) ? $scan['mode'] : '', 'status' => isset( $scan['status'] ) ? $scan['status'] : '', 'total' => isset( $scan['total'] ) ? $scan['total'] : 0, 'summary' => isset( $scan['summary'] ) ? $scan['summary'] : array() ), JSON_PRETTY_PRINT ) );
		return '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' . esc_html( $title ) . '</title>'
			. '<style>body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:24px;color:#1d2327;background:#fff}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid #dcdcde;padding:8px;text-align:left;vertical-align:top}th{background:#f6f7f7}code{font-family:ui-monospace,Menlo,Consolas,monospace}tr.s-fail td:first-child{color:#7a1010;font-weight:700}tr.s-warn td:first-child{color:#6a4b00}.meta{background:#f6f7f7;border:1px solid #dcdcde;border-radius:8px;padding:12px;white-space:pre-wrap}@media print{body{margin:0}}</style></head><body>'
			. '<h1>' . esc_html( $title ) . '</h1>'
			. '<p>Read-only observations from inside WordPress. A PASS does not prove the site is safe; NOT RUN is never a pass.</p>'
			. '<pre class="meta">' . $meta . '</pre>'
			. '<table><thead><tr><th>Severity</th><th>Status</th><th>Check</th><th>Category</th><th>Confidence</th><th>Evidence</th><th>Remediation</th><th>Verification</th></tr></thead><tbody>' . $rows . '</tbody></table>'
			. '<h2>Limitations</h2><ul>' . $lim . '</ul></body></html>';
	}
}
