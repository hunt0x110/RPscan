<?php
/**
 * Minimal admin settings screen: pair, inspect and revoke.
 *
 * @package RPscan_Connector
 */

defined( 'ABSPATH' ) || exit;

/**
 * Settings UI under Settings → RPscan Connector.
 */
class RPscan_Admin {

	const CAPABILITY = 'manage_options';
	const PAGE       = 'rpscan-connector';

	/**
	 * Register the settings page.
	 *
	 * @return void
	 */
	public function register_menu() {
		add_options_page(
			__( 'RPscan Connector', 'rpscan-connector' ),
			__( 'RPscan Connector', 'rpscan-connector' ),
			self::CAPABILITY,
			self::PAGE,
			array( $this, 'render' )
		);
	}

	/**
	 * Save a pairing token. Only the HMAC is stored.
	 *
	 * @return void
	 */
	public function handle_save() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to change connector settings.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_connector_save' );
		$token = isset( $_POST['rpscan_token'] ) ? trim( sanitize_text_field( wp_unslash( $_POST['rpscan_token'] ) ) ) : '';
		$label = isset( $_POST['rpscan_label'] ) ? sanitize_text_field( wp_unslash( $_POST['rpscan_label'] ) ) : '';
		$allow = isset( $_POST['rpscan_allow_insecure_local'] ) ? '1' : '0';
		update_option( 'rpscan_connector_allow_insecure_local', '1' === $allow, false );
		$ok = RPscan_Auth::store_token( $token, $label );
		RPscan_Audit::record( 'admin', $ok ? 'token_stored' : 'token_rejected', '' );
		$args = array( 'page' => self::PAGE, 'rpscan_notice' => $ok ? 'saved' : 'invalid' );
		wp_safe_redirect( add_query_arg( $args, admin_url( 'options-general.php' ) ) );
		exit;
	}

	/**
	 * Revoke the pairing token.
	 *
	 * @return void
	 */
	public function handle_revoke() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			wp_die( esc_html__( 'You are not allowed to change connector settings.', 'rpscan-connector' ), 403 );
		}
		check_admin_referer( 'rpscan_connector_revoke' );
		RPscan_Auth::revoke_token();
		RPscan_Audit::record( 'admin', 'token_revoked', '' );
		wp_safe_redirect( add_query_arg( array( 'page' => self::PAGE, 'rpscan_notice' => 'revoked' ), admin_url( 'options-general.php' ) ) );
		exit;
	}

	/**
	 * Render the settings page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( self::CAPABILITY ) ) {
			return;
		}
		$notice  = isset( $_GET['rpscan_notice'] ) ? sanitize_key( wp_unslash( $_GET['rpscan_notice'] ) ) : '';
		$has     = RPscan_Auth::has_token();
		$label   = get_option( RPscan_Auth::OPTION_LABEL, '' );
		$issued  = (int) get_option( RPscan_Auth::OPTION_ISSUED, 0 );
		$insecure = (bool) get_option( 'rpscan_connector_allow_insecure_local', false );
		?>
		<div class="wrap">
			<h1><?php esc_html_e( 'RPscan Connector', 'rpscan-connector' ); ?></h1>
			<p>
				<?php esc_html_e( 'This plugin is read-only. It exposes an authenticated inventory and configuration checks to the RPscan CLI. It never edits files, settings or content.', 'rpscan-connector' ); ?>
			</p>
			<?php if ( 'saved' === $notice ) : ?>
				<div class="notice notice-success"><p><?php esc_html_e( 'Pairing token stored as a hash.', 'rpscan-connector' ); ?></p></div>
			<?php elseif ( 'invalid' === $notice ) : ?>
				<div class="notice notice-error"><p><?php esc_html_e( 'The token format is invalid. Expected 32-128 URL-safe characters.', 'rpscan-connector' ); ?></p></div>
			<?php elseif ( 'revoked' === $notice ) : ?>
				<div class="notice notice-success"><p><?php esc_html_e( 'Pairing revoked.', 'rpscan-connector' ); ?></p></div>
			<?php endif; ?>

			<h2><?php esc_html_e( 'Status', 'rpscan-connector' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Pairing', 'rpscan-connector' ); ?></th>
					<td>
						<?php if ( $has ) : ?>
							<strong><?php esc_html_e( 'paired', 'rpscan-connector' ); ?></strong>
							<?php if ( $label ) : ?>
								— <?php echo esc_html( $label ); ?>
							<?php endif; ?>
							<?php if ( $issued ) : ?>
								<br /><small><?php echo esc_html( sprintf( /* translators: %s: date */ __( 'token issued %s', 'rpscan-connector' ), gmdate( 'Y-m-d H:i', $issued ) . ' UTC' ) ); ?></small>
							<?php endif; ?>
						<?php else : ?>
							<strong><?php esc_html_e( 'not paired', 'rpscan-connector' ); ?></strong>
						<?php endif; ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Transport', 'rpscan-connector' ); ?></th>
					<td>
						<?php echo is_ssl() ? esc_html__( 'HTTPS', 'rpscan-connector' ) : esc_html__( 'plain HTTP (blocked unless loopback opt-in below)', 'rpscan-connector' ); ?>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Plugin version', 'rpscan-connector' ); ?></th>
					<td><?php echo esc_html( RPSCAN_CONNECTOR_VERSION ); ?></td>
				</tr>
			</table>

			<h2><?php esc_html_e( 'Pairing', 'rpscan-connector' ); ?></h2>
			<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
				<input type="hidden" name="action" value="rpscan_connector_save" />
				<?php wp_nonce_field( 'rpscan_connector_save' ); ?>
				<table class="form-table" role="presentation">
					<tr>
						<th scope="row"><label for="rpscan_token"><?php esc_html_e( 'Token from RPscan CLI', 'rpscan-connector' ); ?></label></th>
						<td>
							<input type="password" class="regular-text" id="rpscan_token" name="rpscan_token" autocomplete="off" spellcheck="false" />
							<p class="description"><?php esc_html_e( 'The token is printed once by `rpscan connector pair`. Only a keyed hash is stored.', 'rpscan-connector' ); ?></p>
						</td>
					</tr>
					<tr>
						<th scope="row"><label for="rpscan_label"><?php esc_html_e( 'Label (optional)', 'rpscan-connector' ); ?></label></th>
						<td><input type="text" class="regular-text" id="rpscan_label" name="rpscan_label" /></td>
					</tr>
					<tr>
						<th scope="row"><?php esc_html_e( 'Local labs', 'rpscan-connector' ); ?></th>
						<td>
							<label>
								<input type="checkbox" name="rpscan_allow_insecure_local" value="1" <?php checked( $insecure ); ?> />
								<?php esc_html_e( 'Allow plain HTTP for loopback hosts only (127.0.0.1, localhost, ::1).', 'rpscan-connector' ); ?>
							</label>
						</td>
					</tr>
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

			<h2><?php esc_html_e( 'Recent connector activity', 'rpscan-connector' ); ?></h2>
			<table class="widefat striped">
				<thead>
					<tr>
						<th><?php esc_html_e( 'Time (UTC)', 'rpscan-connector' ); ?></th>
						<th><?php esc_html_e( 'Route', 'rpscan-connector' ); ?></th>
						<th><?php esc_html_e( 'Outcome', 'rpscan-connector' ); ?></th>
						<th><?php esc_html_e( 'Client', 'rpscan-connector' ); ?></th>
						<th><?php esc_html_e( 'Detail', 'rpscan-connector' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php $rows = RPscan_Audit::recent( 20 ); ?>
					<?php if ( empty( $rows ) ) : ?>
						<tr><td colspan="5"><?php esc_html_e( 'No connector requests recorded yet.', 'rpscan-connector' ); ?></td></tr>
					<?php else : ?>
						<?php foreach ( $rows as $row ) : ?>
							<tr>
								<td><?php echo esc_html( gmdate( 'Y-m-d H:i:s', (int) $row['time'] ) ); ?></td>
								<td><?php echo esc_html( $row['route'] ); ?></td>
								<td><?php echo esc_html( $row['outcome'] ); ?></td>
								<td><?php echo esc_html( $row['ip'] ); ?></td>
								<td><?php echo esc_html( $row['detail'] ); ?></td>
							</tr>
						<?php endforeach; ?>
					<?php endif; ?>
				</tbody>
			</table>
		</div>
		<?php
	}
}
