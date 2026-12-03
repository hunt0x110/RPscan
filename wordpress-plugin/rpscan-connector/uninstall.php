<?php
/**
 * Uninstall cleanup: remove pairing material and audit rows only.
 *
 * @package RPscan_Connector
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

delete_option( 'rpscan_connector_token_hash' );
delete_option( 'rpscan_connector_token_label' );
delete_option( 'rpscan_connector_token_issued' );
delete_option( 'rpscan_connector_created' );
delete_option( 'rpscan_connector_audit' );
delete_option( 'rpscan_connector_allow_insecure_local' );
delete_transient( 'rpscan_connector_rl' );
