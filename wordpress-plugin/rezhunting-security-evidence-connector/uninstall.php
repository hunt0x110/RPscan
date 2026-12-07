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
delete_option( 'rpscan_connector_last_scan' );
delete_option( 'rpscan_connector_scan_history' );
delete_option( 'rpscan_connector_scan_state' );
delete_option( 'rpscan_connector_scan_lock' );
delete_option( 'rpscan_connector_triage' );
delete_option( 'rpscan_connector_history_limit' );
delete_option( 'rpscan_connector_ai' );
delete_site_transient( 'rpscan_core_latest' );
delete_transient( 'rpscan_connector_rl' );
