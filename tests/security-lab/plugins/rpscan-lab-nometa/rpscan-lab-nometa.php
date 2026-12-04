<?php
/**
 * Plugin Name: RPscan Lab No Metadata
 * Description: Installed but inactive fixture with no Version header, used to check inventory robustness.
 * Author: RPscan Lab
 */

defined( 'ABSPATH' ) || exit;

add_action( 'init', 'rpscan_lab_nometa_init' );

function rpscan_lab_nometa_init() {
	// Deliberately empty: this fixture tests missing metadata, not behaviour.
}
