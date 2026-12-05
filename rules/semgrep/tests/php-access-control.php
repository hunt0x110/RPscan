<?php
function vulnerable_option_write() {
    // ruleid: rpscan-wp-request-write-without-capability
    update_option('lab_flag', sanitize_text_field(wp_unslash($_POST['value'])));
}

function vulnerable_site_option_write() {
    // ruleid: rpscan-wp-request-write-without-capability
    update_site_option('lab_note', $_REQUEST['note']);
}

function fixed_capability_guard() {
    // ok: rpscan-wp-request-write-without-capability
    if ( ! current_user_can('manage_options') ) {
        wp_die('forbidden', 403);
    }
    update_option('lab_flag', sanitize_text_field(wp_unslash($_POST['value'])));
}

function fixed_capability_statement() {
    // ok: rpscan-wp-request-write-without-capability
    current_user_can('manage_options') || wp_die('forbidden');
    update_option('lab_flag', sanitize_text_field(wp_unslash($_POST['value'])));
}

function fixed_no_request_data() {
    // ok: rpscan-wp-request-write-without-capability
    update_option('lab_flag', 'set');
}
