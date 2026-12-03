<?php
function vulnerable_query($wpdb) {
    // ruleid: rpscan-php-tainted-input-to-sql
    $wpdb->query("SELECT * FROM wp_users WHERE ID = " . $_GET['id']);
}

function fixed_constant_query($wpdb) {
    // ok: rpscan-php-tainted-input-to-sql
    $wpdb->query('SELECT COUNT(*) FROM wp_users');
}
