<?php
// WordPress request-based SSRF. wp_remote_get/post/request accept any URL, so
// user input must be allowlisted or routed through wp_safe_remote_* (which
// validates the host). wp_safe_remote_* is deliberately NOT a sink.

function vulnerable_ssrf_get() {
    // ruleid: rpscan-php-tainted-input-to-http-request
    return wp_remote_get($_GET['url']);
}

function vulnerable_ssrf_post() {
    // ruleid: rpscan-php-tainted-input-to-http-request
    return wp_remote_post($_POST['endpoint'], array('body' => 'probe'));
}

function vulnerable_ssrf_request() {
    // ruleid: rpscan-php-tainted-input-to-http-request
    return wp_remote_request($_REQUEST['target'], array('method' => 'GET'));
}

function safe_ssrf_variant() {
    // ok: rpscan-php-tainted-input-to-http-request
    return wp_safe_remote_get($_GET['url']);
}

function fixed_constant_url() {
    // ok: rpscan-php-tainted-input-to-http-request
    return wp_remote_get('https://api.example.com/health');
}
