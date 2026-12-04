<?php
function vulnerable_output() {
    // ruleid: rpscan-php-tainted-input-to-output
    echo $_GET['name'];
}

function fixed_no_user_input() {
    // ok: rpscan-php-tainted-input-to-output
    echo 'Hello visitor';
}

function fixed_escaped_output() {
    // ok: rpscan-php-tainted-input-to-output
    echo esc_html($_GET['name']);
}

function fixed_attr_output() {
    // ok: rpscan-php-tainted-input-to-output
    echo esc_attr($_GET['class']);
}

function fixed_integer_output() {
    // ok: rpscan-php-tainted-input-to-output
    echo intval($_GET['page']);
}

function fixed_cast_output() {
    // ok: rpscan-php-tainted-input-to-output
    echo (int) $_GET['post_id'];
}
