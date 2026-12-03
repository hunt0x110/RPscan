<?php
function vulnerable_output() {
    // ruleid: rpscan-php-tainted-input-to-output
    echo $_GET['name'];
}

function fixed_no_user_input() {
    // ok: rpscan-php-tainted-input-to-output
    echo 'Hello visitor';
}
