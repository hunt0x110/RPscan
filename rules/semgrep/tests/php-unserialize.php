<?php
function vulnerable_unserialize() {
    // ruleid: rpscan-php-tainted-input-to-unserialize
    return unserialize($_POST['payload']);
}

function fixed_constant_unserialize() {
    // ok: rpscan-php-tainted-input-to-unserialize
    return unserialize('a:0:{}');
}
