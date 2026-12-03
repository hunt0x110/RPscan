<?php
function vulnerable_command() {
    // ruleid: rpscan-php-tainted-input-to-command
    system('ping ' . $_GET['host']);
}

function fixed_constant_command() {
    // ok: rpscan-php-tainted-input-to-command
    system('/usr/bin/true');
}
