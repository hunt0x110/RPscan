<?php
function vulnerable_lfi() {
    // ruleid: rpscan-php-tainted-input-to-file-path
    echo file_get_contents($_GET['file']);
}

function vulnerable_include() {
    // ruleid: rpscan-php-tainted-input-to-file-path
    include $_POST['template'];
}

function fixed_basename() {
    // ok: rpscan-php-tainted-input-to-file-path
    echo file_get_contents('/srv/uploads/' . basename($_GET['file']));
}

function fixed_integer() {
    // ok: rpscan-php-tainted-input-to-file-path
    readfile('/srv/uploads/' . intval($_GET['id']) . '.pdf');
}

function fixed_constant() {
    // ok: rpscan-php-tainted-input-to-file-path
    readfile('/srv/uploads/notes.txt');
}
