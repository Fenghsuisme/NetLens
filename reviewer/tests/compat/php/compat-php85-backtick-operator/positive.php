<?php
function listing($dir) {
    // ruleid: compat-php85-backtick-operator
    $out = `ls -la`;
    return $out;
}
