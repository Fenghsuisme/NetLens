<?php
function names($dir) {
    opendir($dir);
    $out = [];
    // ruleid: compat-php85-readdir-no-arg
    while (($f = readdir()) !== false) { $out[] = $f; }
    // ruleid: compat-php85-readdir-no-arg
    closedir();
    return $out;
}
