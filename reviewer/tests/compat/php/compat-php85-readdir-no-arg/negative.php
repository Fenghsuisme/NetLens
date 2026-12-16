<?php
function names($dir) {
    $h = opendir($dir);
    $out = [];
    while (($f = readdir($h)) !== false) { $out[] = $f; }
    closedir($h);
    return $out;
}
