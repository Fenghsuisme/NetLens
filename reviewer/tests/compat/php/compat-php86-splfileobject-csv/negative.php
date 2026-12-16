<?php
function rows($path) {
    $fh = fopen($path, 'r');
    $out = [];
    while (($r = fgetcsv($fh, null, ',', '"', '')) !== false) { $out[] = $r; }
    return $out;
}
