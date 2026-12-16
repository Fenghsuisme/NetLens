<?php
function rows($path) {
    $f = new SplFileObject($path);
    $out = [];
    // ruleid: compat-php86-splfileobject-csv
    while (($r = $f->fgetcsv(',', '"', '')) !== false) { $out[] = $r; }
    return $out;
}
