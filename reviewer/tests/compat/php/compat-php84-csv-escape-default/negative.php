<?php
function export($fh, $rows, $line) {
    foreach ($rows as $r) {
        fputcsv($fh, $r, ',', '"', '');
    }
    fgetcsv($fh, null, ',', '"', '\\');
    return str_getcsv($line, escape: '');
}
