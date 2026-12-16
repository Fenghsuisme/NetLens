<?php
function export($fh, $rows, $line) {
    foreach ($rows as $r) {
        // ruleid: compat-php84-csv-escape-default
        fputcsv($fh, $r);
    }
    // ruleid: compat-php84-csv-escape-default
    return str_getcsv($line);
}
