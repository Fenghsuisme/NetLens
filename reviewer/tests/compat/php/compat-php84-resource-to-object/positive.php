<?php
function db() {
    $conn = odbc_connect('dsn', 'u', 'p');
    // ruleid: compat-php84-resource-to-object
    if (!is_resource($conn)) { return null; }
    return $conn;
}
