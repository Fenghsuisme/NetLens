<?php
function db($fp) {
    $conn = odbc_connect('dsn', 'u', 'p');
    if ($conn === false) { return null; }
    if (!is_resource($fp)) { return null; }
    return $conn;
}
