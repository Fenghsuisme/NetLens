<?php
function connect($dsn, $u, $p) {
    return new PDO($dsn, $u, $p, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        // ruleid: compat-php85-pdo-driver-constants
        PDO::MYSQL_ATTR_INIT_COMMAND => 'SET NAMES utf8mb4',
    ]);
}
