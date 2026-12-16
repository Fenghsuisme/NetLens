<?php
function connect($dsn, $u, $p) {
    return new PDO($dsn, $u, $p, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        Pdo\Mysql::ATTR_INIT_COMMAND => 'SET NAMES utf8mb4',
    ]);
}
