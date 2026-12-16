<?php
function setup(PDO $db) {
    // ruleid: compat-php85-pdo-driver-methods
    $db->sqliteCreateFunction('md5rev', fn($s) => strrev(md5($s)), 1);
}
