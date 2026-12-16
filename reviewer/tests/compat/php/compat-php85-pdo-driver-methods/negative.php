<?php
function setup(Pdo\Sqlite $db) {
    $db->createFunction('md5rev', fn($s) => strrev(md5($s)), 1);
}
