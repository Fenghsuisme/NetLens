<?php
function find($db, $id) {
    // ruleid: compat-php86-mysqli-stmt-init-get-charset
    $stmt = $db->stmt_init();
    $stmt->prepare('SELECT * FROM users WHERE id = ?');
    return $stmt;
}
