<?php
function find($db, $id) {
    return $db->prepare('SELECT * FROM users WHERE id = ?');
}
