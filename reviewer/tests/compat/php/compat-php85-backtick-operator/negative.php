<?php
function listing($db) {
    $sql = "SELECT * FROM `users` WHERE id = 1";
    return shell_exec('ls -la');
}
function insert($db) {
    return $db->query("INSERT INTO `log` (`a`, `b`) VALUES (1, 2)");
}
