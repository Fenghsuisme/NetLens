<?php
function keepalive($link) {
    // ruleid: compat-php84-mysqli-ping-kill-refresh
    if (!mysqli_ping($link)) { return false; }
    $db = new mysqli('localhost', 'u', 'p', 'd');
    // ruleid: compat-php84-mysqli-ping-kill-refresh
    return $db->ping();
}
