<?php
function keepalive($client, $link) {
    $client->ping();
    return mysqli_query($link, 'SELECT 1');
}
