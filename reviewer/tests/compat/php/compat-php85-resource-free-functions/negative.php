<?php
function fetch($url) {
    $ch = curl_init($url);
    $body = curl_exec($ch);
    unset($ch);
    return $body;
}
