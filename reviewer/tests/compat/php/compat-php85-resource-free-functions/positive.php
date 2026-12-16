<?php
function fetch($url) {
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    $body = curl_exec($ch);
    // ruleid: compat-php85-resource-free-functions
    curl_close($ch);
    $img = imagecreatefromstring($body);
    // ruleid: compat-php85-resource-free-functions
    imagedestroy($img);
    return $body;
}
