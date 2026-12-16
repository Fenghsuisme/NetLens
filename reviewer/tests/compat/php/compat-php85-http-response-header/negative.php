<?php
function status($url) {
    $body = file_get_contents($url);
    return http_get_last_response_headers()[0];
}
