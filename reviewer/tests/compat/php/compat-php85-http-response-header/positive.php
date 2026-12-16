<?php
function status($url) {
    $body = file_get_contents($url);
    // ruleid: compat-php85-http-response-header
    return $http_response_header[0];
}
