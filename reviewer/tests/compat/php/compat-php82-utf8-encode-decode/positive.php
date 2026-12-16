<?php
function conv($s) {
    // ruleid: compat-php82-utf8-encode-decode
    $a = utf8_encode($s);
    // ruleid: compat-php82-utf8-encode-decode
    return utf8_decode($a);
}
