<?php
function enc($s) {
    // ruleid: compat-php82-mbstring-pseudo-encodings
    $a = mb_convert_encoding($s, 'HTML-ENTITIES', 'UTF-8');
    // ruleid: compat-php82-mbstring-pseudo-encodings
    $b = mb_convert_encoding($s, "BASE64");
    return $a . $b;
}
