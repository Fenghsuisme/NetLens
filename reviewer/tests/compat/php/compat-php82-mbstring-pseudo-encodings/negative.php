<?php
function enc($s) {
    $a = mb_convert_encoding($s, 'UTF-8', 'ISO-8859-1');
    $b = base64_encode($s);
    $c = htmlspecialchars($s, ENT_QUOTES, 'UTF-8');
    return $a . $b . $c;
}
