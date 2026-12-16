<?php
function conv($s) {
    $a = mb_convert_encoding($s, 'UTF-8', 'ISO-8859-1');
    return iconv('UTF-8', 'ISO-8859-1', $a);
}
