<?php
function norm($v) {
    // ruleid: compat-php85-non-canonical-casts
    $n = (integer) $v;
    // ruleid: compat-php85-non-canonical-casts
    return (boolean)$n;
}
