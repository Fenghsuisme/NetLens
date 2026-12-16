<?php
function greet($name, $n) {
    // ruleid: compat-php82-dollar-brace-interpolation
    echo "Hello ${name}!";
    // ruleid: compat-php82-dollar-brace-interpolation
    $s = "count: ${n} items";
    return $s;
}
