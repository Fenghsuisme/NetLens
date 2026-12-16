<?php
function peek($obj) {
    $p = new ReflectionProperty($obj, 'secret');
    // ruleid: compat-php85-reflection-setaccessible
    $p->setAccessible(true);
    return $p->getValue($obj);
}
