<?php
function peek($obj) {
    $p = new ReflectionProperty($obj, 'secret');
    return $p->getValue($obj);
}
