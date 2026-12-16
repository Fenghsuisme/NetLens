<?php
function reset_counter() {
    $p = new ReflectionProperty('Counter', 'count');
    // ruleid: compat-php83-reflectionproperty-setvalue-one-arg
    $p->setValue(0);
}
