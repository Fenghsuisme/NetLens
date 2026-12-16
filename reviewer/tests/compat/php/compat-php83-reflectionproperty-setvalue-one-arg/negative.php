<?php
function reset_counter($obj, $form) {
    $p = new ReflectionProperty('Counter', 'count');
    $p->setValue(null, 0);
    $p->setValue($obj, 1);
    $form->setValue('x');
}
