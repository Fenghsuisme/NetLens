<?php
function sortNames(array $names) {
    $c = new Collator('zh_TW');
    $c->sort($names);
    return $names;
}
