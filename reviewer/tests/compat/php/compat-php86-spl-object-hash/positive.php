<?php
function key($obj) {
    // ruleid: compat-php86-spl-object-hash
    return spl_object_hash($obj);
}
