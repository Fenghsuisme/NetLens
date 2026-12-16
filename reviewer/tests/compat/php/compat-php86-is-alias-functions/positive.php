<?php
function valid($id, $price) {
    // ruleid: compat-php86-is-alias-functions
    if (!is_integer($id)) { return false; }
    // ruleid: compat-php86-is-alias-functions
    return doubleval($price) > 0;
}
