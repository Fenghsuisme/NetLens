<?php
function valid($id, $price) {
    if (!is_int($id)) { return false; }
    return floatval($price) > 0;
}
