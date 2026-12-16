<?php
function words($s) {
    // ruleid: compat-php86-mbregex
    return mb_split('\s+', $s);
}
