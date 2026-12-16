<?php
function sortNames(array $names) {
    // ruleid: compat-php86-strcoll-sort-locale-string
    usort($names, fn($a, $b) => strcoll($a, $b));
    // ruleid: compat-php86-strcoll-sort-locale-string
    sort($names, SORT_LOCALE_STRING);
    return $names;
}
