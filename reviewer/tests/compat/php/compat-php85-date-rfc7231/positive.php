<?php
function lastModified(DateTime $t) {
    // ruleid: compat-php85-date-rfc7231
    return $t->format(DATE_RFC7231);
}
