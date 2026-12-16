<?php
function lastModified(DateTime $t) {
    return $t->format(DATE_RFC2822);
}
