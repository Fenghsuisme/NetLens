<?php
function fail($m) {
    trigger_error($m, E_USER_WARNING);
    throw new RuntimeException($m);
}
