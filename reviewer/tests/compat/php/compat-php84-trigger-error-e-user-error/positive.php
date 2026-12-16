<?php
function fail($m) {
    // ruleid: compat-php84-trigger-error-e-user-error
    trigger_error($m, E_USER_ERROR);
}
