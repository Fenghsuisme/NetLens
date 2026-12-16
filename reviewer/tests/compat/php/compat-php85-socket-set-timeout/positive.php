<?php
function slow($fp) {
    // ruleid: compat-php85-socket-set-timeout
    socket_set_timeout($fp, 5);
}
