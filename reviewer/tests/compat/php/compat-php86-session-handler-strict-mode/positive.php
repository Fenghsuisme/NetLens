<?php
function boot($redis) {
    // ruleid: compat-php86-session-handler-strict-mode
    session_set_save_handler(new RedisSessionHandler($redis), true);
    session_start();
}
