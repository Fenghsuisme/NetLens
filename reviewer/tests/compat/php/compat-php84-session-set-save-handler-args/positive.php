<?php
function init() {
    // ruleid: compat-php84-session-set-save-handler-args
    session_set_save_handler('s_open', 's_close', 's_read', 's_write', 's_destroy', 's_gc');
}
