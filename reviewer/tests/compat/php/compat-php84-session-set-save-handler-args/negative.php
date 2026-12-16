<?php
function init($handler) {
    session_set_save_handler($handler, true);
}
