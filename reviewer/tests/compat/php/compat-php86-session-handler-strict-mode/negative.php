<?php
function boot() {
    ini_set('session.save_path', '/tmp');
    session_start();
}
