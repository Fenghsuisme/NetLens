<?php
function ctx($c) {
    // ruleid: compat-php84-stream-context-set-option-two-args
    stream_context_set_option($c, ['http' => ['timeout' => 5]]);
}
