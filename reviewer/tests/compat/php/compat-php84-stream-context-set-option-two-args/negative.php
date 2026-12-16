<?php
function ctx($c) {
    stream_context_set_option($c, 'http', 'timeout', 5);
    stream_context_set_options($c, ['http' => ['timeout' => 5]]);
}
