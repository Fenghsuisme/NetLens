<?php
function slow($fp) {
    stream_set_timeout($fp, 5);
}
