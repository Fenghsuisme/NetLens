<?php
function words($s) {
    return preg_split('/\s+/u', $s);
}
