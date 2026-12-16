<?php
function run($stmt) {
    // ruleid: compat-php85-mysqli-execute
    return mysqli_execute($stmt);
}
