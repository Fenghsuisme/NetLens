<?php
class Conn {
    public function __construct(private string $dsn) {
        if ($dsn === '') {
            // ruleid: compat-php86-construct-return-value
            return false;
        }
    }
}
