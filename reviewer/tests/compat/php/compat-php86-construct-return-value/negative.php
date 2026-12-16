<?php
class Conn {
    public function __construct(private string $dsn) {
        if ($dsn === '') {
            return;
        }
        $this->check = function () { return true; };
    }
}
