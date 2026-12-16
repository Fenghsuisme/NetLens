<?php
class Order {
    public $id;
    public function __construct($id) {
        $this->id = $id;
        // ruleid: compat-php82-dynamic-properties
        $this->createdAt = time();
    }
    public function tag($t) {
        // ruleid: compat-php82-dynamic-properties
        $this->tag = $t;
    }
}
