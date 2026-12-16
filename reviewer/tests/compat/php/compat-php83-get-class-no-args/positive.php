<?php
class Base {
    public function name() {
        // ruleid: compat-php83-get-class-no-args
        return get_class();
    }
    public function parentName() {
        // ruleid: compat-php83-get-class-no-args
        return get_parent_class();
    }
}
