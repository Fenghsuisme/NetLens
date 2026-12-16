<?php
class Job {
    public static function run() { return 1; }
    public function a() {
        // ruleid: compat-php82-relative-callables
        return call_user_func('self::run');
    }
    public function b() {
        // ruleid: compat-php82-relative-callables
        return call_user_func(['static', 'run']);
    }
}
