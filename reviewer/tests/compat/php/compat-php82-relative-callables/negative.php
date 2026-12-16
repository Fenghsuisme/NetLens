<?php
class Job {
    public static function run() { return 1; }
    public function a() { return call_user_func('Job::run'); }
    public function b() { return call_user_func([self::class, 'run']); }
    public function c() { return call_user_func([static::class, 'run']); }
    public function d() { return self::run(); }
}
