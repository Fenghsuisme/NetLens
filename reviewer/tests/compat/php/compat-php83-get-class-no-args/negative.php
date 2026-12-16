<?php
class Base {
    public function name() { return get_class($this); }
    public function parentName() { return get_parent_class($this); }
    public function cls() { return static::class; }
}
