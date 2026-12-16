<?php
class User {
    public $name;
    protected ?int $age = null;
    private static $count = 0;
    public function __construct(private string $email, public readonly int $id = 0) {
        $this->name = 'x';
        $this->age = 3;
        $this->email = $email;
    }
}
#[\AllowDynamicProperties]
class Bag { public function put($v) { $this->anything = $v; } }
class Magic {
    private $data = [];
    public function __set($k, $v) { $this->data[$k] = $v; }
    public function f() { $this->dynamic = 1; }
}
class Plain extends stdClass { public function f() { $this->x = 1; } }
