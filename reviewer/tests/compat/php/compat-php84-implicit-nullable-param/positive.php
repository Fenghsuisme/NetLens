<?php
// ruleid: compat-php84-implicit-nullable-param
function find(string $name = null) { return $name; }
class Repo {
    // ruleid: compat-php84-implicit-nullable-param
    public function get(int $id, Logger $log = null) { return $id; }
}
