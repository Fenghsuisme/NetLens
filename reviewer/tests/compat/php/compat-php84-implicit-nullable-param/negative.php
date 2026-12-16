<?php
function find(?string $name = null) { return $name; }
function find2(string|null $name = null) { return $name; }
function find3($name = null) { return $name; }
function find4(mixed $name = null) { return $name; }
function find5(string $name = 'x') { return $name; }
$x = null;
