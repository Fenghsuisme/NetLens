<?php
function greet($name, $arr) {
    echo "Hello {$name}!";
    echo "Hello $name";
    echo 'Literal ${name} in single quotes';
    echo "Item {$arr['k']}";
    echo "Escaped \${name}";
}
