<?php
function label($x) {
    switch ($x) {
        case 1:
            return 'one';
        default:
            return 'other';
    }
}

enum Status: string {
    case Active = 'active';
    case Inactive = 'inactive';
}

enum Suit {
    case Hearts;
    case Spades;
}
