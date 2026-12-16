<?php
function label($x) {
    switch ($x) {
        // ruleid: compat-php85-case-semicolon
        case 1;
            return 'one';
        default:
            return 'other';
    }
}

enum Level: int {
    case Low = 1;
    public function label(): string {
        switch ($this->value) {
            // ruleid: compat-php85-case-semicolon
            case 1;
                return 'low';
            default:
                return 'other';
        }
    }
}
