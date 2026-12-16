<?php
class Money {
    // ruleid: compat-php86-debuginfo-nullable
    public function __debugInfo(): ?array
    {
        return ['amount' => 1];
    }
}
