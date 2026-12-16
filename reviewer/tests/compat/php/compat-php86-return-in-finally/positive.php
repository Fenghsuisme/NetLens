<?php
function getConfig(): array
{
    try {
        return loadConfig();
    } finally {
        // ruleid: compat-php86-return-in-finally
        return [];
    }
}
