<?php
function getConfig(): array
{
    try {
        return loadConfig();
    } finally {
        cleanup();
    }
}
