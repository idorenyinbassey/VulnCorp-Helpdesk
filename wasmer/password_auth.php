<?php
/**
 * Verify a shared gateway password without exposing it in logs or output.
 * The minimum length matches the gateway's runtime configuration requirement.
 */
function wasmer_gateway_password_matches(string $expected, string $provided): bool
{
    return strlen($expected) >= 20 && hash_equals($expected, $provided);
}
