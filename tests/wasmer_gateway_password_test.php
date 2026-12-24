<?php
require_once __DIR__ . '/../wasmer/password_auth.php';

function expect_result(string $label, bool $expected, bool $actual): void
{
    if ($actual !== $expected) {
        fwrite(STDERR, "FAIL: {$label}\n");
        exit(1);
    }
    echo "PASS: {$label}\n";
}

// Disposable test value exists only in this process; it is never printed,
// persisted, or sent to the deployed application.
$temporary_password = bin2hex(random_bytes(24));

expect_result('correct temporary password is accepted', true,
    wasmer_gateway_password_matches($temporary_password, $temporary_password));
expect_result('incorrect password is rejected', false,
    wasmer_gateway_password_matches($temporary_password, 'incorrect-password-value'));
expect_result('empty password is rejected', false,
    wasmer_gateway_password_matches($temporary_password, ''));
expect_result('configured password shorter than 20 characters is rejected', false,
    wasmer_gateway_password_matches('short-test-value', 'short-test-value'));

unset($temporary_password);
echo "Gateway password authentication tests passed.\n";
