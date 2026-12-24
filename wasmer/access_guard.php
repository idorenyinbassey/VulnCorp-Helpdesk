<?php
// Fail-closed origin guard. Configure Cloudflare Access in front of the app
// and provide the issuer, audience, and matching RSA public key as secrets.

if (PHP_SAPI === 'cli') {
    return;
}

function wasmer_access_deny($status, $message) {
    http_response_code($status);
    header('Content-Type: text/plain; charset=utf-8');
    header('Cache-Control: no-store');
    echo $message;
    exit;
}

$issuer = rtrim((string) getenv('CF_ACCESS_ISSUER'), '/');
$audience = trim((string) getenv('CF_ACCESS_AUD'));
$public_key = (string) getenv('CF_ACCESS_PUBLIC_KEY');
$token = isset($_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'])
    ? (string) $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION']
    : '';

if ($issuer === '' || $audience === '' || trim($public_key) === '') {
    wasmer_access_deny(503, 'Access gateway is not configured.');
}
if ($token === '') {
    wasmer_access_deny(403, 'Access through the authorized student gateway is required.');
}

$parts = explode('.', $token);
if (count($parts) !== 3) {
    wasmer_access_deny(403, 'Access token is invalid.');
}

$decode_segment = function ($segment) {
    $segment = strtr($segment, '-_', '+/');
    $padding = strlen($segment) % 4;
    if ($padding) {
        $segment .= str_repeat('=', 4 - $padding);
    }
    return base64_decode($segment, true);
};

$header_json = $decode_segment($parts[0]);
$payload_json = $decode_segment($parts[1]);
$signature = $decode_segment($parts[2]);
$header = $header_json === false ? null : json_decode($header_json, true);
$claims = $payload_json === false ? null : json_decode($payload_json, true);

if (!is_array($header) || !is_array($claims) || $signature === false ||
    !isset($header['alg']) || $header['alg'] !== 'RS256') {
    wasmer_access_deny(403, 'Access token is invalid.');
}

// The mounted Wasmer volume starts empty. Create persistent PHP runtime
// directories before any application endpoint attempts to start a session.
foreach (array('/data/sessions', '/data/tmp') as $runtime_dir) {
    if (!is_dir($runtime_dir) && !@mkdir($runtime_dir, 0700, true) && !is_dir($runtime_dir)) {
        wasmer_access_deny(503, 'Persistent application storage is unavailable.');
    }
    if (!is_writable($runtime_dir)) {
        wasmer_access_deny(503, 'Persistent application storage is not writable.');
    }
}

$now = time();
$token_audiences = isset($claims['aud']) ? $claims['aud'] : array();
if (!is_array($token_audiences)) {
    $token_audiences = array($token_audiences);
}
if (!isset($claims['iss'], $claims['exp']) ||
    rtrim((string) $claims['iss'], '/') !== $issuer ||
    !in_array($audience, $token_audiences, true) ||
    !is_numeric($claims['exp']) || (int) $claims['exp'] <= $now ||
    (isset($claims['nbf']) && (!is_numeric($claims['nbf']) || (int) $claims['nbf'] > $now))) {
    wasmer_access_deny(403, 'Access token is expired or not valid for this application.');
}

$public_key = str_replace('\\n', "\n", $public_key);
$key = openssl_pkey_get_public($public_key);
if ($key === false) {
    wasmer_access_deny(503, 'Access gateway public key is not valid.');
}

$verified = openssl_verify(
    $parts[0] . '.' . $parts[1],
    $signature,
    $key,
    OPENSSL_ALGO_SHA256
);
if ($verified !== 1) {
    wasmer_access_deny(403, 'Access token signature is invalid.');
}
