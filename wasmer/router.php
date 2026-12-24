<?php
// The auto_prepend_file access guard runs before this router. Returning false
// lets PHP's built-in server serve the requested PHP or static asset only
// after the same gateway has authenticated the browser.
if (PHP_SAPI === 'cli') {
    return;
}

$path = isset($_SERVER['REQUEST_URI']) ? parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) : '/';
if (!is_string($path) || strpos($path, "\0") !== false || strpos($path, '\\') !== false) {
    http_response_code(400);
    exit('Invalid request path.');
}

$decoded = rawurldecode($path);
if (strpos($decoded, "\0") !== false || strpos($decoded, '\\') !== false) {
    http_response_code(400);
    exit('Invalid request path.');
}

$root = realpath(dirname(__DIR__));
$target = realpath($root . DIRECTORY_SEPARATOR . ltrim($decoded, '/'));
if ($target !== false && ($target === $root || strpos($target, $root . DIRECTORY_SEPARATOR) === 0) &&
    is_file($target)) {
    return false;
}

// Preserve the built-in server's normal 404 and directory-index behavior.
return false;
