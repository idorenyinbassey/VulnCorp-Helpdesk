<?php
// Temporary, one-use Wasmer runtime probe. This endpoint reports only
// boolean environment-variable visibility and PHP configuration metadata.
// It never returns or logs secret values.
$expected_hash = '15f2ba306c138715faa7304d2494c102d333422f992726fe2d86d8dd0dc679b0';
$provided_key = isset($_GET['key']) ? (string) $_GET['key'] : '';

if ($_SERVER['REQUEST_METHOD'] !== 'GET' ||
    $provided_key === '' ||
    !hash_equals($expected_hash, hash('sha256', $provided_key))) {
    http_response_code(404);
    header('Cache-Control: no-store');
    exit;
}

$marker = '/data/wasmer-runtime-probe-used';
$marker_handle = @fopen($marker, 'x');
if ($marker_handle === false) {
    http_response_code(410);
    header('Cache-Control: no-store');
    exit;
}
@chmod($marker, 0600);
fwrite($marker_handle, gmdate('c'));
fclose($marker_handle);

$gateway_getenv = getenv('VULNCORP_GATEWAY_PASSWORD');
$gateway_env = isset($_ENV['VULNCORP_GATEWAY_PASSWORD'])
    ? (string) $_ENV['VULNCORP_GATEWAY_PASSWORD']
    : '';
$gateway_server = isset($_SERVER['VULNCORP_GATEWAY_PASSWORD'])
    ? (string) $_SERVER['VULNCORP_GATEWAY_PASSWORD']
    : '';

$diagnostic = array(
    'php_sapi' => PHP_SAPI,
    'gateway_getenv_present' => is_string($gateway_getenv) && $gateway_getenv !== '',
    'gateway_env_present' => $gateway_env !== '',
    'gateway_server_present' => $gateway_server !== '',
    'phprc_present' => (string) getenv('PHPRC') !== '',
    'php_ini_loaded_file' => php_ini_loaded_file() ?: null,
    'php_ini_scanned_files' => php_ini_scanned_files() ?: null,
    'auto_prepend_file' => (string) ini_get('auto_prepend_file'),
    'variables_order' => (string) ini_get('variables_order'),
);

error_log('[VULNCORP_WASMER_RUNTIME_PROBE] ' . json_encode($diagnostic));
http_response_code(204);
header('Cache-Control: no-store');
exit;
