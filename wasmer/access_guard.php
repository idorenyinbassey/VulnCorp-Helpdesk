<?php
// Fail-closed access gate for the Wasmer deployment.
// Cloudflare Access JWT mode takes precedence when any CF setting is present.
// Otherwise, the shared student gateway password is required.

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

foreach (array('/data/sessions', '/data/tmp') as $runtime_dir) {
    if (!is_dir($runtime_dir) && !@mkdir($runtime_dir, 0700, true) && !is_dir($runtime_dir)) {
        wasmer_access_deny(503, 'Persistent application storage is unavailable.');
    }
    if (!is_writable($runtime_dir)) {
        wasmer_access_deny(503, 'Persistent application storage is not writable.');
    }
}

$issuer = rtrim((string) getenv('CF_ACCESS_ISSUER'), '/');
$audience = trim((string) getenv('CF_ACCESS_AUD'));
$public_key = (string) getenv('CF_ACCESS_PUBLIC_KEY');
$cf_configured = ($issuer !== '' || $audience !== '' || trim($public_key) !== '');

if ($cf_configured) {
    $token = isset($_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION'])
        ? (string) $_SERVER['HTTP_CF_ACCESS_JWT_ASSERTION']
        : '';
    if ($issuer === '' || $audience === '' || trim($public_key) === '') {
        wasmer_access_deny(503, 'Cloudflare Access is only partially configured.');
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
        wasmer_access_deny(503, 'Cloudflare Access public key is not valid.');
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
    return;
}

require_once __DIR__ . '/password_auth.php';

// Shared-password mode. Keep this cookie separate from the Helpdesk's
// intentionally vulnerable PHPSESSID so logout and lab exercises are unaffected.
// PHP deployments differ in which environment-variable interfaces they populate.
$password = getenv('VULNCORP_GATEWAY_PASSWORD');
if (!is_string($password) || $password === '') {
    $password = isset($_ENV['VULNCORP_GATEWAY_PASSWORD']) &&
        is_string($_ENV['VULNCORP_GATEWAY_PASSWORD'])
        ? $_ENV['VULNCORP_GATEWAY_PASSWORD']
        : '';
}
if ($password === '' && isset($_SERVER['VULNCORP_GATEWAY_PASSWORD']) &&
    is_string($_SERVER['VULNCORP_GATEWAY_PASSWORD'])) {
    $password = $_SERVER['VULNCORP_GATEWAY_PASSWORD'];
}
$password = (string) $password;

if (strlen($password) < 20) {
    wasmer_access_deny(
        503,
        'Student gateway is not configured. Ask the lab administrator.'
    );
}

session_save_path('/data/sessions');
session_name('VULNCORP_GATEWAY');
session_set_cookie_params(array(
    'lifetime' => 0,
    'path' => '/',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Strict'
));
if (!session_start()) {
    wasmer_access_deny(503, 'Student gateway session could not be started.');
}

$now = time();
if (!empty($_SESSION['gateway_authenticated']) &&
    !empty($_SESSION['gateway_expires']) &&
    (int) $_SESSION['gateway_expires'] > $now) {
    session_write_close();
    return;
}
unset($_SESSION['gateway_authenticated'], $_SESSION['gateway_expires']);

$request_uri = isset($_SERVER['REQUEST_URI']) ? (string) $_SERVER['REQUEST_URI'] : '/';
if ($request_uri === '' || $request_uri[0] !== '/' ||
    strpos($request_uri, '//') === 0 || preg_match('/[\r\n]/', $request_uri)) {
    $request_uri = '/';
}

$csrf = isset($_SESSION['gateway_csrf']) ? (string) $_SESSION['gateway_csrf'] : '';
if ($csrf === '') {
    $_SESSION['gateway_csrf'] = bin2hex(random_bytes(32));
    $csrf = $_SESSION['gateway_csrf'];
}

$client_ip = (string) (isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : 'unknown');
// Include the user agent in the bucket so students sharing a campus/NAT IP
// do not all consume one small failure allowance.
$user_agent = isset($_SERVER['HTTP_USER_AGENT']) ? substr((string) $_SERVER['HTTP_USER_AGENT'], 0, 256) : '';
$rate_key = hash('sha256', $client_ip . "\\n" . $user_agent);
$rate_file = '/data/gateway-rate-limit.json';
$attempts = array();
$rate_limited = false;
$rate_handle = @fopen($rate_file, 'c+');
if ($rate_handle !== false) {
    @chmod($rate_file, 0600);
}
if ($rate_handle === false || !flock($rate_handle, LOCK_EX)) {
    wasmer_access_deny(503, 'Student gateway rate limiter is unavailable.');
}
$raw = stream_get_contents($rate_handle);
$rate_data = $raw ? json_decode($raw, true) : array();
if (!is_array($rate_data)) {
    $rate_data = array();
}
if (is_array($rate_data) && isset($rate_data[$rate_key]) && is_array($rate_data[$rate_key])) {
    $attempts = array_values(array_filter($rate_data[$rate_key], function ($stamp) use ($now) {
        return is_numeric($stamp) && (int) $stamp > ($now - 900);
    }));
}
if (count($attempts) >= 10) {
    $rate_limited = true;
}

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $posted_csrf = isset($_POST['gateway_csrf']) ? (string) $_POST['gateway_csrf'] : '';
    if (!hash_equals($csrf, $posted_csrf)) {
        $error = 'Your session expired. Please try again.';
    } elseif ($rate_limited) {
        $error = 'Too many attempts. Wait 15 minutes before trying again.';
    } else {
        $provided = isset($_POST['gateway_password']) ? (string) $_POST['gateway_password'] : '';
        if (wasmer_gateway_password_matches($password, $provided)) {
            session_regenerate_id(true);
            $_SESSION['gateway_authenticated'] = true;
            $_SESSION['gateway_expires'] = $now + 28800;
            unset($_SESSION['gateway_csrf']);
            $attempts = array();
            $rate_data[$rate_key] = array();
            ftruncate($rate_handle, 0);
            rewind($rate_handle);
            fwrite($rate_handle, json_encode($rate_data));
            fflush($rate_handle);
            flock($rate_handle, LOCK_UN);
            fclose($rate_handle);
            session_write_close();
            header('Location: ' . $request_uri, true, 303);
            exit;
        }
        $attempts[] = $now;
        $rate_data[$rate_key] = $attempts;
        $error = 'Incorrect access password.';
    }
}

$rate_data[$rate_key] = $attempts;
ftruncate($rate_handle, 0);
rewind($rate_handle);
fwrite($rate_handle, json_encode($rate_data));
fflush($rate_handle);
flock($rate_handle, LOCK_UN);
fclose($rate_handle);

http_response_code($rate_limited ? 429 : 200);
header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
$action = htmlspecialchars($request_uri, ENT_QUOTES, 'UTF-8');
$csrf_html = htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8');
$error_html = htmlspecialchars($error, ENT_QUOTES, 'UTF-8');
echo '<!doctype html><html lang="en"><head><meta charset="utf-8">';
echo '<meta name="viewport" content="width=device-width,initial-scale=1">';
echo '<title>VulnCorp Student Gateway</title><style>';
echo 'body{font:16px system-ui,sans-serif;background:#101827;color:#e8eef8;display:grid;place-items:center;min-height:100vh;margin:0}';
echo 'main{box-sizing:border-box;width:min(92vw,420px);padding:30px;background:#1c293b;border:1px solid #34445c;border-radius:14px}';
echo 'h1{font-size:1.35rem;margin-top:0}p{color:#bdc9da;line-height:1.5}label{display:block;margin:20px 0 8px}';
echo 'input,button{box-sizing:border-box;width:100%;padding:13px;border-radius:8px;font:inherit}input{background:#0e1725;color:white;border:1px solid #52647e}';
echo 'button{margin-top:16px;border:0;background:#3979dc;color:white;font-weight:700;cursor:pointer}.error{color:#ffb3b3}';
echo '</style></head><body><main><h1>VulnCorp Student Gateway</h1>';
echo '<p>Enter the shared class access password to open the training lab.</p>';
if ($error !== '') { echo '<p class="error">' . $error_html . '</p>'; }
echo '<form method="post" action="' . $action . '">';
echo '<input type="hidden" name="gateway_csrf" value="' . $csrf_html . '">';
echo '<label for="gateway_password">Class access password</label>';
echo '<input id="gateway_password" name="gateway_password" type="password" autocomplete="current-password" required>';
echo '<button type="submit">Continue to lab</button></form>';
echo '<p>After this step, sign in with your individual Helpdesk training account.</p>';
echo '</main></body></html>';
session_write_close();
exit;
