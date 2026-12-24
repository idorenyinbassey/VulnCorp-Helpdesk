<?php
// includes/db.php
// Intentionally minimal / weak-by-design lab app. See README.md before deploying.

require_once dirname(__FILE__) . '/compat.php';

// PHP 5.2 (this app's real target, e.g. Metasploitable2) always had mysqli
// return false from a failed query, which every file here is written to
// check for (if ($res === false) { ... }). PHP 8.1 changed mysqli's
// default to instead THROW an uncaught mysqli_sql_exception on a query
// error - turning any malformed/broken SQL into a raw 500 instead of the
// app's own intended error handling (e.g. the simple-tier "verbose SQL
// errors" info-disclosure bug, or sqlmap's error-based/UNION-based
// detection, both of which depend on a clean response instead of a
// crash). Explicitly opting back into the old return-false behavior
// keeps this app working identically on PHP 5.2 through 8.4+.
if (function_exists('mysqli_report')) {
    mysqli_report(MYSQLI_REPORT_OFF);
}

$DB_HOST = getenv('DB_HOST') !== false ? getenv('DB_HOST') : 'localhost';
$DB_USER = getenv('DB_USER') !== false ? getenv('DB_USER') :
    (getenv('DB_USERNAME') !== false ? getenv('DB_USERNAME') : 'root');
$DB_PASS = getenv('DB_PASS') !== false ? getenv('DB_PASS') :
    (getenv('DB_PASSWORD') !== false ? getenv('DB_PASSWORD') : '');
$DB_NAME = getenv('DB_NAME') !== false ? getenv('DB_NAME') : 'vulnapp';
$DB_PORT = getenv('DB_PORT');

// Wasmer Edge managed MySQL uses a non-standard port and requires TLS.
// Keep the original connection path unchanged for Metasploitable2 and
// Docker, where DB_PORT is not set. Wasmer issues certificates from a
// private CA, so TLS is enabled without server-certificate verification,
// matching Wasmer's documented client requirement.
if ($DB_PORT !== false && $DB_PORT !== '') {
    $conn = mysqli_init();
    if (!$conn) {
        die('Database connection failed: unable to initialize mysqli');
    }

    if (!defined('MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT')) {
        die('Database connection failed: this PHP mysqli build lacks the required TLS option');
    }

    $ssl_flags = MYSQLI_CLIENT_SSL | MYSQLI_CLIENT_SSL_DONT_VERIFY_SERVER_CERT;
    $connected = mysqli_real_connect(
        $conn,
        $DB_HOST,
        $DB_USER,
        $DB_PASS,
        $DB_NAME,
        (int) $DB_PORT,
        null,
        $ssl_flags
    );
    if (!$connected) {
        die('Database connection failed: ' . mysqli_connect_error());
    }
} else {
    // Local lab and Docker defaults remain unchanged.
    $conn = mysqli_connect($DB_HOST, $DB_USER, $DB_PASS, $DB_NAME);
}
if (!$conn) {
    // Verbose errors are part of "simple" mode on purpose (info disclosure).
    die('Database connection failed: ' . mysqli_connect_error());
}

function get_difficulty($conn) {
    $res = mysqli_query($conn, "SELECT difficulty FROM settings LIMIT 1");
    if ($res && $row = mysqli_fetch_assoc($res)) {
        return $row['difficulty'];
    }
    return 'simple';
}

// Random per-install HS256 signing secret for the API Token (JWT) Auth
// module (includes/jwt.php) - generated once by db_setup.sql's
// MD5(RAND()), never a fixed value in any source file. See includes/jwt.php
// for why that matters: every JWT bug in this app is a verification-logic
// bug, not a guessable secret.
function get_jwt_secret($conn) {
    $res = mysqli_query($conn, "SELECT jwt_secret FROM settings LIMIT 1");
    if ($res && $row = mysqli_fetch_assoc($res)) {
        return $row['jwt_secret'];
    }
    return null;
}

function log_activity($conn, $username, $action) {
    $ip = isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : 'unknown';
    $stmt = mysqli_prepare($conn, "INSERT INTO activity_log (username, action, ip) VALUES (?, ?, ?)");
    mysqli_stmt_bind_param($stmt, 'sss', $username, $action, $ip);
    mysqli_stmt_execute($stmt);
}
