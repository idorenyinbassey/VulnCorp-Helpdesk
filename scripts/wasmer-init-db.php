<?php
// One-time initializer for Wasmer's managed database.
// Run from the repository root with: php scripts/wasmer-init-db.php --confirm
// It deliberately does not execute db_setup.sql's DROP/CREATE DATABASE lines.

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
if (!isset($argv[1]) || $argv[1] !== '--confirm') {
    fwrite(STDERR, "Refusing to initialize without --confirm.\n");
    exit(2);
}

require_once dirname(__FILE__) . '/../includes/db.php';

$sql_file = dirname(__FILE__) . '/../db_setup.sql';
$sql = file_get_contents($sql_file);
if ($sql === false) {
    fwrite(STDERR, "Unable to read db_setup.sql.\n");
    exit(1);
}

$pattern = '/DROP DATABASE IF EXISTS vulnapp;\s*CREATE DATABASE vulnapp;\s*USE vulnapp;/i';
$sql = preg_replace($pattern, '', $sql, 1, $replacements);
if ($replacements !== 1) {
    fwrite(STDERR, "Expected database reset statements were not found; refusing to continue.\n");
    exit(1);
}

if (!mysqli_multi_query($conn, $sql)) {
    fwrite(STDERR, "Schema import failed: " . mysqli_error($conn) . "\n");
    exit(1);
}

do {
    $result = mysqli_store_result($conn);
    if ($result) {
        mysqli_free_result($result);
    }
    if (!mysqli_more_results($conn)) {
        break;
    }
    if (!mysqli_next_result($conn)) {
        fwrite(STDERR, "Schema import failed: " . mysqli_error($conn) . "\n");
        exit(1);
    }
} while (true);

if (mysqli_errno($conn)) {
    fwrite(STDERR, "Schema import failed: " . mysqli_error($conn) . "\n");
    exit(1);
}

echo "VulnCorp schema initialized in the configured database.\n";
