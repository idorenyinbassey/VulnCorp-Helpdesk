#!/bin/sh
# Generate local-only database credentials for the private Docker lab.
set -eu

cd "$(dirname "$0")"

if [ -e .env ]; then
    echo "Refusing to overwrite docker/.env. Keep the existing credentials or remove the file deliberately." >&2
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "OpenSSL is required to generate random database credentials." >&2
    exit 1
fi

umask 077
root_password=$(openssl rand -hex 32)
app_password=$(openssl rand -hex 32)

{
    printf 'VULNCORP_DB_ROOT_PASSWORD=%s\n' "$root_password"
    printf 'VULNCORP_DB_PASSWORD=%s\n' "$app_password"
} > .env

chmod 600 .env
unset root_password app_password

echo "Created docker/.env with two independent random credentials (permissions: 0600)."
echo "Keep this file private; it is ignored by Git."
