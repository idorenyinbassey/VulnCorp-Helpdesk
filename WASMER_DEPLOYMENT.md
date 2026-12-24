# Wasmer Edge deployment

VulnCorp Helpdesk is an intentionally vulnerable training application. **Do not
deploy it as an unrestricted public website.** The application-level Cloudflare
Access guard in this deployment is fail-closed: requests without a valid
Cloudflare Access JWT are rejected, including requests sent directly to the
`wasmer.app` hostname.

## 1. Configure the app

1. Replace `REPLACE_WITH_YOUR_WASMER_NAMESPACE` in `app.yaml` with the
   Wasmer namespace that owns the app.
2. Keep the app and its managed MySQL database in the single supported database
   region, `fr-roub1`.
3. Deploy from the repository root using the Wasmer CLI. The app configuration
   requests managed MySQL and a persistent `/data` volume.
4. In the Wasmer app's Secrets/Environment settings, set these values:
   - `CF_ACCESS_ISSUER`: the exact Cloudflare Access team issuer URL, for
     example `https://example.cloudflareaccess.com`.
   - `CF_ACCESS_AUD`: the Access application's audience tag.
   - `CF_ACCESS_PUBLIC_KEY`: the PEM public key matching the signing key
     Cloudflare uses for this Access application. Obtain it from the team's
     Access certificate endpoint and keep it current when keys rotate.
5. Configure a Cloudflare Access self-hosted application for the custom
   hostname, and create an allow policy limited to the students and trainer.
   Require the intended VPN/WARP or trusted-device posture in that policy.
   Do not allow broad email domains or anonymous access.

The PHP runtime loads `wasmer/access_guard.php` automatically before every
PHP request. It validates the RS256 signature, issuer, audience, expiry and
not-before claim. Missing configuration returns HTTP 503; missing or invalid
identity returns HTTP 403. The guard is separate from the intentionally
vulnerable application login and does not alter its training exercises.

**Do not promote the deployment until you have tested both URLs:** the
Cloudflare-protected custom hostname must work for an authorized student, and
the direct `https://vulncorp-helpdesk-lab.wasmer.app` hostname must return
HTTP 403 without a Cloudflare Access JWT.

## 2. Initialize the managed database once

Wasmer injects `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USERNAME` and
`DB_PASSWORD`. `includes/db.php` maps the Wasmer username/password names,
uses the supplied nonstandard port, and requires TLS for this connection.
The existing local and Docker connection defaults remain unchanged.

After the database is provisioned and the app secrets are available, open a
Wasmer app SSH session (or another supported PHP CLI session in the same
runtime environment) and run this command from the application root:

```sh
php scripts/wasmer-init-db.php --confirm
```

Run this only once against a fresh managed database. The initializer removes
the database-level DROP/CREATE/USE statements from `db_setup.sql` and creates
the tables and seeded lab accounts inside Wasmer's provisioned database. It
does not reset or drop the managed database. If initialization is interrupted
after some tables have been created, use a fresh managed database before
retrying; do not run the initializer repeatedly against a populated database.

Never paste database passwords or private keys into chat, source files, issue
comments or pull requests. Set them only through Wasmer's secret manager.

## 3. Verify before handing it to students

- Confirm the database connection and that the dashboard loads.
- Confirm PHP sessions survive separate requests and app restarts; the
  `/data` volume stores session files.
- Confirm uploaded-file behavior and decide whether student uploads should be
  retained or cleared between cohorts.
- Test the Cloudflare-protected hostname with an authorized student account.
- Test the direct Wasmer hostname without an Access token; it must return 403.
- Confirm the lab is not connected to production systems or sensitive data.

## Platform notes

Wasmer Edge apps are public HTTPS endpoints by default. The Access guard is
therefore mandatory; Cloudflare DNS/proxy configuration alone is not enough
because the direct Wasmer hostname remains reachable. Wasmer's managed MySQL
database is currently available in `fr-roub1`; the PHP connection uses TLS
without certificate-chain verification because Wasmer issues its database
certificate from a private CA. The database itself remains persistent across
app deployments.
