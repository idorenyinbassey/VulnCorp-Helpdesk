# Wasmer Edge deployment

VulnCorp Helpdesk is an intentionally vulnerable training application. **Do not
deploy it as an unrestricted public website.** PHP requests pass through the
application-level access gate. The direct `wasmer.app` hostname is protected
for PHP requests too.

## 1. Configure the app

1. Replace `REPLACE_WITH_YOUR_WASMER_NAMESPACE` in `app.yaml` with the
   Wasmer namespace that owns the app.
2. Keep the app and its managed MySQL database in the single supported database
   region, `fr-roub1`.
3. Deploy from the repository root using the Wasmer CLI. The app configuration
   requests managed MySQL and a persistent `/data` volume.
4. Choose exactly one access mode:

### Option A — shared student gateway (works without a custom domain)

In the Wasmer app's Secrets/Environment settings, create the secret:

- `VULNCORP_GATEWAY_PASSWORD`: a unique, randomly generated password of at
  least 20 characters. Share it with enrolled students through a private channel.
  Do not commit it to GitHub, put it in MySQL, or paste it into chat.

The gateway uses a separate `VULNCORP_GATEWAY` session cookie, an eight-hour
session, CSRF protection, and a per-IP limit of ten failed attempts per
15 minutes. It stores sessions and rate-limit state on the persistent `/data`
volume. Students enter this password once, then use their individual Helpdesk
training accounts as usual.

This is a shared access barrier, **not individual identity verification**.
Anyone who receives the password can share it. Rotate it between cohorts or
immediately if it is disclosed. For stronger access control, use Cloudflare
Access with individual student identities.

### Option B — Cloudflare Access

Set all three Wasmer secrets:

- `CF_ACCESS_ISSUER`: exact Cloudflare Access team issuer URL.
- `CF_ACCESS_AUD`: the Access application's audience tag.
- `CF_ACCESS_PUBLIC_KEY`: PEM public key matching the Access signing key.

The application validates the RS256 signature, issuer, audience, expiry and
not-before claim. If any Cloudflare setting is present, Cloudflare mode takes
precedence; a partial configuration fails closed and does not fall back to the
shared password. Configure an Access self-hosted application and an allow
policy limited to the intended students and trainer.

The shared-password mode is used only when all three Cloudflare settings are
absent. If neither mode is configured, PHP requests fail closed with HTTP 503.

## 2. PHPix runtime limitation and static files

PHPix's current built-in server rejects a router script together with `-S`.
The supported startup command therefore serves `/app` without
`wasmer/router.php`. The root `php.ini` is staged by Anybuild and sets
`auto_prepend_file = /app/wasmer/access_guard.php`, so PHP requests are gated.

**Important:** the built-in server serves existing static files directly,
without running PHP's `auto_prepend_file`. CSS, JavaScript, images and other
static files may therefore be reachable without the gateway password. Do not
store secrets, private documents, database exports, student submissions or
sensitive uploads under the public `/app` document root. This PHPix setup
does not provide a complete all-request gateway until static-file access is
handled by a supported edge/proxy mechanism.

## 3. Pentesting-tool compatibility

Burp Suite, OWASP ZAP, SQLmap and browser developer tools can be used on
PHP-backed routes after gateway authentication. The browser/tool must retain
and send the `VULNCORP_GATEWAY` session cookie. In Burp or ZAP, log in through
the proxy and keep the cookie in the tool's cookie jar; for command-line tools,
pass the cookie explicitly or use a proxy/session workflow that preserves it.
Without that cookie, PHP routes will return the gateway page instead of
reaching the exercise. Static files are not protected by this PHP gateway.

Do not add WAF challenges or bot checks that block the intended lab traffic.
Keep this deployment isolated from production systems and sensitive data.

## 4. Initialize the managed database once

Wasmer injects `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USERNAME` and
`DB_PASSWORD`. The PHP database connector maps these names, uses the supplied
port, and requires TLS for the managed database connection.

The current training database has already been populated. **Do not rerun the
schema import or initializer against that populated database.** For a brand-new
database only, follow the one-time initialization procedure in the project
setup instructions.

Never paste database passwords or private keys into chat, source files, issue
comments or pull requests. Set secrets only through Wasmer's secret manager.

## 5. Verify before handing it to students

- Confirm the gateway page appears in a private/incognito browser for PHP routes.
- Confirm an incorrect password is rejected and repeated failures are limited.
- Confirm a correct password opens the existing Helpdesk login page.
- Confirm Helpdesk login, logout and sessions still work independently.
- Confirm Burp/ZAP can browse and test PHP routes when the gateway cookie is sent.
- Confirm which static files are publicly reachable and ensure none contain
  private or sensitive data.
- Confirm direct access to the Wasmer hostname is still gated for PHP routes.
- Confirm the lab is not connected to production systems or sensitive data.

The `/data` volume stores PHP sessions and gateway rate-limit state across app
restarts. The root `php.ini` is the file Anybuild's PHP provider stages; the
older `config/php.ini` is not used by that provider.
