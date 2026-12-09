# jumbojett/openid-connect-php v1.0.2 (selection 40)

## Images and pinned artifacts

- Runtime: `composer:2.11.3` (Docker Official Image, built `FROM php:8.5-alpine`, includes PHP CLI, zip, git, unzip),
  pinned as `composer@sha256:faffbcaa22e8687143d4d26d474105f78a9ab13cd2835e3292b52d2768d75e50` (OCI index digest from
  registry-1.docker.io, 2026-12-09). Dockerfile: https://github.com/composer/docker/blob/02e6f05ae4effb867a27ea968f667c613f610249/latest/Dockerfile
- Library: `jumbojett/openid-connect-php` `v1.0.2`, locked in `app/composer.lock` to dist/source reference
  `f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51` (the commit in clients-index.csv). Composer downloads the zipball of that
  exact commit; Packagist publishes no shasum for GitHub dists, so the commit reference is the check.
- Transitive dependencies (locked): phpseclib/phpseclib 3.0.59, paragonie/constant_time_encoding v3.1.5,
  paragonie/random_compat v9.99.100.
- `composer.lock` was written from Packagist metadata (https://repo.packagist.org/p2/<package>.json) without running
  Composer (rule: no package managers in the preparation phase). If `composer install` warns that the lock
  `content-hash` is out of date, that warning is harmless: install still uses the locked versions/references.
  `config.platform.php` = 8.5.0 (the image's PHP line).
- `cmd` copies `/app` to `/work` (the mounted folder stays clean), runs `composer install` from the lock, then checks in `vendor/composer/installed.json` that the library has the pinned version and commit (`LIB_NAME`/`LIB_VERSION`/`LIB_REF`), and exits if not. Dist zips come from api.github.com (unauthenticated: 60 requests/hour per IP; the Symfony apps download about 40 packages per start); on a failed dist download Composer falls back to a git clone of the same commit.

## Settings (all in `app/index.php`, values from env)

| Setting | Value | Doc |
|---|---|---|
| provider URL (constructor arg 1) | `http://localhost:8080/realms/msc-study` (env OIDC_ISSUER); discovery is `<provider>/.well-known/openid-configuration` | README Example 1 https://github.com/jumbojett/OpenID-Connect-PHP/blob/f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51/README.md ; https://github.com/jumbojett/OpenID-Connect-PHP/blob/f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51/src/OpenIDConnectClient.php#L609-L615 |
| client id / secret (constructor args 2-3) | `msc-m-jumbojett-openid-connect-php` / `${SECRET}` | README Example 1 |
| `setRedirectURL()` | `http://localhost:4140/callback` (otherwise it is derived from the request) | https://github.com/jumbojett/OpenID-Connect-PHP/blob/f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51/src/OpenIDConnectClient.php#L645-L662 |
| `addScope()` | `email profile` (the library appends `openid`; sent scope `email profile openid`) | https://github.com/jumbojett/OpenID-Connect-PHP/blob/f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51/README.md (Example 5/6 use addScope); https://github.com/jumbojett/OpenID-Connect-PHP/blob/f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51/src/OpenIDConnectClient.php#L762-L765 |
| PHP built-in server | `php -S 0.0.0.0:4140 index.php` (router script) | https://www.php.net/manual/en/features.commandline.webserver.php |

Nothing else is changed (no PKCE, default token endpoint auth, default PHP session).

## Routes (app/index.php)

- `start` = `/login`: calls `authenticate()`; without `code` it calls `requestAuthorization()` which sends
  `Location:` to the Keycloak authorization endpoint and exits (https://github.com/jumbojett/OpenID-Connect-PHP/blob/f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51/src/OpenIDConnectClient.php#L419-L420, #L741-L791).
- `cb` = `/callback` (registered: `http://localhost:4140/callback`): calls `authenticate()` again (README pattern:
  the same call handles the response); on success stores `preferred_username` and userinfo email in the PHP session,
  redirects to `/me`; on exception returns 401 `login failed: <message>`.
- `ready` = `/`: static link page (200).
- `protected_page` = `/me`: 200 `LOGGED-IN as tester <tester@example.org>` with a logged-in session, otherwise 401
  `not logged in`.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/callback` on localhost:4140). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4140 | `/login` | GET |
| Client | localhost:4140 | `/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/callback`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
