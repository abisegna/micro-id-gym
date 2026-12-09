# yiisoft/yii2-authclient 2.2.19 (selection 54)

## Images and pinned artifacts

- Runtime: `composer:2.11.3` (Docker Official Image, built `FROM php:8.5-alpine`; PHP CLI with ctype, json,
  mbstring, openssl, curl; zip/git/unzip for Composer), pinned as
  `composer@sha256:faffbcaa22e8687143d4d26d474105f78a9ab13cd2835e3292b52d2768d75e50` (OCI index digest,
  registry-1.docker.io, 2026-12-09). Dockerfile: https://github.com/composer/docker/blob/02e6f05ae4effb867a27ea968f667c613f610249/latest/Dockerfile
- Library: `yiisoft/yii2-authclient` `2.2.19`, locked in `app/composer.lock` to reference
  `afb7b222ad5433852c0378469f26ca5ecfbb8481` (commit in clients-index.csv).
- Locked dependencies: yiisoft/yii2 2.0.55, yiisoft/yii2-httpclient 2.0.17, yiisoft/yii2-composer 2.0.11,
  web-token/jwt-{core,checker,key-mgmt,signature,signature-algorithm-hmac,-ecdsa,-rsa} v2.2.11, brick/math 0.9.3,
  fgrosse/phpasn1 v2.5.0, spomky-labs/base64url v2.0.4, ezyang/htmlpurifier v4.19.1, cebe/markdown 1.2.1,
  paragonie/random_compat v9.99.100, psr/http-{client,factory,message}. All with commit references in the lock.
- `composer.lock` was written from Packagist metadata (https://repo.packagist.org/p2/<package>.json) without running
  Composer (no package managers in the preparation phase); a "lock file is not up to date" warning about
  `content-hash` would be harmless. `config.platform.php` = 8.5.0.
- `cmd` copies `/app` to `/work` (the mounted folder stays clean), runs `composer install` from the lock, then checks in `vendor/composer/installed.json` that the library has the pinned version and commit (`LIB_NAME`/`LIB_VERSION`/`LIB_REF`), and exits if not. Dist zips come from api.github.com (unauthenticated: 60 requests/hour per IP; the Symfony apps download about 40 packages per start); on a failed dist download Composer falls back to a git clone of the same commit.
- Yii runtime/cache go to `/tmp/yii-runtime`.

## Settings

| Setting | Value | Doc |
|---|---|---|
| `yiisoft/yii2-authclient` + web-token packages | web-token `>=1.0 <3.0` (needed by `OpenIdConnect` with the default `validateJws = true`) | https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OpenIdConnect.php#L51-L60 (class docblock) |
| `replace` bower-asset/* in composer.json | skip jQuery etc. (no views use them) | https://github.com/yiisoft/yii2/blob/2.0.55/docs/guide/start-installation.md (section "Installing Assets") |
| `authClientCollection` with `yii\authclient\OpenIdConnect` | `issuerUrl` = `http://localhost:8080/realms/msc-study`, `clientId` = `msc-m-yiisoft-yii2-authclient`, `clientSecret` = `${SECRET}`, `name`/`title` = keycloak | https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OpenIdConnect.php#L32-L50 (configuration example); https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/docs/guide/installation.md |
| `scope` | `openid email profile` (default is `openid`) | https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OpenIdConnect.php#L105 ; https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OAuth2.php#L140-L142 |
| `AuthAction` in `SiteController::actions()` with `successCallback` | as in the quick start | https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/docs/guide/quick-start.md |
| `user` component (`identityClass`, `loginUrl`) | session-only identity class `app\models\Identity` (AuthAction requires a `yii\web\User`, https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/AuthAction.php#L140-L144) | https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/docs/guide/authentication.md |
| `request.cookieValidationKey` | `${HEX}` (Yii requires it) | https://www.yiiframework.com/doc/api/2.0/yii-web-request#$cookieValidationKey-detail |
| `cache` = `yii\caching\FileCache` | needed: `OpenIdConnect::$cache` defaults to the `cache` component (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OpenIdConnect.php#L161, #L198-L204); same as yii2-app-basic | https://www.yiiframework.com/doc/guide/2.0/en/caching-data |
| `urlManager` pretty URLs, `hostInfo` = `http://localhost:4154` | so that the redirect URI is `http://localhost:4154/site/auth?authclient=keycloak` | https://www.yiiframework.com/doc/guide/2.0/en/runtime-routing |
| `error_reporting(E_ALL & ~E_DEPRECATED)` in `web/index.php` | PHP 8.5 image: keeps Yii's error handler from turning deprecation notices of web-token v2 into exceptions | https://www.yiiframework.com/doc/guide/2.0/en/runtime-handling-errors |
| PHP built-in server | `php -S 0.0.0.0:4154 -t web web/index.php` | https://www.php.net/manual/en/features.commandline.webserver.php |

Not changed: `validateAuthState` (true), `enablePkce` (false), `validateJws` (true), session storage
(`SessionStateStorage`).

## Routes

- `start` = `/site/auth?authclient=keycloak`: `AuthAction::authOAuth2()` without `code` calls `buildAuthUrl()` and
  answers 302 to Keycloak (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/AuthAction.php#L400-L432). `driver_start` = `/site/index` (link to start).
- `cb` = `/site/auth?authclient=keycloak` (register exactly `http://localhost:4154/site/auth?authclient=keycloak`):
  the same action; the library's default return URL is the current route plus the `authclient` query parameter
  (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/BaseOAuth.php#L62-L64, #L188-L196). On success `onAuthSuccess` logs the user in and 302 to `/site/me`.
- `ready` = `/site/index`.
- `protected_page` = `/site/me`: 200 `LOGGED-IN as tester <tester@example.org>` when logged in, else 401.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/site/auth`, callback `/site/auth?authclient=keycloak` on localhost:4154). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4154 | `/site/auth` | GET |

Labels of the Client endpoints:

- `Callback`:  `/site/auth` with code
- `Callback`:  `/site/auth` with state
- `LoginInit`:  `/site/auth`
- `AuthRedirect`:  `/site/auth` with response_type, client_id, redirect_uri
