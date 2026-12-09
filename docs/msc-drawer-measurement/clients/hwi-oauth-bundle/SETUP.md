# hwi/oauth-bundle 2.6.0 (selection 12)

## Images and pinned artifacts

- Runtime: `composer:2.11.3` (Docker Official Image, built `FROM php:8.5-alpine`), pinned as
  `composer@sha256:faffbcaa22e8687143d4d26d474105f78a9ab13cd2835e3292b52d2768d75e50` (OCI index digest,
  registry-1.docker.io, 2026-12-09). Dockerfile: https://github.com/composer/docker/blob/02e6f05ae4effb867a27ea968f667c613f610249/latest/Dockerfile
- Library: `hwi/oauth-bundle` `2.6.0` (requires PHP ^8.3), locked in `app/composer.lock` to reference
  `3853da9b574e70821f2c642fbd21940a177990ea` (commit in clients-index.csv).
- Framework: Symfony 7.4.* (LTS): framework-bundle, security-bundle, twig-bundle (twig/twig v3.31.1), form,
  http-client, options-resolver, routing (bundle requirements), all locked with commit references.
- `composer.lock` was written from Packagist metadata (https://repo.packagist.org/p2/<package>.json) without running
  Composer (no package managers in the preparation phase); a `content-hash` warning would be harmless.
  Symfony components capped at 7.4.* (also recorded as `extra.symfony.require`). `config.platform.php` = 8.5.0.
- `cmd` copies `/app` to `/work` (the mounted folder stays clean), runs `composer install` from the lock, then checks in `vendor/composer/installed.json` that the library has the pinned version and commit (`LIB_NAME`/`LIB_VERSION`/`LIB_REF`), and exits if not. Dist zips come from api.github.com (unauthenticated: 60 requests/hour per IP; the Symfony apps download about 40 packages per start); on a failed dist download Composer falls back to a git clone of the same commit.
- Symfony cache/logs go to `/tmp`.
- Docs are not in the dist archive; read at the tag: https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/docs/

## Settings (`app/src/Kernel.php`)

| Setting | Value | Doc |
|---|---|---|
| bundle registration, routing imports (`redirect.php` /connect, `connect.php` /connect, `login.php` /login) | as documented, no Flex | https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/docs/1-setting_up_the_bundle.md |
| `hwi_oauth.resource_owners.keycloak` `type: oauth2`, `class: OAuth2ResourceOwner` | generic OAuth2 resource owner | https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/docs/resource_owners/others.md ; https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/docs/internals/reference_configuration.md |
| `client_id` / `client_secret` | `msc-m-hwi-oauth-bundle` / `${SECRET}` | same |
| `authorization_url` / `access_token_url` / `infos_url` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/{auth,token,userinfo}` (no discovery in the bundle) | same |
| `scope` | `openid email profile` | same |
| `user_response_class` + `paths` | `PathUserResponse`; identifier `sub`, nickname `preferred_username`, realname `name`, email `email` (identifier/nickname/realname are mandatory for `oauth2`, https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/DependencyInjection/Configuration.php#L335-L357) | same |
| `options.csrf` | **not set: default `false`** (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/OAuth/ResourceOwner/AbstractResourceOwner.php#L339-L345) | https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/docs/2-configuring_resource_owners.md ("CSRF protection") |
| `security` firewall `main` with `oauth` (`resource_owners: {keycloak: /login/check-keycloak}`, `login_path: /login`, `use_forward: false`, `failure_path: /login`, `oauth_user_provider.service: hwi_oauth.user.provider`), user provider `hwi_oauth.user.provider` (shipped, does not persist users), access_control (`^/login`, `^/connect` public; `^/me` ROLE_USER) | as documented | https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/docs/3-configuring_the_security_layer.md |
| route `/login/check-keycloak` | check path | same |
| `framework.secret` | `${HEX}` | https://symfony.com/doc/7.4/reference/configuration/framework.html#secret |
| `framework.session` | native handler, `cookie_secure: auto`, `cookie_samesite: lax` (recipe defaults) | https://symfony.com/doc/7.4/reference/configuration/framework.html#session |
| `framework.router.default_uri` | `http://localhost:4112` | https://symfony.com/doc/7.4/reference/configuration/framework.html#default-uri |
| PHP built-in server | `php -S 0.0.0.0:4112 -t public public/index.php` | https://www.php.net/manual/en/features.commandline.webserver.php |

## Routes

- `start` = `/connect/keycloak` (`hwi_oauth_service_redirect`): `RedirectToServiceController` returns a 302 to the
  authorization URL (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/Controller/RedirectToServiceController.php; https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/Security/OAuthUtils.php#L67-L85).
  `driver_start` = `/login/` (`hwi_oauth_connect`, server-rendered list of resource-owner links).
- `cb` = `/login/check-keycloak` (register `http://localhost:4112/login/check-keycloak`): handled by the firewall's
  `OAuthAuthenticator` (https://github.com/hwi/HWIOAuthBundle/blob/3853da9b574e70821f2c642fbd21940a177990ea/src/Security/Http/Authenticator/OAuthAuthenticator.php#L97-L139); success redirects to
  the default target path `/`, failure to `/login`.
- `ready` = `/` (public link page).
- `protected_page` = `/me` (`ROLE_USER`): 200 `LOGGED-IN as tester` when logged in; otherwise 302 to `/login`.

## Endpoint List (filled after the trial login)

