# knpuniversity/oauth2-client-bundle v2.20.2 (selection 26)

## Images and pinned artifacts

- Runtime: `composer:2.11.3` (Docker Official Image, built `FROM php:8.5-alpine`), pinned as
  `composer@sha256:faffbcaa22e8687143d4d26d474105f78a9ab13cd2835e3292b52d2768d75e50` (OCI index digest,
  registry-1.docker.io, 2026-12-09). Dockerfile: https://github.com/composer/docker/blob/02e6f05ae4effb867a27ea968f667c613f610249/latest/Dockerfile
- Library: `knpuniversity/oauth2-client-bundle` `v2.20.2`, locked in `app/composer.lock` to reference
  `9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7` (commit in clients-index.csv).
- Provider library: `league/oauth2-client` 2.10.0 (`25d240c6804f975909f8cdd131345949d8642535`), `GenericProvider`
  (the bundle's `generic` type); HTTP via guzzlehttp/guzzle 8.6.4.
- Framework: Symfony 7.4.* (LTS) components (framework-bundle v7.4.24, http-kernel v7.4.25, ...), all locked
  with commit references; 43 packages in total.
- `composer.lock` was written from Packagist metadata (https://repo.packagist.org/p2/<package>.json) without running
  Composer (no package managers in the preparation phase); a `content-hash` warning would be harmless.
  Symfony components capped at 7.4.* (also recorded as `extra.symfony.require`). `config.platform.php` = 8.5.0.
- `cmd` copies `/app` to `/work` (the mounted folder stays clean), runs `composer install` from the lock, then checks in `vendor/composer/installed.json` that the library has the pinned version and commit (`LIB_NAME`/`LIB_VERSION`/`LIB_REF`), and exits if not. Dist zips come from api.github.com (unauthenticated: 60 requests/hour per IP; the Symfony apps download about 40 packages per start); on a failed dist download Composer falls back to a git clone of the same commit.
- Symfony cache/logs go to `/tmp`.

## Settings (`app/src/Kernel.php`, values from env)

| Setting | Value | Doc |
|---|---|---|
| bundle registration, no Flex | `KnpUOAuth2ClientBundle` in `registerBundles()` | https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/README.md (Installation: "For older apps, enable it in your AppKernel") |
| `knpu_oauth2_client.clients.keycloak.type` | `generic`, `provider_class` = `League\OAuth2\Client\Provider\GenericProvider` | https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/README.md#configuring-a-generic-provider ; https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/src/DependencyInjection/Providers/GenericProviderConfigurator.php |
| `client_id` / `client_secret` | `msc-m-knpuniversity-oauth2-client-bundle` / `${SECRET}` | same |
| `redirect_route` | `connect_keycloak_check` = `/connect/keycloak/check` (absolute URL built by the router: `http://localhost:4126/connect/keycloak/check`) | https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/src/DependencyInjection/ProviderFactory.php#L37-L45 |
| `use_state` | not set (default `true`) | https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/src/DependencyInjection/KnpUOAuth2ClientExtension.php#L357 |
| `provider_options.urlAuthorize` / `urlAccessToken` / `urlResourceOwnerDetails` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/{auth,token,userinfo}` (GenericProvider has no discovery) | https://oauth2-client.thephpleague.com/usage/ ; https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/GenericProvider.php#L131-L138 |
| `provider_options.scopeSeparator` | `" "` (league default is `,`, https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/AbstractProvider.php#L391-L394) | https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/GenericProvider.php#L117 |
| `provider_options.responseResourceOwnerId` | `sub` (Keycloak userinfo has no `id`) | https://github.com/thephpleague/oauth2-client/blob/25d240c6804f975909f8cdd131345949d8642535/src/Provider/GenericProvider.php#L79, #L120 |
| scopes passed to `redirect()` | `openid email profile` | https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/README.md (Step 3) |
| `framework.secret` | `${HEX}` | https://symfony.com/doc/7.4/reference/configuration/framework.html#secret |
| `framework.session` | native handler, `cookie_secure: auto` (not Secure on plain HTTP), `cookie_samesite: lax` (Symfony recipe defaults) | https://symfony.com/doc/7.4/reference/configuration/framework.html#session |
| `framework.router.default_uri` | `http://localhost:4126` | https://symfony.com/doc/7.4/reference/configuration/framework.html#default-uri |
| PHP built-in server | `php -S 0.0.0.0:4126 -t public public/index.php` | https://www.php.net/manual/en/features.commandline.webserver.php |

Not changed: PKCE (off: no `pkceMethod`, and the plain `OAuth2Client` class, not `OAuth2PKCEClient`),
league's default client authentication (body).

## Routes (`app/src/Controller/KeycloakController.php`, README Step 3)

- `start` = `/connect/keycloak`: `ClientRegistry->getClient('keycloak')->redirect([...])` stores the state in the
  session and returns a 302 to Keycloak (https://github.com/knpuniversity/oauth2-client-bundle/blob/9ce4fcea69dbbf4d19ee7368b8d623ec2d73d3c7/src/Client/OAuth2Client.php#L61-L78). `driver_start` = `/` (link).
- `cb` = `/connect/keycloak/check` (register `http://localhost:4126/connect/keycloak/check`): `fetchUser()`
  (state check, token request, userinfo request); on success stores `preferred_username`/`email` in the session and
  302 to `/me`; on exception 401 `login failed: <message>`.
- `ready` = `/`.
- `protected_page` = `/me`: 200 `LOGGED-IN as tester <tester@example.org>` when logged in, else 401.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/connect/keycloak`, callback `/connect/keycloak/check` on localhost:4126). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4126 | `/connect/keycloak` | GET |
| Client | localhost:4126 | `/connect/keycloak/check` | GET |

Labels of the Client endpoints:

- `Callback`:  `/connect/keycloak/check`
- `LoginInit`:  `/connect/keycloak`
- `AuthRedirect`:  `/connect/keycloak` with response_type, client_id, redirect_uri
