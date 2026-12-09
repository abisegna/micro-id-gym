# Wallos 5.13.1 (selection 33)

## Image

- `docker.io/bellamy/wallos:5.13.1` pinned as `docker.io/bellamy/wallos@sha256:250a81b57e51c85c76c5763e262183c953226a8404752e8a469e373659fed58e` (clients-index.csv). Source tag `v5.13.1`, commit `0cf4a9149fbb2e1426a28030a00227e0aa8da5e4`.
- Container port 80 (`Dockerfile`: `EXPOSE 80`, nginx + php-fpm). SQLite database inside the container (no extra service).

## Settings

All OIDC variables are documented in the README, section "OIDC" (https://github.com/ellite/Wallos/blob/v5.13.1/README.md#oidc), and read by `includes/oidc_settings.php` (https://github.com/ellite/Wallos/blob/v5.13.1/includes/oidc_settings.php#L125-L254).

| Setting | Value | Why / doc |
|---|---|---|
| `OIDC_ENABLED` | `true` | enables the OIDC login button (README#oidc) |
| `OIDC_PROVIDER_NAME` | `Keycloak` | button label (README#oidc) |
| `OIDC_CLIENT_ID` | `msc-m-wallos` | README#oidc |
| `OIDC_CLIENT_SECRET` | `${SECRET}` | README#oidc |
| `OIDC_ISSUER` | `http://localhost:8080/realms/msc-study` | discovery of auth/token/userinfo endpoints (README#oidc: "If `OIDC_ISSUER` is set, Wallos will fetch `/.well-known/openid-configuration`") |
| `OIDC_REDIRECT_URL` | `http://localhost:4133/index.php` | README#oidc; the callback is handled by `includes/checksession.php`, included by `index.php` through `includes/header.php`; the compose example uses `.../index.php` (https://github.com/ellite/Wallos/blob/v5.13.1/docker-compose.yaml#L23) |
| `OIDC_SCOPES` | `openid email profile` | also the default (`includes/oidc_settings.php` L16) |
| `SSRF_ALLOWLIST` | `localhost:8080` | strictly needed: Wallos refuses token/userinfo URLs that resolve to loopback/private addresses unless allowlisted (README "SSRF allowlist", https://github.com/ellite/Wallos/blob/v5.13.1/README.md#ssrf-allowlist; `includes/ssrf_helper.php`, `handle_oidc_callback.php` L28-L32) |

Not changed: `OIDC_AUTO_CREATE_USER` (default off), `OIDC_REQUIRE_EMAIL_VERIFIED` (default on), `OIDC_USER_IDENTIFIER` (default `sub`). The session cookie has no `Secure` flag (`login.php` L20-L26), so nothing is needed for plain HTTP.

First user: `login.php` redirects to `registration.php` while no user exists (`login.php` L14-L17), so the app cannot be used before a first account is created. `after` posts the registration form once (`registration.php` L121-L131, no CSRF token) with username `admin`, email `tester@example.org`, a test password, currency EUR, language en. Because Keycloak sends `email_verified=true`, the first OIDC login of `tester` links to this account by email (`includes/oidc/handle_oidc_callback.php` L100-L130), so auto-creation does not need to be enabled.

## Paths and how they were found

- `start` = `/login.php`: server-rendered; the button is `<a href="<auth URL with state>">` (`login.php` L145-L157, L408). No JavaScript needed: the driver follows the link.
- `cb` = `/index.php` (the configured redirect URL; `includes/checksession.php` L18-L51 handles `?code&state`).
- `ready` = `/health.php`.
- `protected_page` = `/index.php`, 200 only with a session (otherwise 302 to `login.php`, `includes/checksession.php` L79-L82); marker `logout.php` (logout link in `includes/header.php` L213, not on the login page).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login.php`, callback `/index.php` on localhost:4133). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4133 | `/login.php` | GET |
| Client | localhost:4133 | `/index.php` | GET |

Labels of the Client endpoints:

- `Callback`:  `/index.php`
- `LoginInit`:  `/login.php`
- `AuthRedirect`:  `/login.php` with response_type, client_id, redirect_uri
