# linkding v1.47.0 (selection 27)

## Image

- `docker.io/sissbruecker/linkding@sha256:e35cb50e0581178f245125ffaa909c565416c94c9f22ace305a7d234a4345522` (tag `1.47.0`).
  Image config: `CMD ["./bootstrap.sh"]`, workdir `/etc/linkding`, port 9090 (`LD_SERVER_PORT` default), SQLite in the
  container. No extra service.
- Source read at the tag: https://github.com/sissbruecker/linkding/tree/v1.47.0 (commit 24b5ad6cc9bde497b5d1b1e86aed5a2fb7d25c2f).
  OIDC library: mozilla-django-oidc 5.0.2 (https://github.com/sissbruecker/linkding/blob/v1.47.0/uv.lock#L527-L528).

## Settings

All documented in https://github.com/sissbruecker/linkding/blob/v1.47.0/docs/src/content/docs/options.md#ld_enable_oidc
(read by https://github.com/sissbruecker/linkding/blob/v1.47.0/bookmarks/settings/base.py#L210-L228).

| Setting | Value |
|---|---|
| `LD_ENABLE_OIDC` | `True` |
| `OIDC_OP_AUTHORIZATION_ENDPOINT` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/auth` |
| `OIDC_OP_TOKEN_ENDPOINT` | `.../token` |
| `OIDC_OP_USER_ENDPOINT` | `.../userinfo` |
| `OIDC_OP_JWKS_ENDPOINT` | `.../certs` |
| `OIDC_RP_CLIENT_ID` | `msc-m-linkding` |
| `OIDC_RP_CLIENT_SECRET` | `${SECRET}` |

Left at their defaults: `OIDC_RP_SIGN_ALGO=RS256` (Keycloak default), `OIDC_RP_SCOPES="openid email profile"` (code
default, base.py#L225), `OIDC_USE_PKCE=True`, `OIDC_VERIFY_SSL=True` (no TLS anyway), `OIDC_USERNAME_CLAIM=email`.
No discovery URL option exists. No session-cookie change needed: Django's `SESSION_COOKIE_SECURE` defaults to False and
linkding does not set it. No admin account needed (the library creates the user at first login).

## Paths and how they were found

- start: `/oidc/authenticate/` — `mozilla_django_oidc.urls` included under `oidc/`
  (https://github.com/sissbruecker/linkding/blob/v1.47.0/bookmarks/urls.py#L154;
  https://github.com/mozilla/mozilla-django-oidc/blob/5.0.2/mozilla_django_oidc/urls.py), name
  `oidc_authentication_init`; it answers 302 to the IdP. The login page `/login` links to it with a plain `<a href>`
  (https://github.com/sissbruecker/linkding/blob/v1.47.0/bookmarks/templates/registration/login.html#L29-L31).
- cb: `/oidc/callback/` (same urls.py). The `redirect_uri` is built from the request Host (`absolutify`), so it becomes
  `http://localhost:4127/oidc/callback/`.
- ready: `/health` (urls.py#L111).
- protected_page: `/bookmarks` (urls.py#L25, login required; anonymous → 302 to `/login`). The logged-in page contains
  the nav "Logout" button (bookmarks/templates/shared/nav_menu.html#L48-L52).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/oidc/authenticate/`, callback `/oidc/callback/` on localhost:4127). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4127 | `/oidc/authenticate/` | GET |
| Client | localhost:4127 | `/oidc/callback/` | GET |

Labels of the Client endpoints:

- `Callback`:  `/oidc/callback/`
- `LoginInit`:  `/oidc/authenticate/`
- `AuthRedirect`:  `/oidc/authenticate/` with response_type, client_id, redirect_uri
