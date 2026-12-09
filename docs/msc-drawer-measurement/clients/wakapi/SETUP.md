# muety/wakapi 2.19.0 (selection 49)

## Image

- `ghcr.io/muety/wakapi:2.19.0`, pinned as `ghcr.io/muety/wakapi@sha256:37eb795c9c228b95a1e61ee173f6def1bbbed00b686683a62a7218a487aeec51`
  (OCI index digest re-read anonymously from ghcr.io on 2026-12-09; equal to clients-index.csv). Source at the tag:
  commit `3466e6d1c2aebfbb26d2ccedf18a38cdb024ba08`.
- No extra service: the image defaults to SQLite at `/data/wakapi.db`
  (https://github.com/muety/wakapi/blob/2.19.0/Dockerfile#L35-L43).
- Container port 3000 (image `EXPOSE 3000`; `WAKAPI_PORT` default 3000). The image already sets
  `WAKAPI_LISTEN_IPV4=0.0.0.0` and `WAKAPI_INSECURE_COOKIES=true` (cookies work over plain HTTP), so neither is changed.

## Settings

| Setting | Value | Doc |
|---|---|---|
| `WAKAPI_PUBLIC_URL` | `http://localhost:4149` (base of the redirect URI, config/oidc.go L106) | https://github.com/muety/wakapi/blob/2.19.0/README.md (configuration table, `server.public_url`, L202) |
| `WAKAPI_OIDC_PROVIDERS_0_NAME` | `keycloak` (path element of the login/callback routes) | README L224; wiki https://github.com/muety/wakapi/wiki/OpenID-Connect-login-(SSO) |
| `WAKAPI_OIDC_PROVIDERS_0_CLIENT_ID` | `msc-m-wakapi` | README L226 |
| `WAKAPI_OIDC_PROVIDERS_0_CLIENT_SECRET` | `${SECRET}` | README L227 |
| `WAKAPI_OIDC_PROVIDERS_0_ENDPOINT` | `http://localhost:8080/realms/msc-study` (discovery base: the app appends `/.well-known/openid-configuration` via go-oidc `NewProvider`) | README L228; https://github.com/muety/wakapi/blob/2.19.0/config/oidc.go#L85 |

Scopes are fixed by the app to `openid profile email` (config/oidc.go L96); `WAKAPI_OIDC_PROVIDERS_0_SCOPES` (extra
scopes) is left empty. `WAKAPI_OIDC_ALLOW_SIGNUP` defaults to true (README L210), so the first login creates the
user `tester`. Nothing else is changed (no password salt, cookie key random per start, README L205-L206).

## Routes and how they were found

- `start` = `/oidc/keycloak/login`: `GET /oidc/{provider}/login` (routes/login.go L78) sets a random 16-character state
  in the session and answers 302 to `AuthCodeURL(state)` (routes/login.go L418-L425).
  `driver_start` = `/login`: the server-rendered login page with a plain link `oidc/keycloak/login`
  (views/login.tpl.html L70); no JavaScript needed.
- `cb` = `/oidc/keycloak/callback` (routes/login.go L79; redirect URI built in config/oidc.go L106). Register
  `http://localhost:4149/oidc/keycloak/callback`.
- After success the callback answers 302 to `/summary` (routes/login.go L522).
- `ready` = `/api/health` (routes/api/health.go L27).
- `protected_page` = `/settings`: mounted behind the web authentication middleware (routes/settings.go L107-L118);
  logged in it renders settings.tpl.html, which includes menu-main.tpl.html (L32) with the `Logout` button
  (views/menu-main.tpl.html L117-L119); not logged in the middleware redirects to `defaultErrorRedirectTarget()` (an unauthenticated page without `Logout`;
  to be confirmed at the trial login).
  Marker: `Logout`.

All source references: https://github.com/muety/wakapi/blob/2.19.0/<file>#L<n>.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/oidc/keycloak/login`, callback `/oidc/keycloak/callback` on localhost:4149). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4149 | `/oidc/keycloak/login` | GET |
| Client | localhost:4149 | `/oidc/keycloak/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/oidc/keycloak/callback`
- `LoginInit`:  `/oidc/keycloak/login`
- `AuthRedirect`:  `/oidc/keycloak/login` with response_type, client_id, redirect_uri
