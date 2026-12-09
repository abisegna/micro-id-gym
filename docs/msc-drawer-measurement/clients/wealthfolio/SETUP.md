# Wealthfolio v3.13.1 (selection 29)

## Image

- `docker.io/wealthfolio/wealthfolio@sha256:a51bf08440ec3c517b728e4d5a7d9134cc564e1749eec45bd4f0b7f39573336e` (tag `3.13.1`).
  Image config: `CMD ["/usr/local/bin/wealthfolio-server"]`, user `1000:1000`, `WF_DB_PATH=/data/wealthfolio.db`
  (SQLite, `/data` owned by the user), port 8088. No extra service.
- Source read at the tag: https://github.com/wealthfolio/wealthfolio/tree/v3.13.1 (commit e9410048b7291e4c308cf2cceeb66e6570a90f75).

## Settings

Documented in https://github.com/wealthfolio/wealthfolio/blob/v3.13.1/apps/server/README.md (section "Configuration",
lines 20-55), read in https://github.com/wealthfolio/wealthfolio/blob/v3.13.1/apps/server/src/config.rs#L53-L175 and
https://github.com/wealthfolio/wealthfolio/blob/v3.13.1/apps/server/src/oidc.rs#L88-L140.

| Setting | Value | Why |
|---|---|---|
| `WF_OIDC_ISSUER_URL` | `http://localhost:8080/realms/msc-study` | IdP (discovery at startup), README L46 |
| `WF_OIDC_CLIENT_ID` | `msc-m-wealthfolio` | README L47 |
| `WF_OIDC_CLIENT_SECRET` | `${SECRET}` | confidential client, README L48 |
| `WF_OIDC_REDIRECT_URL` | `http://localhost:4129/api/v1/auth/oidc/callback` | required, README L49 |
| `WF_OIDC_ALLOWED_EMAILS` | `tester@example.org` | without an allowlist (or `WF_OIDC_ALLOW_ANY=true`) the server refuses to start, README L51; the test user's verified email |
| `WF_SECRET_KEY` | `${HEX}AAAAAAAAAAA=` | required master key, must decode to exactly 32 bytes, README L21-L24. A bare 32-hex `${HEX}` is valid base64 and decodes to 24 bytes (rejected, https://github.com/wealthfolio/wealthfolio/blob/v3.13.1/apps/server/src/auth.rs#L366-L381); 32 hex + 11 `A` + `=` is 44-char standard base64 = 32 bytes |
| `WF_CORS_ALLOW_ORIGINS` | `http://localhost:4129` | the default `*` makes the server refuse to start when authentication is enabled (config.rs#L138-L144); docs/self-host/README.md L35-L40 |

Left at defaults: `WF_OIDC_SCOPES` (`openid email profile`), `WF_LISTEN_ADDR` (`0.0.0.0:8088`), `WF_COOKIE_SECURE`
(`auto`: Secure only when `X-Forwarded-Proto: https`, auth.rs#L285-L298, so plain-HTTP localhost works),
`WF_OIDC_RP_LOGOUT`. No password login is configured (OIDC alone enables auth, config.rs#L95).

## Paths and how they were found

- start: `/api/v1/auth/oidc/login` — route in https://github.com/wealthfolio/wealthfolio/blob/v3.13.1/apps/server/src/auth.rs#L82-L85
  (nested under `/api/v1`, api.rs#L267); 302 to the IdP (oidc.rs#L388-L431). The SPA login page's SSO button only does
  `window.location.href = "/api/v1/auth/oidc/login"` (apps/frontend/src/pages/auth/login-page.tsx#L16, L145), so the
  server endpoint is used directly. driver_start `/` (SPA).
- cb: `/api/v1/auth/oidc/callback` (auth.rs#L87-L90). On success: 302 to `/` with the `wf_session` cookie.
- ready: `/api/v1/healthz` (api.rs#L70-L72, L258).
- protected_page: `/api/v1/auth/me` returns 200 `{"authenticated":true}` only with a valid session token from the
  `wf_session` cookie or a Bearer header, 401 otherwise (auth.rs#L437-L447, L533-L570).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/api/v1/auth/oidc/login`, callback `/api/v1/auth/oidc/callback` on localhost:4129). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4129 | `/api/v1/auth/oidc/login` | GET |
| Client | localhost:4129 | `/api/v1/auth/oidc/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/api/v1/auth/oidc/callback`
- `LoginInit`:  `/api/v1/auth/oidc/login`
- `AuthRedirect`:  `/api/v1/auth/oidc/login` with response_type, client_id, redirect_uri
