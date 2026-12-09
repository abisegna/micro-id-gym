# AtalayaLabs/OxiCloud v0.10.1 (selection 59)

## Images

- Application: `docker.io/diocrafts/oxicloud@sha256:e51843bdb8967ca825bc9b14dd3a35519591b52d4f9beadedd86646129077cf6`
  (tag `0.10.1`). `ENTRYPOINT ["entrypoint.sh"]`, `CMD ["oxicloud"]`, port 8086, workdir `/app`, storage `./storage`
  (https://github.com/AtalayaLabs/OxiCloud/blob/v0.10.1/Dockerfile#L228-L242).
- Service: `postgres:18.2-alpine3.23` (tag of https://github.com/AtalayaLabs/OxiCloud/blob/v0.10.1/docker-compose.yml#L3)
  pinned as `postgres@sha256:035b9ab53cfa147d7202b61f5f7782b939ae815b7d6bc81c96b7b42ff1fca950`
  (OCI index digest, Docker Hub, read 2026-12-09).
- Source read at the tag: https://github.com/AtalayaLabs/OxiCloud/tree/v0.10.1 (commit bf1b8081289c57c2b9f88eed7c309118efd6c2f5).
  OIDC is implemented in the application (no OIDC library): src/infrastructure/services/oidc_service.rs,
  src/application/services/auth_application_service.rs, src/interfaces/api/handlers/auth_handler.rs.

## Settings

OIDC variables: https://github.com/AtalayaLabs/OxiCloud/blob/v0.10.1/docs/config/oidc.md#configuration (variable
reference table; read in src/common/config.rs#L2105-L2146). Others: https://github.com/AtalayaLabs/OxiCloud/blob/v0.10.1/example.env.

| Setting | Value | Doc |
|---|---|---|
| `OXICLOUD_BASE_URL` | `http://localhost:4159` | example.env#L41-L44; also makes session/CSRF cookies non-Secure (example.env#L46-L74) |
| `OXICLOUD_DB_CONNECTION_STRING` | `postgres://postgres:${HEX}@127.0.0.1:5432/oxicloud` | example.env "DATABASE CONFIGURATION" (#L446-L461) |
| `OXICLOUD_OIDC_ENABLED` | `true` | oidc.md |
| `OXICLOUD_OIDC_ISSUER_URL` | `http://localhost:8080/realms/msc-study` | oidc.md (discovery at `<issuer>/.well-known/openid-configuration`) |
| `OXICLOUD_OIDC_CLIENT_ID` / `OXICLOUD_OIDC_CLIENT_SECRET` | `msc-m-oxicloud` / `${SECRET}` | oidc.md |
| `OXICLOUD_OIDC_REDIRECT_URI` | `http://localhost:4159/api/auth/oidc/callback` | oidc.md (default `http://localhost:8086/...`) |
| `OXICLOUD_OIDC_FRONTEND_URL` | `http://localhost:4159` | oidc.md (default `http://localhost:8086`) |
| `OXICLOUD_OIDC_SCOPES` | `openid email profile` | oidc.md (same as default `openid profile email`) |
| `OXICLOUD_OIDC_PROVIDER_NAME` | `Keycloak` | oidc.md (button label; Keycloak example in docs/config/oidc-config-examples.md) |

Left at defaults: port 8086 (`OXICLOUD_SERVER_PORT`), `OXICLOUD_OIDC_AUTO_PROVISION=true` (users created at first
login), `OXICLOUD_OIDC_AUTO_LINK_EMAIL_MATCH=true`, `OXICLOUD_AUTH_METHODS` (password + OIDC), JWT secret
auto-generated in storage. No first admin is created: the OIDC routes do not depend on `POST /api/setup`.

## Paths and how they were found

- start: `GET /api/auth/oidc/authorize` (auth_handler.rs#L37, `oidc_authorize` L1470-L1495): stores the pending flow
  and answers a 307 redirect to the IdP. The SPA login page gets this path as `authorize_endpoint` from `/api/config`
  (config_handler.rs#L425) and navigates to it; docs list it in oidc.md "API Endpoints".
- cb: `GET /api/auth/oidc/callback` (auth_handler.rs#L38, `oidc_callback` L1603-L1678; oidc.md).
- ready: `/ready` (src/interfaces/api/routes.rs#L22-L38, L103): 200 once the database answers (compose healthcheck).
- protected_page: none reachable without JavaScript. The callback redirects to
  `http://localhost:4159/login?oidc_code=<one-time code>` on success and to `/login?login_error=<reason>` on failure
  (auth_handler.rs#L1655-L1678); the SPA then POSTs the code to `/api/auth/oidc/exchange` to obtain the session
  cookies (L1786-L1840). Login completed is therefore read from the callback redirect: `callback_location_param`
  `oidc_code` (the same rule as ezbookkeeping). The token request happens in the server callback, before that
  redirect, so the state check is observable.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/api/auth/oidc/authorize`, callback `/api/auth/oidc/callback` on localhost:4159). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4159 | `/api/auth/oidc/authorize` | GET |
| Client | localhost:4159 | `/api/auth/oidc/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/api/auth/oidc/callback`
- `LoginInit`:  `/api/auth/oidc/authorize`
- `AuthRedirect`:  `/api/auth/oidc/authorize` with response_type, client_id, redirect_uri
