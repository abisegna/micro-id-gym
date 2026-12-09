# Gatus v5.38.0 (selection 23)

## Image

- `ghcr.io/twin/gatus@sha256:085ed63da963728965d00a3c78aa6167e3bf135218485b893201758e079e8415` (tag `v5.38.0`).
  Image config: `ENTRYPOINT ["/gatus"]`, `FROM scratch` (no shell), default config file `/config/config.yaml`.
- No extra service (in-memory storage is the default).
- Source read at the tag: https://github.com/TwiN/gatus/tree/v5.38.0 (commit d255d0cd4d69ce818574cfdb3a7e82407e6559d7).

## Settings

Gatus is configured only through a YAML file; environment variables are substituted into it
(`os.ExpandEnv`, https://github.com/TwiN/gatus/blob/v5.38.0/config/config.go#L281-L289). The file is
`config/config.yaml` in this folder, mounted at `/config` (the path the image reads,
https://github.com/TwiN/gatus/blob/v5.38.0/Dockerfile).

| Setting | Value | Why / doc |
|---|---|---|
| `security.oidc.issuer-url` | `http://localhost:8080/realms/msc-study` | IdP; README "OIDC", https://github.com/TwiN/gatus/blob/v5.38.0/README.md#oidc |
| `security.oidc.redirect-url` | `http://localhost:4123/authorization-code/callback` | must end with `/authorization-code/callback` (same doc; enforced in https://github.com/TwiN/gatus/blob/v5.38.0/security/oidc.go#L40) |
| `security.oidc.client-id` | `msc-m-gatus` | same doc |
| `security.oidc.client-secret` | `${GATUS_OIDC_CLIENT_SECRET}` = `${SECRET}` | same doc |
| `security.oidc.scopes` | `openid email profile` | same doc (required, only `openid` needed) |
| `web.port` | `8081` | README "Web", https://github.com/TwiN/gatus/blob/v5.38.0/README.md#web ; the default 8080 collides with the IdP forwarder listening on `localhost:8080` in the shared network namespace |
| `endpoints` | one endpoint `msc-self` checking `http://127.0.0.1:8081/health` | Gatus refuses to start without at least one endpoint (`ErrNoEndpointOrSuiteInConfig`, https://github.com/TwiN/gatus/blob/v5.38.0/config/config.go#L49-L50); pointing it at itself avoids any traffic to the IdP or the Internet |

## Paths and how they were found

- start: `/oidc/login` — registered in https://github.com/TwiN/gatus/blob/v5.38.0/security/config.go#L41 ;
  handler answers 302 to the authorization endpoint (https://github.com/TwiN/gatus/blob/v5.38.0/security/oidc.go#L63-L88).
  The SPA's login button is a plain link to it (`web/app/src/App.vue` L137). driver_start `/` (SPA page).
- cb: `/authorization-code/callback` — security/config.go#L42.
- ready: `/health` (unprotected, api/api.go#L96-L99).
- protected_page: `GET /api/v1/endpoints/statuses` is in the protected router group behind the session middleware
  (https://github.com/TwiN/gatus/blob/v5.38.0/api/api.go#L121-L131, security/config.go#L50-L67); returns 200 with a JSON
  array containing the endpoint name `msc-self` when the `gatus_session` cookie is valid, 401 otherwise.

## Doubts

- The harness must mount `clients/gatus/config/` at `/config` for an application (the SPEC describes `volume` for
  libraries). No other way to configure OIDC exists in this version.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/oidc/login`, callback `/authorization-code/callback` on localhost:4123). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4123 | `/oidc/login` | GET |
| Client | localhost:4123 | `/authorization-code/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/authorization-code/callback`
- `LoginInit`:  `/oidc/login`
- `AuthRedirect`:  `/oidc/login` with response_type, client_id, redirect_uri
