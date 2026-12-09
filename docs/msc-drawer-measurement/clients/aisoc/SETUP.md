# AiSOC v24.4.0 (selection 31)

## Images

- `ghcr.io/beenuar/aisoc-core-api:v24.4.0` pinned as `ghcr.io/beenuar/aisoc-core-api@sha256:b1dea1531dd1fc1575ddc19378c2c4888c5fd1e4174d127a234a3498d17b80f5`. Source tag `v24.4.0`, commit `2400daa9e047438b7f71260556e2cbebab23a4b5`. Container port 8000 (`services/api/Dockerfile`, `CMD python -m app.scripts.serve`).
- `postgres:16-alpine` (tag of https://github.com/beenuar/AiSOC/blob/v24.4.0/docker-compose.yml#L117-L118) pinned as `postgres@sha256:a0aa83bb6b608d6d3471e79745b6be0fd25f09d1ae6a2ad87bb4b0074816ffbf` (OCI index, Docker Hub, 2026-12-09).
- `redis:7-alpine` (https://github.com/beenuar/AiSOC/blob/v24.4.0/docker-compose.yml#L153-L156) pinned as `redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe`.
- Not run: Kafka, ClickHouse, OpenSearch, Qdrant, Neo4j (compose dependencies of the API, https://github.com/beenuar/AiSOC/blob/v24.4.0/docker-compose.yml#L391-L443). Kafka, ClickHouse, Neo4j and Qdrant are switched off with the documented `AISOC_DISABLE_*` settings ("toggle off for the lean Fly.io demo", `services/api/app/core/config.py` L833-L839). OpenSearch has no switch; if the API does not start without it, add the compose image pinned by digest and record it here.

## Settings

OIDC settings: https://github.com/beenuar/AiSOC/blob/v24.4.0/.env.example#L605-L628 ("Enterprise SSO"), read by `services/api/app/auth/oidc.py` L253-L260 and L328-L331.

| Setting | Value | Why / doc |
|---|---|---|
| `SSO_ENABLED` | `true` | master switch; otherwise `/auth/oidc/login` answers 503 (.env.example L605-L609; oidc.py L220-L233) |
| `SSO_PROVIDER` | `oidc` | .env.example L610-L611 |
| `OIDC_ISSUER` | `http://localhost:8080/realms/msc-study` | discovery at issuer + `/.well-known/openid-configuration` (oidc.py L75-L87); .env.example L621 |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | `msc-m-aisoc` / `${SECRET}` | .env.example L622-L623 |
| `OIDC_REDIRECT_URI` | `http://localhost:4131/auth/oidc/callback` | .env.example L624; route `/auth/oidc/callback` (oidc.py L45, L312) |
| `OIDC_SCOPES` | `openid email profile` | .env.example L625 (default there adds `groups`, which the realm does not define) |
| `ENVIRONMENT` | `production` | the compose default (https://github.com/beenuar/AiSOC/blob/v24.4.0/docker-compose.yml#L535); without it the settings default is `development`, an auth-bypass environment (config.py L77-L78, L234) — so it is set to keep the shipped behaviour |
| `DATABASE_URL`, `DATABASE_MIGRATION_URL`, `AISOC_APP_DB_PASSWORD` | runtime role `aisoc_app`, owner `aisoc`, password `${HEX}` | as in compose (docker-compose.yml L404-L413) with host 127.0.0.1 |
| `AISOC_ALLOW_CLEARTEXT_DB`, `AISOC_ALLOW_CLEARTEXT_KAFKA` | `1` | the compose values (docker-compose.yml L544-L545); without them production boot refuses a DSN without sslmode (config.py L1176-L1204, L1307-L1323) |
| `REDIS_URL` | `redis://:${HEX}@127.0.0.1:6379/0` | compose L414 (also the OIDC state store, oidc.py L166-L212) |
| `SECRET_KEY`, `JWT_SECRET`, `METRICS_TOKEN`, `AISOC_CREDENTIAL_KEY` (a Fernet test key generated for this run), `AISOC_REALTIME_JWT_SECRET`, `REALTIME_INTERNAL_TOKEN` | random | production boot fails while any is empty (config.py L1206-L1245, L1307-L1323; .env.example L65, L112-L120, L126-L153, L517) |
| `AISOC_DISABLE_KAFKA`, `_CLICKHOUSE`, `_NEO4J`, `_QDRANT` | `true` | see Images |

Start-up command: `run_migrations` (applies the SQL chain and the runtime role's password, docker-compose.yml L404-L413; `app/scripts/run_migrations.py`), then `bootstrap_admin --email admin@example.org --password-stdin` (the documented first-admin step, `app/scripts/bootstrap_admin.py` L1-L10, L465-L490), then the image's own `serve`.

`after.sh`: logs in as that admin (`POST /api/v1/auth/login`) and creates an enabled OIDC SSO connection for the issuer (`POST /api/v1/sso-connections`, `services/api/app/api/v1/endpoints/sso_connections.py` L58-L81, L194-L197). Without it every OIDC callback answers 403 "no enabled SSO connection is configured for issuer" (`app/auth/sso_provisioning.py` L529-L533). Defaults of the connection kept: JIT provisioning on, role viewer (.env.example L629-L632).

## Paths and how they were found

- `start` = `/auth/oidc/login`: GET, 302 to the IdP (oidc.py L253-L309).
- `cb` = `/auth/oidc/callback` (oidc.py L312).
- `ready` = `/health`.
- `protected_page`: none determinable for a requests-based driver. After the token request the callback redirects to `/login?next=/#<session>`: the access token is in the URL fragment for the console's JavaScript (oidc.py L456-L473), and the API authenticates only `Authorization: Bearer` (oidc.py L418-L422). Success of the login can be read from the callback's 302 to `/login?next=...#...` (versus 400/403).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/auth/oidc/login`, callback `/auth/oidc/callback` on localhost:4131). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4131 | `/auth/oidc/login` | GET |
| Client | localhost:4131 | `/auth/oidc/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/auth/oidc/callback`
- `LoginInit`:  `/auth/oidc/login`
- `AuthRedirect`:  `/auth/oidc/login` with response_type, client_id, redirect_uri
