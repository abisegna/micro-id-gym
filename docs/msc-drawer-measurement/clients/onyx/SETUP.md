# Onyx v5.2.0 (selection 7) — proposed exclusion

**EXCLUDE? E2** (or E1; coordinator to decide): the OIDC client refuses a non-https IdP. Every SSO login builds its
client through `_build_client`, which calls `validate_idp_url(config["openid_config_url"])` and
`validate_discovered_endpoints(...)` (backend/onyx/server/oidc_multi.py#L209-L231). Both use
`validate_outbound_http_url(..., https_only=True, ...)` (backend/onyx/auth/sso_url_guard.py#L22-L54), which raises
"Only https is allowed" for `http://` (backend/onyx/utils/url.py, `https_only` branch). `https_only` is hard-coded, no
setting changes it. The default SSRF level also blocks loopback addresses
(backend/onyx/server/security/models.py#L41-L64). The measurement IdP is `http://localhost:8080`, so the authorize
endpoint would answer "unknown OIDC provider"/an error before any redirect; connecting needs a code change.

The configuration below is what would be used otherwise (kept for the record).

## Images

- App: `docker.io/onyxdotapp/onyx-backend@sha256:c3d3858d5c117267d82a76bc097f3f2c057d3f8fd547850f6d3c2665085347d3`
  (tag `v5.2.0`). The backend API server; the web UI is a separate image (`onyx-web-server`), not needed for the login
  endpoints.
- Service `msc-svc-postgres`: `docker.io/library/postgres@sha256:d9c304353c031b21e9a7e33dc4781e272a9fa802a2ab9703fe4199d72ba1422c`
  (tag `15.2-alpine`, the version in the project's compose file,
  https://github.com/onyx-dot-app/onyx/blob/v5.2.0/deployment/docker_compose/docker-compose.yml#L416-L427).
- Source read at the tag: https://github.com/onyx-dot-app/onyx/tree/v5.2.0 (commit b7cb5ec824c6218aec67672009ade5490ea0c8f6).
  OIDC library: httpx-oauth 0.15.1 (pyproject.toml#L62) via fastapi-users.

## Settings

Env reference: https://github.com/onyx-dot-app/onyx/blob/v5.2.0/deployment/docker_compose/env.template and
https://docs.onyx.app/deployment/authentication/oidc (OIDC); minimal "Onyx Lite" mode:
https://github.com/onyx-dot-app/onyx/blob/v5.2.0/deployment/docker_compose/docker-compose.onyx-lite.yml.

| Setting | Value | Why |
|---|---|---|
| `AUTH_TYPE` | `oidc` | env.template#L381; seeds the SSO provider row `openid` at the first migration (backend/alembic/versions/1fc2904131a3_add_sso_provider_table_and_seed_from_env.py#L60-L120) |
| `OAUTH_CLIENT_ID` / `OAUTH_CLIENT_SECRET` | `msc-m-onyx` / `${SECRET}` | env.template#L384-L385 |
| `OPENID_CONFIG_URL` | `http://localhost:8080/realms/msc-study/.well-known/openid-configuration` | env.template#L386 |
| `WEB_DOMAIN` | `http://localhost:4107` | base URL; the redirect URI of the seeded row is `WEB_DOMAIN + /auth/oidc/callback` (backend/onyx/db/sso_provider.py#L146-L164) |
| `USER_AUTH_SECRET` | random | signs the OAuth state JWT (env.template#L85; oidc_multi.py#L326-L338) |
| `POSTGRES_HOST`, `POSTGRES_USER`, `POSTGRES_PASSWORD` | `127.0.0.1`, `postgres`, random | database (docker-compose.yml#L86-L90) |
| `DISABLE_VECTOR_DB`, `FILE_STORE_BACKEND`, `CACHE_BACKEND`, `AUTH_BACKEND` | `true`, `postgres`, `postgres`, `postgres` | Onyx Lite: Postgres only, no OpenSearch/Redis/model servers/S3 (docker-compose.onyx-lite.yml) |

Command: the compose command `alembic upgrade head && uvicorn onyx.main:app --host 0.0.0.0 --port 8080`
(docker-compose.yml#L55-L58) with port **8090**, because `localhost:8080` is the IdP inside the shared network namespace.

## Paths and how they were found

- start: `GET /auth/oidc/openid/authorize` (router prefix `/auth/oidc`, route `/{provider_name}/authorize`,
  oidc_multi.py#L85, #L314-L380; provider name `openid` from the seed migration). Returns JSON
  `{"authorization_url": …}` plus CSRF (and PKCE) cookies, not a 302; the web UI button is JavaScript.
- cb: `/auth/oidc/callback` (legacy callback of the seeded row, oidc_multi.py#L382-L420; sso_provider.py#L159-L162).
- ready: `/health`.
- protected_page: `GET /me` (backend/onyx/server/manage/users.py#L1082), user JSON with `email` when logged in.

## Endpoint List (filled after the trial login)
