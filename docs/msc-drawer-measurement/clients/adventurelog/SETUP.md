# seanmorley15/AdventureLog v0.14.0 (selection 55)

## Images

- Application (Standard Deployment, all-in-one): `ghcr.io/seanmorley15/adventurelog@sha256:9b375cba3ba49cca2d020c0b0b6932a3153d8e3dbc08075c1c9384bfd4797807`
  (tag `v0.14.0`). nginx on port 80 in front of SvelteKit (127.0.0.1:3000) and Django/gunicorn (127.0.0.1:8000);
  `/accounts`, `/admin`, `/media` go to Django, everything else to SvelteKit
  (https://github.com/seanmorley15/AdventureLog/blob/v0.14.0/docker/shared/nginx-aio.conf#L25-L88).
- Service: `postgis/postgis:16-3.5` (tag of https://github.com/seanmorley15/AdventureLog/blob/v0.14.0/docker-compose.yml#L35)
  pinned as `postgis/postgis@sha256:94146ac37bc61e2322f88016056c5920729cb8c64c8542ed590af8fc2abdac07`
  (OCI index digest, Docker Hub, read 2026-12-09).
- Source read at the tag: https://github.com/seanmorley15/AdventureLog/tree/v0.14.0 (commit e17bc9a05e082b1fae6438107d0250205e55f3f8).
  OIDC library: django-allauth 0.63.6 (backend/server/requirements.txt#L3), provider `openid_connect`.

## Settings

Environment (https://github.com/seanmorley15/AdventureLog/blob/v0.14.0/documentation/docs/configuration/environment_variables.md;
derivation in docker/aio/env-setup.sh):

| Setting | Value | Why / doc |
|---|---|---|
| `SITE_URL` | `http://localhost:4155` | public URL; derives `PUBLIC_URL`, `FRONTEND_URL`, `ORIGIN`, `CSRF_TRUSTED_ORIGINS` (environment_variables.md L32; env-setup.sh) |
| `POSTGRES_PASSWORD` | `${HEX}` | required (environment_variables.md L21, L52) |
| `PGHOST`, `POSTGRES_DB`, `POSTGRES_USER` | `127.0.0.1`, `database`, `adventure` | database in the shared namespace; values of docker-compose.yml |
| `SECRET_KEY` | `${HEX}${HEX}` | Django key; set explicitly so the `after` shell (docker exec) sees the same settings (environment_variables.md L60) |
| `SKIP_WORLD_DATA` | `1` | documented (environment_variables.md L72): skips the first-boot `download_countries` import, which downloads data from the Internet and exits on failure (docker/shared/entrypoint-common.sh L118-L134); not related to login |
| `SOCIALACCOUNT_ALLOW_SIGNUP` | `true` | documented (configuration/social_auth.md, "Sign-in settings"); the social adapter refuses a first OIDC login without an existing account otherwise (backend/server/users/adapters.py#L68-L81) |

Session/CSRF cookies are not Secure for an `http` `FRONTEND_URL` (settings.py#L250-L251); single-label host
`localhost` → no cookie domain (L254-L260).

OIDC client (database row, documented form):
https://github.com/seanmorley15/AdventureLog/blob/v0.14.0/documentation/docs/configuration/social_auth/oidc.md
("Admin Panel → Social Accounts → Social applications → Add"). Created by `after` with the Django shell:

| Field | Value |
|---|---|
| Provider | `openid_connect` |
| Provider ID | `msc-m-adventurelog` (the docs suggest the client ID) |
| Name | `Keycloak` |
| Client ID / Secret key | `msc-m-adventurelog` / `${SECRET}` |
| Key | empty |
| Settings | `{"server_url": "http://localhost:8080/realms/msc-study"}` (allauth appends `/.well-known/openid-configuration`) |
| Sites | site 1 (`SITE_ID = 1`, settings.py#L393) |

`after` runs `docker exec -w /code msc-app python3 manage.py shell -c …` once the app answers (the entrypoint runs
migrations before nginx starts, docker/aio/entrypoint.sh). Left at defaults: PKCE off (allauth `OAUTH_PKCE_ENABLED`
default False, no `SOCIALACCOUNT_PROVIDERS` in settings.py), scopes `openid profile email`
(allauth openid_connect/provider.py `get_default_scope`), `token_auth_method` unset.

## Paths and how they were found

- start: `/accounts/oidc/msc-m-adventurelog/login/`. The login page (`/login`) receives the provider list from
  `/api/auth/config` whose `url` is `{PUBLIC_URL}/accounts/{oidc/<provider_id>}/login/`
  (backend/server/users/views/auth_config.py#L16-L27) and renders it as a plain `<a href>`
  (frontend/src/routes/login/+page.svelte#L176-L186). `SOCIALACCOUNT_LOGIN_ON_GET = True` (settings.py#L371), so the
  GET answers 302 to the IdP (allauth `OAuth2LoginView`).
- cb: `/accounts/oidc/msc-m-adventurelog/login/callback/` (allauth.urls included at `accounts/`, main/urls.py#L33;
  docs oidc.md "set its redirect, or callback, URL"). Host comes from `PUBLIC_URL` (core/middleware.py#L4-L17).
- ready: `/health` (SvelteKit route; compose healthcheck uses `http://127.0.0.1:80/health`, docker-compose.yml#L22-L28).
- protected_page: `/api/account/` (SvelteKit proxy to Django, frontend/src/routes/api/[...path]/+server.ts;
  `AccountViewSet.retrieve`, backend/server/users/views/account.py#L49-L74), the call the frontend makes on every page
  to know the signed-in user (frontend/src/hooks.server.ts). 200 with `{user, pending_invite_count, …}` (account.py#L67-L86) only with a valid `sessionid`; the email is never serialized (users/serializers.py#L120-L121), so the marker is the key `"pending_invite_count"`.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/accounts/oidc/msc-m-adventurelog/login/`, callback `/accounts/oidc/msc-m-adventurelog/login/callback/` on localhost:4155). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4155 | `/accounts/oidc/msc-m-adventurelog/login/` | GET |
| Client | localhost:4155 | `/accounts/oidc/msc-m-adventurelog/login/callback/` | GET |

Labels of the Client endpoints:

- `Callback`:  `/accounts/oidc/msc-m-adventurelog/login/callback/`
- `LoginInit`:  `/accounts/oidc/msc-m-adventurelog/login/`
- `AuthRedirect`:  `/accounts/oidc/msc-m-adventurelog/login/` with response_type, client_id, redirect_uri
