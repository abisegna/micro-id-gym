# RomM 5.5.2 (selection 19) — set-up

Status: **ready** (to be confirmed by the trial login).

## Images

| Role | Image | Tag | Digest |
|---|---|---|---|
| Client | `docker.io/rommapp/romm` | `5.5.2` | `sha256:2a25d29b01e74189b6d64565a9a71ca4c5bd578a2acf45abdc13477599da7076` |
| Database service `msc-svc-mariadb` | `docker.io/library/mariadb` | `13.1.2` (the version pinned in RomM's own `docker-compose.yml` at the tag; the example compose uses `latest`) | `sha256:396c449ce655b679f6abca2ecbcf7c2dfe1df233b3f22d83f2db17d5fcd1006c` (index digest, Docker Hub, 2026-12-09) |

Redis/Valkey: the one bundled in the RomM image is used (`REDIS_HOST` unset; `docker/Dockerfile` exposes 6379; the
example compose mounts `/redis-data` for it). Source read: tag `5.5.2` (commit `5c58486bfbf647878f23812c6e1919d7b63fe6ed`);
Authlib 1.9.10 (locked in `uv.lock`), read at tag `v1.9.10`. Container port 8080 (nginx in the image, `docker/Dockerfile` L425).

## Settings

| Setting | Value | Why | Documentation |
|---|---|---|---|
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWD` | `127.0.0.1`, `3306`, `romm`, `romm-user`, `${HEX}` | database (required to start) | https://docs.romm.app/latest/reference/environment-variables/ ; `examples/docker-compose.example.yml` at the tag |
| `ROMM_AUTH_SECRET_KEY` | `${HEX}` | session/JWT secret; the app refuses to start without it (`backend/config/__init__.py` L201-L203) | same |
| `OIDC_ENABLED` | `true` | enable OIDC | https://docs.romm.app/latest/administration/oidc/ ; https://docs.romm.app/latest/administration/oidc/keycloak/ |
| `OIDC_PROVIDER` | `Keycloak` | label of the button | same |
| `OIDC_CLIENT_ID` | `msc-m-romm` | client id | same |
| `OIDC_CLIENT_SECRET` | `${SECRET}` | client secret | same |
| `OIDC_REDIRECT_URI` | `http://localhost:4119/api/oauth/openid` | redirect URI (Keycloak guide: `OIDC_REDIRECT_URI=https://<host>/api/oauth/openid`) | same |
| `OIDC_SERVER_APPLICATION_URL` | `http://localhost:8080/realms/msc-study` | issuer; Authlib loads `<url>/.well-known/openid-configuration` (`backend/decorators/auth.py` L68-L74) | same |
| mariadb: `MARIADB_ROOT_PASSWORD`, `MARIADB_DATABASE`, `MARIADB_USER`, `MARIADB_PASSWORD` | `${HEX}`, `romm`, `romm-user`, `${HEX}` | as in RomM's example compose | `examples/docker-compose.example.yml` ; https://hub.docker.com/_/mariadb |

Not set: `OIDC_SERVER_METADATA_URL`, `OIDC_CLAIM_ROLES` and role maps (no claim → role `USER`,
`backend/handler/auth/base_handler.py` ~L731-L748), `OIDC_AUTOLOGIN`, `OIDC_ALLOW_REGISTRATION` (default `true`),
`ROMM_SESSION_SECURE_COOKIE` (default false, so cookies work on plain HTTP: `backend/config/__init__.py` L247-L249, `backend/main.py` L194-L199),
`ROMM_BASE_URL`. Scopes: `openid profile email` (fixed, `decorators/auth.py` L75).

## Start, callback, ready, protected page

- **Redirect URI to register**: `http://localhost:4119/api/oauth/openid`.
- **start** `/api/login/openid`: server-side `authorize_redirect` (302 to the IdP)
  (https://github.com/rommapp/romm/blob/5.5.2/backend/endpoints/auth.py#L367-L398; router mounted at `/api`, `backend/main.py` L205). The login page's OIDC button links to it.
- **cb** `/api/oauth/openid` (`auth.py` L401-L475): on success 302 to `/` with the session cookie; on an Authlib error 302 to `/login?bypass_autologin=true`.
- **ready** `/api/heartbeat` (`backend/endpoints/heartbeat.py` L106).
- **protected_page** `GET /api/users/me` (`backend/endpoints/user.py` L53-L56, L384; scope `me.read`): 200 with the user JSON (`"username":"tester"`, from `preferred_username`) when signed in, 401 "Not authenticated" otherwise (`decorators/auth.py` `raise_auth_error`).

Start order: mariadb first, then RomM once mariadb accepts connections (RomM runs its Alembic migrations at start).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/api/login/openid`, callback `/api/oauth/openid` on localhost:4119). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4119 | `/api/login/openid` | GET |
| Client | localhost:4119 | `/api/oauth/openid` | GET |

Labels of the Client endpoints:

- `Callback`:  `/api/oauth/openid`
- `LoginInit`:  `/api/login/openid`
- `AuthRedirect`:  `/api/login/openid` with response_type, client_id, redirect_uri
