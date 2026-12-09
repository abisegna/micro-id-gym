# HiEventsDev/Hi.Events v2.2.0 (selection 53)

**Proposed exclusion: not measurable** (the authorization response is handled by browser JavaScript; reasons below).
The configuration is still written out in full.

## Images

- Application: `docker.io/daveearley/hi.events-all-in-one@sha256:435728539250541d69f4161804056aeb52e5b9d99ecd44960f7a1a2fb44e3b74`
  (tag `v2.2.0`). nginx on port 80 serving the SPA and `/api/` (Laravel)
  (https://github.com/HiEventsDev/Hi.Events/blob/v2.2.0/docker/all-in-one/nginx/nginx.conf#L5, L35).
- Services, as in https://github.com/HiEventsDev/Hi.Events/blob/v2.2.0/docker/all-in-one/docker-compose.yml:
  - `postgres:17-alpine` pinned as `postgres@sha256:cc4e2396139bef278ab10859a6c70354cdf388d845381a01ca0aadce12f104c0`
    (OCI index digest, Docker Hub, read 2026-12-09);
  - `redis:7-alpine` pinned as `redis@sha256:7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe`
    (OCI index digest, Docker Hub, read 2026-12-09).
- Source read at the tag: https://github.com/HiEventsDev/Hi.Events/tree/v2.2.0 (commit 6ec8a7915d9e4eb00c12475849ec2e481760226a).

## Settings

Start-up settings: https://github.com/HiEventsDev/Hi.Events/blob/v2.2.0/docker/all-in-one/.env and README
(https://github.com/HiEventsDev/Hi.Events/blob/v2.2.0/docker/all-in-one/README.md, step 3 for `APP_KEY`/`JWT_SECRET`),
with the URLs changed to `http://localhost:4153`, and database/Redis hosts to `127.0.0.1` (shared namespace).

| Setting | Value | Doc |
|---|---|---|
| `VITE_FRONTEND_URL`, `APP_FRONTEND_URL` | `http://localhost:4153` | all-in-one/.env; `APP_FRONTEND_URL` also builds the redirect URI |
| `VITE_API_URL_CLIENT` / `VITE_API_URL_SERVER` | `http://localhost:4153/api` / `http://localhost:80/api` | all-in-one/.env |
| `APP_CDN_URL` | `http://localhost:4153/storage` | all-in-one/.env |
| `APP_KEY`, `JWT_SECRET` | `base64:${HEX}${HEX}`, `${HEX}${HEX}` | README step 3 |
| `DB_CONNECTION`, `DATABASE_URL` | `pgsql`, `postgresql://postgres:${HEX}@127.0.0.1:5432/hi-events` | docker-compose.yml |
| `REDIS_HOST`/`REDIS_PORT`/`REDIS_PASSWORD`, `QUEUE_CONNECTION` | `127.0.0.1`/`6379`/empty, `redis` | docker-compose.yml, .env |
| `LOG_CHANNEL`, `MAIL_MAILER`, `FILESYSTEM_*_DISK`, `APP_SAAS_MODE_ENABLED` | `stderr`, `log`, `public`/`local`, `false` | .env defaults |
| `SSO_OIDC_ISSUER` | `http://localhost:8080/realms/msc-study` | https://github.com/HiEventsDev/Hi.Events/blob/v2.2.0/backend/config/sso.php#L23-L31 |
| `SSO_OIDC_CLIENT_ID` / `SSO_OIDC_CLIENT_SECRET` | `msc-m-hi-events` / `${SECRET}` | same |
| `SSO_OIDC_NAME` | `Keycloak` | same (button label) |
| `SSO_ALLOW_PRIVATE_ISSUERS` | `true` | config/sso.php#L6; without it the issuer on localhost is refused and plain-HTTP endpoints are not allowed (OidcDiscoveryClient.php#L198-L204, SsoProviderRegistry.php#L59, L87) |

Scopes are fixed in code: `openid email profile` (OidcClient.php#L15).

## Paths and how they were found

- start: `POST /api/auth/sso/oidc/start` with JSON `{"intent":"login"}` (routes/api.php#L471, `StartSsoAction`);
  provider key `oidc` is the instance-level provider of config/sso.php. Answers JSON
  `{data:{authorization_url, binding}}` (BaseSsoAction.php `startResponse`), HTTP 200, not 302. The login button
  (`/auth/login`, SPA) does this in JavaScript and stores `binding` in sessionStorage
  (frontend/src/utilites/ssoFlow.ts#L55-L67).
- cb: `/sso/callback`: `Url::getFrontEndUrlFromConfig(Url::SSO_CALLBACK)` (OidcClient.php#L120-L123;
  config/app.php#L88). It is an SPA route (frontend/src/router.tsx#L95-L98).
- ready: `GET /api/auth/sso/providers` (routes/api.php#L465), public.
- protected_page: `GET /api/users/me` (routes/api.php#L563), authenticated; marker the test user's email.

## Why not measurable

The code and state come back to the SPA page `/sso/callback`. Its JavaScript reads them and POSTs
`{code, state, binding}` to `/api/auth/sso/exchange`
(https://github.com/HiEventsDev/Hi.Events/blob/v2.2.0/frontend/src/components/routes/sso/Callback/index.tsx#L184-L215).
Only that server endpoint checks the state ticket and its binding and then calls the token endpoint
(backend/app/Services/Application/Handlers/Auth/Sso/ExchangeSsoCodeHandler.php#L71-L89). The driver runs no
JavaScript, so it stops at the SPA page: no token request happens in any run, whatever the state. The exchange
endpoint cannot be the redirect URI (POST, JSON body, plus the `binding` kept in browser storage). Same category as
the earlier "not measurable" decisions (state handling reached only through browser JavaScript).

## Endpoint List (filled after the trial login)
