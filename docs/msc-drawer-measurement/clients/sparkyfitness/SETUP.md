# SparkyFitness v1.13.2 (selection 39)

## Images

- `docker.io/codewithcj/sparkyfitness_server:v1.13.2` pinned as `docker.io/codewithcj/sparkyfitness_server@sha256:4fb4dbf6b10683c838141574bfe01cd64e0793a321a1c0b3c8f2d9c60e2c043c`. Source tag `v1.13.2`, commit `6aa67c3a352cf011717abded5b70d1d13b645af6`. Container port 3010 (`docker/Dockerfile.backend` L45).
- Database (required): `postgres:18.3-alpine` (the tag used by https://github.com/CodeWithCJ/SparkyFitness/blob/v1.13.2/docker/docker-compose.prod.yml#L3), pinned as `postgres@sha256:54451ecb8ab38c24c3ec123f2fd501303a3a1856a5c66e98cecf2460d5e1e9d7` (OCI index digest, Docker Hub, read 2026-12-09).
- The frontend image (`codewithcj/sparkyfitness`) is not run: the server handles `/api/auth/*` itself (`SparkyFitnessServer/SparkyFitnessServer.ts` L361-L363), the frontend nginx only proxies `/api/` to it (`docker/nginx.conf` L31-L33, L65-L66).
- OIDC is `@better-auth/sso` / `better-auth` 1.7.27 (`pnpm-lock.yaml` L82-L91); better-auth sources read at tag `v1.7.27`.

## Settings

Documented in https://github.com/CodeWithCJ/SparkyFitness/blob/v1.13.2/docker/.env.example (sections 1-7) and passed by https://github.com/CodeWithCJ/SparkyFitness/blob/v1.13.2/docker/docker-compose.prod.yml#L25-L101.

| Setting | Value | Why / doc |
|---|---|---|
| `SPARKY_FITNESS_DB_HOST` / `_PORT` / `_NAME` / `_USER` / `_PASSWORD` | `127.0.0.1` / `5432` / `sparkyfitness_db` / `sparky` / `${HEX}` | database connection; the service runs in the same network namespace (.env.example L18-L22); password mandatory (`utils/preflightChecks.ts` mandatoryVars) |
| `SPARKY_FITNESS_APP_DB_USER` / `_PASSWORD` | `sparky_app` / `${HEX}` | runtime DB role (.env.example L28-L29) |
| `SPARKY_FITNESS_FRONTEND_URL` | `http://localhost:4139` | mandatory; the public URL; better-auth `baseURL` = this + `/api/auth` (`auth.ts` L388-L394), cookies not Secure for http (`auth.ts` L491-L495) (.env.example L51) |
| `SPARKY_FITNESS_API_ENCRYPTION_KEY` | `${HEX}${HEX}` (64 hex) | mandatory (.env.example L33) |
| `BETTER_AUTH_SECRET` | `${HEX}${HEX}` (read as base64, 48 bytes) | mandatory (.env.example L39; preflightChecks.ts) |
| `SPARKY_FITNESS_OIDC_AUTH_ENABLED` | `true` | .env.example L101 |
| `SPARKY_FITNESS_OIDC_PROVIDER_SLUG` | `msc` | provider id, used in the callback path (.env.example L103) |
| `SPARKY_FITNESS_OIDC_PROVIDER_NAME` | `Keycloak` | .env.example L102 |
| `SPARKY_FITNESS_OIDC_ISSUER_URL` | `http://localhost:8080/realms/msc-study` | .env.example L104; discovery = issuer + `/.well-known/openid-configuration` (`models/oidcProviderRepository.ts` L214-L217) |
| `SPARKY_FITNESS_OIDC_CLIENT_ID` / `_CLIENT_SECRET` | `msc-m-sparkyfitness` / `${SECRET}` | .env.example L105-L106 |
| `SPARKY_FITNESS_OIDC_SCOPE` | `openid email profile` | .env.example L108 (also the default, `utils/oidcEnvConfig.ts` L59) |

Left at defaults: `SPARKY_FITNESS_OIDC_AUTO_REGISTER` (default true, `oidcEnvConfig.ts` L57), `SPARKY_FITNESS_OIDC_TOKEN_AUTH_METHOD` (default `client_secret_post`, L51), `SPARKY_FITNESS_DISABLE_SIGNUP`. No first admin needed: the env provider is upserted at start (`utils/oidcEnvConfig.ts` L70-L105) and the first OIDC login creates the user (`disableImplicitSignUp: false`, `auth.ts` L1012-L1016).

Callback registered at the IdP: `http://localhost:4139/api/auth/sso/callback/msc` (`models/oidcProviderRepository.ts` L218-L229).

## Paths and how they were found

- `start`: the frontend's button calls `authClient.signIn.sso({providerId, callbackURL, errorCallbackURL, requestSignUp})` (`SparkyFitnessFrontend/src/api/Auth/auth.ts` L164-L175) = `POST /api/auth/sign-in/sso` with JSON, answered with JSON `{url, redirect: true}` (https://github.com/better-auth/better-auth/blob/v1.7.27/packages/sso/src/routes/sso.ts#L850-L853, L1159-L1162). No GET start exists; **the driver needs a POST-JSON start** (proposed `start_method` / `start_body_json`). Send `Origin: http://localhost:4139` (trusted origin, `auth.ts` L647-L660).
- `cb` = `/api/auth/sso/callback/msc`.
- `ready` = `/api/health/ready` (the image's own HEALTHCHECK, `docker/Dockerfile.backend` L48).
- `protected_page` = `/api/auth/get-session` (better-auth): 200 with the user (email `tester@example.org`) when logged in, 200 `null` otherwise.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/api/auth/sign-in/sso`, callback `/api/auth/sso/callback/msc` on localhost:4139). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4139 | `/api/auth/sign-in/sso` | GET |
| Client | localhost:4139 | `/api/auth/sso/callback/msc` | GET |

Labels of the Client endpoints:

- `Callback`:  `/api/auth/sso/callback/msc`
- `LoginInit`:  `/api/auth/sign-in/sso`
- `AuthRedirect`:  `/api/auth/sign-in/sso` with response_type, client_id, redirect_uri
