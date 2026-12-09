# BookOrbit 3.12.0 (selection 37)

## Images

- `ghcr.io/bookorbit/bookorbit:3.12.0` pinned as `ghcr.io/bookorbit/bookorbit@sha256:c0f918854cfe3c19f2e7f0480e38ddadb0a577d182c902ecc7f0dffc0e634a92`. Source tag `v3.12.0`, commit `48148657b81194c82f5368d5b78a68339d5014cb`. Container port 3000 (`PORT`, https://github.com/bookorbit/bookorbit/blob/v3.12.0/docker-compose.yml#L14-L16; `server/src/main.ts` L136).
- Database (required): `pgvector/pgvector:pg18` (https://github.com/bookorbit/bookorbit/blob/v3.12.0/docker-compose.yml#L128-L136) pinned as `pgvector/pgvector@sha256:63e9cea029fb69c2afb405eadc3e39e40d0619028d7745d203c04fd3352d3f2d` (OCI index, Docker Hub, 2026-12-09).

## Settings

| Setting | Value | Why / doc |
|---|---|---|
| `DATABASE_URL` | `postgres://bookorbit:${HEX}@127.0.0.1:5432/bookorbit` | https://github.com/bookorbit/bookorbit/blob/v3.12.0/.env.example#L66-L71 |
| `JWT_SECRET` | `${HEX}${HEX}` | required (.env.example L26-L27; compose L23) |
| `SETUP_BOOTSTRAP_TOKEN` | `${HEX}` | required in production (.env.example L29; `server/src/config/env.validation.ts` L181); needed for the first-admin setup |
| `APP_URL` / `CLIENT_URL` | `http://localhost:4137` | required (.env.example L41; compose L25-L26); also bounds the accepted `redirect_uri` (`server/src/modules/auth/oidc/oidc.service.ts` L159-L161) |
| `OIDC_ALLOW_LOCAL_ISSUERS` | `true` | strictly needed: issuer/discovery URLs resolving to local addresses are refused otherwise (.env.example L112-L114; `server/src/config/config.ts` L17) |
| `NODE_ENV`, `PORT` | `production`, `3000` | compose L19-L20 |

Cookies use `secure: 'auto'` (`server/src/modules/auth/auth.service.ts` L677-L683): nothing to change for plain HTTP. Not set: `/books` and `/data` volumes (container-local), `read_only`/capabilities of the compose file.

OIDC provider: no environment variables; providers are created by an administrator in the settings UI (`client/src/features/settings/OidcSettings.vue`), i.e. `POST /api/v1/app-settings/oidc/providers` (`server/src/modules/app-settings/app-settings.controller.ts` L197-L209; DTO `dto/create-oidc-provider.dto.ts` L36-L85). `after.sh`:

1. `POST /api/v1/auth/setup` with header `x-setup-token` — first administrator `admin@example.org` (`server/src/modules/auth/auth.controller.ts` L76-L82);
2. `POST /api/v1/app-settings/oidc/providers` with slug `msc`, issuer, client id/secret, scopes `openid email profile`, `autoProvision.enabled=true` (so the first login of `tester` creates the user; check during the trial whether the UI default differs and use the UI default if a user can be created otherwise).

Callback registered at the IdP: `http://localhost:4137/oauth2-callback` (`client/src/features/auth/composables/useOidc.ts` L65).

## Paths and how they were found

- Login (`client/src/features/auth/composables/useOidc.ts` L41-L78): JavaScript only. `POST /api/v1/auth/oidc/msc/state` → JSON `{state, authorizationEndpoint}` (auth.controller.ts L161-L165; oidc.service.ts L64-L69); the browser generates PKCE and nonce, stores them in `sessionStorage`, and navigates to the IdP. On `/oauth2-callback` the SPA posts `{code, state, codeVerifier, nonce, redirectUri}` to `POST /api/v1/auth/oidc/callback` (auth.controller.ts L169-L173), which does the token request.
- **The requests-based driver cannot complete this without an adapter** that performs the same three steps as `useOidc.ts` and the callback page. `start` is set to the state endpoint (POST), `cb` to the SPA route.
- `ready` = `/api/v1/health` (`server/src/modules/health/health.constants.ts`, global prefix `api/v1`, main.ts L74).
- `protected_page`: none for a plain requests driver; the session is a bearer `accessToken` returned in the JSON of the callback (refresh cookie only on `/api/v1/auth`, auth.service.ts L677-L683). With an adapter: `GET /api/v1/auth/me` with `Authorization: Bearer` (auth.controller.ts L106).

## Endpoint List (filled after the trial login)
