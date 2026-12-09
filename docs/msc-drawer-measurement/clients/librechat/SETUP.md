# LibreChat v0.8.9 (selection 1)

## Images

- App: `registry.librechat.ai/librechat-ai/librechat@sha256:4a3967a47031c1fdba8302a6a341be7671101e40b617f7934ba25aac69fcea2b`
  (tag `v0.8.9`). Dockerfile: `EXPOSE 3080`, `ENV HOST=0.0.0.0`, `CMD ["npm","run","backend"]`
  (https://github.com/danny-avila/LibreChat/blob/v0.8.9/Dockerfile#L81-L83).
- Service `msc-svc-mongo`: `docker.io/library/mongo@sha256:098862b1339f031900ca66cf8fef799e616d6324fa41b9a263f2ec899552c1ef`
  (tag `8.0.20`, the version in the project's compose file,
  https://github.com/danny-avila/LibreChat/blob/v0.8.9/docker-compose.yml#L58; index digest read anonymously from Docker Hub).
  MongoDB is required: the server throws without `MONGO_URI` (api/db/connect.js#L6-L11).
- Source read at the tag: https://github.com/danny-avila/LibreChat/tree/v0.8.9 (commit d4e85d2205c78413ee27d631d7e3b7313556f21d;
  the index lists the repository as LibreChat-AI/LibreChat). OIDC library: openid-client 6.5.0 (package-lock.json#L788-L791),
  its `openid-client/passport` Strategy.

## Settings

Defined in the env reference https://www.librechat.ai/docs/configuration/dotenv and in `.env.example` at the tag
(https://github.com/danny-avila/LibreChat/blob/v0.8.9/.env.example); OIDC also in
https://www.librechat.ai/docs/configuration/authentication/OAuth2-OIDC.

| Setting | Value | Why / where defined |
|---|---|---|
| `HOST`, `PORT` | `0.0.0.0`, `3080` | listen address (.env.example#L14-L15) |
| `MONGO_URI` | `mongodb://127.0.0.1:27017/LibreChat` | database (.env.example#L30) |
| `DOMAIN_CLIENT`, `DOMAIN_SERVER` | `http://localhost:4101` | base URL; the OIDC `redirect_uri` is `DOMAIN_SERVER + OPENID_CALLBACK_URL` (.env.example#L66-L67; api/strategies/openidStrategy.js#L998) |
| `CREDS_KEY`, `CREDS_IV` | 64 hex, 32 hex | encryption keys (.env.example#L733-L734); otherwise temporary ones are generated |
| `JWT_SECRET`, `JWT_REFRESH_SECRET` | random | session tokens (.env.example#L1016-L1017) |
| `ALLOW_SOCIAL_LOGIN` | `true` | the OIDC strategy is configured only when true (api/server/index.js#L443-L445; .env.example#L983) |
| `ALLOW_SOCIAL_REGISTRATION` | `true` | lets the first OIDC login create the user (.env.example#L984) |
| `OPENID_CLIENT_ID` / `OPENID_CLIENT_SECRET` | `msc-m-librechat` / `${SECRET}` | .env.example#L1067-L1068 |
| `OPENID_ISSUER` | `http://localhost:8080/realms/msc-study` | discovery is done from the issuer (openidStrategy.js#L978) |
| `OPENID_SESSION_SECRET` | random | express-session for the OIDC state (api/server/socialLogins.js#L51-L63) |
| `OPENID_SCOPE` | `openid profile email` | .env.example#L1071 |
| `OPENID_CALLBACK_URL` | `/oauth/openid/callback` | .env.example#L1072 (default value) |
| `SEARCH` | `false` | no Meilisearch (.env.example#L796, the default) |

Left at defaults: `OPENID_USE_PKCE=false`, `OPENID_GENERATE_NONCE` unset, `OPENID_REUSE_TOKENS` unset. Cookies:
`shouldUseSecureCookie()` returns false for a localhost `DOMAIN_SERVER` (packages/api/src/oauth/csrf.ts#L22-L50), so no
HTTPS-cookie change is needed. No `librechat.yaml` (optional; defaults are used).

## Paths and how they were found

- start: `/oauth/openid` — `router.get('/openid', …passport.authenticate('openid', {state: randomState()}))`
  (api/server/routes/oauth.js#L114-L119), mounted at `/oauth` (api/server/index.js#L452). The passport Strategy answers
  302 to the IdP. The login button in the SPA is a link to this path.
- cb: `/oauth/openid/callback` (oauth.js#L121-L128).
- ready: `/health` (api/server/index.js#L376).
- protected_page: `POST /api/auth/refresh` (api/server/routes/auth.js#L85). After the callback the server sets the
  `refreshToken` cookie and redirects to `DOMAIN_CLIENT` (api/server/controllers/auth/oauth.js#L90-L99); the refresh
  endpoint then returns 200 `{token, user}` with the user's email. Without the cookie it returns 200
  `Refresh token not provided` (local refresh handler, packages/api/src/auth/localRefresh.ts#L87-L202, called from api/server/controllers/AuthController.js#L210 and the end of `refreshController`), so the
  marker `tester@example.org` decides. All GET APIs need a Bearer JWT (api/strategies/jwtStrategy.js#L34), not a cookie,
  so no GET page qualifies. Note: method POST (field `method` added in client.json).

## Endpoint List (filled after the trial login)
