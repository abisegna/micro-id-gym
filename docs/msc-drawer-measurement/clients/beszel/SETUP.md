# Beszel 0.21.2 (selection 11) — set-up

Status: **doubtful** (login is JavaScript only, see "Start" below).

## Images

| Role | Image | Tag | Digest |
|---|---|---|---|
| Client (hub) | `docker.io/henrygd/beszel` | `0.21.2` | `sha256:b0be90bd4aee2993fde763032a5098ce4386fba43cfe5031ec017b8d9e8c97a2` (index digest re-checked on Docker Hub, 2026-12-09) |
| One-shot set-up (`after`) | `curlimages/curl` | `8.23.0` | `sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93` (index digest, Docker Hub, 2026-12-09) |

Source read: tag `v0.21.2` (commit `c97759f0ca4badc824ab0ff43f1571cc3c8f3a72`); PocketBase `ganigeorgiev.com/pocketbase/pocketbase v0.42.2`
(module zip from proxy.golang.org, origin commit `9873ed8ffdf2e7a99bd57e269a33f7cea51620d9`); PocketBase JS SDK `pocketbase@0.26.2` (npm, as locked in `internal/site/package-lock.json`).

Container port 8090 (image default `CMD ["serve", "--http=0.0.0.0:8090"]`, `internal/dockerfile_hub`). Command not overridden.

## Settings

| Setting | Value | Why | Documentation |
|---|---|---|---|
| `APP_URL` | `http://localhost:4111` | public base URL | https://beszel.dev/guide/environment-variables |
| `USER_EMAIL`, `USER_PASSWORD` | `admin@example.org`, `${HEX}` | creates the first superuser (and an admin user) at first start; needed to configure OAuth2 through the API, since no environment variable configures a provider | https://beszel.dev/guide/environment-variables ; code: https://github.com/henrygd/beszel/blob/v0.21.2/internal/migrations/initial-settings.go#L25-L58 |
| `USER_CREATION` | `true` | lets OAuth2 create the account of a new user (otherwise the first login of `tester` is refused) | https://beszel.dev/guide/environment-variables ; https://beszel.dev/guide/oauth ; code: https://github.com/henrygd/beszel/blob/v0.21.2/internal/hub/collections.go#L31-L37 |
| users collection → OAuth2 → provider `oidc` (clientId `msc-m-beszel`, clientSecret `${SECRET}`, authURL/tokenURL/userInfoURL of the realm, display name Keycloak) | set in `after` with `PATCH /api/collections/users` as superuser | Beszel documents this only in the PocketBase admin UI (`/_/`, users collection, Options, OAuth2); the API call sets the same fields. PocketBase's OIDC provider takes the three endpoint URLs, not a discovery URL | https://beszel.dev/guide/oauth ; https://pocketbase.io/docs/api-collections/ ; https://pocketbase.io/docs/authentication/ ; fields: `core/collection_model_auth_options.go` L533-L542 (PocketBase v0.42.2) |

Not set: `OAUTH_DISABLE_POPUP` (default popup flow kept), `DISABLE_PASSWORD_AUTH`, `OAUTH_DEFAULT_USER_ROLE`.

`after` runs `curl` in the network namespace of `msc-net`: it signs in as superuser
(`POST /api/collections/_superusers/auth-with-password`) and patches the users collection. The harness must substitute
`${SECRET}` and `${HEX}` in `after` too, with the same `${HEX}` as `USER_PASSWORD`.

Scopes: PocketBase's OIDC provider sends `openid email profile` by default (`tools/auth/oidc.go` L62-L67).

## Start, callback, ready, protected page

- **Redirect URI to register**: `http://localhost:4111/api/oauth2-redirect` (Beszel docs: "use `<your-beszel-url>/api/oauth2-redirect`", https://beszel.dev/guide/oauth). Route: PocketBase `apis/record_auth.go` L12-L16.
- **Start**: no server URL redirects to the IdP. The login button (`internal/site/src/components/login/auth-form.tsx` L147-L178,
  https://github.com/henrygd/beszel/blob/v0.21.2/internal/site/src/components/login/auth-form.tsx#L147-L178) calls the
  SDK `authWithOAuth2`, which:
  1. `GET /api/collections/users/auth-methods` → JSON with `authURL` (already carrying `state`, `code_challenge`), `state`, `codeVerifier` (PocketBase `apis/record_auth_methods.go` L136-L169);
  2. opens the realtime SSE connection `GET /api/realtime` (clientId in the `PB_CONNECT` event) and subscribes to `@oauth2` (`POST /api/realtime`);
  3. replaces `state` with the realtime clientId and appends `redirect_uri=.../api/oauth2-redirect` (SDK `src/services/RecordService.ts` L602, L661-L667);
  4. after the IdP, `GET /api/oauth2-redirect?code&state` looks up the realtime client whose id equals `state` and forwards `code`/`state` on SSE (PocketBase `apis/record_auth_with_oauth2_redirect.go` L46-L90);
  5. the SDK checks `state == clientId` (RecordService.ts L620-L621) and calls `POST /api/collections/users/auth-with-oauth2` {provider, code, codeVerifier, redirectURL}; the server then sends the token request (`apis/record_auth_with_oauth2.go` L60-L91).
  `start` in client.json is the JSON endpoint of step 1; the requests-based driver has to emulate steps 2-5 (SSE kept open in parallel). This is the reason for "doubtful".
- **ready**: `/api/health` (PocketBase built-in health route).
- **protected_page**: `GET /api/beszel/info` is in the `RequireAuth` group (`internal/hub/api.go` L173-L174, L187,
  https://github.com/henrygd/beszel/blob/v0.21.2/internal/hub/api.go#L170-L190) and answers 200 with `{"key":...,"v":...}` (L232-L246);
  401 without auth. The session is the token returned in the JSON of `auth-with-oauth2`, sent as header `Authorization: <token>` (no cookie).

Rate limits: Beszel enables PocketBase request limits on sign-in routes (`internal/migrations/1792483200_enable_request_limits.go`); many runs in a short time may hit them.

## Endpoint List (filled after the trial login)

