# next-auth 4.24.15 (selection 4, library)

## Images and packages

- Runtime: `node:24.23.0-bookworm-slim`, index digest
  `sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f` (Docker Hub, anonymous HEAD on
  `/v2/library/node/manifests/24.23.0-bookworm-slim`, OCI image index; same digest as `24-bookworm-slim` on 2026-12-09).
- Library: `next-auth@4.24.15`, integrity
  `sha512-NnjYtjrSOAx/TIVFGTX4IfI/9yHnNpi4B7FuLUwuV20v2Zxgr2OGP/YN0ynJuI7y8QOnTBPitfOdEXZrVvhIuA==`
  (clients-index.csv). `cmd` runs `npm install` (npm checks each tarball against the registry integrity and records it
  in `package-lock.json`), then compares the recorded version and integrity of `node_modules/next-auth` with
  `LIB_VERSION`/`LIB_INTEGRITY` and stops on mismatch.
- Framework, exact versions in `app/package.json`: `next@16.5.1` (peer range of next-auth 4.24.15 includes `^16`),
  `react@19.3.1`, `react-dom@19.3.1`. Transitive: `openid-client` `^5.4.0` (5.7.1 is the last 5.x on 2026-12-09).
- `app/` is copied to `/work` inside the container before install/build, so the repository folder stays clean.

## Routing code (`app/`)

- `pages/api/auth/[...nextauth].js`: the API route of the README
  (https://github.com/nextauthjs/next-auth/blob/next-auth%404.24.15/packages/next-auth/README.md, L97-L121), with one
  provider written as the "custom provider" object of the v4 docs
  (https://next-auth.js.org/configuration/providers/oauth#using-a-custom-provider; source at the tag:
  https://github.com/nextauthjs/next-auth/blob/next-auth%404.24.15/docs/docs/configuration/providers/oauth.md#L292-L316):
  `type: "oauth"`, `wellKnown` = discovery URL of the realm, `authorization.params.scope = "openid email profile"`,
  `idToken: true`, `checks: ["pkce", "state"]` (as in that example), `profile()` from the id_token claims.
- `pages/api/me.js`: page after login, `getServerSession`
  (https://next-auth.js.org/configuration/nextjs#getserversession) → 200 `{"email": ...}` or 401.
- `pages/index.js`: server-rendered landing page (not used by the driver).

## Settings

| Setting | Value | Doc |
|---|---|---|
| `NEXTAUTH_URL` | `http://localhost:4104` | https://next-auth.js.org/configuration/options#nextauth_url |
| `NEXTAUTH_SECRET` | `${HEX}` (required in production) | https://next-auth.js.org/configuration/options#nextauth_secret |
| `OIDC_ISSUER` (read by the route) | `http://localhost:8080/realms/msc-study` | provider `wellKnown`, link above |
| `CLIENT_ID` / `CLIENT_SECRET` | `msc-m-next-auth` / `${SECRET}` | provider `clientId`/`clientSecret`, link above |
| `NEXT_TELEMETRY_DISABLED` | `1` (no outbound call) | https://nextjs.org/telemetry |
| `next start -H 0.0.0.0 -p 4104` | listen on the container port | https://nextjs.org/docs/app/api-reference/cli/next |

Cookies: next-auth uses `__Secure-`/secure cookies only when `NEXTAUTH_URL` is https
(https://next-auth.js.org/configuration/options#usesecurecookies), so nothing to disable on plain HTTP.

## Paths and how they were found

- Redirect URI to register: `http://localhost:4104/api/auth/callback/msc` (`[origin]/api/auth/callback/[provider]`,
  oauth.md L61 at the tag).
- `driver_start` `/api/auth/signin`: built-in sign-in page (`src/core/index.ts` L187-L197) with one form per provider
  that POSTs a hidden `csrfToken` (`src/core/pages/signin.tsx` L168) to `/api/auth/signin/msc`.
- `start` `/api/auth/signin/msc` (POST, CSRF token verified, `src/core/index.ts` L255-L266) → 302 to the IdP.
  A GET on it only renders the sign-in page. The driver must submit the form with the cookie `next-auth.csrf-token`.
- `ready`: `/api/auth/providers` (JSON, 200 once the app is up).
- `protected_page`: `/api/me`, 200 with `tester@example.org` only with a valid session cookie, 401 otherwise.
- First start: `npm install` + `next build` take several minutes; the harness should wait longer than usual.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/api/auth/signin/msc`, callback `/api/auth/callback/msc` on localhost:4104). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4104 | `/api/auth/signin/msc` | GET |
| Client | localhost:4104 | `/api/auth/callback/msc` | GET |

Labels of the Client endpoints:

- `Callback`:  `/api/auth/callback/msc`
- `LoginInit`:  `/api/auth/signin/msc`
- `AuthRedirect`:  `/api/auth/signin/msc` with response_type, client_id, redirect_uri
