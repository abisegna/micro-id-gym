# Homepage v2.9.1 (selection 5)

## Image

- `ghcr.io/gethomepage/homepage@sha256:62d91aa40aaa6ce04facb0d378d683f0b1e1b55c5d529153ecf589d87e5fd35e` (tag `v2.9.1`).
  Dockerfile: `NODE_ENV=production`, `HOSTNAME=::`, `PORT=3000`, `CMD ["node","server.js"]`
  (https://github.com/gethomepage/homepage/blob/v2.9.1/Dockerfile#L56-L65). No extra service.
- Source read at the tag: https://github.com/gethomepage/homepage/tree/v2.9.1 (commit ba7db55cb5ce0d5999d1a0d85b8b153dfd927d54).
  OIDC library: next-auth 4.24.15 with openid-client 5.7.1 (pnpm-lock.yaml#L2794, #L6454-L6462).

## Settings

Documented in https://gethomepage.dev/installation/ ("Security & Authentication";
source https://github.com/gethomepage/homepage/blob/v2.9.1/docs/installation/index.md#L30-L84), read in
src/pages/api/auth/[...nextauth].js#L12-L66 and src/utils/env.js#L1-L13.

| Setting | Value | Why |
|---|---|---|
| `HOMEPAGE_ALLOWED_HOSTS` | `localhost:4105` | only `localhost:<container port>` is allowed by default; the browser's Host is `localhost:4105` (docs#L30-L40; src/utils/auth.js `isAllowedHost`) |
| `HOMEPAGE_AUTH_ENABLED` | `true` | docs#L52 |
| `HOMEPAGE_AUTH_SECRET` | 64 hex | cookie signing/encryption, at least 32 characters (docs#L53) |
| `HOMEPAGE_EXTERNAL_URL` | `http://localhost:4105` | base URL, becomes `NEXTAUTH_URL`; http allowed for trusted LAN, then cookies are not `Secure` (docs#L54-L56; `useSecureCookies` in [...nextauth].js) |
| `HOMEPAGE_OIDC_ISSUER` | `http://localhost:8080/realms/msc-study` | docs#L68; discovery at `<issuer>/.well-known/openid-configuration` ([...nextauth].js#L96) |
| `HOMEPAGE_OIDC_CLIENT_ID` / `_CLIENT_SECRET` | `msc-m-homepage` / `${SECRET}` | docs#L69-L70 |
| `HOMEPAGE_OIDC_SCOPE` | `openid email profile` | docs#L71 (the default) |

Not set: `HOMEPAGE_OIDC_AUTO_LOGIN` (optional; it only makes the JavaScript sign-in page call `signIn()` on load).

## Paths and how they were found

- start: the sign-in page `/auth/signin` renders a button that calls next-auth's `signIn("homepage-oidc")` in JavaScript
  (src/pages/auth/signin.jsx). The server endpoints it uses: `GET /api/auth/csrf` → JSON `{"csrfToken": …}` and a
  `next-auth.csrf-token` cookie; then `POST /api/auth/signin/homepage-oidc` (form: `csrfToken`, `callbackUrl=http://localhost:4105/`)
  → 302 to the IdP. Without a verified CSRF token next-auth redirects to `/api/auth/signin?csrf=true`
  (next-auth 4.24.15 packages/next-auth/src/core/index.ts#L255-L267). So `driver_start` = `/api/auth/csrf`, `start` =
  the POST endpoint.
- cb: `/api/auth/callback/homepage-oidc` (docs#L84; provider id `homepage-oidc`, [...nextauth].js#L89).
- ready: `/api/healthcheck` (public, src/proxy.js).
- protected_page: `/api/auth/session` returns 200 `{}` without a session and the user object with `email` after login,
  so the marker `tester@example.org` decides. (All app pages also redirect to `/auth/signin` without a session,
  src/proxy.js.)

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/api/auth/signin/homepage-oidc`, callback `/api/auth/callback/homepage-oidc` on localhost:4105). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4105 | `/api/auth/signin/homepage-oidc` | GET |
| Client | localhost:4105 | `/api/auth/callback/homepage-oidc` | GET |

Labels of the Client endpoints:

- `Callback`:  `/api/auth/callback/homepage-oidc`
- `LoginInit`:  `/api/auth/signin/homepage-oidc`
- `AuthRedirect`:  `/api/auth/signin/homepage-oidc` with response_type, client_id, redirect_uri
