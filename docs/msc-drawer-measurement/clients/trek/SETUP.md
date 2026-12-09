# TREK 5.2.2 (selection 17) — set-up

Status: **doubtful**: one setting beyond the IdP connection is needed for the plain-HTTP test IdP (`NODE_ENV`), and the
last step of the login (code → session) is done by the SPA in JavaScript.

## Images

| Role | Image | Tag | Digest |
|---|---|---|---|
| Client | `docker.io/mauriceboe/trek` | `5.2.2` | `sha256:593377c1aa873fca6d5b513b00abde369fbcfae22ec57754bf1a287e2682d1ee` |

No extra services (SQLite in `/app/data`). Source read: tag `v5.2.2` (commit `a4446f16bed419279182f02a2684d737cdb01b2e`).
Container port 3000 (`Dockerfile` L148 `ENV PORT=3000`, L168 `EXPOSE 3000`); entrypoint/cmd not overridden.

## Settings

| Setting | Value | Why | Documentation |
|---|---|---|---|
| `APP_URL` | `http://localhost:4117` | base URL; redirect URI is `<APP_URL>/api/auth/oidc/callback` | https://github.com/liketrek/TREK/wiki/OIDC-SSO (Prerequisites) ; https://github.com/liketrek/TREK/wiki/Environment-Variables |
| `OIDC_ISSUER` | `http://localhost:8080/realms/msc-study` | issuer; discovery at `<issuer>/.well-known/openid-configuration` (`OIDC_DISCOVERY_URL` not needed) | https://github.com/liketrek/TREK/wiki/OIDC-SSO |
| `OIDC_CLIENT_ID` | `msc-m-trek` | client id | same |
| `OIDC_CLIENT_SECRET` | `${SECRET}` | client secret | same |
| `NODE_ENV` | `development` (image default `production`) | **needed for the plain-HTTP IdP**: in production TREK refuses an issuer that is not `https://` ("OIDC issuer must use HTTPS in production", https://github.com/liketrek/TREK/blob/v5.2.2/server/src/nest/oidc/oidc.controller.ts#L55-L58 and L127-L129; wiki: "`OIDC_ISSUER` ... Must use HTTPS in production"). There is no other switch for it. Side effects (also make cookies non-`Secure`, which plain-HTTP localhost needs anyway): web UI not served, and the post-callback redirect goes to the Vite dev server `http://localhost:5173` (`oidc.service.ts` L482-L485). | https://github.com/liketrek/TREK/wiki/Environment-Variables (`NODE_ENV`, `COOKIE_SECURE`) |

Not set: `OIDC_SCOPE` (default `openid email profile`), `OIDC_DISPLAY_NAME`, `OIDC_ONLY`, admin-claim settings,
`ALLOW_INTERNAL_NETWORK` (OIDC uses the relaxed SSRF guard that allows loopback: wiki Internal-Network-Access,
`server/src/utils/ssrfGuard.ts` L241-L277), `ENCRYPTION_KEY` (auto-generated), `ADMIN_EMAIL`/`ADMIN_PASSWORD`
(an admin with a generated password is seeded on an empty database; OIDC registration is on by default,
`server/src/nest/auth/auth.service.ts` L229-L230).

## Start, callback, ready, protected page

- **Redirect URI to register**: `http://localhost:4117/api/auth/oidc/callback`.
- **start** `/api/auth/oidc/login`: server-side 302 to the authorization endpoint, sets cookie `trek_oidc_state`
  (https://github.com/liketrek/TREK/blob/v5.2.2/server/src/nest/oidc/oidc.controller.ts#L44-L95). The SPA's "Sign in with SSO" button links to it (wiki OIDC-SSO, "User flow").
- **cb** `/api/auth/oidc/callback` (controller L98 onwards): checks state, sends the token request, creates the user,
  then 302 to `<frontend>/login?oidc_code=<c>` and sets cookie `trek_oidc_exchange`. With `NODE_ENV=development` the
  frontend base is `http://localhost:5173` (not running). **Driver**: read `oidc_code` from that `Location`, do not
  follow it, and `GET /api/auth/oidc/exchange?code=<c>` on port 4117 with the cookies; it sets `trek_session` and answers
  `{"success":true,...}` (controller L241-L262). In a browser the SPA does this call in JavaScript.
- **ready** `/api/health` (the image's HEALTHCHECK, `Dockerfile` L171).
- **protected_page** `GET /api/auth/me` (`server/src/nest/auth/auth.controller.ts` L75, L109-L117): 200 `{"user":{...,"email":"tester@example.org",...}}` with `trek_session`, 401 without.

## Endpoint List (filled after the trial login)

