# zerobyte v0.46.0 (selection 35)

## Image

- `ghcr.io/nicotsx/zerobyte:v0.46.0` pinned as `ghcr.io/nicotsx/zerobyte@sha256:6716f979d7bdc5116943304171a86cc2b6292d667ea7c4cdda31953fa5c3f96d`. Source tag `v0.46.0`, commit `4836b8bfd816f5f78761e1a671a200b658be7eb2`.
- Container port 4096 (`Dockerfile`: `ENV PORT=4096`, `EXPOSE 4096`). SQLite in `/var/lib/zerobyte` (no extra service).
- OIDC is implemented by `@better-auth/sso` 1.7.28 / `better-auth` 1.7.28 (`bun.lock` L313, L1391); better-auth sources read at tag `v1.7.28` (commit c70565a).
- Not set: `cap_add: SYS_ADMIN` and `/dev/fuse`, which the docs ask for only for remote (rclone/SMB/NFS) volumes (https://github.com/nicotsx/zerobyte/blob/v0.46.0/apps/docs/content/docs/configuration.mdx#L139-L150). If the container does not start without them, add them and record it here.

## Settings

| Setting | Value | Why / doc |
|---|---|---|
| `BASE_URL` | `http://localhost:4135` | required; public URL, also decides the Secure flag of cookies (http → not Secure) — https://github.com/nicotsx/zerobyte/blob/v0.46.0/apps/docs/content/docs/configuration.mdx#L14 and L173-L187 |
| `APP_SECRET` | `${HEX}${HEX}` (64 chars) | required, 32-256 chars — configuration.mdx#L15 |
| `TRUSTED_ORIGINS` | `http://localhost:8080` | strictly needed: better-auth 1.7 fetches the discovery document only from a trusted origin (https://github.com/better-auth/better-auth/blob/v1.7.28/packages/sso/src/oidc/discovery.ts#L133-L145, used at sign-in https://github.com/better-auth/better-auth/blob/v1.7.28/packages/sso/src/routes/sso.ts#L1120-L1124); configuration.mdx#L42 |

OIDC provider (no environment variables exist for it: `app/server/core/config.ts` L10-L40). The docs say providers are registered under Settings > Organization > Single sign-on (https://github.com/nicotsx/zerobyte/blob/v0.46.0/apps/docs/content/docs/guides/oidc-sso.mdx#L6), and that new users need an invitation (oidc-sso.mdx#L8-L10, L59-L62). `after.sh` does the same three steps through the API the UI calls:

1. `POST /api/auth/sign-up/email` — first local account `admin@example.org` (first user becomes admin, `app/server/lib/auth.ts` L84-L92; a default organization is created at session creation, L106-L113).
2. `POST /api/auth/sso/register` with `providerId=msc`, `issuer=http://localhost:8080/realms/msc-study`, `domain=example.org`, `organizationId`, `oidcConfig={clientId: msc-m-zerobyte, clientSecret: ${SECRET}, discoveryEndpoint: .../.well-known/openid-configuration, scopes: [openid, email, profile]}` — the exact body of the UI (`app/client/modules/sso/routes/create-sso-provider.tsx` L61-L73). `pkce` and `tokenEndpointAuthentication` are left to their defaults, as the UI does.
3. `POST /api/auth/organization/invite-member` for `tester@example.org`, role member (as `org-invitations-section.tsx` L43-L47).

Callback registered at the IdP: `http://localhost:4135/api/auth/sso/callback/msc` (oidc-sso.mdx#L31-L37).

## Paths and how they were found

- `start`: the login page `/login` shows "Log in with msc" (oidc-sso.mdx#L15) but the button is JavaScript: `authClient.signIn.sso({providerId, callbackURL: "/login"})` (`app/client/modules/sso/components/sso-login-buttons.tsx` L16, `start-sso-sign-in.ts` L25-L32), i.e. `POST /api/auth/sign-in/sso` with JSON `{"providerId":"msc","callbackURL":"/login"}`, answered 200 with JSON `{url, redirect: true}` (https://github.com/better-auth/better-auth/blob/v1.7.28/packages/sso/src/routes/sso.ts#L850-L853, L1139-L1162). There is no GET endpoint that starts the login. **The requests-based driver needs a POST-JSON start** (proposed fields `start_method`, `start_body_json`, not in SPEC.md), then a GET of the returned `url`.
- `cb` = `/api/auth/sso/callback/msc` (better-auth `/sso/callback/:providerId`, sso.ts#L1959-L1968, mounted under `/api/auth`).
- `ready` = `/api/v1/auth/status` (public, `app/server/modules/auth/auth.controller.ts` L22, mounted at `/api/v1/auth` in `app/server/app.ts` L76).
- `protected_page` = `/api/auth/get-session` (better-auth): 200 with the user object (email `tester@example.org`) when logged in, 200 `null` otherwise; marker `tester@example.org`.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/api/auth/sign-in/sso`, callback `/api/auth/sso/callback/msc` on localhost:4135). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4135 | `/api/auth/sign-in/sso` | GET |
| Client | localhost:4135 | `/api/auth/sso/callback/msc` | GET |

Labels of the Client endpoints:

- `Callback`:  `/api/auth/sso/callback/msc`
- `LoginInit`:  `/api/auth/sign-in/sso`
- `AuthRedirect`:  `/api/auth/sign-in/sso` with response_type, client_id, redirect_uri
