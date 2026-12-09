# Dashy 4.10.0 (selection 13) — set-up

Status: **proposed exclusion — EXCLUDE? E4 (inclusion criterion 3: confidential Client, Authorization Code Flow run by the Client's server)**.

## Images

| Role | Image | Tag | Digest |
|---|---|---|---|
| Client | `docker.io/lissy93/dashy` | `4.10.0` | `sha256:c181b9d1fdfce269546755c4456f63152d3690dac80fb32d159053089bcc8199` |

Source read: tag `4.10.0` (commit `ea81d6cbdcb56b81fc20e2b466f6af6a8ad42293`). Container port 8080 (`Dockerfile` L61).

## Why the exclusion is proposed

- Dashy's documentation: "Because Dashy is a SPA, a public client registration with PKCE is needed."
  (https://dashy.to/docs/authentication/oidc ; `docs/authentication/oidc.md` at the tag, https://github.com/lissy93/dashy/blob/4.10.0/docs/authentication/oidc.md).
- Configuration (`appConfig.auth.oidc` in `user-data/conf.yml`) has `clientId`, `endpoint`, `scope`, but no client secret.
- The OIDC flow runs in the browser with `oidc-client-ts` `UserManager` (`response_type: 'code'`, `redirect_uri: window.location.origin`):
  https://github.com/lissy93/dashy/blob/4.10.0/src/utils/auth/OidcAuth.js#L83-L99 ; login is `signinRedirect` (L250).
  So the authorization request, the `state` check and the token request are all browser JavaScript; the Dashy server
  only verifies the `id_token` the SPA sends as `Authorization: Bearer` (`services/utils/auth-oidc.js`; docs section
  "How server-side enforcement works").
- The Keycloak alternative (`auth.enableKeycloak`, `src/utils/auth/KeycloakAuth.js`) uses `keycloak-js`, also a public browser client, and is IdP-specific (E2).

There is no confidential server-side Client, so criterion 3 is not met. Nothing else was configured.

## Settings (only if the exclusion is rejected)

Would be `user-data/conf.yml` mounted at `/app/user-data/conf.yml` with
`appConfig.auth.enableOidc: true`, `auth.oidc.clientId: msc-m-dashy`, `auth.oidc.endpoint: http://localhost:8080/realms/msc-study`,
`auth.oidc.scope: openid email profile` (https://dashy.to/docs/authentication/oidc), and a public Keycloak registration
with redirect URI `http://localhost:4113` — which contradicts the confidential `msc-m-dashy` registration of SPEC.md.

## Start, callback, ready, protected page

Not determined (start/callback exist only in browser JavaScript). `ready` would be `/`.

## Endpoint List (filled after the trial login)

