# grant 5.4.24 (selection 18, library)

## Images and packages

- Runtime: `node:24.23.0-bookworm-slim`, index digest
  `sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f` (Docker Hub, anonymous HEAD, OCI image
  index, 2026-12-09).
- Library: `grant@5.4.24`, integrity
  `sha512-PD5AvSI7wgCBDi2mEd6M/TIe+70c/fVc3Ik4B0s4mloWTy9J800eUEcxivOiyqSP9wvBy2QjWq1JR8gOfDMnEg==`
  (clients-index.csv). `cmd` runs `npm install`, then compares version and integrity recorded in `package-lock.json`
  for `node_modules/grant` with `LIB_VERSION`/`LIB_INTEGRITY` and stops on mismatch.
- HTTP framework, exact versions in `app/package.json`: `express@4.22.3` (grant's handler is `express-4.js`),
  `express-session@1.19.0` (the README requires a session middleware).

## Routing code (`app/server.js`)

Follows the README at the tag (https://github.com/simov/grant/blob/v5.4.24/README.md): "HTTP Frameworks > Express"
(L42-L54: `express-session` then `grant.express()`), "Configuration: Basics" (L190-L226: `defaults.origin`,
`transport: "session"`, `state: true`; provider `key`, `secret`, `scope`, `nonce: true`, `callback`), "Misc: Custom
Providers" (L849-L870: `authorize_url`, `access_url`, `oauth: 2`). grant has no discovery, so the two endpoints are
written from the issuer. `/hello` (the `callback` route) is the page after login: it reads
`req.session.grant.response` ("Callback: Transport > session", L535-L559) and answers 200 with the email of the
id_token (already checked by grant for `aud` and `nonce`) or 401 when there is no token response.

## Settings

| Setting | Value | Doc |
|---|---|---|
| `defaults.origin` (env `ORIGIN`) | `http://localhost:4118` | README "Configuration: Basics", "Connect: Origin" (L325) |
| `defaults.transport` | `session` | README "Callback: Transport" (L518) |
| `defaults.state` | `true` (as in the README basic configuration) | README L197, L218 |
| `msc.authorize_url` / `msc.access_url` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/{auth,token}` | README "Misc: Custom Providers" (L849) |
| `msc.oauth` | `2` | same |
| `msc.key` / `msc.secret` (env `CLIENT_ID`/`CLIENT_SECRET`) | `msc-m-grant` / `${SECRET}` | README "Configuration: Basics" |
| `msc.scope` | `openid email profile` | README "Configuration: Scopes" (L304), "Connect: OpenID Connect" (L394) |
| `msc.nonce` | `true` ("optional but recommended", L396) | README "Connect: OpenID Connect" |
| `msc.callback` | `/hello` | README "Configuration: Basics" |
| express-session `secret` (env `SESSION_SECRET`) | `${HEX}` | https://github.com/expressjs/session#secret |
| listen | `0.0.0.0:4118` (env `PORT`) | https://expressjs.com/en/4x/api.html#app.listen |

express-session cookies are not `Secure` by default (https://github.com/expressjs/session#cookiesecure): nothing to
disable on plain HTTP. PKCE is not enabled (README "Connect: PKCE", opt-in).

## Paths and how they were found

- Redirect URI to register: `http://localhost:4118/connect/msc/callback` (`${origin}${prefix}/${name}/callback`,
  `lib/config.js` L73-L80; README "Misc: Redirect URI", L819-L844).
- `start` `/connect/msc`: 302 to the IdP (README "Connect", prefix `/connect`).
- `ready` `/`: Express answers 404 (< 500) once listening.
- `protected_page` `/hello`: 200 with `tester@example.org` after a successful login in this session, 401 otherwise.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/connect/msc`, callback `/connect/msc/callback` on localhost:4118). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4118 | `/connect/msc` | GET |
| Client | localhost:4118 | `/connect/msc/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/connect/msc/callback`
- `LoginInit`:  `/connect/msc`
- `AuthRedirect`:  `/connect/msc` with response_type, client_id, redirect_uri
