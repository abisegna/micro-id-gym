# grimmory-tools/grimmory v3.5.1 (selection 47)

## Images

- `ghcr.io/grimmory-tools/grimmory:v3.5.1`, pinned as
  `ghcr.io/grimmory-tools/grimmory@sha256:678d8e8af92f3587d4cfae28ffbe44854105ea56fed6b9590fc56b454f512585`
  (OCI index digest re-read anonymously from ghcr.io on 2026-12-09; equal to clients-index.csv). Source at the tag:
  commit `dfbf7566a6b76243b12ea05ee05bd1db75e1da2a`.
- Database service (the README's compose uses MariaDB, README L107-L146): `lscr.io/linuxserver/mariadb:11.4.5`
  (lscr.io serves ghcr.io/linuxserver), pinned as
  `ghcr.io/linuxserver/mariadb@sha256:eef506eab5c5e5aaa3ce6d1237dcfa5742a8dafd9054e668c838fad71b0d1547`
  (OCI index digest from ghcr.io, 2026-12-09).
- Container port 6060 (`server.port: ${SERVER_PORT:${BOOKLORE_PORT:6060}}`, backend/src/main/resources/application.yaml).

## Settings

Environment (https://github.com/grimmory-tools/grimmory/blob/v3.5.1/README.md L64-L146; application.yaml at the tag):

| Variable | Value | Why / doc |
|---|---|---|
| `DATABASE_URL` | `jdbc:mariadb://127.0.0.1:3306/grimmory` | README L74-L75 (database in the same network namespace) |
| `DATABASE_USERNAME` / `DATABASE_PASSWORD` | `grimmory` / `${HEX}` | README L112-L114 |
| `OIDC_ALLOW_UNSAFE_HOSTS` | `true` | the OIDC HTTP client refuses loopback and private addresses unless this is set (application.yaml `app.oidc.allow-unsafe-hosts`, comment "turn off outbound SSRF filtering", and the restricted ranges listing `127.0.0.0/8`); the IdP is at `localhost:8080` |
| MariaDB service: `MYSQL_ROOT_PASSWORD`, `MYSQL_DATABASE`, `MYSQL_USER`, `MYSQL_PASSWORD`, `PUID`, `PGID`, `TZ` | `${HEX}`, `grimmory`, `grimmory`, `${HEX}`, 1000, 1000, Etc/UTC | README L84-L90, L131-L145 (assumes `${HEX}` has the same value in both containers of one start) |

OIDC is not configurable by environment; it is stored as application settings edited by an admin in the UI
(docs/OIDC-Setup-With-PocketID.md, "Step 3: Configure Grimmory OIDC Settings"; https://grimmory.org/docs/getting-started).
`after.py` (untested) does the same through the API the UI uses:

| Setting (AppSettingKey) | Value | Code |
|---|---|---|
| first admin (`POST /api/v1/setup`) | `admin` / `${HEX}` | required before any use: README L155 "create your admin account"; SetupController L35-L46 |
| `OIDC_PROVIDER_DETAILS` | providerName `Keycloak`, clientId `msc-m-grimmory`, issuerUri `http://localhost:8080/realms/msc-study`, scopes `openid email profile`, claim mapping preferred_username / name / email / groups | model/dto/settings/OidcProviderDetails.java; AppSettingKey L12 |
| `OIDC_PROVIDER_CLIENT_SECRET` | `${SECRET}` (sent in the token request only if set, OidcTokenClient L54-L56) | AppSettingKey L13 |
| `OIDC_AUTO_PROVISION_DETAILS` | `enableAutoProvisioning: true` (otherwise `tester` has no account) | AppSettingKey L16; OidcAutoProvisionDetails.java |
| `OIDC_ENABLED` | `true` | AppSettingKey L15 |

Redirect URI is built by the SPA as `window.location.origin + "/oauth2-callback"` (frontend
src/app/core/security/oidc.service.ts L53): register `http://localhost:4147/oauth2-callback`.

## Routes and how they were found

- `start`: **none on the server**. The login button (frontend src/app/shared/components/login/login.component.ts
  L165) calls `GET /api/v1/auth/oidc/state` (JSON `{"state": ...}`, OidcAuthController L45-L48), then builds the
  authorization URL in JavaScript with `code_challenge` (S256), `state`, `nonce`, and stores verifier and nonce in
  `sessionStorage` under `oidc_pkce_<state>` (oidc.service.ts L44-L69, L90-L98, L106-L126).
- `cb` = `/oauth2-callback`: an Angular route (src/app/app.routes.ts L33) whose component reads `code` and `state`,
  looks up `oidc_pkce_<state>` in sessionStorage, compares the states, and POSTs
  `{code, codeVerifier, redirectUri, nonce, state}` to `/api/v1/auth/oidc/callback`
  (oidc-callback.component.ts L30-L51; OidcAuthController L55-L72). The backend checks the state is one it issued
  and not yet used, then sends the token request (OidcAuthController L60; OidcStateService L29-L39).
- `driver_start` = `/login` (Angular page; no server-rendered link).
- `ready` = `/api/v1/healthcheck` (README compose healthcheck).
- `protected_page`: the session is a bearer token (`accessToken` in the JSON answer of `/api/v1/auth/oidc/callback`)
  held by the SPA, not a cookie. A check needs that token, e.g. `GET /api/v1/users/me` with
  `Authorization: Bearer` (controller/UserController.java L25, L33; marker field name to be confirmed at the trial login).

All backend references: https://github.com/grimmory-tools/grimmory/blob/v3.5.1/backend/src/main/java/org/booklore/<file>#L<n>;
frontend: https://github.com/grimmory-tools/grimmory/blob/v3.5.1/frontend/<file>#L<n>.

## Doubts / proposed exclusion

- A requests-based driver cannot run this login: the authorization request and the callback handling are JavaScript
  in the SPA. Emulating them would mean writing the state/PKCE/nonce handling in the driver, so the measurement would
  test that code for the front-channel part. The backend half alone (state issued by the server, checked as
  one-time, not bound to the browser) can be measured only by a driver that plays the SPA.
- Possible **EXCLUDE? E4**: the Pocket ID guide in the repo configures the IdP client as "Public & PKCE"
  (docs/OIDC-Setup-With-PocketID.md, Step 2); the client secret is optional. With a secret set, the token request is
  confidential, so criterion 3 is met by the backend; the decision is left to the coordinator.

## Endpoint List (filled after the trial login)
