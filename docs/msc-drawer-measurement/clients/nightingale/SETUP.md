# Nightingale v9.4.0 (selection 21)

## Image

- `docker.io/flashcatcloud/nightingale@sha256:0c93515bb7d1a1c4e7fa56f5613bda36d543f8823771fdf2bf006945f6d1097a` (tag `9.4.0`).
  Image config: `python:3-slim` base, workdir `/app`, `CMD ["/app/n9e", "-h"]`, port 17000. The baked-in
  `etc/config.toml` uses SQLite (`DBType = "sqlite"`, `DSN = "n9e.db"`) and the in-process `miniredis`
  (https://github.com/ccfos/nightingale/blob/v9.4.0/etc/config.toml#L94-L119), so no extra service is needed.
- `cmd: ["/app/n9e"]`: the image's `-h` is not a flag defined by n9e (https://github.com/ccfos/nightingale/blob/v9.4.0/cmd/center/main.go#L19-L26);
  Go's `flag` package prints the usage and exits on an undefined `-h`. Dropping it starts the server with the default
  `etc` directory. To check in the trial: if the image's own CMD does start the server, remove `cmd`.
- Source read at the tag: https://github.com/ccfos/nightingale/tree/v9.4.0 (commit 1b35922a4c304f631c9d8cc5149a289ab26c2f61).

## Settings

OIDC is not configured by file or environment: it is the `OIDC` row of the `sso_config` table, created at first start
with `Enable = false` (https://github.com/ccfos/nightingale/blob/v9.4.0/center/sso/init.go#L123-L170) and edited in
the admin UI (System settings → SSO), i.e. `PUT /api/n9e/sso-config` (admin only,
https://github.com/ccfos/nightingale/blob/v9.4.0/center/router/router.go#L660-L661, handler
router_login.go#L816-L875, which reloads the OIDC client at once). The `after` step does this through the API, logging
in as the seeded default admin `root` / `root.2020` (seed: https://github.com/ccfos/nightingale/blob/v9.4.0/pkg/ormx/database_init.go#L1581;
printed at start-up, center/center.go#L224). The OIDC content written (same keys as the default template, init.go#L123-L140):

| Key | Value |
|---|---|
| `Enable` | `true` |
| `SsoAddr` | `http://localhost:8080/realms/msc-study` (issuer; discovery by go-oidc) |
| `ClientId` / `ClientSecret` | `msc-m-nightingale` / `${SECRET}` (passed as env `MSC_OIDC_CLIENT_SECRET`, read by the `after` script only) |
| `RedirectURL` | `http://localhost:4121/api/n9e/auth/callback` (see below) |
| `Scopes` | `['openid', 'email', 'profile']` (default template also asks `phone`) |
| `SsoLogoutAddr` | Keycloak end-session endpoint |
| others | as in the default template (`Attributes.Username = 'sub'`, `DefaultRoles = ['Standard']`, `CoverAttributes = true`) |

The repository has no versioned documentation of these keys; the default template in init.go (with its comments) is
the reference used here.

## Paths and how they were found

- The web UI is a single-page app (bundled front-end, separate repository). The login button calls
  `GET /api/n9e/auth/redirect?redirect=/` (router.go#L397; handler router_login.go#L257-L284), which answers **HTTP 200
  JSON** `{"dat": "<authorization URL>", "err": ""}`, not a 302. start is set to this endpoint; the driver must read
  `dat` and follow it.
- The documented RedirectURL is the SPA route `/callback` (template `RedirectURL = 'http://n9e.com/callback'`,
  init.go#L125), whose JavaScript sends `code` and `state` to `GET /api/n9e/auth/callback` (router.go#L402; handler
  router_login.go#L293-L357). Since the driver runs no JavaScript, the API path itself is registered and configured as
  redirect URI (the same handler, the same parameters; the `redirect_uri` in the token request is the configured value).
  It answers JSON with `dat.access_token` / `dat.refresh_token`.
- ready: `/api/n9e/auth/sso-config` (anonymous, router.go#L395).
- protected_page: `GET /api/n9e/self/profile` (router.go#L424, `rt.auth()`) returns 200 with the user JSON
  (`"username"`) only with `Authorization: Bearer <access_token>` (the SPA keeps the token in local storage, not a
  cookie). The extra `"auth"` key in `client.json` says this; the driver needs to support it.

## Doubts

- Requests-based driver: needs (1) JSON-returned authorization URL at start, (2) bearer token from the callback JSON for
  the protected page. Without driver support: E3 risk.
- The redirect URI differs from the documented SPA route (`/callback`), for the reason above.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/api/n9e/auth/redirect?redirect=/`, callback `/api/n9e/auth/callback` on localhost:4121). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4121 | `/api/n9e/auth/redirect?redirect=/` | GET |
| Client | localhost:4121 | `/api/n9e/auth/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/api/n9e/auth/callback`
- `LoginInit`:  `/api/n9e/auth/redirect?redirect=/`
- `AuthRedirect`:  `/api/n9e/auth/redirect?redirect=/` with response_type, client_id, redirect_uri
