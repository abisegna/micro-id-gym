# mayswind/ezbookkeeping 2.2.0 (selection 43)

## Image

- `docker.io/mayswind/ezbookkeeping:2.2.0`, pinned as
  `docker.io/mayswind/ezbookkeeping@sha256:3ffc7b62ac20ccafa6c09c4cd69ba197e257c0dc0adaa0655a0532264c41f982`
  (manifest-list digest re-read anonymously from registry-1.docker.io on 2026-12-09; equal to clients-index.csv).
  Source at the tag v2.2.0: commit `056a1ea2e72a1586bfa11b4cb0e196c7296587de`.
- No extra service: default database is SQLite (`[database] type = sqlite3`, conf/ezbookkeeping.ini L49), file under
  `/ezbookkeeping/data`.

## Settings

Every ini key can be set by environment variable `EBK_<SECTION>_<KEY>` (upper case)
(https://github.com/mayswind/ezbookkeeping/blob/v2.2.0/pkg/settings/setting.go#L1637-L1660; documented at
https://ezbookkeeping.mayswind.net/configuration). Keys and defaults: https://github.com/mayswind/ezbookkeeping/blob/v2.2.0/conf/ezbookkeeping.ini

| Env variable (ini key) | Value | Why / ini line |
|---|---|---|
| `EBK_SERVER_HTTP_PORT` (`[server] http_port`) | `8081` | default 8080 is already bound to 127.0.0.1:8080 by the `msc-net` forwarder in the same network namespace (L13); `cport` = 8081 |
| `EBK_SERVER_ROOT_URL` (`[server] root_url`) | `http://localhost:4143/` | base of the redirect URI `root_url + "oauth2/callback"` (pkg/auth/oauth2/oauth2_authentication.go L46) and of the post-login redirects (L19) |
| `EBK_SECURITY_SECRET_KEY` (`[security] secret_key`) | `${HEX}` | token signing secret; the ini says it must be changed before first run (L503-L505) |
| `EBK_AUTH_ENABLE_OAUTH2_AUTH` (`[auth] enable_oauth2_auth`) | `true` | L553 |
| `EBK_AUTH_OAUTH2_PROVIDER` (`[auth] oauth2_provider`) | `oidc` | L564-L565 |
| `EBK_AUTH_OAUTH2_CLIENT_ID` | `msc-m-ezbookkeeping` | L567-L568 |
| `EBK_AUTH_OAUTH2_CLIENT_SECRET` | `${SECRET}` | L570-L571 |
| `EBK_AUTH_OIDC_PROVIDER_BASE_URL` (`[auth] oidc_provider_base_url`) | `http://localhost:8080/realms/msc-study` | issuer; discovery at `<value>/.well-known/openid-configuration` (L595-L596) |

Defaults kept: `oauth2_user_identifier = email` (L574), `oauth2_use_pkce = false` (L577), `oauth2_auto_register = true`
(L580), `oidc_provider_check_issuer_url = true` (L599), `[user] enable_register = true` (L617), internal auth enabled.
Scopes are fixed by the app to `openid profile email` (pkg/auth/oauth2/provider/oidc/oidc_provider.go L165).
The first OIDC login creates user `tester` with email `tester@example.org`
(pkg/api/oauth2_authentications.go L267-L329).

## Routes and how they were found

- `start` = `/oauth2/login?platform=desktop&client_session_id=<random>` (cmd/webserver.go L269): answers a redirect to
  the IdP built by `generateExternalAuthUrl` (pkg/api/oauth2_authentications.go L56-L72, L396-L428). The login page
  button is JavaScript; it navigates to exactly this URL with a client-generated session id
  (src/lib/services.ts L1007-L1008, src/views/desktop/LoginPage.vue L239). The value of `client_session_id` must not
  be reused while a previous login with it is pending (300 s, `oauth2_state_expired_time`, ini L583):
  otherwise `ErrRepeatedRequest` (pkg/api/oauth2_authentications.go L401-L406). A forged-state run leaves it pending
  (the remark is removed only on success, L177). **The harness must use a new value per login** (or restart the
  container per run); `${HEX}` in `start` is only a placeholder for that.
- `cb` = `/oauth2/callback` (cmd/webserver.go L270). Register `http://localhost:4143/oauth2/callback`.
- `ready` = `/healthz.json` (cmd/webserver.go L213).
- `protected_page`: **none server-rendered**. All API routes take the token from the `Authorization` header
  (pkg/middlewares/authorization.go L17-L34, L126-L145). On success the callback answers
  302 to `http://localhost:4143/desktop#/oauth2_callback?platform=desktop&provider=oidc&token=<callback token>`
  (pkg/api/oauth2_authentications.go L23, L429-L432); on failure to `...#/oauth2_callback?errorCode=...`
  (L25). The SPA then sends `POST /api/oauth2/authorize.json` with `Authorization: Bearer <callback token>` to get the
  session token (cmd/webserver.go L293-L296; pkg/api/authorizations.go L397). Proposed success check for the
  driver: the `Location` of the callback response contains `token=` and not `errorCode=`.

All source references: https://github.com/mayswind/ezbookkeeping/blob/v2.2.0/<file>#L<n>.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/oauth2/login`, callback `/oauth2/callback` on localhost:4143). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4143 | `/oauth2/login` | GET |
| Client | localhost:4143 | `/oauth2/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/oauth2/callback`
- `LoginInit`:  `/oauth2/login`
- `AuthRedirect`:  `/oauth2/login` with response_type, client_id, redirect_uri
