# crocodilestick/Calibre-Web-Automated v4.0.8 (selection 41)

## Image

- `docker.io/crocodilestick/calibre-web-automated:v4.0.8`, pinned as
  `docker.io/crocodilestick/calibre-web-automated@sha256:5e00373854247750cc3e4479b492ae09293ff5e06ed10177f226634d97888679`
  (manifest-list digest re-read anonymously from registry-1.docker.io on 2026-12-09; equal to clients-index.csv).
  Source at the tag: commit `3ce7bf80c8c66485eec7218c6b6c3fef8e6e6ba5`.
- No extra service (SQLite `app.db` in `/config`; the library is created by CWA at first start, README L340-L370).
  Container port 8083 (Dockerfile `EXPOSE 8083`, `CWA_PORT_OVERRIDE` default 8083).
- The OIDC Client code is cps/oauth_bb.py, a Flask-Dance `OAuth2ConsumerBlueprint` named `generic`
  (cps/oauth_bb.py L759-L790). Flask-Dance is pinned only as a range in requirements.txt L63 (`>=2.0.0,<7.2.0`); the
  version installed in the image must be read at the trial login (`pip show flask-dance requests-oauthlib oauthlib`
  inside the container) and recorded here. The references in PREDICTION.md are to Flask-Dance v7.1.0 and
  requests-oauthlib v2.0.0.

## Settings

OIDC is not configurable by environment: CWA reads the generic provider from the `OAuthProvider` table and the login
type from the settings table, both edited in Admin > Basic Configuration > Feature Configuration
(https://github.com/crocodilestick/Calibre-Web-Automated/wiki/OAuth-Configuration; README L247-L254; form fields in
cps/templates/config_edit.html L271-L282, L399-L482; saved by `_configuration_oauth_helper`, cps/admin.py L1457-L1570).
`after.py` does exactly what a person does in that page (see its header), with these values:

| Field (form name) | Value | Doc / code |
|---|---|---|
| Login type (`config_login_type`) | `2` = "Use OAuth" | config_edit.html L272-L279; cps/admin.py L2335 |
| OAuth Metadata URL (`config_generic_oauth_metadata_url`) | `http://localhost:8080/realms/msc-study/.well-known/openid-configuration` (fills issuer, authorization, token and userinfo endpoints) | wiki OAuth-Configuration; config_edit.html L399-L401; cps/admin.py L1470-L1492 |
| OAuth Client Id (`config_generic_oauth_client_id`) | `msc-m-calibre-web-automated` | config_edit.html L470-L471 |
| OAuth Client Secret (`config_generic_oauth_client_secret`) | `${SECRET}` | config_edit.html L474-L475 |
| OAuth Scopes (`config_generic_oauth_scope`) | `openid profile email` (also the app default, cps/oauth_bb.py L683) | config_edit.html L453-L454 |

All other fields of the page are submitted unchanged. "OAuth Redirect Host" stays empty: Flask-Dance then builds the
redirect URI from the request, `http://localhost:4141/login/generic/authorized` (cps/oauth_bb.py L715-L723, L772-L774).
The provider becomes active when client id and secret are set (cps/admin.py L1564-L1566). Saving restarts the server
(cps/admin.py L2451-L2452). Admin credentials used by after.py: the image defaults `admin` / `admin123` (README L434);
they are not changed.

Environment:

| Variable | Value | Doc |
|---|---|---|
| `OAUTHLIB_INSECURE_TRANSPORT` | `1` | oauthlib refuses non-HTTPS authorization/token URLs and callback URLs unless it is set (requests-oauthlib v2.0.0 oauth2_session.py L266-L268; https://requests-oauthlib.readthedocs.io/en/latest/examples/real_world_example.html; https://flask-dance.readthedocs.io/en/latest/quickstarts/ (local HTTP testing note)). Needed only because the IdP and the Client are on plain-HTTP localhost; the app does not set it (it sets only `OAUTHLIB_RELAX_TOKEN_SCOPE`, cps/oauth_bb.py L41). |

`OAUTH_SSL_STRICT` (cps/constants.py L35) concerns TLS verification and is left at its default.

## Routes and how they were found

- `driver_start` = `/login`: server-rendered login page with a plain link to `url_for('oauth.generic_login')`
  (cps/templates/login.html L61-L63). That endpoint name resolves to Flask-Dance's own `generic.login` view when the
  blueprint is registered at `/login` (cps/oauth_bb.py L791-L795); the fallback `/link/generic` (L1060-L1070) also
  redirects to it. To be confirmed at the trial login which href the page shows.
- `start` = `/login/generic`: Flask-Dance `login()` view of blueprint `generic` with `url_prefix="/login"`
  (cps/oauth_bb.py L794; flask_dance/consumer/oauth2.py v7.1.0 L213-L240): 302 to the IdP.
- `cb` = `/login/generic/authorized` (Flask-Dance `authorized()` view, oauth2.py L242). Register
  `http://localhost:4141/login/generic/authorized`.
- `ready` = `/login` (200 when up).
- `protected_page` = `/me` (`@user_login_required`, cps/web.py L2681-L2683): logged in, the layout has the Logout link
  `<a id="logout" ...>` (cps/templates/layout.html L140); not logged in, a redirect to `/login`, which has no such link.

All CWA references: https://github.com/crocodilestick/Calibre-Web-Automated/blob/v4.0.8/<file>#L<n>.

## Doubts

- after.py is not tested. If `/admin/config` redirects to the database configuration page on a fresh container, the
  library path must be set first (Admin > Database configuration), which is not an OIDC setting.
- The CWA wiki labels OAuth "requires HTTPS" (config_edit.html L278); with `OAUTHLIB_INSECURE_TRANSPORT=1` the code has
  no other HTTPS check.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login/generic`, callback `/login/generic/authorized` on localhost:4141). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4141 | `/login/generic` | GET |
| Client | localhost:4141 | `/login/generic/authorized` | GET |

Labels of the Client endpoints:

- `Callback`:  `/login/generic/authorized`
- `LoginInit`:  `/login/generic`
- `AuthRedirect`:  `/login/generic` with response_type, client_id, redirect_uri
