# flask-oidc 2.4.0 (selection 44) — set-up

Library, Python (Flask extension on top of Authlib). Client id `msc-m-flask-oidc`, host port 4144, container port 4144.

## Images and packages

- Language image: `python:3.12.12-slim-bookworm`, pinned as
  `python@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c` (OCI image index digest, read
  anonymously from registry-1.docker.io on 2026-12-09).
- Library: `flask-oidc==2.4.0`, wheel sha256 `5aa398dd3e593c5ed9d94f23a948c635606d619b974b5df25de8aeb725b6ea8d`
  (= `clients-index.csv`).
- `app/requirements.txt` locks every package with `--hash` (pip `--require-hashes --only-binary=:all:`): the library and
  its dependencies (Authlib 1.9.11 — inside the declared `<2.0.0,>=1.2.0` — with joserfc and cryptography/cffi/pycparser;
  Flask 3.1.3 and its dependencies; blinker; requests and its dependencies). Versions: newest release on PyPI on
  2026-12-09 satisfying the declared requirements; hashes of the CPython 3.12 manylinux x86_64/aarch64 or pure wheels
  from the PyPI JSON API. `requirements.txt` sits in `app/` only because `app/` is the only mounted folder.
- `cmd`: installs the locked packages, then `python app.py` (Flask development server on 0.0.0.0:4144).

## Routing code (`app/app.py`)

`FO` = <https://github.com/fedora-infra/flask-oidc/blob/2.4.0/>. Written from the documentation at the tag
(`FO` docs/index.rst#L34-L95): `oidc = OpenIDConnect(app)`; the extension registers its own `/login`, `/authorize`
and `/logout` routes (`FO` flask_oidc/views.py#L62-L101, flask_oidc/__init__.py#L168-L169). The file adds the
documented example's `/` (`oidc.user_loggedin`, `session["oidc_auth_profile"]`) and `/profile` decorated with
`@oidc.require_login` (the example puts it on `/login`, which would collide with the extension's own `/login`).

## Settings

`DOC` = `FO` docs/index.rst

| Setting | Value | Defined at |
|---|---|---|
| `OIDC_CLIENT_SECRETS` | dict `{"web": {"client_id": "msc-m-flask-oidc", "client_secret": ${SECRET} (env `CLIENT_SECRET`), "issuer": "http://localhost:8080/realms/msc-study", "redirect_uris": ["http://localhost:4144/authorize"]}}` | `DOC#L223-L229` (may be a dict with the top-level `web` key), keys `DOC#L171-L195`; read at flask_oidc/__init__.py#L113-L119, L184-L200 |
| discovery | derived from `issuer`: `http://localhost:8080/realms/msc-study/.well-known/openid-configuration` | flask_oidc/__init__.py#L149-L153 (`OIDC_SERVER_METADATA_URL` default) |
| `OIDC_SCOPES` | `openid email profile` (default `openid email`) | `DOC#L231-L236`; __init__.py#L138 |
| `SECRET_KEY` | `${HEX}` (env `SESSION_SECRET`) | Flask needs it for the session cookie, <https://flask.palletsprojects.com/en/stable/config/#SECRET_KEY> |
| `PYTHONDONTWRITEBYTECODE=1` | env | keeps `__pycache__` out of the mounted folder |

Left at defaults: `OIDC_INTROSPECTION_AUTH_METHOD` = `client_secret_post` (also used as the token endpoint
authentication method, __init__.py#L121, L156-L166; listed as "Token endpoint auth metod" at `DOC#L150-L167`),
`OIDC_USER_INFO_ENABLED` = True, no PKCE. Flask's session cookie is not HTTPS-only by default
(`SESSION_COOKIE_SECURE=False`). Authlib accepts `http://localhost` URLs without any setting
(<https://github.com/authlib/authlib/blob/v1.9.11/authlib/common/security.py#L15-L35>).

## Paths

- `start`: `/login` — the extension's login view; 302 to the authorization endpoint (views.py#L62-L79). The redirect
  URI is `url_for("oidc_auth.authorize", _external=True)` (views.py#L64-L71) = `http://localhost:4144/authorize`.
- `cb`: `/authorize` — register exactly `http://localhost:4144/authorize` (`DOC#L166-L167`: "Redirect URI
  <APPLICATION_URL>/authorize").
- `ready`: `/` — 200 ("Not logged in") without contacting the IdP (discovery is fetched lazily at the first login).
- `protected_page`: `/profile` — 200 with `Welcome tester@example.org` only when logged in; otherwise 302 to
  `/login?next=...` (`require_login`, __init__.py#L325-L341).
- `nonce_expected`: true.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/authorize` on localhost:4144). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4144 | `/login` | GET |
| Client | localhost:4144 | `/authorize` | GET |

Labels of the Client endpoints:

- `Callback`:  `/authorize`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
