# requests-oauthlib 2.0.0 (selection 2) — set-up

Library, Python. Client id `msc-m-requests-oauthlib`, host port 4102, container port 4102.

## Images and packages

- Language image: `python:3.12.12-slim-bookworm`, pinned as
  `python@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c` (OCI image index digest, read
  anonymously from registry-1.docker.io on 2026-12-09; platforms include linux/amd64 and linux/arm64/v8).
- Library: `requests-oauthlib==2.0.0`, wheel sha256 `7dd8a5c40426b779b0868c404bdef9768deccf22749cde15852df527e6269b36`
  (= `clients-index.csv`).
- `app/requirements.txt` locks every package with `--hash` (pip `--require-hashes --only-binary=:all:`): the library,
  its dependencies (oauthlib 4.0.1, requests 2.34.2, charset-normalizer, idna, urllib3, certifi) and Flask 3.1.3 with
  its dependencies (the web framework of the README example). Dependency versions: newest release on PyPI on
  2026-12-09 that satisfies the declared requirements; hashes of the CPython 3.12 manylinux x86_64/aarch64 or pure
  wheels, from the PyPI JSON API. `requirements.txt` sits in `app/` only because `app/` is the only mounted folder.
- `cmd`: installs the locked packages, then `python app.py` (Flask development server on 0.0.0.0:4102).

## Routing code (`app/app.py`)

Follows the Flask example of the documentation at the tag,
<https://github.com/requests/requests-oauthlib/blob/v2.0.0/docs/examples/real_world_example.rst#L19-L86>:
`OAuth2Session(client_id).authorization_url(...)`, state kept in `session['oauth_state']`,
`OAuth2Session(client_id, state=session['oauth_state']).fetch_token(token_url, client_secret=...,
authorization_response=request.url)`, then a page that uses the token. Differences from the example, all needed to
reach Keycloak:

- endpoints are Keycloak's (`.../protocol/openid-connect/auth`, `/token`, `/userinfo`) instead of GitHub's; the library
  has no discovery;
- `redirect_uri=http://localhost:4102/callback` is passed to `OAuth2Session` (the example notes that some providers
  need it explicitly, same file L11-L16; Keycloak requires it);
- `scope=["openid", "email", "profile"]` (GitHub needs none);
- the login is on `/login` instead of `/`; `/` is a plain page with a link, used as `ready`;
- `/profile` calls the Keycloak userinfo endpoint instead of the GitHub API and answers 401 when no token is in the
  session (the example would raise `KeyError`).

## Settings

| Setting | Value | Defined at |
|---|---|---|
| `client_id` | `msc-m-requests-oauthlib` | `OAuth2Session(client_id, ...)`, <https://github.com/requests/requests-oauthlib/blob/v2.0.0/requests_oauthlib/oauth2_session.py#L36-L49> |
| `client_secret` | `${SECRET}` (env `CLIENT_SECRET`) | `fetch_token(..., client_secret=...)`, same file L218, L255-L260 |
| authorization / token URL | `http://localhost:8080/realms/msc-study/protocol/openid-connect/auth`, `/token` | `authorization_url(url)` L174, `fetch_token(token_url)` L202 |
| `redirect_uri` | `http://localhost:4102/callback` | `OAuth2Session(redirect_uri=...)` L43, L57 |
| `scope` | `openid email profile` | `OAuth2Session(scope=...)` L42, L56 |
| `OAUTHLIB_INSECURE_TRANSPORT=1` | env | required for plain-HTTP token/userinfo URLs: oauth2_session.py L267-L268, L515-L516; <https://github.com/oauthlib/oauthlib/blob/v4.0.1/oauthlib/oauth2/rfc6749/utils.py#L79-L83>; documented in real_world_example.rst L89-L112 |
| Flask `secret_key` | `${HEX}` (env `SESSION_SECRET`) | needed for the Flask session, as in the example (L85) |
| `PYTHONDONTWRITEBYTECODE=1` | env | keeps `__pycache__` out of the mounted folder |

Nothing else is changed (PKCE stays off, credentials are sent as the library chooses).

## Paths

- `start`: `/login` — returns 302 to the Keycloak authorization endpoint (route written here, as in the example's `/`).
- `cb`: `/callback` — register exactly `http://localhost:4102/callback`.
- `ready`: `/` — 200 without contacting the IdP.
- `protected_page`: `/profile` — 200 with `tester@example.org` (from userinfo) only when the session holds a token;
  401 otherwise.
- `nonce_expected`: false — OAuth 2.0 library, no nonce, no ID Token processing; the OAuth reference model applies
  (as for passport-oauth2 in the conformance study). Keycloak still returns an ID Token because of `openid`.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/callback` on localhost:4102). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4102 | `/login` | GET |
| Client | localhost:4102 | `/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/callback`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
