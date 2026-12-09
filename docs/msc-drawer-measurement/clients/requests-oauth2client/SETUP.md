# requests-oauth2client 1.8.0 (selection 30) — set-up

Library, Python. Client id `msc-m-requests-oauth2client`, host port 4130, container port 4130.

## Images and packages

- Language image: `python:3.12.12-slim-bookworm`, pinned as
  `python@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c` (OCI image index digest, read
  anonymously from registry-1.docker.io on 2026-12-09).
- Library: `requests-oauth2client==1.8.0`, wheel sha256
  `afff45c7dcabe3d7762bcc3e25c002b3645cee6f3ce99776dff54c1f6048b83d` (= `clients-index.csv`).
- `app/requirements.txt` locks every package with `--hash` (pip `--require-hashes --only-binary=:all:`): the library,
  its dependencies (attrs, binapy, furl, jwskate, requests and their own: orderedmultidict, six, typing-extensions,
  cryptography, cffi, pycparser, charset-normalizer, idna, urllib3, certifi) and Flask 3.1.3 with its dependencies
  (the library has no web layer; Flask is used as for the other Python Clients). Versions: newest release on PyPI on
  2026-12-09 satisfying the declared requirements; hashes of the CPython 3.12 manylinux x86_64/aarch64 or pure wheels
  from the PyPI JSON API. `requirements.txt` sits in `app/` only because `app/` is the only mounted folder.
- `cmd`: installs the locked packages, then `python app.py` (Flask development server on 0.0.0.0:4130).

## Routing code (`app/app.py`)

The README at the tag has no web-application example; the code chains the README snippets,
`R2` = <https://github.com/guillp/requests_oauth2client/blob/v1.8.0/README.md>:

- `OAuth2Client.from_discovery_endpoint(issuer=..., client_id=..., client_secret=..., redirect_uri=...)`
  (`R2#L795-L820`; `redirect_uri` as in the constructor example `R2#L285-L294`), at start-up;
- `/login`: `az_request = oauth2client.authorization_request(scope="openid email profile")` (`R2#L295`), the
  request is serialized with `AuthorizationRequestSerializer` into the Flask session (`R2#L1178-L1191`, which the README
  proposes for web applications: "serialize Authorization Requests to store them temporarily between multiple HTTP requests", `R2#L1154-L1155`),
  then 302 to `az_request.uri`;
- `/callback`: `az_request.validate_callback(request.url)` (`R2#L320-L335`), then
  `oauth2client.authorization_code(az_response)` (`R2#L340-L351`) and `oauth2client.userinfo(token)`
  (`R2#L774-L793`); the e-mail is kept in the session;
- `/profile`: 200 with the e-mail when the session has one, 401 otherwise; `/`: plain page with a link.

Note: the Flask session is a signed (not encrypted) cookie, so the serialized request (state, nonce, code_verifier) is
readable by the browser; the README warns the serialized form is "decodable clear-text" (`R2#L1169`). This is the
storage the README points to, not a change made here.

## Settings

| Setting | Value | Defined at |
|---|---|---|
| `issuer` | `http://localhost:8080/realms/msc-study` (discovery URL derived from it, issuer value checked) | `from_discovery_endpoint`, <https://github.com/guillp/requests_oauth2client/blob/v1.8.0/requests_oauth2client/client.py#L1851-L1945>; `R2#L810-L820` |
| `client_id` / `client_secret` | `msc-m-requests-oauth2client` / `${SECRET}` (env `CLIENT_SECRET`) | same, client.py#L1857-L1858 |
| `redirect_uri` | `http://localhost:4130/callback` | `OAuth2Client(redirect_uri=...)`, client.py#L321, docstring L195-L217 |
| `scope` | `openid email profile` | `authorization_request(scope=...)`, `R2#L295` |
| `testing` | `True` | client.py#L230, L256-L257, L1884-L1885: without it, plain-HTTP issuer and endpoint URLs raise `InvalidIssuer`/`InvalidEndpointUri` (client.py#L1908-L1920; utils.py `validate_endpoint_uri`). It disables only these URL checks; state, iss, nonce and ID Token checks are unaffected (authorization_request.py#L528-L541, tokens.py#L322-L450). Same role as `allowInsecureRequests` for openid-client. |
| Flask `secret_key` | `${HEX}` (env `SESSION_SECRET`) | needed for the Flask session |
| `PYTHONDONTWRITEBYTECODE=1` | env | keeps `__pycache__` out of the mounted folder |

Left at defaults: client authentication (`ClientSecretPost`), PKCE `S256`, generated state and nonce.

## Paths

- `start`: `/login` — 302 to the authorization endpoint.
- `cb`: `/callback` — register exactly `http://localhost:4130/callback`.
- `ready`: `/` — 200. Note: the app contacts the IdP at start-up (discovery document and JWKS), so the MSC Logger
  listener must be up before the Client starts (as for openid-client); these two requests appear in the trace.
- `protected_page`: `/profile` — 200 with `tester@example.org` only after a completed login; 401 otherwise.
- `nonce_expected`: true.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/login`, callback `/callback` on localhost:4130). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4130 | `/login` | GET |
| Client | localhost:4130 | `/callback` | GET |

Labels of the Client endpoints:

- `Callback`:  `/callback`
- `LoginInit`:  `/login`
- `AuthRedirect`:  `/login` with response_type, client_id, redirect_uri
