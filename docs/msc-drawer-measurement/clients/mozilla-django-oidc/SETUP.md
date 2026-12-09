# mozilla-django-oidc 5.0.2 (selection 16) — set-up

Library, Python (Django). Client id `msc-m-mozilla-django-oidc`, host port 4116, container port 4116.

## Images and packages

- Language image: `python:3.12.12-slim-bookworm`, pinned as
  `python@sha256:593bd06efe90efa80dc4eee3948be7c0fde4134606dd40d8dd8dbcade98e669c` (OCI image index digest, read
  anonymously from registry-1.docker.io on 2026-12-09).
- Library: `mozilla-django-oidc==5.0.2`, wheel sha256
  `965a3533b0e299288cdf38ec2f8b550217c302ffe78ce5bd0b2d2f4bc436878b` (= `clients-index.csv`).
- `app/requirements.txt` locks every package with `--hash` (pip `--require-hashes --only-binary=:all:`): the library
  and its dependencies Django, pyjwt, requests, cryptography (+ asgiref, sqlparse, cffi, pycparser, charset-normalizer,
  idna, urllib3, certifi). Django is 5.2.20, the newest release of 5.2, the newest Django series listed in the
  library's classifiers (PKG-INFO: Django 4.2–5.2; Django 6.x exists but is not declared). Other dependencies: newest
  release on PyPI on 2026-12-09 satisfying the declared requirements; hashes of the CPython 3.12 manylinux
  x86_64/aarch64 or pure wheels from the PyPI JSON API. `requirements.txt` sits in `app/` only because `app/` is the
  only mounted folder.
- `cmd`: installs the locked packages, `python manage.py migrate` (creates the SQLite tables for users and sessions in
  `/tmp/db.sqlite3`, outside the mounted folder), then the Django development server on 0.0.0.0:4116.

## Routing code (`app/`)

A minimal Django project written from the library's "Quick start",
<https://github.com/mozilla/mozilla-django-oidc/blob/5.0.2/docs/installation.rst#L11-L187>: `mozilla_django_oidc` in
`INSTALLED_APPS` after `django.contrib.auth`, `OIDCAuthenticationBackend` in `AUTHENTICATION_BACKENDS`,
`path('oidc/', include('mozilla_django_oidc.urls'))`. The library provides the login (`/oidc/authenticate/`) and the
callback (`/oidc/callback/`) views; `mscsite/urls.py` adds `/` (link to the login) and `/profile/`
(`@login_required`, shows `request.user.email`). Sessions use Django's default database backend (the docs warn
against cookie-based sessions, installation.rst L121-L127).

## Settings (`app/mscsite/settings.py`)

`DOC` = <https://github.com/mozilla/mozilla-django-oidc/blob/5.0.2/docs/settings.rst>

| Setting | Value | Defined at |
|---|---|---|
| `OIDC_RP_CLIENT_ID` | `msc-m-mozilla-django-oidc` | `DOC#L34-L38` |
| `OIDC_RP_CLIENT_SECRET` | `${SECRET}` (env `CLIENT_SECRET`) | `DOC#L40-L44` |
| `OIDC_OP_AUTHORIZATION_ENDPOINT` | `http://localhost:8080/realms/msc-study/protocol/openid-connect/auth` | `DOC#L8-L12` |
| `OIDC_OP_TOKEN_ENDPOINT` | `.../protocol/openid-connect/token` | `DOC#L14-L18` |
| `OIDC_OP_USER_ENDPOINT` | `.../protocol/openid-connect/userinfo` | `DOC#L20-L24` |
| `OIDC_OP_JWKS_ENDPOINT` | `.../protocol/openid-connect/certs` | `DOC#L26-L32`; needed for RS256 (installation.rst L50-L67) |
| `OIDC_RP_SIGN_ALGO` | `RS256` (Keycloak's ID Token algorithm; default `HS256`) | `DOC#L209-L213`, installation.rst L50-L56 |
| `OIDC_RP_SCOPES` | `openid email profile` (default `openid email`) | `DOC#L171-L180` |
| `LOGIN_REDIRECT_URL` | `/profile/` | `DOC#L222-L231`, installation.rst L131-L135 |
| `INSTALLED_APPS`, `AUTHENTICATION_BACKENDS`, URL include | as in the Quick start | installation.rst L68-L90, L138-L152 |
| `SECRET_KEY` | `${HEX}` (env `SESSION_SECRET`) | Django needs it to start, <https://docs.djangoproject.com/en/5.2/ref/settings/#secret-key> |
| `ALLOWED_HOSTS` | `["localhost"]` | needed with `DEBUG=False`, <https://docs.djangoproject.com/en/5.2/ref/settings/#allowed-hosts> |
| `DATABASES` | SQLite `/tmp/db.sqlite3` | <https://docs.djangoproject.com/en/5.2/ref/settings/#databases> |
| `MIDDLEWARE` | sessions, common, CSRF, authentication | <https://docs.djangoproject.com/en/5.2/ref/settings/#middleware> |
| `PYTHONDONTWRITEBYTECODE=1` | env | keeps `__pycache__` out of the mounted folder |

Left at their defaults: `OIDC_USE_NONCE` (True), `OIDC_USE_PKCE` (False), `OIDC_TOKEN_USE_BASIC_AUTH` (False),
`OIDC_CREATE_USER` (True), `OIDC_VERIFY_SSL` (True, unused over plain HTTP). Django's session cookie is not
HTTPS-only by default (`SESSION_COOKIE_SECURE=False`), so nothing is needed for plain-HTTP localhost.

## Paths

- `start`: `/oidc/authenticate/` — the library's `oidc_authentication_init` view; returns 302 to the authorization
  endpoint (mozilla_django_oidc/urls.py L24-L32; views.py L177-L236).
- `cb`: `/oidc/callback/` — register exactly `http://localhost:4116/oidc/callback/` (installation.rst L34-L39).
- `ready`: `/` — 200 without contacting the IdP.
- `protected_page`: `/profile/` — `@login_required`; 200 with `tester@example.org` only when logged in, otherwise 302
  to `/accounts/login/`.
- `nonce_expected`: true.

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/oidc/authenticate/`, callback `/oidc/callback/` on localhost:4116). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4116 | `/oidc/authenticate/` | GET |
| Client | localhost:4116 | `/oidc/callback/` | GET |

Labels of the Client endpoints:

- `Callback`:  `/oidc/callback/`
- `LoginInit`:  `/oidc/authenticate/`
- `AuthRedirect`:  `/oidc/authenticate/` with response_type, client_id, redirect_uri
