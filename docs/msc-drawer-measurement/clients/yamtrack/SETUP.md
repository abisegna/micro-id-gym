# FuzzyGrim/Yamtrack v0.26.3 (selection 57)

## Images

- Application: `ghcr.io/fuzzygrim/yamtrack@sha256:78497b454b2b52d3b1062f6fd238351d714cff0895db4369e49ace36f4622e75`
  (tag `0.26.3`). nginx on port 8000 (Host forwarded with port, `$http_host`) in front of gunicorn on
  localhost:8001, plus Celery worker and beat under supervisord
  (https://github.com/FuzzyGrim/Yamtrack/blob/v0.26.3/Dockerfile, nginx.conf#L30-L50, supervisord.conf,
  src/config/gunicorn.py#L1). The entrypoint runs migrations (entrypoint.sh). Database: SQLite in the container
  (default when `DB_HOST` is unset, docs/env-variables.md "PostgreSQL Environment Variables").
- Service: `redis:8-alpine` (tag of https://github.com/FuzzyGrim/Yamtrack/blob/v0.26.3/docker-compose.yml#L17-L19)
  pinned as `redis@sha256:2bde1a2433be5f310d1be735ac9024348caee9e03de84e20f17bc324d8c04177`
  (OCI index digest, Docker Hub, read 2026-12-09).
- Source read at the tag: https://github.com/FuzzyGrim/Yamtrack/tree/v0.26.3 (commit 76856f9e053e7f59469d1eac0238727263e2adfd).
  OIDC library: django-allauth 65.16.1 (pyproject.toml#L20, uv.lock#L619-L628), provider `openid_connect`.

## Settings

| Setting | Value | Doc |
|---|---|---|
| `SECRET` | `${HEX}${HEX}` | Django secret key, https://github.com/FuzzyGrim/Yamtrack/blob/v0.26.3/docs/env-variables.md#L32 (the code has a fixed fallback, settings.py#L76-L79; set anyway as the compose example does) |
| `REDIS_URL` | `redis://127.0.0.1:6379` | docs/env-variables.md#L29 (Redis in the shared namespace) |
| `SOCIAL_PROVIDERS` | `allauth.socialaccount.providers.openid_connect` | docs/social-auth.md "Enabling Social Providers"; docs/env-variables.md#L49 |
| `SOCIALACCOUNT_PROVIDERS` | `{"openid_connect":{"APPS":[{"provider_id":"msc-m-yamtrack","name":"Keycloak","client_id":"msc-m-yamtrack","secret":"${SECRET}","settings":{"server_url":"http://localhost:8080/realms/msc-study/.well-known/openid-configuration"}}]}}` | docs/social-auth.md "Example: OpenID Connect with Authelia" and "OpenID Connect (Authelia, Authentik, Keycloak, etc.)"; docs/env-variables.md#L50 |

Not set: `OAUTH_PKCE_ENABLED` (present in the docs' example, but it is a security option rather than a connection
setting; library default false); `URLS`/`CSRF`/`ALLOWED_HOSTS` (`ALLOWED_HOSTS` defaults to `*`, settings.py#L87;
with no `CSRF` value `ACCOUNT_DEFAULT_HTTP_PROTOCOL` is `http`, settings.py#L593-L613, so the redirect URI is built as
`http://localhost:4157/accounts/oidc/msc-m-yamtrack/login/callback/` from the forwarded Host). The docs ask to set
`token_endpoint_auth_method=client_secret_post` at the IdP; Keycloak's default confidential client accepts it.
Session cookies are not Secure (no `SESSION_COOKIE_SECURE` in settings.py). Users are created at first OIDC login
(`REGISTRATION` default True, docs/env-variables.md#L36).

## Paths and how they were found

- start: `/accounts/oidc/msc-m-yamtrack/login/` (allauth `build_provider_urlpatterns()` under `accounts/`,
  src/config/urls.py#L47-L91; allauth openid_connect urls `oidc/<provider_id>/login/`). The login page shows it as a
  POST form with CSRF token (src/templates/socialaccount/snippets/provider_list.html#L17-L23);
  `SOCIALACCOUNT_LOGIN_ON_GET = True` (src/config/settings.py#L632) makes a GET answer 302 to the IdP too.
- cb: `/accounts/oidc/msc-m-yamtrack/login/callback/` (docs/social-auth.md "Set the redirect URI to
  `https://yamtrack.yourdomain.com/accounts/oidc/[provider_id]/login/callback/`").
- ready: `/health/` (src/config/urls.py#L25-L41, `login_not_required`); it checks cache, database, Celery and Redis,
  so it answers 500 until all are up.
- protected_page: `/` (`home`, src/app/urls.py#L10) behind `django.contrib.auth.middleware.LoginRequiredMiddleware`
  (settings.py#L145): anonymous → 302 to `/accounts/login/?next=/`; logged in → 200 with the logout form
  `action="/accounts/logout/"` (src/templates/base.html#L217).

## Endpoint List (filled after the trial login)

Written before any MSC Checker run, from the frozen template `msc-drawer-conformance-keycloak/config/oidc-keycloak.json` with the Client endpoints of `client.json` (start `/accounts/oidc/msc-m-yamtrack/login/`, callback `/accounts/oidc/msc-m-yamtrack/login/callback/` on localhost:4157). Trial login: `trial/` (browser.log, events.jsonl, idp-events.json; MSC Checker not run).

| Actor | Host | Path | Method(s) |
|---|---|---|---|
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/auth` | GET |
| AS | localhost:8080 | `/realms/msc-study/login-actions/authenticate` | POST |
| AS | localhost:8080 | `/realms/msc-study/protocol/openid-connect/token` | POST |
| Client | localhost:4157 | `/accounts/oidc/msc-m-yamtrack/login/` | GET |
| Client | localhost:4157 | `/accounts/oidc/msc-m-yamtrack/login/callback/` | GET |

Labels of the Client endpoints:

- `Callback`:  `/accounts/oidc/msc-m-yamtrack/login/callback/`
- `LoginInit`:  `/accounts/oidc/msc-m-yamtrack/login/`
- `AuthRedirect`:  `/accounts/oidc/msc-m-yamtrack/login/` with response_type, client_id, redirect_uri
