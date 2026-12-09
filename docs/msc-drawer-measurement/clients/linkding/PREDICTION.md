# Prediction — linkding v1.47.0 (mozilla-django-oidc 5.0.2)

Library source: https://github.com/mozilla/mozilla-django-oidc/blob/5.0.2/mozilla_django_oidc/views.py and
https://github.com/mozilla/mozilla-django-oidc/blob/5.0.2/mozilla_django_oidc/auth.py

- state: yes. Random 32-character string, stored in the Django session under `oidc_states`
  (views.py#L179, L190, L226-L227). At the callback: without `state` (or `code`) in the query, no token request,
  `login_failure()` (views.py#L90, L126); without `oidc_states` in the session → `login_failure()` (L92-L93); unknown
  `state` → `SuspiciousOperation` (L99-L102). The token request happens only inside `auth.authenticate` (L123),
  which also returns `None` when `code` or `state` is missing (auth.py#L290).
- nonce: yes (`OIDC_USE_NONCE` default True, views.py#L195-L197), checked against the ID token.
- PKCE: yes, S256. linkding sets `OIDC_USE_PKCE` default True
  (https://github.com/sissbruecker/linkding/blob/v1.47.0/bookmarks/settings/base.py#L226; views.py#L199-L219;
  verifier sent in the token request, auth.py#L305-L307).
- Client credentials: in the body. `client_id` and `client_secret` are in the token payload (auth.py#L297-L304);
  Basic auth only if `OIDC_TOKEN_USE_BASIC_AUTH` (default False, auth.py#L220-L226), which linkding does not set.

Prediction: no token request after a forged or removed `state`.
