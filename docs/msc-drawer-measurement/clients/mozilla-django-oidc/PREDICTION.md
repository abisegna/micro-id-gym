# mozilla-django-oidc 5.0.2 — prediction (Phase 1.3)

Base: `MD` = <https://github.com/mozilla/mozilla-django-oidc/blob/5.0.2/> (the sdist files read are identical to the
files at this tag).

- **state: yes**, always. `OIDCAuthenticationRequestView.get` draws `state = get_random_string(OIDC_STATE_SIZE)` and
  puts it in the request (`MD` mozilla_django_oidc/views.py#L179, L185-L191); it is stored in the session dictionary
  `oidc_states` (L226-L228; mozilla_django_oidc/utils.py#L107-L140).
- **nonce: yes** by default: `OIDC_USE_NONCE` defaults to True (views.py#L195-L197; docs/settings.rst#L58-L62); it is
  checked against the ID Token in `verify_token` (mozilla_django_oidc/auth.py#L209-L213).
- **PKCE: no** by default: `OIDC_USE_PKCE` defaults to False (views.py#L199, L223-L224; docs/settings.rst#L293-L301).
- **Credentials: body.** `client_id` and `client_secret` are in the token request payload (auth.py#L297-L303); the
  Basic header is used only if `OIDC_TOKEN_USE_BASIC_AUTH` is set, default False (auth.py#L216-L231;
  docs/settings.rst#L281-L285).
- **State check:** the callback view sends a token request only when both `code` and `state` are present
  (views.py#L90), the session has `oidc_states` (L92-L93) and the received `state` is one of its keys; otherwise
  `SuspiciousOperation` (HTTP 400) for an unknown state (L99-L102) or `login_failure()` (redirect) when `state` is
  missing (L129). The token request is in `auth.authenticate()` (L124, auth.py#L289-L310), reached only after these
  checks.

Prediction: no token request after a forged or removed `state`.
