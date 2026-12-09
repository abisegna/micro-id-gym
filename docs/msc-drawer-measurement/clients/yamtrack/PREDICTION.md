# Prediction — Yamtrack v0.26.3 (django-allauth 65.16.1, provider `openid_connect`)

Library source at the pinned version: https://github.com/pennersr/django-allauth/tree/65.16.1/allauth/socialaccount
(pinned in https://github.com/FuzzyGrim/Yamtrack/blob/v0.26.3/uv.lock#L619-L628).

- state: yes. `OAuth2Provider.redirect` stashes the flow state in the Django session and sends its id as `state`
  (providers/oauth2/provider.py#L104-L125; internal/statekit.py#L47-L57; providers/oauth2/client.py#L51-L52). At the
  callback `_get_state` looks the id up in the session and removes it (statekit.py#L59-L68); unknown or missing
  `state` → authentication error page, before the token request (providers/oauth2/views.py#L129-L133, L197-L219;
  token request at L154-L156).
- nonce: no. No `nonce` is added to the authorization request; the ID token is decoded and checked for issuer and
  audience only (providers/openid_connect/views.py#L54-L87).
- PKCE: no. `OAUTH_PKCE_ENABLED` defaults to False (providers/oauth2/provider.py#L19, L32-L39) and is not set here
  (the docs' example sets it to true; see SETUP.md).
- Client credentials: in the body (`client_id`, `client_secret`). Basic is used only when the discovery lists
  `client_secret_basic` and not `client_secret_post`; Keycloak lists both (providers/openid_connect/views.py#L33-L40;
  providers/oauth2/client.py#L56-L70).

Prediction: no token request after a forged or removed `state`.
