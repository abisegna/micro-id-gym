# Prediction — AdventureLog v0.14.0 (django-allauth 0.63.6, provider `openid_connect`)

Library source at the pinned version: https://github.com/pennersr/django-allauth/tree/0.63.6/allauth/socialaccount
(AdventureLog pins it in https://github.com/seanmorley15/AdventureLog/blob/v0.14.0/backend/server/requirements.txt#L3).

- state: yes. `OAuth2Provider.redirect` stashes the flow state in the Django session and sends its id as `state`
  (providers/oauth2/provider.py#L98-L117; internal/statekit.py#L40-L47; client.py#L47-L48). At the callback,
  `_get_state` looks the id up in the session (statekit.py#L50-L58); unknown or missing `state` → authentication
  error page, returned before the token request (providers/oauth2/views.py#L116-L120, L181-L205; token request at
  L140-L143).
- nonce: no. The OIDC provider adds no `nonce` to the authorization request and does not read the ID token; the
  identity comes from the userinfo endpoint (providers/openid_connect/views.py#L48-L56).
- PKCE: no. `OAUTH_PKCE_ENABLED` defaults to False for OAuth2 providers (providers/oauth2/provider.py#L20, L33-L38)
  and AdventureLog sets no `SOCIALACCOUNT_PROVIDERS`.
- Client credentials: `Authorization: Basic` header, because the Keycloak discovery lists `client_secret_basic` in
  `token_endpoint_auth_methods_supported` and no `token_auth_method` is set (providers/openid_connect/views.py#L27-L34;
  providers/oauth2/client.py#L52-L66).

Prediction: no token request after a forged or removed `state`.
