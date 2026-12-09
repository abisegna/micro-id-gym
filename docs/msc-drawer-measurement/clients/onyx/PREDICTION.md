# Prediction — Onyx v5.2.0 (fastapi-users + httpx-oauth 0.15.1)

Code at https://github.com/onyx-dot-app/onyx/blob/v5.2.0/backend/. (Proposed exclusion: see SETUP.md.)

- state: yes. A signed JWT (`generate_state_token`, `USER_AUTH_SECRET`) that contains a CSRF token also set as an
  httponly cookie (onyx/server/oidc_multi.py#L320-L370). At the callback a missing state → error (oidc_multi.py#L395-L399,
  #L443-L447); `decode_and_validate_oauth_state` rejects a bad signature/expiry and a state whose CSRF token does not
  match the cookie (onyx/auth/users.py#L2892-L2935), before `get_access_token` (oidc_multi.py#L490).
- nonce: no. httpx-oauth's authorization URL has no nonce and Onyx adds none (onyx/auth/oidc_client.py#L138-L160).
- PKCE: no by default (`OIDC_PKCE_ENABLED`, onyx/configs/app_configs.py#L277; per-row `pkce_enabled`,
  oidc_multi.py#L187-L190).
- Client credentials: httpx-oauth OpenID takes the first of `client_secret_basic`/`client_secret_post` listed in the
  discovery `token_endpoint_auth_methods_supported` (httpx-oauth v0.15.1 httpx_oauth/clients/openid.py#L65-L95);
  Keycloak lists `client_secret_basic` first, so the `Authorization` header.

Prediction: no token request after a forged or removed `state`.
