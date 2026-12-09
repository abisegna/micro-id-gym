# Prediction — Wealthfolio v3.13.1

Source: https://github.com/wealthfolio/wealthfolio/blob/v3.13.1/apps/server/src/oidc.rs (crate `openidconnect` 4.1.0 /
`oauth2` 5.0.0, Cargo.lock L4593-L4594, L4318-L4319).

- state: yes. `CsrfToken::new_random` (oidc.rs#L397-L408), kept in the encrypted `wf_oidc_tx` cookie (L410-L429).
  At the callback, a missing `code` or `state` → redirect `oidc_missing_params` (L453-L455); missing/undecryptable
  cookie → `oidc_expired` (L457-L463); mismatch → `oidc_state_mismatch` (L465-L470). The token request is after these
  checks (L472-L489).
- nonce: yes. `OidcNonce::new_random` (L400), checked in `id_token.claims(&verifier, &nonce)` (L496-L497).
- PKCE: yes, S256, always (`PkceCodeChallenge::new_random_sha256`, L395, L408; verifier at L481). README L48:
  "PKCE is always used".
- Client credentials: `Authorization: Basic` header. The client is built with `CoreClient::from_provider_metadata(...,
  client_secret)` (oidc.rs#L303-L310) and never calls `set_auth_type`; the default is `AuthType::BasicAuth`
  (https://github.com/ramosbugs/oauth2-rs/blob/5.0.0/src/client.rs#L195; documented in
  https://github.com/ramosbugs/openidconnect-rs/blob/4.1.0/src/client.rs#L340-L352).

Prediction: no token request after a forged or removed `state`.
