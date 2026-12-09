# Prediction: withcoral/coral 1.14.0

Base: https://github.com/withcoral/coral/blob/v1.14.0/crates/coral-app/src/auth/

- **state**: yes. Each sign-in has a random value used as `state` (oidc_mode/sign_in.rs#L60-L66;
  provider_client.rs#L211-L238) and a sealed sign-in cookie in the browser. At the callback a missing or empty `state`
  is refused (oidc_mode/sign_in.rs#L68-L79); a `state` for which the browser holds no valid sign-in cookie is refused
  (authorization_server/callback.rs#L80-L95, `no_sign_in_cookie`, sign_in.rs#L81-L86). Only then `check` runs the code
  exchange (sign_in.rs#L88-L120).
- **nonce**: yes, derived from the state with the handshake keys and sent (provider_client.rs#L218, #L230); checked in
  the ID token (id_token.rs#L159-L171, refusal `id_token_nonce`).
- **PKCE**: yes, S256, verifier derived from the state (provider_client.rs#L219-L220, #L231-L232; sign_in.rs#L108-L112).
- **Client credentials**: in the body (`client_secret_post`, provider_client.rs#L58; form fields `client_id` and
  `client_secret`, #L257-L264). Coral refuses an IdP whose discovery does not offer `client_secret_post`
  (#L418-L420).

Prediction: no token request after a forged or removed state.
