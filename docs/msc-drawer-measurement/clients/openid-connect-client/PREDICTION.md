# openid_connect_client 0.1.6, prediction

L = `lib/openid_connect_client.rb` in `openid_connect_client-0.1.6.gem` (sha256 aa0d9a0d...,
https://rubygems.org/gems/openid_connect_client/versions/0.1.6); repository https://github.com/LabGCBA/openid-connect-ruby.

- **state**: yes. `authorize` creates `SecureRandom.urlsafe_base64` (L316-L318), keeps it in `oidc.state`
  (L418-L419) and sends it (L421-L428). The app keeps `oidc.state` in its session and gives it back (README); the
  library makes the comparison (L480-L482).
- **nonce**: yes, sent (L414-L415, L425). Checked only if the ID Token carries a `nonce` claim (L145-L150).
- **PKCE**: no (no `code_challenge`/`code_verifier` in the library).
- **Client credentials**: in the body: `client_id` and `client_secret` form parameters of the token request
  (L456-L466).
- **Order**: the token request is sent (L456-L466) **before** the state is compared (L480-L482: "Unable to determine
  state."). With a forged or removed state the library redeems the code and only then raises. (If the session holds
  no state and the callback has none, `nil == nil` passes, L480.)

Prediction (differs from the default): a token request IS sent after a forged or removed state; the login is then
rejected by the state comparison, after the token response.
