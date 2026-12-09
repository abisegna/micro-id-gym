# Prediction: OpenIddict.Client.AspNetCore 7.10.1

`H` = https://github.com/openiddict/openiddict-core/blob/7.10.1/src/OpenIddict.Client/OpenIddictClientHandlers.cs (tag 7.10.1, commit 101aeb4).

- **state**: yes, always (a state token, stored as a reference token with the default token storage), `H` L5909-5912.
  At the redirection endpoint the state is extracted, required, validated and rejected if invalid, `H` L569-579;
  missing -> rejected (`ID2000`), `H` L630-660; validated as a token, `H` L666-732; bound to the browser by a
  request-forgery-protection value in a correlation cookie, `H` L5440-5464 and L919-974 (cookie:
  https://github.com/openiddict/openiddict-core/blob/7.10.1/src/OpenIddict.Client.AspNetCore/OpenIddictClientAspNetCoreHandlers.cs L356-451, L742-825).
- **nonce**: yes for `openid` requests (SHA-256 of a random value), `H` L5469-5501, L5891-5901; checked on the
  ID Tokens, `H` L1858-1954 (front-channel) and L3573-3669 (back-channel).
- **PKCE**: yes, S256 when the IdP lists it in `code_challenge_methods_supported` (Keycloak does), `H` L5506-5595.
- **PAR**: used by default when advertised, `H` L6259-6296.
- **Client credentials**: `client_secret_post` (body) when the IdP lists it, preferred to `client_secret_basic`,
  `H` L2372-2378 (Keycloak lists both); attached to the token request `H` L2943-2946.

Prediction: no token request after a forged or removed `state`.
