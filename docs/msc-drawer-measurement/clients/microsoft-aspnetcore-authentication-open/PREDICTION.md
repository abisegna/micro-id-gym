# Prediction: Microsoft.AspNetCore.Authentication.OpenIdConnect 11.0.1

Source at tag v11.0.1: `H` = https://github.com/dotnet/aspnetcore/blob/v11.0.1/src/Security/Authentication/OpenIdConnect/src/OpenIdConnectHandler.cs,
`O` = .../OpenIdConnectOptions.cs (same folder).

- **state**: yes. Protected `AuthenticationProperties` (data protection), `H` L489; bound to a correlation cookie, `H` L460.
  On the callback: missing `state` -> fail (`H` L702-713), not unprotectable -> fail (`H` L718-729), correlation cookie
  mismatch -> fail (`H` L732-735). `SkipUnrecognizedRequests` defaults to false (`O` L303).
- **nonce**: yes, `ProtocolValidator.RequireNonce` (default true in Microsoft.IdentityModel) -> nonce + nonce cookie,
  `H` L454-458; checked against the ID Token, `H` L786-809, L870-906.
- **PKCE**: yes, S256, `UsePkce` default true (`O` L339), `H` L420-434; `code_verifier` in the token request `H` L1280-1284.
- **PAR**: used by default when the IdP advertises it (`O` L419, `H` L501-508); Keycloak does, so `state`, `nonce` and
  `code_challenge` are sent in the back-channel PAR request.
- **Client credentials**: in the body (`client_id`, `client_secret`), token request `H` L1269-1277 sent as
  `FormUrlEncodedContent` `H` L997-998; PAR request likewise, `H` L578-581, L601-602.

Prediction: no token request after a forged or removed `state`.
