# Prediction — Kavita v0.9.1.4 (ASP.NET Core OpenIdConnect handler 10.0.11)

Kavita configures the stock handler (https://github.com/Kareadita/Kavita/blob/v0.9.1.4/Kavita.Server/Extensions/IdentityServiceExtensions.cs#L228-L258)
and does not change `UsePkce`, the cookies or the state handling. Handler source:
https://github.com/dotnet/aspnetcore/blob/v10.0.11/src/Security/Authentication/OpenIdConnect/src/OpenIdConnectHandler.cs

- state: yes. The authentication properties (with a correlation id bound to a correlation cookie) are protected into
  `state` (OpenIdConnectHandler.cs#L451, L468-L480). At the callback: empty `state` → fail (L693-L704); state that does
  not unprotect → fail (L710-L721); correlation cookie mismatch → "Correlation failed." (L723-L726). The code
  redemption is later (L823).
- nonce: yes (`ProtocolValidator.GenerateNonce`, L447; nonce cookie checked against the ID token, L758-L783).
- PKCE: yes, S256 (`UsePkce = true` default, OpenIdConnectOptions.cs#L339; handler L423-L424).
- Client credentials: in the body (`ClientSecret = Options.ClientSecret` in the token request message, L1261).
- Note: the handler also uses Pushed Authorization Requests when the IdP advertises them (default
  `PushedAuthorizationBehavior.UseIfAvailable`, OpenIdConnectOptions.cs#L419); Keycloak does.

Prediction: no token request after a forged or removed `state`.
