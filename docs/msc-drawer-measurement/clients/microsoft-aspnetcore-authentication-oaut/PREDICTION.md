# Prediction: Microsoft.AspNetCore.Authentication.OAuth 2.3.14

Source at the nuspec commit: `H` = https://github.com/dotnet/aspnetcore/blob/094d253c4d4a94ef6bc60869a45f0cccccde8cf3/src/Security/Authentication/OAuth/src/OAuthHandler.cs,
`R` = .../src/Security/Authentication/Core/src/RemoteAuthenticationHandler.cs.

- **state**: yes. Protected `AuthenticationProperties` (data protection), `H` L215 and L222; bound to a correlation
  cookie (`H` L201, `R` L188-205). On the callback: missing or not unprotectable `state` -> fail before the token
  request (`H` L49-55); correlation cookie mismatch -> fail (`H` L57-61, `R` L208-240).
- **nonce**: no (generic OAuth 2.0 handler; authorization request parameters are only client_id, scope,
  response_type, redirect_uri, state, `H` L216-223).
- **PKCE**: no (no `UsePkce` in 2.3; added in ASP.NET Core 3.0).
- **Client credentials**: in the body (`client_id`, `client_secret`), `H` L150-159.

Prediction: no token request after a forged or removed `state`.
