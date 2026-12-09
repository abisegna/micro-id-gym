# Prediction: Microsoft.Owin.Security.OpenIdConnect 4.2.3 (not measurable, proposed E1)

`H` = https://github.com/aspnet/AspNetKatana/blob/v4.2.3/src/Microsoft.Owin.Security.OpenIdConnect/OpenidConnectAuthenticationHandler.cs,
`O` = https://github.com/aspnet/AspNetKatana/blob/v4.2.3/src/Microsoft.Owin.Security.OpenIdConnect/OpenIdConnectAuthenticationOptions.cs.

- **state**: yes, `OpenIdConnect.AuthenticationProperties=<protected properties>`, `H` L182. On the callback a missing
  or not unprotectable `state` makes the middleware ignore the response (`return null`, no token request), `H` L310-317,
  L845-873. No correlation cookie (the OIDC handler never calls `GenerateCorrelationId`): the `state` is not bound to the browser that started the login (a valid `state`
  from another session is accepted; only the nonce cookie ties the ID Token to the browser); `ProtocolValidator.RequireStateValidation = false`, `O` L60-64.
- **nonce**: yes, `RequireNonce` (Microsoft.IdentityModel default) -> nonce + nonce cookie, `H` L193-196, L633-677;
  checked against the ID Token, `H` L358-396, L481-535.
- **PKCE**: yes when `ResponseType = code` (`UsePkce` default true, `O` L74), `H` L163-176; `code_verifier` in the
  token request `H` L425-429.
- **Client credentials**: in the body (`client_id`, `client_secret`), `H` L403-411, sent as `FormUrlEncodedContent`
  `H` L590-591. Code redemption only with `RedeemCode = true` (default false, `O` L73).

Prediction (if it could run): no token request after a forged or removed `state`.
