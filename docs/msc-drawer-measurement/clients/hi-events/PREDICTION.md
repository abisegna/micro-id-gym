# Prediction — Hi.Events v2.2.0

Source at the tag: https://github.com/HiEventsDev/Hi.Events/tree/v2.2.0/backend/app/Services

- state: yes. A random ticket issued server-side and stored in the cache with the hash of a separate `binding`
  secret (Application/Handlers/Auth/Sso/StartSsoHandler.php#L53-L71); the binding goes to the browser in the JSON
  start response and is kept by the SPA in sessionStorage (frontend/src/utilites/ssoFlow.ts#L55-L67). At the exchange,
  `consume(STATE, state, binding)` throws when the ticket is unknown, already used, or the binding does not match
  (Domain/Auth/Sso/SsoTicketService.php#L39-L75), before `oidcClient->exchange` (ExchangeSsoCodeHandler.php#L73-L89).
- nonce: yes, sent (Domain/Auth/Sso/OidcClient.php#L38-L47) and checked against the ID token
  (OidcClient.php#L110-L115, IdTokenValidator).
- PKCE: yes, S256 (OidcClient.php#L45-L46, L125-L128); verifier in the token request (L85-L90).
- Client credentials: `Authorization: Basic` when the discovery lists `client_secret_basic` (Keycloak does), else
  in the body (OidcClient.php#L83-L101, L130-L135).

Prediction: no token request after a forged or removed `state`. Not measurable with the requests-based driver: the
callback is an SPA page whose JavaScript sends the code to the server (see SETUP.md), so no token request occurs in
any run.
