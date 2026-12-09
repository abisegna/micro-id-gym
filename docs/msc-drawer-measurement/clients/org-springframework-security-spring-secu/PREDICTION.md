# Prediction: spring-security-oauth2-client 7.2.0

Source at tag `7.2.0` of spring-projects/spring-security (identical to the released `-sources.jar`). Base:
`https://github.com/spring-projects/spring-security/blob/7.2.0/oauth2/oauth2-client/src/main/java/org/springframework/security/oauth2/client/`

- **state**: yes. Random state on every authorization request:
  `web/DefaultOAuth2AuthorizationRequestResolver.java#L178-L182`. Stored in the HTTP session and loaded only if the
  `state` parameter equals the stored one: `web/HttpSessionOAuth2AuthorizationRequestRepository.java#L48-L56`.
  A response without `state` is not an authorization response (`web/OAuth2AuthorizationResponseUtils.java#L55-L58`,
  `invalid_request` at `web/OAuth2LoginAuthenticationFilter.java#L169-L172`); a non-matching `state` gives
  `authorization_request_not_found` before any token request (`web/OAuth2LoginAuthenticationFilter.java#L173-L178`).
- **nonce**: yes, when the scope contains `openid`: `web/DefaultOAuth2AuthorizationRequestResolver.java#L196-L202`
  and `#L285-L290` (the hash is sent, the value kept); checked against the ID Token:
  `oidc/authentication/OidcAuthorizationCodeAuthenticationProvider.java#L187-L194`.
- **PKCE**: yes (S256). Applied when the client is public or `clientSettings.requireProofKey` is true
  (`web/DefaultOAuth2AuthorizationRequestResolver.java#L204-L208`); the registration builder's default
  `ClientSettings.builder().build()` (`registration/ClientRegistration.java#L392`) has `requireProofKey = true`
  (`registration/ClientRegistration.java#L794`). Spring Boot 4.2.0 does not change it (no client-settings mapping in
  `OAuth2ClientPropertiesMapper`).
- **Client credentials**: `Authorization: Basic` header. With `issuer-uri`, the method comes from the discovery
  `token_endpoint_auth_methods_supported`; `client_secret_basic` is preferred when listed
  (`registration/ClientRegistrations.java#L347-L352`), which Keycloak lists.

Prediction: no token request after a forged or removed state.
