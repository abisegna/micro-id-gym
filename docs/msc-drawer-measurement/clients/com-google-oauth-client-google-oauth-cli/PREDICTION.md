# Prediction: google-oauth-client-servlet 1.39.0

Source at tag `v1.39.0` of googleapis/google-oauth-java-client (identical to the released `-sources.jar`). Base:
`https://github.com/googleapis/google-oauth-java-client/blob/v1.39.0/`

- **state**: no. `AbstractAuthorizationCodeServlet.service` builds the URL with `flow.newAuthorizationUrl()` and only
  sets the redirect URI (`google-oauth-client-servlet/src/main/java/com/google/api/client/extensions/servlet/auth/oauth2/jakarta/AbstractAuthorizationCodeServlet.java#L131-L133`);
  `onAuthorization` just redirects, and its Javadoc says subclasses "may override to provide optional parameters such
  as the recommended state parameter" (`#L164-L190`). `AbstractAuthorizationCodeCallbackServlet.doGet` reads `code`
  and `error` and sends the token request without reading `state`
  (`.../jakarta/AbstractAuthorizationCodeCallbackServlet.java#L101-L124`). Same in the `javax` variants.
- **nonce**: no. Plain OAuth 2.0; no `nonce` and no ID Token processing.
- **PKCE**: no by default. `AuthorizationCodeFlow` adds `code_challenge` only when the builder enabled PKCE
  (`google-oauth-client/src/main/java/com/google/api/client/auth/oauth2/AuthorizationCodeFlow.java#L191-L194`,
  `pkce` is `null` unless `enablePKCE()` is called).
- **Client credentials**: whatever `HttpExecuteInterceptor` the application passes; the Javadoc sample (followed here)
  uses `BasicAuthentication`, i.e. the `Authorization: Basic` header.

Prediction: the token request is sent after a forged or removed state (the library never checks it). Proposed
exclusion E4: the library leaves the state check to the caller.
