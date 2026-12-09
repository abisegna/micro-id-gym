# Prediction: Payara security-connector-oauth2-client 4.1.0

Source at tag `4.1.0` of payara/ecosystem-security-connectors (identical to the released `-sources.jar`). Files:
`https://github.com/payara/ecosystem-security-connectors/blob/4.1.0/oauth2/src/main/java/fish/payara/security/oauth2/OAuth2AuthenticationMechanism.java` (M)
and `https://github.com/payara/ecosystem-security-connectors/blob/4.1.0/security-connectors-api/src/main/java/fish/payara/security/oauth2/api/OAuth2State.java` (S).

- **state**: yes. `OAuth2State` is `@SessionScoped` and holds one random UUID created with the bean (S `#L52-L63`), so
  the same value is reused for every authorization request in one HTTP session (not per request). Sent in the
  authorization URL (M `#L220`). On the redirect URI, the token exchange runs only if the received `state` equals the
  stored one (M `#L126-L130`); a different value gives `NOT_VALIDATED_RESULT` without a token request (M `#L131-L134`);
  without `state` the mechanism does nothing for that request (M `#L127`, `#L135-L140`).
- **nonce**: no. Plain OAuth 2.0; no `nonce` and no ID Token processing (M `#L216-L233`, `#L150-L202`).
- **PKCE**: no. No `code_challenge`/`code_verifier` in the mechanism.
- **Client credentials**: in the body. `client_id` and `client_secret` are form fields of the token request
  (M `#L155-L160`), POSTed as `application/x-www-form-urlencoded` (M `#L172-L176`). The token request also carries
  `state` and `scope` (M `#L160`, `#L164-L166`).

Prediction: no token request after a forged or removed state.
