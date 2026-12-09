# Prediction: Jersey oauth2-client 4.0.3

Source at tag `4.0.3` of eclipse-ee4j/jersey (identical to the released `-sources.jar`). File:
`https://github.com/eclipse-ee4j/jersey/blob/4.0.3/security/oauth2-client/src/main/java/org/glassfish/jersey/client/oauth2/AuthCodeGrantImpl.java`

- **state**: yes. Random UUID set as a default authorization parameter (`#L263`), added to the authorization URI by
  `start()` (`#L291-L297`). `finish(code, state)` compares it with the received value and throws
  `IllegalArgumentException` before building the token request when they differ, including a missing (`null`) state
  (`#L300-L303`).
- **nonce**: no. Plain OAuth 2.0 flow; no `nonce` parameter and no ID Token processing anywhere in the module.
- **PKCE**: no. No `code_challenge`/`code_verifier` in the module.
- **Client credentials**: in the body. `client_id` and `client_secret` are default access-token parameters
  (`#L258-L259`, `#L266-L267`) sent as `application/x-www-form-urlencoded` form fields (`#L305-L313`).

Prediction: no token request after a forged or removed state.
