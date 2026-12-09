# Prediction: MITREid Connect openid-connect-client 1.3.4

Source at tag `mitreid-connect-1.3.4` (identical to the released `-sources.jar`). Base:
`https://github.com/mitreid-connect/OpenID-Connect-Java-Spring-Server/blob/mitreid-connect-1.3.4/openid-connect-client/src/main/java/org/mitre/openid/connect/client/OIDCAuthenticationFilter.java`

- **state**: yes. Created per authorization request and stored in the session (`#L270-L271`, `#L696-L701`, 50-bit
  `BigInteger` in hex). Checked before the token request: `if (storedState == null || !storedState.equals(requestState))`
  throws `AuthenticationServiceException` (`#L316-L321`). The stored value is not removed after use (only overwritten by
  the next authorization request).
- **nonce**: yes. Created and stored (`#L267-L268`, `#L675-L680`); the ID Token must contain it and match
  (`#L599-L616`).
- **PKCE**: no by default. Only when the client configuration sets `codeChallengeMethod` (`#L275-L291`); the field has no
  default (`openid-connect-common/.../oauth2/model/ClientDetailsEntity.java#L159`), and the configuration does not set it.
- **Client credentials**: `Authorization: Basic` header when `tokenEndpointAuthMethod` is `SECRET_BASIC`
  (`#L360-L372`), which is the default (`ClientDetailsEntity.java#L99`) and the configured value.

Prediction: no token request after a forged or removed state.
