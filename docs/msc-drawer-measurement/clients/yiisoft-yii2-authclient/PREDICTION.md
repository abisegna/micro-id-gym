# Prediction: yiisoft/yii2-authclient 2.2.19 (commit afb7b222), class `yii\authclient\OpenIdConnect`

- **state**: yes. `validateAuthState = true` by default (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OAuth2.php#L78); `buildAuthUrl()` generates it,
  stores it in the session state storage and sends it (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OAuth2.php#L144-L148).
- **nonce**: yes with Keycloak. Sent and checked only if `validateJws` (default true) and the discovery document lists
  `nonce` in `claims_supported` (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OpenIdConnect.php#L178-L184, #L290-L294); Keycloak 26.4.0 lists it
  (https://github.com/keycloak/keycloak/blob/26.4.0/services/src/main/java/org/keycloak/protocol/oidc/OIDCWellKnownProvider.java#L84).
  The ID Token must carry the stored nonce (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OpenIdConnect.php#L474-L485). The library also copies the nonce
  into the token request body (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OpenIdConnect.php#L356-L358).
- **PKCE**: no by default (`enablePkce = false`, https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OAuth2.php#L86, #L150-L155).
- **Client credentials**: `Authorization: Basic` header when the discovery document lists `client_secret_basic`
  (Keycloak does) (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OpenIdConnect.php#L424-L432); `client_id`/`client_secret` in the body only if only
  `client_secret_post` is listed.
- **state check order**: `fetchAccessToken()` compares the incoming `state` with the stored one and throws
  `HttpException(400, 'Invalid auth state parameter.')` (missing, empty stored, or different) before building and
  sending the token request (https://github.com/yiisoft/yii2-authclient/blob/afb7b222ad5433852c0378469f26ca5ecfbb8481/src/OAuth2.php#L169-L181 vs #L198-L212).

Prediction: no token request after a forged or removed state.
