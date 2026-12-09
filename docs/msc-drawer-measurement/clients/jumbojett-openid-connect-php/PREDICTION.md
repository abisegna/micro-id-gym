# Prediction: jumbojett/openid-connect-php v1.0.2 (commit f327e7eb)

File: `src/OpenIDConnectClient.php` at https://github.com/jumbojett/OpenID-Connect-PHP/blob/f327e7eb0626d55ddb6abc7b7c9e6ad3af4e5d51/src/OpenIDConnectClient.php

- **state**: yes. Random value stored in `$_SESSION['openid_connect_state']` and sent in the authorization request
  (#L749-L757, #L1818-L1822).
- **nonce**: yes. Random value stored in `$_SESSION['openid_connect_nonce']` (#L745-L747, #L756). The ID Token check
  accepts a token *without* a nonce claim: `(!isset($claims->nonce) || $claims->nonce === $this->getNonce())` (#L1207).
- **PKCE**: no by default. `$codeChallengeMethod = false` (#L234); `code_challenge` is added only after
  `setCodeChallengeMethod()` and if the IdP lists the method (#L771-L786); the routing code does not call it.
- **Client credentials**: `Authorization: Basic` header when the discovery document lists `client_secret_basic`
  (Keycloak does), and `client_id`/`client_secret` removed from the body (#L881-L885; default allowed methods
  `['client_secret_basic']` #L254, check #L2068-L2076).
- **state check order**: in `authenticate()` the code is exchanged first (`requestTokens($code)`, #L311) and the
  state is compared afterwards (#L322-L324, exception "Unable to determine state").

Prediction: **a token request IS sent after a forged or removed `state`** (the code is redeemed at #L311 before
the state comparison at #L322); the login then fails with "Unable to determine state" and no session user is set.
This differs from the default prediction ("no token request after a forged or removed state").
