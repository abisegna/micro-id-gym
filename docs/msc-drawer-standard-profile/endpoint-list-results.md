# Vouch Proxy and Gatekeeper with a longer Endpoint List

40 new runs on Keycloak 26.4.0.

| Client | Scenario | Runs | IdP log | Strict profile | Standard profile |
|---|---|---|---|---|---|
| vouch-proxy | conforming | 5 | CODE_TO_TOKEN | field:T1.nonce | none |
| vouch-proxy | state-forged | 5 | none | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| vouch-proxy | state-removed | 5 | none | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| vouch-proxy | code-removed | 5 | CODE_TO_TOKEN_ERROR | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error |
| gatekeeper | conforming | 5 | CODE_TO_TOKEN | field:T1.nonce | none |
| gatekeeper | state-forged | 5 | CODE_TO_TOKEN_ERROR, CODE_TO_TOKEN_ERROR | constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T4.Authorization, field:T4.redirect_uri, malformed:T4, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest | constraint:C3, constraint:C6, constraint:C7, field:T4.redirect_uri, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest |
| gatekeeper | state-removed | 5 | CODE_TO_TOKEN_ERROR, CODE_TO_TOKEN_ERROR | constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T3.state, field:T4.Authorization, field:T4.redirect_uri, malformed:T4, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest | constraint:C3, constraint:C6, constraint:C7, field:T4.redirect_uri, missing:T5, unexpected:Error, unexpected:duplicate:TokenRequest |
| gatekeeper | code-removed | 5 | none | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error |

| Prediction | Runs in agreement |
|---|---|
| E1: no deviation in a conforming login, standard profile | 10/10 |
| E2: only the missing nonce in a conforming login, strict profile | 10/10 |
| E3: report with the standard profile as predicted | 40/40 |
| E4: C7 iff a token request follows a forged or removed state (IdP log) | 40/40 |
| E4: T4 missing iff the IdP log shows no code-to-token event | 40/40 |
