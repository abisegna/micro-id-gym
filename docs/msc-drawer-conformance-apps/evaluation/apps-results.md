# Logins on Keycloak 26 with unmodified applications and Node.js libraries as Clients

7 Clients, 4 scenarios, 5 runs each, 140 runs. Outcome: read from the event log of Keycloak.

| Client | Scenario | Code-to-token events in the IdP log | Response to the callback | Deviations reported by MSC Checker |
|---|---|---|---|---|
| oauth2-proxy | conforming | CODE_TO_TOKEN | 302 /oauth2/callback -> / | field:T1.nonce |
| oauth2-proxy | state-forged | none | 500 /oauth2/callback | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error |
| oauth2-proxy | state-removed | none | 500 /oauth2/callback | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| oauth2-proxy | code-removed | none | 500 /oauth2/callback | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error |
| grafana | conforming | CODE_TO_TOKEN | 302 /login/generic_oauth -> / | field:T1.nonce |
| grafana | state-forged | none | 302 /login/generic_oauth -> /login | constraint:C3, field:T1.nonce, missing:T4, missing:T5 |
| grafana | state-removed | none | 302 /login/generic_oauth -> /login | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 |
| grafana | code-removed | none | 302 /login/generic_oauth -> /realms/msc-study/protocol/openid-connect/auth | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5 |
| gitea | conforming | CODE_TO_TOKEN | 303 /user/oauth2/keycloak/callback -> / | field:T1.nonce |
| gitea | state-forged | none | 303 /user/oauth2/keycloak/callback -> /user/login | constraint:C3, field:T1.nonce, missing:T4, missing:T5 |
| gitea | state-removed | none | 303 /user/oauth2/keycloak/callback -> /user/login | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 |
| gitea | code-removed | CODE_TO_TOKEN_ERROR | 303 /user/oauth2/keycloak/callback -> /user/login | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error |
| openid-client | conforming | CODE_TO_TOKEN | 200 /cb | none |
| openid-client | state-forged | none | 400 /cb | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| openid-client | state-removed | none | 400 /cb | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| openid-client | code-removed | none | 400 /cb | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error |
| passport-openidconnect | conforming | CODE_TO_TOKEN | 200 /cb | field:T1.nonce, field:T4.Authorization, malformed:T4 |
| passport-openidconnect | state-forged | none | 400 /cb | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error |
| passport-openidconnect | state-removed | none | 400 /cb | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| passport-openidconnect | code-removed | none | 302 /cb -> /realms/msc-study/protocol/openid-connect/auth | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5 |
| express-openid-connect | conforming | CODE_TO_TOKEN | 302 /cb ->  | none |
| express-openid-connect | state-forged | none | 400 /cb | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| express-openid-connect | state-removed | none | 400 /cb | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| express-openid-connect | code-removed | none | 500 /cb | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error |
| passport-oauth2 | conforming | CODE_TO_TOKEN | 200 /cb | field:T1.state, field:T2.state, field:T3.state, field:T4.Authorization, malformed:T4 |
| passport-oauth2 | state-forged | CODE_TO_TOKEN | 200 /cb | constraint:C3, constraint:C7, field:T1.state, field:T2.state, field:T4.Authorization, malformed:T4 |
| passport-oauth2 | state-removed | CODE_TO_TOKEN | 200 /cb | field:T1.state, field:T2.state, field:T3.state, field:T4.Authorization, malformed:T4 |
| passport-oauth2 | code-removed | none | 302 /cb -> /realms/msc-study/protocol/openid-connect/auth | constraint:C4, field:T1.state, field:T2.state, field:T3.code, field:T3.state, malformed:T3, missing:T4, missing:T5, unexpected:duplicate:AuthRequest, unexpected:duplicate:AuthResponse, unexpected:duplicate:Callback |

| Check fixed before the runs | Runs in agreement / runs |
|---|---|
| H1: no deviation reported in a conforming login | 10/35 |
| H2: C7 reported iff the IdP log shows a successful code-to-token exchange after a forged or removed state | 135/140 |
| H3: T4 missing iff the IdP log shows no code-to-token event | 140/140 |
