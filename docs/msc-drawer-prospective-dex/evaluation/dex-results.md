# Second prospective test: eleven unmodified Clients minus Gatekeeper, on Dex 2.41.1

200 runs. Outcome: requests to the token endpoint of Dex in the independent capture (socat -v), with the status of each response.

| Client | Scenario | Runs | Token requests (statuses) | Strict profile | Relaxed profile | As on Keycloak (strict) |
|---|---|---|---|---|---|---|
| oauth2-proxy | conforming | 5 | 1 (200) | field:T1.nonce | none | yes |
| oauth2-proxy | state-forged | 5 | 0 () | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| oauth2-proxy | state-removed | 5 | 0 () | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| oauth2-proxy | code-removed | 5 | 0 () | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | yes |
| grafana | conforming | 5 | 1 (200) | field:T1.nonce | none | yes |
| grafana | state-forged | 5 | 0 () | constraint:C3, field:T1.nonce, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 | yes |
| grafana | state-removed | 5 | 0 () | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 | yes |
| grafana | code-removed | 5 | 0 () | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T2, missing:T3, missing:T4, missing:T5 | constraint:C4, field:T3.code, malformed:T3, missing:T2, missing:T3, missing:T4, missing:T5 | no |
| gitea | conforming | 5 | 1 (200) | field:T1.nonce | none | yes |
| gitea | state-forged | 5 | 0 () | constraint:C3, field:T1.nonce, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 | yes |
| gitea | state-removed | 5 | 0 () | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 | yes |
| gitea | code-removed | 5 | 1 (400) | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error | yes |
| openid-client | conforming | 5 | 1 (200) | none | none | yes |
| openid-client | state-forged | 5 | 0 () | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| openid-client | state-removed | 5 | 0 () | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| openid-client | code-removed | 5 | 0 () | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | yes |
| passport-openidconnect | conforming | 5 | 0 () / 1 (200) | field:T1.nonce, field:T4.Authorization, malformed:T4 / field:T1.nonce, missing:T2, missing:T3, missing:T4, missing:T5 | missing:T2, missing:T3, missing:T4, missing:T5 / none | no / yes |
| passport-openidconnect | state-forged | 5 | 0 () | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| passport-openidconnect | state-removed | 5 | 0 () | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| passport-openidconnect | code-removed | 5 | 0 () | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T2, missing:T3, missing:T4, missing:T5 | constraint:C4, field:T3.code, malformed:T3, missing:T2, missing:T3, missing:T4, missing:T5 | no |
| express-openid-connect | conforming | 5 | 1 (200) | none | none | yes |
| express-openid-connect | state-forged | 5 | 0 () | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| express-openid-connect | state-removed | 5 | 0 () | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| express-openid-connect | code-removed | 5 | 0 () | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | yes |
| passport-oauth2 | conforming | 5 | 0 () | field:T1.state, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | n/a |
| passport-oauth2 | state-forged | 5 | 0 () | field:T1.state, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | n/a |
| passport-oauth2 | state-removed | 5 | 0 () | field:T1.state, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | n/a |
| passport-oauth2 | code-removed | 5 | 0 () | field:T1.state, missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | missing:T2, missing:T3, missing:T4, missing:T5, unexpected:Error | n/a |
| hedgedoc | conforming | 5 | 1 (200) | field:T1.nonce, field:T4.Authorization, malformed:T4 | none | yes |
| hedgedoc | state-forged | 5 | 0 () | constraint:C3, field:T1.nonce, missing:T4, missing:T5 / field:T1.nonce, missing:T2, missing:T3, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 / missing:T2, missing:T3, missing:T4, missing:T5 | no / yes |
| hedgedoc | state-removed | 5 | 0 () | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 | yes |
| hedgedoc | code-removed | 5 | 0 () | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T2, missing:T3, missing:T4, missing:T5 | constraint:C4, field:T3.code, malformed:T3, missing:T2, missing:T3, missing:T4, missing:T5 | no |
| vouch-proxy | conforming | 5 | 1 (200) | field:T1.nonce | none | yes |
| vouch-proxy | state-forged | 5 | 0 () | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| vouch-proxy | state-removed | 5 | 0 () | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| vouch-proxy | code-removed | 5 | 1 (400) | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error | yes |
| traefik-forward-auth | conforming | 5 | 1 (200) | field:T1.nonce | none | yes |
| traefik-forward-auth | state-forged | 5 | 0 () | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| traefik-forward-auth | state-removed | 5 | 0 () | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error | yes |
| traefik-forward-auth | code-removed | 5 | 1 (400) | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error | yes |

| Prediction (fixed before the runs) | Runs in agreement |
|---|---|
| D1: token request sent exactly as on Keycloak | 179/180 |
| D2: report with the strict profile equal to that on Keycloak | 163/180 |
| D3: report with the relaxed profile equal to that on Keycloak | 163/180 |
| D3, conforming logins without any deviation (relaxed profile) | 44/45 |
| D4: C7 iff a token request follows a forged or removed state | 200/200 |
| D5: T4 missing iff no token request | 200/200 |
