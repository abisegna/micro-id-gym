# Standard profile on the recorded runs of the unmodified Clients

MSC Checker jar SHA-256 `b188ecdf7171c123…`; 220 recorded runs, 55 conforming logins.

| Client | Scenario | Runs | Strict profile | Standard profile |
|---|---|---|---|---|
| express-openid-connect | code-removed | 5 | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error |
| express-openid-connect | conforming | 5 | none | none |
| express-openid-connect | state-forged | 5 | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| express-openid-connect | state-removed | 5 | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| gitea | code-removed | 5 | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error |
| gitea | conforming | 5 | field:T1.nonce | none |
| gitea | state-forged | 5 | constraint:C3, field:T1.nonce, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 |
| gitea | state-removed | 5 | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 |
| grafana | code-removed | 5 | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5 | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5 |
| grafana | conforming | 5 | field:T1.nonce | none |
| grafana | state-forged | 5 | constraint:C3, field:T1.nonce, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 |
| grafana | state-removed | 5 | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 |
| oauth2-proxy | code-removed | 5 | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error |
| oauth2-proxy | conforming | 5 | field:T1.nonce | none |
| oauth2-proxy | state-forged | 5 | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| oauth2-proxy | state-removed | 5 | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| openid-client | code-removed | 5 | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error |
| openid-client | conforming | 5 | none | none |
| openid-client | state-forged | 5 | constraint:C3, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| openid-client | state-removed | 5 | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| passport-oauth2 | code-removed | 5 | constraint:C4, field:T1.state, field:T2.state, field:T3.code, field:T3.state, malformed:T3, missing:T4, missing:T5, unexpected:duplicate:AuthRequest, unexpected:duplicate:AuthResponse, unexpected:duplicate:Callback | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:duplicate:AuthRequest, unexpected:duplicate:AuthResponse, unexpected:duplicate:Callback |
| passport-oauth2 | conforming | 5 | field:T1.state, field:T2.state, field:T3.state, field:T4.Authorization, malformed:T4 | none |
| passport-oauth2 | state-forged | 5 | constraint:C3, constraint:C7, field:T1.state, field:T2.state, field:T4.Authorization, malformed:T4 | constraint:C3, constraint:C7 |
| passport-oauth2 | state-removed | 5 | field:T1.state, field:T2.state, field:T3.state, field:T4.Authorization, malformed:T4 | none |
| passport-openidconnect | code-removed | 5 | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5 | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5 |
| passport-openidconnect | conforming | 5 | field:T1.nonce, field:T4.Authorization, malformed:T4 | none |
| passport-openidconnect | state-forged | 5 | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| passport-openidconnect | state-removed | 5 | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| gatekeeper | code-removed | 5 | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous |
| gatekeeper | conforming | 5 | field:T1.nonce, unexpected:anomalous | unexpected:anomalous |
| gatekeeper | state-forged | 5 | constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T4.Authorization, field:T4.redirect_uri, malformed:T4, missing:T5, unexpected:Error, unexpected:anomalous, unexpected:duplicate:TokenRequest | constraint:C3, constraint:C6, constraint:C7, field:T4.redirect_uri, missing:T5, unexpected:Error, unexpected:anomalous, unexpected:duplicate:TokenRequest |
| gatekeeper | state-removed | 5 | constraint:C3, constraint:C6, constraint:C7, field:T1.nonce, field:T3.state, field:T4.Authorization, field:T4.redirect_uri, malformed:T4, missing:T5, unexpected:Error, unexpected:anomalous, unexpected:duplicate:TokenRequest | constraint:C3, constraint:C6, constraint:C7, field:T4.redirect_uri, missing:T5, unexpected:Error, unexpected:anomalous, unexpected:duplicate:TokenRequest |
| hedgedoc | code-removed | 5 | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5 | constraint:C4, field:T3.code, malformed:T3, missing:T4, missing:T5 |
| hedgedoc | conforming | 5 | field:T1.nonce, field:T4.Authorization, malformed:T4 | none |
| hedgedoc | state-forged | 5 | constraint:C3, field:T1.nonce, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 |
| hedgedoc | state-removed | 5 | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5 | constraint:C3, missing:T4, missing:T5 |
| traefik-forward-auth | code-removed | 5 | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error |
| traefik-forward-auth | conforming | 5 | field:T1.nonce | none |
| traefik-forward-auth | state-forged | 5 | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| traefik-forward-auth | state-removed | 5 | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| vouch-proxy | code-removed | 5 | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T5, unexpected:Error, unexpected:anomalous | constraint:C4, field:T3.code, malformed:T3, missing:T5, unexpected:Error, unexpected:anomalous |
| vouch-proxy | conforming | 5 | field:T1.nonce, unexpected:anomalous | unexpected:anomalous |
| vouch-proxy | state-forged | 5 | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:anomalous | constraint:C3, missing:T4, missing:T5, unexpected:anomalous |
| vouch-proxy | state-removed | 5 | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error | constraint:C3, missing:T4, missing:T5, unexpected:Error |

| Check | Result |
|---|---|
| Conforming logins reported, strict profile | 45/55 |
| Conforming logins reported, standard profile | 10/55 |
| S1 | holds |
| S2 | 220/220 |
| S3 (C7 unchanged) | 220/220 |
| S3 (missing T4 unchanged) | 220/220 |
