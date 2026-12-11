# feathers

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 5.0.41 | conforming | 5 | CODE_TO_TOKEN | 200 /done Login completed (ok). Token in the fragment. | field:T1.state, field:T2.state, field:T3.state, field:T4.Authorization | none |
| 5.0.41 | forged-profile | 5 | none | 303 /oauth/keycloak/callback JWT issued for the victim (Location http://localhost | constraint:C22, constraint:C23, field:T3.code, field:T3.state, malformed:T3, missing:T1, missing:T2, missing:T4, missing:T5 | constraint:C22, constraint:C23, field:T3.code, malformed:T3, missing:T1, missing:T2, missing:T4, missing:T5 |
| 5.0.42 | conforming | 5 | CODE_TO_TOKEN | 200 /done Login completed (ok). Token in the fragment. | field:T1.state, field:T2.state, field:T3.state, field:T4.Authorization | none |
| 5.0.42 | forged-profile | 5 | none | 401 /oauth/keycloak/callback no token (Location ) | constraint:C22, field:T3.code, field:T3.state, malformed:T3, missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error | constraint:C22, field:T3.code, malformed:T3, missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error |

strict: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 10

relaxed: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
