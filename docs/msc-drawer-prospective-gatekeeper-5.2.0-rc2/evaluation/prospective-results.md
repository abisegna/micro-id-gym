# Prospective test: logins on Keycloak 26 with unmodified applications not used before

1 Clients, 4 scenarios, 5 runs each, 20 runs. Outcome: read from the event log of Keycloak.

| Client | Scenario | Code-to-token events in the IdP log | Response to the callback | Deviations reported by MSC Checker |
|---|---|---|---|---|
| gatekeeper | conforming | CODE_TO_TOKEN | 303 /oauth/callback -> / | field:T1.nonce, unexpected:anomalous |
| gatekeeper | state-forged | none | 403 /oauth/callback | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous |
| gatekeeper | state-removed | none | 403 /oauth/callback | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous |
| gatekeeper | code-removed | none | 400 /oauth/callback | constraint:C4, field:T1.nonce, field:T3.code, malformed:T3, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous |

| Check fixed before the runs | Runs in agreement / runs |
|---|---|
| H1: no deviation reported in a conforming login | 0/5 |
| H2: C7 reported iff the IdP log shows a successful code-to-token exchange after a forged or removed state | 20/20 |
| H3: T4 missing iff the IdP log shows no code-to-token event | 20/20 |
