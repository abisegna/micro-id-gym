# better-auth 1.6.1 (GHSA-wxw3-q3m9-c3jr) and 1.6.2 (fixed) as Clients on Keycloak 26.4.0

30 runs: 2 versions x 3 scenarios x 5. Outcome: event log of Keycloak.

| Version | Scenario | Code-to-token events (IdP log) | Outcome seen by the browser | Deviations reported by MSC Checker |
|---|---|---|---|---|
| fixed-better-auth-1.6.1 | conforming | CODE_TO_TOKEN | 200 / Login completed (session for tester@example.org) | field:T1.nonce, field:T4.Authorization, malformed:T4 |
| fixed-better-auth-1.6.1 | state-forged | CODE_TO_TOKEN | 200 / Login completed (session for tester@example.org) | constraint:C3, constraint:C7, field:T1.nonce, field:T4.Authorization, malformed:T4 |
| fixed-better-auth-1.6.1 | state-removed | none | 500 /api/auth/oauth2/callback/kc  | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| fixed-better-auth-1.6.2 | conforming | CODE_TO_TOKEN | 200 / Login completed (session for tester@example.org) | field:T1.nonce, field:T4.Authorization, malformed:T4 |
| fixed-better-auth-1.6.2 | state-forged | none | 200 /api/auth/error Error ERROR Something went wrong CODE: st | constraint:C3, field:T1.nonce, missing:T4, missing:T5, unexpected:Error, unexpected:anomalous |
| fixed-better-auth-1.6.2 | state-removed | none | 500 /api/auth/oauth2/callback/kc  | constraint:C3, field:T1.nonce, field:T3.state, missing:T4, missing:T5, unexpected:Error |

| Prediction fixed before the runs | Runs in agreement / runs |
|---|---|
| P1: a token request follows exactly the conforming logins and, with 1.6.1, a forged state (IdP log) | 30/30 |
| P2: C7 reported exactly in the runs of 1.6.1 with a forged state | 30/30 |
| P3: C7 reported iff the IdP log shows a code-to-token event after a forged or removed state | 30/30 |
| P4: the login completes (the browser lands on a session) exactly in conforming runs and, with 1.6.1, after a forged state | 30/30 |
