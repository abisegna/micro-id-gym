# Authlib 1.6.5 (CVE-2025-68158) and 1.6.6 (fixed) as Clients on Keycloak 26.4.0

40 runs: 2 versions x 4 scenarios x 5. Outcome: event log of Keycloak.
Cache-backed state storage (the configuration the advisory concerns).

| Version | Scenario | Code-to-token events (IdP log) | Outcome seen by the browser | Deviations reported by MSC Checker |
|---|---|---|---|---|
| authlib-1.6.5 | conforming | CODE_TO_TOKEN | 200 /cb Login completed (ok). | none |
| authlib-1.6.5 | state-foreign-valid | CODE_TO_TOKEN | 400 /cb Callback rejected by the library (InvalidClaimError). | constraint:C3, constraint:C7, unexpected:Error |
| authlib-1.6.5 | state-forged | none | 400 /cb Callback rejected by the library (MismatchingStateErr | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| authlib-1.6.5 | state-removed | none | 400 /cb Callback rejected by the library (MismatchingStateErr | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error |
| authlib-1.6.6 | conforming | CODE_TO_TOKEN | 200 /cb Login completed (ok). | none |
| authlib-1.6.6 | state-foreign-valid | none | 400 /cb Callback rejected by the library (MismatchingStateErr | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| authlib-1.6.6 | state-forged | none | 400 /cb Callback rejected by the library (MismatchingStateErr | constraint:C3, missing:T4, missing:T5, unexpected:Error |
| authlib-1.6.6 | state-removed | none | 400 /cb Callback rejected by the library (MismatchingStateErr | constraint:C3, field:T3.state, missing:T4, missing:T5, unexpected:Error |

| Prediction fixed before the runs | Runs in agreement / runs |
|---|---|
| P1: a token request follows the foreign valid state exactly with 1.6.5 (IdP log) | 40/40 |
| P2: C7 reported exactly in the runs of 1.6.5 with the foreign valid state | 40/40 |
| P3: C7 reported iff the IdP log shows a code-to-token event after a tampered state | 40/40 |
