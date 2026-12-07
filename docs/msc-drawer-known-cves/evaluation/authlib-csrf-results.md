# Authlib 1.6.5 (CVE-2025-68158) and 1.6.6: login CSRF as in the advisory

10 runs: 2 releases x 5. The attacker's login is outside the capture.

| Release | Attacker capture | Code-to-token events (IdP log) | Outcome in the victim's browser | Deviations reported by MSC Checker |
|---|---|---|---|---|
| authlib-1.6.5 | code and state captured | CODE_TO_TOKEN | 200 /cb Login completed (ok). | missing:T1, missing:T2 |
| authlib-1.6.6 | code and state captured | none | 400 /cb Callback rejected by the library (MismatchingStateError). | missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error |

| Prediction fixed before the runs | Runs in agreement / runs |
|---|---|
| L1: code-to-token event and completed login in the victim's browser exactly with 1.6.5 | 10/10 |
| L2: T4 reported missing exactly with 1.6.6 | 10/10 |
| L3: neither C3 nor C7 reported | 10/10 |
