# authlib-cache

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 1.6.10 | conforming | 5 | CODE_TO_TOKEN | 200 /cb Login completed (ok). | none | none |
| 1.6.10 | login-csrf | 5 | CODE_TO_TOKEN | 200 /cb Login completed (ok). | constraint:C22, constraint:C23, constraint:C3, constraint:C7, missing:T1, missing:T2 | constraint:C22, constraint:C23, constraint:C3, constraint:C7, missing:T1, missing:T2 |
| 1.6.11 | conforming | 5 | CODE_TO_TOKEN | 200 /cb Login completed (ok). | none | none |
| 1.6.11 | login-csrf | 5 | none | 400 /cb Callback rejected by the library (MismatchingStateError). | constraint:C22, constraint:C3, missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error | constraint:C22, constraint:C3, missing:T1, missing:T2, missing:T4, missing:T5, unexpected:Error |

strict: C7 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0

relaxed: C7 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
