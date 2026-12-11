# simplesamlphp

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 2.5.0 | conforming | 5 | none | 200 /app.php Login completed. Logged in as tester via http://localhost:8080/realm | none | none |
| 2.5.0 | swap-idp | 5 | none | 200 /app.php Login completed. Logged in as tester via http://localhost:8080/realm | constraint:C20, constraint:C21, constraint:C7, field:T3.RelayState, missing:T2 | constraint:C20, constraint:C21, constraint:C7, field:T3.RelayState, missing:T2 |
| 2.5.2 | conforming | 5 | none | 200 /app.php Login completed. Logged in as tester via http://localhost:8080/realm | none | none |
| 2.5.2 | swap-idp | 5 | none | 401 /app.php not logged in | constraint:C20, constraint:C7, field:T3.RelayState, missing:T2, missing:T4, unexpected:Error | constraint:C20, constraint:C7, field:T3.RelayState, missing:T2, missing:T4, unexpected:Error |

strict: C21 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0

relaxed: C21 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
