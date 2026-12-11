# simplesamlphp-artifact

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 2.5.0 | conforming | 5 | none | 200 /app.php Login completed. Logged in as tester via http://localhost:8080/realm | none | none |
| 2.5.0 | idp-artifact | 5 | none | 200 /app.php Login completed. Logged in as tester via http://localhost:8080/realm | constraint:C20, constraint:C21, constraint:C22, constraint:C23, missing:T1 | constraint:C20, constraint:C21, constraint:C22, constraint:C23, missing:T1 |
| 2.5.2 | conforming | 5 | none | 200 /app.php Login completed. Logged in as tester via http://localhost:8080/realm | none | none |
| 2.5.2 | idp-artifact | 5 | none | 401 /app.php not logged in | constraint:C20, constraint:C22, missing:T1, missing:T6, unexpected:Error | constraint:C20, constraint:C22, missing:T1, missing:T6, unexpected:Error |

strict: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0

relaxed: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 0
