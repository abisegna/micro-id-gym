# saml2-artifact

| Release | Scenario | Runs | Code-to-token (IdP) | Outcome | Strict profile | Relaxed profile |
|---|---|---|---|---|---|---|
| 6.2.3 | conforming | 5 | none | 200 /app.php Login completed. Logged in as tester via http://localhost:8080/realm | none | none |
| 6.2.3 | idp-artifact | 5 | none | 200 /app.php Login completed. Logged in as tester via http://localhost:8080/realm | constraint:C20, constraint:C21, constraint:C22, constraint:C23, missing:T1 | constraint:C20, constraint:C21, constraint:C22, constraint:C23, missing:T1 |
| 6.2.4 | conforming | 5 | none | 401 /app.php not logged in | missing:T6, unexpected:Error | missing:T6, unexpected:Error |
| 6.2.4 | idp-artifact | 5 | none | 401 /app.php not logged in | constraint:C20, constraint:C22, missing:T1, missing:T6, unexpected:Error | constraint:C20, constraint:C22, missing:T1, missing:T6, unexpected:Error |

strict: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 5

relaxed: C23 in affected attack runs 5/5, in fixed attack runs 0/5; flagged conforming runs 5
